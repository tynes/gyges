//! The shared compact block cache, `cache/blocks.sqlite` (docs/architecture.md Data model §6,
//! docs/architecture.md Sync §2.2, docs/decisions.md Q-Y3).
//!
//! One file per network, shared by every key, so the node is asked for each
//! block once however many profiles exist. It implements the upstream
//! `BlockSource` (what `scan_cached_blocks` reads) and `BlockCache` (what
//! the fetcher writes and the reorg handler truncates). The cache is
//! disposable: deleting it costs a refetch, never wallet state.
//!
//! Rows fetched over Tor (`source = 'tor-lwd'`) reveal an approximate
//! birthday, so the file is `0600` and [`BlockDb::evict_source_below`] lets
//! the scheduler drop them once scanned (`cache.keep_historical = false`).

use std::fmt;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use prost::Message as _;
use rusqlite::{Connection, OptionalExtension as _, params};
use zcash_client_backend::data_api::chain::error::Error as ChainScanError;
use zcash_client_backend::data_api::chain::{BlockCache, BlockSource};
use zcash_client_backend::data_api::scanning::ScanRange;
use zcash_client_backend::proto::compact_formats::CompactBlock;
use zcash_protocol::consensus::BlockHeight;

/// Schema this build writes; an older file is upgraded in place, a newer one
/// is refused (docs/architecture.md Data model §7).
pub const SCHEMA_VERSION: u32 = 1;

/// Where a cached block came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The local `zakurad` (Case A).
    Node,
    /// The archival lightwalletd over Tor (Case B).
    TorLwd,
}

impl Source {
    /// The `source` column value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Source::Node => "node",
            Source::TorLwd => "tor-lwd",
        }
    }
}

/// Why the cache could not be opened or served a request.
#[derive(Debug, thiserror::Error)]
pub enum CacheError {
    #[error("block cache {path}: {source}", path = .path.display())]
    Sqlite {
        path: PathBuf,
        #[source]
        source: rusqlite::Error,
    },
    #[error("block cache {path}: cannot set permissions: {source}", path = .path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("block cache {path}: cached block {height} does not decode: {source}", path = .path.display())]
    Decode {
        path: PathBuf,
        height: u32,
        #[source]
        source: prost::DecodeError,
    },
    #[error(
        "block cache {path} belongs to {found}, not {expected}; delete it (it is only a cache)",
        path = .path.display()
    )]
    NetworkMismatch {
        path: PathBuf,
        expected: String,
        found: String,
    },
    #[error(
        "block cache {path} has schema version {found}, newer than this daemon's {}; delete it or upgrade",
        SCHEMA_VERSION, path = .path.display()
    )]
    SchemaTooNew { path: PathBuf, found: u32 },
    /// `BlockCache::read` found a hole where contiguous blocks were required.
    #[error(
        "block cache is missing block {missing} inside the requested range starting at {start}"
    )]
    Gap { start: u32, missing: u32 },
    #[error("block cache {path}: cached block {height} has a {len}-byte hash, expected 32", path = .path.display())]
    CorruptHash {
        path: PathBuf,
        height: u32,
        len: usize,
    },
}

/// Read-only connections per file-backed cache: scans of several keys and
/// the scheduler's hash checks read at once.
const READERS: usize = 4;

/// The open cache. Every method takes `&self`. Writes (inserts, eviction)
/// go through one connection behind a mutex; reads go through a small pool
/// of read-only connections, so with the file in WAL mode they neither wait
/// for a write nor for each other, and blocks are decoded after the
/// connection is released. An in-memory cache (tests) has no file to share
/// and reads through the writer.
pub struct BlockDb {
    path: PathBuf,
    pool: DbPool,
}

enum DbPool {
    Memory(Mutex<Connection>),
    File {
        writer: Mutex<Connection>,
        readers: Vec<Mutex<Option<Connection>>>,
        next_reader: AtomicUsize,
    },
}

impl fmt::Debug for BlockDb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlockDb").field("path", &self.path).finish()
    }
}

type ContiguousRawBlocks = (Vec<(u32, Vec<u8>)>, Option<u32>);

impl BlockDb {
    /// Open or create the cache at `path` for `network` (the `Network`
    /// name: `mainnet`, `testnet`, `regtest`). WAL journal, `0600`.
    pub fn open(path: &Path, network: &str) -> Result<Self, CacheError> {
        let conn = Connection::open(path).map_err(|source| CacheError::Sqlite {
            path: path.to_path_buf(),
            source,
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(
                |source| CacheError::Io {
                    path: path.to_path_buf(),
                    source,
                },
            )?;
        }
        let db = Self {
            path: path.to_path_buf(),
            pool: DbPool::File {
                writer: Mutex::new(conn),
                readers: (0..READERS).map(|_| Mutex::new(None)).collect(),
                next_reader: AtomicUsize::new(0),
            },
        };
        db.init(network)?;
        Ok(db)
    }

    /// An in-memory cache, for tests.
    pub fn in_memory(network: &str) -> Result<Self, CacheError> {
        let path = PathBuf::from(":memory:");
        let conn = Connection::open_in_memory().map_err(|source| CacheError::Sqlite {
            path: path.clone(),
            source,
        })?;
        let db = Self {
            path,
            pool: DbPool::Memory(Mutex::new(conn)),
        };
        db.init(network)?;
        Ok(db)
    }

    fn init(&self, network: &str) -> Result<(), CacheError> {
        let conn = self.lock();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;",
        )
        .map_err(|e| self.sqlite(e))?;
        let version: u32 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(|e| self.sqlite(e))?;
        if version > SCHEMA_VERSION {
            return Err(CacheError::SchemaTooNew {
                path: self.path.clone(),
                found: version,
            });
        }
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS compact_blocks (
                 height     INTEGER NOT NULL PRIMARY KEY,
                 hash       BLOB NOT NULL,
                 prev_hash  BLOB NOT NULL,
                 source     TEXT NOT NULL CHECK (source IN ('node', 'tor-lwd')),
                 data       BLOB NOT NULL,
                 fetched_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS cache_meta (
                 key   TEXT NOT NULL PRIMARY KEY,
                 value TEXT NOT NULL
             );",
        )
        .map_err(|e| self.sqlite(e))?;
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)
            .map_err(|e| self.sqlite(e))?;
        conn.execute(
            "INSERT OR IGNORE INTO cache_meta (key, value) VALUES ('network', ?1)",
            params![network],
        )
        .map_err(|e| self.sqlite(e))?;
        let found_network: String = conn
            .query_row(
                "SELECT value FROM cache_meta WHERE key = 'network'",
                [],
                |r| r.get(0),
            )
            .map_err(|e| self.sqlite(e))?;
        if found_network != network {
            return Err(CacheError::NetworkMismatch {
                path: self.path.clone(),
                expected: network.to_string(),
                found: found_network,
            });
        }
        Ok(())
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        let mutex = match &self.pool {
            DbPool::Memory(m) | DbPool::File { writer: m, .. } => m,
        };
        mutex.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Run a read-only query against a pooled read-only connection (or the
    /// writer connection for an in-memory DB).
    fn with_reader<T>(
        &self,
        f: impl FnOnce(&Connection) -> Result<T, CacheError>,
    ) -> Result<T, CacheError> {
        match &self.pool {
            DbPool::Memory(_) => {
                let conn = self.lock();
                f(&conn)
            }
            DbPool::File {
                readers,
                next_reader,
                ..
            } => {
                let start = next_reader.fetch_add(1, Ordering::Relaxed);
                let n = readers.len();
                let mut slot = (0..n)
                    .find_map(|i| readers[(start + i) % n].try_lock().ok())
                    .unwrap_or_else(|| {
                        readers[start % n].lock().unwrap_or_else(|e| e.into_inner())
                    });
                let conn = match slot.as_ref() {
                    Some(c) => c,
                    None => {
                        use rusqlite::OpenFlags;
                        let opened = Connection::open_with_flags(
                            &self.path,
                            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                        )
                        .and_then(|c| {
                            c.busy_timeout(std::time::Duration::from_secs(5))?;
                            Ok(c)
                        })
                        .map_err(|e| self.sqlite(e))?;
                        slot.insert(opened)
                    }
                };
                f(conn)
            }
        }
    }

    fn sqlite(&self, source: rusqlite::Error) -> CacheError {
        CacheError::Sqlite {
            path: self.path.clone(),
            source,
        }
    }

    /// Insert (or replace) blocks tagged with where they came from. The
    /// `BlockCache::insert` trait method is this with [`Source::Node`].
    pub fn insert_from(&self, source: Source, blocks: &[CompactBlock]) -> Result<(), CacheError> {
        if blocks.is_empty() {
            return Ok(());
        }
        let now = unix_now();
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(|e| self.sqlite(e))?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR REPLACE INTO compact_blocks
                         (height, hash, prev_hash, source, data, fetched_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )
                .map_err(|e| self.sqlite(e))?;
            for block in blocks {
                stmt.execute(params![
                    block.height,
                    block.hash,
                    block.prev_hash,
                    source.as_str(),
                    block.encode_to_vec(),
                    now,
                ])
                .map_err(|e| self.sqlite(e))?;
            }
        }
        tx.commit().map_err(|e| self.sqlite(e))
    }

    /// The cached hash at `height` (internal byte order), for the per-tick
    /// reorg check against `getblockhash` (docs/architecture.md Sync §4.3).
    pub fn hash_at(&self, height: BlockHeight) -> Result<Option<[u8; 32]>, CacheError> {
        let hash: Option<Vec<u8>> = self.with_reader(|conn| {
            conn.query_row(
                "SELECT hash FROM compact_blocks WHERE height = ?1",
                params![u32::from(height)],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| self.sqlite(e))
        })?;
        match hash {
            None => Ok(None),
            Some(h) => {
                let len = h.len();
                <[u8; 32]>::try_from(h.as_slice())
                    .map(Some)
                    .map_err(|_| CacheError::CorruptHash {
                        path: self.path.clone(),
                        height: u32::from(height),
                        len,
                    })
            }
        }
    }

    /// Lowest and highest cached heights, `None` when empty.
    pub fn bounds(&self) -> Result<Option<(BlockHeight, BlockHeight)>, CacheError> {
        let (lo, hi): (Option<u32>, Option<u32>) = self.with_reader(|conn| {
            conn.query_row(
                "SELECT MIN(height), MAX(height) FROM compact_blocks",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| self.sqlite(e))
        })?;
        Ok(lo
            .zip(hi)
            .map(|(lo, hi)| (BlockHeight::from_u32(lo), BlockHeight::from_u32(hi))))
    }

    /// Number of cached blocks.
    pub fn len(&self) -> Result<u64, CacheError> {
        self.with_reader(|conn| {
            conn.query_row("SELECT COUNT(*) FROM compact_blocks", [], |r| r.get(0))
                .map_err(|e| self.sqlite(e))
        })
    }

    pub fn is_empty(&self) -> Result<bool, CacheError> {
        Ok(self.len()? == 0)
    }

    /// Delete every block below `height` (eviction behind the slowest key,
    /// docs/architecture.md Sync §2.2). Returns how many rows went.
    pub fn evict_below(&self, height: BlockHeight) -> Result<usize, CacheError> {
        let conn = self.lock();
        conn.execute(
            "DELETE FROM compact_blocks WHERE height < ?1",
            params![u32::from(height)],
        )
        .map_err(|e| self.sqlite(e))
    }

    /// Delete blocks from `source` below `height`: how Tor-fetched ranges are
    /// dropped once the key that needed them has scanned them.
    pub fn evict_source_below(
        &self,
        source: Source,
        height: BlockHeight,
    ) -> Result<usize, CacheError> {
        let conn = self.lock();
        conn.execute(
            "DELETE FROM compact_blocks WHERE source = ?1 AND height < ?2",
            params![source.as_str(), u32::from(height)],
        )
        .map_err(|e| self.sqlite(e))
    }

    /// Bytes the cached blocks occupy as SQLite accounts them (pages in use
    /// × page size), for the `cache.max_mb` bound. Pages freed by an
    /// eviction are not counted: SQLite keeps them in the file and fills
    /// them again before the file grows, so counting them would leave the
    /// cache over its bound for good once it had been over it once.
    pub fn size_bytes(&self) -> Result<u64, CacheError> {
        self.with_reader(|conn| {
            let pragma = |name: &str| -> Result<u64, CacheError> {
                conn.query_row(&format!("PRAGMA {name}"), [], |r| r.get(0))
                    .map_err(|e| self.sqlite(e))
            };
            let in_use = pragma("page_count")?.saturating_sub(pragma("freelist_count")?);
            Ok(in_use * pragma("page_size")?)
        })
    }

    /// `PRAGMA wal_checkpoint(TRUNCATE)`, run on daemon stop (docs/architecture.md Sync §8).
    pub fn checkpoint(&self) -> Result<(), CacheError> {
        let conn = self.lock();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(|e| self.sqlite(e))
    }

    /// Raw `(height, encoded_block)` rows in `[from, from + limit)` order,
    /// stopping at the first missing height and returning the next height seen
    /// after the gap (if any) from the same read transaction.
    fn contiguous_raw_from(
        &self,
        from: Option<BlockHeight>,
        limit: Option<usize>,
    ) -> Result<ContiguousRawBlocks, CacheError> {
        self.with_reader(|conn| {
            let start = match from {
                Some(h) => Some(u32::from(h)),
                None => conn
                    .query_row("SELECT MIN(height) FROM compact_blocks", [], |r| r.get(0))
                    .map_err(|e| self.sqlite(e))?,
            };
            let Some(start) = start else {
                return Ok((Vec::new(), None));
            };
            let limit = limit.map_or(i64::MAX, |l| i64::try_from(l).unwrap_or(i64::MAX));
            let mut stmt = conn
                .prepare_cached(
                    "SELECT height, data FROM compact_blocks WHERE height >= ?1 ORDER BY height LIMIT ?2",
                )
                .map_err(|e| self.sqlite(e))?;
            let mut rows = Vec::new();
            let mut expected = start;
            let mut next_after_gap = None;
            for row in stmt
                .query_map(params![start, limit], |r| {
                    Ok((r.get::<_, u32>(0)?, r.get::<_, Vec<u8>>(1)?))
                })
                .map_err(|e| self.sqlite(e))?
            {
                let (height, data) = row.map_err(|e| self.sqlite(e))?;
                if height != expected {
                    next_after_gap = Some(height);
                    break;
                }
                rows.push((height, data));
                expected = height.wrapping_add(1);
            }
            Ok((rows, next_after_gap))
        })
    }

    fn decode_rows(&self, rows: Vec<(u32, Vec<u8>)>) -> Result<Vec<CompactBlock>, CacheError> {
        rows.into_iter()
            .map(|(height, data)| {
                CompactBlock::decode(&data[..]).map_err(|source| CacheError::Decode {
                    path: self.path.clone(),
                    height,
                    source,
                })
            })
            .collect()
    }

    fn contiguous_from(
        &self,
        from_height: Option<BlockHeight>,
        limit: Option<usize>,
    ) -> Result<Vec<CompactBlock>, CacheError> {
        let (rows, _) = self.contiguous_raw_from(from_height, limit)?;
        self.decode_rows(rows)
    }
}

impl BlockSource for BlockDb {
    type Error = CacheError;

    fn with_blocks<F, WalletErrT>(
        &self,
        from_height: Option<BlockHeight>,
        limit: Option<usize>,
        mut with_block: F,
    ) -> Result<(), ChainScanError<WalletErrT, Self::Error>>
    where
        F: FnMut(CompactBlock) -> Result<(), ChainScanError<WalletErrT, Self::Error>>,
    {
        let blocks = self
            .contiguous_from(from_height, limit)
            .map_err(ChainScanError::BlockSource)?;
        for block in blocks {
            with_block(block)?;
        }
        Ok(())
    }
}

#[async_trait]
impl BlockCache for BlockDb {
    fn get_tip_height(&self, range: Option<&ScanRange>) -> Result<Option<BlockHeight>, CacheError> {
        let (lo, hi) = range.map_or((0, i64::MAX), |range| {
            let Range { start, end } = range.block_range();
            (i64::from(u32::from(*start)), i64::from(u32::from(*end)))
        });
        let max: Option<u32> = self.with_reader(|conn| {
            conn.query_row(
                "SELECT MAX(height) FROM compact_blocks WHERE height >= ?1 AND height < ?2",
                params![lo, hi],
                |r| r.get(0),
            )
            .map_err(|e| self.sqlite(e))
        })?;
        Ok(max.map(BlockHeight::from_u32))
    }

    /// Contiguous blocks from `range.start`; a short read is allowed, a hole
    /// after the first block is an error as the trait requires.
    async fn read(&self, range: &ScanRange) -> Result<Vec<CompactBlock>, CacheError> {
        let Range { start, end } = range.block_range().clone();
        if end <= start {
            return Ok(Vec::new());
        }
        let wanted = usize::try_from(u32::from(end) - u32::from(start)).unwrap_or(usize::MAX);
        let (rows, next_after_gap) = self.contiguous_raw_from(Some(start), Some(wanted))?;
        if !rows.is_empty()
            && rows.len() < wanted
            && next_after_gap.is_some_and(|h| h < u32::from(end))
        {
            return Err(CacheError::Gap {
                start: u32::from(start),
                missing: u32::from(start) + rows.len() as u32,
            });
        }
        self.decode_rows(rows)
    }

    async fn insert(&self, compact_blocks: Vec<CompactBlock>) -> Result<(), CacheError> {
        self.insert_from(Source::Node, &compact_blocks)
    }

    async fn delete(&self, range: ScanRange) -> Result<(), CacheError> {
        let Range { start, end } = range.block_range().clone();
        let conn = self.lock();
        conn.execute(
            "DELETE FROM compact_blocks WHERE height >= ?1 AND height < ?2",
            params![u32::from(start), u32::from(end)],
        )
        .map_err(|e| self.sqlite(e))?;
        Ok(())
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcash_client_backend::data_api::scanning::ScanPriority;

    fn block(height: u32) -> CompactBlock {
        CompactBlock {
            height: u64::from(height),
            hash: vec![height as u8; 32],
            prev_hash: vec![height.wrapping_sub(1) as u8; 32],
            time: 1,
            ..Default::default()
        }
    }

    fn range(start: u32, end: u32) -> ScanRange {
        ScanRange::from_parts(
            BlockHeight::from_u32(start)..BlockHeight::from_u32(end),
            ScanPriority::Historic,
        )
    }

    /// A file-backed cache reads through its read-only pool: every read
    /// sees the writes committed before it, from any thread, and reads run
    /// while another reader is held.
    #[test]
    fn file_backed_reads_see_committed_writes() {
        let dir = tempfile::tempdir().unwrap();
        let db = BlockDb::open(&dir.path().join("blocks.sqlite"), "regtest").unwrap();
        assert!(matches!(&db.pool, DbPool::File { readers, .. } if readers.len() == READERS));
        db.insert_from(Source::Node, &(1..=5).map(block).collect::<Vec<_>>())
            .unwrap();
        let bounds = db.with_reader(|_| db.bounds()).unwrap();
        assert_eq!(
            bounds,
            Some((BlockHeight::from_u32(1), BlockHeight::from_u32(5)))
        );
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    let blocks = db
                        .contiguous_from(Some(BlockHeight::from_u32(2)), None)
                        .unwrap();
                    assert_eq!(blocks.len(), 4);
                });
            }
        });
        db.insert_from(Source::Node, &[block(6)]).unwrap();
        assert_eq!(db.hash_at(BlockHeight::from_u32(6)).unwrap(), Some([6; 32]));
        db.evict_below(BlockHeight::from_u32(3)).unwrap();
        assert_eq!(db.len().unwrap(), 4);
    }

    #[tokio::test]
    async fn insert_read_tip_delete_and_truncate() {
        let db = BlockDb::in_memory("regtest").unwrap();
        assert!(db.is_empty().unwrap());
        assert_eq!(db.get_tip_height(None).unwrap(), None);
        assert!(db.read(&range(1, 5)).await.unwrap().is_empty());

        db.insert((1..=10).map(block).collect()).await.unwrap();
        assert_eq!(db.len().unwrap(), 10);
        assert_eq!(
            db.get_tip_height(None).unwrap(),
            Some(BlockHeight::from_u32(10))
        );
        assert_eq!(
            db.get_tip_height(Some(&range(3, 7))).unwrap(),
            Some(BlockHeight::from_u32(6))
        );
        assert_eq!(
            db.bounds().unwrap(),
            Some((BlockHeight::from_u32(1), BlockHeight::from_u32(10)))
        );
        assert_eq!(db.hash_at(BlockHeight::from_u32(4)).unwrap(), Some([4; 32]));
        assert_eq!(db.hash_at(BlockHeight::from_u32(40)).unwrap(), None);

        let read = db.read(&range(3, 6)).await.unwrap();
        assert_eq!(
            read.iter().map(|b| b.height).collect::<Vec<_>>(),
            vec![3, 4, 5]
        );
        // Short read past the tip is fine.
        let read = db.read(&range(8, 20)).await.unwrap();
        assert_eq!(read.len(), 3);

        // A hole inside the range is an error.
        db.delete(range(5, 6)).await.unwrap();
        let err = db.read(&range(3, 8)).await.unwrap_err();
        assert!(
            matches!(
                err,
                CacheError::Gap {
                    start: 3,
                    missing: 5
                }
            ),
            "{err}"
        );
        // But reading up to the hole is a short read, not an error.
        assert_eq!(db.read(&range(3, 5)).await.unwrap().len(), 2);

        db.truncate(BlockHeight::from_u32(7)).await.unwrap();
        assert_eq!(
            db.get_tip_height(None).unwrap(),
            Some(BlockHeight::from_u32(7))
        );
        assert_eq!(db.evict_below(BlockHeight::from_u32(3)).unwrap(), 2);
        assert_eq!(
            db.bounds().unwrap(),
            Some((BlockHeight::from_u32(3), BlockHeight::from_u32(7)))
        );
    }

    #[test]
    fn block_source_iterates_contiguously_and_honours_limit() {
        let db = BlockDb::in_memory("regtest").unwrap();
        db.insert_from(Source::Node, &[block(1), block(2), block(3), block(5)])
            .unwrap();
        let mut seen = Vec::new();
        db.with_blocks::<_, ()>(None, None, |b| {
            seen.push(b.height);
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, vec![1, 2, 3], "stops at the hole");
        let mut seen = Vec::new();
        db.with_blocks::<_, ()>(Some(BlockHeight::from_u32(2)), Some(1), |b| {
            seen.push(b.height);
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, vec![2]);
    }

    #[test]
    fn sources_are_tagged_and_evicted_separately() {
        let db = BlockDb::in_memory("regtest").unwrap();
        db.insert_from(Source::TorLwd, &[block(1), block(2)])
            .unwrap();
        db.insert_from(Source::Node, &[block(3), block(4)]).unwrap();
        assert_eq!(
            db.evict_source_below(Source::TorLwd, BlockHeight::from_u32(10))
                .unwrap(),
            2
        );
        assert_eq!(db.len().unwrap(), 2);
        // Re-inserting a height replaces the row.
        db.insert_from(Source::Node, &[block(3)]).unwrap();
        assert_eq!(db.len().unwrap(), 2);
    }

    /// The `cache.max_mb` check must see an eviction, or a cache that was
    /// over its bound once would be emptied on every tick after it.
    #[test]
    fn the_size_shrinks_when_blocks_are_evicted() {
        let dir = tempfile::tempdir().unwrap();
        let db = BlockDb::open(&dir.path().join("blocks.sqlite"), "regtest").unwrap();
        let empty = db.size_bytes().unwrap();
        let blocks: Vec<CompactBlock> = (1..=4000).map(block).collect();
        db.insert_from(Source::Node, &blocks).unwrap();
        let full = db.size_bytes().unwrap();
        assert!(full > empty * 4, "{empty} -> {full}");

        assert_eq!(db.evict_below(BlockHeight::from_u32(4001)).unwrap(), 4000);
        let evicted = db.size_bytes().unwrap();
        assert!(evicted < full / 4, "{full} -> {evicted}");
        // The freed pages are used again before the file grows.
        db.insert_from(Source::Node, &blocks).unwrap();
        assert!(db.size_bytes().unwrap() <= full);
    }

    #[test]
    fn file_is_private_and_network_bound() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("blocks.sqlite");
        {
            let db = BlockDb::open(&path, "regtest").unwrap();
            db.insert_from(Source::Node, &[block(1)]).unwrap();
            db.checkpoint().unwrap();
            assert!(db.size_bytes().unwrap() > 0);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{mode:o}");
        }
        // Reopening keeps the data; the wrong network is refused.
        let db = BlockDb::open(&path, "regtest").unwrap();
        assert_eq!(db.len().unwrap(), 1);
        drop(db);
        let err = BlockDb::open(&path, "mainnet").unwrap_err();
        assert!(matches!(err, CacheError::NetworkMismatch { .. }), "{err}");
        // A newer schema is refused too.
        {
            let conn = Connection::open(&path).unwrap();
            conn.pragma_update(None, "user_version", 99).unwrap();
        }
        let err = BlockDb::open(&path, "regtest").unwrap_err();
        assert!(
            matches!(err, CacheError::SchemaTooNew { found: 99, .. }),
            "{err}"
        );
    }
}
