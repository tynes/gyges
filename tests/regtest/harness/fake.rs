//! Shared setup for the scenarios that run against the in-process fake
//! `zakurad` (`gyges_chain::testing::FakeNode`).

use std::path::PathBuf;

use gyges_chain::testing::{FakeNode, regtest_params};

use crate::{Fixture, PASSPHRASE, transparent_receivers, wait_spendable};

/// The fake node on a runtime whose worker threads keep serving while the
/// test thread drives the binaries.
#[derive(Debug)]
pub struct FakeNodeHandle {
    rt: tokio::runtime::Runtime,
    pub node: FakeNode,
}

impl FakeNodeHandle {
    /// A fake node with `blocks` blocks mined.
    pub fn start(blocks: u32) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let node = rt.block_on(FakeNode::start(regtest_params()));
        node.mine(blocks);
        Self { rt, node }
    }

    /// The node's JSON-RPC URL, for `--zakura-rpc`.
    pub fn url(&self) -> &str {
        self.node.url()
    }

    /// The runtime the node serves on, for starting companions on it.
    pub fn runtime(&self) -> &tokio::runtime::Runtime {
        &self.rt
    }
}

/// A fake node with `blocks` mined and a daemon following it under
/// `config`, with key `main` initialised (protected by [`PASSPHRASE`], in
/// the returned passphrase file) and synced.
pub fn synced_key(blocks: u32, config: &str) -> (FakeNodeHandle, Fixture, PathBuf) {
    let n = FakeNodeHandle::start(blocks);
    let mut fx = Fixture::new("regtest");
    fx.write_config(config);
    fx.start_daemon(&["--zakura-rpc", n.url()]).unwrap();
    let pw = fx.passphrase_file(PASSPHRASE);
    fx.gyges(&["key", "init", "--id", "main", "--json"])
        .env("GYGES_PASSPHRASE_FILE", &pw)
        .ok();
    wait_spendable(&fx, "main");
    (n, fx, pw)
}

/// Pay `zats` to one of `key`'s transparent receivers, confirm it and wait
/// until the key has scanned it.
pub fn fund_transparent(n: &FakeNodeHandle, fx: &Fixture, key: &str, zats: u64) {
    let receiver = transparent_receivers(fx, key)
        .into_iter()
        .next()
        .expect("a transparent receiver");
    n.node.mine_with_payments(&[(receiver, zats)]);
    n.node.mine(1);
    wait_spendable(fx, key);
}
