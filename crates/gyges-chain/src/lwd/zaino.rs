//! gRPC status mapping and zaino 0.10.2 error-message classification.

use std::error::Error as _;

use tonic::transport::Uri;
use tonic::{Code, Status};
use zcash_protocol::consensus::BlockHeight;

use crate::ChainError;

/// Whether the endpoint host is a Tor onion service (`.onion`).
pub(super) fn is_onion(endpoint: &Uri) -> bool {
    endpoint
        .host()
        .is_some_and(|h| h.to_ascii_lowercase().ends_with(".onion"))
}

/// Map a gRPC status onto [`ChainError`]: transport-level failures are
/// [`ChainError::Unreachable`], which reports the connection dead.
pub(super) fn status_error(endpoint: &Uri, method: &str, status: Status) -> ChainError {
    match status.code() {
        Code::Unavailable | Code::DeadlineExceeded | Code::Cancelled | Code::Aborted => {
            ChainError::Unreachable(format!(
                "{method} at {endpoint}: {} ({:?})",
                status.message(),
                status.code()
            ))
        }
        Code::Unknown if status.source().is_some() => ChainError::Unreachable(format!(
            "{method} at {endpoint}: {}",
            status
                .source()
                .map_or_else(|| status.message().to_string(), ToString::to_string)
        )),
        code => ChainError::Rpc(format!(
            "{method} at {endpoint}: {} ({code:?})",
            status.message()
        )),
    }
}

/// [`status_error`], except that NotFound, InvalidArgument and OutOfRange mean
/// the endpoint has no block at `height`.
pub(super) fn block_error(
    endpoint: &Uri,
    method: &str,
    height: BlockHeight,
    status: Status,
) -> ChainError {
    match status.code() {
        Code::NotFound | Code::InvalidArgument | Code::OutOfRange => {
            ChainError::BlockUnavailable { height }
        }
        _ => status_error(endpoint, method, status),
    }
}

/// Whether a zaino `Internal` answer to `GetTransaction` is the node's
/// "no such transaction" (docs/decisions.md §2.5, deviation 1).
pub(super) fn zaino_tx_not_found(message: &str) -> bool {
    message
        .split_once("LegacyRpcError { code: ")
        .and_then(|(_, rest)| rest.split_once(','))
        .is_some_and(|(code, rest)| {
            code.trim() == "-5" && rest.contains("No such mempool or main chain transaction")
        })
}

/// The node's own text when a zaino `Internal` answer to `SendTransaction`
/// is the node refusing the transaction (docs/decisions.md §2.5, deviation 2);
/// `None` when zaino could not reach or authenticate to the node.
pub(super) fn zaino_rejection(message: &str) -> Option<&str> {
    if let Some((_, text)) = message.split_once("validator rejected the query: ") {
        return Some(text);
    }
    let (_, text) = message.split_once("validator unreachable: ")?;
    const TRANSPORT: [&str; 6] = [
        "http error: ",
        "json error: ",
        "http status ",
        "work queue full after ",
        "null result without error",
        "response body exceeded ",
    ];
    let text = text.trim();
    let transport = TRANSPORT.iter().any(|p| text.starts_with(p))
        || matches!(text, "" | "Connection" | "Timeout" | "Auth" | "Parse")
        || text.starts_with("HttpStatus(")
        || text.starts_with("RpcError(");
    (!transport).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZAINO_UNKNOWN_TXID: &str = r#"RPC error: LegacyRpcError { code: -5, message: "No such mempool or main chain transaction" }"#;
    const ZAINO_DUPLICATE: &str = "InternalServerError: error receiving data from backing node: critical error in backing block source: validator unreachable: any transaction with the same effects will be rejected from the mempool until a chain reset: transaction was committed to the best chain";
    const ZAINO_MALFORMED: &str = "InternalServerError: error receiving data from backing node: critical error in backing block source: validator rejected the query: malformed transaction: parse error: bad tx header";
    const ZAINO_NODE_DOWN: &str = "InternalServerError: error receiving data from backing node: critical error in backing block source: validator unreachable: http error: error sending request for url (http://127.0.0.1:41232/)";

    #[test]
    fn zaino_answers_are_told_apart() {
        assert!(zaino_tx_not_found(ZAINO_UNKNOWN_TXID));
        assert!(!zaino_tx_not_found(ZAINO_NODE_DOWN));
        assert!(!zaino_tx_not_found(
            r#"RPC error: LegacyRpcError { code: -50, message: "No such mempool or main chain transaction" }"#
        ));
        assert!(!zaino_tx_not_found(
            r#"RPC error: LegacyRpcError { code: -5, message: "Invalid address" }"#
        ));

        assert_eq!(
            zaino_rejection(ZAINO_DUPLICATE),
            Some(
                "any transaction with the same effects will be rejected from the mempool until a chain reset: transaction was committed to the best chain"
            )
        );
        assert_eq!(
            zaino_rejection(ZAINO_MALFORMED),
            Some("malformed transaction: parse error: bad tx header")
        );
        assert_eq!(zaino_rejection(ZAINO_NODE_DOWN), None);
        assert_eq!(zaino_rejection(ZAINO_UNKNOWN_TXID), None);
        let wrap = |t: &str| {
            format!(
                "InternalServerError: error receiving data from backing node: critical error in backing block source: validator unreachable: {t}"
            )
        };
        for transport in [
            "http status 401",
            "http status 503",
            "json error: expected value at line 1 column 1",
            "work queue full after 5 attempts",
            "null result without error",
            "response body exceeded 1048576 bytes",
            "Connection",
            "Timeout",
            "Auth",
            "HttpStatus(502)",
            "",
        ] {
            assert_eq!(zaino_rejection(&wrap(transport)), None, "{transport:?}");
        }
    }
}
