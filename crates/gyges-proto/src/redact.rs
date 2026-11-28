//! `Debug` for the messages that carry a secret.
//!
//! `proto/gyges.proto` marks passphrases, mnemonics and session tokens
//! `[debug_redact = true]`, which prost 0.14 ignores. `build.rs` reads the
//! compiled `FileDescriptorSet`, tells prost to skip `#[derive(Debug)]` on
//! every message with a marked field, and generates `gyges.v1.redact.rs` with
//! exhaustive destructuring and `[REDACTED]` in place of every secret field.

include!(concat!(env!("OUT_DIR"), "/gyges.v1.redact.rs"));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_leaves_the_secrets_out() {
        let shown = debug_with_secrets("correct horse battery staple");
        assert_eq!(shown.len(), 12);
        assert!(!REDACTED_FIELDS.is_empty());
        for text in shown {
            assert!(text.contains("[REDACTED]"), "{text}");
            // Neither as text nor as the bytes of a token.
            assert!(!text.contains("correct horse"), "{text}");
            assert!(!text.contains("99, 111, 114, 114"), "{text}");
        }
        // The other fields still print.
        let request = v1::UnlockKeyRequest {
            key_id: "main".into(),
            passphrase: "hunter2".into(),
            ..Default::default()
        };
        let text = format!("{request:?}");
        assert!(text.contains(r#"key_id: "main""#), "{text}");
        assert!(!text.contains("hunter2"), "{text}");
    }
}
