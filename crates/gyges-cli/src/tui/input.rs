//! Shared single-line text and secret input helpers for the TUI.

use std::fmt;

use zeroize::Zeroizing;

/// Append `c` to `buf` unless it is a control character or `buf` already has
/// `max_chars` Unicode scalar values. Returns `true` if `buf` changed.
pub fn push_char(buf: &mut String, c: char, max_chars: usize) -> bool {
    if c.is_control() || buf.chars().count() >= max_chars {
        return false;
    }
    buf.push(c);
    true
}

/// Append single-line pasted text (dropping control characters such as `\r` and
/// `\n`) up to `max_chars` Unicode scalar values. Returns `true` if `buf`
/// changed.
pub fn paste_single_line(buf: &mut String, text: &str, max_chars: usize) -> bool {
    let remaining = max_chars.saturating_sub(buf.chars().count());
    let mut changed = false;
    for c in text.chars().filter(|c| !c.is_control()).take(remaining) {
        buf.push(c);
        changed = true;
    }
    changed
}

/// A passphrase: zeroized on drop, never printed.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn into_zeroizing(self) -> Zeroizing<String> {
        self.0
    }

    pub fn push(&mut self, c: char) {
        if !c.is_control() {
            self.0.push(c);
        }
    }

    pub fn pop(&mut self) {
        self.0.pop();
    }

    pub fn paste(&mut self, text: &str) {
        for c in text.trim_end_matches(['\n', '\r']).chars() {
            if !c.is_control() {
                self.0.push(c);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.0.chars().count()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(…)")
    }
}

impl From<&str> for Secret {
    fn from(s: &str) -> Self {
        Secret(Zeroizing::new(s.to_string()))
    }
}
