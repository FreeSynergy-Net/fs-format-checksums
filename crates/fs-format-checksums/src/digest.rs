//! Pattern: Strategy (the one digest of the format) – SHA-256 of a reader in fixed chunks, and the lowercase hex of a digest.
//!
//! # Guarantees
//! 1. A reader is hashed in chunks of at most [`READ_CHUNK`] bytes: the memory used does not grow with the file.
//! 2. The hex form is 64 lowercase digits; the reader of the hex form takes exactly that and nothing else.

use std::io::{self, ErrorKind, Read};

use sha2::{Digest as _, Sha256};

/// The length of a SHA-256 digest, in bytes.
pub const DIGEST_LEN: usize = 32;
/// The largest chunk one read asks for while hashing.
pub const READ_CHUNK: usize = 64 * 1024;

/// A SHA-256 digest.
pub type Digest = [u8; DIGEST_LEN];

/// The SHA-256 of everything `reader` gives, read in chunks of [`READ_CHUNK`] bytes.
///
/// # Errors
/// The first read error other than an interruption.
pub fn digest_of(mut reader: impl Read) -> io::Result<Digest> {
    let mut hasher = Sha256::new();
    let mut chunk = vec![0_u8; READ_CHUNK];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => return Ok(hasher.finalize().into()),
            Ok(read) => hasher.update(&chunk[..read]),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// The 64 lowercase hex digits of `digest`.
pub(crate) fn to_hex(digest: &Digest, text: &mut String) {
    for byte in digest {
        text.push(char::from(HEX[usize::from(byte >> 4)]));
        text.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
}

fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

/// The digest of exactly 64 lowercase hex digits; `None` for any other text.
pub(crate) fn from_hex(text: &str) -> Option<Digest> {
    let bytes = text.as_bytes();
    if bytes.len() != DIGEST_LEN * 2 {
        return None;
    }
    let mut digest = [0_u8; DIGEST_LEN];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (slot, [high, low]) in digest.iter_mut().zip(pairs) {
        *slot = (nibble(*high)? << 4) | nibble(*low)?;
    }
    Some(digest)
}
