//! Pattern: Format package – the `SHA256SUMS.txt` of a FreeSynergy release folder: the list of the SHA-256 of every file, written
//! and read the way `sha256sum` writes it and `sha256sum -c` checks it.
//!
//! - [`SafeName`]: the one rule of a file name in the list (`A-Z a-z 0-9 . _ -`, not starting with `-` or `.`, at most 255 bytes).
//! - [`Signatures`]: the detached signatures of a folder, named by the caller; only they are skipped, never a file by its suffix.
//! - [`Sums`]: the list; [`Sums::from_files`] hashes streaming and leaves out the list itself and the named detached signatures,
//!   [`Sums::to_text`] writes it sorted bytewise, [`Sums::parse`] reads it back strictly.
//! - [`verify`]: a folder against its list, naming the missing, extra and mismatched files.
//! - No two names of a list differ only in ASCII case: they would be one file on Windows and macOS.
//!
//! # Guarantees
//! 1. Pure: no clock, no network, no `unsafe`; the caller opens the files and hands readers in, so the crate reads no folder itself.
//! 2. The written text passes `sha256sum -c` unchanged: `<64 lowercase hex><two spaces><name>\n`, bytewise order (`LC_ALL=C sort`).
//! 3. What the writer writes the reader reads back to the same list; the reader refuses every other shape.
//! 4. Memory does not grow with a file: a file is read in chunks of at most [`READ_CHUNK`] bytes.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod digest;
mod name;
mod parse;
mod signatures;
mod sums;
mod verify;

pub use digest::{DIGEST_LEN, Digest, READ_CHUNK, digest_of};
pub use name::{NAME_MAX, SIGNATURE_SUFFIX, SUMS_FILE_NAME, SafeName, SafeNameProblem};
pub use parse::{MAX_TEXT, ParseProblem, ParseReason};
pub use signatures::Signatures;
pub use sums::{Entry, MAX_ENTRIES, Sums, SumsProblem};
pub use verify::{Verification, verify};
