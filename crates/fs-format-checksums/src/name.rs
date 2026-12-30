//! Pattern: Value Object – the one rule of a file name that may stand in a checksum list.
//!
//! # Guarantees
//! 1. A [`SafeName`] holds 1 to [`NAME_MAX`] bytes, each of them `A-Z`, `a-z`, `0-9`, `.`, `_` or `-`: no space, no line break, no slash,
//!    no backslash, no non-ASCII byte (the characters a release host keeps unchanged, so the list never names a renamed file).
//! 2. It does not start with `-` (it would read as an option) or `.` (a hidden file, `.` and `..`).
//! 3. The order of names is bytewise (`Ord` of the text), the order of `LC_ALL=C sort`: upper case before lower case.
//! 4. [`SUMS_FILE_NAME`] and every name ending in [`SIGNATURE_SUFFIX`] are never listed ([`SafeName::is_listed`]), both compared
//!    without regard to ASCII case (a file system that ignores case sees `sha256sums.TXT` as the list): the list does not name itself,
//!    and the detached signatures sign the list. Which signatures a folder holds is named by the caller ([`crate::Signatures`]).
//! 5. Two names that differ only in ASCII case have the same [`SafeName::folded`] form: they are the same file on Windows and macOS.

use std::fmt;

/// The longest name, in bytes (the file name limit of the common file systems).
pub const NAME_MAX: usize = 255;
/// The name of the checksum list itself.
pub const SUMS_FILE_NAME: &str = "SHA256SUMS.txt";
/// The suffix of a detached signature; such files sign the list and are not in it.
pub const SIGNATURE_SUFFIX: &str = ".asc";

/// Why a text is no safe file name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafeNameProblem {
    /// The name is empty.
    Empty,
    /// The name is longer than [`NAME_MAX`] bytes.
    TooLong,
    /// The byte at this position is not one of `A-Z a-z 0-9 . _ -`.
    Character {
        /// The position of the first such byte.
        at: usize,
    },
    /// The name starts with `-`.
    LeadingDash,
    /// The name starts with `.`.
    LeadingDot,
}

impl fmt::Display for SafeNameProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("the file name is empty"),
            Self::TooLong => write!(f, "the file name is longer than {NAME_MAX} bytes"),
            Self::Character { at } => write!(
                f,
                "the file name holds a byte other than A-Z a-z 0-9 . _ - at {at}"
            ),
            Self::LeadingDash => f.write_str("the file name starts with a dash"),
            Self::LeadingDot => f.write_str("the file name starts with a dot"),
        }
    }
}

impl std::error::Error for SafeNameProblem {}

/// A checked file name of a release folder (see the guarantees of the module).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SafeName(String);

fn allowed(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

impl SafeName {
    /// Checks `text` against the one rule.
    ///
    /// # Errors
    /// The first rule the text breaks.
    pub fn parse(text: &str) -> Result<Self, SafeNameProblem> {
        let bytes = text.as_bytes();
        let Some(first) = bytes.first() else {
            return Err(SafeNameProblem::Empty);
        };
        if bytes.len() > NAME_MAX {
            return Err(SafeNameProblem::TooLong);
        }
        if let Some(at) = bytes.iter().position(|byte| !allowed(*byte)) {
            return Err(SafeNameProblem::Character { at });
        }
        match first {
            b'-' => Err(SafeNameProblem::LeadingDash),
            b'.' => Err(SafeNameProblem::LeadingDot),
            _ => Ok(Self(text.to_owned())),
        }
    }

    /// The name as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether a file of this name may stand in the list: not the list itself and no detached signature, without regard to ASCII case.
    #[must_use]
    pub fn is_listed(&self) -> bool {
        let bytes = self.0.as_bytes();
        let suffix = SIGNATURE_SUFFIX.as_bytes();
        let signature = bytes.len() >= suffix.len()
            && bytes[bytes.len() - suffix.len()..].eq_ignore_ascii_case(suffix);
        !self.0.eq_ignore_ascii_case(SUMS_FILE_NAME) && !signature
    }

    /// Whether this is exactly the name of the list itself, [`SUMS_FILE_NAME`].
    #[must_use]
    pub fn is_sums_file(&self) -> bool {
        self.0 == SUMS_FILE_NAME
    }

    /// The name in ASCII lower case: two names with the same folded form collide on a file system that ignores case.
    #[must_use]
    pub fn folded(&self) -> String {
        self.0.to_ascii_lowercase()
    }
}

impl fmt::Display for SafeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
