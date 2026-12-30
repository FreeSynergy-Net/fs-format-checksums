//! Pattern: Parser (strict) – the text of `SHA256SUMS.txt` back into a [`Sums`].
//!
//! # Guarantees
//! 1. Only the text the writer writes is read: every line is `<64 lowercase hex><two spaces><name>\n`, the last one included; no
//!    binary marker (`*`), no escaped name (`\`), no blank line, no carriage return.
//! 2. The names follow the one rule of [`SafeName`] (so no path separator), are sorted bytewise, are not given twice, do not differ
//!    from another name only in ASCII case (one file on Windows and macOS) and are listed.
//! 3. The text is at most [`MAX_TEXT`] bytes and holds 1 to [`MAX_ENTRIES`] lines; so `Sums::parse(sums.to_text())` is `sums`.

use std::collections::BTreeSet;
use std::fmt;

use crate::digest::{DIGEST_LEN, from_hex};
use crate::name::{SafeName, SafeNameProblem};
use crate::sums::{Entry, MAX_ENTRIES, Sums};

/// The longest text the reader takes, in bytes (the longest line times [`MAX_ENTRIES`]).
pub const MAX_TEXT: usize = MAX_ENTRIES * (DIGEST_LEN * 2 + 2 + crate::NAME_MAX + 1);

/// What is wrong with the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseReason {
    /// The text is empty.
    Empty,
    /// The text is longer than [`MAX_TEXT`] bytes.
    TooLong,
    /// More than [`MAX_ENTRIES`] lines.
    TooMany,
    /// The last line does not end with a line feed.
    MissingNewline,
    /// The line is not `<digest><two spaces><name>`.
    Shape,
    /// The digest is not 64 lowercase hex digits.
    Digest,
    /// The name breaks the rule of [`SafeName`].
    Name(SafeNameProblem),
    /// The name sorts before the name of the line above.
    Unsorted,
    /// The name is the name of the line above.
    Duplicate,
    /// The name differs from the name of an earlier line only in ASCII case.
    CaseCollision,
    /// The name is never listed (the list itself or a detached signature).
    NotListed,
}

/// The line (counted from 1; 0 = the text as a whole) and what is wrong with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseProblem {
    /// The line, counted from 1; 0 for the text as a whole.
    pub line: usize,
    /// What is wrong.
    pub reason: ParseReason,
}

impl fmt::Display for ParseProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SHA256SUMS line {}: {:?}", self.line, self.reason)
    }
}

impl std::error::Error for ParseProblem {}

fn entry(line: &str) -> Result<Entry, ParseReason> {
    let (hex, name) = line
        .split_at_checked(DIGEST_LEN * 2)
        .ok_or(ParseReason::Shape)?;
    let name = name.strip_prefix("  ").ok_or(ParseReason::Shape)?;
    let digest = from_hex(hex).ok_or(ParseReason::Digest)?;
    let name = SafeName::parse(name).map_err(ParseReason::Name)?;
    if !name.is_listed() {
        return Err(ParseReason::NotListed);
    }
    Ok(Entry { name, digest })
}

impl Sums {
    /// Reads the text of `SHA256SUMS.txt` (see the guarantees of the module).
    ///
    /// # Errors
    /// The first line that breaks a rule, with the reason.
    pub fn parse(text: &str) -> Result<Self, ParseProblem> {
        let whole = |reason| ParseProblem { line: 0, reason };
        if text.is_empty() {
            return Err(whole(ParseReason::Empty));
        }
        if text.len() > MAX_TEXT {
            return Err(whole(ParseReason::TooLong));
        }
        let body = text
            .strip_suffix('\n')
            .ok_or(whole(ParseReason::MissingNewline))?;
        let mut entries: Vec<Entry> = Vec::new();
        let mut folded = BTreeSet::new();
        for (index, line) in body.split('\n').enumerate() {
            let at = |reason| ParseProblem {
                line: index + 1,
                reason,
            };
            if entries.len() == MAX_ENTRIES {
                return Err(at(ParseReason::TooMany));
            }
            let entry = entry(line).map_err(at)?;
            if let Some(above) = entries.last() {
                match above.name.cmp(&entry.name) {
                    std::cmp::Ordering::Less => {}
                    std::cmp::Ordering::Equal => return Err(at(ParseReason::Duplicate)),
                    std::cmp::Ordering::Greater => return Err(at(ParseReason::Unsorted)),
                }
            }
            if !folded.insert(entry.name.folded()) {
                return Err(at(ParseReason::CaseCollision));
            }
            entries.push(entry);
        }
        // The lines are checked one by one above, so `new` keeps the order and refuses nothing more.
        Self::new(entries).map_err(|_| whole(ParseReason::Empty))
    }
}
