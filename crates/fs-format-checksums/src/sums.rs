//! Pattern: Value Object + Builder – the checksum list of a release folder and its writer.
//!
//! # Guarantees
//! 1. A [`Sums`] holds 1 to [`MAX_ENTRIES`] entries, sorted bytewise by name, with no name twice, no two names that differ only in
//!    ASCII case (they are one file on Windows and macOS) and no name that is not listed ([`SafeName::is_listed`]).
//! 2. Its text is one line per entry, `<64 lowercase hex><two spaces><name>\n`: the text form `sha256sum` writes and `sha256sum -c`
//!    reads, the same bytes for the same files.
//! 3. [`Sums::from_files`] hashes every file streaming ([`crate::digest_of`]) and leaves out the list itself and the NAMED detached
//!    signatures ([`Signatures`]); any other name that may not be listed (another `*.asc`) is refused, as is a name that breaks the
//!    rule: refused, never renamed, never silently left out.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{ErrorKind, Read};

use crate::digest::{Digest, digest_of, to_hex};
use crate::name::{SafeName, SafeNameProblem};
use crate::signatures::Signatures;

/// The most entries one list holds.
pub const MAX_ENTRIES: usize = 10_000;

/// One line of the list: a file name and the SHA-256 of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The checked file name.
    pub name: SafeName,
    /// The SHA-256 of the file.
    pub digest: Digest,
}

/// Why a list cannot be made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SumsProblem {
    /// No entry: an empty list proves nothing.
    Empty,
    /// More than [`MAX_ENTRIES`] entries.
    TooMany,
    /// This name is given twice.
    Duplicate(SafeName),
    /// This name is never listed (the list itself or a detached signature that is not named).
    NotListed(SafeName),
    /// This name is given as a detached signature but may stand in a list (it does not end in `.asc`).
    NotSignature(SafeName),
    /// These two names differ only in ASCII case: one file on Windows and macOS. The first sorts before the second.
    CaseCollision {
        /// The name that sorts first.
        first: SafeName,
        /// The name that sorts second.
        second: SafeName,
    },
    /// A file name breaks the rule of [`SafeName`].
    Name {
        /// The name as given.
        given: String,
        /// The rule it breaks.
        problem: SafeNameProblem,
    },
    /// A file could not be read.
    Read {
        /// The name as given.
        name: String,
        /// The kind of the read error.
        kind: ErrorKind,
    },
}

impl fmt::Display for SumsProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("the checksum list has no entry"),
            Self::TooMany => write!(f, "the checksum list has more than {MAX_ENTRIES} entries"),
            Self::Duplicate(name) => write!(f, "the name {name} is given twice"),
            Self::NotListed(name) => write!(f, "the name {name} is never listed"),
            Self::NotSignature(name) => write!(f, "the name {name} is no detached signature"),
            Self::CaseCollision { first, second } => {
                write!(f, "the names {first} and {second} differ only in case")
            }
            Self::Name { given, problem } => write!(f, "unsafe file name {given:?}: {problem}"),
            Self::Read { name, kind } => write!(f, "cannot read {name}: {kind}"),
        }
    }
}

impl std::error::Error for SumsProblem {}

/// The checksum list (see the guarantees of the module).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sums {
    entries: Vec<Entry>,
}

impl Sums {
    /// The list of `entries`, sorted bytewise by name.
    ///
    /// # Errors
    /// [`SumsProblem::Empty`], [`SumsProblem::TooMany`], [`SumsProblem::NotListed`], [`SumsProblem::Duplicate`] or
    /// [`SumsProblem::CaseCollision`].
    pub fn new(mut entries: Vec<Entry>) -> Result<Self, SumsProblem> {
        if entries.is_empty() {
            return Err(SumsProblem::Empty);
        }
        if entries.len() > MAX_ENTRIES {
            return Err(SumsProblem::TooMany);
        }
        if let Some(entry) = entries.iter().find(|entry| !entry.name.is_listed()) {
            return Err(SumsProblem::NotListed(entry.name.clone()));
        }
        entries.sort_by(|left, right| left.name.cmp(&right.name));
        if let Some(pair) = entries.windows(2).find(|pair| pair[0].name == pair[1].name) {
            return Err(SumsProblem::Duplicate(pair[0].name.clone()));
        }
        let mut folded: BTreeMap<String, &SafeName> = BTreeMap::new();
        for entry in &entries {
            if let Some(first) = folded.insert(entry.name.folded(), &entry.name) {
                return Err(SumsProblem::CaseCollision {
                    first: first.clone(),
                    second: entry.name.clone(),
                });
            }
        }
        Ok(Self { entries })
    }

    /// The list of the files of a release folder: each `(name, reader)` is hashed streaming; the list itself ([`crate::SUMS_FILE_NAME`],
    /// exactly) and the named `signatures` are left out. A byte slice is a reader, so bytes in memory work as well as an open file.
    ///
    /// # Errors
    /// [`SumsProblem::Name`] for a name that breaks the rule, [`SumsProblem::NotListed`] for a name that may not be listed and is
    /// not named (another `*.asc`), [`SumsProblem::Read`] for a file that cannot be read, and the problems of [`Sums::new`].
    pub fn from_files<N, R>(
        signatures: &Signatures,
        files: impl IntoIterator<Item = (N, R)>,
    ) -> Result<Self, SumsProblem>
    where
        N: AsRef<str>,
        R: Read,
    {
        let mut entries = Vec::new();
        for (given, reader) in files {
            let given = given.as_ref();
            let name = checked(given)?;
            if name.is_sums_file() || signatures.contains(&name) {
                continue;
            }
            if !name.is_listed() {
                return Err(SumsProblem::NotListed(name));
            }
            if entries.len() == MAX_ENTRIES {
                return Err(SumsProblem::TooMany);
            }
            let digest = digest_of(reader).map_err(|error| SumsProblem::Read {
                name: given.to_owned(),
                kind: error.kind(),
            })?;
            entries.push(Entry { name, digest });
        }
        Self::new(entries)
    }

    /// The entries, sorted bytewise by name.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The digest listed for `name`, if it is listed.
    #[must_use]
    pub fn digest(&self, name: &SafeName) -> Option<&Digest> {
        self.entries
            .binary_search_by(|entry| entry.name.cmp(name))
            .ok()
            .map(|at| &self.entries[at].digest)
    }

    /// The text of the list, the content of `SHA256SUMS.txt`.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut text = String::with_capacity(self.entries.len() * 80);
        for entry in &self.entries {
            to_hex(&entry.digest, &mut text);
            text.push_str("  ");
            text.push_str(entry.name.as_str());
            text.push('\n');
        }
        text
    }
}

/// The name as a [`SafeName`], or the problem that names the given text.
pub(crate) fn checked(given: &str) -> Result<SafeName, SumsProblem> {
    SafeName::parse(given).map_err(|problem| SumsProblem::Name {
        given: given.to_owned(),
        problem,
    })
}
