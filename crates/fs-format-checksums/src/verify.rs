//! Pattern: Specification – does a folder match its checksum list?
//!
//! # Guarantees
//! 1. Every listed name is either found with the same digest, found with another one (`mismatched`) or not found (`missing`).
//! 2. Every given file that is listed by the rule ([`crate::SafeName::is_listed`]) but not in the list is `extra`, as is every given
//!    name that breaks the rule of a safe name (as given, never renamed); the list itself and the detached signatures are skipped.
//! 3. Each file is hashed streaming, once; only [`Verification::is_clean`] means the folder is exactly the list.

use std::collections::BTreeSet;
use std::io::Read;

use crate::digest::digest_of;
use crate::name::SafeName;
use crate::sums::{Sums, SumsProblem, checked};

/// The comparison of a folder with its list; each part sorted bytewise.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Verification {
    /// Listed and found with the listed digest.
    pub matched: Vec<SafeName>,
    /// Listed and not found.
    pub missing: Vec<SafeName>,
    /// Found and not listed (as given).
    pub extra: Vec<String>,
    /// Listed and found with another digest.
    pub mismatched: Vec<SafeName>,
}

impl Verification {
    /// True when every listed file is found with its digest and nothing else is there.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.missing.is_empty() && self.extra.is_empty() && self.mismatched.is_empty()
    }
}

/// Compares the files `(name, reader)` of a folder with `sums`.
///
/// # Errors
/// [`SumsProblem::Duplicate`] for a name given twice and [`SumsProblem::Read`] for a file that cannot be read.
pub fn verify<N, R>(
    sums: &Sums,
    files: impl IntoIterator<Item = (N, R)>,
) -> Result<Verification, SumsProblem>
where
    N: AsRef<str>,
    R: Read,
{
    let mut result = Verification::default();
    let mut seen = BTreeSet::new();
    for (given, reader) in files {
        let given = given.as_ref();
        if !seen.insert(given.to_owned()) {
            return Err(checked(given).map_or_else(|problem| problem, SumsProblem::Duplicate));
        }
        let Ok(name) = SafeName::parse(given) else {
            result.extra.push(given.to_owned());
            continue;
        };
        if !name.is_listed() {
            continue;
        }
        let Some(listed) = sums.digest(&name) else {
            result.extra.push(given.to_owned());
            continue;
        };
        let digest = digest_of(reader).map_err(|error| SumsProblem::Read {
            name: given.to_owned(),
            kind: error.kind(),
        })?;
        if &digest == listed {
            result.matched.push(name);
        } else {
            result.mismatched.push(name);
        }
    }
    result.missing = sums
        .entries()
        .iter()
        .filter(|entry| !seen.contains(entry.name.as_str()))
        .map(|entry| entry.name.clone())
        .collect();
    result.matched.sort();
    result.extra.sort();
    result.mismatched.sort();
    Ok(result)
}
