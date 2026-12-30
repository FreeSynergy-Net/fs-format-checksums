//! Pattern: Value Object – the detached signatures that belong to a checksum list, named by the caller.
//!
//! # Guarantees
//! 1. Only a NAMED signature is skipped by [`crate::Sums::from_files`] and [`crate::verify`]; there is no suffix rule: any other file,
//!    another `*.asc` included, is refused by the writer and reported as extra by the comparison.
//! 2. Every named signature is a name that is never listed ([`SafeName::is_listed`] is false: it ends in [`crate::SIGNATURE_SUFFIX`]),
//!    so naming a payload file as a signature cannot hide it; no name is given twice.
//! 3. A name matches a named signature only byte for byte.

use std::collections::BTreeSet;

use crate::name::SafeName;
use crate::sums::SumsProblem;

/// The names of the detached signatures of one release folder (see the guarantees of the module).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Signatures {
    names: BTreeSet<SafeName>,
}

impl Signatures {
    /// No detached signature: every file but the list itself is listed.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// The signatures of these names.
    ///
    /// # Errors
    /// [`SumsProblem::NotSignature`] for a name that a list may hold (it does not end in `.asc`) and [`SumsProblem::Duplicate`]
    /// for a name given twice.
    pub fn new(names: impl IntoIterator<Item = SafeName>) -> Result<Self, SumsProblem> {
        let mut checked = BTreeSet::new();
        for name in names {
            if name.is_listed() {
                return Err(SumsProblem::NotSignature(name));
            }
            if checked.contains(&name) {
                return Err(SumsProblem::Duplicate(name));
            }
            checked.insert(name);
        }
        Ok(Self { names: checked })
    }

    /// Whether `name` is one of the named signatures.
    #[must_use]
    pub fn contains(&self, name: &SafeName) -> bool {
        self.names.contains(name)
    }

    /// The named signatures, sorted bytewise.
    pub fn names(&self) -> impl Iterator<Item = &SafeName> {
        self.names.iter()
    }
}
