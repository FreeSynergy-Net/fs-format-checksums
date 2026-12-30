//! Pattern: Arrange-Act-Assert – a folder against its list (missing, extra, mismatched) and the bounded streaming of a large file.

use std::io::{self, ErrorKind, Read};

use fs_format_checksums::{
    READ_CHUNK, SafeName, Signatures, Sums, SumsProblem, Verification, digest_of, verify,
};

fn name(text: &str) -> SafeName {
    SafeName::parse(text).unwrap()
}

fn sums() -> Sums {
    Sums::from_files(
        &Signatures::none(),
        [
            ("a.deb", &b"deb"[..]),
            ("b.rpm", b"rpm"),
            ("c.tar.gz", b"tar"),
        ],
    )
    .unwrap()
}

#[test]
fn the_same_files_are_clean() {
    let found = verify(
        &sums(),
        &Signatures::none(),
        [
            ("c.tar.gz", &b"tar"[..]),
            ("a.deb", b"deb"),
            ("b.rpm", b"rpm"),
        ],
    )
    .unwrap();
    assert!(found.is_clean());
    assert_eq!(
        found.matched,
        [name("a.deb"), name("b.rpm"), name("c.tar.gz")]
    );
}

#[test]
fn missing_extra_and_mismatched_files_are_named() {
    let files = [
        ("a.deb", &b"deb"[..]),
        ("b.rpm", b"other bytes"),
        ("new.zip", b"zip"),
        ("bad name", b"x"),
        ("SHA256SUMS.txt", b"the list itself"),
        ("SHA256SUMS.txt.asc", b"its signature"),
    ];
    let named = Signatures::new([name("SHA256SUMS.txt.asc")]).unwrap();
    let found = verify(&sums(), &named, files).unwrap();
    assert_eq!(
        found,
        Verification {
            matched: vec![name("a.deb")],
            missing: vec![name("c.tar.gz")],
            extra: vec!["bad name".to_owned(), "new.zip".to_owned()],
            mismatched: vec![name("b.rpm")],
        }
    );
    assert!(!found.is_clean());
}

#[test]
fn a_file_given_twice_is_refused() {
    let twice = verify(
        &sums(),
        &Signatures::none(),
        [("a.deb", &b"deb"[..]), ("a.deb", b"deb")],
    );
    assert_eq!(twice, Err(SumsProblem::Duplicate(name("a.deb"))));
}

struct Failing;

impl Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(ErrorKind::PermissionDenied, "no"))
    }
}

#[test]
fn a_read_error_names_the_file() {
    let problem = SumsProblem::Read {
        name: "a.deb".to_owned(),
        kind: ErrorKind::PermissionDenied,
    };
    assert_eq!(
        verify(&sums(), &Signatures::none(), [("a.deb", Failing)]),
        Err(problem.clone())
    );
    assert_eq!(
        Sums::from_files(&Signatures::none(), [("a.deb", Failing)]),
        Err(problem)
    );
}

/// A reader of `left` bytes of a repeating pattern that records the largest buffer it was asked to fill.
struct Counting {
    left: u64,
    largest_ask: usize,
    reads: u64,
}

impl Read for Counting {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.largest_ask = self.largest_ask.max(buffer.len());
        self.reads += 1;
        let give = usize::try_from(self.left)
            .unwrap_or(usize::MAX)
            .min(buffer.len());
        for (at, byte) in buffer[..give].iter_mut().enumerate() {
            *byte = u8::try_from(at % 251).unwrap();
        }
        self.left -= give as u64;
        Ok(give)
    }
}

#[test]
fn a_large_file_is_hashed_in_bounded_chunks() {
    let size: u64 = 16 * 1024 * 1024 + 7;
    let mut reader = Counting {
        left: size,
        largest_ask: 0,
        reads: 0,
    };
    let streamed = digest_of(&mut reader).unwrap();
    assert_eq!(reader.left, 0, "the whole file is read");
    assert!(
        reader.largest_ask <= READ_CHUNK,
        "asked for {} bytes at once",
        reader.largest_ask
    );
    assert!(
        reader.reads > size / READ_CHUNK as u64,
        "read in many chunks, not at once"
    );
    let chunk: Vec<u8> = (0..READ_CHUNK)
        .map(|at| u8::try_from(at % 251).unwrap())
        .collect();
    let mut whole = Vec::new();
    while (whole.len() as u64) < size {
        let take = usize::try_from(size - whole.len() as u64)
            .unwrap()
            .min(READ_CHUNK);
        whole.extend_from_slice(&chunk[..take]);
    }
    assert_eq!(streamed, digest_of(whole.as_slice()).unwrap());
}
