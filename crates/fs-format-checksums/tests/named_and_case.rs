//! Pattern: Arrange-Act-Assert – only the NAMED detached signatures are skipped (no suffix rule), and names that differ only in case
//! are refused by the writer, the constructor and the reader.

use fs_format_checksums::{
    Entry, ParseProblem, ParseReason, SafeName, Signatures, Sums, SumsProblem, verify,
};

fn name(text: &str) -> SafeName {
    SafeName::parse(text).unwrap()
}

fn sums() -> Sums {
    Sums::from_files(
        &Signatures::none(),
        [("a.deb", &b"deb"[..]), ("b.rpm", b"rpm")],
    )
    .unwrap()
}

fn list_signature() -> Signatures {
    Signatures::new([name("SHA256SUMS.txt.asc")]).unwrap()
}

fn folder<'a>(more: &[(&'a str, &'a [u8])]) -> Vec<(&'a str, &'a [u8])> {
    let mut files = vec![
        ("a.deb", &b"deb"[..]),
        ("b.rpm", b"rpm"),
        ("SHA256SUMS.txt", b"the list"),
    ];
    files.extend_from_slice(more);
    files
}

#[test]
fn an_unexpected_signature_is_reported_as_extra() {
    let files = folder(&[("SHA256SUMS.txt.asc", b"named"), ("evil.asc", b"not named")]);
    let found = verify(&sums(), &list_signature(), files).unwrap();
    assert_eq!(found.extra, ["evil.asc"]);
    assert!(!found.is_clean());
}

#[test]
fn the_named_signature_is_skipped() {
    let files = folder(&[("SHA256SUMS.txt.asc", b"named")]);
    let found = verify(&sums(), &list_signature(), files).unwrap();
    assert!(found.is_clean(), "{found:?}");
    assert_eq!(found.matched, [name("a.deb"), name("b.rpm")]);
}

#[test]
fn without_names_every_signature_is_extra_whatever_its_suffix() {
    // A skip by the suffix `.asc` (in any case) would leave this list empty.
    let files = folder(&[
        ("SHA256SUMS.txt.asc", b"x"),
        ("a.deb.asc", b"x"),
        ("X.ASC", b"x"),
    ]);
    let found = verify(&sums(), &Signatures::none(), files).unwrap();
    assert_eq!(found.extra, ["SHA256SUMS.txt.asc", "X.ASC", "a.deb.asc"]);
}

#[test]
fn the_list_itself_is_skipped_only_by_its_exact_name() {
    let found = verify(
        &sums(),
        &Signatures::none(),
        folder(&[("sha256sums.txt", b"x")]),
    )
    .unwrap();
    assert_eq!(found.extra, ["sha256sums.txt"]);
    assert_eq!(
        Sums::from_files(&Signatures::none(), folder(&[("sha256sums.txt", b"x")])),
        Err(SumsProblem::NotListed(name("sha256sums.txt")))
    );
}

#[test]
fn the_writer_refuses_an_unnamed_signature_and_leaves_out_a_named_one() {
    assert_eq!(
        Sums::from_files(&list_signature(), folder(&[("evil.asc", b"x")])),
        Err(SumsProblem::NotListed(name("evil.asc")))
    );
    let written = Sums::from_files(&list_signature(), folder(&[("SHA256SUMS.txt.asc", b"x")]));
    assert_eq!(written, Ok(sums()));
}

#[test]
fn a_payload_file_cannot_be_named_as_a_signature() {
    assert_eq!(
        Signatures::new([name("a.deb")]),
        Err(SumsProblem::NotSignature(name("a.deb")))
    );
    assert_eq!(
        Signatures::new([name("x.asc"), name("x.asc")]),
        Err(SumsProblem::Duplicate(name("x.asc")))
    );
    let named = Signatures::new([name("b.asc"), name("A.asc")]).unwrap();
    assert_eq!(
        named.names().collect::<Vec<_>>(),
        [&name("A.asc"), &name("b.asc")]
    );
}

fn collision(first: &str, second: &str) -> SumsProblem {
    SumsProblem::CaseCollision {
        first: name(first),
        second: name(second),
    }
}

#[test]
fn names_that_differ_only_in_case_are_refused_when_a_list_is_made() {
    let files = [("a.txt", &b"1"[..]), ("A.txt", b"2")];
    assert_eq!(
        Sums::from_files(&Signatures::none(), files),
        Err(collision("A.txt", "a.txt"))
    );
    // bytewise `A.txt` < `B.txt` < `a.txt`: the two are not neighbours in the sorted list
    let apart = [("a.txt", &b"1"[..]), ("B.txt", b"2"), ("A.txt", b"3")];
    assert_eq!(
        Sums::from_files(&Signatures::none(), apart),
        Err(collision("A.txt", "a.txt"))
    );
    let entries = ["Fs-X.rpm", "fs-x.RPM"].map(|text| Entry {
        name: name(text),
        digest: [0; 32],
    });
    assert_eq!(
        Sums::new(entries.to_vec()),
        Err(collision("Fs-X.rpm", "fs-x.RPM"))
    );
}

fn line(text: &str) -> String {
    format!("{}  {text}\n", "0".repeat(64))
}

#[test]
fn the_reader_refuses_names_that_differ_only_in_case() {
    let text = [line("A.txt"), line("B.txt"), line("a.txt")].concat();
    assert_eq!(
        Sums::parse(&text),
        Err(ParseProblem {
            line: 3,
            reason: ParseReason::CaseCollision
        })
    );
    let fine = [line("A.txt"), line("B.txt")].concat();
    assert!(Sums::parse(&fine).is_ok());
}

#[test]
fn the_list_name_and_the_signature_suffix_are_never_listed_in_any_case() {
    for text in ["SHA256SUMS.TXT", "sha256sums.txt", "x.ASC", "x.Asc"] {
        assert!(!name(text).is_listed(), "{text}");
        assert_eq!(
            Sums::parse(&line(text)),
            Err(ParseProblem {
                line: 1,
                reason: ParseReason::NotListed
            }),
            "{text}"
        );
    }
    assert!(name("x.asc.deb").is_listed());
    assert!(name("asc").is_listed());
}
