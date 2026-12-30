//! Pattern: Arrange-Act-Assert – the name rule, the order and the text form of the list, written and read back.

use fs_format_checksums::{
    MAX_ENTRIES, NAME_MAX, ParseProblem, ParseReason, SafeName, SafeNameProblem, Signatures, Sums,
    SumsProblem,
};

fn files<'a>(names: &[&'a str]) -> Vec<(&'a str, &'a [u8])> {
    names.iter().map(|name| (*name, name.as_bytes())).collect()
}

fn listed(sums: &Sums) -> Vec<&str> {
    sums.entries()
        .iter()
        .map(|entry| entry.name.as_str())
        .collect()
}

#[test]
fn the_names_are_sorted_bytewise_upper_case_before_lower_case() {
    let sums = Sums::from_files(
        &Signatures::none(),
        files(&["b.txt", "a.txt", "Z.txt", "_x", "0.bin", "A-1"]),
    )
    .unwrap();
    assert_eq!(
        listed(&sums),
        ["0.bin", "A-1", "Z.txt", "_x", "a.txt", "b.txt"]
    );
}

#[test]
fn a_line_is_the_lowercase_hex_two_spaces_and_the_name() {
    let sums = Sums::from_files(&Signatures::none(), [("empty", &b""[..])]).unwrap();
    assert_eq!(
        sums.to_text(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  empty\n"
    );
}

#[test]
fn unsafe_names_are_refused_by_the_one_rule() {
    let rows = [
        ("", SafeNameProblem::Empty),
        ("a b", SafeNameProblem::Character { at: 1 }),
        ("a\nb", SafeNameProblem::Character { at: 1 }),
        ("dir/a", SafeNameProblem::Character { at: 3 }),
        ("dir\\a", SafeNameProblem::Character { at: 3 }),
        ("a*", SafeNameProblem::Character { at: 1 }),
        ("fs-\u{e4}.deb", SafeNameProblem::Character { at: 3 }),
        ("-rf", SafeNameProblem::LeadingDash),
        (".hidden", SafeNameProblem::LeadingDot),
        ("..", SafeNameProblem::LeadingDot),
    ];
    for (given, problem) in rows {
        assert_eq!(SafeName::parse(given), Err(problem), "{given:?}");
        assert_eq!(
            Sums::from_files(&Signatures::none(), [(given, &b"x"[..])]),
            Err(SumsProblem::Name {
                given: given.to_owned(),
                problem
            }),
            "{given:?}"
        );
    }
    assert_eq!(
        SafeName::parse(&"a".repeat(NAME_MAX + 1)),
        Err(SafeNameProblem::TooLong)
    );
    assert!(SafeName::parse(&"a".repeat(NAME_MAX)).is_ok());
    assert!(SafeName::parse("fs-tool_1.2.3-x86_64.tar.gz").is_ok());
}

#[test]
fn the_list_itself_and_the_named_signatures_are_left_out() {
    let named = Signatures::new(
        ["SHA256SUMS.txt.asc", "a.deb.asc"].map(|text| SafeName::parse(text).unwrap()),
    )
    .unwrap();
    let sums = Sums::from_files(
        &named,
        files(&["SHA256SUMS.txt", "SHA256SUMS.txt.asc", "a.deb.asc", "a.deb"]),
    )
    .unwrap();
    assert_eq!(listed(&sums), ["a.deb"]);
}

#[test]
fn duplicates_and_an_empty_set_are_refused() {
    let name = SafeName::parse("a").unwrap();
    assert_eq!(
        Sums::from_files(&Signatures::none(), files(&["a", "b", "a"])),
        Err(SumsProblem::Duplicate(name))
    );
    assert_eq!(
        Sums::from_files(&Signatures::none(), Vec::<(&str, &[u8])>::new()),
        Err(SumsProblem::Empty)
    );
    assert_eq!(
        Sums::from_files(&Signatures::none(), files(&["SHA256SUMS.txt"])),
        Err(SumsProblem::Empty)
    );
    let unlisted = SafeName::parse("x.asc").unwrap();
    assert_eq!(
        Sums::new(vec![fs_format_checksums::Entry {
            name: unlisted.clone(),
            digest: [0; 32]
        }]),
        Err(SumsProblem::NotListed(unlisted))
    );
}

#[test]
fn more_than_the_most_entries_are_refused() {
    let names: Vec<String> = (0..=MAX_ENTRIES).map(|n| format!("f{n:05}")).collect();
    let many = names.iter().map(|name| (name.as_str(), &b""[..]));
    assert_eq!(
        Sums::from_files(&Signatures::none(), many),
        Err(SumsProblem::TooMany)
    );
}

#[test]
fn what_is_written_is_read_back_to_the_same_list() {
    let sums = Sums::from_files(
        &Signatures::none(),
        files(&["fs-x.rpm", "fs-x.deb", "SBOM.json", "fs-x.tar.gz"]),
    )
    .unwrap();
    let text = sums.to_text();
    let read = Sums::parse(&text).unwrap();
    assert_eq!(read, sums);
    assert_eq!(read.to_text(), text);
}

fn line(name: &str) -> String {
    format!("{}  {name}\n", "ab".repeat(32))
}

fn refused(text: &str) -> ParseProblem {
    Sums::parse(text).expect_err(text)
}

#[test]
fn the_reader_refuses_every_other_shape() {
    let at = |line, reason| ParseProblem { line, reason };
    let hex = "ab".repeat(32);
    let rows = [
        (String::new(), at(0, ParseReason::Empty)),
        (
            line("a").trim_end().to_owned(),
            at(0, ParseReason::MissingNewline),
        ),
        (format!("{hex} a\n"), at(1, ParseReason::Shape)),
        (format!("{hex} *a\n"), at(1, ParseReason::Shape)),
        (format!("{hex}\ta\n"), at(1, ParseReason::Shape)),
        (
            format!("{}  a\n", hex.to_uppercase()),
            at(1, ParseReason::Digest),
        ),
        (format!("{}  a\n", &hex[2..]), at(1, ParseReason::Shape)),
        (format!("{}g  a\n", &hex[1..]), at(1, ParseReason::Digest)),
        (format!("\\{hex}  a\n"), at(1, ParseReason::Shape)),
        (
            format!("{hex}  a\r\n"),
            at(1, ParseReason::Name(SafeNameProblem::Character { at: 1 })),
        ),
        (
            format!("{hex}  dir/a\n"),
            at(1, ParseReason::Name(SafeNameProblem::Character { at: 3 })),
        ),
        (
            format!("{hex}  \n"),
            at(1, ParseReason::Name(SafeNameProblem::Empty)),
        ),
        (
            format!("{}\n{}", line("a"), line("b")),
            at(2, ParseReason::Shape),
        ),
        (
            format!("{}{}", line("b"), line("a")),
            at(2, ParseReason::Unsorted),
        ),
        (
            format!("{}{}", line("a"), line("B")),
            at(2, ParseReason::Unsorted),
        ),
        (
            format!("{}{}", line("a"), line("a")),
            at(2, ParseReason::Duplicate),
        ),
        (line("SHA256SUMS.txt"), at(1, ParseReason::NotListed)),
        (line("a.asc"), at(1, ParseReason::NotListed)),
    ];
    for (text, problem) in rows {
        assert_eq!(refused(&text), problem, "{text:?}");
    }
    assert!(Sums::parse(&format!("{}{}", line("B"), line("a"))).is_ok());
}
