//! Pattern: Arrange-Act-Assert (interoperability) – the written `SHA256SUMS.txt` passes `sha256sum -c` unchanged, and the text
//! `sha256sum` writes for the same sorted files is read back to the same list. Without `sha256sum` (Windows, a minimal image) each row
//! prints `SKIPPED` with the reason; it never passes silently.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use fs_format_checksums::{SUMS_FILE_NAME, Signatures, Sums};

const FILES: [(&str, &[u8]); 5] = [
    ("fs-tool-0.1.0-x86_64.tar.gz", b"the archive"),
    ("fs-tool-0.1.0.rpm", b"the rpm"),
    ("SBOM.json", b"{}"),
    ("empty", b""),
    ("fs-tool-0.1.0.deb", b"the deb"),
];

fn sha256sum_present() -> bool {
    let present = Command::new("sha256sum")
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success());
    if !present {
        println!(
            "SKIPPED: sha256sum is not installed on this machine, so the interoperability row cannot run"
        );
    }
    present
}

/// A fresh folder below the test temp folder of cargo, holding the files.
fn folder(row: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("fs-format-checksums-{row}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    for (name, bytes) in FILES {
        fs::write(dir.join(name), bytes).unwrap();
    }
    dir
}

fn sums_of(dir: &Path) -> Sums {
    let opened: Vec<(&str, fs::File)> = FILES
        .iter()
        .map(|(name, _)| (*name, fs::File::open(dir.join(name)).unwrap()))
        .collect();
    Sums::from_files(&Signatures::none(), opened).unwrap()
}

#[test]
fn the_written_list_passes_sha256sum_check_unchanged() {
    if !sha256sum_present() {
        return;
    }
    let dir = folder("check");
    fs::write(dir.join(SUMS_FILE_NAME), sums_of(&dir).to_text()).unwrap();
    let out = Command::new("sha256sum")
        .args(["-c", "--strict", SUMS_FILE_NAME])
        .current_dir(&dir)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "sha256sum -c refused: {said} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        said.lines().filter(|line| line.ends_with(": OK")).count(),
        FILES.len(),
        "{said}"
    );
    fs::write(dir.join("SBOM.json"), b"changed").unwrap();
    let changed = Command::new("sha256sum")
        .args(["-c", SUMS_FILE_NAME])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        !changed.status.success(),
        "a changed file must fail sha256sum -c"
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_text_sha256sum_writes_is_read_back_to_the_same_list() {
    if !sha256sum_present() {
        return;
    }
    let dir = folder("parse");
    let mut names: Vec<&str> = FILES.iter().map(|(name, _)| *name).collect();
    names.sort_unstable();
    // `--text` forces the two-space form; the sha256sum of Git for Windows writes the binary form (`*name`) by default
    let out = Command::new("sha256sum")
        .arg("--text")
        .args(&names)
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(Sums::parse(&text).unwrap(), sums_of(&dir));
    assert_eq!(sums_of(&dir).to_text(), text, "the same bytes as sha256sum");
    fs::remove_dir_all(dir).unwrap();
}
