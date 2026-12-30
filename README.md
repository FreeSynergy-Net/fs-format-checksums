# fs-format-checksums

The `SHA256SUMS.txt` of a FreeSynergy release folder as a format package: the list of the SHA-256 of every file, written and read the way `sha256sum` writes it and `sha256sum -c` checks it.

- `SafeName`: the one rule of a file name in the list: only `A-Z a-z 0-9 . _ -`, 1 to 255 bytes, not starting with `-` or `.`. A name that breaks it is refused, never renamed (no space, line break, slash, backslash or non-ASCII byte).
- `SafeName::is_listed`: the list itself (`SHA256SUMS.txt`) and a name ending in `.asc` never stand in a list, both compared without regard to ASCII case.
- `Signatures`: the detached signatures of a folder, NAMED by the caller (for example `SHA256SUMS.txt.asc`); a name that may stand in a list cannot be named, so a payload file cannot be hidden as a signature. Only the named signatures and the list itself (by its exact name) are skipped; there is no suffix rule.
- `Sums::from_files`: the caller hands in the named signatures and `(name, reader)` pairs (an open file or bytes in memory); each file is hashed streaming in chunks of at most 64 KiB. Any other `*.asc` is refused, never silently left out.
- No two names of a list differ only in ASCII case (`A.txt` and `a.txt` are one file on Windows and macOS): the writer, `Sums::new` and the reader refuse them (`CaseCollision`).
- `Sums::to_text`: one line per file, `<64 lowercase hex><two spaces><name>\n`, sorted bytewise (the order of `LC_ALL=C sort`: upper case before lower case). The text passes `sha256sum -c` unchanged; an integration row runs it.
- `Sums::parse`: reads only that text back (no `*` binary marker, no escaped name, no blank line, no carriage return, sorted, no name twice); what is written is read back to the same list.
- `verify`: a folder against its list and its named signatures, naming the matched, missing, extra and mismatched files; an unnamed `*.asc` in the folder is extra.

Pure: no clock, no network, no `unsafe`, no folder read by the crate itself. Depends on `sha2` only.

Written with AI help (Claude Opus 5.5).

Licence: MIT OR Apache-2.0.
