# fs-format-checksums

The `SHA256SUMS.txt` of a FreeSynergy release folder as a format package: the list of the SHA-256 of every file, written and read the way `sha256sum` writes it and `sha256sum -c` checks it.

- `SafeName`: the one rule of a file name in the list: only `A-Z a-z 0-9 . _ -`, 1 to 255 bytes, not starting with `-` or `.`. A name that breaks it is refused, never renamed (no space, line break, slash, backslash or non-ASCII byte).
- `Sums::from_files`: the caller hands in `(name, reader)` pairs (an open file or bytes in memory); each file is hashed streaming in chunks of at most 64 KiB. The list itself (`SHA256SUMS.txt`) and the detached signatures (`*.asc`) are left out: the signatures sign the list.
- `Sums::to_text`: one line per file, `<64 lowercase hex><two spaces><name>\n`, sorted bytewise (the order of `LC_ALL=C sort`: upper case before lower case). The text passes `sha256sum -c` unchanged; an integration row runs it.
- `Sums::parse`: reads only that text back (no `*` binary marker, no escaped name, no blank line, no carriage return, sorted, no name twice); what is written is read back to the same list.
- `verify`: a folder against its list, naming the matched, missing, extra and mismatched files.

Pure: no clock, no network, no `unsafe`, no folder read by the crate itself. Depends on `sha2` only.

Written with AI help (Claude Opus 5.5).

Licence: MIT OR Apache-2.0.
