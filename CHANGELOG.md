# Changelog

Version = tag.

## 0.1.0

- Added (AI-written, Claude Opus 5.5): the crate `fs-format-checksums` 0.1.0, the `SHA256SUMS.txt` format of a release folder that the release tool wrote with a shell step. `SafeName` (the one name rule: `A-Z a-z 0-9 . _ -`, 1 to 255 bytes, no leading `-` or `.`), `Entry` (name and SHA-256), `Sums` (1 to 10 000 entries, sorted bytewise, no duplicates; `from_files` hashes streaming and leaves out `SHA256SUMS.txt` and `*.asc`; `to_text` writes `<64 lowercase hex><two spaces><name>\n`; `parse` reads exactly that back, strictly), `verify` (matched, missing, extra and mismatched files) and `digest_of` (SHA-256 of a reader in chunks of at most 64 KiB). Rows: bytewise order, the refused names, duplicates, the empty set, the round trip, the refused shapes of the reader, verify, bounded streaming of a large file, and `sha256sum -c` over the written list (printed as `SKIPPED` where `sha256sum` is absent).
