# Checklist

1. Card: the release tool writes and checks `SHA256SUMS.txt` through this crate instead of its shell step (`dist_normalise`, `dist_check`, `find | sort | sha256sum`); the shell renaming of unsafe names goes away: an unsafe name is refused and the build that made it is fixed.
2. Card: a reader of a real folder (list the files of one directory, no recursion, no links followed) belongs to the caller or a file module, not here; this crate takes readers.
3. Card: a semver workflow (the registry baseline gate) once the first version is in the registry.
4. Card: other sum lists (`SHA512SUMS`, BSD-style `SHA256 (name) = hex`) only when a consumer needs one; each is its own type in this crate.
