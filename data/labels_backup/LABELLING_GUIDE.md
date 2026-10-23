# Labelling guide (about 1-2 hours)

You are checking a scanner you did not write. Be strict; "no" and "unsure" are useful answers. Do not ask the author what a finding means.

## precision_<language>.csv (30 rows)
Read `context` (the `>` marks the flagged line) and fill:
- `is_real_crypto`: **yes** if that line really uses the named primitive for security (key generation, encrypt/decrypt, sign/verify, key exchange, hashing a secret); **no** if it is a comment, a string, a test of something else, a variable name, or non-security use (e.g. `MD5` for a cache key counts as **yes** only if it is still a real hash call); **unsure** if you cannot tell.
- `purpose_correct` (only when `is_real_crypto` is yes): **yes/no** for whether the tool's purpose is right. If the purpose column is missing, say what you think in `notes`.
- `labeler`: your name. `notes`: anything surprising.

## recall_<repo>.csv (2 repos per language, annotated by hand)
Open the repo and list EVERY place that uses cryptography in its own source (not tests of other things): one row per usage with `file` (path inside the repo, forward slashes), `line`, `primitive`, `purpose`, `labeler`. The `_hints.txt` file is a plain keyword search to help you start; it is not the scanner's output and it is not complete. Do not run the scanner on these repos before you finish.

Save as CSV (UTF-8). Do not rename columns or reorder rows in the precision sheets.
