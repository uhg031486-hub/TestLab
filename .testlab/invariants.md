# TestLab Invariants — TestLab

Domain: `generic-cli` | Level: `3`

- `inv_01` [*]: POSIX exit code contract: 0 on success, 1 on runtime error, 2 on usage/syntax error (never 0 on failure)
- `inv_02` [*]: Strict stream separation: stdout carries pure data only; logs, spinners, ANSI colors (respect NO_COLOR/isatty) go to stderr
- `inv_03` [*]: Zero-panic invariant: empty stdin, invalid UTF-8 OsString, UTF-8 BOM (\ufeff), BrokenPipe/SIGPIPE, and huge args exit cleanly
- `inv_04` [*]: Deterministic round-trip invariant: decode(encode(x)) == x across randomized inputs and fixed seeds
- `inv_05` [*]: Golden snapshots match byte-for-byte after normalizing Windows/POSIX paths, timestamps, and CRLF/LF endings
