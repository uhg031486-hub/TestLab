# TestLab Invariants — TestLab

Domain: `generic-cli` | Level: `3`

- `inv_01` [*]: POSIX exit code contract: 0 on success, 1 on runtime error, 2 on usage/syntax error (never 0 on failure)
- `inv_02` [*]: Strict stream separation: stdout carries pure data only; logs, spinners, and errors go exclusively to stderr
- `inv_03` [*]: Zero-panic invariant: empty stdin, invalid UTF-8, huge args, and deeply nested payloads exit cleanly with stderr diagnostics
- `inv_04` [*]: Deterministic round-trip invariant: decode(encode(x)) == x across randomized inputs and fixed seeds
- `inv_05` [*]: Golden snapshots match byte-for-byte after normalizing paths, timestamps, and CRLF/LF line endings
