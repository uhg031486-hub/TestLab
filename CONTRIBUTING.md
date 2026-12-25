# Contributing to TestLab

Thank you for helping make AI-assisted software engineering more reliable and token-efficient.

## Local Development

```bash
cargo test --release
cargo build --release
```

On Ubuntu/Debian, install OpenSSL build headers for `native-tls`:

```bash
sudo apt-get update && sudo apt-get install -y pkg-config libssl-dev
```

## Add a New Domain Adapter in 1 PR

Domain adapters live as standalone JSON files in `adapters/<domain-id>.json`. No Rust changes are required for basic adoption, and the built-in test suite automatically validates every file in `adapters/`.

Each adapter must follow `DomainAdapter` schema and meet these rigor thresholds:

1. `id` matches the filename stem (`kebab-case`).
2. `required_invariants`: **>= 4** concrete, measurable invariants (not generic advice).
3. `domain_hazards`: **>= 4** real-world failure modes or edge cases.
4. `optimization_signals`: **>= 3** actionable post-test performance/token optimization checks.
5. `default_min_variants`: **>= 10000** (use `100000` or `1000000` for numerical, protocol, or financial domains).
6. Include `terminology`, `horizontal_variant_axes`, and `extreme_scenarios` where applicable.

Run `cargo test --release` to verify schema parsing and the adapter rigor test suite before opening a PR.

## Pull Request Checklist

- Keep changes minimal and scoped to the task.
- Add unit or integration tests for new logic and edge cases.
- Ensure `cargo test --release` exits with code `0` and zero warnings.
- Run `./target/release/testlab cli audit --path .` (or `.\target\release\testlab.exe cli audit --path .` on Windows) and confirm `"status": "CLEAN"`.
