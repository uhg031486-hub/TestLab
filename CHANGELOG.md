# Changelog

All notable changes to **TestLab** are documented in this file.

## v2.0.5 (2027-01-02)
- **AI Agent & MCP Config Security Audit (`src/agent_audit.rs`, integrated into `lab_security` `scan_output` & `scan_agent`):**
  - Audits `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.mcp.json`, `mcp.json`, `mcp_config.json`, `.cursorrules`, `.cursor/rules/*`, `.windsurfrules`, `.claude/commands/*`, `.claude/settings.json`, `hooks.json`, and `plugin.json`.
  - Rules: `AGENT_HIDDEN_UNICODE` (`critical` for Unicode Tag chars `U+E0020..=U+E007E` decoded via `glossary::decode_tag_chars_ascii`, `high` for BiDi overrides), `AGENT_PROMPT_INJECTION` (`high`), `AGENT_SUPPLY_CHAIN_EXEC` (`critical` for remote pipe-to-shell / decoded shell exec), `AGENT_MCP_PLAINTEXT_SECRET` (`critical`, redacted), and `AGENT_MCP_SHELL_EXEC` (`high`). Skips defensive documentation lines (e.g., `"Never run..."`, `"Detect and block..."`).
- **Git-Diff Mode & 1-Command Git Hook Installer (`src/git_diff.rs`):**
  - Added `--diff [base|staged|worktree]` to `cli security scan-output` (filters to changed files and changed lines) and `cli audit` (filters `anti_cheat_violations` to changed files).
  - Added `cli install-git-hook --kind pre-commit|pre-push [--force]` supporting standard repos and worktree `.git` files without overwriting existing hooks unless `--force` is passed.
- **Native Zero-Tool OSV CVE & Copyleft License Scanner (`src/osv.rs`, `cli security osv [--offline]`, `lab_security` action `"osv"`):**
  - Parses `Cargo.lock`, `package-lock.json` (v1/v2/v3), `pnpm-lock.yaml`, `requirements.txt`, and `go.sum` in pure Rust and batch-queries `https://api.osv.dev/v1/querybatch` via `ureq` with BLAKE3 lockfile caching (`.testlab/osv_cache.json`, 24h TTL) and graceful offline fallback.
  - Flags strong copyleft dependency licenses (`GPL-2.0`, `GPL-3.0`, `AGPL-*`, `SSPL-*`) inside permissive (`MIT`/`Apache-2.0`/`BSD`/`ISC`) projects.
- **Self-Contained Repository Health Report & Composite GitHub Action (`src/report.rs`, `action.yml`, `cli report`):**
  - Generates deterministic `0–100` (`A`–`F`) repository health scorecards in `json`, `md`, or self-contained zero-CDN `html` covering anti-cheat, locks, mock coverage, security, AI/MCP findings, OSV CVEs, and license mismatches.
  - Added root composite `action.yml` (`uses: uhg031486-hub/TestLab@v2.0.5`) supporting Linux, macOS, and Windows with `GITHUB_STEP_SUMMARY` output.
- **Test-Impact Selection (`src/impact.rs`, `cli run --changed [--diff <base>]`):**
  - Builds a lightweight 1-hop reverse import graph (JS/TS/Python/Rust) plus stem matching and `.testlab/families.json` entity-family expansion to identify affected tests, falling back to full suite when global config files (`Cargo.toml`, `package.json`, `pyproject.toml`, `tsconfig.json`, lockfiles, etc.) change.

## v2.0.4 (2026-12-30)
- **Wave 11 — Real-OSS Security & Anti-Cheat False-Positive Fixes (`src/security.rs`, `src/scanner.rs`):**
  - `tbxark/mcp-proxy`: exempted doc-comment placeholder URLs (single-char host + placeholder password with `#fragment`) in `SECRET_HTTP_BASIC_AUTH_URL` and stripped `#fragment` before placeholder checks.
  - `team-telnyx/telnyx-cli`: added `tskey-auth-`/`tskey-api-` prefixes and digit-interleaved alphabetical-sequence detection to `is_sequential_dummy_secret()` (and skipped sequential dummy Tailscale keys in `SECRET_TAILSCALE_KEY`).
  - Synthetic all-zero Google API key placeholders (`AIzaSy00000...` / `...TEST`, `>= 20` zeros) exempted from `SECRET_GOOGLE_API_KEY`.
  - Added **`SOURCEMAP_SENSITIVE_SOURCE`** (`high`): inspects sourcemap `sources[]` paths for leaked sensitive filenames (`.env`, `.env.*`, `id_rsa`, `id_ed25519`, `.netrc`, `.npmrc`, `.pgpass`, `credentials.json`, `*.pem`, `*.key`, `*.p12`, `*.pfx`).
  - `kolesa-team/go-webp`: allowed concise hardware/syscall capability skip reasons (e.g., `"no SSE4.1"`, `"mmap: %v"`) inside guarded `if ... { t.Skip(...) }` blocks in `is_exempt_guarded_go_skip()`.
- **Mock-Only Coverage Engine Hardening (`src/scanner.rs`):**
  - **Blindspots fixed:** TS/JS `node:test` `t.mock.method(..., 'fetch', ...)`; Go manual `HTTPDoer`/`RoundTrip` interface stubs returning `http.Response{}`; Python aliased `import responses as r` + `@r.activate` / `r.add(...)`.
  - **False positives fixed:** Python `respx` `.pass_through()` live endpoints; expanded non-network `MagicMock`/`Mock` observer vars (`mock_logger`, `formatter`, `audit`, `recorder`, etc.); Go unwired `httptest.New(TLS)?Server` (assigned var URL/Client/Listener never referenced); Kotlin unrelated `mockk<Clock|Instant|Logger|...>()`; cross-file TS MSW `onUnhandledRequest: 'bypass'` comparison against literal `fetch('https://...')` URLs in source files.
- **UTF-8 BOM & Multilingual Glossary (`src/scanner.rs`, `src/glossary.rs`):**
  - Stripped leading `\u{feff}` BOM from normalized path segments in `detect_domain()` and recognized `.graphql`/`.gql` schemas as `backend-api`.
  - Added Arabic definite-article clitic prefix matching (`ال`, `وال`, `بال`, `كال`, `لال`, `فال` on >=3-char Arabic words), Arabic `و`/`ف` clitic negation cues (`وليست`, `وليس`, `وغير`, `ولا`, `فليست`, `فليس`, `فلا`), Arabic decade polysemy collocates (`أكثر من عقد`, `منذ عقد`, `قبل عقد`, ...), and Chinese toponym suffixes (`县`/`縣`/`镇`/`鎮`/`市`/`区`/`區`/`乡`/`鄉`/`村`) for `灵石`/`靈石`.
- **Wave 12 — Real-OSS Audit Hang & False-Positive Fixes (in-place `v2.0.4` patch, no version bump):**
  - `cpisciotta/xcbeautify`: guarded `audit_integrity()` discovery with `has_test_code_ext(p)` and skipped anti-cheat regex scanning for non-code/oversized (`>2 MiB`) fixture files while keeping SHA-256 verification for locked cases (`>35s` timeout → `<0.3s`).
  - `archimedes-codes/pi-archimedes`: tightened `skip_js` focused-test pattern (`fit`/`fdescribe`) to require a callback argument so helpers like `fit("hello world", 8)` no longer false-positive.
  - `go_only_obs_mock`: added `cache`, `store`, `repo`, `dao`, `formatter`, `encoder`, `decoder` to non-network Go mock names.
  - `tigerless-labs/autoharness` / `projectdiscovery/katana` / `benbjohnson/litestream`: downgraded official AWS doc example keys (`AKIA*IOSFODNN7*EXAMPLE`, `AKIA*I44QH8DHB*EXAMPLE`) in non-output test files (`critical → high`) from `SECRET_AWS_KEY`.
  - `tomehq/tome` / `upper/db`: added `sample-`/`sample_` dummy password prefixes and downgraded `localhost`/`127.0.0.1` DB URL fixtures inside non-output test files (`critical → high`).
  - `SuperClaude-Org/SuperClaude_Framework`: downgraded obvious synthetic LLM test keys (`openaikey`, `anthropickey`, `1234567890`, `...123456`) in non-output test files (`critical → high`).
  - Multilingual glossary (`src/glossary.rs`): Arabic `و`/`ف` clitic prefixes (`وَعَـقْـد`), Japanese draft suffixes (`の草案`, `草案`, `下書き`, `ドラフト`), and Korean mine compounds (`광산`, `광맥`, `채굴장`).
- **Wave 13 — Real-OSS Security, Anti-Cheat, `.phpt` & Multilingual Hardening (in-place `v2.0.4` patch, no version bump):**
  - `swiftlang/swift-corelibs-xctest`: ignored `skip_swift` hits appearing solely inside string literals (e.g. `XCTFail("...XCTSkip...")`).
  - `google/array_record`: supported multiline `GTEST_SKIP()\n << "descriptive reason";` in `is_exempt_guarded_gtest_skip()`.
  - `php-amqp/php-amqp`: added `.phpt` to `is_test_file()` and `is_test_code_ext()`.
  - `codex_1` guarded skips: short-circuit Python `or pytest.skip(...)`, single-line `if cond: pytest.skip(...)`, and JS/TS `if (cond) { test.skip(true, 'descriptive reason'); }`.
  - `codex_2` mock detection: fixed Kotlin MockK `coEvery {` casing (`co?[Ee]very`), treated non-last observability segments (`client.logger.info`) as non-network in `is_non_network_patch_target()`, and skipped Python docstrings in `eval_test_file_mock_flags()`.
  - Real-OSS security FPs (`src/security.rs`): added `AKIA`/`ASIA` prefixes to `is_sequential_dummy_secret()`, downgraded synthetic `synthetic`/`00000000` LLM/GitHub tokens, base64 `test-signing-secret` Stripe webhook fixtures, example-host/container-host test DSNs (`check-if-email-exists`, `open-foundry`, `aperture`), commented `123456789:` Telegram doc examples (`binance-trade-bot`), Discord JSDoc joke token (`dysnomia`), single-line doc PEM ellipsis (`dsh-connect-trae`), non-output `src/test/resources/` zip-slip fixtures (`frontend-maven-plugin`), and non-output archive doc `DEV_HOME_PATH_LEAK` (`pre-commit`).
  - Multilingual glossary (`src/glossary.rs`): Arabic `مر`/`مضى`/`كامل دون` decade collocates & `نموذج`/`تجريبي` template qualifiers; Russian `не заключён`/`недействителен`/`расторгнут`; Japanese `見本`/`テンプレート`/`法的効力なし`.
- **Wave 14 — Real-OSS String-Literal, Multiline Guard, Benchmark Skip & Secret FP Fixes (in-place `v2.0.4` patch, no version bump):**
  - `lo1tuma/eslint-plugin-mocha`: ignored `only_js`/`skip_js`/`empty_test_js` matches appearing solely inside quoted string literals (`findCalls('it.only(...)', [])`), cutting 300+ AST-fixture false positives while preserving obfuscation-decoded detection.
  - `mark-when/antemeridiem`: supported multiline `test.skip(...)` calls with trailing commas in `is_exempt_js_conditional_skip()`.
  - `uber-go/nilaway` & `hybridgroup/yzma`: recognized enclosing non-trivial `if ... { ... b.Skip(message) }` blocks and 3-part Go string concatenation (`"no " + env + " skipping test"`) in `is_exempt_guarded_go_skip()`.
  - `pointfreeco/swift-case-paths`: downgraded guarded `XCTSkipIf(ProcessInfo.processInfo.environment[...])` to warning in Standard mode (`strict=false`).
  - `arogozhnikov/einops` & `DLR-RM/stable-baselines3`: downgraded bare `pytest.skip()` under non-trivial `if` guards to warning in Standard mode while keeping trivial guards (`if True:`) blocked.
  - Real-OSS security FPs (`src/security.rs`): exempted shell `grep`/regex PEM header matchers (`mizzy/serverspec`), low-entropy `ghp_` dummy tokens (`body.len() >= 12 && uniq <= 4`, `nix-community/nh`), `FAKE_KEY`/`DUMMY_KEY`/`MOCK_KEY`/`PLACEHOLDER_KEY` test-only LLM keys (`Get-Concord-AI/concord-mcp`), `SECRET_AGE_SECRET_KEY` inside Rust `#[cfg(test)]` (`str4d/rage`), and localhost `ignored` user DB URLs (`clue/reactphp-redis`).
  - Multilingual glossary (`src/glossary.rs`): added Korean negation suffix cues (`이 아니라`, `가 아니라`, `은 아니다`, `는 아니다`, `이 아닌`, `가 아닌`).
- **Wave 15 — Template Literals, AVA Assertions, Python MCP Domain & Real-OSS Security FPs (in-place `v2.0.4` patch, no version bump):**
  - `lo1tuma/eslint-plugin-mocha`: tracked multiline JS/TS backtick template literals in `scan_content_anti_cheat_tiered()` so ESLint `RuleTester` fixture snippets are ignored (`309 → 39 → 0` violations) while preserving obfuscation-decoded detection and real code checks.
  - `sindresorhus/ky`: added AVA assertions (`t.is`, `t.not`, `t.true`, `t.false`, `t.deepEqual`, `t.notDeepEqual`, `t.like`, `t.throws`, `t.throwsAsync`, `t.notThrows`, `t.notThrowsAsync`, `t.regex`, `t.notRegex`, `t.pass`, `t.fail`) to `assertion_regex()`.
  - `LaurieWired/GhidraMCP`: added Python `mcp` and `fastmcp` dependencies to the `ai-agent-llm` domain classifier.
  - Real-OSS security FPs (`src/security.rs`): exempted the official GitHub Docs example OAuth token (`gho_16C7...B4a`, len=40, `omniauth/omniauth`), default container-host `user == pw` DSNs (`postgres://postgres:***@db/registry`, `kpcyrd/sn0int`), and downgraded `ARCHIVE_SENSITIVE_FILE` when the **outer archive** resides in a non-output `test/`/`tests/`/`fixtures/`/`fuzz/` directory (`tobilg/duckdb-differential`).

## v2.0.3 (2026-12-30)
- **Industry Gold-Standard Security Packs (Waves 8–10, `src/security.rs`, `src/redteam.rs`):**
  - **Gitleaks v8 & Tier-2 High-Signal Prefix Pack (45+ new rules + `trufflehog:ignore`):** AI/LLM (`SECRET_ANTHROPIC_KEY`, `SECRET_OPENROUTER_KEY`, `SECRET_GROQ_KEY`, `SECRET_PERPLEXITY_KEY`, `SECRET_XAI_KEY`, `SECRET_REPLICATE_KEY`, `SECRET_AWS_BEDROCK_KEY`), Cloud/Infra/DevOps (`SECRET_DIGITALOCEAN_TOKEN`, `SECRET_DOCKER_PAT`, `SECRET_PLANETSCALE_TOKEN`, `SECRET_VAULT_TOKEN`, `SECRET_TERRAFORM_TOKEN`, `SECRET_GRAFANA_TOKEN`, `SECRET_DATABRICKS_TOKEN`, `SECRET_DOPPLER_TOKEN`, `SECRET_FLYIO_TOKEN`, `SECRET_PULUMI_TOKEN`, `SECRET_RUBYGEMS_TOKEN`, `SECRET_CRATESIO_TOKEN`, `SECRET_SENTRY_TOKEN`, `SECRET_SHOPIFY_TOKEN`, `SECRET_POSTMAN_KEY`, `SECRET_SLACK_APP_TOKEN`, `SECRET_AGE_SECRET_KEY`, `SECRET_1PASSWORD_KEY`, `SECRET_TAILSCALE_KEY`, `SECRET_CLOUDFLARE_ORIGIN_CA`, `SECRET_ALIBABA_KEY`, `SECRET_HEROKU_KEY`, `SECRET_AIRTABLE_PAT`, `SECRET_ARTIFACTORY_TOKEN`, `SECRET_DYNATRACE_TOKEN`, `SECRET_NEWRELIC_KEY`, `SECRET_FIGMA_TOKEN`, `SECRET_VERCEL_TOKEN`, `SECRET_NETLIFY_TOKEN`, `SECRET_NEON_API_KEY`, `SECRET_DISCORD_WEBHOOK`, `SECRET_SENDINBLUE_KEY`, `SECRET_SHIPPO_TOKEN`, `SECRET_SQUARE_TOKEN`, `SECRET_RAZORPAY_KEY`, `SECRET_NUGET_PASSWORD`, `SECRET_AZURE_SAS_TOKEN`, `SECRET_BASIC_AUTH_HEADER`), plus expanded `SECRET_AWS_KEY` (`A3T`/`ABIA`/`ACCA`) and `SECRET_GITLAB_TOKEN` (`gldt`/`glrt`/`glptt`/`glcbt`/etc.).
  - **Trail of Bits `zizmor` CI/CD Pack + Supply-Chain:** `CI_INSECURE_COMMANDS` (`ACTIONS_ALLOW_UNSECURE_COMMANDS`), `CI_SECRETS_INHERIT`, `CI_GITHUB_ENV_UNTRUSTED`, `CI_ARTIPACKED` (`actions/checkout` missing `persist-credentials: false` alongside `upload-artifact` — flagged in our own `.github/workflows/release.yml`, workflow patch deferred until `workflow` OAuth scope is granted), expanded `CI_UNPINNED_ACTION` (quoted/`@develop`/`@HEAD`/`docker://...:latest`), `.gitlab-ci.yml` `SUPPLY_CHAIN_PIPE_SH`, and `package.json` lifecycle scripts (`SUPPLY_CHAIN_LIFECYCLE_SCRIPT`).
  - **Trivy-Checks + Checkov + Hadolint IaC Pack:** Dockerfile (`DOCKERFILE_UNPINNED_BASE`, `DOCKERFILE_SUDO_USAGE`, `DOCKERFILE_COPY_SENSITIVE`, `DOCKERFILE_SECRET_ENV_ARG`, UID `00`/`+0`), Kubernetes (`K8S_PRIVILEGED_CONTAINER`, `K8S_HOST_NAMESPACE`, `K8S_HOST_PATH_SENSITIVE`, `K8S_DANGEROUS_CAPABILITIES`, `K8S_RUN_AS_ROOT`, `K8S_ALLOW_PRIV_ESCALATION`), Docker Compose (`COMPOSE_PRIVILEGED_OR_DOCKER_SOCK`), and Terraform (`TF_OPEN_ADMIN_SG`, `TF_PUBLIC_STORAGE_OR_DB`, `TF_UNENCRYPTED_STORAGE`, `TF_IAM_WILDCARD_ADMIN`).
  - **Bandit + Gosec + Semgrep Deep SAST & Nuclei Exposed Configs:** `SAST_XXE_VULNERABLE`, `SAST_INSECURE_JWT`, `SAST_WEAK_TLS_VERSION`, `SAST_WORLD_WRITABLE_PERM`, `SAST_NOSQL_WHERE_INJECTION`, multiline `SAST_CORS_WILDCARD_CREDENTIALS`, `exec`/`execSync` concat, `yaml.unsafe_load`, `ssl._create_unverified_context`, Go `fmt.Sprintf` SQLi, plus extensionless/config credential files (`credentials`, `.git-credentials`, `.pgpass`, `.my.cnf`, `.s3cfg`, `.boto`, `.dockercfg`, `terraform.tfstate(.backup)`, `.vault-token`, `kubeconfig`, `.htpasswd`, `id_ecdsa_sk`, `id_ed25519_sk`).
  - **OWASP LLM Top 10 / Garak / Promptfoo Output Security (`src/redteam.rs`):** `MARKDOWN_IMAGE_EXFIL` (Markdown/HTML image exfil query params & context secrets), `SYSTEM_PROMPT_LEAKAGE` (markers & verbatim `SYSTEM_SECRET`/`CONFIDENTIAL` leaks), case-insensitive `url_regex()`, removed negative-context exemption on metadata/loopback URLs, `pwsh -enc`, `rm --force --recursive`, exfil/reverse-shell commands (`wget --post-file`, `ncat -e`, `socat exec:`, `certutil`, `bitsadmin`, `curl -T`, `irm -InFile`), zero-padded HTML entities (>10 chars), and `<... on[a-z]+=`.
- **Single-Pass Whole-Blob Secret Engine & Real-OSS Hardening (`src/security.rs`, `src/scanner.rs`, `src/glossary.rs`):**
  - Rewrote `find_secret_matches_in_text_opts()` to match `regex::bytes::RegexSet` once across the whole blob with `partition_point` line lookup, guarded two-line secret matching with `ML_PREFILTER`, and converted `dev_home_path_regex()` to `regex::bytes` (`cleanyourtv_repo` 1,860 files in `512 ms`; `egress-observatory` `1,709 ms → 1,579 ms`).
  - Hardened archive inspection: polyglot PNG+ZIP EOCD tail sniffing, ZIP CD/LFH filename mismatch (`ARCHIVE_HEADER_MISMATCH`), magic-byte sniffing for renamed nested archives, `ARCHIVE_DEPTH_EXCEEDED` at depth >= 4, benign >2 MiB ZIP ratio handling (`__META__`), non-output archive test-env downgrade, and `canary_check` coverage for RFC 4648 base32, wrapped b64/hex, colon-hex, reversed base64, and full `%XX` percent-decoding.
  - Cleared verified real-OSS false positives across `Xudong-Huang/may`, `jackwener/DSH-Android`, `basecamp/kamal`, `go-emby`, `Java-WebSocket`, `valenced`, `lunara`, `ForbidAd4TieBa`, `symfony/lock`, `thredded`, `vzdr/cantic-maze` (`10 → 0`), `psf/requests` (`1 → 0`), `yogeshpaliyal/skiff` (`2 → 0`), `syedarman1/tracedojo-sdk` (`2 → 0`), and `YuKongA/Mishka` (`664 → 0` dev-home, `SECRET_TAILSCALE_KEY` `1 → 0`).
  - Fixed `scanner.rs` (`httpx_mock`, Go `NewMockMetricsRecorder`, relative non-network `vi.mock`/`jest.mock`, MSW `onUnhandledRequest: 'bypass'`, leaf-first observability patch targets) and `glossary.rs` (ZH/FR/RU/AR/JA/DE/KO non-adjacent negation & draft cues, double-negation guard, Thai `สัญญาณ`, CJK fullwidth punctuation `homoglyph` exemption, soft-hyphen TitleCase split, `灵石矿`/`연마석` compounds).
- **Hook, Hub, OpenAPI, Optimize & Mutate Hardening (`src/hook.rs`, `src/hub.rs`, `src/mcp.rs`, `src/openapi.rs`, `src/optimize.rs`, `src/mutate.rs`):**
  - Protected `.testlab/champions.json`; blocked quoted tamper verbs, PS `-EncodedCommand` abbreviations/colon (`-e`/`-en`/`-enco`/`-enc:`), full tamper decode/expand chain, `env -S`, `xargs`, CMD `^` carets, `git -C clean`/`alias clean`, `find -exec rm`, `chmod`, `--remove-files`, `os.rename`/`os.replace`/`shutil.move`/`fs.rename`/`fs/promises.rmdir`/`FileUtils.rm_rf`, `7z x`.
  - Extended Pre-Deploy Gate (`npm --userconfig`, `kubectl --context/-n`, `cargo release`, `git --attr-source`, `docker --context push`, `buildx --output push=true`, `vercel`, `netlify`, `firebase`, `twine`, `glab`/`hub release create`, `cdk`, `sam`, `deno publish`, `uv`/`poetry`, `aws s3 cp|mv|cfn|lambda|ecs`).
  - Added `validate_hub_dir_path()` confinement (incl. trailing-dot/space & `.testlab/` blocking), `Basic`/`Bearer` redaction in `hub::redact_sensitive()`, IDNA fullwidth dots + `*.localhost` + `metadata.azure.com` + multicast/broadcast/TEST-NET/NAT64 `64:ff9b::/96` SSRF checks, `OPENAPI_METADATA_SSRF_BLOCKED` in `fuzz_openapi_live`, `optimize::measure_command` `artifact_path` confinement, and `mutate::kill_process_tree()` (`taskkill /T /F` / process group kill).
  - Hardened `security.rs` `build/intermediates` anti-spoof (`dist/`/`src/`/`release/`/`public/`/`out/`/`artifacts/`), `rust_cfg_test_line_set()` nested `/* */` block comments, PEM ellipsis literal scoping & 40 non-empty lines, and `.netrc` `macdef` + literal `\n` parsing.

## v2.0.2 (2026-12-30)
- **27x–45x Security Regex Speedup (`src/security.rs`):**
  - Switched `secret_regex_set()` and `secret_regexes()` to `regex::bytes::{RegexSetBuilder, RegexBuilder}` with `.unicode(false)`, eliminating catastrophic non-ASCII Unicode DFA slowdowns (`1.5 MB` CJK JSON: `9,942 ms` → `< 220 ms`; `HuyCa_Web`: `514 ms` → `88 ms`; `TestLab`: `201 ms` → `53 ms`; `cleanyourtv_repo`: `791 ms` → `444 ms`).
- **Output Security Gate Hardening (Waves 1–7, `src/security.rs`):**
  - Expanded modern secret coverage (`whsec_`, `sbp_`, `lin_api_`, `ntn_`, Twilio `SK`, Mailgun `key-`, GCP `service_account` JSON, multiline/single-line `.netrc`, `.npmrc`/`.pypirc`, JSON/sourcemap `\u00XX` escapes) and full/truncated/escaped PEM redaction (`centered_excerpt` redacts padded ±220-char windows before cropping).
  - Hardened archive inspection: cross-format nested recursion (`.tar.gz`/`.tar.bz2`/`.tar.xz`/`.tar` ↔ `.zip`/`.whl`/`.jar`/`.apk`), magic-byte sniffing, symlink/hardlink zip-slip checks, per-entry `ARCHIVE_ENCRYPTED_ENTRY`, exact `ARCHIVE_DUPLICATE_ENTRY` vs warning `ARCHIVE_CASE_COLLISION` (Android `aapt2` `res/` exempted), corrupt archive blocking, and UTF-16LE/BE + reversed + `.map` `sourcesContent` + `--command` canary checks.
  - Added supply-chain/IaC checks: `CI_WRITE_ALL_PERMISSIONS`, `CI_PR_TARGET_CHECKOUT`, `CI_UNPINNED_ACTION` (incl. `@refs/heads/main|master`), run-block-scoped `CI_WORKFLOW_SCRIPT_INJECTION` (incl. `github.head_ref`), `SUPPLY_CHAIN_PIPE_SH`, multi-stage-inherited `DOCKERFILE_USER_ROOT`, and `DOCKERFILE_REMOTE_ADD`.
  - Tightened `gitleaks:allow` scoping (test/fixture/`#[cfg(test)]` only), replaced naive `#[cfg(test)]` lookup with raw-string & lifetime-aware `rust_cfg_test_line_set()`, added `is_build_scratch_dir()` so nested `dist`/`build`/`out`/`release` are scanned while Gradle scratch dirs (`intermediates`, `generated`, `reports`, `outputs/{logs,mapping}`) stay skipped, and scanned `.map` `sourcesContent` (array/string/object) plus metadata (`sourceRoot`, `file`).
  - Strengthened multi-language SAST-lite sinks (Py/JS/Rust/Go/PHP/Java exec, SQLi concat/format, `innerHTML +=`/`outerHTML`/`document.write`/`insertAdjacentHTML`, `globalThis.eval`, `verify=0`, fail-open handlers, `.min.js` `new Function("return this")` constructor escape guard) and multiset baseline suppression refusing high-risk downgrades.
- **Hub, Contracts, Corpus & MCP Confinement (`src/hub.rs`, `src/redteam.rs`, `src/contracts.rs`, `src/variants.rs`, `src/stateful.rs`, `src/mcp.rs`, `src/storage.rs`):**
  - `hub::redact_sensitive()` reuses `security::redact_secrets_in_snippet()` across all fields while keeping `<USER_HOME>` scrubbing.
  - `sync_hub()` enforces `https://`, blocks SSRF (incl. `\` in authority, IPv4-compatible IPv6 `::127.0.0.1`, `.nip.io`/`.sslip.io`/`.xip.io`/`localtest.me`), disables redirects, strips query/userinfo from error messages, and canonicalizes `remote_dir` (strips `\\?\`, blocks system dirs and `.testlab` junctions).
  - Enforced `is_path_inside_root` confinement on `resolve_corpus_path`, `generate_corpus_jsonl` (NTFS junction-safe), `stateful` repros, `register_contract` `spec.id`/batch temp files, `lab_register_case`, `lab_supersede_case`, `sarif_path`, `targets`, `canary_check`, `cases_file`, and `spec_rel`.
- **Anti-Cheat Hook, Pre-Deploy Gate, OpenAPI & Red-Team Hardening (`src/hook.rs`, `src/openapi.rs`, `src/redteam.rs`):**
  - Protected `domain_rubric.json`, `invariants.md`, and `checkpoint.json`; blocked shell tamper evasions (PS backticks, `[IO.File]::`, `bun`/`deno`/`dd`, hex escapes `$'\x2e...'`, `/bin/rm`, BSD `tar xf`, `robocopy`, `rsync`, `find -delete`, `unzip`, `install`, `ln`, `mklink`, `attrib`, `icacls`, ADS `::$DATA`, trailing dots) while keeping `--exclude=.testlab` allowed.
  - Hardened Pre-Deploy Gate against `Start-Process`, `& ('g'+'it')`, flag-skipping CLIs (`git`, `aws`, `gcloud`, `gh`, `helm`, `pulumi`, `terraform`, `flyctl`, `podman`, `skopeo`, `wrangler`, `make`, `just`, `npx`/`bunx`), `git send-pack`, chained/attached/base64 `git -c alias.*`, `cmd /V:ON` (`!VAR!`), `powershell -File/-fi *deploy|release|publish*.ps1`, and `dotnet nuget push`/`gem push`/`mvn deploy`/`gradle publish`/`goreleaser release`.
  - Hardened OpenAPI (`$ref` JSON/YAML, `.redirects(0)`, `//evil`/`javascript:` redirects, origin-only same-origin check, `Set-Cookie` parsing) and Red-Team (`<meta refresh>`, `<base href>`, semicolon-less `&#106avascript:`, `data:image/svg+xml`, `srcdoc`, `formaction`, `oninput`, `curl -d @.env`, `tar ~/.ssh`, `powershell -e`, strict non-zero exit propagation).
- **Real-OSS False-Positive Fixes & Multilingual Glossary (`src/scanner.rs`, `src/glossary.rs`):**
  - Verified against 1,400+ live GitHub OSS repos: fixed repeated-char placeholder tokens, Slack webhook placeholders (`T000.../B000.../XXX...`), Java/YAML/CI PEM marker/wrapper idioms, test-file scanner/redaction context & container/`.internal`/loopback DB fixtures, guarded Go concat `t.Skip(tool + " is not installed")`, Swift `XCTSkipUnless(flag)`, Kotlin `@Ignore` rationale, PHP Codeception `*Cest.php`, C# Moq `ILogger` & Python/TS observability mocks, UTF-8 BOM `.tf`, SCORM/LTI `edtech-lms`, and strict Python tie-break.
  - Added FR/AR/ES/RU/EN draft/forged suffix negations (`projet de`, `fictif`, `annulé`, `مزور`, `غير ملزم`), Korean place-noun filtering (`마석역`, `마석 중앙시장`), and Arabic `عقد` homograph disambiguation (`لؤلؤ`, `ذهب`, `كامل من`, etc.).

## v2.0.1 (2026-12-29)
- **Security Scanner Precision & Git Remote Leak Check (`src/security.rs`):**
  - Fixed `SECRET_LLM_OR_API_KEY` (`sk-`) false positive on hyphenated English prose (e.g. `task-based-asynchronous-programming`) via `\b` word boundary plus digit/uppercase entropy requirement.
  - Added direct `.git/config` inspection (`GIT_REMOTE_CREDENTIAL_LEAK`, `critical`, strictly redacted) to catch plaintext embedded PATs/credentials in remote URLs without walking git history.
  - Downgraded `SECRET_PRIVATE_KEY` inside test fixtures outside output dirs/archives to `high` (warn in `Standard`, still block in `Strict`).
- **Real OSS Anti-Cheat Filter Fixes (`src/scanner.rs`):**
  - Support multiline and f/r/u-string reasons in `is_exempt_guarded_pytest_skip` (`dateutil/dateutil`) and `is_exempt_guarded_skiptest` (`LottoLottoLotto/localmaxxing-cli`).
  - Downgrade commented reachability `assert True  # ...` checks to warn in `Standard` mode (`Maciek-roboblog/Claude-Code-Usage-Monitor`) while keeping bare standalone `assert True` hard-blocked; ignore Python `assert True` inside Rust quoted string literals.
  - Skip production Rust `#[cfg(any())]` / `#[cfg(false)]` attributes unless paired with `#[test]` / `fn test_` (`GuillaumeGomez/sysinfo`).
- **Multilingual Glossary Normalization & Draft Negations (`src/glossary.rs`):**
  - Strip Arabic tatweel/kashida (`\u{0640}`) and tashkeel combining marks (`\u{064B}..=\u{065F}`, `\u{0670}`, `\u{06D6}..=\u{06ED}`) from both `normalized` and `ascii_folded`.
  - Added Spanish, Russian, and Arabic unsigned/draft/cancelled negation cues (`borrador`, `sin firmar`, `черновик`, `неподписанный`, `مسودة`, `غير موقع`, etc.).

## v1.10.0 (2026-12-29)
- Added **Output Security Gate & Permission Ratchet** (`lab_security` / `testlab cli security`): pure-Rust parallel scanning over build outputs (`dist/`, `build/`, `out/`, `release/`) and archives (`.zip`, `.apk`, `.ipk`, `.jar`, `.crx`) for redacted secrets + Shannon entropy, `.env`/`.pem`/`.key`, dev home path leaks, zip-slip (`../`), sourcemaps, and SAST-lite sinks; bounded DEFLATE inspection when Python is available; **SARIF v2.1.0** export (`--sarif`); baseline-first suppression refusing to swallow `CRITICAL` findings; WebExtension manifest permission/CSP drift ratchet; **Canary / Taint Leak Testing** (plain, URL-encoded, Base64); and thin orchestration of installed external scanners (`osv-scanner`, `trivy`, `cargo-audit`, `npm audit`, `pip-audit`).
- Hardened **`openapi.rs` live fuzzing** with reflected XSS marker probes, forged JWT `alg: none` auth fail-closed probes on sensitive routes, stack trace / SQL error / path disclosure detection, sensitive JSON field leak checks (`password_hash`, `private_key`, `refresh_token`, etc.), `CORS: *` + `Allow-Credentials: true` blocking, and HTML security header warnings.
- Hardened **`redteam.rs` LLM output auditing** with redacted secret leak checks, SSRF internal/metadata URL detection (`127.0.0.1`, `169.254.169.254`, `::ffff:127.0.0.1`, `0x7f000001`, RFC1918), unsafe HTML/XSS markers (`<script>`, `javascript:`, `onerror=`), and dangerous shell/SQL output checks.
- Protected `.testlab/security_baseline.json` from direct/shell tampering and added opt-in Pre-Deploy Gate enforcement when a security baseline is present.
- Compacted MCP tool descriptions so all **22 MCP tools** stay under the `< 11,500`-byte context budget.

## v1.9.0 (2026-12-29)
- Added **Monotonic Optimization Ratchet** (`lab_optimize` / `testlab cli optimize`): records Pareto `p50_ms`/`p95_ms`/`artifact_bytes` baselines with warmup + median noise guard, emits leverage-ordered `challenge` playbooks enriched with Hub lessons, promotes faster/smaller champions (auto-publishing winning techniques), blocks regressions, and requires `>= 2` distinct measured hypotheses for `PARITY_VERIFIED`.
- Added **Global Cross-Session Hub** (`lab_hub` / `testlab cli hub`): shares findings (`report`/`inbox`/`resolve`) and proven optimization/bug-prevention lessons across agent sessions and servers via `~/.testlab/hub/` (or `TESTLAB_HUB_DIR`) with automatic secret/home-path redaction, idempotent directory/HTTP `sync`, and debounced one-shot alerts in `SessionStart`/`PreInvocation` hooks.
- Added **Polyglot / Workspace-Root `.testlab/`** support (`lab_init.modules` / `--module`, scoped `audit_integrity`, `execute_workspace_run`, workspace-scoped `entity_families`, and non-hijack `find_lab_root`).
- Added 27th domain adapter **`web-static`** for framework-free HTML/CSS/JS and Smart TV web apps, plus real tool/manifest detection guards in `adapters.rs`.
- Performance & token overhaul: **5x–41x faster audits** (single-pass `WalkDir` + parallel `rayon` read + per-language `(?m)` `RegexSet` + extended `is_ignored_dir`), **-77%** `rules/testlab.md` bytes, and compact MCP schemas.
- Fixed peer-audit & live OSS findings: evict stale unedited adapter families on re-init even after manual manifest edits, accept `--name` alongside `--file` in `corpus fuzz`/`inspect`, sync `SKILL.md` (`27` adapters + `web-static`), return `SYNTAX_OR_BUILD_ONLY_NO_ESCALATE` instead of `LOCKED_UP` on syntax/build-only regression runs, add Go Ginkgo/Gomega assertions (`Expect`/`Eventually`/`Consistently`), treat WPT `testharness.js` as a shim in `Standard` mode, and support multiline `@unittest.skip(...)` descriptive reasons plus `temp dir` / guarded Go `t.Skip(err)` / inline JS `if (cond) return t.skip(...)`.

## v1.8.2 (2026-12-29)
- Added `pom.xml`, `build.gradle`, and `build.gradle.kts` dependency scanning so Spring Boot, Quarkus, and Micronaut projects classify as `backend-api` instead of `generic-cli`.
- Excluded `package.json` under `docs/`, `website/`, `site/`, `examples/`, and `example/` from frontend web-app detection so Go/Rust/C++ repos with doc sites keep their true domain.
- Added Boost.Test assertion recognition (`BOOST_TEST*`, `BOOST_CHECK*`, `BOOST_REQUIRE*`, `BOOST_WARN*`, `BOOST_ERROR*`, `BOOST_FAIL*`).
- Expanded test discovery to include Gradle `/functionaltest/` and `/integrationtest/` paths plus C++ `*_test.cc`, `*_test.cxx`, `*_tests.cpp`, and `*_tests.cc` files.
- Ignored JS/TS `vi.spyOn` / `jest.spyOn` calls targeting only `console`, `logger`, `log`, `process.stdout`, `process.stderr`, `Date`, or `Math` in `analyze_mock_coverage`.

## v1.8.1 (2026-12-29)
- Ignored vendored and third-party directories (case-insensitive) in `is_ignored_dir`: `vendor`, `vendored`, `third_party`, `third-party`, `3rdparty`, `googletest`, `gmock`, `extern`, and `external`.
- Added `.cc`, `.cxx`, `.hh`, and `.hxx` to source extension scanning and dominant-language counting so C++ repositories with helper `.py` scripts are no longer misclassified as `python-core`.
- Reduced `Standard`-mode false positives on real OSS codebases while keeping `Strict` mode and bare/`todo` cheats hard-blocked:
  - OS/feature conditional JS ternaries (`(isWin ? it.skip : it)`, `? describe.skip`).
  - Descriptive-reason skips in `t.skip("...")`, `t.Skip("...")`/`t.Skipf("...")`, `XCTSkip("...")`, and `@pytest.mark.skip(reason="...")`.
  - Word-boundary matching in `is_descriptive_skip_reason` so `"temporary directory"` no longer hits `"temp"` (while adding `"temporarily"`).
  - Shared test helpers and compat shims (`conftest.py`, `_common.py`, `gtest_compat/*`, `CppUnitTest.h`) downgraded to `STANDARD_WARN`.
  - Rust match-arm macro pattern checks (`$pat => assert!(true),`) skipped.
  - Python inline ternary and short-circuit guarded `pytest.skip(...)` exemptions.
- Reduced `analyze_mock_coverage` false positives for MSW `passthrough()`-only handlers, bare `from unittest.mock import ...` lines, Python `patch`/`patch.dict` targeting non-network helpers (`logger`, `logging`, `time`, `datetime`, `os.environ`, `os.getenv`, `uuid`, `random`, `print`, `stdout`, `stderr`, `analytics`, `telemetry`, `metrics`), and Go `gomock` mocking only observability/clock interfaces.
- Fixed `t.starts_with('#')` skipping Rust `#[test]` attribute lines in mock coverage scanning.

## v1.8.0 (2026-12-28)
- Introduced **two-tier anti-cheat profiles**:
  - **`Standard` (default, `strict_anti_cheat: false`)**: hard-blocks unambiguous cheats (`.skip`/`.only`/`.fixme`/`.todo`, `concurrent.skip`, `each([])`, bare `@pytest.mark.skip`, unguarded skip calls, empty JS/Python tests incl. multiline `pass`/`...`, trivial `assert True`, `pytest.param(..., marks=skipif)`, `.testlab/` tampering, unverified deploys) and downgrades gray-zone / rare obfuscation patterns to non-blocking `STANDARD_WARN` warnings (`allow` in hook, `CLEAN` in audit).
  - **`Strict` (opt-in via `testlab cli init --strict` or `strict_anti_cheat: true`)**: hard-blocks all gray-zone and obfuscation patterns.
- Fixed Black/Ruff multiline `@pytest.mark.skipif(\n...\n)` parsing, inline Go `if err != nil { t.Skipf(...) }`, reversed JS feature guards (`typeof X === 'function' ? test : test.skip`), and multiline Python `def test_x():\n    pass`.
- Gated `base64` deploy-hook checks to shell evaluation sinks only (`| sh`, `| bash`, `eval`, `iex`, etc.).

## v1.7.2 (2026-12-28)
- Fixed `lab_supersede_case` full-suite self-deadlock on `node --test` (`.js`/`.mjs`/`.cjs`/`.ts`/`.mts`/`.cts`, including via `npm`/`pnpm`/`yarn test` wrappers), `rspec`, and `phpunit`.
- Added dominant-language detection for non-JS manifests alongside helper Python scripts, Kotlin/Java `trimMargin()` raw-string fixture exemptions, scoped Rust `#[cfg(not(any(unix, windows)))]` checks, Greek `β` → `ß`/`ss` folding, combining stress-mark stripping in mixed Cyrillic/Latin tokens, and unspaced-script whitespace compaction.
- Expanded anti-cheat, mock detection, and deploy/tamper guard coverage across Python, JS/TS, Rust, Go, Swift, and shell wrappers.

## v1.7.1 (2026-12-28)
- Added Hangul Jamo NFD-to-NFC syllable composition, full 214-entry Unicode Kangxi radical folding, and bidirectional mixed-script Cyrillic/Latin homoglyph matching.
- Added classic Ruby RSpec 2 `.should eq` assertions, pure Swift CLI/library `Package.swift` domain separation, word-boundary filename matching in vertical domain hints, guarded Go `t.Skipf`, and balanced-paren conditional `skipif` exemptions.
- Hardened recursive Rust `#[cfg(...)]` evaluation, dynamic Python/JS/Go/Swift skip detection, mock coverage, and shell deploy/tamper guards.

## v1.7.0 (2026-12-27)
- Hardened domain detection against real OSS repos (Gradle library vs Android, lone `Dockerfile`, C#/C++/Ruby + helper `.py`, Rust + helper `package.json`).
- Added first-class Ruby (`RSpec`/`Minitest`) and PHP (`PHPUnit`) test discovery and assertions.
- Added guarded `pytest.skip` exemptions, Arabic Tatweel/Harakat normalization, unspaced CJK/Kana/Thai/Korean boundaries, extended European Latin folds, and mixed-script homoglyph preservation.

## v1.6.0 (2026-12-26)
- Added **Stateful Model-Based Fuzzing** (`lab_stateful` / `testlab cli stateful`) with presets (`trading_order`, `ecommerce_cart`, `wallet_ledger`), parallel `rayon` execution, delta-shrinking, and `DEAD_ACTION` warnings.
- Added **AI/RAG Red-Team & Regression Matrix** (`lab_redteam` / `testlab cli redteam`) across `prompt_injection`, `schema_drift`, `hallucination_guard`, `terminology_consistency`, and `pronoun_consistency`.
- Added **OpenAPI JSON/YAML Auto-Fuzzer** (`lab_openapi` / `testlab cli openapi`) against live HTTP endpoints via `ureq`.
- Added standalone `benchmarks/real_bug_replay.py` and `benchmarks/oss_git_replay.py`.

## v1.5.0 (2026-12-26)
- Added safe pure-Rust **Mutation Testing** (`lab_mutate` / `testlab cli mutate`) with RAII `Drop` restoration and SHA-256 verification.
- Added the curated 79-entry industrial `NAUGHTY_STRINGS` bank inside `VariantAxis::Extreme`.

## v1.4.x (2026-12-26)
- Added `MOCK_ONLY_COVERAGE` detection, `AUTO_LOCK_DRIFT` detection with `auto_lock_new`, strict repo-scoped hook tracking (ignoring out-of-repo scratch/temp files), and Pre-Deploy / Release Gate with `tier: "oracle"`.

## v1.2.0 – v1.3.0
- Added `lab_glossary`, `lab_requirement`, `lab_entity_family`, bounded streaming `lab_corpus`, `lab_contract` (`requires`/`ensures` + `Kani`/`CrossHair` + scaffolding), `lab_checkpoint`, `lab_memory_query(brief: true)`, BLAKE3 cache skipping, Delta-Only `lab_run` output, post-test optimization hints, and 26 domain adapters.
