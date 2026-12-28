# TestLab

**Build the testing laboratory *before* the product exists.**

*Workflow skills teach agents discipline. **TestLab enforces it deterministically in Rust (~9 ms).***

[![CI](https://github.com/uhg031486-hub/TestLab/actions/workflows/ci.yml/badge.svg)](https://github.com/uhg031486-hub/TestLab/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/tag/uhg031486-hub/TestLab?label=version&color=blue)](https://github.com/uhg031486-hub/TestLab/tags)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/built%20with-Rust-orange.svg)](Cargo.toml)
[![MCP Tools](https://img.shields.io/badge/MCP-19%20tools-purple.svg)](#19-mcp-tools)
[![Domain Adapters](https://img.shields.io/badge/adapters-26%20domains-teal.svg)](#26-shipped-domain-adapters-adaptersjson)

![TestLab Demo](assets/demo.gif)

TestLab is a single-binary, agent-agnostic **Rust** testing laboratory (`MCP Server` + `~9 ms` lifecycle hooks + `CLI`) designed for AI coding agents (**Claude Code**, **Cursor**, **Codex CLI**, **Antigravity**, and any stdio MCP host).

AI coding agents fail in predictable ways on real projects:
1. They jump straight into writing product code with no verification harness or clear domain invariants.
2. They write shallow happy-path tests — or worse, add `.skip`, `#[ignore]`, or comment out assertions to fake green builds.
3. They forget prior requirements and user-explained terminology after context compaction (`/compact`) or long multi-turn sessions.
4. They fix a bug on **Entity A**, then repeat the exact same mistake on sibling **Entity B**.
5. They dump thousands of lines of raw test logs into the chat window, burning tokens and degrading reasoning quality.

TestLab fixes those failure modes deterministically **outside the LLM**, using one lightweight Rust binary and a persistent `.testlab/` folder inside your repo.

---

## Pillar 1: Lab-First Engineering (Tests Before Product Code)

Instead of bolting tests onto AI-generated code after bugs appear, TestLab flips the order:

```text
  lab_init (domain adapter + ratchet floor)
     │
     ▼
  Domain Rubric, User Glossary & Requirements
  (lab_save_domain_rubric · lab_glossary · lab_requirement)
     │
     ▼
  Multi-Faceted Red Tests + 6-Axis Horizontal Corpus
  (lab_register_case · lab_corpus)
     │
     ▼
  Product Code Implementation
  (hooks block .testlab/ tampering & anti-cheat edits in ~9 ms)
     │
     ▼
  Execution, SHA-256 Lock & Cross-Entity Guard
  (lab_run · lab_entity_family · lab_stress)
     │
     ▼
  Post-Test Code Optimization Loop
  (PERF_REGRESSION · THROUGHPUT_DROP · hotspot scanner)
```

- **Greenfield projects:** Call `lab_init` before writing line 1 of product code. TestLab sets up `.testlab/` with domain invariants, hazards, tiered commands, and a strictness ratchet (`Level 1 → 4`) that only tightens as your codebase grows.
- **Brownfield / existing repos:** Opt-in safely with `lab_init(brownfield: true)`. TestLab snapshots and SHA-256 locks your existing passing tests as the baseline floor, then enforces *Touch-It-Test-It* for every new change without blocking quick fixes on untouched legacy repos.

---

## Pillar 2: Built to Make AI Better & Save Tokens

Every tight feedback loop in TestLab is engineered to **keep context small** and **eliminate wasted debug turns**:

| Optimization | Without TestLab | With TestLab v1.2.0 |
| :--- | :--- | :--- |
| **Delta-Only Test Output** (`lab_run`) | Raw `pytest` / `vitest` / `cargo test` dumps **2,000–15,000 tokens** into context (re-sent on every subsequent turn). | **~35 tokens** compact JSON on `PASS`; caps concise failures on `FAIL` and saves the full log to `.testlab/last_run.log`. |
| **Scoped Brief Memory** (`lab_memory_query`) | Agent re-reads 5–10 source files to remember old rules. | Defaults to `brief: true` with `target_files` filtering (~120–200 tokens) returning only relevant locked cases, invariants, and active checkpoint. |
| **Compact-Proof Continuity** (`lab_checkpoint` + `PreInvocation`) | Users avoid `/compact` out of fear the agent will forget requirements, letting context bloat past 300k tokens. | Save a tiny `.testlab/checkpoint.json` (`<= 200` tokens) and compact early. `PreInvocation` detects the step-count drop and auto-rehydrates the lab digest once (debounced, zero spam). |
| **Cold Archiving** (`.testlab/archive.jsonl`) | Retired tests bloat the active registry over months. | When `lab_supersede_case` approves a stronger replacement, the retired test moves automatically to append-only `.testlab/archive.jsonl`. |
| **BLAKE3 Cache Skip & 4-Tier Runner** | Re-running full test suites after every tiny edit. | `fast` skips unchanged modules via BLAKE3 (`CACHE_HIT` in `1 ms`), `failed_only` isolates red tests, `regression` enforces the ratchet, and `stress` runs high-volume fuzzing. |
| **Post-Test Optimization Engine** | Agent stops the moment tests turn green, leaving slow or sloppy code behind. | On `PASS`, TestLab flags `PERF_REGRESSION` (`>35%` slowdown), `THROUGHPUT_DROP` (`>30%`), and concrete hotspots (`.iterrows()`, `.apply(..., axis=1)`, sequential `await` in loops, `SELECT *`, uncached `Regex::new()`, `waitForTimeout()`), deduplicating domain hints so it never spams context. |
| **Entity A → B Guard & Terminology Memory** | Same bug recurs across sibling entities, triggering 5–10 extra debug turns. | Fixes convert into reusable `lab_entity_family` invariants (explicit + implicit siblings via `lab_glossary`), catching regressions on the first `lab_run`. |

### What's New in v1.6.0 — Stateful Fuzzing, AI/RAG Red-Team, OpenAPI Fuzzer & Real-Bug Replay

- **Stateful Model-Based Fuzzing (`lab_stateful` / `testlab cli stateful`)**: Inspired by `Hypothesis`'s `RuleBasedStateMachine`. Runs randomized ordered action sequences in parallel (`rayon`) against pre-compiled guards/updates/invariants with built-in presets (`trading_order`, `ecommerce_cart`, `wallet_ledger`), deterministic **delta-shrinking** to minimal reproducer traces, frozen `.testlab/corpus/stateful_*_repro.jsonl`, and `DEAD_ACTION` warnings.
- **AI/RAG Red-Team & Regression Matrix (`lab_redteam` / `testlab cli redteam`)**: Inspired by `promptfoo` and `deepeval`. Pure-Rust deterministic scoring across 5 categories (`prompt_injection`, `schema_drift`, `hallucination_guard`, `terminology_consistency`, `pronoun_consistency`), wired directly into `.testlab/glossary.json` negative traps and the 79-entry `NAUGHTY_STRINGS` bank. Supports `generate`, `evaluate` (inline/JSONL/live command), and single-shot `audit_text`.
- **OpenAPI JSON/YAML Auto-Fuzzer (`lab_openapi` / `testlab cli openapi`)**: Inspired by `schemathesis`. Parses `openapi.json` and `openapi.yaml` specs, generates boundary/negative/missing-required/`NAUGHTY_STRINGS` HTTP corpora, and fuzzes live HTTP endpoints via `ureq` to catch `5xx` crashes, invalid JSON bodies, timeouts, and `429`s (Docker/DB services stay cleanly outside the binary via `oracle_command`).
- **Real-Bug Replay Benchmark (`benchmarks/real_bug_replay.py` + `benchmarks/oss_git_replay.py`)**: Standalone red→green benchmark suite outside the product binary covering 5 runtime defects plus real Git commit replays (TestLab history `e30a9ff` / `47f3a16` and external OSS `urllib3/urllib3` `#5315` `fdbc9b70` via `--external`).
- **Pragmatic Two-Tier Anti-Cheat (`v1.8.1`)**: Pivots away from brittle regex arms-racing toward low-false-positive daily usability. Introduces **`Standard` profile (default, `strict_anti_cheat: false`)** vs opt-in **`Strict` profile (`cli init --strict` or `strict_anti_cheat: true` in `.testlab/lab.manifest.json`)**. In **`Standard`**, unambiguous cheats (`.skip`/`.only`/`.fixme`/`.todo`, `concurrent.skip`, `each([])`, bare `@pytest.mark.skip`, unguarded `pytest.skip`/`self.skipTest`/`t.Skip`, bare `#[ignore]`, bare `@Ignore`/`@Disabled`, empty JS/Python tests incl. multiline `pass`/`...`, trivial `assert True`, direct `.testlab/` tampering, unverified deploys) remain hard-blocked, while gray-zone & rare obfuscation patterns (`pytest.importorskip`, `@pytest.mark.xfail`, `@unittest.expectedFailure`, `commented_assert`, `waitForTimeout`, `skip: true`, `#[ignore = "descriptive reason"]`, `@Ignore("descriptive reason")` / `@Disabled("descriptive reason")`, `XCTSkipIf(..., "reason")`, `withKnownIssue`, `__test__ = False`, `catch_unwind`, `target_os`, `rot_13`/`base64`/`fromhex`/`atob`/`Proxy`/`Reflect`) downgrade to **non-blocking `STANDARD_WARN` warnings** (`allow` in hook, `CLEAN` in audit). Also fixes root-cause FPs across both modes: multiline `@pytest.mark.skipif(\n...\n)`, inline Go `if err != nil { t.Skipf(...) }`, reversed JS feature guards (`typeof X === 'function' ? test : test.skip`), and plain `base64 -d` commands without a shell sink.
- **Supersede Deadlock Fix & Deep Hardening (`v1.7.2`)**: Fixes `lab_supersede_case` self-deadlock on `node --test` (plus `.mjs`/`.cjs`/`.mts`/`.cts`, `rspec`, and `phpunit`), executing only the replacement test file (including when `npm`/`pnpm`/`yarn test` wraps `node --test`) instead of falling back to the full suite containing the obsolete locked file, and adds a reminder note when the old file remains on disk. Also incorporates `v1.7.1` 24/7 OSS hunting (`r340–r529`, `286+` repos): dominant-language detection when non-JS manifests coexist with helper Python files (`fpm`, `grex`), Kotlin/Java `trimMargin()` raw-string fixture exemption (`vanniktech/lint-rules`), Greek-beta-in-Latin German `ß` folding (`Groβe Straβe`), combining stress-mark stripping in mixed Cyrillic/Latin tokens (`дoгoвóр`), unspaced-script whitespace compaction (`契　約　書`, Hangul NFD+NBSP), `pytest.importorskip` / `contextlib.suppress(AssertionError)` / `patch.dict('sys.modules')` / fullwidth ASCII / `items.clear()` / `outcomes.Skipped` / slice reverse, JS `runIf`/`skipIf`/`concurrent.skip`/`t.skip`/`Buffer.from(..., 'base64')`/`reverse().join('')`/`getOwnPropertyDescriptor`/`each([] as T)`, Rust `target_os` contradiction/whitelist + `catch_unwind` swallow + `if cfg!(test) { return; }`, Go `TestMain` `os.Exit(0)` + `string([]byte{...})` + `any(t).(interface{ SkipNow() })`, Swift `.enabled(if: 1 == 2)`, `httpx.BaseTransport`/`MockTransport` alias/`respx` import/`client.Get` mock detection, and `git -c alias.X=push` / `find -exec truncate` / `deno task publish` / `base64 -d | sh` / split-`rmtree` deploy & tamper guards.
- **OSS & Anti-Evasion Hardening (`v1.7.1`)**: Built directly from `v1.7.0` 24/7 GitHub OSS hunting (`r219–r318`, `188` repos, judged by `gemini-4-neon-low`). Adds Hangul Jamo NFD-to-NFC syllable composition (post-invisible stripping for `U+3164`/`U+2060`/`U+200D`/`U+034F`/`U+180E`/`U+00AD`), full 214-entry Unicode Kangxi radical folding (`U+2F00..U+2FD5` → standard ideographs, e.g. `⽯` → `石`), bidirectional mixed-script Cyrillic/Latin homoglyph detection (`дoгoвop` without corrupting pure Russian), classic Ruby RSpec 2 `.should eq` assertion support (`tj/terminal-table`), pure Swift CLI/library `Package.swift` domain separation (`swiftlang/swift-format`), word-boundary filename matching in vertical domain hints (`abuse_signatures.go` vs `e_signature` on `NeXT-Server`), guarded defensive Go `t.Skipf` (`olareg`) and non-trivial `marks=pytest.mark.skipif` (`markupsafe`) exemptions, recursive Rust `#[cfg(...)]`/`#[cfg_attr(...)]` boolean evaluation (`all(unix, windows)`, `target_os = "none"`, `target_pointer_width = "8"`, `not(not(false))`), Python dynamic skip folding (`operator.attrgetter`/`methodcaller`, `reversed`, `map(chr)`, `rot_13`, `b64decode`, `builtins.__dict__`, `__getattribute__`, empty `parametrize` tuple `()`, `add_marker('skip')`), JS `atob(...)` computed skips, Go `(*testing.T).Skip`/`SkipNow` method expressions & `runtime.Goexit()`, Swift `withKnownIssue` & `.enabled(if: false|!true)`, `Reflect.set`/`Object.defineProperty`/indirect fetch/`monkeypatch.setattr` alias/`setattr` mocks, plus `env -S`, shell quote-split (`'rel'"'ease'"`), PowerShell `-f` format `iex` pipe, `find -delete` test-deletion, and Python `fromhex` subprocess/unlink deploy gates.
- **OSS-Hardened Architecture (`v1.7.0`)**: Real-world GitHub OSS hunting (`150+` repos across 12 languages, judged by `gemini-4-neon-low`) plus full multilingual Unicode/Red-Team (`v1.6.6`). Fixes Gradle library vs Android detection (`JsonPath`), lone `Dockerfile` vs PHP/Ruby/C++ apps (`FreshRSS`), C#/C++/Ruby + helper `.py` misclassification (`InjectFix`, `gr-lora_sdr`, `drmingw`, `community`), Rust + helper `package.json` (`taskwarrior-tui`), adds first-class Ruby (`RSpec`/`Minitest`: `*_spec.rb`, `*_test.rb`) & PHP (`PHPUnit`: `*Test.php`) discovery/assertions, adds guarded `pytest.skip` exemptions to cut OSS false positives, blocks `it.each([])`, `#[cfg_attr(all()|not(any())|true, ignore)]`, `#[cfg(not(test))]`, contradictory `#[cfg(all(x, not(x)))]`, `__test__ = False`, `setattr(builtins, 'pytest', ...)`, `bytes.fromhex` + `operator.attrgetter`, Go `(*testing.T).SkipNow` / interface cast / `MethodByName`, Swift `XCTSkipUnless`, `env -C` + `\x70` hex-escaped deploy gates, `globalThis['fetch']` / `Proxy` / `MockTransport` mocks, Arabic Tatweel (`U+0640`) & Harakat (`U+064B..U+065F`, `U+0670`, `U+06D6..U+06ED`), unspaced CJK/Kana/Thai/Korean boundaries, extended European Latin folds (`ß/œ/æ/þ/İ/ł/ş/ğ/ř/ț`), and mixed-script homoglyph preservation for pure Cyrillic/Greek/Armenian.

### Earlier in v1.5.0 — Mutation Testing & Industrial Naughty Strings

- **Safe Pure-Rust Mutation Testing (`lab_mutate` / `testlab cli mutate`)**: Inspired by `stryker-js`, `cargo-mutants`, and `mutmut`. Injects targeted logic faults (`rel_op`: `>=`/`>`, `<=`/`<`, `==`/`!=`; `bool_op`: `&&`/`||`; `arith_op`: `+`/`-`, `*`/`/`; `bool_lit`: `true`/`false`) outside comments, strings, imports, and tests — runs your test suite with per-mutant timeouts, detects surviving weak tests (`WEAK_TESTS` + mutation score %), and **guarantees byte-identical restoration via RAII `Drop` guard + SHA-256 verification**.
- **Curated Industrial Naughty Strings Bank (`lab_corpus`)**: Inspired by `minimaxir/big-list-of-naughty-strings`. Ships **79 curated attack & edge-case strings** built directly into `VariantAxis::Extreme` (empty/invisible/ZWJ, bidi/RTL overrides, NFD/Cyrillic/Greek/fullwidth/Zalgo/CJK/emoji, reserved JS/Python keywords, numeric overflows, XSS/SQLi/SSTI, Windows device names `CON`/`NUL`/`COM1`, SSRF/punycode, CSV/JSON/shell traps).

### Earlier in v1.4.x — Real-World Production Hardening

- **Anti-Mock-Only Coverage (`MOCK_ONLY_COVERAGE`)**: Detects when source code performs network/API/DB calls (`fetch`, `axios`, `httpx`, `OkHttp`, `Retrofit`, `sqlx`, `prisma`, `wrangler`, etc.) while 100% of test files mock those boundaries with zero unmocked contract/integration/live tests and no fresh passing oracle run.
- **Auto-Lock Drift Detection & `auto_lock_new`**: `lab_run` and `lab_audit_integrity` now report newly created valid test files missing from `.testlab/registry.json` (`unlocked_test_files` / `AUTO_LOCK_DRIFT`). Pass `auto_lock_new: true` (CLI: `--auto-lock-new`) on `lab_run` to automatically SHA-256 lock new passing tests.
- **Strict Repo-Scoped Hook Tracking**: `PreToolUse` ignores files outside the `.testlab/` repo root (e.g., temporary agent `scratch/` scripts, `%TEMP%`, `/tmp/`) so `dirty_code_edits` never pollutes unrelated repos. `PostInvocation` automatically self-heals stale out-of-repo entries from prior versions.
- **Pre-Deploy / Release Gate & `tier: "oracle"`**: Blocks production deploy/release/push commands (`wrangler pages deploy`, `vercel --prod`, `gradlew assembleRelease`, `cargo publish`, `npm publish`, `git push`, etc.) when source edits are unverified, the last test run failed, or `domain_rubric.json`'s `oracle_command` has not passed since the last edit. Run `lab_run(tier: "oracle")` to execute live/real-latency checks before shipping.

---

## Core Capabilities (v1.6.0)

### 1. User Terminology & Requirement Traceability (`lab_glossary`, `lab_requirement`)
- Records domain terminology explained by the user (`source: "user"` takes priority) so AI stops misclassifying project data.
- Normalizes **Vietnamese diacritics**, Unicode **NFD** combining marks, **Cyrillic/Greek/fullwidth homoglyphs**, zero-width characters, and exotic whitespace — with **`negative_examples`** false-positive trap rejection.
- Anti-fake-green requirement lifecycle: `lab_register_case` rejects unknown `requirement_ids` unless `auto_create_requirement: true`, keeps requirements `Active` until a real passing `lab_run` (`fast` / `regression` / `failed_only`, never built-in stress alone), and demotes them on regression.

### 2. Cross-Entity Invariant Families (`lab_entity_family`)
- Stops fixing a bug on **Entity A** only to break **Entity B** with the same flaw later.
- Enforces structured `PayloadAssertion` rules (`non_negative`, `positive`, `required_field`, `forbidden_regex`, `sum_equals`, `max_length`, `min_length`, `range`, `monotonic_non_decreasing`), blocking `NaN`/`±Infinity`/missing fields across both explicit `covered_entities` and implicit sibling entities linked via `glossary_class`.
- Runs automatically as part of `lab_run` / `cli run`.

### 3. 6-Axis Horizontal Variants & Bounded Streaming Corpus (`lab_corpus`, `lab_stress`)
- Generates deterministic `.testlab/corpus/*.jsonl` corpora across 6 orthogonal axes: `linguistic`, `terminology`, `boundary`, `structural`, `state_order`, and `extreme` (absurd/worst-case inputs).
- Streams corpora in **bounded O(batch) memory** (`max_memory_mb`, `timeout_ms`, `max_file_bytes`) through either the built-in 3-layer oracle or external project commands via `TESTLAB_CORPUS_BATCH_FILE`.
- Freezes minimal reproducers automatically so discovered bugs replay first on every future run.

### 4. Sub-10ms Anti-Cheat Hooks & Autonomous Ratchet
- Protects `.testlab/{registry.json,lab.manifest.json,audit.log,archive.jsonl,glossary.json,requirements.json,entity_families.json,corpus/}` from direct edits or shell tampering.
- Blocks `.skip`, `.only`, `#[ignore]`, `@pytest.mark.skip`, `XCTSkip`, `DISABLED_`, `waitForTimeout`, empty test bodies, and commented assertions.
- **`lab_supersede_case`** allows safe refactoring when old contracts legitimately change — auto-approving only if `reason >= 20 chars`, the replacement passes anti-cheat + multi-facet checks + real execution, and assertion/variant counts do not regress.
- Adaptive Ratchet (`Level 1 → 4`) scales required facets, variants per case, assertion floor, and minimum executed variants automatically as source LOC grows.

### 5. Built-in Hybrid Research Engine (`lab_research`)
- When entering an unfamiliar domain without a local search tool, TestLab queries `TESTLAB_SEARXNG_URL` / `TAVILY_API_KEY` / `BRAVE_API_KEY` if configured, falling back to zero-key DuckDuckGo Lite + GitHub Search API + local cache.
- `lab_save_domain_rubric` enforces an **Evidence Gate** (`>= 3` invariants, `>= 3` hazards, `oracle_command`, `min_variants >= 1000`, and `>= 2` `research_sources` unless `proprietary_offline: true`).

### 6. Design-by-Contract (`requires`/`ensures`) & Formal Tier (`lab_contract`, `tier: "formal"`)
- Define preconditions (`requires`) and postconditions (`ensures`) on critical functions — checked safely in pure Rust (bounded recursion, `NaN`/div-by-zero traps).
- Rejects impossible/vacuous preconditions (`VACUOUS_CONTRACT`), verifies critical boundaries + parallel `rayon` variants, auto-shrinks counterexamples, and freezes them into `.testlab/corpus/`.
- Connects directly to real SMT/model-checking solvers via `prove`: **`Kani`** (Rust) and **`CrossHair + Z3`** (Python). When a solver is absent locally, TestLab honestly reports `TOOL_NOT_INSTALLED` and runs the `bounded_exhaustive` fallback (never claiming `smt_proven` falsely).
- Generates ready-to-run Rust (`#[kani::proof]`), Python (`pre:`/`post:`), or TypeScript harnesses via `scaffold`.

---

## 15 MCP Tools

| Category | Tool | Purpose |
| :--- | :--- | :--- |
| **Setup & Memory** | `lab_init` | Initialize `.testlab/` (greenfield or `brownfield: true` baseline lock) |
| | `lab_memory_query` | Scoped, low-token recall of locked cases, invariants, and checkpoint (`brief: true` default) |
| | `lab_checkpoint` | `save` / `load` / `clear` compact working-state handoff across `/compact` |
| **Tests & Integrity** | `lab_register_case` | Register test after Anti-Cheat + Multi-Faceted Variant Matrix checks |
| | `lab_run` | Tiered test runner (`fast`, `regression`, `stress`, `failed_only`, `formal`) with Delta-Only JSON |
| | `lab_stress` | Parallel `rayon` deterministic invariant stress engine + external `TESTLAB_METRICS` support |
| | `lab_audit_integrity` | Verify SHA-256 locks and scan test files for anti-cheat patterns |
| | `lab_supersede_case` | Autonomous Ratchet Gate to replace obsolete locked tests and archive to `archive.jsonl` |
| **Companion (v1.2–v1.3)** | `lab_glossary` | Store, classify, and enforce user domain terms (Unicode/NFD/homoglyph/trap-safe) |
| | `lab_requirement` | Register, link, and verify requirements against real passing test runs |
| | `lab_entity_family` | Turn bug discoveries into cross-entity invariant checks (Entity A → Entity B) |
| | `lab_corpus` | Generate, inspect, and stream-fuzz bounded 6-axis `.jsonl` variant corpora |
| | `lab_contract` | Design-by-Contract (`requires`/`ensures`), vacuous check, bounded prover, Kani/CrossHair & scaffold |
| **Domain Discovery** | `lab_research` | Built-in hybrid web/GitHub search engine with local caching |
| | `lab_save_domain_rubric` | Evidence-gated custom rubric saver for new or proprietary domains |

---

## 26 Shipped Domain Adapters (`adapters/*.json`)

Every adapter ships as plain JSON with concrete `required_invariants`, `domain_hazards`, `optimization_signals`, `terminology`, `horizontal_variant_axes`, and `extreme_scenarios`:

- **Engineering & Platforms (15):** `web-app`, `backend-api`, `python-core`, `generic-cli`, `mobile-android`, `mobile-ios`, `desktop-windows`, `devops-infra`, `embedded-gateway`, `robotics-control`, `game-dev`, `3d-cad-blender`, `cybersecurity`, `data-ml`, `ai-agent-llm`
- **Regulated & Industry Verticals (11):** `quant-trading`, `fintech-accounting`, `healthcare-clinical`, `legal-contracts`, `ecommerce-logistics`, `edtech-lms`, `tax-audit`, `insurance-claims`, `agri-manufacturing`, `biotech-pharma`, `media-content`

> **Add your domain in 1 PR:** Drop a new `adapters/<domain>.json` file and run `cargo test --release` — our test suite validates schema and rigor automatically. See [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Verified Local Benchmarks

Measured on TestLab v1.2.0 (`cargo test --release`, Windows x86_64):

| Metric | Measured Result |
| :--- | :--- |
| Test suite (`cargo test --release`) | **53 / 53 PASS**, 0 warnings |
| Release binary size (stripped) | **~4.5 MB**, single executable |
| Warm `PreToolUse` hook deny latency | **~9 ms** (process spawn + JSON check + deny) |
| Built-in parallel invariant stress (`rayon`) | **1,000,000 variants in ~10 ms** (~100M variants/s) |
| Bounded streaming corpus fuzz (50k–100k `.jsonl`) | **~5.9–9.3 MB peak RSS** |
| Pass output size (`lab_run`) | **~35 tokens** (Delta-Only JSON) |

### Real Output Preview

```json
// PreToolUse hook blocks direct edits to protected lab files (~9 ms, 0 LLM tokens)
{"decision":"deny","reason":"TestLab BLOCKED direct edit to protected lab file '.testlab/registry.json'. Use TestLab MCP tools instead."}

// Delta-Only PASS result from lab_run (~35 tokens instead of 2k-15k raw log tokens)
{"status":"PASS","tier":"regression","passed":53,"failed":0,"ratchet":"LOCKED_UP","variants_executed":10000}

// 1,000,000-variant parallel built-in invariant stress (rayon)
{"status":"PASS","target":"core_invariants","variants_executed":1000000,"failures_found":0,"duration_ms":10,"variants_per_sec":100000000}
```

---

## Honest Scope: What TestLab Does & Does Not Do

- **Does:** Enforce Lab-First workflows, lock tests with SHA-256, block common test-cheating patterns deterministically, track user terminology & requirements, catch Entity A → B regressions, stream bounded 6-axis variant corpora, rehydrate compact context after `/compact`, and trim test-output tokens aggressively.
- **Does not:** Magically invent perfect business-logic assertions with zero input. Built-in `lab_stress` checks TestLab's core invariants and deterministic PRNG/ratchet/scanner properties; for **your app's** custom domain fuzzing, connect your test script via `TESTLAB_CORPUS_BATCH_FILE` or emit `TESTLAB_METRICS:{"variants_executed":N}`.
- **Web search note:** `lab_research` falls back to public DuckDuckGo Lite HTML and GitHub Search API when no API key/SearXNG server is configured; availability depends on upstream rate limits and network access.

---

## Quick Start

### 1-Line Install (Prebuilt Binary or Cargo Fallback)

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/uhg031486-hub/TestLab/main/scripts/install.ps1 | iex
```

**macOS / Linux:**

```sh
curl -fsSL https://raw.githubusercontent.com/uhg031486-hub/TestLab/main/scripts/install.sh | sh
```

### Multi-Agent Plugin Support (Auto-Discovery Manifests Included)

| Agent | Manifest Included | Install / Setup |
| :--- | :--- | :--- |
| **Claude Code** | `.claude-plugin/`, `.mcp.json`, `hooks/hooks.json` | `/plugin marketplace add uhg031486-hub/TestLab` then `/plugin install testlab@testlab-marketplace` |
| **Cursor** | `.cursor-plugin/`, `hooks/hooks-cursor.json`, `skills/` | Point Cursor plugins/MCP at this repo or `~/.testlab/bin/testlab` |
| **Codex CLI** | `.codex-plugin/`, `skills/`, `AGENTS.md` | Install plugin from repo + add stdio MCP `testlab mcp` |
| **Gemini CLI** | `gemini-extension.json`, `GEMINI.md` | `gemini extensions install https://github.com/uhg031486-hub/TestLab` |
| **Antigravity** | `.antigravity-plugin/`, `plugin/` | Copy `plugin/`, `adapters/`, and `bin/testlab(.exe)` to Antigravity plugins dir |
| **OpenCode / Windsurf / Cline** | `.mcp.json`, `AGENTS.md`, `skills/` | Register stdio MCP `{ "command": "testlab", "args": ["mcp"] }` |

### Build from Source

```bash
git clone https://github.com/uhg031486-hub/TestLab.git
cd TestLab
cargo test --release
cargo build --release
```

*(On Ubuntu/Debian: install `pkg-config libssl-dev` first for `native-tls`.)*

### Manual MCP JSON (Any Stdio Host)

```json
{
  "mcpServers": {
    "testlab": {
      "command": "testlab",
      "args": ["mcp"]
    }
  }
}
```

**Lifecycle Hooks (`--host auto | antigravity | claude-code`):**

```bash
testlab hook session-start --host claude-code
testlab hook pre-tool --host claude-code
testlab hook pre-invoke --host antigravity
testlab hook post-invoke --host antigravity
```

### CLI Quick Commands

```bash
# Greenfield or brownfield baseline init
testlab cli init --path . --domain generic-cli --brownfield
testlab cli status --path .
testlab cli audit --path .
testlab cli run --path . --tier regression
testlab cli stress --path . --variants 1000000

# Glossary, requirements, cross-entity families & bounded corpus fuzzing
testlab cli glossary seed --path . --domain fintech-accounting
testlab cli glossary register --path . --term "refund slip" --class settlement_payout --def "Refund document" --neg "draft refund slip"
testlab cli glossary classify --path . --text "rеfund slір"

testlab cli req register --path . --id REQ-101 --title "Non-negative payout" --desc "payout >= 0" --priority must
testlab cli req link --path . --id REQ-101 --case case_1
testlab cli req verify --path .

testlab cli family record-bug --path . --id fam_payout --name Payouts --origin OrderInvoice --bug "negative payout" --invariant "payout.amount >= 0" --glossary-class settlement_payout
testlab cli family verify --path .

testlab cli corpus generate --path . --name horiz --count 50000 --max-memory-mb 64 --timeout-ms 15000
testlab cli corpus inspect --path . --file .testlab/corpus/horiz.jsonl
testlab cli corpus fuzz --path . --file .testlab/corpus/horiz.jsonl --target horiz_oracle
```

---

## License

[MIT](LICENSE) © 2026 Quang Huy.

---

If TestLab saves you debugging time or cuts your agent's token bill, consider giving it a ⭐ on GitHub — and feel free to open a PR adding your industry adapter under `adapters/`!
