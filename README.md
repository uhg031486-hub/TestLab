# TestLab

**A single-binary Rust guardrail and testing harness for AI coding agents.**

*Workflow skills suggest discipline. **TestLab enforces it deterministically outside the LLM (~7 ms).***

[![CI](https://github.com/uhg031486-hub/TestLab/actions/workflows/ci.yml/badge.svg)](https://github.com/uhg031486-hub/TestLab/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/uhg031486-hub/TestLab?label=release&color=blue)](https://github.com/uhg031486-hub/TestLab/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/built%20with-Rust-orange.svg)](Cargo.toml)
[![MCP Tools](https://img.shields.io/badge/MCP-22%20tools-purple.svg)](#22-mcp-tools)
[![Domain Adapters](https://img.shields.io/badge/adapters-27%20domains-teal.svg)](#27-shipped-domain-adapters)

![TestLab Demo](assets/demo.gif)

TestLab is **not** a replacement for `pytest`, `vitest`, `cargo test`, or `go test`. It wraps them with one `~5.8 MB` Rust binary (`MCP Server` + lifecycle hooks + `CLI`) and a repo-local `.testlab/` folder so AI agents (**Claude Code**, **Cursor**, **Codex CLI**, **Gemini CLI**, **Antigravity**) cannot cheat your tests, forget rules after `/compact`, or burn thousands of tokens on raw test logs.

---

## Why Use TestLab (3 Immediate Wins)

1. **Deterministic Anti-Cheat & Tamper Lock (~7 ms):** Hooks block direct edits to `.testlab/` and unambiguous test cheating (`.skip`, `.only`, bare `@pytest.mark.skip`, empty tests, unverified deploys) *before* the tool executes — **0 LLM tokens**. Default `Standard` mode keeps false positives low on real codebases; opt into `Strict` when needed.
2. **Delta-Only Test Output (~35 tokens on `PASS`):** `lab_run` returns compact JSON instead of dumping 2,000–15,000 tokens of raw logs into context (saving full output to `.testlab/last_run.log` on failure), skips unchanged modules via BLAKE3, and auto-locks passing tests with SHA-256.
3. **Continuity Across Long Sessions & `/compact`:** `lab_checkpoint`, scoped `lab_memory_query(brief: true)`, `lab_glossary`, and `lab_entity_family` preserve requirements, user terminology, and Entity A → B bug guards across context resets.

---

## Quick Start (30 Seconds)

### 1. Install Binary

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/uhg031486-hub/TestLab/main/scripts/install.ps1 | iex
```

**macOS / Linux:**

```sh
curl -fsSL https://raw.githubusercontent.com/uhg031486-hub/TestLab/main/scripts/install.sh | sh
```

### 2. Wire Up Your Agent

| Agent | Manifest Included | Setup |
| :--- | :--- | :--- |
| **Claude Code** | `.claude-plugin/`, `.mcp.json`, `hooks/hooks.json` | `/plugin marketplace add uhg031486-hub/TestLab` then `/plugin install testlab@testlab-marketplace` |
| **Cursor** | `.cursor-plugin/`, `hooks/hooks-cursor.json`, `skills/` | Point Cursor plugins/MCP at this repo or `~/.testlab/bin/testlab` |
| **Codex CLI** | `.codex-plugin/`, `skills/`, `AGENTS.md` | Install plugin from repo + add stdio MCP `testlab mcp` |
| **Gemini CLI** | `gemini-extension.json`, `GEMINI.md` | `gemini extensions install https://github.com/uhg031486-hub/TestLab` |
| **Antigravity** | `.antigravity-plugin/`, `plugin/` | Copy `plugin/`, `adapters/`, and `bin/testlab(.exe)` into your Antigravity plugins dir |
| **OpenCode / Windsurf / Cline** | `.mcp.json`, `AGENTS.md`, `skills/` | Register stdio MCP `{ "command": "testlab", "args": ["mcp"] }` |

### 3. Run on Any Repo

```bash
# Snapshot & SHA-256 lock existing tests without disrupting untouched legacy repos
testlab cli init --path . --brownfield

# Check lock integrity, anti-cheat rules, and mock-only blind spots
testlab cli audit --path .

# Run tiered verification (auto-locks newly added passing tests)
testlab cli run --path . --tier regression --auto-lock-new
```

**Real Output Preview:**

```json
// PreToolUse hook blocks direct tampering with protected lab state (~7.4 ms median, 0 LLM tokens)
{"decision":"deny","reason":"TestLab BLOCKED direct edit to protected lab file '.testlab/registry.json'. Use TestLab MCP tools (lab_register_case, lab_run, lab_supersede_case, lab_save_domain_rubric) instead."}

// Delta-Only PASS result from lab_run (~35 tokens instead of 2k-15k raw log tokens)
{"auto_locked_files":["tests/integration_v182_domain_boost_and_spy.rs"],"cache_hits":0,"corpus_replayed":0,"duration_ms":18940,"failed":0,"passed":57,"ratchet":"OK","status":"PASS","tier":"fast","variants_executed":57}
```

---

## Low-FP Two-Tier Anti-Cheat (`Standard` vs `Strict`)

| Mode | Flag / Config | Blocks | Warns Only (Non-Blocking) |
| :--- | :--- | :--- | :--- |
| **`Standard`** *(default)* | `strict_anti_cheat: false` | `.skip`/`.only`/`.fixme`/`.todo`, `concurrent.skip`, `each([])`, bare `@pytest.mark.skip`, unguarded skips, empty JS/Py tests (incl. multiline `pass`/`...`), trivial `assert True`, `pytest.param(..., marks=skipif)`, `.testlab/` tampering, unverified deploys | Descriptive-reason skips, `pytest.importorskip`, `@pytest.mark.xfail`, `commented_assert`, `waitForTimeout`, `skip: true`, helper shims (`conftest.py`, `_common.py`, `gtest_compat/*`), rare obfuscation decoders |
| **`Strict`** *(opt-in)* | `testlab cli init --strict` or `strict_anti_cheat: true` | Everything in `Standard` **plus** all gray-zone and obfuscation patterns | — |

Vendored/third-party folders (`vendor`, `third_party`, `googletest`, `gmock`, `extern`, `external`, `node_modules`, `target`) are skipped automatically. Conditional OS/feature guards (multiline `@pytest.mark.skipif(...)`, inline Go `if err != nil { t.Skipf(...) }`, JS `(isWin ? it.skip : it)` ternaries) and Rust match-arm macro assertions (`$pat => assert!(true),`) stay clean.

---

## 22 MCP Tools

| Category | Tool | Purpose |
| :--- | :--- | :--- |
| **Setup & Memory** | `lab_init` | Initialize `.testlab/` (greenfield, `brownfield: true`, or `strict_anti_cheat: true`) |
| | `lab_memory_query` | Scoped, low-token recall of locked cases, invariants, and active checkpoint (`brief: true` default) |
| | `lab_checkpoint` | Save/load/clear compact working state across `/compact` |
| **Core Testing & Integrity** | `lab_register_case` | Register a test after anti-cheat and multi-facet checks |
| | `lab_run` | Tiered runner (`fast`, `regression`, `stress`, `failed_only`, `formal`, `oracle`) with Delta-Only JSON |
| | `lab_stress` | Parallel `rayon` invariant stress engine + external `TESTLAB_METRICS` support |
| | `lab_audit_integrity` | Verify SHA-256 locks, anti-cheat rules, `AUTO_LOCK_DRIFT`, and `MOCK_ONLY_COVERAGE` |
| | `lab_supersede_case` | Replace an obsolete locked test safely (runs only replacement file on supported runners) and archive old entry to `archive.jsonl` |
| **Companion & Traceability** | `lab_glossary` | Store & classify domain terminology (Unicode/NFD/homoglyph/negative-trap safe) |
| | `lab_requirement` | Register, link, and verify requirements against real passing runs |
| | `lab_entity_family` | Turn bug fixes into cross-entity invariant guards (Entity A → Entity B) |
| | `lab_corpus` | Generate, inspect, and stream-fuzz bounded 6-axis `.jsonl` corpora (incl. 79 `NAUGHTY_STRINGS`) |
| **Verification & Security** | `lab_contract` | Design-by-Contract (`requires`/`ensures`), vacuous check, bounded prover, `Kani`/`CrossHair` & scaffolding |
| | `lab_security` | Output Security Gate: redacted secrets/entropy, AI/MCP config audit (`scan_agent`), native OSV CVE & license check (`osv`), `.zip`/`.apk`/`.ipk` zip-slip, canary leak tests, SARIF v2.1.0, optional dep audit, & permission ratchet |
| | `lab_mutate` | Pure-Rust mutation testing with RAII `Drop` restoration and SHA-256 integrity check |
| | `lab_stateful` | Stateful model-based fuzzing (`trading_order`, `ecommerce_cart`, `wallet_ledger`) with delta-shrinking |
| | `lab_redteam` | AI/RAG red-team matrix (prompt injection, schema drift, hallucination, glossary, pronoun checks) |
| | `lab_openapi` | OpenAPI JSON/YAML auto-fuzzer against live HTTP endpoints (`5xx`, invalid JSON, timeout, `429`) |
| **Domain Discovery** | `lab_research` | Built-in hybrid web/GitHub search (SearXNG/Tavily/Brave, falling back to DDG Lite + GitHub API) |
| | `lab_save_domain_rubric` | Evidence-gated custom rubric saver for new or proprietary domains |
| **Optimization & Hub** | `lab_optimize` | Monotonic Pareto champion ratchet (`p50_ms`/`p95_ms`/`artifact_bytes`), noise guard, & evidence-backed parity |
| | `lab_hub` | Global cross-session findings inbox & lessons hub (`~/.testlab/hub/`, auto-redacted, directory/HTTP `sync`) |

---

## 27 Shipped Domain Adapters

Plain JSON specs under `adapters/*.json` providing invariants, hazards, optimization signals, terminology, and variant axes:

- **Engineering & Platforms (16):** `web-app`, `web-static`, `backend-api`, `python-core`, `generic-cli`, `mobile-android`, `mobile-ios`, `desktop-windows`, `devops-infra`, `embedded-gateway`, `robotics-control`, `game-dev`, `3d-cad-blender`, `cybersecurity`, `data-ml`, `ai-agent-llm`
- **Regulated & Industry Verticals (11):** `quant-trading`, `fintech-accounting`, `healthcare-clinical`, `legal-contracts`, `ecommerce-logistics`, `edtech-lms`, `tax-audit`, `insurance-claims`, `agri-manufacturing`, `biotech-pharma`, `media-content`

Drop a new `adapters/<domain>.json` and run `cargo test --release` — schema and rigor are validated automatically. See [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Verified Benchmarks (`v2.0.5`)

Measured locally on Windows x86_64 (`cargo test --release`):

| Metric | Measured Result |
| :--- | :--- |
| Test suite (`cargo test --release`) | **200 / 200 PASS** (`40` locked suites), 0 warnings |
| Release binary size | **7.4 MB** (`7,738,880` bytes), single executable |
| Warm `PreToolUse` hook deny latency | **7.4 ms median** (`7.1–9.0 ms`, process spawn + JSON check + deny) |
| Output security scan (whole-blob `regex::bytes`) | **~104 ms** on TestLab (`cleanyourtv_repo` 1,860 files in `512 ms`; `1.5 MB` CJK JSON `< 220 ms`) |
| Built-in parallel stress (`rayon`) | **1,000,000 variants in ~10 ms** (~100M variants/s) |
| Bounded streaming corpus fuzz | **~5.9–9.3 MB peak RSS** (50k–100k `.jsonl`) |
| `lab_run` `PASS` output | **~35 tokens** (Delta-Only JSON) |

---

## Honest Scope

- **Does:** Enforce Lab-First guardrails, SHA-256 lock tests, block common test cheats deterministically, catch `MOCK_ONLY_COVERAGE` and Entity A → B regressions, preserve compact context across `/compact`, and run mutation/contract/stateful/red-team/OpenAPI checks in one dependency-free binary.
- **Does not:** Invent business-logic assertions from thin air. Built-in `lab_stress` checks core invariants; connect your own test script via `TESTLAB_CORPUS_BATCH_FILE` or emit `TESTLAB_METRICS:{"variants_executed":N}` for custom app fuzzing.
- **Web search note:** `lab_research` falls back to public DDG Lite HTML and GitHub Search API when no API key/SearXNG instance is set; availability depends on upstream rate limits.

---

## Build from Source & Manual Configuration

```bash
git clone https://github.com/uhg031486-hub/TestLab.git
cd TestLab
cargo test --release
cargo build --release
```

*(On Ubuntu/Debian, install `pkg-config libssl-dev` first for `native-tls`.)*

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

**Common CLI Commands:**

```bash
testlab cli init --path . --brownfield                  # add --strict for Strict mode
testlab cli audit --path .                              # SHA-256, anti-cheat & mock-only check
testlab cli run --path . --tier regression --auto-lock-new
testlab cli stress --path . --variants 1000000
testlab cli mutate --path . --file src/app.py --cmd "pytest"
testlab cli stateful preset --path . --name trading_order
testlab cli redteam generate --path . --name smoke --count 40
testlab cli openapi fuzz --path . --spec openapi.yaml --base-url http://127.0.0.1:8000
testlab cli optimize baseline --path . --target core --cmd "python bench.py"
testlab cli hub inbox --target MyProject
```

See [CHANGELOG.md](CHANGELOG.md) for full release history (`v1.2.0` → `v2.0.5`).

---

## License

[MIT](LICENSE) © 2026 Quang Huy.

If TestLab saves you debugging time or cuts your agent's token bill, consider giving it a ⭐ on GitHub or opening a PR with a new adapter under `adapters/`.
