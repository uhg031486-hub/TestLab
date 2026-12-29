---
name: testlab
description: Build and enforce a persistent, domain-aware testing laboratory (.testlab/) before coding, with 27 domain adapters, 22 MCP tools, output security gate (SARIF, canary leaks, permission ratchet), mutation testing, stateful fuzzing, AI/RAG red-team matrix, OpenAPI auto-fuzzing, terminology glossary & requirement traceability, cross-entity invariant families, bounded horizontal-variant corpus fuzzing, SHA-256 test locking, and adaptive strictness ratchets. Use when starting a new project, onboarding a legacy repo into TestLab, preventing Entity A -> Entity B regressions, or validating complex domains.
---

# TestLab v1.10.0 — Lab-First Engineering Workflow

TestLab is an agent-agnostic Rust testing laboratory (`testlab.exe`) that prevents context rot, terminology drift, shallow fake-green tests, Entity A -> Entity B sibling regressions, and silent failures across **27 real-world domains**.

## 1. Initialize the Lab (`lab_init`)
- **Greenfield project**: Before writing product code, call `lab_init(path, domain)`.
- **Brownfield / Legacy project**: Call `lab_init(path, domain, brownfield: true)` once. It captures all existing passing tests into `.testlab/registry.json` (SHA-256 locked baseline), seeds adapter terminology & baseline entity families, and adopts **Touch-It-Test-It** for future changes.
- **27 Shipped Domain Adapters**:
  - *Engineering & Platforms*: `web-app`, `web-static`, `backend-api`, `python-core`, `generic-cli`, `mobile-android`, `mobile-ios`, `desktop-windows`, `devops-infra`, `embedded-gateway`, `robotics-control`, `game-dev`, `3d-cad-blender`, `cybersecurity`, `data-ml`, `ai-agent-llm`.
  - *Regulated & Industry Verticals*: `quant-trading`, `fintech-accounting`, `healthcare-clinical`, `legal-contracts`, `ecommerce-logistics`, `edtech-lms`, `tax-audit`, `insurance-claims`, `agri-manufacturing`, `biotech-pharma`, `media-content`.

## 2. Unfamiliar Domain? Deep Research Gate (Mandatory)
If the project domain has no tailored adapter rubric yet:
1. Research using the host agent's web search if available; otherwise call TestLab MCP **`lab_research(query)`** (built-in SearXNG/Tavily/Brave + zero-key DuckDuckGo Lite + GitHub API fallback).
2. Extract: (a) industry standards/test vectors, (b) top real-world failure modes/post-mortems, (c) best simulator/fuzzer/property tools.
3. Save via **`lab_save_domain_rubric`** with **>=3 invariants**, **>=3 domain_hazards**, **oracle_command**, **min_variants >= 1000**, and **>=2 research_sources** (or `proprietary_offline: true` for confidential internal logic).
4. Apply the **5 Universal Testing Principles**: Metamorphic, Conservation/Round-Trip, Differential Oracle, Chaos/Crash-Free Fuzzing, and Golden-Master.

## 3. Recall Before Editing (`lab_memory_query`)
Before touching any module, query `lab_memory_query(path, module_scope, target_files)`. Output stays compact and surfaces locked cases, invariants, glossary terms, and uncovered `"must"` requirements.

## 4. User Terminology & Requirement Traceability (`lab_glossary`, `lab_requirement`)
- **Domain Glossary (`lab_glossary`)**: Register (`register`), query (`query`), seed from adapter (`seed_from_adapter`), or classify text (`classify`) across Vietnamese diacritics, NFD combining marks, Cyrillic/Greek/fullwidth homoglyphs, zero-width chars, and `negative_examples` trap guards. User-defined terms (`source: "user"`) are never overwritten by adapter seeds.
- **Requirements Traceability (`lab_requirement`)**: Register `"must"`/`"should"`/`"edge"` requirements (`register`), link cases/families/terms (`link`), inspect (`status`), and gate (`verify`). Requirements only promote `active -> verified` when a real project `lab_run` passes with `>= 1` locked case (anti-fake-green).

## 5. Cross-Entity Regression Prevention (`lab_entity_family`)
Never fix a bug on Entity A and leave the exact same defect on sibling Entity B:
- **`record_bug`**: Register an `EntityFamilyRule` capturing `origin_entity`, `covered_entities`, `glossary_class`, `forbidden_source_regex`, `payload_assertions` (`non_negative`, `positive`, `required_field`, `forbidden_regex`, `sum_equals`, `max_length`, `min_length`, `range`, `monotonic_non_decreasing`), and `require_all_entities_in_tests`.
- **`add_entity` / `seed_from_adapter` / `list`**: Expand sibling coverage dynamically.
- **`verify`**: Evaluates explicit siblings AND implicit Entity B payloads matched via `lab_glossary` canonical classes, scans sibling source files, and runs automatically inside `lab_run`.

## 6. Multi-Faceted Variant Tests (`lab_register_case`)
Never register a single happy-path test. Group variants in parameterized/table-driven tests covering facets matching the current Ratchet Level:
- `happy`, `boundary`, `negative`, `state_order`, `domain_hazard`, `invariant`.
Register with `lab_register_case` (starts `RED`, can link `requirement_ids`, `entity_family`, `glossary_terms`), implement minimal code to pass, then lock (`lock: true`).

## 7. Horizontal Variants, Bounded Corpus Fuzzing & Stress (`lab_corpus`, `lab_stress`, `lab_run`)
- **`lab_corpus(action: "generate" | "fuzz" | "inspect")`**:
  - Generates deterministic, seed-reproducible `.testlab/corpus/<name>.jsonl` corpora across **6 orthogonal axes** (`linguistic`, `terminology`, `boundary`, `structural`, `state_order`, `extreme` "vạn nhất" edge cases).
  - Streams large corpora (`10,000 – 250,000+` items) in bounded O(batch) memory (`max_memory_mb`, `timeout_ms`, `max_file_bytes`) through the built-in determinism/glossary/entity-family oracle or an external command (`TESTLAB_CORPUS_BATCH_FILE`), freezing minimal reproducers on failure.
- **`lab_run` & `lab_stress`**:
  - `fast`: changed-scope / unit tests + entity-family checks (~1–5s).
  - `regression`: full locked suite + ratchet floor check + requirement verification (~15–45s). Pass `auto_lock_new: true` to automatically SHA-256 lock newly created passing test files (`AUTO_LOCK_DRIFT`).
  - `oracle`: executes `domain_rubric.json`'s `oracle_command` (live API/latency checks) required by the Pre-Deploy Gate before production deploy/release/push commands and clears `MOCK_ONLY_COVERAGE` warnings.
  - `stress` / `lab_stress`: `100,000 – 10,000,000+` parallel variants (`core_invariants` or `horizontal_variants`). Note: `builtin` stress alone does NOT clear `dirty_code_edits` or satisfy `PostInvocation` without a real project test run.

## 8. Autonomous Supersede (When Refactoring Changes Old Contracts)
Never delete or `.skip` a locked test directly (hooks will deny it). Call **`lab_supersede_case`** with:
- Clear reason (`>= 20` chars).
- Stronger replacement test passing Anti-Cheat + Multi-Facet checks + real execution against the replacement target.
- Assertion and variant counts `>=` the old locked case.

## 9. Post-Test Optimization Loop (`optimization_hints`)
After tests turn `PASS`, inspect `optimization_hints` returned by `lab_run` / `lab_stress`, optimize cleanly while keeping locked tests green, and re-run to prove speedup.

## 10. Design-by-Contract & Formal Verification (`lab_contract`, `tier: "formal"`)
For critical functions (payments, trading SL/TP, dosing, protocol checksums):
- Register `requires`/`ensures` contracts via `lab_contract(action: "register", ...)`.
- Run `verify` (boundary + parallel `rayon` bounded-exhaustive prover; rejects `VACUOUS_CONTRACT`, shrinks counterexamples & freezes to `.testlab/corpus/`).
- Run `prove` to invoke `Kani` (Rust) or `CrossHair + Z3` (Python). Never claim `smt_proven` if solver reports `TOOL_NOT_INSTALLED`.
- Run `scaffold` to emit ready-to-run Rust/Python/TypeScript contract harnesses.

## 11. Compact-Proof Handoff (`lab_checkpoint`)
Before long pauses or `/compact`, call **`lab_checkpoint(action: "save", ...)`** (~150 tokens). `PreInvocation` automatically rehydrates lab status, invariants, glossary/requirement counts, and checkpoint once after compaction.
- **All 22 MCP Tools**: `lab_init`, `lab_memory_query`, `lab_register_case`, `lab_run`, `lab_stress`, `lab_audit_integrity`, `lab_supersede_case`, `lab_save_domain_rubric`, `lab_research`, `lab_checkpoint`, `lab_glossary`, `lab_requirement`, `lab_entity_family`, `lab_corpus`, `lab_contract`, `lab_mutate`, `lab_stateful`, `lab_redteam`, `lab_openapi`, `lab_optimize`, `lab_hub`, `lab_security`.

## 12. Monotonic Optimization Champion & Global Cross-Session Hub (`lab_optimize`, `lab_hub`)
- **`lab_optimize`**: Record Pareto baselines (`p50_ms`, `p95_ms`, `artifact_bytes`) with warmup + median noise guard, generate leverage-ordered `challenge` playbooks, promote faster/smaller champions (auto-publishing winning techniques to the Hub), block regressions, and allow `PARITY_VERIFIED` only with `>= 2` distinct measured hypotheses.
- **`lab_hub`**: Share cross-session findings (`report`/`inbox`/`resolve`) and proven lessons (`publish_lesson`/`lessons`) via `~/.testlab/hub/` (or `TESTLAB_HUB_DIR`) with automatic secret/home-path redaction and idempotent directory/HTTP `sync`. `SessionStart` and `PreInvocation` surface unread findings once with zero spam.

## 13. Output Security Gate & Permission Ratchet (`lab_security`)
- **`scan_output`**: Pure-Rust parallel scan over output directories (`dist/`, `build/`, `out/`, `release/`) and archives (`.zip`, `.apk`, `.ipk`, `.jar`, `.crx`) for redacted secrets + Shannon entropy, `.env`/`.pem`/`.key`, dev home path leaks, zip-slip (`../`), sourcemaps, and SAST-lite sinks, with baseline-first suppression and optional **SARIF v2.1.0** export (`--sarif`).
- **`canary_check`**: Verifies injected canary markers (plain, URL-encoded, Base64) never leak into stdout, stderr, files, logs, or archives.
- **`audit_deps`**: Runs installed external scanners (`osv-scanner`, `trivy`, `cargo-audit`, `npm audit`, `pip-audit`) cleanly without bloating the binary or failing when absent.
- **`baseline`**: Locks accepted legacy fingerprints and WebExtension manifest permissions/CSP into `.testlab/security_baseline.json` (protected against tamper, refuses to swallow CRITICAL secrets) and activates opt-in Pre-Deploy Gate checks.
