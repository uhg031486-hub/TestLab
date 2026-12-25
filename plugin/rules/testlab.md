---
trigger: always_on
---
# TestLab Guardrails (Always On — v1.2.0)

When working in a repository containing `.testlab/` (or when building a new product/feature):
0. **Lab-First on new projects**: When creating a new project, app, service, library, or product (not a tiny one-off throwaway script), proactively call MCP `lab_init` to create `.testlab/` BEFORE writing the first product source file.
1. **Recall & Clarify first**: Call MCP `lab_memory_query` for the target `module_scope` before editing source files so old invariants, locked tests, glossary terms, and uncovered requirements are never forgotten. When the user explains domain terms or follow-up requirements, record them via `lab_glossary` and `lab_requirement`.
2. **Never tamper or cheat**: Never edit `.testlab/registry.json`, `.testlab/lab.manifest.json`, `.testlab/audit.log`, `.testlab/archive.jsonl`, `.testlab/glossary.json`, `.testlab/requirements.json`, `.testlab/entity_families.json`, or `.testlab/corpus/` directly (nor bypass via scripting runtimes), and never add `.skip`, `.only`, `#[ignore]`, `@pytest.mark.skip`, `XCTSkip`, `DISABLED_`, `waitForTimeout`, empty tests, or commented assertions.
3. **Prevent Entity A -> Entity B Regressions**: When fixing a bug on Entity A, call `lab_entity_family(action: "record_bug")` (and `verify` against sibling entities + `lab_corpus` for horizontal/extreme variants) so identical bugs cannot survive on Entity B.
4. **Evolve safely**: To replace an obsolete locked test after an intentional refactor/spec change, use MCP `lab_supersede_case` (requires reason >= 20 chars, stronger multi-facet replacement, and real execution; retired cases archive automatically).
5. **Verify before finishing**: After editing source files, call MCP `lab_run` (`fast` during iteration, `regression` before finishing, `lab_stress` / `lab_corpus` for core/algorithmic changes) and `lab_requirement(action: "verify")`. Note: `builtin` stress alone never clears dirty code edits; report real pass/fail metrics — never guess.
6. **Compact-proof handoff**: Before `/compact` or switching sessions on a long task, call MCP `lab_checkpoint(action: "save", task, next_step, active_modules)`. `PreInvocation` auto-rehydrates it after compaction.
7. **Legacy projects (opt-in)**: Untouched repositories without `.testlab/` are NOT auto-blocked or polluted with `.testlab/` on tiny quick edits. For substantial feature work or refactoring on a legacy repo, proactively suggest (or run once when requested) `lab_init(brownfield: true)` to snapshot baseline tests; from then on, TestLab stays permanently enforced on that repo.
