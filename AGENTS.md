# TestLab Agent Guidelines

When working in a repository with `.testlab/` (or creating a new project/app/service/library):

0. **Lab-First on new projects**: Call MCP `lab_init` to create `.testlab/` BEFORE writing the first product source file (skip only for tiny throwaway scripts).
1. **Recall first**: Call MCP `lab_memory_query` (`brief: true`, passing `target_files` / `module_scope`) before editing source files so invariants, locked tests, glossary terms, and uncovered `"must"` requirements stay in view without bloating context.
2. **Never tamper or cheat**: Never edit `.testlab/{registry.json,lab.manifest.json,audit.log,archive.jsonl,glossary.json,requirements.json,entity_families.json,contracts.json,corpus/}` directly, and never introduce `.skip`, `.only`, `#[ignore]`, `@pytest.mark.skip`, `XCTSkip`, `DISABLED_`, `waitForTimeout`, empty tests, or commented assertions.
3. **Prevent Entity A -> Entity B regressions**: After fixing a bug on Entity A, record the invariant with `lab_entity_family(action: "record_bug")` and verify sibling entities (`verify` + `lab_corpus`).
4. **Design-by-Contract & Formal Tier (`lab_contract`)**: For high-stakes functions (money, risk/SL/TP, dosing, protocol checksums), register `requires`/`ensures` specs via `lab_contract` (`verify` for bounded-exhaustive boundary + parallel checking, `prove` for `Kani`/`CrossHair+Z3`, `scaffold` for Rust/Python/TypeScript harnesses).
5. **Track terminology & requirements**: Persist user-explained terms via `lab_glossary` and requirements via `lab_requirement`. Requirements only promote to `verified` after a real passing `lab_run`.
6. **Evolve safely**: Replace obsolete locked tests through `lab_supersede_case` (requires `reason >= 20` chars, stronger multi-facet replacement, and passing execution; retired cases archive to `.testlab/archive.jsonl`).
7. **Verify, mutate, auto-lock & optimize**: Run `lab_run` (`fast` while iterating, `regression` before finishing, `formal` for contracts, `oracle` for live `oracle_command` checks before deploy/push, `auto_lock_new: true` to lock new passing test files), use `lab_mutate` (`dry_run: true` or targeted files) to verify tests actually kill injected faults instead of fake-greening, and act on `optimization_hints` (`MOCK_ONLY_COVERAGE`, `AUTO_LOCK_DRIFT`, `PERF_REGRESSION`, `THROUGHPUT_DROP`, hotspot flags).
8. **Compact-proof handoff**: Before `/compact` or switching sessions, call `lab_checkpoint(action: "save", task, next_step, active_modules)`.
9. **Legacy repos (opt-in)**: Untouched repositories without `.testlab/` are not blocked on tiny quick edits. For substantial features/refactors, suggest or run `lab_init(brownfield: true)` once.
