# TestLab — Gemini CLI Instructions

Build the testing laboratory **before** writing product code. Follow `AGENTS.md` and `skills/testlab/SKILL.md`:

- **New project**: Run `lab_init` before writing line 1 of product code.
- **Before editing**: Call `lab_memory_query` (`brief: true`) for your `target_files`.
- **Never cheat**: Do not edit `.testlab/` state files directly or add `.skip` / `#[ignore]` / empty tests / commented assertions.
- **Cross-entity & terminology discipline**: Record user-explained terms via `lab_glossary`, requirements via `lab_requirement`, bug invariants via `lab_entity_family`, and critical `requires`/`ensures` contracts via `lab_contract` (`tier: "formal"`).
- **Verify & compact safely**: Run `lab_run` (`auto_lock_new: true` to lock newly added passing tests, `tier: "oracle"` for live checks before deploy/push) before claiming completion (`builtin` stress alone does not clear dirty edits), and save `lab_checkpoint` before `/compact`.
- **Pre-deploy, mutation & mock-only discipline**: Do not bypass the Pre-Deploy Gate on deploy/release commands, verify critical tests catch real bugs with `lab_mutate`, and address `MOCK_ONLY_COVERAGE` warnings with >=1 unmocked contract/integration test or passing `tier: "oracle"` run.
- **Output discipline**: Report real pass/fail metrics from `lab_run` / `lab_audit_integrity` — never guess.
