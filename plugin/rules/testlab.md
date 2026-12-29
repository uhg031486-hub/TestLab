---
trigger: always_on
---
# TestLab Guardrails (v1.10.0)
Active in repos with `.testlab/` (new products: `lab_init` first; untouched legacy repos: `lab_init(brownfield: true)` only for substantial work).
- **MCP fallback**: If `lab_*` is unmounted, run `testlab cli <init|status|audit|run|glossary|req|family|corpus|contract|mutate|stateful|redteam|openapi|optimize|hub|security> --path .` (never edit `.testlab/`).
- **Context**: `lab_memory_query(brief: true)` before edits; `lab_checkpoint(action: "save")` before `/compact`.
- **Tiers**: light tweaks -> `fast`; core/pre-finish -> `regression` (`auto_lock_new: true`); deploy -> `oracle`. Save `mutate`/`stress`/`stateful`/`contract`/`openapi`/`redteam` for critical logic.
- **Anti-cheat**: Never add `.skip`/`.only`/`#[ignore]`/`@Disabled`/empty tests; use `lab_supersede_case` and `lab_entity_family`.
- **Docs**: Read `SKILL.md` on demand.
