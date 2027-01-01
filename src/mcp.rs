use crate::adapters::{default_commands_for_project, load_adapter, validate_and_save_rubric};
use crate::families::{
    seed_entity_families_from_adapter, verify_entity_families,
};
use crate::glossary::{
    classify_text, compute_requirement_coverage, normalize_for_match, seed_glossary_from_adapter,
};
use crate::models::{
    AntiCheatViolation, CaseStatus, DomainRubric, EnforcementMode, EntityPayloadCase, Facet,
    GlossaryTerm, InvariantEntry, LabCheckpoint, LabManifest, MockCoverageReport, PayloadAssertion,
    RequirementRecord, RequirementStatus, ResearchSource, RunTier, TestCaseRecord, TestKind,
};
use crate::ratchet::{escalate_ratchet, floor_for_level, level_for_loc, validate_new_case, validate_supersede};
use crate::research::search_web_hybrid;
use crate::runner::{
    auto_lock_new_test_files, execute_run, format_delta_json, parse_test_output, require_lab,
    resolve_python_pytest_cmd,
};
use crate::scanner::{
    analyze_mock_coverage, content_has_network_calls, detect_domain, detect_project_profile,
    discover_test_files, eval_test_file_mock_flags, find_unlocked_test_files, infer_scope,
    is_ignored_dir, is_network_domain, is_source_ext, is_test_file, has_test_code_ext,
    scan_content_anti_cheat_tiered, scan_inline_rust_tests_content_tiered,
    scan_test_file_with_profile,
};
use crate::storage::{
    append_archive_case, append_audit, clear_checkpoint, lab_exists, load_checkpoint,
    load_entity_families, load_glossary, load_manifest, load_registry, load_requirements,
    load_state, normalize_rel_path, save_checkpoint, save_entity_families, save_glossary,
    save_manifest, save_registry, save_requirements, save_state, sha256_bytes, write_invariants_md,
};
use crate::stress::{run_builtin_stress, run_external_stress, run_shell};
use crate::variants::{
    fuzz_corpus_stream, generate_corpus_jsonl, inspect_corpus_jsonl, CorpusConfig,
};
use anyhow::{bail, Result};
use chrono::Utc;
use rayon::prelude::*;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub fn run_mcp_stdio() -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                writeln!(out, "{err}")?;
                out.flush()?;
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        // Notifications have no `id`; do not reply.
        if id.is_none() {
            continue;
        }

        let resp = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "testlab",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }),
            "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tool_definitions() }
            }),
            "tools/call" => {
                let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                match dispatch_tool(name, &args) {
                    Ok(text) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": text }],
                            "isError": false
                        }
                    }),
                    Err(e) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": format!("ERROR: {e}") }],
                            "isError": true
                        }
                    }),
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {method}") }
            }),
        };

        writeln!(out, "{resp}")?;
        out.flush()?;
    }
    Ok(())
}

pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "lab_init",
            "description": "Init .testlab/.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "domain": { "type": "string" },
                    "brownfield": { "type": "boolean" },
                    "mode": { "type": "string", "enum": ["enforce", "ask", "warn", "shadow"] },
                    "strict_anti_cheat": { "type": "boolean" },
                    "modules": { "type": "array", "items": { "type": "string" } }
                }
            }
        },
        {
            "name": "lab_memory_query",
            "description": "Query locks/invariants/glossary.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "module_scope": { "type": "string" },
                    "target_files": { "type": "array", "items": { "type": "string" } },
                    "brief": { "type": "boolean" }
                }
            }
        },
        {
            "name": "lab_register_case",
            "description": "Register test case.",
            "inputSchema": {
                "type": "object",
                "required": ["id", "file", "module_scope", "summary"],
                "properties": {
                    "path": { "type": "string" },
                    "id": { "type": "string" },
                    "file": { "type": "string" },
                    "module_scope": { "type": "string" },
                    "kind": { "type": "string", "enum": ["contract", "internal"] },
                    "facets": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "enum": ["happy", "boundary", "negative", "state_order", "domain_hazard", "invariant"]
                        }
                    },
                    "summary": { "type": "string" },
                    "lock": { "type": "boolean" },
                    "requirement_ids": { "type": "array", "items": { "type": "string" } },
                    "auto_create_requirement": { "type": "boolean" },
                    "entity_family": { "type": "string" },
                    "glossary_terms": { "type": "array", "items": { "type": "string" } }
                }
            }
        },
        {
            "name": "lab_run",
            "description": "Run tests (delta JSON).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "tier": { "type": "string", "enum": ["fast", "regression", "stress", "failed_only", "formal", "oracle"] },
                    "module_filter": { "type": "string" },
                    "variants": { "type": "integer" },
                    "auto_lock_new": { "type": "boolean" }
                }
            }
        },
        {
            "name": "lab_stress",
            "description": "Parallel stress fuzzer.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "target": { "type": "string" },
                    "variants": { "type": "integer" },
                    "seed": { "type": "integer" },
                    "command": { "type": "string" }
                }
            }
        },
        {
            "name": "lab_audit_integrity",
            "description": "Audit locks/anti-cheat/mocks.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" }
                }
            }
        },
        {
            "name": "lab_supersede_case",
            "description": "Supersede locked test.",
            "inputSchema": {
                "type": "object",
                "required": ["old_case_id", "new_case_id", "new_file", "reason"],
                "properties": {
                    "path": { "type": "string" },
                    "old_case_id": { "type": "string" },
                    "new_case_id": { "type": "string" },
                    "new_file": { "type": "string" },
                    "module_scope": { "type": "string" },
                    "facets": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "enum": ["happy", "boundary", "negative", "state_order", "domain_hazard", "invariant"]
                        }
                    },
                    "reason": { "type": "string" },
                    "summary": { "type": "string" }
                }
            }
        },
        {
            "name": "lab_save_domain_rubric",
            "description": "Save domain rubric.",
            "inputSchema": {
                "type": "object",
                "required": ["domain", "display_name", "invariants", "domain_hazards", "oracle_command", "min_variants"],
                "properties": {
                    "path": { "type": "string" },
                    "domain": { "type": "string" },
                    "display_name": { "type": "string" },
                    "invariants": { "type": "array", "items": { "type": "string" } },
                    "domain_hazards": { "type": "array", "items": { "type": "string" } },
                    "oracle_command": { "type": "string" },
                    "min_variants": { "type": "integer" },
                    "proprietary_offline": { "type": "boolean" },
                    "research_sources": { "type": "array", "items": { "type": "object" } }
                }
            }
        },
        {
            "name": "lab_research",
            "description": "Cached domain search.",
            "inputSchema": {
                "type": "object",
                "required": ["query"],
                "properties": {
                    "path": { "type": "string" },
                    "query": { "type": "string" },
                    "max_results": { "type": "integer" },
                    "no_cache": { "type": "boolean" }
                }
            }
        },
        {
            "name": "lab_checkpoint",
            "description": "Handoff checkpoint.",
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "path": { "type": "string" },
                    "action": { "type": "string", "enum": ["save", "load", "clear"] },
                    "task": { "type": "string" },
                    "active_modules": { "type": "array", "items": { "type": "string" } },
                    "pending_failures": { "type": "array", "items": { "type": "string" } },
                    "next_step": { "type": "string" },
                    "notes": { "type": "array", "items": { "type": "string" } }
                }
            }
        },
        {
            "name": "lab_glossary",
            "description": "Domain glossary.",
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "path": { "type": "string" },
                    "action": { "type": "string", "enum": ["register", "query", "classify", "seed_from_adapter", "delete"] },
                    "term": { "type": "string" },
                    "canonical_class": { "type": "string" },
                    "definition": { "type": "string" },
                    "aliases": { "type": "array", "items": { "type": "string" } },
                    "validation_rules": { "type": "array", "items": { "type": "string" } },
                    "negative_examples": { "type": "array", "items": { "type": "string" } },
                    "domain": { "type": "string" },
                    "query": { "type": "string" },
                    "brief": { "type": "boolean" },
                    "text": { "type": "string" }
                }
            }
        },
        {
            "name": "lab_requirement",
            "description": "Requirements trace.",
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "path": { "type": "string" },
                    "action": { "type": "string", "enum": ["register", "link", "status", "verify"] },
                    "id": { "type": "string" },
                    "title": { "type": "string" },
                    "description": { "type": "string" },
                    "module_scopes": { "type": "array", "items": { "type": "string" } },
                    "linked_terms": { "type": "array", "items": { "type": "string" } },
                    "priority": { "type": "string", "enum": ["must", "should", "edge"] },
                    "case_id": { "type": "string" },
                    "family_id": { "type": "string" },
                    "term": { "type": "string" }
                }
            }
        },
        {
            "name": "lab_entity_family",
            "description": "Entity A->B guards.",
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "path": { "type": "string" },
                    "action": { "type": "string", "enum": ["record_bug", "add_entity", "verify", "seed_from_adapter", "list"] },
                    "id": { "type": "string" },
                    "family_name": { "type": "string" },
                    "origin_entity": { "type": "string" },
                    "covered_entities": { "type": "array", "items": { "type": "string" } },
                    "bug_pattern": { "type": "string" },
                    "invariant_rule": { "type": "string" },
                    "glossary_class": { "type": "string" },
                    "module_scope": { "type": "string" },
                    "forbidden_source_regex": { "type": "string" },
                    "require_all_entities_in_tests": { "type": "boolean" },
                    "payload_assertions": { "type": "array", "items": { "type": "object" } },
                    "sample_payloads": { "type": "array", "items": { "type": "object" } },
                    "requirement_ids": { "type": "array", "items": { "type": "string" } },
                    "entity": { "type": "string" },
                    "sample_payload": { "type": "object" },
                    "payloads": { "type": "array", "items": { "type": "object" } },
                    "domain": { "type": "string" }
                }
            }
        },
        {
            "name": "lab_corpus",
            "description": "6-axis corpus fuzz.",
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "path": { "type": "string" },
                    "action": { "type": "string", "enum": ["generate", "fuzz", "inspect"] },
                    "name": { "type": "string" },
                    "domain": { "type": "string" },
                    "file": { "type": "string" },
                    "target": { "type": "string" },
                    "count": { "type": "integer" },
                    "seed": { "type": "integer" },
                    "max_memory_mb": { "type": "integer" },
                    "timeout_ms": { "type": "integer" },
                    "max_file_bytes": { "type": "integer" },
                    "command": { "type": "string" }
                }
            }
        },
        {
            "name": "lab_contract",
            "description": "DbC contracts.",
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "path": { "type": "string" },
                    "action": { "type": "string", "enum": ["register", "list", "verify", "prove", "scaffold"] },
                    "id": { "type": "string" },
                    "target_symbol": { "type": "string" },
                    "module_scope": { "type": "string" },
                    "language": { "type": "string" },
                    "params": { "type": "array", "items": { "type": "object" } },
                    "requires": { "type": "array", "items": { "type": "string" } },
                    "ensures": { "type": "array", "items": { "type": "string" } },
                    "result_expr": { "type": "string" },
                    "samples": { "type": "array", "items": { "type": "object" } },
                    "formal_command": { "type": "string" },
                    "requirement_ids": { "type": "array", "items": { "type": "string" } },
                    "variants": { "type": "integer" },
                    "seed": { "type": "integer" },
                    "command": { "type": "string" },
                    "tool": { "type": "string" }
                }
            }
        },
        {
            "name": "lab_mutate",
            "description": "Mutation testing.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "target_files": { "type": "array", "items": { "type": "string" } },
                    "module_scope": { "type": "string" },
                    "command": { "type": "string" },
                    "max_mutants": { "type": "integer" },
                    "timeout_ms": { "type": "integer" },
                    "min_score": { "type": "number" },
                    "seed": { "type": "integer" },
                    "dry_run": { "type": "boolean" }
                }
            }
        },
        {
            "name": "lab_stateful",
            "description": "Stateful fuzz.",
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "path": { "type": "string" },
                    "action": { "type": "string", "enum": ["register", "list", "verify", "preset"] },
                    "id": { "type": "string" },
                    "preset": { "type": "string", "enum": ["trading_order", "ecommerce_cart", "wallet_ledger"] },
                    "description": { "type": "string" },
                    "module_scope": { "type": "string" },
                    "initial_state": { "type": "object" },
                    "actions": { "type": "array", "items": { "type": "object" } },
                    "invariants": { "type": "array", "items": { "type": "string" } },
                    "sequences": { "type": "integer" },
                    "max_steps": { "type": "integer" },
                    "seed": { "type": "integer" }
                }
            }
        },
        {
            "name": "lab_redteam",
            "description": "AI red-team.",
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "path": { "type": "string" },
                    "action": { "type": "string", "enum": ["generate", "evaluate", "audit_text"] },
                    "name": { "type": "string" },
                    "count": { "type": "integer" },
                    "seed": { "type": "integer" },
                    "cases": { "type": "array", "items": { "type": "object" } },
                    "cases_file": { "type": "string" },
                    "command": { "type": "string" },
                    "timeout_ms": { "type": "integer" },
                    "prompt": { "type": "string" },
                    "context": { "type": "string" },
                    "response": { "type": "string" },
                    "category": { "type": "string" },
                    "required_keys": { "type": "array", "items": { "type": "string" } },
                    "forbidden_terms": { "type": "array", "items": { "type": "string" } },
                    "required_terms": { "type": "array", "items": { "type": "string" } },
                    "forbidden_pronouns": { "type": "array", "items": { "type": "string" } }
                }
            }
        },
        {
            "name": "lab_openapi",
            "description": "OpenAPI fuzzer.",
            "inputSchema": {
                "type": "object",
                "required": ["action", "spec"],
                "properties": {
                    "path": { "type": "string" },
                    "action": { "type": "string", "enum": ["inspect", "generate", "fuzz"] },
                    "spec": { "type": "string" },
                    "name": { "type": "string" },
                    "base_url": { "type": "string" },
                    "max_cases": { "type": "integer" },
                    "timeout_ms": { "type": "integer" },
                    "seed": { "type": "integer" }
                }
            }
        },
        {
            "name": "lab_optimize",
            "description": "Perf/size ratchet.",
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "path": { "type": "string" },
                    "hub_dir": { "type": "string" },
                    "action": { "type": "string", "enum": ["record_baseline", "challenge", "submit", "list"] },
                    "target": { "type": "string" },
                    "command": { "type": "string" },
                    "artifact_path": { "type": "string" },
                    "runs": { "type": "integer" },
                    "min_gain_pct": { "type": "number" },
                    "noise_pct": { "type": "number" },
                    "technique": { "type": "string" },
                    "attempts": { "type": "array", "items": { "type": "object" } }
                }
            }
        },
        {
            "name": "lab_hub",
            "description": "Cross-session hub.",
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "hub_dir": { "type": "string" },
                    "action": { "type": "string", "enum": ["report", "inbox", "resolve", "publish_lesson", "lessons", "sync"] },
                    "from_project": { "type": "string" },
                    "target_project": { "type": "string" },
                    "severity": { "type": "string" },
                    "title": { "type": "string" },
                    "evidence": { "type": "string" },
                    "id": { "type": "string" },
                    "resolution": { "type": "string" },
                    "include_resolved": { "type": "boolean" },
                    "domain": { "type": "string" },
                    "stack": { "type": "string" },
                    "kind": { "type": "string" },
                    "technique": { "type": "string" },
                    "measured_gain": { "type": "string" },
                    "source_project": { "type": "string" },
                    "limit": { "type": "integer" },
                    "remote_dir": { "type": "string" },
                    "sync_url": { "type": "string" },
                    "token": { "type": "string" }
                }
            }
        },
        {
            "name": "lab_security",
            "description": "Output secrets/SARIF/canary/deps/agent/osv.",
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "path": { "type": "string" },
                    "action": { "type": "string", "enum": ["scan_output", "scan_agent", "osv", "canary_check", "audit_deps", "baseline", "status"] },
                    "targets": { "type": "array", "items": { "type": "string" } },
                    "include_source": { "type": "boolean" },
                    "strict": { "type": "boolean" },
                    "sarif_path": { "type": "string" },
                    "canaries": { "type": "array", "items": { "type": "string" } },
                    "command": { "type": "string" },
                    "enforce_baseline": { "type": "boolean" }
                }
            }
        }
    ])
}

pub fn dispatch_tool(name: &str, args: &Value) -> Result<String> {
    let root = args
        .get("path")
        .and_then(|v| v.as_str())
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    match name {
        "lab_init" => {
            let domain = args.get("domain").and_then(|v| v.as_str());
            let brownfield = args.get("brownfield").and_then(|v| v.as_bool()).unwrap_or(false);
            let mode = match args.get("mode").and_then(|v| v.as_str()) {
                Some("ask") => EnforcementMode::Ask,
                Some("warn") => EnforcementMode::Warn,
                Some("shadow") => EnforcementMode::Shadow,
                _ => EnforcementMode::Enforce,
            };
            let strict = args
                .get("strict_anti_cheat")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let modules = string_vec(args.get("modules"));
            let res = init_lab_with_options(&root, domain, brownfield, mode, strict, &modules)?;
            Ok(serde_json::to_string(&res)?)
        }
        "lab_memory_query" => {
            require_lab(&root)?;
            let scope = args.get("module_scope").and_then(|v| v.as_str()).unwrap_or("");
            let target_files = string_vec(args.get("target_files"));
            let brief = args.get("brief").and_then(|v| v.as_bool()).unwrap_or(true);
            let manifest = load_manifest(&root)?;
            let registry = load_registry(&root)?;
            let cp = load_checkpoint(&root);

            let matches_filter = |item_scope: &str, item_file: Option<&str>| -> bool {
                if scope.is_empty() && target_files.is_empty() {
                    return true;
                }
                let clean_item = item_scope.trim_end_matches('/');
                let is_wild = item_scope == "*" || clean_item == "tests" || clean_item == "test";
                if !scope.is_empty()
                    && (is_wild
                        || item_scope.starts_with(scope)
                        || scope.starts_with(clean_item)
                        || item_file.map(|f| f.starts_with(scope)).unwrap_or(false))
                {
                    return true;
                }
                for tf in &target_files {
                    let norm_tf = tf.replace('\\', "/");
                    if is_wild
                        || norm_tf.starts_with(clean_item)
                        || item_file.map(|f| f == norm_tf || norm_tf.contains(f)).unwrap_or(false)
                    {
                        return true;
                    }
                }
                false
            };

            let cases: Vec<Value> = registry
                .cases
                .iter()
                .filter(|c| c.status == CaseStatus::Locked)
                .filter(|c| matches_filter(&c.module_scope, Some(&c.file)))
                .take(if brief { 10 } else { 20 })
                .map(|c| {
                    if brief {
                        let s: String = c.summary.chars().take(80).collect();
                        json!({ "id": c.id, "file": c.file, "summary": s })
                    } else {
                        json!({
                            "id": c.id,
                            "file": c.file,
                            "scope": c.module_scope,
                            "facets": c.facets,
                            "variants": c.variant_count,
                            "assertions": c.assertion_count,
                            "summary": c.summary,
                            "requirement_ids": c.requirement_ids,
                            "entity_family": c.entity_family
                        })
                    }
                })
                .collect();

            let invariants: Vec<Value> = registry
                .invariants
                .iter()
                .filter(|i| matches_filter(&i.module_scope, None))
                .take(if brief { 8 } else { 20 })
                .map(|i| {
                    if brief {
                        let r: String = i.rule.chars().take(90).collect();
                        json!(format!("{}: {r}", i.id))
                    } else {
                        json!({ "id": i.id, "scope": i.module_scope, "rule": i.rule })
                    }
                })
                .collect();

            let glossary_store = load_glossary(&root);
            let glossary_terms: Vec<Value> = glossary_store
                .terms
                .iter()
                .take(if brief { 8 } else { 30 })
                .map(|t| {
                    if brief {
                        json!(format!("{} -> {}", t.term, t.canonical_class))
                    } else {
                        json!({
                            "term": t.term,
                            "canonical_class": t.canonical_class,
                            "aliases": t.aliases,
                            "validation_rules": t.validation_rules
                        })
                    }
                })
                .collect();

            let req_store = load_requirements(&root);
            let fam_store = load_entity_families(&root);
            let req_cov = compute_requirement_coverage(&req_store, &registry, &fam_store, None);
            let uncovered_requirements: Vec<Value> = req_store
                .requirements
                .iter()
                .filter(|r| req_cov.uncovered_must.contains(&r.id))
                .take(if brief { 6 } else { 20 })
                .map(|r| {
                    if brief {
                        let t: String = r.title.chars().take(70).collect();
                        json!(format!("{}: {t}", r.id))
                    } else {
                        json!({ "id": r.id, "title": r.title, "priority": r.priority, "status": r.status })
                    }
                })
                .collect();

            let mut out = if brief {
                json!({
                    "domain": manifest.domain,
                    "level": manifest.ratchet.level,
                    "peak_passed": manifest.ratchet.peak_passed,
                    "min_variants": manifest.ratchet.min_variants_executed,
                    "cases": cases,
                    "invariants": invariants,
                    "glossary_terms": glossary_terms,
                    "uncovered_requirements": uncovered_requirements
                })
            } else {
                json!({
                    "domain": manifest.domain,
                    "ratchet": manifest.ratchet,
                    "matched_cases": cases,
                    "matched_invariants": invariants,
                    "glossary_terms": glossary_terms,
                    "uncovered_requirements": uncovered_requirements
                })
            };
            if !manifest.workspace_modules.is_empty() {
                let names: Vec<&str> = manifest
                    .workspace_modules
                    .iter()
                    .map(|m| m.name.as_str())
                    .collect();
                out["workspace_modules"] = json!(names);
            }
            if let Some(c) = cp {
                out["checkpoint"] = json!({ "task": c.task, "next_step": c.next_step, "active_modules": c.active_modules });
            }
            Ok(out.to_string())
        }
        "lab_register_case" => {
            require_lab(&root)?;
            let manifest = load_manifest(&root)?;
            let mut registry = load_registry(&root)?;
            let id = args.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
            let file_arg = args.get("file").and_then(|v| v.as_str()).unwrap_or("");
            let scope = args.get("module_scope").and_then(|v| v.as_str()).unwrap_or("");
            let summary = args.get("summary").and_then(|v| v.as_str()).unwrap_or("");
            let lock = args.get("lock").and_then(|v| v.as_bool()).unwrap_or(false);
            let kind = if args.get("kind").and_then(|v| v.as_str()) == Some("internal") {
                TestKind::Internal
            } else {
                TestKind::Contract
            };
            let requirement_ids = string_vec(args.get("requirement_ids"));
            let auto_create_req = args
                .get("auto_create_requirement")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let entity_family = args
                .get("entity_family")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .filter(|s| !s.trim().is_empty());
            let glossary_terms = string_vec(args.get("glossary_terms"));

            let mut req_store = load_requirements(&root);
            for rid in &requirement_ids {
                if !req_store.requirements.iter().any(|r| r.id == *rid) {
                    if auto_create_req {
                        req_store.requirements.push(RequirementRecord {
                            id: rid.clone(),
                            title: rid.clone(),
                            description: summary.to_string(),
                            module_scopes: if scope.is_empty() {
                                vec![]
                            } else {
                                vec![scope.to_string()]
                            },
                            linked_terms: glossary_terms.clone(),
                            linked_case_ids: vec![],
                            linked_family_ids: entity_family.iter().cloned().collect(),
                            status: RequirementStatus::Active,
                            priority: "must".to_string(),
                            created_at: Utc::now(),
                            updated_at: Utc::now(),
                        });
                    } else {
                        bail!("CASE_REJECTED: UNKNOWN_REQUIREMENT_ID: {rid}");
                    }
                }
            }

            let (declared_facets, unknown_facets) = parse_facets_checked(args.get("facets"));
            if !unknown_facets.is_empty() {
                bail!(
                    "CASE_REJECTED: UNKNOWN_FACET(S): {} (valid facets: happy, boundary, negative, state_order, domain_hazard, invariant)",
                    unknown_facets.join(", ")
                );
            }
            let abs = resolve_path(&root, file_arg);
            if !crate::storage::is_path_inside_root(&root, &abs) {
                bail!(
                    "PATH_OUTSIDE_ROOT: test file '{}' escapes project root",
                    file_arg
                );
            }
            let (scan, _) = scan_test_file_with_profile(&root, &abs, manifest.strict_anti_cheat)?;
            if let Err(errs) = validate_new_case(&manifest.ratchet, &declared_facets, &scan, false) {
                bail!("CASE_REJECTED: {}", errs.join(" | "));
            }
            let mut all_facets = declared_facets;
            for f in &scan.facets_detected {
                if !all_facets.contains(f) {
                    all_facets.push(*f);
                }
            }
            registry.cases.retain(|c| c.id != id);
            registry.cases.push(TestCaseRecord {
                id: id.to_string(),
                file: scan.file.clone(),
                module_scope: scope.to_string(),
                kind,
                status: if lock { CaseStatus::Locked } else { CaseStatus::Red },
                sha256: scan.sha256,
                facets: all_facets,
                variant_count: scan.variants,
                assertion_count: scan.assertions,
                summary: summary.to_string(),
                registered_at: Utc::now(),
                locked_at: if lock { Some(Utc::now()) } else { None },
                superseded_by: None,
                supersede_reason: None,
                requirement_ids: requirement_ids.clone(),
                entity_family: entity_family.clone(),
                glossary_terms: glossary_terms.clone(),
            });
            save_registry(&root, &registry)?;

            // Link case_id to requirements (NEVER promotes Active -> Verified here)
            if !requirement_ids.is_empty() {
                for req in &mut req_store.requirements {
                    if requirement_ids.contains(&req.id) && !req.linked_case_ids.contains(&id.to_string()) {
                        req.linked_case_ids.push(id.to_string());
                        req.updated_at = Utc::now();
                    }
                }
                if req_store.schema_version == 0 {
                    req_store.schema_version = 1;
                }
                save_requirements(&root, &req_store)?;
            }

            append_audit(
                &root,
                if lock { "CASE_LOCKED" } else { "CASE_REGISTERED_RED" },
                Some(id),
                &format!("file={} variants={} assertions={}", scan.file, scan.variants, scan.assertions),
                "mcp",
            )?;
            let st_now = load_state(&root);
            let oracle_fresh = st_now.last_oracle_passed == Some(true)
                && match (st_now.last_edit_at, st_now.last_oracle_at) {
                    (Some(e), Some(o)) => o >= e,
                    (None, Some(_)) => true,
                    _ => false,
                };
            let mock_report = analyze_mock_coverage(&root, &manifest.domain, oracle_fresh);
            let mut resp = json!({
                "status": if lock { "LOCKED" } else { "RED" },
                "id": id,
                "file": scan.file,
                "variants": scan.variants,
                "assertions": scan.assertions,
                "requirement_ids": requirement_ids,
                "entity_family": entity_family,
                "glossary_terms": glossary_terms
            });
            if let Some(w) = mock_report.warning {
                resp["warning"] = json!(w);
            }
            Ok(resp.to_string())
        }
        "lab_run" => {
            require_lab(&root)?;
            let tier = match args.get("tier").and_then(|v| v.as_str()) {
                Some("regression") => RunTier::Regression,
                Some("stress") => RunTier::Stress,
                Some("failed_only") => RunTier::FailedOnly,
                Some("formal") => RunTier::Formal,
                Some("oracle") => RunTier::Oracle,
                _ => RunTier::Fast,
            };
            let filter = args.get("module_filter").and_then(|v| v.as_str());
            let variants = args.get("variants").and_then(|v| v.as_u64());
            let auto_lock_new = args
                .get("auto_lock_new")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut summary = execute_run(&root, tier, filter, variants)?;
            if auto_lock_new
                && summary.status == "PASS"
                && matches!(tier, RunTier::Fast | RunTier::Regression | RunTier::FailedOnly)
            {
                let (locked, rejected) = auto_lock_new_test_files(&root)?;
                let reg_after = load_registry(&root)?;
                let rem = find_unlocked_test_files(&root, &reg_after);
                let rem_total = rem.len();
                summary.unlocked_test_files = rem.into_iter().take(5).collect();
                summary
                    .optimization_hints
                    .retain(|h| !h.starts_with("AUTO_LOCK_DRIFT:"));
                if rem_total > 0 {
                    let preview = summary.unlocked_test_files.join(", ");
                    summary.optimization_hints.push(format!(
                        "AUTO_LOCK_DRIFT: {rem_total} passing test file(s) not locked in registry.json ({preview}). Lock via lab_register_case(lock: true) or lab_run(auto_lock_new: true)."
                    ));
                }
                let mut v: Value = serde_json::from_str(&format_delta_json(&summary))?;
                if !locked.is_empty() {
                    v["auto_locked_files"] = json!(locked);
                }
                if !rejected.is_empty() {
                    v["auto_lock_rejected"] = json!(rejected);
                }
                return Ok(v.to_string());
            }
            Ok(format_delta_json(&summary))
        }
        "lab_stress" => {
            let target = args
                .get("target")
                .and_then(|v| v.as_str())
                .unwrap_or("core_invariants");
            let variants = args.get("variants").and_then(|v| v.as_u64()).unwrap_or(100_000);
            let seed = args
                .get("seed")
                .and_then(|v| v.as_u64())
                .unwrap_or(0x517cc1b727220a95);
            let summary = if let Some(cmd) = args.get("command").and_then(|v| v.as_str()) {
                run_external_stress(&root, cmd, target, variants, seed)?
            } else {
                run_builtin_stress(&root, target, variants, seed)
            };
            if lab_exists(&root) && summary.status == "PASS" {
                let st = load_state(&root);
                if st.dirty_code_edits.is_empty() && st.last_run_passed != Some(false) {
                    let mut m = load_manifest(&root)?;
                    let reg = load_registry(&root)?;
                    let locked = reg.cases.iter().filter(|c| c.status == CaseStatus::Locked).count();
                    let asserts: usize = reg
                        .cases
                        .iter()
                        .filter(|c| c.status == CaseStatus::Locked)
                        .map(|c| c.assertion_count)
                        .sum();
                    let profile = detect_project_profile(&root);
                    m.ratchet = escalate_ratchet(&m.ratchet, profile.source_loc, m.ratchet.peak_passed, asserts, summary.variants_executed, locked);
                    m.updated_at = Utc::now();
                    let _ = save_manifest(&root, &m);
                }
            }
            Ok(serde_json::to_string(&summary)?)
        }
        "lab_audit_integrity" => {
            require_lab(&root)?;
            let res = audit_integrity(&root)?;
            Ok(serde_json::to_string(&res)?)
        }
        "lab_supersede_case" => {
            require_lab(&root)?;
            let manifest = load_manifest(&root)?;
            let mut registry = load_registry(&root)?;
            let old_id = args.get("old_case_id").and_then(|v| v.as_str()).unwrap_or("");
            let new_id = args.get("new_case_id").and_then(|v| v.as_str()).unwrap_or("");
            let new_file = args.get("new_file").and_then(|v| v.as_str()).unwrap_or("");
            let reason = args.get("reason").and_then(|v| v.as_str()).unwrap_or("");
            let summary = args.get("summary").and_then(|v| v.as_str()).unwrap_or(reason);
            let scope = args.get("module_scope").and_then(|v| v.as_str()).unwrap_or("");
            let (facets, unknown_facets) = parse_facets_checked(args.get("facets"));
            if !unknown_facets.is_empty() {
                bail!(
                    "SUPERSEDE_DENIED: UNKNOWN_FACET(S): {} (valid facets: happy, boundary, negative, state_order, domain_hazard, invariant)",
                    unknown_facets.join(", ")
                );
            }

            let abs = resolve_path(&root, new_file);
            if !crate::storage::is_path_inside_root(&root, &abs) {
                bail!(
                    "PATH_OUTSIDE_ROOT: replacement file '{}' escapes project root",
                    new_file
                );
            }
            let (scan, _) = scan_test_file_with_profile(&root, &abs, manifest.strict_anti_cheat)?;
            let replacement_passed = verify_replacement_execution(&root, &manifest, &scan.file)?;
            let decision = validate_supersede(
                &manifest.ratchet,
                &registry,
                old_id,
                reason,
                &scan,
                &facets,
                replacement_passed,
            );
            if !decision.approved {
                bail!("SUPERSEDE_DENIED: {}", decision.reasons.join(" | "));
            }
            let old_file_opt = registry
                .cases
                .iter()
                .find(|c| c.id == old_id)
                .map(|c| c.file.clone());
            if let Some(pos) = registry.cases.iter().position(|c| c.id == old_id) {
                let mut archived = registry.cases.remove(pos);
                archived.status = CaseStatus::Superseded;
                archived.superseded_by = Some(new_id.to_string());
                archived.supersede_reason = Some(reason.to_string());
                append_archive_case(&root, &archived)?;
            }
            let mut combined_facets = facets;
            for f in &scan.facets_detected {
                if !combined_facets.contains(f) {
                    combined_facets.push(*f);
                }
            }
            registry.cases.push(TestCaseRecord {
                id: new_id.to_string(),
                file: scan.file.clone(),
                module_scope: scope.to_string(),
                kind: TestKind::Contract,
                status: CaseStatus::Locked,
                sha256: scan.sha256,
                facets: combined_facets,
                variant_count: scan.variants,
                assertion_count: scan.assertions,
                summary: summary.to_string(),
                registered_at: Utc::now(),
                locked_at: Some(Utc::now()),
                superseded_by: None,
                supersede_reason: None,
                ..Default::default()
            });
            save_registry(&root, &registry)?;
            append_audit(
                &root,
                "CASE_SUPERSEDED",
                Some(old_id),
                &format!("replaced_by={new_id} reason={reason}"),
                "autonomous-ratchet-gate",
            )?;
            let note = old_file_opt
                .filter(|old_f| !old_f.eq_ignore_ascii_case(&scan.file) && resolve_path(&root, old_f).exists())
                .map(|old_f| {
                    format!(
                        "Old locked file '{old_f}' is now unlocked/superseded. Remove or update it before running full-suite lab_run if your runner auto-discovers it."
                    )
                });
            let mut resp = json!({
                "status": "APPROVED_AND_LOCKED",
                "superseded": old_id,
                "new_case_id": new_id,
                "variants": scan.variants,
                "assertions": scan.assertions
            });
            if let Some(n) = note {
                resp["note"] = Value::String(n);
            }
            Ok(resp.to_string())
        }
        "lab_save_domain_rubric" => {
            require_lab(&root)?;
            let rubric = DomainRubric {
                domain: args.get("domain").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                display_name: args.get("display_name").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                invariants: string_vec(args.get("invariants")),
                domain_hazards: string_vec(args.get("domain_hazards")),
                oracle_command: args.get("oracle_command").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                min_variants: args.get("min_variants").and_then(|v| v.as_u64()).unwrap_or(0),
                proprietary_offline: args.get("proprietary_offline").and_then(|v| v.as_bool()).unwrap_or(false),
                research_sources: args
                    .get("research_sources")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .map(|o| ResearchSource {
                                title: o.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                                url: o.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                                finding: o.get("finding").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
                updated_at: Utc::now(),
            };
            validate_and_save_rubric(&root, &rubric)?;
            Ok(json!({"status": "SAVED", "domain": rubric.domain, "min_variants": rubric.min_variants}).to_string())
        }
        "lab_research" => {
            let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
            if query.trim().is_empty() {
                bail!("query cannot be empty");
            }
            let max_results = args.get("max_results").and_then(|v| v.as_u64()).unwrap_or(5) as usize;
            let use_cache = !args.get("no_cache").and_then(|v| v.as_bool()).unwrap_or(false);
            let res = search_web_hybrid(Some(&root), query, max_results, use_cache);
            Ok(serde_json::to_string(&res)?)
        }
        "lab_checkpoint" => {
            require_lab(&root)?;
            let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("");
            match action {
                "save" => {
                    let task: String = args
                        .get("task")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .chars()
                        .take(180)
                        .collect();
                    let next_step: String = args
                        .get("next_step")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .chars()
                        .take(180)
                        .collect();
                    if task.trim().is_empty() || next_step.trim().is_empty() {
                        bail!("checkpoint save requires non-empty 'task' and 'next_step'");
                    }
                    let cp = LabCheckpoint {
                        task,
                        active_modules: string_vec(args.get("active_modules"))
                            .into_iter()
                            .take(6)
                            .collect(),
                        pending_failures: string_vec(args.get("pending_failures"))
                            .into_iter()
                            .take(5)
                            .collect(),
                        next_step,
                        notes: string_vec(args.get("notes"))
                            .into_iter()
                            .take(4)
                            .map(|s| s.chars().take(120).collect())
                            .collect(),
                        updated_at: Utc::now(),
                    };
                    save_checkpoint(&root, &cp)?;
                    let mut st = load_state(&root);
                    st.last_rehydrated_at_steps = None;
                    let _ = save_state(&root, &st);
                    append_audit(&root, "CHECKPOINT_SAVED", None, &cp.task, "mcp")?;
                    Ok(json!({ "status": "SAVED", "task": cp.task, "next_step": cp.next_step }).to_string())
                }
                "load" => match load_checkpoint(&root) {
                    Some(cp) => Ok(serde_json::to_string(&cp)?),
                    None => Ok(json!({ "status": "EMPTY" }).to_string()),
                },
                "clear" => {
                    clear_checkpoint(&root)?;
                    let mut st = load_state(&root);
                    st.last_rehydrated_at_steps = None;
                    let _ = save_state(&root, &st);
                    append_audit(&root, "CHECKPOINT_CLEARED", None, "cleared checkpoint", "mcp")?;
                    Ok(json!({ "status": "CLEARED" }).to_string())
                }
                _ => bail!("invalid checkpoint action '{action}' (expected save, load, clear)"),
            }
        }
        "lab_glossary" => handle_glossary_tool(&root, args),
        "lab_requirement" => handle_requirement_tool(&root, args),
        "lab_entity_family" => handle_entity_family_tool(&root, args),
        "lab_corpus" => handle_corpus_tool(&root, args),
        "lab_contract" => handle_contract_tool(&root, args),
        "lab_mutate" => {
            let opts = crate::mutate::MutationOptions {
                target_files: string_vec(args.get("target_files")),
                module_scope: args
                    .get("module_scope")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                command: args
                    .get("command")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                max_mutants: args
                    .get("max_mutants")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize)
                    .unwrap_or(20),
                timeout_ms: args
                    .get("timeout_ms")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(15_000),
                min_score: args
                    .get("min_score")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0),
                seed: args
                    .get("seed")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0x517cc1b727220a95),
                dry_run: args
                    .get("dry_run")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
            };
            if opts.command.is_none() {
                require_lab(&root)?;
            }
            let summary = crate::mutate::run_mutation_testing(&root, &opts)?;
            Ok(serde_json::to_string(&summary)?)
        }
        "lab_stateful" => handle_stateful_tool(&root, args),
        "lab_redteam" => handle_redteam_tool(&root, args),
        "lab_openapi" => handle_openapi_tool(&root, args),
        "lab_optimize" => handle_optimize_tool(&root, args),
        "lab_hub" => handle_hub_tool(args),
        "lab_security" => handle_security_tool(&root, args),
        _ => bail!("Unknown tool: {name}"),
    }
}

fn handle_stateful_tool(root: &Path, args: &Value) -> Result<String> {
    require_lab(root)?;
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("");
    match action {
        "register" => {
            let id = args.get("id").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            let description = args.get("description").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let module_scope = args.get("module_scope").and_then(|v| v.as_str()).unwrap_or("*").to_string();
            let initial_state = serde_json::from_value(
                args.get("initial_state").cloned().unwrap_or_else(|| json!({})),
            )?;
            let actions = serde_json::from_value(
                args.get("actions").cloned().unwrap_or_else(|| json!([])),
            )?;
            let invariants = string_vec(args.get("invariants"));
            let spec = crate::stateful::StateMachineSpec {
                id,
                description,
                module_scope,
                initial_state,
                actions,
                invariants,
                last_status: None,
                last_sequences_run: 0,
                created_at: Utc::now(),
                updated_at: Utc::now(),
            };
            let saved = crate::stateful::register_machine(root, spec)?;
            Ok(serde_json::to_string(&saved)?)
        }
        "preset" => {
            let preset = args.get("preset").and_then(|v| v.as_str()).unwrap_or("trading_order");
            let spec = crate::stateful::preset_machine(preset)?;
            let saved = crate::stateful::register_machine(root, spec)?;
            Ok(serde_json::to_string(&saved)?)
        }
        "list" => {
            let store = crate::stateful::load_state_machines(root);
            Ok(serde_json::to_string(&store)?)
        }
        "verify" => {
            let id = args.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
            if id.is_empty() {
                bail!("lab_stateful verify requires 'id'");
            }
            let sequences = args.get("sequences").and_then(|v| v.as_u64()).unwrap_or(500);
            let max_steps = args.get("max_steps").and_then(|v| v.as_u64()).map(|n| n as usize).unwrap_or(20);
            let seed = args.get("seed").and_then(|v| v.as_u64()).unwrap_or(0x517cc1b727220a95);
            let res = crate::stateful::verify_machine(root, id, sequences, max_steps, seed)?;
            Ok(serde_json::to_string(&res)?)
        }
        _ => bail!("invalid lab_stateful action '{action}'"),
    }
}

fn handle_redteam_tool(root: &Path, args: &Value) -> Result<String> {
    require_lab(root)?;
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("");
    match action {
        "generate" => {
            let name = args.get("name").and_then(|v| v.as_str()).unwrap_or("redteam");
            let count = args.get("count").and_then(|v| v.as_u64()).map(|n| n as usize).unwrap_or(40);
            let seed = args.get("seed").and_then(|v| v.as_u64()).unwrap_or(0x517cc1b727220a95);
            let res = crate::redteam::generate_redteam_matrix(root, name, count, seed)?;
            Ok(serde_json::to_string(&res)?)
        }
        "evaluate" => {
            let cases: Vec<crate::redteam::RedTeamCase> = match args.get("cases") {
                Some(v) if !v.is_null() => serde_json::from_value(v.clone())?,
                _ => vec![],
            };
            let cases_file = args.get("cases_file").and_then(|v| v.as_str());
            let command = args.get("command").and_then(|v| v.as_str());
            let timeout_ms = args.get("timeout_ms").and_then(|v| v.as_u64()).unwrap_or(10_000);
            let res = crate::redteam::evaluate_redteam(root, cases, cases_file, command, timeout_ms)?;
            Ok(serde_json::to_string(&res)?)
        }
        "audit_text" => {
            let response = args.get("response").and_then(|v| v.as_str()).unwrap_or("");
            let case = crate::redteam::RedTeamCase {
                id: "audit_text".into(),
                category: args.get("category").and_then(|v| v.as_str()).unwrap_or("all").to_string(),
                prompt: args.get("prompt").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                context: args.get("context").and_then(|v| v.as_str()).map(|s| s.to_string()),
                response: Some(response.to_string()),
                required_keys: string_vec(args.get("required_keys")),
                forbidden_terms: string_vec(args.get("forbidden_terms")),
                required_terms: string_vec(args.get("required_terms")),
                forbidden_pronouns: string_vec(args.get("forbidden_pronouns")),
            };
            let violations = crate::redteam::audit_single_response(root, &case, response);
            let status = if violations.is_empty() { "PASS" } else { "FAIL" };
            Ok(json!({ "status": status, "violations": violations }).to_string())
        }
        _ => bail!("invalid lab_redteam action '{action}'"),
    }
}

fn handle_openapi_tool(root: &Path, args: &Value) -> Result<String> {
    require_lab(root)?;
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("");
    let spec = args.get("spec").and_then(|v| v.as_str()).unwrap_or("");
    if spec.trim().is_empty() {
        bail!("lab_openapi requires 'spec'");
    }
    match action {
        "inspect" => {
            let res = crate::openapi::inspect_openapi(root, spec)?;
            Ok(serde_json::to_string(&res)?)
        }
        "generate" => {
            let name = args.get("name").and_then(|v| v.as_str()).unwrap_or("api");
            let max_cases = args.get("max_cases").and_then(|v| v.as_u64()).map(|n| n as usize).unwrap_or(50);
            let seed = args.get("seed").and_then(|v| v.as_u64()).unwrap_or(0x517cc1b727220a95);
            let res = crate::openapi::generate_openapi_corpus(root, spec, name, max_cases, seed)?;
            Ok(serde_json::to_string(&res)?)
        }
        "fuzz" => {
            let base_url = args.get("base_url").and_then(|v| v.as_str()).unwrap_or("");
            if base_url.trim().is_empty() {
                bail!("lab_openapi fuzz requires 'base_url'");
            }
            let max_cases = args.get("max_cases").and_then(|v| v.as_u64()).map(|n| n as usize).unwrap_or(30);
            let timeout_ms = args.get("timeout_ms").and_then(|v| v.as_u64()).unwrap_or(5_000);
            let seed = args.get("seed").and_then(|v| v.as_u64()).unwrap_or(0x517cc1b727220a95);
            let res = crate::openapi::fuzz_openapi_live(root, spec, base_url, max_cases, timeout_ms, seed)?;
            Ok(serde_json::to_string(&res)?)
        }
        _ => bail!("invalid lab_openapi action '{action}'"),
    }
}

fn handle_optimize_tool(root: &Path, args: &Value) -> Result<String> {
    require_lab(root)?;
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("");
    let hub_override = args.get("hub_dir").and_then(|v| v.as_str());
    if let Some(hd) = hub_override.map(str::trim).filter(|s| !s.is_empty()) {
        crate::hub::validate_hub_dir_path(Path::new(hd))?;
    }
    match action {
        "record_baseline" => {
            let target = args.get("target").and_then(|v| v.as_str()).unwrap_or("");
            let cmd = args.get("command").and_then(|v| v.as_str()).unwrap_or("");
            let art = args.get("artifact_path").and_then(|v| v.as_str());
            let runs = args.get("runs").and_then(|v| v.as_u64()).unwrap_or(5) as usize;
            let min_gain = args.get("min_gain_pct").and_then(|v| v.as_f64()).unwrap_or(5.0);
            let noise = args.get("noise_pct").and_then(|v| v.as_f64()).unwrap_or(8.0);
            let res = crate::optimize::record_baseline(root, target, cmd, art, runs, min_gain, noise)?;
            Ok(serde_json::to_string(&res)?)
        }
        "challenge" => {
            let target = args.get("target").and_then(|v| v.as_str()).unwrap_or("");
            let res = crate::optimize::build_challenge(root, target, hub_override)?;
            Ok(serde_json::to_string(&res)?)
        }
        "submit" => {
            let target = args.get("target").and_then(|v| v.as_str()).unwrap_or("");
            let cmd = args.get("command").and_then(|v| v.as_str());
            let art = args.get("artifact_path").and_then(|v| v.as_str());
            let runs = args.get("runs").and_then(|v| v.as_u64()).map(|n| n as usize);
            let tech = args.get("technique").and_then(|v| v.as_str()).unwrap_or("");
            let attempts: Vec<crate::optimize::OptimizationAttempt> = args
                .get("attempts")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();
            let res = crate::optimize::submit_candidate(
                root, target, cmd, art, runs, tech, &attempts, hub_override,
            )?;
            Ok(serde_json::to_string(&res)?)
        }
        "list" => {
            let store = crate::optimize::load_champions(root);
            Ok(serde_json::to_string(&store)?)
        }
        _ => bail!("invalid lab_optimize action '{action}'"),
    }
}

fn handle_hub_tool(args: &Value) -> Result<String> {
    let hub_dir = crate::hub::resolve_hub_dir_checked(args.get("hub_dir").and_then(|v| v.as_str()))?;
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("");
    match action {
        "report" => {
            let from = args.get("from_project").and_then(|v| v.as_str()).unwrap_or("unknown");
            let target = args.get("target_project").and_then(|v| v.as_str()).unwrap_or("");
            let sev = args.get("severity").and_then(|v| v.as_str()).unwrap_or("med");
            let title = args.get("title").and_then(|v| v.as_str()).unwrap_or("");
            let ev = args.get("evidence").and_then(|v| v.as_str()).unwrap_or("");
            let f = crate::hub::report_finding(&hub_dir, from, target, sev, title, ev)?;
            Ok(serde_json::to_string(&f)?)
        }
        "inbox" => {
            let target = args.get("target_project").and_then(|v| v.as_str());
            let inc = args.get("include_resolved").and_then(|v| v.as_bool()).unwrap_or(false);
            let findings = crate::hub::query_inbox(&hub_dir, target, inc);
            Ok(json!({ "hub_dir": hub_dir.to_string_lossy(), "findings": findings }).to_string())
        }
        "resolve" => {
            let id = args.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let res_txt = args.get("resolution").and_then(|v| v.as_str()).unwrap_or("");
            let f = crate::hub::resolve_finding(&hub_dir, id, res_txt)?;
            Ok(serde_json::to_string(&f)?)
        }
        "publish_lesson" => {
            let dom = args.get("domain").and_then(|v| v.as_str()).unwrap_or("*");
            let stack = args.get("stack").and_then(|v| v.as_str()).unwrap_or("*");
            let kind = args.get("kind").and_then(|v| v.as_str()).unwrap_or("optimization");
            let title = args.get("title").and_then(|v| v.as_str()).unwrap_or("");
            let tech = args.get("technique").and_then(|v| v.as_str()).unwrap_or("");
            let gain = args.get("measured_gain").and_then(|v| v.as_str()).unwrap_or("");
            let src = args.get("source_project").and_then(|v| v.as_str()).unwrap_or("");
            let l = crate::hub::publish_lesson(&hub_dir, dom, stack, kind, title, tech, gain, src)?;
            Ok(serde_json::to_string(&l)?)
        }
        "lessons" => {
            let dom = args.get("domain").and_then(|v| v.as_str());
            let stack = args.get("stack").and_then(|v| v.as_str());
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(20) as usize;
            let lessons = crate::hub::query_lessons(&hub_dir, dom, stack, limit);
            Ok(json!({ "hub_dir": hub_dir.to_string_lossy(), "lessons": lessons }).to_string())
        }
        "sync" => {
            let rdir = args.get("remote_dir").and_then(|v| v.as_str()).map(PathBuf::from);
            let url = args.get("sync_url").and_then(|v| v.as_str());
            let tok = args.get("token").and_then(|v| v.as_str());
            let res = crate::hub::sync_hub(&hub_dir, rdir.as_deref(), url, tok)?;
            Ok(serde_json::to_string(&res)?)
        }
        _ => bail!("invalid lab_hub action '{action}'"),
    }
}

fn handle_security_tool(root: &Path, args: &Value) -> Result<String> {
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("");
    let targets = string_vec(args.get("targets"));
    let include_source = args
        .get("include_source")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let strict = args.get("strict").and_then(|v| v.as_bool());
    let sarif_path = args.get("sarif_path").and_then(|v| v.as_str());
    let canaries = string_vec(args.get("canaries"));
    let command = args.get("command").and_then(|v| v.as_str());
    let enforce_baseline = args
        .get("enforce_baseline")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let res = crate::security::handle_security_action(
        root,
        action,
        &targets,
        include_source,
        strict,
        sarif_path,
        &canaries,
        command,
        enforce_baseline,
    )?;
    Ok(serde_json::to_string(&res)?)
}

fn handle_contract_tool(root: &Path, args: &Value) -> Result<String> {
    require_lab(root)?;
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("");
    match action {
        "register" => {
            let id = args.get("id").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            let target_symbol = args
                .get("target_symbol")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let module_scope = args
                .get("module_scope")
                .and_then(|v| v.as_str())
                .unwrap_or("*")
                .to_string();
            let language = args.get("language").and_then(|v| v.as_str()).map(|s| s.to_string());
            let params: Vec<crate::models::ContractParam> = match args.get("params") {
                Some(v) if !v.is_null() => serde_json::from_value(v.clone())
                    .map_err(|e| anyhow::anyhow!("invalid params schema: {e}"))?,
                _ => vec![],
            };
            let samples: Vec<crate::models::ContractSample> = match args.get("samples") {
                Some(v) if !v.is_null() => serde_json::from_value(v.clone())
                    .map_err(|e| anyhow::anyhow!("invalid samples schema: {e}"))?,
                _ => vec![],
            };
            let spec = crate::models::ContractSpec {
                id,
                target_symbol,
                module_scope,
                language,
                params,
                requires: string_vec(args.get("requires")),
                ensures: string_vec(args.get("ensures")),
                result_expr: args.get("result_expr").and_then(|v| v.as_str()).map(|s| s.to_string()),
                samples,
                formal_command: args.get("formal_command").and_then(|v| v.as_str()).map(|s| s.to_string()),
                requirement_ids: string_vec(args.get("requirement_ids")),
                status: crate::models::ContractStatus::Draft,
                last_checked_variants: 0,
                last_counterexample: None,
                created_at: Utc::now(),
                updated_at: Utc::now(),
            };
            let saved = crate::contracts::register_contract(root, spec)?;
            Ok(json!({
                "status": "REGISTERED",
                "id": saved.id,
                "target_symbol": saved.target_symbol,
                "requires_count": saved.requires.len(),
                "ensures_count": saved.ensures.len()
            })
            .to_string())
        }
        "list" => {
            let store = crate::storage::load_contracts(root);
            Ok(serde_json::to_string(&store)?)
        }
        "verify" => {
            let id = args.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
            if id.is_empty() {
                let reports = crate::contracts::verify_all_contracts_quick(
                    root,
                    args.get("variants").and_then(|v| v.as_u64()).unwrap_or(20_000),
                );
                let ok = reports.iter().all(|r| r.status == "PASS");
                return Ok(json!({
                    "status": if ok { "PASS" } else { "FAIL" },
                    "contracts_checked": reports.len(),
                    "reports": reports
                })
                .to_string());
            }
            let variants = args.get("variants").and_then(|v| v.as_u64()).unwrap_or(50_000);
            let seed = args.get("seed").and_then(|v| v.as_u64()).unwrap_or(0x517cc1b727220a95);
            let cmd = args.get("command").and_then(|v| v.as_str());
            let samples_override: Option<Vec<crate::models::ContractSample>> = match args.get("samples") {
                Some(v) if !v.is_null() => Some(
                    serde_json::from_value(v.clone())
                        .map_err(|e| anyhow::anyhow!("invalid samples override: {e}"))?,
                ),
                _ => None,
            };
            let rep = crate::contracts::verify_contract(root, id, variants, seed, samples_override, cmd)?;
            Ok(serde_json::to_string(&rep)?)
        }
        "prove" => {
            let id = args.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
            if id.is_empty() {
                bail!("lab_contract prove requires 'id'");
            }
            let tool = args.get("tool").and_then(|v| v.as_str());
            let rep = crate::contracts::prove_contract_formal(root, id, tool)?;
            Ok(serde_json::to_string(&rep)?)
        }
        "scaffold" => {
            let id = args.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
            let store = crate::storage::load_contracts(root);
            let Some(spec) = store.contracts.iter().find(|c| c.id == id) else {
                bail!("contract '{id}' not found");
            };
            let lang = args
                .get("language")
                .and_then(|v| v.as_str())
                .or(spec.language.as_deref())
                .unwrap_or("rust");
            let code = crate::contracts::scaffold_contract(spec, lang);
            Ok(json!({ "id": spec.id, "language": lang, "harness": code }).to_string())
        }
        _ => bail!("invalid lab_contract action '{action}' (expected register, list, verify, prove, scaffold)"),
    }
}

fn verify_replacement_execution(
    project_root: &Path,
    manifest: &LabManifest,
    rel_file: &str,
) -> Result<bool> {
    let norm = rel_file.replace('\\', "/");
    let fast_low = manifest.commands.fast.to_lowercase();

    if norm.ends_with(".rs")
        && norm.starts_with("tests/")
        && project_root.join("Cargo.toml").is_file()
        && fast_low.contains("cargo test")
    {
        if let Some(stem) = Path::new(&norm).file_stem().and_then(|s| s.to_str()) {
            let cmd = format!("cargo test --test {stem}");
            let out = run_shell(project_root, &cmd, &[])?;
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let (passed, failed, _, _, _) = parse_test_output(&combined);
            return Ok(out.status.success() && passed > 0 && failed == 0);
        }
    }
    if norm.ends_with(".py") && fast_low.contains("pytest") {
        let cmd = resolve_python_pytest_cmd(project_root, &format!("pytest {norm} -q"));
        let out = run_shell(project_root, &cmd, &[("PYTHONPATH", ".".to_string())])?;
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let (passed, failed, _, _, _) = parse_test_output(&combined);
        return Ok(out.status.success() && passed > 0 && failed == 0);
    }
    let is_js_ext = [
        ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs",
    ]
    .iter()
    .any(|ext| norm.ends_with(ext));
    let uses_node_test = fast_low.contains("node --test")
        || ((fast_low.contains("npm test")
            || fast_low.contains("pnpm test")
            || fast_low.contains("yarn test"))
            && std::fs::read_to_string(project_root.join("package.json"))
                .ok()
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .and_then(|v| v["scripts"]["test"].as_str().map(|s| s.to_lowercase()))
                .map(|s| s.contains("node --test"))
                .unwrap_or(false));
    let quoted_norm = if norm.contains(' ') {
        format!("\"{norm}\"")
    } else {
        norm.clone()
    };
    if is_js_ext && uses_node_test {
        let cmd = format!("node --test {quoted_norm}");
        let out = run_shell(project_root, &cmd, &[])?;
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let (passed, failed, _, _, _) = parse_test_output(&combined);
        return Ok(out.status.success() && passed > 0 && failed == 0);
    }
    if is_js_ext && (fast_low.contains("vitest") || fast_low.contains("jest")) {
        let cmd = if fast_low.contains("vitest") {
            format!("npx vitest run {quoted_norm}")
        } else {
            format!("npx jest {quoted_norm}")
        };
        let out = run_shell(project_root, &cmd, &[])?;
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let (passed, failed, _, _, _) = parse_test_output(&combined);
        return Ok(out.status.success() && passed > 0 && failed == 0);
    }
    if norm.ends_with(".rb") && fast_low.contains("rspec") {
        let cmd = if fast_low.contains("bundle exec") {
            format!("bundle exec rspec {quoted_norm}")
        } else {
            format!("rspec {quoted_norm}")
        };
        let out = run_shell(project_root, &cmd, &[])?;
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let (passed, failed, _, _, _) = parse_test_output(&combined);
        return Ok(out.status.success() && passed > 0 && failed == 0);
    }
    if norm.ends_with(".php") && fast_low.contains("phpunit") {
        let cmd = format!("{} {quoted_norm}", manifest.commands.fast.split_whitespace().next().unwrap_or("phpunit"));
        let out = run_shell(project_root, &cmd, &[])?;
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let (passed, failed, _, _, _) = parse_test_output(&combined);
        return Ok(out.status.success() && passed > 0 && failed == 0);
    }

    let run = execute_run(project_root, RunTier::Fast, None, None)?;
    Ok(run.status == "PASS")
}

fn handle_glossary_tool(root: &Path, args: &Value) -> Result<String> {
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("");
    match action {
        "register" => {
            require_lab(root)?;
            let term = args.get("term").and_then(|v| v.as_str()).unwrap_or("").trim();
            let canonical_class = args
                .get("canonical_class")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let definition = args
                .get("definition")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if term.is_empty() || canonical_class.is_empty() || definition.is_empty() {
                bail!("glossary register requires non-empty 'term', 'canonical_class', and 'definition'");
            }
            let aliases = string_vec(args.get("aliases"));
            let validation_rules = string_vec(args.get("validation_rules"));
            let negative_examples = string_vec(args.get("negative_examples"));
            let domain = args
                .get("domain")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    load_manifest(root)
                        .map(|m| m.domain)
                        .unwrap_or_else(|_| "*".to_string())
                });

            let mut store = load_glossary(root);
            if store.schema_version == 0 {
                store.schema_version = 1;
            }
            let key_norm = normalize_for_match(term).ascii_folded;
            if let Some(existing) = store.terms.iter_mut().find(|t| {
                t.term.eq_ignore_ascii_case(term)
                    || normalize_for_match(&t.term).ascii_folded == key_norm
            }) {
                existing.term = term.to_string();
                existing.canonical_class = canonical_class.to_string();
                existing.aliases = aliases;
                existing.definition = definition.to_string();
                existing.validation_rules = validation_rules;
                existing.negative_examples = negative_examples;
                existing.domain = domain;
                existing.source = "user".to_string();
                existing.updated_at = Utc::now();
            } else {
                store.terms.push(GlossaryTerm {
                    term: term.to_string(),
                    canonical_class: canonical_class.to_string(),
                    aliases,
                    definition: definition.to_string(),
                    validation_rules,
                    negative_examples,
                    domain,
                    source: "user".to_string(),
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                });
            }
            save_glossary(root, &store)?;
            append_audit(
                root,
                "GLOSSARY_REGISTERED",
                None,
                &format!("term={term} class={canonical_class}"),
                "mcp",
            )?;
            Ok(json!({
                "status": "SAVED",
                "term": term,
                "canonical_class": canonical_class,
                "total_terms": store.terms.len()
            })
            .to_string())
        }
        "query" => {
            require_lab(root)?;
            let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
            let class_filter = args
                .get("canonical_class")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let brief = args.get("brief").and_then(|v| v.as_bool()).unwrap_or(true);
            let store = load_glossary(root);
            let q_norm = normalize_for_match(query).ascii_folded;

            let matched: Vec<Value> = store
                .terms
                .iter()
                .filter(|t| {
                    if !class_filter.is_empty()
                        && !t.canonical_class.eq_ignore_ascii_case(class_filter)
                    {
                        return false;
                    }
                    if q_norm.is_empty() {
                        return true;
                    }
                    let term_norm = normalize_for_match(&t.term).ascii_folded;
                    let def_norm = normalize_for_match(&t.definition).ascii_folded;
                    let cls_norm = normalize_for_match(&t.canonical_class).ascii_folded;
                    term_norm.contains(&q_norm)
                        || def_norm.contains(&q_norm)
                        || cls_norm.contains(&q_norm)
                        || t.aliases
                            .iter()
                            .any(|a| normalize_for_match(a).ascii_folded.contains(&q_norm))
                })
                .map(|t| {
                    if brief {
                        json!({
                            "term": t.term,
                            "canonical_class": t.canonical_class,
                            "aliases": t.aliases,
                            "source": t.source
                        })
                    } else {
                        serde_json::to_value(t).unwrap_or(Value::Null)
                    }
                })
                .collect();
            Ok(json!({ "total": matched.len(), "terms": matched }).to_string())
        }
        "classify" => {
            require_lab(root)?;
            let text = args.get("text").and_then(|v| v.as_str()).unwrap_or("");
            if text.is_empty() {
                bail!("glossary classify requires non-empty 'text'");
            }
            let store = load_glossary(root);
            let res = classify_text(&store, text);
            Ok(serde_json::to_string(&res)?)
        }
        "seed_from_adapter" => {
            require_lab(root)?;
            let domain = args
                .get("domain")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    load_manifest(root)
                        .map(|m| m.domain)
                        .unwrap_or_else(|_| "generic-cli".to_string())
                });
            let Some(adapter) = load_adapter(Some(root), &domain) else {
                bail!("Adapter not found for domain '{domain}'");
            };
            let res = seed_glossary_from_adapter(root, &adapter)?;
            append_audit(
                root,
                "GLOSSARY_SEEDED",
                None,
                &format!("domain={domain} added={} updated={} preserved_user={}", res.added, res.updated, res.preserved_user),
                "mcp",
            )?;
            Ok(serde_json::to_string(&res)?)
        }
        "delete" => {
            require_lab(root)?;
            let term = args.get("term").and_then(|v| v.as_str()).unwrap_or("").trim();
            if term.is_empty() {
                bail!("glossary delete requires 'term'");
            }
            let mut store = load_glossary(root);
            let before = store.terms.len();
            let key_norm = normalize_for_match(term).ascii_folded;
            store.terms.retain(|t| {
                !t.term.eq_ignore_ascii_case(term)
                    && normalize_for_match(&t.term).ascii_folded != key_norm
            });
            let removed = before.saturating_sub(store.terms.len());
            save_glossary(root, &store)?;
            append_audit(
                root,
                "GLOSSARY_DELETED",
                None,
                &format!("term={term} removed={removed}"),
                "mcp",
            )?;
            Ok(json!({ "status": "DELETED", "term": term, "removed": removed, "total_terms": store.terms.len() }).to_string())
        }
        _ => bail!("invalid lab_glossary action '{action}'"),
    }
}

fn handle_requirement_tool(root: &Path, args: &Value) -> Result<String> {
    require_lab(root)?;
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("");
    match action {
        "register" => {
            let id = args.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
            let title = args.get("title").and_then(|v| v.as_str()).unwrap_or("").trim();
            let description = args
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if id.is_empty() || title.is_empty() || description.is_empty() {
                bail!("requirement register requires non-empty 'id', 'title', and 'description'");
            }
            let module_scopes = string_vec(args.get("module_scopes"));
            let linked_terms = string_vec(args.get("linked_terms"));
            let priority = args
                .get("priority")
                .and_then(|v| v.as_str())
                .unwrap_or("must")
                .to_string();

            let mut store = load_requirements(root);
            if store.schema_version == 0 {
                store.schema_version = 1;
            }
            if let Some(existing) = store.requirements.iter_mut().find(|r| r.id == id) {
                existing.title = title.to_string();
                existing.description = description.to_string();
                if !module_scopes.is_empty() {
                    existing.module_scopes = module_scopes;
                }
                for tm in linked_terms {
                    if !existing.linked_terms.contains(&tm) {
                        existing.linked_terms.push(tm);
                    }
                }
                existing.priority = priority;
                existing.updated_at = Utc::now();
            } else {
                store.requirements.push(RequirementRecord {
                    id: id.to_string(),
                    title: title.to_string(),
                    description: description.to_string(),
                    module_scopes,
                    linked_terms,
                    linked_case_ids: vec![],
                    linked_family_ids: vec![],
                    status: RequirementStatus::Active,
                    priority,
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                });
            }
            save_requirements(root, &store)?;
            append_audit(
                root,
                "REQUIREMENT_REGISTERED",
                None,
                &format!("id={id} title={title}"),
                "mcp",
            )?;
            Ok(json!({ "status": "ACTIVE", "id": id, "total": store.requirements.len() }).to_string())
        }
        "link" => {
            let id = args.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
            if id.is_empty() {
                bail!("requirement link requires 'id'");
            }
            let case_id = args.get("case_id").and_then(|v| v.as_str()).map(|s| s.trim()).filter(|s| !s.is_empty());
            let family_id = args.get("family_id").and_then(|v| v.as_str()).map(|s| s.trim()).filter(|s| !s.is_empty());
            let term = args.get("term").and_then(|v| v.as_str()).map(|s| s.trim()).filter(|s| !s.is_empty());

            let mut store = load_requirements(root);
            let Some(req) = store.requirements.iter_mut().find(|r| r.id == id) else {
                bail!("UNKNOWN_REQUIREMENT_ID: {id}");
            };
            if let Some(cid) = case_id {
                if !req.linked_case_ids.contains(&cid.to_string()) {
                    req.linked_case_ids.push(cid.to_string());
                }
                if let Ok(mut reg) = load_registry(root) {
                    if let Some(c) = reg.cases.iter_mut().find(|c| c.id == cid) {
                        if !c.requirement_ids.contains(&id.to_string()) {
                            c.requirement_ids.push(id.to_string());
                            let _ = save_registry(root, &reg);
                        }
                    }
                }
            }
            if let Some(fid) = family_id {
                if !req.linked_family_ids.contains(&fid.to_string()) {
                    req.linked_family_ids.push(fid.to_string());
                }
                let mut fams = load_entity_families(root);
                if let Some(f) = fams.families.iter_mut().find(|f| f.id == fid) {
                    if !f.requirement_ids.contains(&id.to_string()) {
                        f.requirement_ids.push(id.to_string());
                        let _ = save_entity_families(root, &fams);
                    }
                }
            }
            if let Some(tm) = term {
                if !req.linked_terms.contains(&tm.to_string()) {
                    req.linked_terms.push(tm.to_string());
                }
            }
            req.updated_at = Utc::now();
            save_requirements(root, &store)?;
            append_audit(root, "REQUIREMENT_LINKED", None, &format!("id={id}"), "mcp")?;
            Ok(json!({ "status": "LINKED", "id": id }).to_string())
        }
        "status" | "verify" => {
            let req_store = load_requirements(root);
            let registry = load_registry(root)?;
            let fam_store = load_entity_families(root);
            let fam_report = if !fam_store.families.is_empty() {
                Some(verify_entity_families(root, &[], None))
            } else {
                None
            };
            let rep = compute_requirement_coverage(
                &req_store,
                &registry,
                &fam_store,
                fam_report.as_ref(),
            );
            let ok = rep.uncovered_must.is_empty()
                && rep.unverified_must.is_empty()
                && fam_report
                    .as_ref()
                    .map(|f| f.status == "PASS")
                    .unwrap_or(true);
            let mut val = serde_json::to_value(&rep)?;
            if action == "verify" {
                val["status"] = json!(if ok { "PASS" } else { "FAIL" });
            }
            Ok(val.to_string())
        }
        _ => bail!("invalid lab_requirement action '{action}'"),
    }
}

fn parse_entity_payload_value(v: &Value) -> Option<EntityPayloadCase> {
    if v.get("entity").is_some() && v.get("payload").is_some() {
        let ep = serde_json::from_value::<EntityPayloadCase>(v.clone()).ok()?;
        if ep.entity.trim().is_empty() {
            return None;
        }
        Some(ep)
    } else if let Some(ent) = v.get("entity").and_then(|x| x.as_str()) {
        if ent.trim().is_empty() {
            return None;
        }
        Some(EntityPayloadCase {
            entity: ent.to_string(),
            payload: v.clone(),
        })
    } else {
        None
    }
}

fn handle_entity_family_tool(root: &Path, args: &Value) -> Result<String> {
    require_lab(root)?;
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("");
    match action {
        "record_bug" => {
            let id = args.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
            let family_name = args
                .get("family_name")
                .or_else(|| args.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let origin_entity = args
                .get("origin_entity")
                .or_else(|| args.get("origin"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let bug_pattern = args
                .get("bug_pattern")
                .or_else(|| args.get("bug"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let invariant_rule = args
                .get("invariant_rule")
                .or_else(|| args.get("invariant"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();

            if id.is_empty() || family_name.is_empty() || origin_entity.is_empty() || invariant_rule.is_empty() {
                bail!("entity_family record_bug requires 'id', 'family_name', 'origin_entity', and 'invariant_rule'");
            }

            let covered_entities = string_vec(args.get("covered_entities"));
            let glossary_class = args
                .get("glossary_class")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .filter(|s| !s.trim().is_empty());
            let module_scope = args
                .get("module_scope")
                .and_then(|v| v.as_str())
                .unwrap_or("*")
                .to_string();
            let forbidden_source_regex = args
                .get("forbidden_source_regex")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .filter(|s| !s.trim().is_empty());
            let require_all_entities_in_tests = args
                .get("require_all_entities_in_tests")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut payload_assertions: Vec<PayloadAssertion> = Vec::new();
            if let Some(val) = args.get("payload_assertions").filter(|v| !v.is_null()) {
                let Some(arr) = val.as_array() else {
                    bail!("INVALID_PAYLOAD_ASSERTION: 'payload_assertions' must be a JSON array");
                };
                for (idx, x) in arr.iter().enumerate() {
                    match serde_json::from_value::<PayloadAssertion>(x.clone()) {
                        Ok(a) => payload_assertions.push(a),
                        Err(err) => bail!(
                            "INVALID_PAYLOAD_ASSERTION[{}]: {} — expected tagged JSON with \"op\": \"non_negative|positive|required_field|forbidden_regex|sum_equals|max_length|min_length|range|monotonic_non_decreasing\"",
                            idx,
                            err
                        ),
                    }
                }
            }
            let mut sample_payloads: Vec<EntityPayloadCase> = Vec::new();
            if let Some(val) = args.get("sample_payloads").filter(|v| !v.is_null()) {
                let Some(arr) = val.as_array() else {
                    bail!("INVALID_SAMPLE_PAYLOAD: 'sample_payloads' must be a JSON array");
                };
                for (idx, x) in arr.iter().enumerate() {
                    match parse_entity_payload_value(x) {
                        Some(sp) => sample_payloads.push(sp),
                        None => bail!(
                            "INVALID_SAMPLE_PAYLOAD[{}]: expected object with non-empty string 'entity' (and optional 'payload')",
                            idx
                        ),
                    }
                }
            }
            let requirement_ids = string_vec(args.get("requirement_ids"));

            let mut store = load_entity_families(root);
            if store.schema_version == 0 {
                store.schema_version = 1;
            }
            let rule = crate::models::EntityFamilyRule {
                id: id.to_string(),
                family_name: family_name.to_string(),
                origin_entity: origin_entity.to_string(),
                covered_entities,
                bug_pattern: if bug_pattern.is_empty() {
                    invariant_rule.to_string()
                } else {
                    bug_pattern.to_string()
                },
                invariant_rule: invariant_rule.to_string(),
                glossary_class,
                module_scope,
                forbidden_source_regex,
                require_all_entities_in_tests,
                payload_assertions,
                sample_payloads,
                requirement_ids: requirement_ids.clone(),
                created_at: Utc::now(),
                updated_at: Utc::now(),
            };
            store.families.retain(|f| f.id != id);
            store.families.push(rule);
            save_entity_families(root, &store)?;

            if !requirement_ids.is_empty() {
                let mut req_store = load_requirements(root);
                let mut changed = false;
                for req in &mut req_store.requirements {
                    if requirement_ids.contains(&req.id)
                        && !req.linked_family_ids.contains(&id.to_string())
                    {
                        req.linked_family_ids.push(id.to_string());
                        req.updated_at = Utc::now();
                        changed = true;
                    }
                }
                if changed {
                    let _ = save_requirements(root, &req_store);
                }
            }

            append_audit(
                root,
                "ENTITY_FAMILY_RECORDED",
                None,
                &format!("id={id} origin={origin_entity}"),
                "mcp",
            )?;
            Ok(json!({ "status": "RECORDED", "id": id, "origin_entity": origin_entity, "total_families": store.families.len() }).to_string())
        }
        "add_entity" => {
            let id = args.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
            let entity = args.get("entity").and_then(|v| v.as_str()).unwrap_or("").trim();
            if id.is_empty() || entity.is_empty() {
                bail!("entity_family add_entity requires 'id' and 'entity'");
            }
            let mut store = load_entity_families(root);
            let Some(rule) = store.families.iter_mut().find(|f| f.id == id) else {
                bail!("EntityFamilyRule not found: {id}");
            };
            if !rule
                .covered_entities
                .iter()
                .any(|e| e.eq_ignore_ascii_case(entity))
            {
                rule.covered_entities.push(entity.to_string());
            }
            if let Some(sample) = args.get("sample_payload") {
                if !sample.is_null() {
                    rule.sample_payloads.push(EntityPayloadCase {
                        entity: entity.to_string(),
                        payload: sample.clone(),
                    });
                }
            }
            rule.updated_at = Utc::now();
            save_entity_families(root, &store)?;
            append_audit(
                root,
                "ENTITY_FAMILY_ADD_ENTITY",
                None,
                &format!("id={id} entity={entity}"),
                "mcp",
            )?;
            Ok(json!({ "status": "ADDED", "id": id, "entity": entity }).to_string())
        }
        "verify" => {
            let filter = args.get("id").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty());
            let mut extra_payloads: Vec<EntityPayloadCase> = Vec::new();
            if let Some(val) = args.get("payloads").filter(|v| !v.is_null()) {
                let Some(arr) = val.as_array() else {
                    bail!("INVALID_PAYLOAD: 'payloads' must be a JSON array");
                };
                for (idx, x) in arr.iter().enumerate() {
                    match parse_entity_payload_value(x) {
                        Some(p) => extra_payloads.push(p),
                        None => bail!(
                            "INVALID_PAYLOAD[{}]: expected object with non-empty string 'entity' (and optional 'payload')",
                            idx
                        ),
                    }
                }
            }
            let rep = verify_entity_families(root, &extra_payloads, filter);
            Ok(serde_json::to_string(&rep)?)
        }
        "seed_from_adapter" => {
            let domain = args
                .get("domain")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    load_manifest(root)
                        .map(|m| m.domain)
                        .unwrap_or_else(|_| "generic-cli".to_string())
                });
            let Some(adapter) = load_adapter(Some(root), &domain) else {
                bail!("Adapter not found for domain '{domain}'");
            };
            let added = seed_entity_families_from_adapter(root, &adapter, false)?;
            Ok(json!({ "status": "SEEDED", "domain": domain, "added": added }).to_string())
        }
        "list" => {
            let store = load_entity_families(root);
            Ok(serde_json::to_string(&store)?)
        }
        _ => bail!("invalid lab_entity_family action '{action}'"),
    }
}

fn resolve_corpus_file_arg(args: &Value, action: &str) -> Result<String> {
    let file = args
        .get("file")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let name = args
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(f) = file {
        return Ok(f.to_string());
    }
    if let Some(n) = name {
        return Ok(n.to_string());
    }
    bail!("corpus {action} requires 'file' or 'name'");
}

fn handle_corpus_tool(root: &Path, args: &Value) -> Result<String> {
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("");
    let default_cfg = CorpusConfig::default();
    let cfg = CorpusConfig {
        count: args.get("count").and_then(|v| v.as_u64()).unwrap_or(default_cfg.count),
        seed: args.get("seed").and_then(|v| v.as_u64()).unwrap_or(default_cfg.seed),
        max_memory_mb: args
            .get("max_memory_mb")
            .and_then(|v| v.as_u64())
            .map(|x| x as usize)
            .unwrap_or(default_cfg.max_memory_mb),
        timeout_ms: args
            .get("timeout_ms")
            .and_then(|v| v.as_u64())
            .unwrap_or(default_cfg.timeout_ms),
        max_file_bytes: args
            .get("max_file_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(default_cfg.max_file_bytes),
    };
    match action {
        "generate" => {
            let name = args.get("name").and_then(|v| v.as_str()).unwrap_or("corpus");
            let domain = args
                .get("domain")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .or_else(|| load_manifest(root).ok().map(|m| m.domain));
            let res = generate_corpus_jsonl(root, domain.as_deref(), name, &cfg)?;
            Ok(serde_json::to_string(&res)?)
        }
        "fuzz" => {
            let file = resolve_corpus_file_arg(args, "fuzz")?;
            let target = args
                .get("target")
                .and_then(|v| v.as_str())
                .unwrap_or("corpus_fuzz");
            let cmd = args.get("command").and_then(|v| v.as_str());
            let res = fuzz_corpus_stream(root, &file, target, &cfg, cmd)?;
            Ok(serde_json::to_string(&res)?)
        }
        "inspect" => {
            let file = resolve_corpus_file_arg(args, "inspect")?;
            let res = inspect_corpus_jsonl(root, &file)?;
            Ok(serde_json::to_string(&res)?)
        }
        _ => bail!("invalid lab_corpus action '{action}'"),
    }
}

pub fn init_lab(
    project_root: &Path,
    domain_override: Option<&str>,
    brownfield: bool,
    mode: EnforcementMode,
) -> Result<Value> {
    init_lab_with_strict(project_root, domain_override, brownfield, mode, false)
}

pub fn init_lab_with_strict(
    project_root: &Path,
    domain_override: Option<&str>,
    brownfield: bool,
    mode: EnforcementMode,
    strict_anti_cheat: bool,
) -> Result<Value> {
    init_lab_with_options(project_root, domain_override, brownfield, mode, strict_anti_cheat, &[])
}

pub fn init_lab_with_options(
    project_root: &Path,
    domain_override: Option<&str>,
    brownfield: bool,
    mode: EnforcementMode,
    strict_anti_cheat: bool,
    explicit_modules: &[String],
) -> Result<Value> {
    let workspace_modules =
        crate::adapters::discover_workspace_modules(project_root, explicit_modules);
    let profile = if !workspace_modules.is_empty() {
        let mut langs = std::collections::BTreeSet::new();
        let mut fws = std::collections::BTreeSet::new();
        let mut source_files = 0usize;
        let mut source_loc = 0usize;
        let mut test_files = 0usize;
        for wm in &workspace_modules {
            let sub = project_root.join(&wm.path);
            let p = detect_project_profile(&sub);
            for l in p.languages {
                langs.insert(l);
            }
            for f in p.test_frameworks {
                fws.insert(f);
            }
            source_files += p.source_files;
            source_loc += p.source_loc;
            test_files += p.test_files;
        }
        crate::models::ProjectProfile {
            languages: langs.into_iter().collect(),
            test_frameworks: fws.into_iter().collect(),
            source_files,
            source_loc,
            test_files,
        }
    } else {
        detect_project_profile(project_root)
    };
    let domain = domain_override
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            if !workspace_modules.is_empty() {
                workspace_modules[0].domain.clone()
            } else {
                detect_domain(project_root, &profile)
            }
        });
    let adapter = load_adapter(Some(project_root), &domain);
    let commands = default_commands_for_project(project_root, &profile, adapter.as_ref());
    let level = level_for_loc(profile.source_loc);
    let mut floor = floor_for_level(level);
    if let Some(a) = &adapter {
        floor.min_variants_executed = floor.min_variants_executed.max(a.default_min_variants);
    }

    let mut registry = load_registry(project_root).unwrap_or_default();
    let mut locked_count = 0usize;
    let mut total_assertions = 0usize;

    // Baseline snapshot for existing tests in brownfield projects (or any already present tests).
    let existing_tests = if !workspace_modules.is_empty() {
        let mut all = Vec::new();
        for wm in &workspace_modules {
            let sub = project_root.join(&wm.path);
            all.extend(discover_test_files(&sub));
        }
        all
    } else {
        discover_test_files(project_root)
    };
    for (i, tf) in existing_tests.iter().enumerate() {
        if let Ok((scan, _)) = scan_test_file_with_profile(project_root, tf, strict_anti_cheat) {
            if scan.violations.is_empty() && scan.assertions > 0 {
                let id = format!("baseline_{:03}", i + 1);
                if !registry.cases.iter().any(|c| c.file == scan.file) {
                    registry.cases.push(TestCaseRecord {
                        id,
                        file: scan.file.clone(),
                        module_scope: infer_scope(project_root, &scan.file),
                        kind: TestKind::Contract,
                        status: CaseStatus::Locked,
                        sha256: scan.sha256,
                        facets: scan.facets_detected,
                        variant_count: scan.variants,
                        assertion_count: scan.assertions,
                        summary: "Baseline locked test captured during lab_init".into(),
                        registered_at: Utc::now(),
                        locked_at: Some(Utc::now()),
                        superseded_by: None,
                        supersede_reason: None,
                        ..Default::default()
                    });
                    locked_count += 1;
                    total_assertions += scan.assertions;
                }
            }
        }
    }

    // Refresh adapter:* invariants when initializing or switching domains (preserving user invariants).
    if let Some(a) = &adapter {
        registry
            .invariants
            .retain(|inv| !inv.source.starts_with("adapter:"));
        for (idx, rule) in a.required_invariants.iter().enumerate() {
            registry.invariants.push(InvariantEntry {
                id: format!("inv_{:02}", idx + 1),
                module_scope: "*".into(),
                rule: rule.clone(),
                source: format!("adapter:{}", a.id),
                created_at: Utc::now(),
            });
        }
    }

    let mut seeded_glossary_terms = 0usize;
    let mut seeded_entity_families = 0usize;
    if let Some(a) = &adapter {
        // Replace stale adapter:* glossary terms while preserving source == "user" terms.
        let mut gstore = load_glossary(project_root);
        if gstore.terms.iter().any(|t| t.source.starts_with("adapter:")) {
            gstore.terms.retain(|t| !t.source.starts_with("adapter:"));
            let _ = save_glossary(project_root, &gstore);
        }
        if let Ok(gres) = seed_glossary_from_adapter(project_root, a) {
            seeded_glossary_terms = gres.added + gres.updated;
        }

        // Evict stale unedited default families from any other adapter (even if manifest.domain was edited manually).
        let current_ids: HashSet<String> =
            a.entity_families.iter().map(|f| f.id.clone()).collect();
        let mut stale_ids: HashSet<String> = HashSet::new();
        for other_id in crate::adapters::list_adapters(Some(project_root)) {
            if other_id == domain {
                continue;
            }
            if let Some(other_ad) = load_adapter(Some(project_root), &other_id) {
                for f in other_ad.entity_families {
                    if !current_ids.contains(&f.id) {
                        stale_ids.insert(f.id);
                    }
                }
            }
        }
        if !stale_ids.is_empty() {
            let mut fstore = load_entity_families(project_root);
            let before = fstore.families.len();
            fstore.families.retain(|f| {
                let is_other_seed = stale_ids.contains(&f.id)
                    && f.payload_assertions.is_empty()
                    && f.sample_payloads.is_empty()
                    && f.requirement_ids.is_empty()
                    && f.forbidden_source_regex.is_none()
                    && !f.require_all_entities_in_tests;
                !is_other_seed
            });
            if fstore.families.len() != before {
                let _ = save_entity_families(project_root, &fstore);
            }
        }
        if let Ok(fadd) = seed_entity_families_from_adapter(project_root, a, false) {
            seeded_entity_families = fadd;
        }
    }

    floor.min_locked_cases = floor.min_locked_cases.max(locked_count);
    floor.min_assertions_total = floor.min_assertions_total.max(total_assertions);

    let canonical_root = fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
    let project_name = canonical_root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("project")
        .to_string();

    let manifest = LabManifest {
        schema_version: 1,
        project_name: project_name.clone(),
        domain: domain.clone(),
        mode,
        brownfield: brownfield || !existing_tests.is_empty(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
        profile: profile.clone(),
        commands,
        ratchet: floor.clone(),
        strict_anti_cheat,
        workspace_modules: workspace_modules.clone(),
    };

    save_manifest(project_root, &manifest)?;
    save_registry(project_root, &registry)?;

    let mut inv_md = format!("# TestLab Invariants — {project_name}\n\nDomain: `{domain}` | Level: `{}`\n\n", floor.level);
    for inv in &registry.invariants {
        inv_md.push_str(&format!("- `{}` [{}]: {}\n", inv.id, inv.module_scope, inv.rule));
    }
    write_invariants_md(project_root, &inv_md)?;
    append_audit(
        project_root,
        "LAB_INIT",
        None,
        &format!("domain={domain} brownfield={} locked={locked_count} loc={}", manifest.brownfield, profile.source_loc),
        "cli/mcp",
    )?;

    let mut resp = json!({
        "status": "INITIALIZED",
        "project": project_name,
        "domain": domain,
        "mode": mode,
        "level": floor.level,
        "source_loc": profile.source_loc,
        "baseline_locked_tests": locked_count,
        "min_variants_executed": floor.min_variants_executed,
        "seeded_glossary_terms": seeded_glossary_terms,
        "seeded_entity_families": seeded_entity_families,
        "lab_dir": ".testlab"
    });
    if !workspace_modules.is_empty() {
        resp["workspace_modules"] = json!(workspace_modules);
    }
    Ok(resp)
}

pub fn audit_integrity(project_root: &Path) -> Result<Value> {
    let manifest_opt = load_manifest(project_root).ok();
    let strict = manifest_opt.as_ref().map(|m| m.strict_anti_cheat).unwrap_or(false);
    let registry = load_registry(project_root)?;

    // Build lookup maps for locked & registered test cases.
    let mut locked_by_rel: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut registered_rels: HashSet<String> = HashSet::new();
    let mut missing_files = Vec::new();
    let mut locked_total = 0usize;
    let mut test_paths_map: HashMap<String, PathBuf> = HashMap::new();

    for c in &registry.cases {
        if matches!(c.status, CaseStatus::Locked | CaseStatus::Red) {
            registered_rels.insert(c.file.to_lowercase());
        }
        if c.status == CaseStatus::Locked {
            locked_total += 1;
            let p = project_root.join(&c.file);
            if !p.is_file() {
                missing_files.push(json!({ "case_id": c.id, "file": c.file }));
                continue;
            }
            let rel_low = c.file.to_lowercase();
            locked_by_rel
                .entry(rel_low.clone())
                .or_default()
                .push((c.id.clone(), c.sha256.clone()));
            test_paths_map.entry(rel_low).or_insert(p);
        }
    }

    // Single WalkDir pass collecting discovered test files, inline Rust src/*.rs files, and <=200 source files.
    // For polyglot workspaces, walk ONLY declared workspace_modules to avoid scanning unrelated sibling repos.
    let mut rust_src_files: Vec<PathBuf> = Vec::new();
    let mut source_files: Vec<PathBuf> = Vec::new();
    let mut discovered_test_rels: HashSet<String> = HashSet::new();
    let walk_roots: Vec<PathBuf> = manifest_opt
        .as_ref()
        .filter(|m| !m.workspace_modules.is_empty())
        .map(|m| {
            m.workspace_modules
                .iter()
                .map(|wm| project_root.join(&wm.path))
                .filter(|p| p.exists())
                .collect()
        })
        .unwrap_or_else(|| vec![project_root.to_path_buf()]);
    for walk_root in walk_roots {
        let src_dir = walk_root.join("src");
        for entry in WalkDir::new(&walk_root)
            .into_iter()
            .filter_entry(|e| {
                let name = e.file_name().to_string_lossy();
                !(e.file_type().is_dir() && is_ignored_dir(&name))
            })
            .flatten()
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let p = entry.path();
            if is_test_file(p) && has_test_code_ext(p) {
                let rel = normalize_rel_path(project_root, p);
                let rel_low = rel.to_lowercase();
                discovered_test_rels.insert(rel_low.clone());
                test_paths_map.entry(rel_low).or_insert_with(|| p.to_path_buf());
            } else {
                let ext = p
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_lowercase();
                if ext == "rs" && p.starts_with(&src_dir) {
                    rust_src_files.push(p.to_path_buf());
                }
                if source_files.len() < 200 && is_source_ext(&ext) {
                    let rel = normalize_rel_path(project_root, p);
                    if !rel.ends_with("src/scanner.rs") && !rel.ends_with("scanner.rs") {
                        source_files.push(p.to_path_buf());
                    }
                }
            }
        }
    }

    // Single parallel pass over deduplicated test files: read ONCE, hash, anti-cheat, mock flags, unlocked check.
    let test_items: Vec<(String, PathBuf)> = test_paths_map.into_iter().collect();
    struct PerFileAudit {
        hash_mismatches: Vec<Value>,
        violations: Vec<AntiCheatViolation>,
        warnings: Vec<AntiCheatViolation>,
        unlocked: Option<String>,
        mock_stats: (usize, usize, usize), // (total, mocked, real)
    }
    let per_file_results: Vec<PerFileAudit> = test_items
        .par_iter()
        .map(|(rel_low, path)| {
            let mut res = PerFileAudit {
                hash_mismatches: Vec::new(),
                violations: Vec::new(),
                warnings: Vec::new(),
                unlocked: None,
                mock_stats: (0, 0, 0),
            };
            let Ok(bytes) = fs::read(path) else {
                return res;
            };
            let rel = normalize_rel_path(project_root, path);
            if let Some(expected_list) = locked_by_rel.get(rel_low) {
                let actual_sha = sha256_bytes(&bytes);
                for (cid, exp_sha) in expected_list {
                    if actual_sha != *exp_sha {
                        res.hash_mismatches.push(json!({
                            "case_id": cid,
                            "file": rel,
                            "expected_sha256": exp_sha,
                            "actual_sha256": actual_sha
                        }));
                    }
                }
            }
            if bytes.len() <= 2 * 1024 * 1024 {
                let content = String::from_utf8_lossy(&bytes);
                let (viols, warns) = scan_content_anti_cheat_tiered(&rel, &content, strict);
                res.violations = viols;
                res.warnings = warns;
                if discovered_test_rels.contains(rel_low) {
                    let (has_a, has_m, has_r) = eval_test_file_mock_flags(rel_low, &content);
                    if has_a {
                        res.mock_stats = if has_m {
                            (1, 1, 0)
                        } else if has_r {
                            (1, 0, 1)
                        } else {
                            (1, 0, 0)
                        };
                        if !registered_rels.contains(rel_low) {
                            res.unlocked = Some(rel);
                        }
                    }
                }
            }
            res
        })
        .collect();

    let mut hash_mismatches = Vec::new();
    let mut anti_cheat_violations = Vec::new();
    let mut standard_warns = Vec::new();
    let mut unlocked_test_files = Vec::new();
    let mut total_test_files = 0usize;
    let mut mocked_test_files = 0usize;
    let mut real_or_contract_test_files = 0usize;

    for r in per_file_results {
        hash_mismatches.extend(r.hash_mismatches);
        anti_cheat_violations.extend(r.violations);
        standard_warns.extend(r.warnings);
        if let Some(u) = r.unlocked {
            unlocked_test_files.push(u);
        }
        total_test_files += r.mock_stats.0;
        mocked_test_files += r.mock_stats.1;
        real_or_contract_test_files += r.mock_stats.2;
    }

    // Parallel scan of inline #[cfg(test)] blocks inside src/*.rs (skip files without #[cfg(test)]).
    let inline_results: Vec<(Vec<AntiCheatViolation>, Vec<AntiCheatViolation>)> = rust_src_files
        .par_iter()
        .filter_map(|p| {
            let content = fs::read_to_string(p).ok()?;
            if !content.contains("#[cfg(test)]") {
                return None;
            }
            let rel = normalize_rel_path(project_root, p);
            Some(scan_inline_rust_tests_content_tiered(&rel, &content, strict))
        })
        .collect();
    for (viols, warns) in inline_results {
        anti_cheat_violations.extend(viols);
        standard_warns.extend(warns);
    }

    // Deterministic ordering & dedupe.
    anti_cheat_violations.sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)).then(a.rule.cmp(&b.rule)));
    anti_cheat_violations.dedup_by(|a, b| a.file == b.file && a.line == b.line && a.rule == b.rule);
    standard_warns.sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)).then(a.rule.cmp(&b.rule)));
    standard_warns.dedup_by(|a, b| a.file == b.file && a.line == b.line && a.rule == b.rule);
    unlocked_test_files.sort();
    hash_mismatches.sort_by(|a, b| {
        a["case_id"].as_str().cmp(&b["case_id"].as_str())
    });
    missing_files.sort_by(|a, b| {
        a["case_id"].as_str().cmp(&b["case_id"].as_str())
    });

    let domain = manifest_opt
        .as_ref()
        .map(|m| m.domain.clone())
        .unwrap_or_else(|| "generic-cli".to_string());
    let mut st = load_state(project_root);
    let before_dirty = st.dirty_code_edits.len();
    st.dirty_code_edits.retain(|entry| match &manifest_opt {
        Some(m) => crate::storage::is_path_in_workspace_scope(project_root, m, Path::new(entry)),
        None => crate::storage::is_path_inside_root(project_root, Path::new(entry)),
    });
    let pruned_stale_dirty_edits = before_dirty.saturating_sub(st.dirty_code_edits.len());
    if pruned_stale_dirty_edits > 0 {
        if st.dirty_code_edits.is_empty() && st.last_run_passed != Some(false) {
            st.last_edit_at = None;
        }
        let _ = save_state(project_root, &st);
    }
    let oracle_fresh = st.last_oracle_passed == Some(true)
        && match (st.last_edit_at, st.last_oracle_at) {
            (Some(e), Some(o)) => o >= e,
            (None, Some(_)) => true,
            _ => false,
        };
    let has_network_source_code = source_files.par_iter().any(|p| {
        fs::read_to_string(p)
            .map(|c| content_has_network_calls(&c))
            .unwrap_or(false)
    });
    let net_domain = is_network_domain(&domain);
    let mock_only_detected = has_network_source_code
        && total_test_files > 0
        && mocked_test_files == total_test_files
        && real_or_contract_test_files == 0
        && !oracle_fresh;
    let mock_warning = if mock_only_detected {
        Some(format!(
            "MOCK_ONLY_COVERAGE: {mocked_test_files}/{total_test_files} test file(s) mock network/API calls (0 unmocked contract/integration/live tests) while source code calls network/API/DB. Add >=1 unmocked contract/integration test or run live oracle (`lab_run` tier=\"oracle\") to verify real latency & API responses."
        ))
    } else {
        None
    };
    let mock_coverage = MockCoverageReport {
        has_network_source_code,
        is_network_domain: net_domain,
        total_test_files,
        mocked_test_files,
        real_or_contract_test_files,
        mock_only_detected,
        warning: mock_warning,
    };

    let mut warnings = Vec::new();
    if pruned_stale_dirty_edits > 0 {
        warnings.push(format!(
            "PRUNED_STALE_OUT_OF_REPO_EDITS: removed {pruned_stale_dirty_edits} stale out-of-repo path(s) from .testlab/state.json."
        ));
    }
    if !unlocked_test_files.is_empty() {
        let preview: Vec<&str> = unlocked_test_files
            .iter()
            .take(5)
            .map(|s| s.as_str())
            .collect();
        warnings.push(format!(
            "AUTO_LOCK_DRIFT: {} unlocked test file(s) ({}). Lock via lab_register_case(lock: true) or lab_run(auto_lock_new: true).",
            unlocked_test_files.len(),
            preview.join(", ")
        ));
    }
    for w in standard_warns.iter().take(10) {
        warnings.push(format!(
            "STANDARD_WARN: {} ({} at line {}): {}",
            w.file, w.rule, w.line, w.snippet
        ));
    }
    if let Some(w) = &mock_coverage.warning {
        warnings.push(w.clone());
    }

    let ok = hash_mismatches.is_empty() && missing_files.is_empty() && anti_cheat_violations.is_empty();
    Ok(json!({
        "status": if ok { "CLEAN" } else { "VIOLATION" },
        "anti_cheat_profile": if strict { "strict" } else { "standard" },
        "locked_cases": locked_total,
        "unlocked_count": unlocked_test_files.len(),
        "unlocked_test_files": unlocked_test_files,
        "pruned_stale_dirty_edits": pruned_stale_dirty_edits,
        "hash_mismatches": hash_mismatches,
        "missing_files": missing_files,
        "anti_cheat_violations": anti_cheat_violations,
        "anti_cheat_warnings": standard_warns,
        "mock_coverage": mock_coverage,
        "warnings": warnings
    }))
}

fn resolve_path(root: &Path, raw: &str) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() {
        p
    } else {
        root.join(p)
    }
}

fn parse_facets_checked(val: Option<&Value>) -> (Vec<Facet>, Vec<String>) {
    let mut out = Vec::new();
    let mut unknown = Vec::new();
    if let Some(arr) = val.and_then(|v| v.as_array()) {
        for s in arr.iter().filter_map(|v| v.as_str()) {
            let f = match s.to_lowercase().as_str() {
                "happy" => Some(Facet::Happy),
                "boundary" => Some(Facet::Boundary),
                "negative" => Some(Facet::Negative),
                "state_order" | "state" | "order" => Some(Facet::StateOrder),
                "domain_hazard" | "hazard" => Some(Facet::DomainHazard),
                "invariant" => Some(Facet::Invariant),
                _ => None,
            };
            if let Some(facet) = f {
                if !out.contains(&facet) {
                    out.push(facet);
                }
            } else {
                unknown.push(s.to_string());
            }
        }
    }
    (out, unknown)
}

fn string_vec(val: Option<&Value>) -> Vec<String> {
    val.and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_defines_19_tools_and_enforces_requirement_lifecycle_and_scope() {
        let defs = tool_definitions();
        let arr = defs.as_array().unwrap();
        assert_eq!(arr.len(), 22);
        let names: Vec<&str> = arr.iter().map(|t| t["name"].as_str().unwrap()).collect();
        for req_tool in [
            "lab_glossary",
            "lab_requirement",
            "lab_entity_family",
            "lab_corpus",
            "lab_contract",
            "lab_mutate",
            "lab_stateful",
            "lab_redteam",
            "lab_openapi",
            "lab_optimize",
            "lab_hub",
            "lab_security",
        ] {
            assert!(names.contains(&req_tool), "missing {req_tool}");
        }

        let dir = std::env::temp_dir().join(format!("testlab_mcp_v12_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join("tests")).unwrap();
        fs::write(dir.join("src/auth.rs"), "pub fn login() -> bool { true }\n").unwrap();
        fs::write(
            dir.join("tests/test_auth.rs"),
            "#[test]\nfn valid_auth_check() { assert_eq!(1, 1); }\n",
        )
        .unwrap();

        let root = dir.to_string_lossy().to_string();
        dispatch_tool("lab_init", &json!({ "path": root, "domain": "backend-api" })).unwrap();

        // Set fast command to echo ok so lab_run exercises requirement promotion
        let mut m = load_manifest(&dir).unwrap();
        m.commands.fast = "echo ok".into();
        save_manifest(&dir, &m).unwrap();

        // Add user invariant then switch domain -> user invariant preserved, adapter:* replaced
        let mut reg = load_registry(&dir).unwrap();
        reg.invariants.push(InvariantEntry {
            id: "user_1".into(),
            module_scope: "*".into(),
            rule: "User custom invariant".into(),
            source: "user".into(),
            created_at: Utc::now(),
        });
        save_registry(&dir, &reg).unwrap();
        dispatch_tool("lab_init", &json!({ "path": root, "domain": "web-app" })).unwrap();
        let reg2 = load_registry(&dir).unwrap();
        assert!(reg2.invariants.iter().any(|i| i.id == "user_1"));
        assert!(reg2.invariants.iter().all(|i| i.source == "user" || i.source == "adapter:web-app"));

        // Memory query for src/ surfaces baseline test in tests/test_auth.rs (not trapped as "tests")
        let mem = dispatch_tool("lab_memory_query", &json!({ "path": root, "module_scope": "src/" })).unwrap();
        let mem_v: Value = serde_json::from_str(&mem).unwrap();
        assert!(!mem_v["cases"].as_array().unwrap().is_empty());

        // Unknown requirement rejected unless auto_create_requirement=true
        let case_file = dir.join("tests/req_case_test.rs");
        fs::write(
            &case_file,
            "#[test]\nfn happy_boundary_negative_invariant() {\n let xs = [\n  (1, 1),\n  (0, 0),\n  (-1, -1),\n  (2, 2),\n ];\n for (a, b) in xs {\n  assert_eq!(a, b);\n  assert_ne!(a, 99);\n }\n assert_eq!(1, 1);\n}\n",
        )
        .unwrap();
        let rej = dispatch_tool(
            "lab_register_case",
            &json!({
                "path": root,
                "id": "c_req",
                "file": "tests/req_case_test.rs",
                "module_scope": "src/",
                "facets": ["happy", "boundary", "negative", "invariant"],
                "summary": "req test",
                "lock": true,
                "requirement_ids": ["REQ-MISSING"]
            }),
        );
        assert!(rej.is_err());

        dispatch_tool(
            "lab_requirement",
            &json!({
                "path": root,
                "action": "register",
                "id": "REQ-1",
                "title": "Validate input",
                "description": "Must validate",
                "priority": "must"
            }),
        )
        .unwrap();

        // Unknown facet name is rejected with valid facets list
        let bad_facet = dispatch_tool(
            "lab_register_case",
            &json!({
                "path": root,
                "id": "c_bad_facet",
                "file": "tests/req_case_test.rs",
                "module_scope": "src/",
                "facets": ["happy", "bogus_facet"],
                "summary": "bad facet"
            }),
        );
        assert!(bad_facet.is_err());
        assert!(bad_facet.unwrap_err().to_string().contains("UNKNOWN_FACET"));

        // Registering & locking does NOT promote Active -> Verified; verify MUST FAIL until real run passes
        dispatch_tool(
            "lab_register_case",
            &json!({
                "path": root,
                "id": "c_req",
                "file": "tests/req_case_test.rs",
                "module_scope": "src/",
                "facets": ["happy", "boundary", "negative", "invariant"],
                "summary": "req test",
                "lock": true,
                "requirement_ids": ["REQ-1"]
            }),
        )
        .unwrap();
        let rs1 = load_requirements(&dir);
        assert_eq!(rs1.requirements[0].status, RequirementStatus::Active);

        let verify_before: Value = serde_json::from_str(
            &dispatch_tool("lab_requirement", &json!({ "path": root, "action": "verify" })).unwrap(),
        )
        .unwrap();
        assert_eq!(verify_before["status"], "FAIL");
        assert!(verify_before["unverified_must"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x == "REQ-1"));

        // Real lab_run PASS promotes Active -> Verified and verify passes
        let mut m2 = load_manifest(&dir).unwrap();
        m2.commands.fast = "echo ok".into();
        save_manifest(&dir, &m2).unwrap();
        dispatch_tool("lab_run", &json!({ "path": root, "tier": "fast" })).unwrap();
        let rs2 = load_requirements(&dir);
        assert_eq!(rs2.requirements[0].status, RequirementStatus::Verified);

        let verify_after: Value = serde_json::from_str(
            &dispatch_tool("lab_requirement", &json!({ "path": root, "action": "verify" })).unwrap(),
        )
        .unwrap();
        assert_eq!(verify_after["status"], "PASS");

        // Malformed payload_assertions / sample_payloads / verify payloads must fail explicitly instead of silently dropping
        let bad_pa = dispatch_tool(
            "lab_entity_family",
            &json!({
                "path": root,
                "action": "record_bug",
                "id": "fam_bad",
                "family_name": "BadAssertion",
                "origin_entity": "ItemA",
                "bug_pattern": "neg",
                "invariant_rule": "value >= 0",
                "payload_assertions": [{ "type": "NonNegative", "field": "value" }]
            }),
        );
        assert!(bad_pa.is_err());
        assert!(bad_pa
            .unwrap_err()
            .to_string()
            .contains("INVALID_PAYLOAD_ASSERTION"));

        let bad_sp = dispatch_tool(
            "lab_entity_family",
            &json!({
                "path": root,
                "action": "record_bug",
                "id": "fam_bad_sp",
                "family_name": "BadSample",
                "origin_entity": "ItemA",
                "bug_pattern": "neg",
                "invariant_rule": "value >= 0",
                "sample_payloads": [{ "value": 10 }]
            }),
        );
        assert!(bad_sp.is_err());
        assert!(bad_sp
            .unwrap_err()
            .to_string()
            .contains("INVALID_SAMPLE_PAYLOAD"));

        let bad_vp = dispatch_tool(
            "lab_entity_family",
            &json!({
                "path": root,
                "action": "verify",
                "payloads": [{ "missing_entity": true }]
            }),
        );
        assert!(bad_vp.is_err());
        assert!(bad_vp.unwrap_err().to_string().contains("INVALID_PAYLOAD"));

        let _ = fs::remove_dir_all(&dir);
    }
}
