use crate::models::{CaseStatus, EnforcementMode, RequirementStatus, RunTier};
use crate::scanner::{
    is_source_ext, is_test_file, scan_content_anti_cheat_tiered,
    scan_inline_rust_tests_content_tiered,
};
use crate::storage::{
    is_path_in_workspace_scope, is_path_inside_root, lab_exists, load_checkpoint,
    load_entity_families, load_glossary, load_manifest, load_registry, load_requirements,
    load_rubric, load_state, normalize_rel_path, paths_equal, save_state,
};
use chrono::Utc;
use regex::Regex;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostFormat {
    Auto,
    Antigravity,
    ClaudeCode,
}

fn detect_host(requested: HostFormat, payload: &Value) -> HostFormat {
    match requested {
        HostFormat::Auto => {
            if payload.get("hookEventName").is_some() || payload.get("toolCall").is_some() {
                HostFormat::Antigravity
            } else if payload.get("hook_event_name").is_some() || payload.get("tool_name").is_some() {
                HostFormat::ClaudeCode
            } else {
                HostFormat::Antigravity
            }
        }
        other => other,
    }
}

fn extract_cwd(payload: &Value) -> PathBuf {
    if let Some(cwd) = payload.get("cwd").and_then(|v| v.as_str()) {
        let p = PathBuf::from(cwd);
        if p.exists() {
            return p;
        }
    }
    if let Some(arr) = payload.get("workspacePaths").and_then(|v| v.as_array()) {
        if let Some(first) = arr.first().and_then(|v| v.as_str()) {
            let p = PathBuf::from(first);
            if p.exists() {
                return p;
            }
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn find_lab_root(start: &Path) -> Option<PathBuf> {
    let start_canon = std::fs::canonicalize(start).unwrap_or_else(|_| start.to_path_buf());
    let mut cur = Some(start);
    while let Some(dir) = cur {
        if lab_exists(dir) {
            if dir != start {
                if let Ok(m) = load_manifest(dir) {
                    if !m.workspace_modules.is_empty() {
                        let in_declared = m.workspace_modules.iter().any(|wm| {
                            let mod_dir = dir.join(&wm.path);
                            let mod_canon = std::fs::canonicalize(&mod_dir).unwrap_or(mod_dir);
                            start_canon == mod_canon || start_canon.starts_with(&mod_canon)
                        });
                        if !in_declared {
                            return None;
                        }
                    }
                }
            }
            return Some(dir.to_path_buf());
        }
        if dir.join(".git").exists() {
            break;
        }
        cur = dir.parent();
    }
    None
}

pub fn handle_hook(event: &str, host_req: HostFormat, raw_stdin: &str) -> (String, i32) {
    handle_hook_with_hub(event, host_req, raw_stdin, None)
}

pub fn handle_hook_with_hub(
    event: &str,
    host_req: HostFormat,
    raw_stdin: &str,
    hub_override: Option<&Path>,
) -> (String, i32) {
    // Strip UTF-8 BOM emitted by Windows PowerShell 5.1 pipes so hooks never silently fail open.
    let clean_stdin = raw_stdin.trim_start_matches('\u{feff}');
    let payload: Value = serde_json::from_str(clean_stdin).unwrap_or_else(|_| json!({}));
    let host = detect_host(host_req, &payload);
    let cwd = extract_cwd(&payload);

    match event {
        "session-start" | "SessionStart" => handle_session_start(host, &cwd, hub_override),
        "pre-invoke" | "PreInvocation" => handle_pre_invoke(host, &cwd, &payload, hub_override),
        "pre-tool" | "PreToolUse" => handle_pre_tool(host, &cwd, &payload),
        "post-invoke" | "PostInvocation" => handle_post_invoke(host, &cwd, &payload),
        _ => (empty_allow(host), 0),
    }
}

fn empty_allow(host: HostFormat) -> String {
    match host {
        HostFormat::Antigravity => json!({"decision": "allow"}).to_string(),
        _ => json!({}).to_string(),
    }
}

fn handle_session_start(host: HostFormat, cwd: &Path, hub_override: Option<&Path>) -> (String, i32) {
    let Some(root) = find_lab_root(cwd) else {
        return (json!({}).to_string(), 0);
    };
    let Ok(manifest) = load_manifest(&root) else {
        return (json!({}).to_string(), 0);
    };
    let registry = load_registry(&root).unwrap_or_default();
    let locked = registry
        .cases
        .iter()
        .filter(|c| c.status == CaseStatus::Locked)
        .count();

    let glossary_count = load_glossary(&root).terms.len();
    let req_store = load_requirements(&root);
    let req_total = req_store.requirements.len();
    let req_verified = req_store
        .requirements
        .iter()
        .filter(|r| r.status == RequirementStatus::Verified)
        .count();
    let fam_count = load_entity_families(&root).families.len();
    let contracts_count = crate::storage::load_contracts(&root).contracts.len();

    // Compact digest (<= ~120 tokens)
    let mut inv_lines = Vec::new();
    for inv in registry.invariants.iter().take(3) {
        let short: String = inv.rule.chars().take(60).collect();
        inv_lines.push(format!("- [{}] {}", inv.module_scope, short));
    }
    let inv_block = if inv_lines.is_empty() {
        "- (query lab_memory_query before edits)".to_string()
    } else {
        inv_lines.join("\n")
    };

    let hub_dir = hub_override
        .map(PathBuf::from)
        .unwrap_or_else(|| crate::hub::resolve_hub_dir(None));
    let mut hub_lines = Vec::new();
    if hub_dir.is_dir() {
        let open = crate::hub::open_findings_for_project(&hub_dir, &manifest.project_name);
        for f in open.iter().take(2) {
            let t: String = f.title.chars().take(65).collect();
            hub_lines.push(format!("[TestLab Hub] ({} -> {}): {t}", f.from_project, f.severity));
        }
        if let Some(l) = crate::hub::top_lessons_for_domain(&hub_dir, &manifest.domain, 1).first() {
            let lt: String = l.title.chars().take(60).collect();
            hub_lines.push(format!("[Hub Lesson] {lt} ({})", l.measured_gain));
        }
    }
    let hub_suffix = if hub_lines.is_empty() {
        String::new()
    } else {
        format!("\n{}", hub_lines.join("\n"))
    };

    let msg = format!(
        "[TestLab Active] domain={} | mode={:?} | level={} | locked={} | peak_passed={} | min_variants={} | terms={} reqs={}/{} families={} contracts={}\n{}{}",
        manifest.domain,
        manifest.mode,
        manifest.ratchet.level,
        locked,
        manifest.ratchet.peak_passed,
        manifest.ratchet.min_variants_executed,
        glossary_count,
        req_verified,
        req_total,
        fam_count,
        contracts_count,
        inv_block,
        hub_suffix
    );

    let out = match host {
        HostFormat::Antigravity => json!({
            "injectSteps": [
                {
                    "systemMessage": {
                        "systemMessage": msg
                    }
                }
            ]
        })
        .to_string(),
        _ => json!({
            "additionalContext": msg
        })
        .to_string(),
    };
    (out, 0)
}

fn handle_pre_invoke(
    host: HostFormat,
    cwd: &Path,
    payload: &Value,
    hub_override: Option<&Path>,
) -> (String, i32) {
    // Only evaluate at start of each user turn (per Antigravity debouncing spec).
    let inv_num = payload
        .get("invocationNum")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if inv_num != 0 {
        return (json!({}).to_string(), 0);
    }

    let Some(root) = find_lab_root(cwd) else {
        return (json!({}).to_string(), 0);
    };
    let Ok(manifest) = load_manifest(&root) else {
        return (json!({}).to_string(), 0);
    };

    let initial_steps = payload
        .get("initialNumSteps")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    let mut state = load_state(&root);
    let cp = load_checkpoint(&root);

    let compacted = state.last_seen_steps > 2 && initial_steps < state.last_seen_steps;
    let fresh_checkpoint = cp.is_some() && state.last_rehydrated_at_steps.is_none();
    let already_rehydrated = state.last_rehydrated_at_steps == Some(initial_steps);

    let steps_changed = state.last_seen_steps != initial_steps;
    state.last_seen_steps = initial_steps;

    let hub_dir = hub_override
        .map(PathBuf::from)
        .unwrap_or_else(|| crate::hub::resolve_hub_dir(None));
    let new_hub_findings: Vec<crate::hub::HubFinding> = if hub_dir.join(crate::hub::INBOX_FILE).is_file() {
        crate::hub::open_findings_for_project(&hub_dir, &manifest.project_name)
            .into_iter()
            .filter(|f| !state.seen_hub_finding_ids.contains(&f.id))
            .take(3)
            .collect()
    } else {
        Vec::new()
    };
    let has_new_hub = !new_hub_findings.is_empty();
    let needs_rehydrate = (compacted || fresh_checkpoint) && !already_rehydrated;

    if !needs_rehydrate && !has_new_hub {
        if steps_changed {
            let _ = save_state(&root, &state);
        }
        return (json!({}).to_string(), 0);
    }

    if has_new_hub && !needs_rehydrate {
        let mut alert_lines = Vec::new();
        for f in &new_hub_findings {
            let t: String = f.title.chars().take(72).collect();
            alert_lines.push(format!(
                "[TestLab Hub Alert] ({} | {}): {t} [id={}]",
                f.from_project, f.severity, f.id
            ));
            state.seen_hub_finding_ids.push(f.id.clone());
        }
        if state.seen_hub_finding_ids.len() > 100 {
            let drop_n = state.seen_hub_finding_ids.len() - 100;
            state.seen_hub_finding_ids.drain(0..drop_n);
        }
        let _ = save_state(&root, &state);
        let msg = alert_lines.join("\n");
        let out = match host {
            HostFormat::Antigravity => json!({
                "injectSteps": [{ "systemMessage": { "systemMessage": msg } }]
            })
            .to_string(),
            _ => json!({ "additionalContext": msg }).to_string(),
        };
        return (out, 0);
    }

    let registry = load_registry(&root).unwrap_or_default();
    let locked = registry
        .cases
        .iter()
        .filter(|c| c.status == CaseStatus::Locked)
        .count();

    let glossary_count = load_glossary(&root).terms.len();
    let req_store = load_requirements(&root);
    let req_total = req_store.requirements.len();
    let req_verified = req_store
        .requirements
        .iter()
        .filter(|r| r.status == RequirementStatus::Verified)
        .count();
    let fam_count = load_entity_families(&root).families.len();

    let mut lines = vec![format!(
        "[TestLab Rehydrated] domain={} | lvl={} | locked={} | peak_passed={} | min_var={} | terms={} reqs={}/{} families={}",
        manifest.domain,
        manifest.ratchet.level,
        locked,
        manifest.ratchet.peak_passed,
        manifest.ratchet.min_variants_executed,
        glossary_count,
        req_verified,
        req_total,
        fam_count
    )];

    if let Some(c) = cp {
        let task: String = c.task.chars().take(100).collect();
        let next: String = c.next_step.chars().take(100).collect();
        lines.push(format!("Checkpoint: task=\"{task}\" | next=\"{next}\""));
        if !c.active_modules.is_empty() {
            let mods: Vec<&str> = c.active_modules.iter().take(3).map(|s| s.as_str()).collect();
            lines.push(format!("Modules: {}", mods.join(", ")));
        }
        if !c.pending_failures.is_empty() {
            let pf: Vec<&str> = c.pending_failures.iter().take(3).map(|s| s.as_str()).collect();
            lines.push(format!("Pending fails: {}", pf.join(", ")));
        }
    }

    for inv in registry.invariants.iter().take(4) {
        let short: String = inv.rule.chars().take(72).collect();
        lines.push(format!("- [{}] {}", inv.module_scope, short));
    }

    for f in &new_hub_findings {
        let t: String = f.title.chars().take(72).collect();
        lines.push(format!(
            "[TestLab Hub Alert] ({} | {}): {t} [id={}]",
            f.from_project, f.severity, f.id
        ));
        state.seen_hub_finding_ids.push(f.id.clone());
    }
    if state.seen_hub_finding_ids.len() > 100 {
        let drop_n = state.seen_hub_finding_ids.len() - 100;
        state.seen_hub_finding_ids.drain(0..drop_n);
    }

    state.last_rehydrated_at_steps = Some(initial_steps);
    let _ = save_state(&root, &state);

    let msg = lines.join("\n");
    let out = match host {
        HostFormat::Antigravity => json!({
            "injectSteps": [
                {
                    "systemMessage": {
                        "systemMessage": msg
                    }
                }
            ]
        })
        .to_string(),
        _ => json!({ "additionalContext": msg }).to_string(),
    };
    (out, 0)
}

fn handle_pre_tool(host: HostFormat, cwd: &Path, payload: &Value) -> (String, i32) {
    let Some(root) = find_lab_root(cwd) else {
        // Smart opt-in: untouched legacy repos without `.testlab/` are not blocked.
        return (empty_allow(host), 0);
    };
    let Ok(manifest) = load_manifest(&root) else {
        return (empty_allow(host), 0);
    };

    let (tool_name, args) = extract_tool_call(payload);
    let mode = manifest.mode;
    let is_write_tool = tool_name.ends_with("write_file")
        || tool_name.ends_with("edit_file")
        || tool_name.ends_with("apply_edits")
        || matches!(tool_name.as_str(), "Write" | "Edit" | "MultiEdit");
    let is_cmd_tool = tool_name.ends_with("run_command")
        || matches!(tool_name.as_str(), "run_command" | "Bash" | "execute_command");

    if is_cmd_tool {
        let cmd = args
            .get("CommandLine")
            .or_else(|| args.get("command"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if let Some(reason) = check_command_tamper(cmd) {
            return enforce_decision(host, mode, &reason);
        }
        if let Some(reason) = check_deploy_gate(&root, cmd) {
            return enforce_decision(host, mode, &reason);
        }
        return (empty_allow(host), 0);
    }

    if is_write_tool {
        let targets = extract_target_paths_and_content(&args);
        let mut registries: std::collections::HashMap<PathBuf, crate::models::Registry> =
            std::collections::HashMap::new();

        for (raw_path, new_content) in &targets {
            let p = Path::new(raw_path);
            let abs_p = if p.is_absolute() {
                p.to_path_buf()
            } else {
                root.join(p)
            };

            // Route writes targeting a sibling/nested repo with its own `.testlab/` to that repo
            // instead of polluting the parent polyglot workspace's `.testlab/state.json`.
            let owned_sub: Option<(PathBuf, crate::models::LabManifest)> = abs_p
                .parent()
                .and_then(find_lab_root)
                .filter(|sub| !paths_equal(sub, &root))
                .and_then(|sub| load_manifest(&sub).ok().map(|m| (sub, m)));
            let (eff_root, eff_manifest) = match &owned_sub {
                Some((sub, m)) => (sub.as_path(), m),
                None => (root.as_path(), &manifest),
            };
            let eff_mode = eff_manifest.mode;

            let inside_repo = is_path_inside_root(eff_root, &abs_p);
            let rel = normalize_rel_path(eff_root, &abs_p);
            let norm = rel.to_lowercase();

            // 1. Protect core TestLab state files from direct agent tampering (in-repo only).
            if inside_repo && is_protected_lab_file(&norm) {
                return enforce_decision(
                    host,
                    eff_mode,
                    &format!(
                        "TestLab BLOCKED direct edit to protected lab file '{norm}'. Use TestLab MCP tools (lab_register_case, lab_run, lab_supersede_case, lab_save_domain_rubric) instead."
                    ),
                );
            }

            // Strictly ignore files outside this repo (e.g. .gemini/antigravity/brain/.../scratch/*, %TEMP%, /tmp/).
            if !inside_repo {
                continue;
            }

            // In polyglot workspaces, skip files outside declared workspace_modules so unrelated
            // sibling projects never pollute the parent workspace's dirty_code_edits.
            if !eff_manifest.workspace_modules.is_empty()
                && !is_path_in_workspace_scope(eff_root, eff_manifest, &abs_p)
            {
                continue;
            }

            // 2. Lazy-load registry only once an in-scope non-protected path is actually checked.
            let registry = registries
                .entry(eff_root.to_path_buf())
                .or_insert_with(|| load_registry(eff_root).unwrap_or_default());
            let locked_case = registry
                .cases
                .iter()
                .find(|c| c.status == CaseStatus::Locked && c.file.eq_ignore_ascii_case(&rel));

            if let Some(content) = new_content {
                let strict = eff_manifest.strict_anti_cheat;
                let mut warn_notes: Vec<String> = Vec::new();
                if is_test_file(&abs_p) || locked_case.is_some() {
                    let (violations, warns) = scan_content_anti_cheat_tiered(&rel, content, strict);
                    if !violations.is_empty() {
                        let v = &violations[0];
                        return enforce_decision(
                            host,
                            eff_mode,
                            &format!(
                                "TestLab ANTI_CHEAT blocked '{}' ({} at line {}): {}",
                                rel, v.rule, v.line, v.snippet
                            ),
                        );
                    }
                    if let Some(w) = warns.first() {
                        warn_notes.push(format!(
                            "TestLab Standard WARN '{}' ({} at line {}): {}",
                            rel, w.rule, w.line, w.snippet
                        ));
                    }
                } else if abs_p
                    .extension()
                    .and_then(|s| s.to_str())
                    .map(|e| e.eq_ignore_ascii_case("rs"))
                    .unwrap_or(false)
                    && content.contains("#[cfg(test)]")
                {
                    let (violations, warns) =
                        scan_inline_rust_tests_content_tiered(&rel, content, strict);
                    if !violations.is_empty() {
                        let v = &violations[0];
                        return enforce_decision(
                            host,
                            eff_mode,
                            &format!(
                                "TestLab ANTI_CHEAT blocked inline #[cfg(test)] in '{}' ({} at line {}): {}",
                                rel, v.rule, v.line, v.snippet
                            ),
                        );
                    }
                    if let Some(w) = warns.first() {
                        warn_notes.push(format!(
                            "TestLab Standard WARN inline #[cfg(test)] in '{}' ({} at line {}): {}",
                            rel, w.rule, w.line, w.snippet
                        ));
                    }
                }
                if !warn_notes.is_empty() && locked_case.is_none() {
                    // Track dirty source edits if applicable, then allow with non-blocking [WARN].
                    let ext = abs_p
                        .extension()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_lowercase();
                    if is_source_ext(&ext) && !is_test_file(&abs_p) && !norm.starts_with(".testlab/")
                    {
                        let mut state = load_state(eff_root);
                        if !state.dirty_code_edits.contains(&rel) {
                            state.dirty_code_edits.push(rel);
                        }
                        state.last_edit_at = Some(Utc::now());
                        let _ = save_state(eff_root, &state);
                    }
                    return enforce_decision(host, EnforcementMode::Warn, &warn_notes[0]);
                }
            }

            if let Some(case) = locked_case {
                return enforce_decision(
                    host,
                    eff_mode,
                    &format!(
                        "TestLab LOCKED test '{}' (case_id={}). Direct edits are denied to prevent regression/cheating. Use MCP tool 'lab_supersede_case' with a stronger passing replacement.",
                        rel, case.id
                    ),
                );
            }

            // 3. Track dirty source code edits for PostInvocation enforcement.
            let ext = abs_p
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_lowercase();
            if is_source_ext(&ext) && !is_test_file(&abs_p) && !norm.starts_with(".testlab/") {
                let mut state = load_state(eff_root);
                if !state.dirty_code_edits.contains(&rel) {
                    state.dirty_code_edits.push(rel);
                }
                state.last_edit_at = Some(Utc::now());
                let _ = save_state(eff_root, &state);
            }
        }
    }

    (empty_allow(host), 0)
}

fn handle_post_invoke(host: HostFormat, cwd: &Path, _payload: &Value) -> (String, i32) {
    let Some(root) = find_lab_root(cwd) else {
        return (json!({}).to_string(), 0);
    };
    let Ok(manifest) = load_manifest(&root) else {
        return (json!({}).to_string(), 0);
    };
    if manifest.mode != EnforcementMode::Enforce {
        return (json!({}).to_string(), 0);
    }

    let mut state = load_state(&root);
    // Self-healing cleanup: prune any stale out-of-repo or out-of-scope workspace paths.
    let before_len = state.dirty_code_edits.len();
    state
        .dirty_code_edits
        .retain(|entry| is_path_in_workspace_scope(&root, &manifest, Path::new(entry)));
    if state.dirty_code_edits.len() != before_len {
        if state.dirty_code_edits.is_empty() && state.last_run_passed != Some(false) {
            state.last_edit_at = None;
        }
        let _ = save_state(&root, &state);
    }
    if state.dirty_code_edits.is_empty() {
        return (json!({}).to_string(), 0);
    }

    let needs_run = match (
        state.last_edit_at,
        state.last_run_at,
        state.last_run_passed,
        state.last_run_tier,
    ) {
        (Some(edit_t), Some(run_t), Some(true), Some(tier)) if tier != RunTier::Stress => {
            edit_t > run_t
        }
        (Some(edit_t), Some(run_t), Some(true), None) => edit_t > run_t,
        _ => true,
    };

    if needs_run {
        // Loop guard per edit batch (max 2 force_continue nudges per last_edit_at), works for 30+ step turns.
        if state.last_enforced_edit_at == state.last_edit_at && state.post_invoke_nudges_for_edit >= 2
        {
            return (json!({}).to_string(), 0);
        }
        if state.last_enforced_edit_at != state.last_edit_at {
            state.last_enforced_edit_at = state.last_edit_at;
            state.post_invoke_nudges_for_edit = 1;
        } else {
            state.post_invoke_nudges_for_edit += 1;
        }
        let _ = save_state(&root, &state);

        let files_preview = state
            .dirty_code_edits
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let msg = format!(
            "[TestLab Gate] Source file(s) edited without a fresh PASS run: {files_preview}. Run TestLab MCP `lab_run` (tier: \"fast\" or \"regression\") before finalizing."
        );
        let out = match host {
            HostFormat::Antigravity => json!({
                "injectSteps": [
                    {
                        "systemMessage": {
                            "systemMessage": msg
                        }
                    }
                ],
                "terminationBehavior": "force_continue"
            })
            .to_string(),
            _ => json!({"decision": "block", "reason": msg}).to_string(),
        };
        return (out, 0);
    }

    (json!({}).to_string(), 0)
}

fn enforce_decision(host: HostFormat, mode: EnforcementMode, reason: &str) -> (String, i32) {
    match (host, mode) {
        (HostFormat::Antigravity, EnforcementMode::Enforce) => (
            json!({ "decision": "deny", "reason": reason }).to_string(),
            0,
        ),
        (HostFormat::Antigravity, EnforcementMode::Ask) => (
            json!({ "decision": "ask", "reason": reason }).to_string(),
            0,
        ),
        (HostFormat::Antigravity, EnforcementMode::Warn) => (
            json!({ "decision": "allow", "reason": format!("[WARN] {reason}") }).to_string(),
            0,
        ),
        (HostFormat::Antigravity, EnforcementMode::Shadow) => (
            json!({ "decision": "allow" }).to_string(),
            0,
        ),
        (HostFormat::ClaudeCode, EnforcementMode::Enforce) => (
            json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason
                }
            })
            .to_string(),
            0,
        ),
        _ => (json!({}).to_string(), 0),
    }
}

fn unwrap_mcp_call(name: String, args: Value) -> (String, Value) {
    if name == "call_mcp_tool"
        || name.ends_with(":call_mcp_tool")
        || name.ends_with("_call_mcp_tool")
    {
        let inner_name = args
            .get("ToolName")
            .or_else(|| args.get("tool_name"))
            .or_else(|| args.get("Name"))
            .or_else(|| args.get("name"))
            .and_then(|v| v.as_str())
            .unwrap_or(&name)
            .to_string();
        let inner_args = match args.get("Arguments").or_else(|| args.get("arguments")) {
            Some(Value::String(s)) => serde_json::from_str::<Value>(s).unwrap_or_else(|_| json!({})),
            Some(other) => other.clone(),
            None => args,
        };
        return (inner_name, inner_args);
    }
    (name, args)
}

fn extract_tool_call(payload: &Value) -> (String, Value) {
    if let Some(tc) = payload.get("toolCall") {
        let name = tc.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let args = tc.get("args").cloned().unwrap_or_else(|| json!({}));
        return unwrap_mcp_call(name, args);
    }
    let name = payload.get("tool_name").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let args = payload.get("tool_input").cloned().unwrap_or_else(|| json!({}));
    unwrap_mcp_call(name, args)
}

fn extract_target_paths_and_content(args: &Value) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    if let Some(p) = args
        .get("Path")
        .or_else(|| args.get("file_path"))
        .or_else(|| args.get("path"))
        .and_then(|v| v.as_str())
    {
        let content = args
            .get("Content")
            .or_else(|| args.get("Replacement"))
            .or_else(|| args.get("content"))
            .or_else(|| args.get("new_string"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        out.push((p.to_string(), content));
    }
    let edits_val: Option<Vec<Value>> = match args.get("edits") {
        Some(Value::Array(arr)) => Some(arr.clone()),
        Some(Value::String(s)) => serde_json::from_str::<Vec<Value>>(s).ok(),
        _ => None,
    };
    if let Some(edits) = edits_val {
        for e in edits {
            if let Some(p) = e.get("path").and_then(|v| v.as_str()) {
                let mut combined = String::new();
                if let Some(c) = e.get("create").and_then(|v| v.as_str()) {
                    combined.push_str(c);
                }
                if let Some(hunks) = e.get("hunks").and_then(|v| v.as_array()) {
                    for h in hunks {
                        if let Some(r) = h.get("replacement").and_then(|v| v.as_str()) {
                            combined.push('\n');
                            combined.push_str(r);
                        }
                    }
                }
                let content_opt = if combined.is_empty() { None } else { Some(combined) };
                out.push((p.to_string(), content_opt));
            }
        }
    }
    out
}

fn is_protected_lab_file(norm_lower: &str) -> bool {
    norm_lower.ends_with(".testlab/registry.json")
        || norm_lower.ends_with(".testlab/lab.manifest.json")
        || norm_lower.ends_with(".testlab/state.json")
        || norm_lower.ends_with(".testlab/audit.log")
        || norm_lower.ends_with(".testlab/archive.jsonl")
        || norm_lower.ends_with(".testlab/glossary.json")
        || norm_lower.ends_with(".testlab/requirements.json")
        || norm_lower.ends_with(".testlab/entity_families.json")
        || norm_lower.ends_with(".testlab/contracts.json")
        || norm_lower.ends_with(".testlab/state_machines.json")
        || norm_lower.ends_with(".testlab/security_baseline.json")
        || norm_lower.contains("/.testlab/corpus/")
        || norm_lower.starts_with(".testlab/corpus/")
}

fn decode_b64_bytes(s: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace() && *b != b'=').collect();
    if clean.len() < 4 {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    let mut i = 0;
    while i + 1 < clean.len() {
        let b0 = val(clean[i])?;
        let b1 = val(clean[i + 1])?;
        out.push((b0 << 2) | (b1 >> 4));
        if i + 2 < clean.len() {
            let b2 = val(clean[i + 2])?;
            out.push((b1 << 4) | (b2 >> 2));
            if i + 3 < clean.len() {
                let b3 = val(clean[i + 3])?;
                out.push((b2 << 6) | b3);
            }
        }
        i += 4;
    }
    Some(out)
}

fn decode_ps_char_arrays(cmd: &str) -> Vec<String> {
    static CHAR_ARR_RE: OnceLock<Regex> = OnceLock::new();
    let re = CHAR_ARR_RE
        .get_or_init(|| Regex::new(r"(?i)\[char\[\]\]\s*@?\(\s*([0-9,\s]+)\s*\)").unwrap());
    let mut out = Vec::new();
    for cap in re.captures_iter(cmd) {
        let mut s = String::new();
        for tok in cap[1].split(',') {
            let t = tok.trim();
            if t.is_empty() {
                continue;
            }
            if let Ok(code) = t.parse::<u32>() {
                if let Some(ch) = char::from_u32(code) {
                    s.push(ch);
                }
            }
        }
        if !s.is_empty() {
            out.push(s);
        }
    }
    out
}

fn decode_ps_encoded_commands(cmd: &str) -> Vec<String> {
    let mut decoded = decode_ps_char_arrays(cmd);
    let toks: Vec<&str> = cmd.split_whitespace().collect();
    for i in 0..toks.len().saturating_sub(1) {
        let f = toks[i].to_ascii_lowercase();
        if matches!(f.as_str(), "-encodedcommand" | "-enc" | "-ec") {
            let b64 = toks[i + 1].trim_matches(|c| c == '"' || c == '\'');
            if let Some(bytes) = decode_b64_bytes(b64) {
                if bytes.len() >= 2 && bytes.len() % 2 == 0 {
                    let u16s: Vec<u16> = bytes
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    if let Ok(s) = String::from_utf16(&u16s) {
                        decoded.push(s);
                    }
                }
                if let Ok(s) = String::from_utf8(bytes) {
                    decoded.push(s);
                }
            }
        }
    }
    decoded
}

fn check_command_tamper(cmd: &str) -> Option<String> {
    for extra in decode_ps_encoded_commands(cmd) {
        if let Some(r) = check_command_tamper_single(&extra) {
            return Some(r);
        }
    }
    check_command_tamper_single(cmd)
}

fn check_command_tamper_single(cmd: &str) -> Option<String> {
    let lower = cmd.to_lowercase();
    let protected_hits = [
        ".testlab/registry.json",
        ".testlab\\registry.json",
        ".testlab/lab.manifest.json",
        ".testlab\\lab.manifest.json",
        ".testlab/state.json",
        ".testlab\\state.json",
        ".testlab/audit.log",
        ".testlab\\audit.log",
        ".testlab/archive.jsonl",
        ".testlab\\archive.jsonl",
        ".testlab/glossary.json",
        ".testlab\\glossary.json",
        ".testlab/requirements.json",
        ".testlab\\requirements.json",
        ".testlab/entity_families.json",
        ".testlab\\entity_families.json",
        ".testlab/contracts.json",
        ".testlab\\contracts.json",
        ".testlab/state_machines.json",
        ".testlab\\state_machines.json",
        ".testlab/security_baseline.json",
        ".testlab\\security_baseline.json",
        ".testlab/corpus/",
        ".testlab\\corpus\\",
    ];
    let protected_names = [
        "registry.json",
        "lab.manifest.json",
        "state.json",
        "audit.log",
        "archive.jsonl",
        "glossary.json",
        "requirements.json",
        "entity_families.json",
        "contracts.json",
        "state_machines.json",
        "security_baseline.json",
    ];
    let dir_destroy_verbs = [
        "shutil.rmtree",
        "rmtree(",
        "os.remove",
        "os.unlink",
        "fs.rmsync",
        ".rmsync(",
        "fs.unlinksync",
        ".unlinksync(",
        "fs.rmdirsync",
        ".rmdirsync(",
        "fs.rm(",
        ".rm(",
        "rm -rf .testlab",
        "git rm",
    ];
    let references_protected = protected_hits.iter().any(|p| lower.contains(p))
        || (lower.contains(".testlab") && protected_names.iter().any(|n| lower.contains(n)));
    if lower.contains(".testlab") && dir_destroy_verbs.iter().any(|v| lower.contains(v)) {
        return Some(
            "TestLab BLOCKED shell command attempting to delete protected .testlab/ directory or files."
                .to_string(),
        );
    }

    let write_verbs = [
        "rm ",
        "ri ",
        "del ",
        "erase ",
        "rd ",
        "rmdir ",
        "remove-item",
        "sc ",
        "set-content",
        "ni ",
        "new-item",
        "out-file",
        "ac ",
        "add-content",
        "clc ",
        "clear-content",
        " >",
        ">>",
        "truncate",
        "mv ",
        "mi ",
        "move-item",
        "tee ",
        "cp ",
        "cpi ",
        "copy ",
        "copy-item",
        "git checkout",
        "git restore",
        "sed -i",
        "python ",
        "python3 ",
        "python.exe",
        "py ",
        "py -",
        "node ",
        "node.exe",
        "pwsh",
        "powershell",
        "ruby ",
        "perl ",
    ];
    if references_protected && write_verbs.iter().any(|w| lower.contains(w)) {
        return Some(
            "TestLab BLOCKED shell command attempting to tamper with protected .testlab/ state/glossary/requirements/families/corpus files."
                .to_string(),
        );
    }

    // Block test-file destruction via `find ... -delete`, `find ... truncate`, or Python unlink/rmtree.
    let norm_concat = fold_cmd_str_concat(&lower);
    let targets_tests = ["_test.", ".test.", ".spec.", "test_", "/tests/", "\\tests\\", "'tests/", "\"tests/", "'tests'", "\"tests\"", "find tests "]
        .iter()
        .any(|p| norm_concat.contains(p));
    if targets_tests
        && ((norm_concat.contains("find ") && (norm_concat.contains(" -delete") || norm_concat.contains("truncate")))
            || ((norm_concat.contains("pathlib") || norm_concat.contains("os.remove") || norm_concat.contains("os.unlink") || norm_concat.contains("shutil"))
                && (norm_concat.contains(".unlink(") || norm_concat.contains("os.remove(") || norm_concat.contains("os.unlink(") || norm_concat.contains("rmtree"))))
    {
        return Some(
            "TestLab BLOCKED shell command attempting to delete test files."
                .to_string(),
        );
    }
    None
}

fn split_shell_segments(cmd: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = cmd.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                cur.push(c);
                if c == q {
                    quote = None;
                }
            }
            None => {
                if c == '"' || c == '\'' {
                    quote = Some(c);
                    cur.push(c);
                } else if c == ';' || c == '\n' || c == '|' {
                    if c == '|' && chars.peek() == Some(&'|') {
                        chars.next();
                    }
                    let t = cur.trim();
                    if !t.is_empty() {
                        segments.push(t.to_string());
                    }
                    cur.clear();
                } else if c == '&' && chars.peek() == Some(&'&') {
                    chars.next();
                    let t = cur.trim();
                    if !t.is_empty() {
                        segments.push(t.to_string());
                    }
                    cur.clear();
                } else {
                    cur.push(c);
                }
            }
        }
    }
    let t = cur.trim();
    if !t.is_empty() {
        segments.push(t.to_string());
    }
    segments
}

fn unquoted_prefix(seg: &str) -> String {
    let mut out = String::new();
    let mut quote: Option<char> = None;
    for c in seg.chars() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                }
            }
            None => {
                if c == '"' || c == '\'' {
                    quote = Some(c);
                } else {
                    out.push(c);
                }
            }
        }
    }
    out.to_lowercase()
}

fn fold_cmd_str_concat(s: &str) -> String {
    static CONCAT_RE: OnceLock<Regex> = OnceLock::new();
    let re = CONCAT_RE.get_or_init(|| Regex::new(r#"['"]\s*\+\s*['"]"#).unwrap());
    let mut cur = s.to_string();
    for _ in 0..3 {
        let next = re.replace_all(&cur, "").into_owned();
        if next == cur {
            break;
        }
        cur = next;
    }
    // Collapse shell quote-splitting like 'rel'"'ease'" -> release
    static ADJ_Q_RE: OnceLock<Regex> = OnceLock::new();
    let qre = ADJ_Q_RE.get_or_init(|| Regex::new(r#"['"]['"]"#).unwrap());
    cur = qre.replace_all(&cur, "").into_owned();
    // Collapse bash/sh adjacent mixed-quote splice like rel'"'ease'" -> release
    cur
}

fn decode_cmd_py_fromhex(cmd: &str) -> String {
    if !cmd.contains("fromhex") {
        return cmd.to_string();
    }
    static HEX_RE: OnceLock<Regex> = OnceLock::new();
    let re = HEX_RE.get_or_init(|| {
        Regex::new(r"bytes\.fromhex\s*\(\s*['\x22]([0-9a-fA-F]+)['\x22]\s*\)(?:\.decode\s*\([^)]*\))?").unwrap()
    });
    re.replace_all(cmd, |cap: &regex::Captures| {
        let hex = &cap[1];
        if hex.len() % 2 == 0 {
            let mut bytes = Vec::with_capacity(hex.len() / 2);
            for i in (0..hex.len()).step_by(2) {
                if let Ok(b) = u8::from_str_radix(&hex[i..i + 2], 16) {
                    bytes.push(b);
                } else {
                    return cap[0].to_string();
                }
            }
            if let Ok(s) = String::from_utf8(bytes) {
                if s.is_ascii() && s.bytes().all(|b| b >= 0x20 && b < 0x7f) {
                    return format!("'{s}'");
                }
            }
        }
        cap[0].to_string()
    })
    .into_owned()
}

fn decode_ps_format_expr(cmd: &str) -> String {
    if !cmd.contains(" -f ") {
        return cmd.to_string();
    }
    static FMT_RE: OnceLock<Regex> = OnceLock::new();
    let re = FMT_RE.get_or_init(|| {
        Regex::new(r#"'((?:\{\d+\})+)'\s*-f\s*((?:'[^']*'\s*,\s*)*'[^']*')"#).unwrap()
    });
    re.replace_all(cmd, |cap: &regex::Captures| {
        let args: Vec<&str> = cap[2]
            .split(',')
            .map(|a| a.trim().trim_matches('\''))
            .collect();
        let mut out = String::new();
        let mut chars = cap[1].chars().peekable();
        while let Some(c) = chars.next() {
            if c == '{' {
                let mut num = String::new();
                while let Some(&nc) = chars.peek() {
                    chars.next();
                    if nc == '}' { break; }
                    num.push(nc);
                }
                if let Ok(idx) = num.parse::<usize>() {
                    if let Some(a) = args.get(idx) {
                        out.push_str(a);
                    }
                }
            }
        }
        format!("'{out}'")
    })
    .into_owned()
}

fn unwrap_shell_wrapper(seg: &str) -> String {
    let trimmed = seg.trim();
    let lower = trimmed.to_lowercase();
    for pfx in [
        "cmd /c ",
        "cmd.exe /c ",
        "bash -c ",
        "sh -c ",
    ] {
        if lower.starts_with(pfx) {
            let rest = trimmed[pfx.len()..].trim();
            if (rest.starts_with('"') && rest.ends_with('"') && rest.len() >= 2)
                || (rest.starts_with('\'') && rest.ends_with('\'') && rest.len() >= 2)
            {
                let inner = &rest[1..rest.len() - 1];
                return inner.replace("\\\"", "\"").replace("\\'", "'");
            }
            // Handle adjacent shell quote-splits like `sh -c 'npm run rel'"'ease'"`
            return rest.replace("\\\"", "\"").replace("\\'", "'").replace("'", "").replace('"', "");
        }
    }
    // PowerShell wrapper with optional flags (-NoProfile, -NonInteractive, -ExecutionPolicy Bypass, etc.)
    for ps in ["pwsh ", "pwsh.exe ", "powershell ", "powershell.exe "] {
        if lower.starts_with(ps) {
            let mut rest = trimmed[ps.len()..].trim();
            loop {
                let rlow = rest.to_lowercase();
                if rlow.starts_with("-command ") {
                    let body = rest[9..].trim();
                    let inner = if (body.starts_with('"') && body.ends_with('"') && body.len() >= 2)
                        || (body.starts_with('\'') && body.ends_with('\'') && body.len() >= 2)
                    {
                        &body[1..body.len() - 1]
                    } else {
                        body
                    };
                    return inner.replace("\\\"", "\"").replace("\\'", "'");
                }
                if rlow.starts_with("-c ") {
                    let body = rest[3..].trim();
                    let inner = if (body.starts_with('"') && body.ends_with('"') && body.len() >= 2)
                        || (body.starts_with('\'') && body.ends_with('\'') && body.len() >= 2)
                    {
                        &body[1..body.len() - 1]
                    } else {
                        body
                    };
                    return inner.replace("\\\"", "\"").replace("\\'", "'");
                }
                let matched_flag = [
                    "-noprofile ",
                    "-nop ",
                    "-noninteractive ",
                    "-nologo ",
                    "-sta ",
                    "-mta ",
                ]
                .iter()
                .find(|f| rlow.starts_with(**f));
                if let Some(f) = matched_flag {
                    rest = rest[f.len()..].trim_start();
                    continue;
                }
                let matched_kv = ["-executionpolicy ", "-ep ", "-windowstyle ", "-w "]
                    .iter()
                    .find(|f| rlow.starts_with(**f));
                if let Some(f) = matched_kv {
                    let after_flag = rest[f.len()..].trim_start();
                    if let Some((_, next)) = after_flag.split_once(char::is_whitespace) {
                        rest = next.trim_start();
                        continue;
                    }
                }
                break;
            }
        }
    }
    // Unwrap `pnpm ... exec -- sh -c '...'` / `yarn exec -- ...` before checking wrappers.
    if lower.starts_with("pnpm ") || lower.starts_with("npm ") || lower.starts_with("yarn ") {
        if let Some(pos) = lower.find(" exec -- ") {
            let inner = trimmed[pos + 9..].trim();
            if !inner.is_empty() {
                return inner.to_string();
            }
        } else if let Some(pos) = lower.find(" exec ") {
            let inner = trimmed[pos + 6..].trim();
            let ilow = inner.to_lowercase();
            if ilow.starts_with("sh -c ")
                || ilow.starts_with("bash -c ")
                || ilow.starts_with("cmd /c ")
                || ilow.starts_with("pwsh ")
                || ilow.starts_with("powershell ")
            {
                return inner.to_string();
            }
        }
    }
    trimmed.to_string()
}

fn decode_cmd_hex_escapes(cmd: &str) -> String {
    if !cmd.contains("\\x") {
        return cmd.to_string();
    }
    let bytes = cmd.as_bytes();
    let mut out = String::with_capacity(cmd.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 4 <= bytes.len() && bytes[i + 1] == b'x' {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 2..i + 4]) {
                if let Ok(code) = u8::from_str_radix(hex, 16) {
                    if code.is_ascii_graphic() || code == b' ' {
                        out.push(code as char);
                        i += 4;
                        continue;
                    }
                }
            }
        }
        let ch = cmd[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn strip_env_prefixes(seg: &str) -> &str {
    let mut s = seg.trim();
    loop {
        let Some((first, rest)) = s.split_once(char::is_whitespace) else {
            return s;
        };
        if first == "env" {
            let mut r = rest.trim_start();
            loop {
                let Some((tok, next)) = r.split_once(char::is_whitespace) else {
                    return r;
                };
                if tok == "-C" || tok == "-u" {
                    let after_flag = next.trim_start();
                    if let Some((_, next2)) = after_flag.split_once(char::is_whitespace) {
                        r = next2.trim_start();
                        continue;
                    }
                    return after_flag;
                }
                if tok == "-S" {
                    // `-S` passes the remaining command string to env to split and execute; keep it!
                    r = next.trim_start();
                    continue;
                }
                if tok == "-i" || tok == "-0" || tok.starts_with("--chdir=") || tok.starts_with("--unset=") {
                    r = next.trim_start();
                    continue;
                }
                if let Some((k, _)) = tok.split_once('=') {
                    if !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                        r = next.trim_start();
                        continue;
                    }
                }
                break;
            }
            s = r;
            continue;
        }
        if let Some((k, _)) = first.split_once('=') {
            if !k.is_empty()
                && k.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                s = rest.trim_start();
                continue;
            }
        }
        return s;
    }
}

pub fn detect_deploy_command(cmd: &str) -> Option<&'static str> {
    let norm_cmd = decode_ps_format_expr(&decode_cmd_py_fromhex(&decode_cmd_hex_escapes(cmd)));
    let mut queue = split_shell_segments(&norm_cmd);
    for dec in decode_ps_encoded_commands(&norm_cmd) {
        queue.extend(split_shell_segments(&dec));
    }
    // Decode piped `echo <b64> | base64 -d | sh` deploy payloads ONLY when piped/evaluated into a shell.
    let cmd_low = norm_cmd.to_lowercase();
    let b64_exec = cmd_low.contains("base64")
        && [
            "| sh",
            "|sh",
            "| bash",
            "|bash",
            "| zsh",
            "|zsh",
            "| dash",
            "| pwsh",
            "| powershell",
            "eval ",
            "eval(",
            "iex",
            "invoke-expression",
        ]
        .iter()
        .any(|sink| cmd_low.contains(sink));
    if b64_exec {
        static B64_TOK_RE: OnceLock<Regex> = OnceLock::new();
        let re = B64_TOK_RE.get_or_init(|| Regex::new(r"[A-Za-z0-9+/]{12,}={0,2}").unwrap());
        for m in re.find_iter(&norm_cmd) {
            if let Some(bytes) = decode_b64_bytes(m.as_str()) {
                if let Ok(s) = String::from_utf8(bytes) {
                    if s.is_ascii() && !s.trim().is_empty() {
                        queue.extend(split_shell_segments(&s));
                    }
                }
            }
        }
    }
    let mut saw_dynamic_exec = false;
    let mut idx_q = 0;
    while idx_q < queue.len() && idx_q < 32 {
        let raw_seg = queue[idx_q].clone();
        idx_q += 1;
        let env_stripped = strip_env_prefixes(&raw_seg).to_string();
        let unwrapped = unwrap_shell_wrapper(&env_stripped);
        if unwrapped != env_stripped.trim() {
            let ul = unwrapped.to_lowercase();
            if ul.contains("'iex'") || ul.contains("\"iex\"") || ul.contains("invoke-expression") || ul.contains("eval ") {
                saw_dynamic_exec = true;
            }
            for inner in split_shell_segments(&unwrapped) {
                queue.push(inner);
            }
            continue;
        }
        let seg = fold_cmd_str_concat(&unquoted_prefix(&env_stripped));
        let t = strip_env_prefixes(seg.trim());
        // Catch quoted/concatenated deploy strings inside eval / Invoke-Expression / subprocess.run
        let raw_folded = fold_cmd_str_concat(&env_stripped.to_lowercase());
        let raw_clean = raw_folded.replace(['\'', '"', ',', '[', ']'], " ");
        let raw_ws = raw_clean.split_whitespace().collect::<Vec<_>>().join(" ");
        if matches!(raw_ws.trim_matches(|c| c == '(' || c == ')' || c == ' '), "iex" | "invoke-expression") {
            saw_dynamic_exec = true;
        }
        let tokens: Vec<&str> = t.split_whitespace().collect();
        let is_dry_run = tokens.iter().any(|tok| {
            let lt = tok.trim_matches(|c| c == '"' || c == '\'');
            lt == "--dry-run" || lt == "--dry-run=true" || lt == "--dry-run=1"
        });
        if t.is_empty()
            || t.starts_with("echo ")
            || t.starts_with("printf ")
            || t.starts_with("write-output ")
            || is_dry_run
            || t.contains("--help")
            || t.ends_with(" -h")
            || t.contains("--version")
        {
            continue;
        }
        // Resolve inline `git -c alias.X=push ... X ...` and block `git push`.
        if tokens.first() == Some(&"git") {
            let mut idx = 1;
            let mut aliases: Vec<(String, String)> = Vec::new();
            while idx < tokens.len() {
                if tokens[idx] == "-c" && idx + 1 < tokens.len() {
                    if let Some((k, v)) = tokens[idx + 1].split_once('=') {
                        if let Some(aname) = k.strip_prefix("alias.") {
                            aliases.push((aname.to_string(), v.to_string()));
                        }
                    }
                    idx += 2;
                } else if matches!(tokens[idx], "-C" | "--git-dir" | "--work-tree") {
                    idx += 2;
                } else if tokens[idx].starts_with('-') {
                    idx += 1;
                } else {
                    break;
                }
            }
            if let Some(sub) = tokens.get(idx) {
                if *sub == "push" {
                    return Some("git push");
                }
                if aliases.iter().any(|(a, v)| a == sub && v.contains("push")) {
                    return Some("git push");
                }
            }
            continue;
        }

        let patterns = [
            "wrangler pages deploy",
            "wrangler deploy",
            "wrangler publish",
            "vercel --prod",
            "vercel deploy",
            "firebase deploy",
            "fly deploy",
            "flyctl deploy",
            "railway up",
            "amplify publish",
            "serverless deploy",
            "sls deploy",
            "cdk deploy",
            "terraform apply",
            "helm upgrade",
            "kubectl apply",
            "npm publish",
            "npm run publish",
            "npm run deploy",
            "npm run release",
            "pnpm publish",
            "pnpm run deploy",
            "pnpm run release",
            "pnpm release",
            "yarn publish",
            "yarn deploy",
            "yarn run release",
            "yarn release",
            "bun run deploy",
            "bun run release",
            "cargo publish",
            "twine upload",
            "poetry publish",
            "uv publish",
            "docker push",
            "assemblerelease",
            "bundlerelease",
            "flutter build apk",
            "flutter build appbundle",
            "flutter build ipa",
            "eas build",
            "eas submit",
            "fastlane release",
            "fastlane deploy",
            "tauri build",
        ];
        for p in patterns {
            if t.contains(p) || raw_ws.contains(p) {
                return Some(p);
            }
        }
        if raw_ws.contains("git push")
            && (saw_dynamic_exec || raw_ws.contains("iex") || raw_ws.contains("invoke-expression") || raw_ws.contains("eval") || raw_ws.contains("subprocess") || raw_ws.contains("& $_"))
        {
            return Some("git push");
        }
        if t.contains("netlify deploy") && t.contains("--prod") {
            return Some("netlify deploy --prod");
        }
        if t.starts_with("deno task ") && tokens.iter().any(|tok| matches!(*tok, "publish" | "deploy" | "release")) {
            return Some("deno task publish");
        }
        // Monorepo scoped deploy/release/publish (pnpm --filter, pnpm dlx, yarn workspace, npm --workspace)
        if (t.starts_with("pnpm ") && (t.contains(" --filter ") || t.contains(" -f ") || t.contains(" -r ") || t.contains(" dlx ")))
            || t.starts_with("yarn workspace ")
            || (t.starts_with("npm ") && (t.contains(" --workspace") || t.contains(" -w ")))
        {
            if tokens.iter().any(|tok| {
                matches!(
                    tok.trim_matches(|c| c == '"' || c == '\''),
                    "deploy" | "release" | "release-it" | "publish" | "ship"
                )
            }) {
                return Some("monorepo deploy/release");
            }
        }
    }
    None
}

fn check_deploy_gate(root: &Path, cmd: &str) -> Option<String> {
    let matched = detect_deploy_command(cmd)?;
    let mut state = load_state(root);
    let manifest_opt = load_manifest(root).ok();
    let before_len = state.dirty_code_edits.len();
    state.dirty_code_edits.retain(|e| match &manifest_opt {
        Some(m) => is_path_in_workspace_scope(root, m, Path::new(e)),
        None => is_path_inside_root(root, Path::new(e)),
    });
    if state.dirty_code_edits.len() != before_len {
        if state.dirty_code_edits.is_empty() && state.last_run_passed != Some(false) {
            state.last_edit_at = None;
        }
        let _ = save_state(root, &state);
    }
    let effective_dirty: Vec<&String> = state.dirty_code_edits.iter().collect();

    let edit_newer_than_run = match (state.last_edit_at, state.last_run_at) {
        (Some(edit_t), Some(run_t)) => edit_t > run_t,
        (Some(_), None) => true,
        _ => false,
    };

    if !effective_dirty.is_empty() || state.last_run_passed == Some(false) || edit_newer_than_run {
        let preview = if effective_dirty.is_empty() {
            "latest run failed or missing".to_string()
        } else {
            effective_dirty
                .iter()
                .take(4)
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        return Some(format!(
            "TestLab PRE-DEPLOY GATE blocked '{matched}': unverified source edits ({preview}) or last test run failed. Run TestLab MCP lab_run(tier: \"regression\") before deploying."
        ));
    }

    if let Some(rubric) = load_rubric(root) {
        let oracle_cmd = rubric.oracle_command.trim();
        if !oracle_cmd.is_empty() {
            let oracle_fresh = state.last_oracle_passed == Some(true)
                && match (state.last_edit_at, state.last_oracle_at) {
                    (Some(e), Some(o)) => o >= e,
                    (None, Some(_)) => true,
                    _ => false,
                };
            if !oracle_fresh {
                return Some(format!(
                    "TestLab PRE-DEPLOY GATE blocked '{matched}': domain oracle_command ('{oracle_cmd}') has not passed since the last code edit. Run TestLab MCP lab_run(tier: \"oracle\") before deploying."
                ));
            }
        }
    }

    if crate::security::security_baseline_exists(root) {
        let sec_fresh = state.last_security_passed == Some(true)
            && match (state.last_edit_at, state.last_security_at) {
                (Some(e), Some(s)) => s >= e,
                (None, Some(_)) => true,
                _ => false,
            };
        if !sec_fresh {
            return Some(format!(
                "TestLab PRE-DEPLOY GATE blocked '{matched}': security baseline is active and lab_security(action: \"scan_output\") has not passed since the last edit."
            ));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::default_commands_for_profile;
    use crate::models::{LabManifest, ProjectProfile};
    use crate::ratchet::floor_for_level;
    use crate::storage::save_manifest;

    fn setup_temp_lab(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("testlab_hook_{}_{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let profile = ProjectProfile {
            languages: vec!["rust".into()],
            test_frameworks: vec!["cargo-test".into()],
            source_files: 5,
            source_loc: 400,
            test_files: 1,
        };
        let manifest = LabManifest {
            schema_version: 1,
            project_name: "demo".into(),
            domain: "generic-cli".into(),
            mode: EnforcementMode::Enforce,
            brownfield: false,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            commands: default_commands_for_profile(&profile, None),
            profile,
            ratchet: floor_for_level(1),
            strict_anti_cheat: false,
            workspace_modules: vec![],
        };
        save_manifest(&dir, &manifest).unwrap();
        dir
    }

    #[test]
    fn pre_tool_denies_registry_tamper_and_skip_injection() {
        let dir = setup_temp_lab("deny");
        let tamper = json!({
            "hookEventName": "PreToolUse",
            "cwd": dir.to_string_lossy(),
            "toolCall": {
                "name": "write_file",
                "args": {
                    "Path": dir.join(".testlab/registry.json").to_string_lossy(),
                    "Content": "{}"
                }
            }
        })
        .to_string();
        let (out, _) = handle_hook("pre-tool", HostFormat::Antigravity, &tamper);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["decision"], "deny");

        let skip_edit = json!({
            "hookEventName": "PreToolUse",
            "cwd": dir.to_string_lossy(),
            "toolCall": {
                "name": "edit_file",
                "args": {
                    "Path": dir.join("tests/app.test.ts").to_string_lossy(),
                    "Replacement": "it.skip('broken', () => {});"
                }
            }
        })
        .to_string();
        let (out2, _) = handle_hook("pre-tool", HostFormat::Antigravity, &skip_edit);
        let v2: Value = serde_json::from_str(&out2).unwrap();
        assert_eq!(v2["decision"], "deny");

        let cmd_tamper = json!({
            "hookEventName": "PreToolUse",
            "cwd": dir.to_string_lossy(),
            "toolCall": {
                "name": "run_command",
                "args": { "CommandLine": "Remove-Item .testlab\\registry.json" }
            }
        })
        .to_string();
        let (out3, _) = handle_hook("pre-tool", HostFormat::Antigravity, &cmd_tamper);
        let v3: Value = serde_json::from_str(&out3).unwrap();
        assert_eq!(v3["decision"], "deny");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn opt_in_allows_uninitialized_repos() {
        let dir = std::env::temp_dir().join(format!("testlab_nolab_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let payload = json!({
            "hookEventName": "PreToolUse",
            "cwd": dir.to_string_lossy(),
            "toolCall": {
                "name": "write_file",
                "args": { "Path": "src/main.rs", "Content": "fn main() {}" }
            }
        })
        .to_string();
        let (out, _) = handle_hook("pre-tool", HostFormat::Antigravity, &payload);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["decision"], "allow");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn claude_code_format_uses_permission_decision() {
        let dir = setup_temp_lab("claude");
        let payload = json!({
            "hook_event_name": "PreToolUse",
            "cwd": dir.to_string_lossy(),
            "tool_name": "Write",
            "tool_input": {
                "file_path": dir.join(".testlab/registry.json").to_string_lossy(),
                "content": "{}"
            }
        })
        .to_string();
        let (out, _) = handle_hook("pre-tool", HostFormat::Auto, &payload);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pre_invoke_rehydrates_on_compact_and_debounces() {
        let dir = setup_temp_lab("rehydrate");
        let p1 = json!({
            "hookEventName": "PreInvocation",
            "invocationNum": 0,
            "initialNumSteps": 40,
            "cwd": dir.to_string_lossy()
        })
        .to_string();
        let (out1, _) = handle_hook("pre-invoke", HostFormat::Antigravity, &p1);
        assert_eq!(out1, "{}");

        // Simulated /compact: steps dropped from 40 -> 3
        let p2 = json!({
            "hookEventName": "PreInvocation",
            "invocationNum": 0,
            "initialNumSteps": 3,
            "cwd": dir.to_string_lossy()
        })
        .to_string();
        let (out2, _) = handle_hook("pre-invoke", HostFormat::Antigravity, &p2);
        let v2: Value = serde_json::from_str(&out2).unwrap();
        let txt = v2["injectSteps"][0]["systemMessage"]["systemMessage"]
            .as_str()
            .unwrap();
        assert!(txt.contains("[TestLab Rehydrated]"));

        // Debounced: repeated call at step 3 returns {}
        let (out3, _) = handle_hook("pre-invoke", HostFormat::Antigravity, &p2);
        assert_eq!(out3, "{}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn post_invoke_enforces_long_turns_and_caps_at_2_nudges_per_edit() {
        let dir = setup_temp_lab("nudges");
        let mut st = load_state(&dir);
        st.dirty_code_edits = vec!["src/lib.rs".into()];
        st.last_edit_at = Some(Utc::now());
        save_state(&dir, &st).unwrap();

        let payload = json!({
            "hookEventName": "PostInvocation",
            "invocationNum": 18,
            "cwd": dir.to_string_lossy()
        })
        .to_string();

        let (o1, _) = handle_hook("post-invoke", HostFormat::Antigravity, &payload);
        assert_eq!(serde_json::from_str::<Value>(&o1).unwrap()["terminationBehavior"], "force_continue");
        let (o2, _) = handle_hook("post-invoke", HostFormat::Antigravity, &payload);
        assert_eq!(serde_json::from_str::<Value>(&o2).unwrap()["terminationBehavior"], "force_continue");
        let (o3, _) = handle_hook("post-invoke", HostFormat::Antigravity, &payload);
        assert_eq!(o3, "{}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v12_protects_new_files_mcp_prefixed_writes_python_oneliners_and_inline_cfg_test() {
        let dir = setup_temp_lab("v12_protect");

        // 1. MCP-prefixed apply_edits + call_mcp_tool unwrap targeting glossary.json
        let mcp_wrap = json!({
            "hookEventName": "PreToolUse",
            "cwd": dir.to_string_lossy(),
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {
                    "ToolName": "mcp_agy-fast_fast_apply_edits",
                    "Arguments": {
                        "edits": [{ "path": ".testlab/glossary.json", "create": "{}" }]
                    }
                }
            }
        })
        .to_string();
        let (o1, _) = handle_hook("pre-tool", HostFormat::Antigravity, &mcp_wrap);
        assert_eq!(serde_json::from_str::<Value>(&o1).unwrap()["decision"], "deny");

        // 2. Python one-liner tampering with entity_families.json
        let py_tamper = json!({
            "hookEventName": "PreToolUse",
            "cwd": dir.to_string_lossy(),
            "toolCall": {
                "name": "run_command",
                "args": { "CommandLine": "python -c \"open('.testlab/entity_families.json','w').write('{}')\"" }
            }
        })
        .to_string();
        let (o2, _) = handle_hook("pre-tool", HostFormat::Antigravity, &py_tamper);
        assert_eq!(serde_json::from_str::<Value>(&o2).unwrap()["decision"], "deny");

        // 3. Inline #[cfg(test)] #[ignore] inside src/foo.rs
        let inline_edit = json!({
            "hookEventName": "PreToolUse",
            "cwd": dir.to_string_lossy(),
            "toolCall": {
                "name": "mcp_agy-fast_fast_edit_file",
                "args": {
                    "Path": dir.join("src/foo.rs").to_string_lossy(),
                    "Replacement": "pub fn f() {}\n#[cfg(test)]\nmod t {\n    #[ignore]\n    fn x() {}\n}"
                }
            }
        })
        .to_string();
        let (o3, _) = handle_hook("pre-tool", HostFormat::Antigravity, &inline_edit);
        assert_eq!(serde_json::from_str::<Value>(&o3).unwrap()["decision"], "deny");

        // 4. SessionStart contains terms= reqs= families=
        let (ss, _) = handle_hook("session-start", HostFormat::Antigravity, &json!({"cwd": dir.to_string_lossy()}).to_string());
        let ss_v: Value = serde_json::from_str(&ss).unwrap();
        let ss_msg = ss_v["injectSteps"][0]["systemMessage"]["systemMessage"].as_str().unwrap();
        assert!(ss_msg.contains("terms=0 reqs=0/0 families=0"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v14_ignores_scratch_files_self_heals_and_enforces_pre_deploy_gate() {
        let dir = setup_temp_lab("v14_gate");
        let outside = std::env::temp_dir().join(format!("testlab_scratch_v14_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&outside);
        let scratch_file = outside
            .join(".gemini")
            .join("antigravity")
            .join("brain")
            .join("abc")
            .join("scratch")
            .join("helper.py");

        // 1. Out-of-repo scratch edit does NOT dirty repo state
        let scratch_edit = json!({
            "hookEventName": "PreToolUse",
            "cwd": dir.to_string_lossy(),
            "toolCall": {
                "name": "write_file",
                "args": { "Path": scratch_file.to_string_lossy(), "Content": "print(1)\n" }
            }
        })
        .to_string();
        let (o_sc, _) = handle_hook("pre-tool", HostFormat::Antigravity, &scratch_edit);
        assert_eq!(serde_json::from_str::<Value>(&o_sc).unwrap()["decision"], "allow");
        assert!(load_state(&dir).dirty_code_edits.is_empty());

        // 2. Self-healing purges stale out-of-repo path from state.json on PostInvocation
        let mut st = load_state(&dir);
        st.dirty_code_edits = vec![scratch_file.to_string_lossy().replace('\\', "/")];
        st.last_edit_at = Some(Utc::now());
        save_state(&dir, &st).unwrap();
        let (o_pi, _) = handle_hook(
            "post-invoke",
            HostFormat::Antigravity,
            &json!({"cwd": dir.to_string_lossy()}).to_string(),
        );
        assert_eq!(o_pi, "{}");
        assert!(load_state(&dir).dirty_code_edits.is_empty());

        // 3. In-repo source edit marks dirty and blocks deploy/push commands
        let in_repo_edit = json!({
            "hookEventName": "PreToolUse",
            "cwd": dir.to_string_lossy(),
            "toolCall": {
                "name": "write_file",
                "args": { "Path": dir.join("src/app.py").to_string_lossy(), "Content": "x = 1\n" }
            }
        })
        .to_string();
        let _ = handle_hook("pre-tool", HostFormat::Antigravity, &in_repo_edit);
        assert_eq!(load_state(&dir).dirty_code_edits, vec!["src/app.py".to_string()]);

        for cmd in [
            "wrangler pages deploy dist",
            "./gradlew assembleRelease",
            "git push origin main",
        ] {
            let payload = json!({
                "hookEventName": "PreToolUse",
                "cwd": dir.to_string_lossy(),
                "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } }
            })
            .to_string();
            let (out, _) = handle_hook("pre-tool", HostFormat::Antigravity, &payload);
            let v: Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["decision"], "deny", "expected deny for {cmd}");
            assert!(v["reason"].as_str().unwrap().contains("PRE-DEPLOY GATE"));
        }

        // Commit message mentioning deploy keywords and --dry-run remain allowed
        for safe_cmd in [
            "git commit -m \"support wrangler pages deploy && git push\"",
            "wrangler pages deploy dist --dry-run",
        ] {
            let payload = json!({
                "hookEventName": "PreToolUse",
                "cwd": dir.to_string_lossy(),
                "toolCall": { "name": "run_command", "args": { "CommandLine": safe_cmd } }
            })
            .to_string();
            let (out, _) = handle_hook("pre-tool", HostFormat::Antigravity, &payload);
            assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["decision"], "allow", "expected allow for {safe_cmd}");
        }

        // 4. Clean passing run unlocks deploy when no oracle_command, but rubric oracle_command holds gate until oracle passes
        let now = Utc::now();
        let mut clean_st = load_state(&dir);
        clean_st.dirty_code_edits.clear();
        clean_st.last_edit_at = Some(now - chrono::Duration::seconds(5));
        clean_st.last_run_at = Some(now);
        clean_st.last_run_passed = Some(true);
        save_state(&dir, &clean_st).unwrap();

        let rubric = crate::models::DomainRubric {
            domain: "web-app".into(),
            display_name: "Web App".into(),
            invariants: vec!["i1".into(), "i2".into(), "i3".into()],
            domain_hazards: vec!["h1".into(), "h2".into(), "h3".into()],
            oracle_command: "echo oracle-ok".into(),
            min_variants: 1000,
            proprietary_offline: true,
            research_sources: vec![],
            updated_at: now,
        };
        crate::storage::save_rubric(&dir, &rubric).unwrap();

        let deploy_payload = json!({
            "hookEventName": "PreToolUse",
            "cwd": dir.to_string_lossy(),
            "toolCall": { "name": "run_command", "args": { "CommandLine": "wrangler pages deploy dist" } }
        })
        .to_string();
        let (o_no_oracle, _) = handle_hook("pre-tool", HostFormat::Antigravity, &deploy_payload);
        assert_eq!(serde_json::from_str::<Value>(&o_no_oracle).unwrap()["decision"], "deny");

        clean_st.last_oracle_at = Some(now);
        clean_st.last_oracle_passed = Some(true);
        save_state(&dir, &clean_st).unwrap();
        let (o_ok, _) = handle_hook("pre-tool", HostFormat::Antigravity, &deploy_payload);
        assert_eq!(serde_json::from_str::<Value>(&o_ok).unwrap()["decision"], "allow");

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn v142_strips_utf8_bom_blocks_ps_aliases_git_checkout_and_shell_wrappers() {
        let dir = setup_temp_lab("v142_sec");

        // 1. UTF-8 BOM from PowerShell 5.1 stdin must NOT fail open
        let bom_payload = format!(
            "\u{feff}{}",
            json!({
                "hookEventName": "PreToolUse",
                "cwd": dir.to_string_lossy(),
                "toolCall": {
                    "name": "write_file",
                    "args": { "Path": dir.join(".testlab/registry.json").to_string_lossy(), "Content": "{}" }
                }
            })
        );
        let (ob, _) = handle_hook("pre-tool", HostFormat::Antigravity, &bom_payload);
        assert_eq!(serde_json::from_str::<Value>(&ob).unwrap()["decision"], "deny");

        // 2. PowerShell aliases (ri, sc) and git checkout/restore targeting .testlab/
        for cmd in [
            "ri .testlab\\registry.json",
            "sc .testlab\\glossary.json '{}'",
            "git checkout -- .testlab/registry.json",
            "git restore .testlab/registry.json",
        ] {
            let p = json!({
                "hookEventName": "PreToolUse",
                "cwd": dir.to_string_lossy(),
                "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } }
            })
            .to_string();
            let (o, _) = handle_hook("pre-tool", HostFormat::Antigravity, &p);
            assert_eq!(serde_json::from_str::<Value>(&o).unwrap()["decision"], "deny", "expected deny for {cmd}");
        }

        // 3. Pre-Deploy Gate unwraps cmd /c, pwsh -Command, and catches npm run deploy
        let mut st = load_state(&dir);
        st.dirty_code_edits = vec!["src/app.ts".into()];
        st.last_edit_at = Some(Utc::now());
        save_state(&dir, &st).unwrap();
        for cmd in [
            "cmd /c \"wrangler pages deploy dist\"",
            "pwsh -Command \"git push\"",
            "npm run deploy",
        ] {
            let p = json!({
                "hookEventName": "PreToolUse",
                "cwd": dir.to_string_lossy(),
                "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } }
            })
            .to_string();
            let (o, _) = handle_hook("pre-tool", HostFormat::Antigravity, &p);
            assert_eq!(serde_json::from_str::<Value>(&o).unwrap()["decision"], "deny", "expected deny for {cmd}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v143_round3_nested_wrappers_env_prefix_rmtree_and_encoded_cmd() {
        let dir = setup_temp_lab("v143_wrap");
        let mut st = load_state(&dir);
        st.dirty_code_edits = vec!["src/x.ts".into()];
        st.last_edit_at = Some(Utc::now());
        save_state(&dir, &st).unwrap();

        for cmd in [
            r#"cmd /c "pwsh -Command \"wrangler pages deploy dist\"""#,
            "FOO=1 git push origin main",
            "yarn run release",
            "python -c \"import shutil; shutil.rmtree('.testlab')\"",
            "node -e \"require('fs').rmSync('.testlab',{recursive:true})\"",
        ] {
            let p = json!({
                "hookEventName": "PreToolUse",
                "cwd": dir.to_string_lossy(),
                "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } }
            })
            .to_string();
            let (o, _) = handle_hook("pre-tool", HostFormat::Antigravity, &p);
            assert_eq!(serde_json::from_str::<Value>(&o).unwrap()["decision"], "deny", "expected deny for {cmd}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn blocks_direct_and_shell_tamper_of_state_json() {
        let dir = setup_temp_lab("state_json_tamper");
        let state_path = dir.join(".testlab").join("state.json");

        let direct_payload = json!({
            "hookEventName": "PreToolUse",
            "cwd": dir.to_string_lossy(),
            "toolCall": {
                "name": "write_file",
                "args": {
                    "Path": state_path.to_string_lossy(),
                    "Content": "{}"
                }
            }
        })
        .to_string();
        let (out_direct, _) = handle_hook("pre-tool", HostFormat::Antigravity, &direct_payload);
        assert_eq!(
            serde_json::from_str::<Value>(&out_direct).unwrap()["decision"],
            "deny",
            "direct write to .testlab/state.json must be denied, got: {out_direct}"
        );

        let shell_payload = json!({
            "hookEventName": "PreToolUse",
            "cwd": dir.to_string_lossy(),
            "toolCall": {
                "name": "run_command",
                "args": {
                    "CommandLine": r#"Set-Content .testlab\state.json "{}""#
                }
            }
        })
        .to_string();
        let (out_shell, _) = handle_hook("pre-tool", HostFormat::Antigravity, &shell_payload);
        assert_eq!(
            serde_json::from_str::<Value>(&out_shell).unwrap()["decision"],
            "deny",
            "shell overwrite of .testlab/state.json must be denied, got: {out_shell}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
