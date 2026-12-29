use crate::adapters::load_adapter;
use crate::families::verify_entity_families;
use crate::models::{CaseStatus, LabManifest, RequirementStatus, RunFailure, RunSummary, RunTier, TestCaseRecord, TestKind};
use crate::ratchet::{check_run_ratchet, escalate_ratchet};
use crate::scanner::{
    analyze_mock_coverage, detect_project_profile, find_unlocked_test_files, infer_scope,
    scan_optimization_hotspots, scan_test_file_with_profile,
};
use crate::storage::{
    append_audit, compute_module_hash, load_corpus_entries, load_entity_families, load_manifest,
    load_registry, load_requirements, load_rubric, load_state, save_manifest, save_registry,
    save_requirements, save_state, write_last_run_log,
};
use crate::stress::{run_builtin_stress, run_shell};
use anyhow::{bail, Result};
use chrono::Utc;
use regex::Regex;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;
use std::time::Instant;

pub fn split_command_args(cmd: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = cmd.chars().peekable();

    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if q == '"' && c == '\\' {
                    if let Some(&next) = chars.peek() {
                        if next == '"' || next == '\\' {
                            cur.push(chars.next().unwrap());
                        } else {
                            cur.push(c);
                        }
                    } else {
                        cur.push(c);
                    }
                } else {
                    cur.push(c);
                }
            }
            None => {
                if c == '"' || c == '\'' {
                    quote = Some(c);
                    in_token = true;
                } else if c.is_whitespace() {
                    if in_token {
                        args.push(std::mem::take(&mut cur));
                        in_token = false;
                    }
                } else {
                    cur.push(c);
                    in_token = true;
                }
            }
        }
    }
    if in_token || !cur.is_empty() {
        args.push(cur);
    }
    args
}

pub fn run_command_capture(
    cwd: &Path,
    cmd: &str,
    extra_env: &[(&str, String)],
) -> Result<std::process::Output> {
    let has_shell_meta = ["&&", "||", "|", ">", "<", ";", "\n", "%", "$"]
        .iter()
        .any(|op| cmd.contains(op));
    let args = split_command_args(cmd);
    let is_win_builtin = cfg!(windows)
        && args
            .first()
            .map(|p| {
                matches!(
                    p.to_ascii_lowercase().as_str(),
                    "echo" | "dir" | "type" | "set" | "copy" | "del" | "cd" | "call" | "if" | "for"
                )
            })
            .unwrap_or(false);

    if has_shell_meta || args.is_empty() || is_win_builtin {
        return run_shell(cwd, cmd, extra_env);
    }

    let mut c = Command::new(&args[0]);
    c.args(&args[1..]).current_dir(cwd);
    for (k, v) in extra_env {
        c.env(k, v);
    }
    match c.output() {
        Ok(out) => Ok(out),
        Err(e) if cfg!(windows) && e.kind() == std::io::ErrorKind::NotFound => {
            // Fall back to cmd /C for .cmd/.bat shims on Windows (e.g. npx, npm, flutter, gradlew)
            run_shell(cwd, cmd, extra_env)
        }
        Err(e) => Err(e.into()),
    }
}

pub fn execute_run(
    project_root: &Path,
    tier: RunTier,
    module_filter: Option<&str>,
    variants_override: Option<u64>,
) -> Result<RunSummary> {
    let mut manifest = load_manifest(project_root)?;
    let registry = load_registry(project_root)?;
    let mut state = load_state(project_root);
    let corpus_replayed = load_corpus_entries(project_root, None).len();

    let tier_key = format!("{tier:?}").to_lowercase();

    // BLAKE3 module cache skip in fast mode when module hash + tests + manifest haven't changed and last run passed.
    if tier == RunTier::Fast && state.dirty_code_edits.is_empty() && state.last_run_passed == Some(true) {
        if let Some(scope) = module_filter {
            let cache_key = format!("{tier_key}:{scope}");
            let new_hash = compute_cache_hash(project_root, scope);
            if let Some(prev) = state.module_hashes.get(&cache_key) {
                if prev == &new_hash {
                    return Ok(RunSummary {
                        status: "PASS".into(),
                        tier,
                        passed: manifest.ratchet.peak_passed,
                        failed: 0,
                        skipped: 0,
                        variants_executed: state.last_variants_executed,
                        corpus_replayed,
                        cache_hits: 1,
                        duration_ms: 1,
                        ratchet: "CACHE_HIT".into(),
                        failures: vec![],
                        log_path: ".testlab/last_run.log".into(),
                        optimization_hints: vec![],
                        unlocked_test_files: vec![],
                    });
                }
            }
        }
    }

    let start = Instant::now();
    // Oracle tier: runs domain_rubric.json's oracle_command (live latency / real API / server check)
    // and records last_oracle_at / last_oracle_passed for the Pre-Deploy Gate.
    if tier == RunTier::Oracle {
        let oracle_cmd = load_rubric(project_root)
            .map(|r| r.oracle_command.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "NO_ORACLE_COMMAND: Configure oracle_command via lab_save_domain_rubric before running tier='oracle'."
                )
            })?;
        let out = run_command_capture(
            project_root,
            &oracle_cmd,
            &[("TESTLAB_TIER", "oracle".to_string())],
        )?;
        let duration_ms = start.elapsed().as_millis() as u64;
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let log_path = write_last_run_log(project_root, &combined)?;
        let ok = out.status.success();
        let mut fresh_state = load_state(project_root);
        fresh_state.last_oracle_at = Some(Utc::now());
        fresh_state.last_oracle_passed = Some(ok);
        save_state(project_root, &fresh_state)?;
        let _ = append_audit(
            project_root,
            if ok { "ORACLE_PASS" } else { "ORACLE_FAIL" },
            None,
            &format!("cmd={oracle_cmd} duration_ms={duration_ms}"),
            "runner",
        );
        return Ok(RunSummary {
            status: if ok { "PASS".into() } else { "FAIL".into() },
            tier,
            passed: if ok { 1 } else { 0 },
            failed: if ok { 0 } else { 1 },
            skipped: 0,
            variants_executed: variants_override.unwrap_or(1),
            corpus_replayed,
            cache_hits: 0,
            duration_ms,
            ratchet: if ok { "ORACLE_OK".into() } else { "ORACLE_FAIL".into() },
            failures: if ok {
                vec![]
            } else {
                vec![RunFailure {
                    test_name: "oracle_command".into(),
                    location: None,
                    message: tail_lines(&combined, 12),
                }]
            },
            log_path: crate::storage::normalize_rel_path(project_root, &log_path),
            optimization_hints: vec![],
            unlocked_test_files: vec![],
        });
    }
    // Formal Verification / Design-by-Contract tier: runs manifest.commands.formal if configured,
    // or verifies all registered contracts in .testlab/contracts.json with bounded-exhaustive proving.
    if tier == RunTier::Formal {
        if let Some(formal_cmd) = manifest.commands.formal.clone() {
            if formal_cmd.trim() != "builtin" && !formal_cmd.trim().is_empty() {
                let out = run_command_capture(
                    project_root,
                    &formal_cmd,
                    &[("TESTLAB_TIER", "formal".to_string())],
                )?;
                let duration_ms = start.elapsed().as_millis() as u64;
                let combined = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                let log_path = write_last_run_log(project_root, &combined)?;
                let ok = out.status.success();
                return Ok(RunSummary {
                    status: if ok { "PASS".into() } else { "FAIL".into() },
                    tier,
                    passed: if ok { 1 } else { 0 },
                    failed: if ok { 0 } else { 1 },
                    skipped: 0,
                    variants_executed: variants_override.unwrap_or(1),
                    corpus_replayed,
                    cache_hits: 0,
                    duration_ms,
                    ratchet: if ok { "FORMAL_OK".into() } else { "FORMAL_FAIL".into() },
                    failures: if ok {
                        vec![]
                    } else {
                        vec![RunFailure {
                            test_name: "formal_command".into(),
                            location: None,
                            message: tail_lines(&combined, 12),
                        }]
                    },
                    log_path: crate::storage::normalize_rel_path(project_root, &log_path),
                    optimization_hints: vec![],
                    unlocked_test_files: vec![],
                });
            }
        }
        let per_contract = variants_override.unwrap_or(50_000);
        let reports = crate::contracts::verify_all_contracts_quick(project_root, per_contract);
        let duration_ms = start.elapsed().as_millis() as u64;
        let mut passed = 0usize;
        let mut failed = 0usize;
        let mut total_vars = 0u64;
        let mut failures = Vec::new();
        for r in reports {
            total_vars += r.valid_inputs_checked;
            if r.status == "PASS" {
                passed += 1;
            } else {
                failed += 1;
                failures.push(RunFailure {
                    test_name: format!("contract:{}", r.contract_id),
                    location: Some(r.target_symbol),
                    message: format!(
                        "{}: {}",
                        r.status,
                        r.violated_clause.unwrap_or_else(|| "contract violated".into())
                    ),
                });
            }
        }
        let ok = failed == 0;
        return Ok(RunSummary {
            status: if ok { "PASS".into() } else { "FAIL".into() },
            tier,
            passed,
            failed,
            skipped: 0,
            variants_executed: total_vars,
            corpus_replayed,
            cache_hits: 0,
            duration_ms,
            ratchet: if ok { "CONTRACTS_OK".into() } else { "CONTRACT_VIOLATION".into() },
            failures,
            log_path: ".testlab/last_run.log".into(),
            optimization_hints: vec![],
            unlocked_test_files: vec![],
        });
    }

    let raw_cmd = match tier {
        RunTier::Fast => manifest.commands.fast.clone(),
        RunTier::Regression => manifest.commands.regression.clone(),
        RunTier::Stress => manifest
            .commands
            .stress
            .clone()
            .unwrap_or_else(|| "builtin".to_string()),
        RunTier::FailedOnly => {
            if state.last_failed_ids.is_empty() {
                manifest.commands.fast.clone()
            } else {
                build_failed_only_cmd(&manifest.commands.fast, &state.last_failed_ids)
            }
        }
        RunTier::Formal | RunTier::Oracle => unreachable!(),
    };

    // Built-in stress fallback when no external stress command is configured.
    // Never clears dirty_code_edits or overwrites last_run_passed/last_run_at.
    if tier == RunTier::Stress && raw_cmd == "builtin" {
        let variants = variants_override.unwrap_or(manifest.ratchet.min_variants_executed.max(100_000));
        let s = run_builtin_stress(project_root, "core_invariants", variants, 0x517cc1b727220a95);
        let ok = s.status == "PASS";
        let can_escalate =
            ok && state.dirty_code_edits.is_empty() && state.last_run_passed != Some(false);
        let ratchet_label = if !ok {
            "BLOCKED"
        } else if can_escalate {
            let total_assertions: usize = registry
                .cases
                .iter()
                .filter(|c| c.status == CaseStatus::Locked)
                .map(|c| c.assertion_count)
                .sum();
            let locked_cases = registry.cases.iter().filter(|c| c.status == CaseStatus::Locked).count();
            let profile = detect_project_profile(project_root);
            manifest.ratchet = escalate_ratchet(
                &manifest.ratchet,
                profile.source_loc,
                manifest.ratchet.peak_passed,
                total_assertions,
                s.variants_executed,
                locked_cases,
            );
            manifest.updated_at = Utc::now();
            save_manifest(project_root, &manifest)?;
            "ESCALATED"
        } else {
            "BUILTIN_ONLY_NO_ESCALATE"
        };
        let mut fresh_state = load_state(project_root);
        fresh_state.last_stress_at = Some(Utc::now());
        fresh_state.last_stress_passed = Some(ok);
        fresh_state.last_variants_executed = s.variants_executed;
        save_state(project_root, &fresh_state)?;
        return Ok(RunSummary {
            status: s.status,
            tier,
            passed: if ok { 1 } else { 0 },
            failed: s.failures_found,
            skipped: 0,
            variants_executed: s.variants_executed,
            corpus_replayed: s.corpus_replayed,
            cache_hits: 0,
            duration_ms: s.duration_ms,
            ratchet: ratchet_label.into(),
            failures: s
                .failure_reason
                .map(|m| {
                    vec![RunFailure {
                        test_name: s.target,
                        location: None,
                        message: m,
                    }]
                })
                .unwrap_or_default(),
            log_path: ".testlab/last_run.log".into(),
            optimization_hints: s.optimization_hints,
            unlocked_test_files: vec![],
        });
    }

    if !manifest.workspace_modules.is_empty()
        && matches!(tier, RunTier::Fast | RunTier::Regression | RunTier::FailedOnly)
    {
        return execute_workspace_run(project_root, &manifest, tier, module_filter, corpus_replayed, start);
    }

    let base_cmd = resolve_python_pytest_cmd(project_root, &raw_cmd);
    let variants_env = variants_override.unwrap_or(match tier {
        RunTier::Fast => 1_000,
        RunTier::Regression => 10_000,
        RunTier::Stress => manifest.ratchet.min_variants_executed.max(100_000),
        RunTier::FailedOnly => 1_000,
        RunTier::Formal => 50_000,
        RunTier::Oracle => 1,
    });

    let mut env_vars = vec![
        ("TESTLAB_TIER", tier_key.clone()),
        ("TESTLAB_VARIANTS", variants_env.to_string()),
    ];
    if (project_root.join("pyproject.toml").is_file() || project_root.join("src").is_dir())
        && (base_cmd.contains("pytest") || base_cmd.contains("python"))
    {
        let pp = match std::env::var("PYTHONPATH") {
            Ok(existing) if !existing.trim().is_empty() => {
                let sep = if cfg!(windows) { ";" } else { ":" };
                format!(".{sep}{existing}")
            }
            _ => ".".to_string(),
        };
        env_vars.push(("PYTHONPATH", pp));
    }

    let output = run_command_capture(project_root, &base_cmd, &env_vars)?;
    let duration_ms = start.elapsed().as_millis() as u64;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let log_path = write_last_run_log(project_root, &combined)?;

    let (mut passed, mut failed, skipped, reported_variants, mut failures) =
        parse_test_output(&combined);
    let exit_ok = output.status.success();
    if !exit_ok && failed == 0 {
        failed = 1;
        failures.push(RunFailure {
            test_name: "command_exit".into(),
            location: None,
            message: tail_lines(&combined, 12),
        });
    }
    let mut synthetic_non_test_pass = false;
    if exit_ok && passed == 0 && failed == 0 {
        if is_recognized_test_command(&base_cmd) {
            failed = 1;
            failures.push(RunFailure {
                test_name: "NO_TESTS_EXECUTED".into(),
                location: None,
                message: format!(
                    "NO_TESTS_EXECUTED: '{base_cmd}' exited 0 with 0 passed and 0 failed tests"
                ),
            });
        } else {
            passed = 1;
            synthetic_non_test_pass = true;
        }
    }

    // Integrate cross-entity family invariants whenever entity_families.json has rules.
    let fam_store = load_entity_families(project_root);
    if !fam_store.families.is_empty() {
        let fam_report = verify_entity_families(project_root, &[], None);
        if !fam_report.violations.is_empty() {
            for v in fam_report.violations {
                failed += 1;
                failures.push(RunFailure {
                    test_name: format!("entity_family:{}:{}", v.family_id, v.entity),
                    location: None,
                    message: v.detail,
                });
            }
        }
    }

    let variants_executed = reported_variants.unwrap_or(passed as u64);

    let ratchet_status = if tier == RunTier::Regression || tier == RunTier::Stress {
        if exit_ok
            && failed == 0
            && (synthetic_non_test_pass || is_syntax_or_build_only_command(&base_cmd))
        {
            "SYNTAX_OR_BUILD_ONLY_NO_ESCALATE".to_string()
        } else {
            match check_run_ratchet(&manifest.ratchet, passed, failed, skipped) {
                Ok(()) => {
                    let locked_cases = registry
                        .cases
                        .iter()
                        .filter(|c| c.status == CaseStatus::Locked)
                        .count();
                    let total_assertions: usize = registry
                        .cases
                        .iter()
                        .filter(|c| c.status == CaseStatus::Locked)
                        .map(|c| c.assertion_count)
                        .sum();
                    let profile = detect_project_profile(project_root);
                    manifest.profile = profile.clone();
                    manifest.ratchet = escalate_ratchet(
                        &manifest.ratchet,
                        profile.source_loc,
                        passed,
                        total_assertions,
                        variants_executed,
                        locked_cases,
                    );
                    manifest.updated_at = Utc::now();
                    save_manifest(project_root, &manifest)?;
                    "LOCKED_UP".to_string()
                }
                Err(e) => {
                    failures.push(RunFailure {
                        test_name: "ratchet_gate".into(),
                        location: None,
                        message: e.clone(),
                    });
                    "RATCHET_VIOLATION".to_string()
                }
            }
        }
    } else if exit_ok && failed == 0 {
        "OK".to_string()
    } else {
        "FAIL".to_string()
    };

    let overall_ok = {
        let mut contract_failed = false;
        if tier == RunTier::Regression {
            let contracts = crate::storage::load_contracts(project_root);
            if !contracts.contracts.is_empty() {
                for r in crate::contracts::verify_all_contracts_quick(project_root, 5_000) {
                    if r.status != "PASS" {
                        contract_failed = true;
                        failed += 1;
                        failures.push(RunFailure {
                            test_name: format!("contract:{}", r.contract_id),
                            location: Some(r.target_symbol),
                            message: format!(
                                "{}: {}",
                                r.status,
                                r.violated_clause.unwrap_or_else(|| "contract violated".into())
                            ),
                        });
                    }
                }
            }
        }
        exit_ok && failed == 0 && !contract_failed && ratchet_status != "RATCHET_VIOLATION"
    };

    // Promote Active -> Verified requirements on real project test PASS (never Stress),
    // or demote Verified -> Active when linked cases/families fail.
    if matches!(tier, RunTier::Fast | RunTier::Regression | RunTier::FailedOnly) {
        let mut req_store = load_requirements(project_root);
        if !req_store.requirements.is_empty() {
            let mut req_changed = false;
            if overall_ok {
                for req in &mut req_store.requirements {
                    if req.status == RequirementStatus::Active {
                        let has_locked = registry.cases.iter().any(|c| {
                            c.status == CaseStatus::Locked
                                && (req.linked_case_ids.contains(&c.id)
                                    || c.requirement_ids.contains(&req.id))
                        });
                        if has_locked {
                            req.status = RequirementStatus::Verified;
                            req.updated_at = Utc::now();
                            req_changed = true;
                        }
                    }
                }
            } else {
                let global_fail = failures.iter().any(|f| {
                    matches!(
                        f.test_name.as_str(),
                        "command_exit" | "ratchet_gate" | "NO_TESTS_EXECUTED"
                    )
                });
                for req in &mut req_store.requirements {
                    if req.status != RequirementStatus::Verified {
                        continue;
                    }
                    let linked_cases: Vec<&crate::models::TestCaseRecord> = registry
                        .cases
                        .iter()
                        .filter(|c| {
                            req.linked_case_ids.contains(&c.id)
                                || c.requirement_ids.contains(&req.id)
                        })
                        .collect();
                    let fam_failed = failures.iter().any(|f| {
                        req.linked_family_ids
                            .iter()
                            .any(|fid| f.test_name.starts_with(&format!("entity_family:{fid}:")))
                    });
                    let case_failed = linked_cases.iter().any(|c| {
                        let stem = Path::new(&c.file)
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("")
                            .to_lowercase();
                        let file_low = c.file.to_lowercase();
                        let id_low = c.id.to_lowercase();
                        failures.iter().any(|f| {
                            let tn = f.test_name.to_lowercase();
                            let msg = f.message.to_lowercase();
                            tn.contains(&id_low)
                                || (!stem.is_empty() && tn.contains(&stem))
                                || msg.contains(&file_low)
                        })
                    });
                    if global_fail || fam_failed || case_failed {
                        req.status = RequirementStatus::Active;
                        req.updated_at = Utc::now();
                        req_changed = true;
                    }
                }
            }
            if req_changed {
                let _ = save_requirements(project_root, &req_store);
            }
        }
    }

    state.total_runs = state.total_runs.saturating_add(1);
    let mut optimization_hints = Vec::new();
    let mut unlocked_test_files = Vec::new();
    if overall_ok {
        if let Some(prev_ms) = state.last_duration_by_tier.get(&tier_key).copied() {
            if prev_ms >= 500
                && duration_ms >= 2000
                && duration_ms > prev_ms.saturating_mul(135) / 100
            {
                let pct = ((duration_ms.saturating_sub(prev_ms)) * 100) / prev_ms.max(1);
                optimization_hints.push(format!(
                    "PERF_REGRESSION ({tier_key}): duration increased from {prev_ms}ms to {duration_ms}ms (+{pct}%) — profile recent edits"
                ));
            }
        }
        let hotspot_hints = scan_optimization_hotspots(project_root, &state.dirty_code_edits);
        optimization_hints.extend(hotspot_hints);
        let should_emit_domain_opt = !optimization_hints.is_empty()
            || (matches!(tier, RunTier::Regression | RunTier::Stress)
                && (state.last_domain_opt_run == 0
                    || state.total_runs.saturating_sub(state.last_domain_opt_run) >= 5));
        if should_emit_domain_opt {
            if let Some(adapter) = load_adapter(Some(project_root), &manifest.domain) {
                let mut emitted = false;
                for sig in adapter.optimization_signals.into_iter().take(2) {
                    if optimization_hints.len() < 6 {
                        optimization_hints.push(format!("DOMAIN_OPT ({}): {sig}", manifest.domain));
                        emitted = true;
                    }
                }
                if emitted {
                    state.last_domain_opt_run = state.total_runs;
                }
            }
        }
        if matches!(tier, RunTier::Fast | RunTier::Regression | RunTier::FailedOnly) {
            let unlocked = find_unlocked_test_files(project_root, &registry);
            if !unlocked.is_empty() {
                let total = unlocked.len();
                unlocked_test_files = unlocked.iter().take(5).cloned().collect();
                let preview = unlocked_test_files.join(", ");
                if optimization_hints.len() < 8 {
                    optimization_hints.push(format!(
                        "AUTO_LOCK_DRIFT: {total} passing test file(s) not locked in registry.json ({preview}). Lock via lab_register_case(lock: true) or lab_run(auto_lock_new: true)."
                    ));
                }
            }
            let oracle_fresh = state.last_oracle_passed == Some(true)
                && match (state.last_edit_at, state.last_oracle_at) {
                    (Some(e), Some(o)) => o >= e,
                    (None, Some(_)) => true,
                    _ => false,
                };
            let mock_report = analyze_mock_coverage(project_root, &manifest.domain, oracle_fresh);
            if let Some(warn) = mock_report.warning {
                if optimization_hints.len() < 8 {
                    optimization_hints.push(warn);
                }
            }
        }
        state.last_duration_ms = Some(duration_ms);
        state.last_duration_by_tier.insert(tier_key.clone(), duration_ms);
    }

    if tier == RunTier::Stress {
        state.last_stress_at = Some(Utc::now());
        state.last_stress_passed = Some(overall_ok);
    } else {
        state.last_run_at = Some(Utc::now());
        state.last_run_passed = Some(overall_ok);
        state.last_run_tier = Some(tier);
    }
    state.last_variants_executed = variants_executed;
    if overall_ok {
        if tier != RunTier::Stress {
            state.dirty_code_edits.clear();
            state.last_failed_ids.clear();
            state.post_invoke_nudges_for_edit = 0;
            state.last_enforced_edit_at = None;
        }
        if let Some(scope) = module_filter {
            let cache_key = format!("{tier_key}:{scope}");
            state
                .module_hashes
                .insert(cache_key, compute_cache_hash(project_root, scope));
        }
    } else {
        state.last_failed_ids = failures.iter().map(|f| f.test_name.clone()).collect();
    }
    save_state(project_root, &state)?;

    let _ = append_audit(
        project_root,
        if overall_ok { "RUN_PASS" } else { "RUN_FAIL" },
        None,
        &format!(
            "tier={tier:?} passed={passed} failed={failed} skipped={skipped} variants={variants_executed} ratchet={ratchet_status}"
        ),
        "runner",
    );

    // Zero-Dump: keep only concise failures (max 5).
    failures.truncate(5);

    Ok(RunSummary {
        status: if overall_ok { "PASS".into() } else { "FAIL".into() },
        tier,
        passed,
        failed,
        skipped,
        variants_executed,
        corpus_replayed,
        cache_hits: 0,
        duration_ms,
        ratchet: ratchet_status,
        failures,
        log_path: crate::storage::normalize_rel_path(project_root, &log_path),
        optimization_hints,
        unlocked_test_files,
    })
}

fn execute_workspace_run(
    project_root: &Path,
    manifest: &LabManifest,
    tier: RunTier,
    module_filter: Option<&str>,
    corpus_replayed: usize,
    start: Instant,
) -> Result<RunSummary> {
    let tier_key = format!("{tier:?}").to_lowercase();
    let mut selected = Vec::new();
    for wm in &manifest.workspace_modules {
        if let Some(f) = module_filter {
            let fl = f.trim().replace('\\', "/").to_lowercase();
            let nl = wm.name.to_lowercase();
            let pl = wm.path.replace('\\', "/").to_lowercase();
            if nl != fl && pl != fl && !pl.starts_with(&fl) && !nl.starts_with(&fl) {
                continue;
            }
        }
        selected.push(wm);
    }
    if module_filter.is_some() && selected.is_empty() {
        bail!(
            "UNKNOWN_MODULE: no workspace_module matched filter '{}'",
            module_filter.unwrap_or("")
        );
    }

    let mut total_passed = 0usize;
    let mut total_failed = 0usize;
    let mut total_skipped = 0usize;
    let mut total_variants = 0u64;
    let mut failures: Vec<RunFailure> = Vec::new();
    let mut combined = String::new();
    let mut executed = 0usize;
    let mut executed_mod_paths: Vec<String> = Vec::new();
    let mut skipped_unconfigured = Vec::new();

    for wm in selected {
        let raw_cmd = match tier {
            RunTier::Regression => wm.commands.regression.trim(),
            _ => wm.commands.fast.trim(),
        };
        if raw_cmd.is_empty() || raw_cmd.contains("echo configure ") {
            skipped_unconfigured.push(wm.name.clone());
            continue;
        }
        let mod_dir = project_root.join(&wm.path);
        if !mod_dir.is_dir() {
            total_failed += 1;
            failures.push(RunFailure {
                test_name: format!("[{}] missing_dir", wm.name),
                location: Some(wm.path.clone()),
                message: format!("Module directory '{}' does not exist", wm.path),
            });
            continue;
        }
        executed += 1;
        executed_mod_paths.push(
            wm.path
                .trim()
                .replace('\\', "/")
                .trim_start_matches("./")
                .trim_matches('/')
                .to_lowercase(),
        );
        let cmd = resolve_python_pytest_cmd(&mod_dir, raw_cmd);
        let mut env_vars = vec![("TESTLAB_TIER", tier_key.clone())];
        if (mod_dir.join("pyproject.toml").is_file() || mod_dir.join("src").is_dir())
            && (cmd.contains("pytest") || cmd.contains("python"))
        {
            env_vars.push(("PYTHONPATH", ".".to_string()));
        }
        let output = run_command_capture(&mod_dir, &cmd, &env_vars)?;
        let out_txt = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        combined.push_str(&format!("=== MODULE {} ({}) ===\n{out_txt}\n", wm.name, cmd));

        let (mut p, mut f, sk, rep_vars, mod_fails) = parse_test_output(&out_txt);
        if !output.status.success() && f == 0 {
            f = 1;
            failures.push(RunFailure {
                test_name: format!("[{}] command_exit", wm.name),
                location: Some(wm.path.clone()),
                message: tail_lines(&out_txt, 10),
            });
        }
        if output.status.success() && p == 0 && f == 0 {
            if is_recognized_test_command(&cmd) {
                f = 1;
                failures.push(RunFailure {
                    test_name: format!("[{}] NO_TESTS_EXECUTED", wm.name),
                    location: Some(wm.path.clone()),
                    message: format!("NO_TESTS_EXECUTED: '{cmd}' exited 0 with 0 tests"),
                });
            } else {
                p = 1;
            }
        }
        for mf in mod_fails {
            failures.push(RunFailure {
                test_name: format!("[{}] {}", wm.name, mf.test_name),
                location: mf.location.or_else(|| Some(wm.path.clone())),
                message: mf.message,
            });
        }
        total_passed += p;
        total_failed += f;
        total_skipped += sk;
        total_variants += rep_vars.unwrap_or(p as u64);
    }

    if executed == 0 {
        total_failed += 1;
        failures.push(RunFailure {
            test_name: "NO_RUNNABLE_MODULES".into(),
            location: None,
            message: format!(
                "No runnable commands configured in selected modules (skipped: {})",
                skipped_unconfigured.join(", ")
            ),
        });
    }

    let fam_store = load_entity_families(project_root);
    if !fam_store.families.is_empty() {
        let fam_report = verify_entity_families(project_root, &[], None);
        for v in fam_report.violations {
            total_failed += 1;
            failures.push(RunFailure {
                test_name: format!("entity_family:{}:{}", v.family_id, v.entity),
                location: None,
                message: v.detail,
            });
        }
    }

    let duration_ms = start.elapsed().as_millis() as u64;
    let log_path = write_last_run_log(project_root, &combined)?;
    let ok = total_failed == 0;
    let mut state = load_state(project_root);
    state.total_runs = state.total_runs.saturating_add(1);
    state.last_run_at = Some(Utc::now());
    state.last_run_passed = Some(ok);
    state.last_run_tier = Some(tier);
    state.last_variants_executed = total_variants;
    if ok {
        if module_filter.is_none() {
            state.dirty_code_edits.clear();
        } else {
            state.dirty_code_edits.retain(|entry| {
                let norm = entry.trim().replace('\\', "/").trim_start_matches("./").to_lowercase();
                !executed_mod_paths
                    .iter()
                    .any(|mp| mp == "." || (!mp.is_empty() && (norm == *mp || norm.starts_with(&format!("{mp}/")))))
            });
        }
    }
    let _ = save_state(project_root, &state);
    let _ = append_audit(
        project_root,
        if ok { "WS_RUN_PASS" } else { "WS_RUN_FAIL" },
        None,
        &format!("tier={tier_key} modules={executed} passed={total_passed} failed={total_failed}"),
        "runner",
    );

    let mut hints = Vec::new();
    if !skipped_unconfigured.is_empty() {
        hints.push(format!(
            "WORKSPACE_SKIPPED_UNCONFIGURED: {}",
            skipped_unconfigured.join(", ")
        ));
    }

    Ok(RunSummary {
        status: if ok { "PASS".into() } else { "FAIL".into() },
        tier,
        passed: total_passed,
        failed: total_failed,
        skipped: total_skipped,
        variants_executed: total_variants,
        corpus_replayed,
        cache_hits: 0,
        duration_ms,
        ratchet: if ok { "OK".into() } else { "FAIL".into() },
        failures,
        log_path: crate::storage::normalize_rel_path(project_root, &log_path),
        optimization_hints: hints,
        unlocked_test_files: vec![],
    })
}

/// Scans newly created test files missing from `registry.json` and locks valid,
/// violation-free files with >=1 assertion. Returns `(locked_files, rejected_files)`.
pub fn auto_lock_new_test_files(project_root: &Path) -> Result<(Vec<String>, Vec<String>)> {
    let mut registry = load_registry(project_root)?;
    let unlocked = find_unlocked_test_files(project_root, &registry);
    let mut locked_files = Vec::new();
    let mut rejected_files = Vec::new();
    let mut changed = false;

    let strict = load_manifest(project_root)
        .map(|m| m.strict_anti_cheat)
        .unwrap_or(false);
    for rel in unlocked {
        let abs = project_root.join(&rel);
        let Ok((scan, _)) = scan_test_file_with_profile(project_root, &abs, strict) else {
            rejected_files.push(format!("{rel}: unreadable"));
            continue;
        };
        if !scan.violations.is_empty() {
            let v = &scan.violations[0];
            rejected_files.push(format!("{rel}: {} at line {}", v.rule, v.line));
            continue;
        }
        if scan.assertions == 0 {
            continue;
        }
        let stem_raw = Path::new(&scan.file)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("test");
        let stem: String = stem_raw
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c.to_ascii_lowercase() } else { '_' })
            .collect();
        let mut idx = 1usize;
        let mut id = format!("auto_{stem}_{idx}");
        while registry.cases.iter().any(|c| c.id == id) {
            idx += 1;
            id = format!("auto_{stem}_{idx}");
        }
        registry.cases.push(TestCaseRecord {
            id: id.clone(),
            file: scan.file.clone(),
            module_scope: infer_scope(project_root, &scan.file),
            kind: TestKind::Contract,
            status: CaseStatus::Locked,
            sha256: scan.sha256,
            facets: scan.facets_detected,
            variant_count: scan.variants,
            assertion_count: scan.assertions,
            summary: "Auto-locked passing test file on lab_run".into(),
            registered_at: Utc::now(),
            locked_at: Some(Utc::now()),
            ..Default::default()
        });
        let _ = append_audit(
            project_root,
            "CASE_AUTO_LOCKED",
            Some(&id),
            &format!("file={} variants={} assertions={}", scan.file, scan.variants, scan.assertions),
            "auto-lock",
        );
        locked_files.push(scan.file);
        changed = true;
    }

    if changed {
        save_registry(project_root, &registry)?;
    }
    Ok((locked_files, rejected_files))
}

fn compute_cache_hash(project_root: &Path, scope: &str) -> String {
    let mut h = blake3::Hasher::new();
    h.update(compute_module_hash(project_root, scope).as_bytes());
    h.update(b"|tests|");
    h.update(compute_module_hash(project_root, "tests").as_bytes());
    for cfg_rel in [
        "Cargo.toml",
        "package.json",
        "pyproject.toml",
        ".testlab/lab.manifest.json",
        ".testlab/entity_families.json",
    ] {
        let p = project_root.join(cfg_rel);
        if let Ok(bytes) = std::fs::read(&p) {
            h.update(cfg_rel.as_bytes());
            h.update(&bytes);
        }
    }
    h.finalize().to_hex().to_string()
}

fn is_syntax_or_build_only_command(cmd: &str) -> bool {
    let low = cmd.to_lowercase();
    [
        "node --check",
        "npm run build",
        "npm run lint",
        "tsc --noemit",
        "py_compile",
        "cargo check",
        "cargo clippy",
        "eslint",
        "oxlint",
        "ruff check",
    ]
    .iter()
    .any(|k| low.contains(k))
}

fn is_recognized_test_command(cmd: &str) -> bool {
    let low = cmd.to_lowercase();
    [
        "cargo test",
        "pytest",
        "vitest",
        "jest",
        "dotnet test",
        "go test",
        "gradle",
        "flutter test",
        "colcon",
        "swift test",
        "ctest",
        "node --test",
    ]
    .iter()
    .any(|k| low.contains(k))
}

pub fn resolve_python_pytest_cmd(project_root: &Path, cmd: &str) -> String {
    let trimmed = cmd.trim();
    if trimmed == "pytest" || trimmed.starts_with("pytest ") {
        let rest = trimmed.strip_prefix("pytest").unwrap_or("");
        let venv_win = project_root.join(".venv/Scripts/pytest.exe");
        let venv_unix = project_root.join(".venv/bin/pytest");
        if venv_win.is_file() {
            return format!("\"{}\"{rest}", venv_win.display());
        }
        if venv_unix.is_file() {
            return format!("\"{}\"{rest}", venv_unix.display());
        }
        if project_root.join("uv.lock").is_file() {
            return format!("uv run pytest{rest}");
        }
        return format!("python -m pytest{rest}");
    }
    for prefix in ["python -m pytest", "python3 -m pytest"] {
        if trimmed == prefix || trimmed.starts_with(&format!("{prefix} ")) {
            let rest = trimmed.strip_prefix(prefix).unwrap_or("");
            let venv_py_win = project_root.join(".venv/Scripts/python.exe");
            let venv_py_unix = project_root.join(".venv/bin/python");
            if venv_py_win.is_file() {
                return format!("\"{}\" -m pytest{rest}", venv_py_win.display());
            }
            if venv_py_unix.is_file() {
                return format!("\"{}\" -m pytest{rest}", venv_py_unix.display());
            }
            if project_root.join("uv.lock").is_file() {
                return format!("uv run pytest{rest}");
            }
            return trimmed.to_string();
        }
    }
    cmd.to_string()
}

fn build_failed_only_cmd(base: &str, failed_ids: &[String]) -> String {
    let first = &failed_ids[0];
    if base.contains("cargo test") {
        format!("{base} {first}")
    } else if base.contains("pytest") {
        let nodeids: Vec<&str> = failed_ids
            .iter()
            .filter(|id| !id.starts_with("entity_family:") && *id != "command_exit" && *id != "NO_TESTS_EXECUTED")
            .map(|id| id.split(" - ").next().unwrap_or(id.as_str()).trim())
            .filter(|id| !id.is_empty())
            .collect();
        if nodeids.is_empty() {
            base.to_string()
        } else {
            format!("{base} {}", nodeids.join(" "))
        }
    } else {
        base.to_string()
    }
}

pub fn parse_test_output(output: &str) -> (usize, usize, usize, Option<u64>, Vec<RunFailure>) {
    static CARGO_RE: OnceLock<Regex> = OnceLock::new();
    static PYTEST_PASS_RE: OnceLock<Regex> = OnceLock::new();
    static PYTEST_FAIL_RE: OnceLock<Regex> = OnceLock::new();
    static PYTEST_SKIP_RE: OnceLock<Regex> = OnceLock::new();
    static VITEST_LINE_RE: OnceLock<Regex> = OnceLock::new();
    static VITEST_FAIL_CNT_RE: OnceLock<Regex> = OnceLock::new();
    static VITEST_PASS_CNT_RE: OnceLock<Regex> = OnceLock::new();
    static VITEST_SKIP_CNT_RE: OnceLock<Regex> = OnceLock::new();
    static DOTNET_RE: OnceLock<Regex> = OnceLock::new();
    static NODE_PASS_RE: OnceLock<Regex> = OnceLock::new();
    static NODE_FAIL_RE: OnceLock<Regex> = OnceLock::new();
    static NODE_SKIP_RE: OnceLock<Regex> = OnceLock::new();
    static CTEST_RE: OnceLock<Regex> = OnceLock::new();
    static SWIFT_EXEC_RE: OnceLock<Regex> = OnceLock::new();

    let cargo_re = CARGO_RE.get_or_init(|| {
        Regex::new(r"test result: \w+\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored").unwrap()
    });
    let py_pass_re = PYTEST_PASS_RE.get_or_init(|| Regex::new(r"(\d+)\s+passed").unwrap());
    let py_fail_re = PYTEST_FAIL_RE.get_or_init(|| Regex::new(r"(\d+)\s+failed").unwrap());
    let py_skip_re = PYTEST_SKIP_RE.get_or_init(|| Regex::new(r"(\d+)\s+skipped").unwrap());
    let vitest_line_re = VITEST_LINE_RE.get_or_init(|| Regex::new(r"(?m)^\s*Tests\s+(.+)$").unwrap());
    let vitest_fail_cnt_re = VITEST_FAIL_CNT_RE.get_or_init(|| Regex::new(r"(\d+)\s+failed").unwrap());
    let vitest_pass_cnt_re = VITEST_PASS_CNT_RE.get_or_init(|| Regex::new(r"(\d+)\s+passed").unwrap());
    let vitest_skip_cnt_re =
        VITEST_SKIP_CNT_RE.get_or_init(|| Regex::new(r"(\d+)\s+(?:skipped|todo)").unwrap());
    let dotnet_re = DOTNET_RE.get_or_init(|| {
        Regex::new(r"(?:Passed|Failed)!\s*-\s*Failed:\s*(\d+),\s*Passed:\s*(\d+),\s*Skipped:\s*(\d+)").unwrap()
    });
    let node_pass_re = NODE_PASS_RE.get_or_init(|| Regex::new(r"(?m)^(?:ℹ|#)\s*pass\s+(\d+)\s*$").unwrap());
    let node_fail_re = NODE_FAIL_RE.get_or_init(|| Regex::new(r"(?m)^(?:ℹ|#)\s*fail\s+(\d+)\s*$").unwrap());
    let node_skip_re = NODE_SKIP_RE.get_or_init(|| Regex::new(r"(?m)^(?:ℹ|#)\s*(?:skipped|todo)\s+(\d+)\s*$").unwrap());
    let ctest_re = CTEST_RE.get_or_init(|| {
        Regex::new(r"\d+%\s+tests\s+passed,\s*(\d+)\s+tests\s+failed\s+out\s+of\s+(\d+)").unwrap()
    });
    let swift_exec_re = SWIFT_EXEC_RE.get_or_init(|| {
        Regex::new(r"Executed\s+(\d+)\s+tests?,\s+with\s+(\d+)\s+failures?").unwrap()
    });

    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut skipped = 0usize;
    let mut variants = None;
    let mut failures = Vec::new();

    let mut saw_cargo = false;
    for cap in cargo_re.captures_iter(output) {
        saw_cargo = true;
        passed += cap[1].parse::<usize>().unwrap_or(0);
        failed += cap[2].parse::<usize>().unwrap_or(0);
        skipped += cap[3].parse::<usize>().unwrap_or(0);
    }

    let mut saw_dotnet = false;
    if !saw_cargo {
        for cap in dotnet_re.captures_iter(output) {
            saw_dotnet = true;
            failed += cap[1].parse::<usize>().unwrap_or(0);
            passed += cap[2].parse::<usize>().unwrap_or(0);
            skipped += cap[3].parse::<usize>().unwrap_or(0);
        }
    }

    let mut saw_ctest = false;
    if !saw_cargo && !saw_dotnet {
        if let Some(cap) = ctest_re.captures(output) {
            saw_ctest = true;
            let f = cap[1].parse::<usize>().unwrap_or(0);
            let total = cap[2].parse::<usize>().unwrap_or(0);
            failed = f;
            passed = total.saturating_sub(f);
        }
    }

    let mut saw_swift = false;
    if !saw_cargo && !saw_dotnet && !saw_ctest {
        for cap in swift_exec_re.captures_iter(output) {
            saw_swift = true;
            let total = cap[1].parse::<usize>().unwrap_or(0);
            let f = cap[2].parse::<usize>().unwrap_or(0);
            failed += f;
            passed += total.saturating_sub(f);
        }
    }

    let mut saw_node = false;
    if !saw_cargo && !saw_dotnet && !saw_ctest && !saw_swift {
        if let Some(cap) = node_pass_re.captures(output) {
            saw_node = true;
            passed = cap[1].parse().unwrap_or(0);
        }
        if let Some(cap) = node_fail_re.captures(output) {
            saw_node = true;
            failed = cap[1].parse().unwrap_or(0);
        }
        for cap in node_skip_re.captures_iter(output) {
            saw_node = true;
            skipped += cap[1].parse::<usize>().unwrap_or(0);
        }
    }

    if !saw_cargo && !saw_dotnet && !saw_ctest && !saw_swift && !saw_node {
        if let Some(cap) = vitest_line_re.captures(output) {
            let line = &cap[1];
            if let Some(fc) = vitest_fail_cnt_re.captures(line) {
                failed = fc[1].parse().unwrap_or(0);
            }
            if let Some(pc) = vitest_pass_cnt_re.captures(line) {
                passed = pc[1].parse().unwrap_or(0);
            }
            for sc in vitest_skip_cnt_re.captures_iter(line) {
                skipped += sc[1].parse::<usize>().unwrap_or(0);
            }
        } else {
            if let Some(cap) = py_pass_re.captures(output) {
                passed = cap[1].parse().unwrap_or(0);
            }
            if let Some(cap) = py_fail_re.captures(output) {
                failed = cap[1].parse().unwrap_or(0);
            }
            if let Some(cap) = py_skip_re.captures(output) {
                skipped = cap[1].parse().unwrap_or(0);
            }
            if passed == 0 && failed == 0 {
                let mut tap_ok = 0usize;
                let mut tap_fail = 0usize;
                for line in output.lines() {
                    let t = line.trim();
                    if t.starts_with("ok ") && t.contains(" - ") {
                        tap_ok += 1;
                    } else if t.starts_with("not ok ") {
                        tap_fail += 1;
                        failures.push(RunFailure {
                            test_name: t.trim_start_matches("not ok ").trim().to_string(),
                            location: None,
                            message: "TAP test failed (see .testlab/last_run.log)".into(),
                        });
                    }
                }
                if tap_ok > 0 || tap_fail > 0 {
                    passed = tap_ok;
                    failed = tap_fail;
                }
            }
        }
    }

    for line in output.lines() {
        if let Some(rest) = line.strip_prefix("TESTLAB_METRICS:") {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(rest.trim()) {
                if let Some(n) = v.get("variants_executed").and_then(|x| x.as_u64()) {
                    variants = Some(n);
                }
            }
        }
        let trimmed = line.trim();
        if line.starts_with("test ") && line.ends_with("... FAILED") {
            let name = line
                .trim_start_matches("test ")
                .trim_end_matches("... FAILED")
                .trim()
                .to_string();
            failures.push(RunFailure {
                test_name: name,
                location: None,
                message: "Cargo test failed (see .testlab/last_run.log)".into(),
            });
        } else if line.starts_with("FAILED ") {
            let raw = line.trim_start_matches("FAILED ").trim();
            let nodeid = raw.split(" - ").next().unwrap_or(raw).trim().to_string();
            failures.push(RunFailure {
                test_name: nodeid,
                location: None,
                message: "Pytest case failed (see .testlab/last_run.log)".into(),
            });
        } else if trimmed.starts_with("FAIL ") && trimmed.contains(" > ") {
            let name = trimmed.trim_start_matches("FAIL ").trim().to_string();
            failures.push(RunFailure {
                test_name: name,
                location: None,
                message: "Vitest case failed (see .testlab/last_run.log)".into(),
            });
        } else if trimmed.starts_with("Failed ") && !trimmed.starts_with("Failed!") {
            let name = trimmed.trim_start_matches("Failed ").trim().to_string();
            if !name.is_empty() {
                failures.push(RunFailure {
                    test_name: name,
                    location: None,
                    message: "dotnet test failed (see .testlab/last_run.log)".into(),
                });
            }
        }
    }

    (passed, failed, skipped, variants, failures)
}

fn tail_lines(s: &str, max_lines: usize) -> String {
    let lines: Vec<&str> = s.lines().filter(|l| !l.trim().is_empty()).collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

pub fn format_delta_json(summary: &RunSummary) -> String {
    if summary.failed == 0 && summary.status == "PASS" {
        let mut obj = serde_json::json!({
            "status": "PASS",
            "tier": summary.tier,
            "passed": summary.passed,
            "failed": 0,
            "variants_executed": summary.variants_executed,
            "corpus_replayed": summary.corpus_replayed,
            "cache_hits": summary.cache_hits,
            "duration_ms": summary.duration_ms,
            "ratchet": summary.ratchet
        });
        if !summary.optimization_hints.is_empty() {
            obj["optimization_hints"] = serde_json::json!(summary.optimization_hints);
        }
        if !summary.unlocked_test_files.is_empty() {
            obj["unlocked_test_files"] = serde_json::json!(summary.unlocked_test_files);
        }
        obj.to_string()
    } else {
        serde_json::to_string(summary).unwrap_or_else(|_| "{}".into())
    }
}

pub fn require_lab(project_root: &Path) -> Result<()> {
    if !crate::storage::lab_exists(project_root) {
        bail!("TestLab not initialized in {}. Call lab_init first.", project_root.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_command_args_handles_quotes_and_windows_paths() {
        assert_eq!(
            split_command_args(r#"python -m pytest -q -m "not slow""#),
            vec!["python", "-m", "pytest", "-q", "-m", "not slow"]
        );
        assert_eq!(
            split_command_args("python -m pytest -m 'not llm_live' -q"),
            vec!["python", "-m", "pytest", "-m", "not llm_live", "-q"]
        );
        assert_eq!(
            split_command_args(r#""C:\venv\Scripts\pytest.exe" --filter="a b""#),
            vec![r"C:\venv\Scripts\pytest.exe", "--filter=a b"]
        );
        assert!(is_recognized_test_command("node --test tests/app.test.mjs"));
        assert!(is_recognized_test_command("colcon test --merge-install"));
        assert!(is_recognized_test_command("swift test"));
        assert!(is_recognized_test_command("ctest --test-dir build"));
    }

    #[test]
    fn parses_cargo_pytest_vitest_dotnet_node_ctest_and_swift_outputs() {
        let cargo = "test a ... ok\ntest b ... FAILED\ntest result: FAILED. 12 passed; 1 failed; 2 ignored; 0 measured;";
        let (p, f, s, _, fl) = parse_test_output(cargo);
        assert_eq!((p, f, s), (12, 1, 2));
        assert_eq!(fl.len(), 1);
        assert_eq!(fl[0].test_name, "b");

        let pytest = "FAILED tests/test_a.py::test_x[p1] - AssertionError: boom\n=== 1 failed, 9 passed, 1 skipped in 0.4s ===\nTESTLAB_METRICS:{\"variants_executed\":50000}";
        let (p2, f2, s2, v2, fl2) = parse_test_output(pytest);
        assert_eq!((p2, f2, s2), (9, 1, 1));
        assert_eq!(v2, Some(50_000));
        assert_eq!(fl2.len(), 1);
        assert_eq!(fl2[0].test_name, "tests/test_a.py::test_x[p1]");
        assert_eq!(
            build_failed_only_cmd("python -m pytest -q", &[fl2[0].test_name.clone()]),
            "python -m pytest -q tests/test_a.py::test_x[p1]"
        );

        let vitest = " FAIL  tests/app.test.ts > login fails\n Test Files  1 passed (1)\n      Tests  2 failed | 14 passed | 3 skipped (19)\n";
        let (p3, f3, s3, _, fl3) = parse_test_output(vitest);
        assert_eq!((p3, f3, s3), (14, 2, 3));
        assert_eq!(fl3.len(), 1);

        let dotnet = "  Failed App.Tests.OrderTests.NegTest [12 ms]\nFailed!  - Failed:     1, Passed:     8, Skipped:     2, Total:    11\n";
        let (p4, f4, s4, _, fl4) = parse_test_output(dotnet);
        assert_eq!((p4, f4, s4), (8, 1, 2));
        assert_eq!(fl4.len(), 1);

        let node_tap = "ℹ tests 6\nℹ pass 4\nℹ fail 1\nℹ skipped 1\n";
        let (pn, fn_, sn, _, _) = parse_test_output(node_tap);
        assert_eq!((pn, fn_, sn), (4, 1, 1));

        let ctest = "80% tests passed, 1 tests failed out of 5\n";
        let (pc, fc, _, _, _) = parse_test_output(ctest);
        assert_eq!((pc, fc), (4, 1));

        let swift = "Test Suite 'All tests' passed.\n\t Executed 7 tests, with 2 failures (0 unexpected) in 0.012 seconds\n";
        let (ps, fs, _, _, _) = parse_test_output(swift);
        assert_eq!((ps, fs), (5, 2));
    }

    #[test]
    fn builtin_stress_does_not_clear_dirty_edits_and_zero_test_command_fails() {
        use crate::adapters::default_commands_for_profile;
        use crate::models::{EnforcementMode, LabManifest, ProjectProfile};
        use crate::ratchet::floor_for_level;
        use crate::storage::save_manifest;
        use std::fs;

        let dir = std::env::temp_dir().join(format!("testlab_runner_v12_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let profile = ProjectProfile {
            languages: vec!["python".into()],
            test_frameworks: vec!["pytest".into()],
            source_files: 1,
            source_loc: 50,
            test_files: 0,
        };
        let mut cmds = default_commands_for_profile(&profile, None);
        cmds.fast = "echo pytest ran 0".into();
        let manifest = LabManifest {
            schema_version: 1,
            project_name: "demo".into(),
            domain: "python-core".into(),
            mode: EnforcementMode::Enforce,
            brownfield: false,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            commands: cmds,
            profile,
            ratchet: floor_for_level(1),
            strict_anti_cheat: false,
            workspace_modules: vec![],
        };
        save_manifest(&dir, &manifest).unwrap();

        let mut st = load_state(&dir);
        st.dirty_code_edits = vec!["src/app.py".into()];
        st.last_run_passed = Some(false);
        save_state(&dir, &st).unwrap();

        let stress_sum = execute_run(&dir, RunTier::Stress, None, Some(1_000)).unwrap();
        assert_eq!(stress_sum.status, "PASS");
        assert_eq!(stress_sum.ratchet, "BUILTIN_ONLY_NO_ESCALATE");
        let after_stress = load_state(&dir);
        assert_eq!(after_stress.dirty_code_edits, vec!["src/app.py".to_string()]);
        assert_eq!(after_stress.last_run_passed, Some(false));
        assert_eq!(after_stress.last_stress_passed, Some(true));

        let zero_sum = execute_run(&dir, RunTier::Fast, None, None).unwrap();
        assert_eq!(zero_sum.status, "FAIL");
        assert!(zero_sum.failures.iter().any(|f| f.test_name == "NO_TESTS_EXECUTED"));

        // resolve_python_pytest_cmd prefers .venv/Scripts/python.exe (or .venv/bin/python) even for "python -m pytest"
        let venv_dir = if cfg!(windows) {
            dir.join(".venv/Scripts")
        } else {
            dir.join(".venv/bin")
        };
        fs::create_dir_all(&venv_dir).unwrap();
        let venv_py = venv_dir.join(if cfg!(windows) { "python.exe" } else { "python" });
        fs::write(&venv_py, "").unwrap();
        let resolved = resolve_python_pytest_cmd(&dir, "python -m pytest -x -q tests/");
        assert!(resolved.contains(".venv"), "expected .venv in resolved cmd: {resolved}");
        assert!(resolved.contains("-m pytest -x -q tests/"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn delta_json_is_compact_on_pass() {
        let s = RunSummary {
            status: "PASS".into(),
            tier: RunTier::Regression,
            passed: 500,
            failed: 0,
            skipped: 0,
            variants_executed: 1_000_000,
            corpus_replayed: 12,
            cache_hits: 0,
            duration_ms: 1420,
            ratchet: "LOCKED_UP".into(),
            failures: vec![],
            log_path: ".testlab/last_run.log".into(),
            optimization_hints: vec![],
            unlocked_test_files: vec![],
        };
        let j = format_delta_json(&s);
        assert!(j.len() < 200);
        assert!(j.contains("1000000"));
        assert!(!j.contains("failures"));
        assert!(!j.contains("optimization_hints"));

        let s_with_opt = RunSummary {
            optimization_hints: vec!["PERF_REGRESSION: +45%".into()],
            ..s
        };
        let j2 = format_delta_json(&s_with_opt);
        assert!(j2.contains("optimization_hints"));
        assert!(j2.contains("PERF_REGRESSION"));
    }
}
