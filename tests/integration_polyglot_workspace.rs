use serde_json::json;
use std::fs;
use std::path::PathBuf;
use testlab::families::verify_entity_families;
use testlab::hook::{handle_hook, HostFormat};
use testlab::mcp::{audit_integrity, dispatch_tool, init_lab};
use testlab::models::{EnforcementMode, RunTier};
use testlab::runner::execute_run;
use testlab::storage::{load_manifest, load_state, save_state};

fn temp_ws(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("testlab_poly_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn explicit_workspace_modules_init_run_and_scoped_audit() {
    let ws = temp_ws("explicit");
    // Module 1: static web app
    fs::create_dir_all(ws.join("web/js")).unwrap();
    fs::write(
        ws.join("web/index.html"),
        "<!doctype html><html><script src='js/app.js'></script></html>\n",
    )
    .unwrap();
    fs::write(ws.join("web/js/app.js"), "console.log('ok');\n").unwrap();

    // Module 2: zero-dependency Node built-in test runner module (portable on CI without pytest)
    fs::create_dir_all(ws.join("node_svc/tests")).unwrap();
    fs::write(
        ws.join("node_svc/package.json"),
        json!({
            "name": "node_svc",
            "version": "1.0.0",
            "scripts": { "test": "node --test tests/*.test.js" }
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        ws.join("node_svc/tests/smoke.test.js"),
        concat!(
            "const test = require('node:test');\n",
            "const assert = require('node:assert/strict');\n",
            "test('smoke ok', () => {\n",
            "  assert.equal(1 + 1, 2);\n",
            "  assert.ok(true !== false);\n",
            "});\n",
        ),
    )
    .unwrap();

    // Unrelated sibling with a cheating test file that MUST be ignored
    fs::create_dir_all(ws.join("unrelated_bad/tests")).unwrap();
    fs::write(
        ws.join("unrelated_bad/tests/bad.test.ts"),
        "it.skip('cheat', () => {});\n",
    )
    .unwrap();

    let res_text = dispatch_tool(
        "lab_init",
        &json!({
            "path": ws.to_string_lossy(),
            "brownfield": true,
            "modules": ["web", "node_svc"]
        }),
    )
    .expect("lab_init with explicit modules must succeed");
    let res: serde_json::Value = serde_json::from_str(&res_text).unwrap();
    assert_eq!(res["status"], "INITIALIZED");

    let manifest = load_manifest(&ws).unwrap();
    assert_eq!(manifest.workspace_modules.len(), 2);
    let names: Vec<&str> = manifest
        .workspace_modules
        .iter()
        .map(|m| m.name.as_str())
        .collect();
    assert!(names.contains(&"web"));
    assert!(names.contains(&"node_svc"));

    let web_mod = manifest
        .workspace_modules
        .iter()
        .find(|m| m.name == "web")
        .unwrap();
    assert_eq!(web_mod.domain, "web-static");

    let node_mod = manifest
        .workspace_modules
        .iter()
        .find(|m| m.name == "node_svc")
        .unwrap();
    assert_eq!(node_mod.commands.fast, "node --test");

    // Scoped audit must be CLEAN and ignore unrelated_bad/
    let audit = audit_integrity(&ws).unwrap();
    assert_eq!(
        audit["status"], "CLEAN",
        "expected CLEAN workspace audit ignoring unrelated_bad, got: {audit:?}"
    );
    assert!(
        audit["anti_cheat_violations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| !v["file"].as_str().unwrap_or("").contains("unrelated_bad"))
    );

    // Filtered run for web only
    let web_run = execute_run(&ws, RunTier::Fast, Some("web"), None).unwrap();
    assert_eq!(web_run.status, "PASS", "web run failed: {web_run:?}");

    // Aggregate run across runnable modules
    let all_run = execute_run(&ws, RunTier::Fast, None, None).unwrap();
    assert_eq!(all_run.status, "PASS", "aggregate run failed: {all_run:?}");
    assert!(all_run.passed >= 2, "expected >= 2 passed checks across web + node_svc, got: {all_run:?}");

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn auto_detect_polyglot_monorepo_without_root_manifest() {
    let ws = temp_ws("autodetect");
    fs::create_dir_all(ws.join("app_web/js")).unwrap();
    fs::write(
        ws.join("app_web/index.html"),
        "<!doctype html><html><script src='js/app.js'></script></html>\n",
    )
    .unwrap();
    fs::write(ws.join("app_web/js/app.js"), "console.log('hi');\n").unwrap();

    fs::create_dir_all(ws.join("service_py/src")).unwrap();
    fs::create_dir_all(ws.join("service_py/tests")).unwrap();
    fs::write(
        ws.join("service_py/pyproject.toml"),
        "[project]\nname = \"service_py\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(ws.join("service_py/src/a.py"), "def add(a, b): return a + b\n").unwrap();
    fs::write(
        ws.join("service_py/tests/test_a.py"),
        "def test_add():\n    assert 1 + 1 == 2\n",
    )
    .unwrap();

    let _ = init_lab(&ws, None, true, EnforcementMode::Enforce).unwrap();
    let manifest = load_manifest(&ws).unwrap();
    assert_eq!(
        manifest.workspace_modules.len(),
        2,
        "expected 2 auto-detected workspace modules, got: {:?}",
        manifest.workspace_modules
    );
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn workspace_scoped_entity_family_and_hook_non_hijack() {
    let ws = temp_ws("family_hook");
    fs::create_dir_all(ws.join("web/js")).unwrap();
    fs::write(
        ws.join("web/index.html"),
        "<!doctype html><html><script src='js/app.js'></script></html>\n",
    )
    .unwrap();
    fs::write(
        ws.join("web/js/app.js"),
        "const x = 'DANGEROUS_CALL_HERE';\n",
    )
    .unwrap();

    fs::create_dir_all(ws.join("py_qa/tests")).unwrap();
    fs::write(
        ws.join("py_qa/pyproject.toml"),
        "[project]\nname = \"py_qa\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(
        ws.join("py_qa/tests/test_smoke.py"),
        "def test_ok():\n    assert 1 == 1\n",
    )
    .unwrap();

    // Unrelated sibling has the forbidden token too, must NOT be flagged by workspace family
    fs::create_dir_all(ws.join("unrelated_bad")).unwrap();
    fs::write(
        ws.join("unrelated_bad/bad.js"),
        "const y = 'DANGEROUS_CALL_HERE';\n",
    )
    .unwrap();

    dispatch_tool(
        "lab_init",
        &json!({
            "path": ws.to_string_lossy(),
            "brownfield": true,
            "modules": ["web", "py_qa"]
        }),
    )
    .unwrap();

    dispatch_tool(
        "lab_entity_family",
        &json!({
            "path": ws.to_string_lossy(),
            "action": "record_bug",
            "id": "ws_no_danger",
            "family_name": "Workspace Safe Call Guard",
            "origin_entity": "web",
            "covered_entities": ["py_qa"],
            "bug_pattern": "DANGEROUS_CALL_HERE leaked into module",
            "invariant_rule": "No declared module may contain DANGEROUS_CALL_HERE",
            "forbidden_source_regex": "DANGEROUS_CALL_HERE"
        }),
    )
    .unwrap();

    let report = verify_entity_families(&ws, &[], None);
    assert!(
        report.violations.iter().any(|v| v.detail.contains("web/js/app.js")),
        "expected violation in web/js/app.js, got: {report:?}"
    );
    assert!(
        report
            .violations
            .iter()
            .all(|v| !v.detail.contains("unrelated_bad")),
        "unrelated_bad must NOT be scanned by workspace family: {report:?}"
    );

    // Hook activates at workspace root and inside declared module py_qa
    let (out_root, _) = handle_hook(
        "session-start",
        HostFormat::Antigravity,
        &json!({"cwd": ws.to_string_lossy()}).to_string(),
    );
    assert!(
        out_root.contains("[TestLab Active]"),
        "hook must activate at workspace root, got: {out_root}"
    );

    let (out_mod, _) = handle_hook(
        "session-start",
        HostFormat::Antigravity,
        &json!({"cwd": ws.join("py_qa").to_string_lossy()}).to_string(),
    );
    assert!(
        out_mod.contains("[TestLab Active]"),
        "hook must activate inside declared module py_qa, got: {out_mod}"
    );

    // Hook MUST NOT hijack unrelated sibling directory
    let (out_unrel, _) = handle_hook(
        "session-start",
        HostFormat::Antigravity,
        &json!({"cwd": ws.join("unrelated_bad").to_string_lossy()}).to_string(),
    );
    assert_eq!(
        out_unrel.trim(),
        "{}",
        "hook must NOT hijack unrelated sibling dir, got: {out_unrel}"
    );

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn polyglot_hooks_do_not_pollute_parent_dirty_edits_for_sibling_repos() {
    let ws = temp_ws("sibling_scope");
    // Declared polyglot module: web/
    fs::create_dir_all(ws.join("web/js")).unwrap();
    fs::write(
        ws.join("web/index.html"),
        "<!doctype html><html><script src='js/app.js'></script></html>\n",
    )
    .unwrap();
    fs::write(ws.join("web/js/app.js"), "console.log('ok');\n").unwrap();

    // Unrelated sibling repo WITH its own .testlab/
    let sib = ws.join("other_repo");
    fs::create_dir_all(sib.join("src")).unwrap();
    fs::write(
        sib.join("Cargo.toml"),
        "[package]\nname = \"other_repo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(sib.join("src/lib.rs"), "pub fn add(a: i32, b: i32) -> i32 { a + b }\n").unwrap();

    // Unrelated sibling dir WITHOUT .testlab/
    fs::create_dir_all(ws.join("scratch_sibling")).unwrap();
    fs::write(ws.join("scratch_sibling/temp.js"), "console.log(1);\n").unwrap();

    dispatch_tool(
        "lab_init",
        &json!({
            "path": ws.to_string_lossy(),
            "brownfield": true,
            "modules": ["web"]
        }),
    )
    .unwrap();
    init_lab(&sib, None, true, EnforcementMode::Enforce).unwrap();

    // 1. Edit sibling repo file while cwd = parent polyglot workspace ws
    let sib_file = sib.join("src/lib.rs");
    let (out_sib, code_sib) = handle_hook(
        "pre-tool",
        HostFormat::Antigravity,
        &json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": {
                "name": "edit_file",
                "args": {
                    "Path": sib_file.to_string_lossy(),
                    "Target": "a + b",
                    "Replacement": "a + b + 0"
                }
            }
        })
        .to_string(),
    );
    assert_eq!(code_sib, 0, "sibling edit should be allowed: {out_sib}");
    assert!(
        load_state(&ws).dirty_code_edits.is_empty(),
        "parent workspace dirty_code_edits must stay empty after editing sibling repo, got: {:?}",
        load_state(&ws).dirty_code_edits
    );
    assert!(
        load_state(&sib)
            .dirty_code_edits
            .iter()
            .any(|e| e.ends_with("src/lib.rs")),
        "sibling repo's own state.json must record src/lib.rs, got: {:?}",
        load_state(&sib).dirty_code_edits
    );

    // 2. Edit undeclared sibling without .testlab/ while cwd = ws -> must not pollute ws
    let scratch_file = ws.join("scratch_sibling/temp.js");
    let _ = handle_hook(
        "pre-tool",
        HostFormat::Antigravity,
        &json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": {
                "name": "write_file",
                "args": {
                    "Path": scratch_file.to_string_lossy(),
                    "Content": "console.log(2);\n"
                }
            }
        })
        .to_string(),
    );
    assert!(
        load_state(&ws).dirty_code_edits.is_empty(),
        "undeclared sibling dir must not pollute parent workspace dirty_code_edits: {:?}",
        load_state(&ws).dirty_code_edits
    );

    // 3. Running git push with cwd = ws must be allowed (no false Pre-Deploy Gate block)
    let (out_push, _) = handle_hook(
        "pre-tool",
        HostFormat::Antigravity,
        &json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": {
                "name": "run_command",
                "args": { "CommandLine": "git push origin main" }
            }
        })
        .to_string(),
    );
    assert!(
        out_push.contains("\"allow\""),
        "git push must be allowed when parent workspace has no dirty edits, got: {out_push}"
    );

    // 4. Editing a declared module file (web/js/app.js) IS recorded and cleared by workspace fast run
    let web_file = ws.join("web/js/app.js");
    let _ = handle_hook(
        "pre-tool",
        HostFormat::Antigravity,
        &json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": {
                "name": "write_file",
                "args": {
                    "Path": web_file.to_string_lossy(),
                    "Content": "console.log('updated');\n"
                }
            }
        })
        .to_string(),
    );
    assert!(
        load_state(&ws)
            .dirty_code_edits
            .iter()
            .any(|e| e == "web/js/app.js"),
        "declared module edit must be tracked in parent workspace state: {:?}",
        load_state(&ws).dirty_code_edits
    );
    let run_web = execute_run(&ws, RunTier::Fast, Some("web"), None).unwrap();
    assert_eq!(run_web.status, "PASS");
    assert!(
        load_state(&ws).dirty_code_edits.is_empty(),
        "passing workspace run for module web must clear web dirty edits, got: {:?}",
        load_state(&ws).dirty_code_edits
    );
    assert_eq!(
        load_state(&ws).last_run_tier,
        Some(RunTier::Fast),
        "workspace run must update last_run_tier"
    );

    // 5. Self-heal stale polluted sibling entries via audit_integrity (including stale last_edit_at)
    let mut polluted = load_state(&ws);
    polluted.dirty_code_edits = vec!["other_repo/src/lib.rs".into()];
    polluted.last_edit_at = Some(chrono::Utc::now() + chrono::Duration::seconds(60));
    polluted.last_run_passed = Some(true);
    save_state(&ws, &polluted).unwrap();

    let audit = audit_integrity(&ws).unwrap();
    assert_eq!(audit["status"], "CLEAN");
    assert!(
        audit["pruned_stale_dirty_edits"].as_u64().unwrap_or(0) >= 1,
        "audit_integrity must prune stale out-of-scope sibling entry, got: {audit:?}"
    );
    let healed = load_state(&ws);
    assert!(healed.dirty_code_edits.is_empty());
    assert!(
        healed.last_edit_at.is_none(),
        "self-heal must clear stale last_edit_at when all dirty edits were out-of-scope"
    );

    // 6. After self-heal, git push must be allowed again
    let (out_push2, _) = handle_hook(
        "pre-tool",
        HostFormat::Antigravity,
        &json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": {
                "name": "run_command",
                "args": { "CommandLine": "git push origin main" }
            }
        })
        .to_string(),
    );
    assert!(
        out_push2.contains("\"allow\""),
        "git push must be allowed after self-heal, got: {out_push2}"
    );

    let _ = fs::remove_dir_all(&ws);
}
