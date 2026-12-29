use serde_json::json;
use std::fs;
use std::path::PathBuf;
use testlab::families::verify_entity_families;
use testlab::hook::{handle_hook, HostFormat};
use testlab::mcp::{audit_integrity, dispatch_tool, init_lab};
use testlab::models::{EnforcementMode, RunTier};
use testlab::runner::execute_run;
use testlab::storage::load_manifest;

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

    // Module 2: python QA module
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
            "modules": ["web", "py_qa"]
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
    assert!(names.contains(&"py_qa"));

    let web_mod = manifest
        .workspace_modules
        .iter()
        .find(|m| m.name == "web")
        .unwrap();
    assert_eq!(web_mod.domain, "web-static");

    let py_mod = manifest
        .workspace_modules
        .iter()
        .find(|m| m.name == "py_qa")
        .unwrap();
    assert_eq!(py_mod.domain, "python-core");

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
