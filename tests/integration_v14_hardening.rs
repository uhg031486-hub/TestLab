use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use testlab::hook::{handle_hook, HostFormat};
use testlab::mcp::{audit_integrity, dispatch_tool};
use testlab::storage::{load_manifest, load_registry, load_state, save_manifest, save_state};

fn temp_repo(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("testlab_v14_int_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::create_dir_all(dir.join("tests")).unwrap();
    dir
}

#[test]
fn v14_out_of_repo_scratch_files_never_dirty_repo_and_self_heal() {
    let dir = temp_repo("scratch");
    let outside = temp_repo("outside_brain");
    let scratch_py = outside.join("scratch").join("temp_script.py");
    fs::create_dir_all(scratch_py.parent().unwrap()).unwrap();
    fs::write(&scratch_py, "print('scratch')\n").unwrap();

    let root = dir.to_string_lossy().to_string();
    dispatch_tool("lab_init", &json!({ "path": root, "domain": "python-core" })).unwrap();

    // Edit scratch file outside repo -> must NOT dirty repo
    let pre = json!({
        "hookEventName": "PreToolUse",
        "cwd": root,
        "toolCall": {
            "name": "write_file",
            "args": { "Path": scratch_py.to_string_lossy(), "Content": "print('updated')\n" }
        }
    })
    .to_string();
    let (out, _) = handle_hook("pre-tool", HostFormat::Antigravity, &pre);
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["decision"], "allow");
    assert!(load_state(&dir).dirty_code_edits.is_empty());

    // Simulate legacy state.json containing stale out-of-repo scratch entry
    let mut st = load_state(&dir);
    st.dirty_code_edits = vec![scratch_py.to_string_lossy().replace('\\', "/")];
    st.last_edit_at = Some(chrono::Utc::now());
    save_state(&dir, &st).unwrap();

    let (post, _) = handle_hook(
        "post-invoke",
        HostFormat::Antigravity,
        &json!({ "cwd": root }).to_string(),
    );
    assert_eq!(post, "{}");
    assert!(load_state(&dir).dirty_code_edits.is_empty());

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&outside);
}

#[test]
fn v14_auto_lock_drift_detected_on_run_and_resolved_by_auto_lock_new() {
    let dir = temp_repo("autolock");
    fs::write(dir.join("src/app.ts"), "export const v = 1;\n").unwrap();
    fs::write(
        dir.join("tests/base.test.ts"),
        "expect(1).toBe(1);\n",
    )
    .unwrap();

    let root = dir.to_string_lossy().to_string();
    dispatch_tool("lab_init", &json!({ "path": root, "domain": "web-app" })).unwrap();
    let mut m = load_manifest(&dir).unwrap();
    m.commands.fast = "echo ok".into();
    save_manifest(&dir, &m).unwrap();

    let before_locked = load_registry(&dir).unwrap().cases.len();
    assert_eq!(before_locked, 1);

    // Add newly created test file without registering it
    fs::write(
        dir.join("tests/extension_v77.test.ts"),
        "it('v77', () => { expect(77).toBe(77); });\n",
    )
    .unwrap();

    let run1: Value = serde_json::from_str(
        &dispatch_tool("lab_run", &json!({ "path": root, "tier": "fast" })).unwrap(),
    )
    .unwrap();
    assert_eq!(run1["status"], "PASS");
    assert_eq!(
        run1["unlocked_test_files"],
        json!(["tests/extension_v77.test.ts"])
    );
    assert!(run1["optimization_hints"]
        .as_array()
        .unwrap()
        .iter()
        .any(|h| h.as_str().unwrap_or("").contains("AUTO_LOCK_DRIFT")));

    let audit1 = audit_integrity(&dir).unwrap();
    assert_eq!(audit1["status"], "CLEAN");
    assert_eq!(audit1["unlocked_count"], 1);

    // Running with auto_lock_new: true locks extension_v77.test.ts automatically
    let run2: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_run",
            &json!({ "path": root, "tier": "fast", "auto_lock_new": true }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(run2["status"], "PASS");
    assert_eq!(
        run2["auto_locked_files"],
        json!(["tests/extension_v77.test.ts"])
    );
    assert!(run2.get("unlocked_test_files").is_none());
    assert_eq!(load_registry(&dir).unwrap().cases.len(), 2);

    let audit2 = audit_integrity(&dir).unwrap();
    assert_eq!(audit2["unlocked_count"], 0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v14_mock_only_coverage_warns_until_real_contract_or_oracle_exists() {
    let dir = temp_repo("mockonly");
    fs::write(
        dir.join("src/client.ts"),
        "export async function fetchNovel() { return await fetch('https://example.com/api'); }\n",
    )
    .unwrap();
    fs::write(
        dir.join("tests/client.test.ts"),
        "import { vi, expect, it } from 'vitest';\nglobal.fetch = vi.fn().mockResolvedValue({ ok: true });\nit('mocks', () => { expect(true).toBe(true); });\n",
    )
    .unwrap();

    let root = dir.to_string_lossy().to_string();
    dispatch_tool("lab_init", &json!({ "path": root, "domain": "web-app" })).unwrap();
    let mut m = load_manifest(&dir).unwrap();
    m.commands.fast = "echo ok".into();
    save_manifest(&dir, &m).unwrap();

    let run1: Value = serde_json::from_str(
        &dispatch_tool("lab_run", &json!({ "path": root, "tier": "fast" })).unwrap(),
    )
    .unwrap();
    assert!(run1["optimization_hints"]
        .as_array()
        .unwrap()
        .iter()
        .any(|h| h.as_str().unwrap_or("").contains("MOCK_ONLY_COVERAGE")));

    let audit1 = audit_integrity(&dir).unwrap();
    assert_eq!(audit1["mock_coverage"]["mock_only_detected"], true);

    // Save oracle command and pass tier="oracle" -> clears MOCK_ONLY_COVERAGE
    dispatch_tool(
        "lab_save_domain_rubric",
        &json!({
            "path": root,
            "domain": "web-app",
            "display_name": "Web Translation App",
            "invariants": ["latency < 25s", "no dirty html", "idempotent cache"],
            "domain_hazards": ["mock blindness", "rate limit 429", "stale cache"],
            "oracle_command": "echo oracle-pass",
            "min_variants": 1000,
            "proprietary_offline": true
        }),
    )
    .unwrap();
    let oracle_res: Value = serde_json::from_str(
        &dispatch_tool("lab_run", &json!({ "path": root, "tier": "oracle" })).unwrap(),
    )
    .unwrap();
    assert_eq!(oracle_res["status"], "PASS");
    assert_eq!(oracle_res["ratchet"], "ORACLE_OK");

    let audit2 = audit_integrity(&dir).unwrap();
    assert_eq!(audit2["mock_coverage"]["mock_only_detected"], false);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v14_pre_deploy_gate_enforces_tests_and_oracle_command() {
    let dir = temp_repo("deploygate");
    fs::write(dir.join("src/worker.ts"), "export const ok = true;\n").unwrap();
    let root = dir.to_string_lossy().to_string();

    dispatch_tool("lab_init", &json!({ "path": root, "domain": "web-app" })).unwrap();
    let mut m = load_manifest(&dir).unwrap();
    m.commands.fast = "echo ok".into();
    m.commands.regression = "echo ok".into();
    save_manifest(&dir, &m).unwrap();

    dispatch_tool(
        "lab_save_domain_rubric",
        &json!({
            "path": root,
            "domain": "web-app",
            "display_name": "Web Worker",
            "invariants": ["i1", "i2", "i3"],
            "domain_hazards": ["h1", "h2", "h3"],
            "oracle_command": "echo live-check-ok",
            "min_variants": 1000,
            "proprietary_offline": true
        }),
    )
    .unwrap();

    // Edit in-repo file -> marks dirty
    let edit_payload = json!({
        "hookEventName": "PreToolUse",
        "cwd": root,
        "toolCall": {
            "name": "edit_file",
            "args": { "Path": dir.join("src/worker.ts").to_string_lossy(), "Replacement": "export const ok = false;\n" }
        }
    })
    .to_string();
    let _ = handle_hook("pre-tool", HostFormat::Antigravity, &edit_payload);

    let deploy_payload = json!({
        "hookEventName": "PreToolUse",
        "cwd": root,
        "toolCall": { "name": "run_command", "args": { "CommandLine": "wrangler pages deploy dist" } }
    })
    .to_string();

    // Denied while dirty
    let (d1, _) = handle_hook("pre-tool", HostFormat::Antigravity, &deploy_payload);
    assert_eq!(serde_json::from_str::<Value>(&d1).unwrap()["decision"], "deny");

    // Run regression -> still denied because oracle_command hasn't passed since edit
    dispatch_tool("lab_run", &json!({ "path": root, "tier": "regression" })).unwrap();
    let (d2, _) = handle_hook("pre-tool", HostFormat::Antigravity, &deploy_payload);
    let v2: Value = serde_json::from_str(&d2).unwrap();
    assert_eq!(v2["decision"], "deny");
    assert!(v2["reason"].as_str().unwrap().contains("oracle_command"));

    // Run oracle -> now deploy is allowed
    dispatch_tool("lab_run", &json!({ "path": root, "tier": "oracle" })).unwrap();
    let (d3, _) = handle_hook("pre-tool", HostFormat::Antigravity, &deploy_payload);
    assert_eq!(serde_json::from_str::<Value>(&d3).unwrap()["decision"], "allow");

    let _ = fs::remove_dir_all(&dir);
}
