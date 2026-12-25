use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use testlab::hook::{handle_hook, HostFormat};
use testlab::mcp::dispatch_tool;
use testlab::models::ARCHIVE_FILE;
use testlab::storage::{lab_root, load_registry};

fn fresh_project(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("testlab_v11_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src/auth")).unwrap();
    fs::create_dir_all(dir.join("tests")).unwrap();
    fs::write(dir.join("src/auth/login.rs"), "pub fn ok() -> bool { true }\n").unwrap();
    dir
}

#[test]
fn checkpoint_and_pre_invoke_auto_rehydrate_after_compact() {
    let dir = fresh_project("compact");
    let root = dir.to_string_lossy().to_string();

    dispatch_tool("lab_init", &json!({ "path": root, "domain": "generic-cli" })).unwrap();

    // Save compact checkpoint via MCP tool #10
    let save_out = dispatch_tool(
        "lab_checkpoint",
        &json!({
            "path": root,
            "action": "save",
            "task": "Harden JWT refresh flow",
            "active_modules": ["src/auth/login.rs"],
            "pending_failures": ["test_expired_token"],
            "next_step": "Run lab_run regression"
        }),
    )
    .unwrap();
    assert_eq!(serde_json::from_str::<Value>(&save_out).unwrap()["status"], "SAVED");

    // PreInvocation sees checkpoint and rehydrates once
    let p_first = json!({
        "hookEventName": "PreInvocation",
        "invocationNum": 0,
        "initialNumSteps": 42,
        "cwd": root
    })
    .to_string();
    let (o1, _) = handle_hook("pre-invoke", HostFormat::Antigravity, &p_first);
    let v1: Value = serde_json::from_str(&o1).unwrap();
    let msg1 = v1["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .unwrap();
    assert!(msg1.contains("Harden JWT refresh flow"));
    assert!(msg1.contains("Run lab_run regression"));
    assert!(msg1.len() < 1200, "rehydrate message too large: {}", msg1.len());

    // Debounce at same step
    let (o2, _) = handle_hook("pre-invoke", HostFormat::Antigravity, &p_first);
    assert_eq!(o2, "{}");

    // Simulate /compact: step count drops 42 -> 3
    let p_compact = json!({
        "hookEventName": "PreInvocation",
        "invocationNum": 0,
        "initialNumSteps": 3,
        "cwd": root
    })
    .to_string();
    let (o3, _) = handle_hook("pre-invoke", HostFormat::Antigravity, &p_compact);
    let v3: Value = serde_json::from_str(&o3).unwrap();
    let msg3 = v3["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .unwrap();
    assert!(msg3.contains("[TestLab Rehydrated]"));
    assert!(msg3.contains("Harden JWT refresh flow"));

    // Clear checkpoint works
    let clr = dispatch_tool("lab_checkpoint", &json!({ "path": root, "action": "clear" })).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&clr).unwrap()["status"], "CLEARED");
    let loaded = dispatch_tool("lab_checkpoint", &json!({ "path": root, "action": "load" })).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&loaded).unwrap()["status"], "EMPTY");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn memory_query_brief_and_supersede_cold_archive() {
    let dir = fresh_project("archive_brief");
    let root = dir.to_string_lossy().to_string();

    // Create simple passing command so lab_supersede_case can run fast verification
    dispatch_tool("lab_init", &json!({ "path": root, "domain": "generic-cli" })).unwrap();
    let mut m = testlab::storage::load_manifest(&dir).unwrap();
    m.commands.fast = "echo ok".into();
    testlab::storage::save_manifest(&dir, &m).unwrap();

    let old_file = dir.join("tests/old_login_test.rs");
    fs::write(
        &old_file,
        r#"
#[test]
fn valid_boundary_negative_login() {
    assert_eq!(1 + 1, 2);
    assert_eq!(0, 0);
    assert!(true != false);
}
"#,
    )
    .unwrap();

    dispatch_tool(
        "lab_register_case",
        &json!({
            "path": root,
            "id": "case_old_login",
            "file": "tests/old_login_test.rs",
            "module_scope": "src/auth",
            "facets": ["happy", "boundary", "negative"],
            "summary": "Legacy auth contract check",
            "lock": true
        }),
    )
    .unwrap();

    // Brief query with target_files
    let brief_out = dispatch_tool(
        "lab_memory_query",
        &json!({
            "path": root,
            "target_files": ["src/auth/login.rs"]
        }),
    )
    .unwrap();
    let bv: Value = serde_json::from_str(&brief_out).unwrap();
    assert_eq!(bv["cases"].as_array().unwrap().len(), 1);
    assert!(bv.get("matched_cases").is_none());

    // Detailed query when brief=false
    let full_out = dispatch_tool(
        "lab_memory_query",
        &json!({
            "path": root,
            "module_scope": "src/auth",
            "brief": false
        }),
    )
    .unwrap();
    let fv: Value = serde_json::from_str(&full_out).unwrap();
    assert_eq!(fv["matched_cases"].as_array().unwrap().len(), 1);

    // Supersede with stronger replacement -> old case archived to archive.jsonl and removed from hot registry
    let new_file = dir.join("tests/new_login_test.rs");
    fs::write(
        &new_file,
        r#"
#[test]
fn valid_boundary_negative_invariant_login_v2() {
    let cases = [
        (1, 2),
        (0, 1),
        (-1, 0),
        (5, 6),
    ];
    for (a, b) in cases {
        assert_eq!(a + 1, b);
        assert_ne!(a, b);
    }
    assert!(true != false);
    assert_eq!(10 - 1, 9);
}
"#,
    )
    .unwrap();

    let sup = dispatch_tool(
        "lab_supersede_case",
        &json!({
            "path": root,
            "old_case_id": "case_old_login",
            "new_case_id": "case_new_login_v2",
            "new_file": "tests/new_login_test.rs",
            "module_scope": "src/auth",
            "facets": ["happy", "boundary", "negative", "invariant"],
            "reason": "Upgraded auth contract from v1 session token to v2 rotating JWT"
        }),
    )
    .unwrap();
    assert_eq!(serde_json::from_str::<Value>(&sup).unwrap()["status"], "APPROVED_AND_LOCKED");

    let hot_reg = load_registry(&dir).unwrap();
    assert!(!hot_reg.cases.iter().any(|c| c.id == "case_old_login"));
    assert!(hot_reg.cases.iter().any(|c| c.id == "case_new_login_v2"));

    let arch_txt = fs::read_to_string(lab_root(&dir).join(ARCHIVE_FILE)).unwrap();
    assert!(arch_txt.contains("case_old_login"));
    assert!(arch_txt.contains("case_new_login_v2"));

    let _ = fs::remove_dir_all(&dir);
}
