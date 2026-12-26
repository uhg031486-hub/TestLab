use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use testlab::hook::{handle_hook, HostFormat};
use testlab::mcp::dispatch_tool;
use testlab::storage::load_corpus_entries;

fn fresh_project(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("testlab_v13_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::create_dir_all(dir.join("tests")).unwrap();
    fs::write(dir.join("src/wallet.rs"), "pub fn rut_tien(so_du: i64, so_tien: i64) -> i64 { so_du - so_tien }\n").unwrap();
    dir
}

#[test]
fn contract_lifecycle_bounded_prove_falsify_vacuous_and_formal_tier() {
    let dir = fresh_project("lifecycle");
    let root = dir.to_string_lossy().to_string();

    dispatch_tool("lab_init", &json!({ "path": root, "domain": "fintech-accounting" })).unwrap();

    // 1. Register valid rut_tien contract (Design-by-Contract from Formal Verification principles)
    let reg_ok: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_contract",
            &json!({
                "path": root,
                "action": "register",
                "id": "rut_tien_ok",
                "target_symbol": "rut_tien",
                "module_scope": "src/wallet",
                "language": "rust",
                "params": [
                    { "name": "so_du", "type": "int", "min": 0, "max": 1000000 },
                    { "name": "so_tien", "type": "int", "min": -50, "max": 1000000 }
                ],
                "requires": ["so_tien > 0 && so_tien <= so_du"],
                "ensures": ["result >= 0", "result == so_du - so_tien", "is_finite(result)"],
                "result_expr": "so_du - so_tien"
            }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(reg_ok["status"], "REGISTERED");

    let verify_ok: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_contract",
            &json!({ "path": root, "action": "verify", "id": "rut_tien_ok", "variants": 50000, "seed": 77 }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(verify_ok["status"], "PASS");
    assert_eq!(verify_ok["proof_strength"], "bounded_exhaustive");
    assert!(verify_ok["valid_inputs_checked"].as_u64().unwrap() >= 10_000);

    // 2. Scaffold Rust/Kani & Python/CrossHair harnesses
    let scaf: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_contract",
            &json!({ "path": root, "action": "scaffold", "id": "rut_tien_ok", "language": "rust" }),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(scaf["harness"].as_str().unwrap().contains("#[kani::proof]"));

    // 3. lab_run tier="formal" passes when all registered contracts pass
    let formal_pass: Value = serde_json::from_str(
        &dispatch_tool("lab_run", &json!({ "path": root, "tier": "formal", "variants": 5000 })).unwrap(),
    )
    .unwrap();
    assert_eq!(formal_pass["status"], "PASS");
    assert_eq!(formal_pass["ratchet"], "CONTRACTS_OK");

    // 4. Buggy contract (off-by-one) is falsified and counterexample frozen to .testlab/corpus/
    dispatch_tool(
        "lab_contract",
        &json!({
            "path": root,
            "action": "register",
            "id": "rut_tien_bug",
            "target_symbol": "rut_tien",
            "params": [
                { "name": "so_du", "type": "int", "min": 0, "max": 1000 },
                { "name": "so_tien", "type": "int", "min": 0, "max": 1000 }
            ],
            "requires": ["so_tien > 0 && so_tien <= so_du"],
            "ensures": ["result >= 0", "result == so_du - so_tien"],
            "result_expr": "so_du - so_tien - 1"
        }),
    )
    .unwrap();
    let verify_bad: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_contract",
            &json!({ "path": root, "action": "verify", "id": "rut_tien_bug", "variants": 5000 }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(verify_bad["status"], "FALSIFIED");
    assert!(verify_bad["frozen_corpus_id"].is_string());
    assert!(!load_corpus_entries(&dir, Some("contract:rut_tien_bug")).is_empty());

    // 5. lab_run tier="formal" now fails loudly because rut_tien_bug is falsified
    let formal_fail: Value = serde_json::from_str(
        &dispatch_tool("lab_run", &json!({ "path": root, "tier": "formal", "variants": 2000 })).unwrap(),
    )
    .unwrap();
    assert_eq!(formal_fail["status"], "FAIL");
    assert_eq!(formal_fail["ratchet"], "CONTRACT_VIOLATION");

    // 6. Vacuous contract (impossible requires) rejected
    dispatch_tool(
        "lab_contract",
        &json!({
            "path": root,
            "action": "register",
            "id": "vacuous_c",
            "target_symbol": "fn_x",
            "params": [{ "name": "x", "type": "int", "min": 0, "max": 100 }],
            "requires": ["x > 80 && x < 20"],
            "ensures": ["result >= 0"],
            "result_expr": "x"
        }),
    )
    .unwrap();
    let vac_rep: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_contract",
            &json!({ "path": root, "action": "verify", "id": "vacuous_c", "variants": 2000 }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(vac_rep["status"], "VACUOUS_CONTRACT");

    // 7. PreToolUse hook blocks direct editing of .testlab/contracts.json
    let tamper = json!({
        "hookEventName": "PreToolUse",
        "cwd": root,
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": dir.join(".testlab/contracts.json").to_string_lossy(),
                "Content": "{}"
            }
        }
    })
    .to_string();
    let (hook_out, _) = handle_hook("pre-tool", HostFormat::Antigravity, &tamper);
    let hv: Value = serde_json::from_str(&hook_out).unwrap();
    assert_eq!(hv["decision"], "deny");

    let _ = fs::remove_dir_all(&dir);
}
