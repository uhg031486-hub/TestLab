use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_testlab")
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "testlab_v12_mcp_{}_{}_{}",
            label,
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join("tests")).unwrap();
        fs::write(
            dir.join("src/main.rs"),
            "fn main() { println!(\"hello\"); }\n",
        )
        .unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_mcp_batch(requests: &[Value]) -> Vec<Value> {
    let mut child = Command::new(bin_path())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn testlab mcp");

    {
        let stdin = child.stdin.as_mut().unwrap();
        for req in requests {
            writeln!(stdin, "{}", req).unwrap();
        }
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "mcp stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("valid JSON-RPC reply"))
        .collect()
}

fn run_hook_cmd(subcmd: &str, host: &str, payload: &Value) -> Value {
    let mut child = Command::new(bin_path())
        .args(["hook", subcmd, "--host", host])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn testlab hook");

    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "hook {subcmd} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).expect("valid hook JSON")
}

#[test]
fn mcp_stdio_lists_and_dispatches_all_19_tools_with_error_handling() {
    let guard = TempDirGuard::new("all_19_tools");
    let root = guard.path().to_string_lossy().to_string();

    let expected_tools = [
        "lab_init",
        "lab_memory_query",
        "lab_register_case",
        "lab_run",
        "lab_stress",
        "lab_audit_integrity",
        "lab_supersede_case",
        "lab_save_domain_rubric",
        "lab_research",
        "lab_checkpoint",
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
    ];

    let reqs = vec![
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lab_init","arguments":{"path":root,"domain":"generic-cli","mode":"enforce"}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"lab_glossary","arguments":{"path":root,"action":"register","term":"hợp đồng","canonical_class":"legal_contract","definition":"Binding contract","aliases":["contract"],"validation_rules":["signed"],"negative_examples":["hợp đồng nháp"]}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"lab_requirement","arguments":{"path":root,"action":"register","id":"REQ-01","title":"Contract must be signed","description":"All contracts require valid signature","priority":"must"}}}),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"lab_entity_family","arguments":{"path":root,"action":"record_bug","id":"fam_1","family_name":"Contracts","origin_entity":"OrderInvoice","bug_pattern":"negative total","invariant_rule":"total >= 0","covered_entities":["RefundSlip"],"payload_assertions":[{"op":"non_negative","field":"total"}]}}}),
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"lab_corpus","arguments":{"path":root,"action":"generate","name":"smoke","count":24,"seed":123}}}),
        json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"lab_corpus","arguments":{"path":root,"action":"fuzz","file":".testlab/corpus/smoke.jsonl","target":"smoke_t"}}}),
        json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"lab_checkpoint","arguments":{"path":root,"action":"save","task":"Verify v1.2 tools","next_step":"Run audit"}}}),
        json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"lab_memory_query","arguments":{"path":root,"module_scope":"src/"}}}),
        json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"lab_audit_integrity","arguments":{"path":root}}}),
        json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"lab_stress","arguments":{"path":root,"target":"core_invariants","variants":1000}}}),
        json!({"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"lab_save_domain_rubric","arguments":{"path":root,"domain":"custom-cli","display_name":"Custom CLI","invariants":["exit code","no panic","roundtrip"],"domain_hazards":["empty","huge","invalid utf8"],"oracle_command":"echo ok","min_variants":1000,"proprietary_offline":true}}}),
        json!({"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"lab_unknown_tool","arguments":{}}}),
    ];

    let replies = run_mcp_batch(&reqs);
    assert_eq!(replies.len(), 14, "notification must not emit reply");
    assert_eq!(replies[0]["result"]["serverInfo"]["name"], "testlab");
    assert_eq!(replies[0]["result"]["serverInfo"]["version"], env!("CARGO_PKG_VERSION"));

    let tools = replies[1]["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 22, "expected 22 MCP tools in v1.10.0");
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    for tool_name in expected_tools {
        assert!(names.contains(&tool_name), "missing MCP tool {tool_name}");
    }

    for idx in 2..13 {
        assert_eq!(
            replies[idx]["result"]["isError"],
            json!(false),
            "tool call id={} returned error: {}",
            replies[idx]["id"],
            replies[idx]
        );
    }
    assert_eq!(replies[13]["result"]["isError"], json!(true));
}

#[test]
fn hooks_block_mcp_apply_edits_python_tamper_rehydrate_and_require_real_run() {
    let guard = TempDirGuard::new("hooks_v12");
    let dir = guard.path();
    let root = dir.to_string_lossy().to_string();

    let init = Command::new(bin_path())
        .args(["cli", "init", "--path", &root, "--domain", "generic-cli"])
        .output()
        .unwrap();
    assert!(init.status.success());

    // Update fast command to a deterministic passing echo for PostInvocation clear check
    let mut manifest = testlab::storage::load_manifest(dir).unwrap();
    manifest.commands.fast = "echo 1 passed".to_string();
    testlab::storage::save_manifest(dir, &manifest).unwrap();

    // Seed glossary, requirement, and entity family to check SessionStart/PreInvocation counts
    testlab::mcp::dispatch_tool(
        "lab_glossary",
        &json!({
            "path": root,
            "action": "register",
            "term": "phiếu chi",
            "canonical_class": "payout_voucher",
            "definition": "Payout document",
            "aliases": ["voucher"]
        }),
    )
    .unwrap();
    testlab::mcp::dispatch_tool(
        "lab_requirement",
        &json!({
            "path": root,
            "action": "register",
            "id": "REQ-HOOK-1",
            "title": "Non-negative voucher",
            "description": "Voucher amount must be >= 0"
        }),
    )
    .unwrap();
    testlab::mcp::dispatch_tool(
        "lab_entity_family",
        &json!({
            "path": root,
            "action": "record_bug",
            "id": "fam_hook",
            "family_name": "Vouchers",
            "origin_entity": "PayoutVoucher",
            "bug_pattern": "negative",
            "invariant_rule": "amount >= 0"
        }),
    )
    .unwrap();

    // 1. SessionStart includes exact glossary/requirement/family counts (seeded adapter + manual entries)
    let expected_terms = testlab::storage::load_glossary(&dir).terms.len();
    let expected_families = testlab::storage::load_entity_families(&dir).families.len();
    assert!(expected_terms >= 1 && expected_families >= 1);
    let ss = run_hook_cmd(
        "session-start",
        "antigravity",
        &json!({"hookEventName": "SessionStart", "cwd": root}),
    );
    let ss_msg = ss["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .unwrap();
    let expected_tag = format!("terms={expected_terms} reqs=0/1 families={expected_families}");
    assert!(ss_msg.contains(&expected_tag), "expected '{expected_tag}' in: {ss_msg}");

    // 2. PreInvocation rehydration after checkpoint & simulated /compact
    testlab::mcp::dispatch_tool(
        "lab_checkpoint",
        &json!({
            "path": root,
            "action": "save",
            "task": "Verify v1.2 hooks",
            "next_step": "Check tamper guards"
        }),
    )
    .unwrap();
    let pre_inv = run_hook_cmd(
        "pre-invoke",
        "antigravity",
        &json!({
            "hookEventName": "PreInvocation",
            "invocationNum": 0,
            "initialNumSteps": 5,
            "cwd": root
        }),
    );
    let rehydrate_msg = pre_inv["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .unwrap();
    assert!(rehydrate_msg.contains(&expected_tag), "expected '{expected_tag}' in: {rehydrate_msg}");

    // 3. PreToolUse security anti-cheat blocks MCP-prefixed apply_edits on protected files
    let protected_targets = [
        ".testlab/registry.json",
        ".testlab/glossary.json",
        ".testlab/requirements.json",
        ".testlab/entity_families.json",
    ];
    for rel in protected_targets {
        let block_mcp_edit = run_hook_cmd(
            "pre-tool",
            "antigravity",
            &json!({
                "hookEventName": "PreToolUse",
                "cwd": root,
                "toolCall": {
                    "name": "mcp_agy-fast_fast_apply_edits",
                    "args": {
                        "edits": [{
                            "path": dir.join(rel).to_string_lossy(),
                            "hunks": [{"target": "{}", "replacement": "{}"}]
                        }]
                    }
                }
            }),
        );
        assert_eq!(
            block_mcp_edit["decision"], "deny",
            "expected deny for mcp_agy-fast_fast_apply_edits on {rel}"
        );
    }

    // 4. PreToolUse blocks python one-liner tamper against .testlab/registry.json
    let block_py = run_hook_cmd(
        "pre-tool",
        "antigravity",
        &json!({
            "hookEventName": "PreToolUse",
            "cwd": root,
            "toolCall": {
                "name": "run_command",
                "args": {
                    "CommandLine": "python -c \"open('.testlab/registry.json','w').write('{}')\""
                }
            }
        }),
    );
    assert_eq!(block_py["decision"], "deny");

    // 5. Boundary: legitimate edit on src/main.rs is allowed and marks dirty_code_edits
    let allow_src = run_hook_cmd(
        "pre-tool",
        "antigravity",
        &json!({
            "hookEventName": "PreToolUse",
            "cwd": root,
            "toolCall": {
                "name": "edit_file",
                "args": {
                    "Path": dir.join("src/main.rs").to_string_lossy(),
                    "Replacement": "fn main() { println!(\"v12\"); }"
                }
            }
        }),
    );
    assert_eq!(allow_src["decision"], "allow");

    // 6. Builtin stress alone does NOT satisfy PostInvocation when dirty_code_edits is non-empty
    let stress_out = testlab::mcp::dispatch_tool(
        "lab_run",
        &json!({"path": root, "tier": "stress", "variants": 1000}),
    )
    .unwrap();
    let stress_v: Value = serde_json::from_str(&stress_out).unwrap();
    assert_eq!(stress_v["ratchet"], "BUILTIN_ONLY_NO_ESCALATE");

    let post_after_stress = run_hook_cmd(
        "post-invoke",
        "antigravity",
        &json!({"hookEventName": "PostInvocation", "invocationNum": 1, "cwd": root}),
    );
    assert_eq!(
        post_after_stress["terminationBehavior"], "force_continue",
        "builtin stress must not clear dirty_code_edits"
    );

    // 7. Real fast run clears dirty_code_edits and allows PostInvocation to finish
    let fast_out = testlab::mcp::dispatch_tool(
        "lab_run",
        &json!({"path": root, "tier": "fast"}),
    )
    .unwrap();
    let fast_v: Value = serde_json::from_str(&fast_out).unwrap();
    assert_eq!(fast_v["status"], "PASS");

    let post_after_fast = run_hook_cmd(
        "post-invoke",
        "antigravity",
        &json!({"hookEventName": "PostInvocation", "invocationNum": 2, "cwd": root}),
    );
    assert!(
        post_after_fast.get("terminationBehavior").is_none(),
        "real fast run must clear dirty_code_edits: {post_after_fast}"
    );
}
