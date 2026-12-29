use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use testlab::hook::{handle_hook, HostFormat};
use testlab::mcp::{dispatch_tool, init_lab_with_options};
use testlab::models::EnforcementMode;
use testlab::scanner::{count_assertions, has_any_assertion, scan_content_anti_cheat_tiered};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("testlab_v190_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn optimize_ratchet_promotes_faster_blocks_regression_and_requires_evidence_for_parity() {
    let repo = temp_dir("opt");
    let hub = temp_dir("opt_hub");
    init_lab_with_options(
        &repo,
        Some("generic-cli"),
        true,
        EnforcementMode::Enforce,
        false,
        &[],
    )
    .unwrap();

    // Benchmark script sleeps according to mode.txt and outputs artifact.bin
    let py = r#"import time, pathlib
mode = pathlib.Path("mode.txt").read_text().strip()
if mode == "slow":
    time.sleep(0.70)
elif mode == "fast":
    time.sleep(0.005)
else:
    time.sleep(0.25)
print("ok")
"#;
    fs::write(repo.join("bench.py"), py).unwrap();
    fs::write(repo.join("mode.txt"), "base").unwrap();
    fs::write(repo.join("artifact.bin"), vec![b'a'; 1024]).unwrap();

    let base_raw = dispatch_tool(
        "lab_optimize",
        &json!({
            "path": repo.to_string_lossy(),
            "hub_dir": hub.to_string_lossy(),
            "action": "record_baseline",
            "target": "core_loop",
            "command": "python bench.py",
            "artifact_path": "artifact.bin",
            "runs": 3,
            "min_gain_pct": 25.0,
            "noise_pct": 50.0
        }),
    )
    .expect("record_baseline must succeed");
    let base: Value = serde_json::from_str(&base_raw).unwrap();
    assert_eq!(base["status"], "BASELINE_RECORDED");
    assert!(base["noise_pct"].as_f64().unwrap() >= 40.0);

    // Challenge returns playbook and champion targets
    let ch_raw = dispatch_tool(
        "lab_optimize",
        &json!({
            "path": repo.to_string_lossy(),
            "hub_dir": hub.to_string_lossy(),
            "action": "challenge",
            "target": "core_loop"
        }),
    )
    .unwrap();
    let ch: Value = serde_json::from_str(&ch_raw).unwrap();
    assert!(ch["must_beat_p50_ms"].as_f64().unwrap() >= 0.0);
    assert!(!ch["playbook"].as_array().unwrap().is_empty());

    // 1. Slower candidate -> REGRESSION_BLOCKED
    fs::write(repo.join("mode.txt"), "slow").unwrap();
    let reg_raw = dispatch_tool(
        "lab_optimize",
        &json!({
            "path": repo.to_string_lossy(),
            "hub_dir": hub.to_string_lossy(),
            "action": "submit",
            "target": "core_loop",
            "command": "python bench.py",
            "artifact_path": "artifact.bin",
            "runs": 3,
            "technique": "naive_loop"
        }),
    )
    .unwrap();
    let reg: Value = serde_json::from_str(&reg_raw).unwrap();
    assert_eq!(reg["status"], "REGRESSION_BLOCKED", "got {reg}");

    // 2. Parity WITHOUT attempts -> PARITY_UNPROVEN
    fs::write(repo.join("mode.txt"), "base").unwrap();
    let par0_raw = dispatch_tool(
        "lab_optimize",
        &json!({
            "path": repo.to_string_lossy(),
            "hub_dir": hub.to_string_lossy(),
            "action": "submit",
            "target": "core_loop",
            "command": "python bench.py",
            "artifact_path": "artifact.bin",
            "runs": 3,
            "technique": "unchanged"
        }),
    )
    .unwrap();
    let par0: Value = serde_json::from_str(&par0_raw).unwrap();
    assert_eq!(par0["status"], "PARITY_UNPROVEN", "got {par0}");

    // 3. Parity WITH 2 distinct measured attempts -> PARITY_VERIFIED
    let par2_raw = dispatch_tool(
        "lab_optimize",
        &json!({
            "path": repo.to_string_lossy(),
            "hub_dir": hub.to_string_lossy(),
            "action": "submit",
            "target": "core_loop",
            "command": "python bench.py",
            "artifact_path": "artifact.bin",
            "runs": 3,
            "technique": "kept_baseline",
            "attempts": [
                { "hypothesis": "loop_unroll", "result": "no gain", "p50_ms": 42.0 },
                { "hypothesis": "dict_cache", "result": "higher memory, same speed", "p50_ms": 41.5 }
            ]
        }),
    )
    .unwrap();
    let par2: Value = serde_json::from_str(&par2_raw).unwrap();
    assert_eq!(par2["status"], "PARITY_VERIFIED", "got {par2}");

    // 4. Faster + smaller artifact -> CHAMPION_PROMOTED & auto-published to Hub
    fs::write(repo.join("mode.txt"), "fast").unwrap();
    fs::write(repo.join("artifact.bin"), vec![b'a'; 512]).unwrap();
    let win_raw = dispatch_tool(
        "lab_optimize",
        &json!({
            "path": repo.to_string_lossy(),
            "hub_dir": hub.to_string_lossy(),
            "action": "submit",
            "target": "core_loop",
            "command": "python bench.py",
            "artifact_path": "artifact.bin",
            "runs": 3,
            "technique": "single_pass_regexset"
        }),
    )
    .unwrap();
    let win: Value = serde_json::from_str(&win_raw).unwrap();
    assert_eq!(win["status"], "CHAMPION_PROMOTED", "got {win}");

    let lessons_raw = dispatch_tool(
        "lab_hub",
        &json!({
            "hub_dir": hub.to_string_lossy(),
            "action": "lessons"
        }),
    )
    .unwrap();
    let lessons: Value = serde_json::from_str(&lessons_raw).unwrap();
    assert!(
        lessons["lessons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["technique"]
                .as_str()
                .unwrap_or("")
                .contains("single_pass_regexset")),
        "winning technique must auto-publish to Hub: {lessons}"
    );

    let _ = fs::remove_dir_all(&repo);
    let _ = fs::remove_dir_all(&hub);
}

#[test]
fn global_hub_cross_session_report_triggers_hook_alert_once_and_redacts_secrets() {
    let target = temp_dir("target_app");
    let hub = temp_dir("alert_hub");
    init_lab_with_options(
        &target,
        Some("generic-cli"),
        true,
        EnforcementMode::Enforce,
        false,
        &[],
    )
    .unwrap();
    let target_name = target.file_name().unwrap().to_str().unwrap().to_string();

    let rep_raw = dispatch_tool(
        "lab_hub",
        &json!({
            "hub_dir": hub.to_string_lossy(),
            "action": "report",
            "from_project": "HuyCa_Web",
            "target_project": target_name,
            "severity": "high",
            "title": "corpus fuzz missing --name",
            "evidence": format!("seen at C:\\Users\\alice\\secret and token {}{}", "ghp_", "123456789012345678901234567890")
        }),
    )
    .unwrap();
    let rep: Value = serde_json::from_str(&rep_raw).unwrap();
    let fid = rep["id"].as_str().unwrap().to_string();

    let inbox_raw = fs::read_to_string(hub.join("inbox.jsonl")).unwrap();
    assert!(
        !inbox_raw.contains("alice") && !inbox_raw.contains("ghp_1234567890"),
        "hub inbox must redact personal paths and tokens: {inbox_raw}"
    );

    // PreInvocation hook surfaces the new finding ONCE using hub_dir override in env?
    // Test direct helper via TESTLAB_HUB_DIR-free path: also verify handle_hook_with_hub.
    let payload = json!({
        "hookEventName": "PreInvocation",
        "invocationNum": 0,
        "initialNumSteps": 5,
        "cwd": target.to_string_lossy()
    })
    .to_string();
    let (out1, _) = testlab::hook::handle_hook_with_hub(
        "pre-invoke",
        HostFormat::Antigravity,
        &payload,
        Some(&hub),
    );
    assert!(
        out1.contains("TestLab Hub") && out1.contains("corpus fuzz missing --name"),
        "pre-invoke must surface cross-session finding: {out1}"
    );

    // Second invocation must be debounced (no repeated spam)
    let (out2, _) = testlab::hook::handle_hook_with_hub(
        "pre-invoke",
        HostFormat::Antigravity,
        &payload,
        Some(&hub),
    );
    assert_eq!(out2.trim(), "{}", "second pre-invoke must debounce hub alert: {out2}");

    // Resolve finding -> inbox for target_project has 0 open findings
    dispatch_tool(
        "lab_hub",
        &json!({
            "hub_dir": hub.to_string_lossy(),
            "action": "resolve",
            "id": fid,
            "resolution": "Added --name flag to CLI and MCP"
        }),
    )
    .unwrap();
    let open_raw = dispatch_tool(
        "lab_hub",
        &json!({
            "hub_dir": hub.to_string_lossy(),
            "action": "inbox",
            "target_project": target_name
        }),
    )
    .unwrap();
    let open: Value = serde_json::from_str(&open_raw).unwrap();
    assert_eq!(open["findings"].as_array().unwrap().len(), 0);

    let _ = fs::remove_dir_all(&target);
    let _ = fs::remove_dir_all(&hub);
}

#[test]
fn global_hub_lessons_and_directory_sync_merge_idempotently() {
    let hub_a = temp_dir("hub_a");
    let hub_b = temp_dir("hub_b");

    dispatch_tool(
        "lab_hub",
        &json!({
            "hub_dir": hub_a.to_string_lossy(),
            "action": "publish_lesson",
            "domain": "generic-cli",
            "stack": "rust",
            "title": "Single-pass WalkDir + per-lang RegexSet",
            "technique": "Avoid double WalkDir and skip non-matching language regexes",
            "measured_gain": "9.95x faster",
            "source_project": "TestLab"
        }),
    )
    .unwrap();

    // Sync twice -> still exactly 1 lesson in both hubs
    for _ in 0..2 {
        dispatch_tool(
            "lab_hub",
            &json!({
                "hub_dir": hub_a.to_string_lossy(),
                "action": "sync",
                "remote_dir": hub_b.to_string_lossy()
            }),
        )
        .unwrap();
    }

    let b_raw = dispatch_tool(
        "lab_hub",
        &json!({
            "hub_dir": hub_b.to_string_lossy(),
            "action": "lessons",
            "domain": "generic-cli"
        }),
    )
    .unwrap();
    let b: Value = serde_json::from_str(&b_raw).unwrap();
    assert_eq!(b["lessons"].as_array().unwrap().len(), 1, "got {b}");

    let _ = fs::remove_dir_all(&hub_a);
    let _ = fs::remove_dir_all(&hub_b);
}

#[test]
fn vps2_oss_fixes_gomega_testharness_and_multiline_unittest_skip() {
    // 1. Go Ginkgo/Gomega assertions (kubernetes-sigs/work-api)
    let go_gomega = r#"
var _ = Describe("Work", func() {
    It("reconciles", func() {
        Expect(err).NotTo(HaveOccurred())
        Eventually(checkReady).Should(Succeed())
    })
})
"#;
    assert!(has_any_assertion(go_gomega), "Gomega Expect/Eventually must count as assertion");
    assert!(
        count_assertions(go_gomega) >= 2,
        "expected >= 2 Gomega assertions, got {}",
        count_assertions(go_gomega)
    );

    // 2. WPT testharness.js shim (jsdom/whatwg-url) -> warn in Standard, block in Strict
    let wpt = "test.skip(name, func);\n";
    let (wb, ww) = scan_content_anti_cheat_tiered("test/testharness.js", wpt, false);
    assert!(wb.is_empty() && !ww.is_empty(), "testharness.js must warn in Standard: b={wb:?} w={ww:?}");
    assert!(!scan_content_anti_cheat_tiered("test/testharness.js", wpt, true).0.is_empty());

    // 3. Multiline @unittest.skip(\n "descriptive reason"\n) (dateutil)
    let py_ml_ok = concat!(
        "@unittest.skip(\n",
        "    \"Known failure on upstream tzdata\"\n",
        ")\n",
        "def test_tz(self): self.assertEqual(1, 1)\n",
    );
    let (pb, pw) = scan_content_anti_cheat_tiered("tests/test_tz.py", py_ml_ok, false);
    assert!(pb.is_empty() && !pw.is_empty(), "multiline descriptive unittest.skip must warn in Standard: b={pb:?} w={pw:?}");
    assert!(!scan_content_anti_cheat_tiered("tests/test_tz.py", py_ml_ok, true).0.is_empty());

    // Multiline @unittest.skip(\n "todo"\n) stays blocked in Standard
    let py_ml_bad = concat!(
        "@unittest.skip(\n",
        "    \"todo\"\n",
        ")\n",
        "def test_tz(self): self.assertEqual(1, 1)\n",
    );
    assert!(
        !scan_content_anti_cheat_tiered("tests/test_tz.py", py_ml_bad, false)
            .0
            .is_empty(),
        "multiline todo unittest.skip must stay blocked in Standard"
    );

    // Compile-time check that handle_hook signature remains untouched
    let _ = handle_hook;
}
