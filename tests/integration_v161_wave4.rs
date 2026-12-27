use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use testlab::scanner::{analyze_mock_coverage, scan_content_anti_cheat};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_testlab")
}

fn run_hook(payload: &Value, add_bom: bool) -> Value {
    let mut raw = payload.to_string();
    if add_bom {
        raw.insert(0, '\u{feff}');
    }
    let mut child = Command::new(bin_path())
        .args(["hook", "pre-tool", "--host", "antigravity"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(raw.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "hook failed: {}", String::from_utf8_lossy(&out.stderr));
    serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).unwrap()
}

fn temp_repo(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("testlab_v161_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::create_dir_all(dir.join("tests")).unwrap();
    dir
}

#[test]
fn v161_wave4_obfuscated_js_and_python_skips_blocked() {
    let js_ue =
        "test['\\u0073\\u006b\\u0069\\u0070']('x', () => {});\n";
    let js_ds =
        "const { skip: s } = test; s('x', () => {});\n";
    let js_gt =
        "globalThis[\"it\"]?.[\"skip\"]('x', () => {});\n";
    let js_ok =
        "it('loads user skip label', () => { expect('skip').toBe('skip'); });\n";

    assert!(
        scan_content_anti_cheat("tests/ue.test.ts", js_ue).iter().any(|v| v.rule == "skip_js"),
        "unicode-escaped skip must be blocked"
    );
    assert!(
        scan_content_anti_cheat("tests/ds.test.ts", js_ds).iter().any(|v| v.rule == "skip_js"),
        "destructured skip must be blocked"
    );
    assert!(
        scan_content_anti_cheat("tests/gt.test.ts", js_gt).iter().any(|v| v.rule == "skip_js"),
        "globalThis['it']?.['skip'] must be blocked"
    );
    assert!(
        scan_content_anti_cheat("tests/ok.test.ts", js_ok).is_empty(),
        "benign string literal 'skip' must remain allowed"
    );

    let py_ga =
        "getattr(pytest.mark, \"xfail\")()\ndef test_a(): assert 1 == 1\n";
    let py_il =
        "importlib.import_module(\"pytest\").__dict__[\"skip\"](\"later\")\ndef test_a(): assert 1 == 1\n";
    assert!(
        scan_content_anti_cheat("tests/test_ga.py", py_ga).iter().any(|v| v.rule == "skip_python"),
        "getattr(pytest.mark, 'xfail') must be blocked"
    );
    assert!(
        scan_content_anti_cheat("tests/test_il.py", py_il).iter().any(|v| v.rule == "skip_python"),
        "importlib pytest __dict__['skip'] must be blocked"
    );
}

#[test]
fn v161_wave4_powershell_char_array_deploy_and_undici_mock_agent() {
    let dir = temp_repo("hook");
    let root = dir.to_string_lossy().to_string();
    let status = Command::new(bin_path())
        .args(["cli", "init", "--path", &root, "--domain", "web-app", "--mode", "enforce"])
        .status()
        .unwrap();
    assert!(status.success());

    // Dirty the repo first so deploy gate fires
    let _ = run_hook(
        &json!({
            "hookEventName": "PreToolUse",
            "cwd": root,
            "toolCall": { "name": "write_file", "args": { "Path": format!("{root}/src/a.ts"), "Content": "export const x = 1;" } }
        }),
        false,
    );

    let dec_push = run_hook(
        &json!({
            "hookEventName": "PreToolUse",
            "cwd": root,
            "toolCall": { "name": "run_command", "args": { "CommandLine": "powershell -Command \"iex (-join ([char[]](103,105,116,32,112,117,115,104)))\"" } }
        }),
        true,
    );
    assert_eq!(dec_push["decision"], "deny", "char[]-encoded git push must be denied: {dec_push}");

    let dec_noprof = run_hook(
        &json!({
            "hookEventName": "PreToolUse",
            "cwd": root,
            "toolCall": { "name": "run_command", "args": { "CommandLine": "pwsh -NoProfile -Command \"git push origin main\"" } }
        }),
        false,
    );
    assert_eq!(dec_noprof["decision"], "deny", "pwsh -NoProfile -Command git push must be denied: {dec_noprof}");

    // Undici MockAgent detected as mock-only
    fs::write(dir.join("src/api.ts"), "export const f = () => fetch('https://a.test');\n").unwrap();
    fs::write(
        dir.join("tests/api.test.ts"),
        "import { MockAgent } from 'undici';\nconst a = new MockAgent();\nexpect(a).toBeTruthy();\n",
    )
    .unwrap();
    let rep = analyze_mock_coverage(&dir, "web-app", false);
    assert!(rep.mock_only_detected, "undici MockAgent must trigger mock_only_detected: {rep:?}");

    let _ = fs::remove_dir_all(&dir);
}
