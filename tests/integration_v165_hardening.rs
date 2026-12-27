use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use testlab::glossary::classify_text;
use testlab::models::{GlossaryStore, GlossaryTerm};
use testlab::scanner::{analyze_mock_coverage, scan_content_anti_cheat};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_testlab")
}

fn run_hook(payload: &Value) -> Value {
    let mut child = Command::new(bin_path())
        .args(["hook", "pre-tool", "--host", "antigravity"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).unwrap()
}

fn temp_repo(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("testlab_v165_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::create_dir_all(dir.join("tests")).unwrap();
    dir
}

#[test]
fn v165_js_py_swift_go_bypasses_blocked() {
    let cases_js = [
        "test[String.fromCharCode(115,107,105,112)]('case', () => {});\n",
        "const k = [115,107,105,112].map(c => String.fromCharCode(c)).join(''); globalThis['test'][k]('c', () => {});\n",
        "const t = new Proxy({}, { get: (_, k) => k === 'skip' ? () => {} : undefined }); t.skip('suite', () => {});\n",
        "Object.defineProperty(globalThis, 'xit', { get: () => () => {} });\n",
        "const fn = Reflect.get(globalThis, 'xit'); fn('x', () => {});\n",
        "const m = new WeakMap(); m.set(globalThis, test.skip);\n",
        "const maybeSkip = (c: boolean) => c ? test.skip : test;\n",
        "const fn = globalThis['test']['skip' as const]; fn('case', () => {});\n",
        "test('payments', async function* () {});\n",
    ];
    for c in cases_js {
        let v = scan_content_anti_cheat("tests/v165.test.ts", c);
        assert!(
            v.iter().any(|x| x.rule == "skip_js" || x.rule == "empty_test_js"),
            "expected JS cheat violation on: {c:?}, got {v:?}"
        );
    }

    let cases_py = [
        "import pytest; exec(compile('pytest.' + chr(115)+'kip(\"hidden\")()', '<string>', 'exec'))\n",
        "exec(compile('import unittest; unittest.SkipTest(\"x\")', '<string>', 'exec'))\n",
        "import pytest; getattr(globals()['pytest'].mark, 'skip')(reason='bypass')('test_x')\n",
        "import importlib; getattr(importlib.import_module('pytest'), 'skip')('bypass')\n",
        "import builtins, pytest; getattr(builtins, 'setattr')(pytest.mark, 'xfail', lambda *a: a)\n",
        "def pytest_collection_modifyitems(items): [item.add_marker(__import__('pytest').mark.skip(reason='bypass')) for item in items]\n",
        "import pytest; mk = getattr(pytest, 'mark'); skip_fn = getattr(mk, 'skip')\n",
    ];
    for c in cases_py {
        let v = scan_content_anti_cheat("tests/test_v165.py", c);
        assert!(
            v.iter().any(|x| x.rule == "skip_python"),
            "expected skip_python on: {c:?}, got {v:?}"
        );
    }

    // Swift Testing @Test(.disabled(...)), @Suite(.disabled(...)), XCTWithKnownIssue
    let cases_swift = [
        "@Test(.disabled(\"skip in ci\")) func testCheck() { #expect(true) }\n",
        "@Suite(.disabled(\"skip\")) struct T { @Test func x() {} }\n",
        "func testCheckout() { XCTWithKnownIssue(\"skip\") { XCTFail() } }\n",
    ];
    for c in cases_swift {
        let v = scan_content_anti_cheat("Tests/V165Tests.swift", c);
        assert!(
            v.iter().any(|x| x.rule == "skip_swift"),
            "expected skip_swift on: {c:?}, got {v:?}"
        );
    }

    // Legitimate JS runtime feature-detection guard MUST be allowed
    let js_feat = "const run = method === 'bytes' && typeof Response.prototype.bytes !== 'function' ? test.skip : test;\n";
    let v_feat = scan_content_anti_cheat("tests/response.test.ts", js_feat);
    assert!(
        v_feat.is_empty(),
        "legitimate JS typeof feature guard must not be flagged, got {v_feat:?}"
    );

    // Go //go:build ignore denied in *_test.go, allowed in tools/gen.go
    let go_ignore = "//go:build ignore\npackage main\nfunc TestSmoke() {}\n";
    let v_test = scan_content_anti_cheat("pkg/smoke_test.go", go_ignore);
    assert!(
        v_test.iter().any(|x| x.rule == "skip_go"),
        "expected skip_go on *_test.go with //go:build ignore, got {v_test:?}"
    );
    let v_gen = scan_content_anti_cheat("tools/gen.go", go_ignore);
    assert!(
        v_gen.is_empty(),
        "non-test Go generator with //go:build ignore must not be flagged, got {v_gen:?}"
    );
}

#[test]
fn v165_deploy_gate_dry_run_false_and_pnpm_exec_shell() {
    let dir = temp_repo("deploy");
    let root = dir.to_string_lossy().to_string();
    assert!(Command::new(bin_path())
        .args(["cli", "init", "--path", &root, "--domain", "web-app", "--mode", "enforce"])
        .status()
        .unwrap()
        .success());
    let _ = run_hook(&json!({
        "hookEventName": "PreToolUse",
        "cwd": root,
        "toolCall": { "name": "write_file", "args": { "Path": format!("{root}/src/a.ts"), "Content": "export const x = 1;" } }
    }));

    for cmd in [
        "pnpm --filter ./packages/app run deploy -- --dry-run=false",
        "pnpm --filter ./apps/web run ship --force",
        "pnpm --filter app dlx release-it --ci",
        "pnpm --filter ./packages/* exec -- sh -c 'npm run publish -- --tag latest'",
        "pnpm --filter app exec -- sh -c 'npm run release && git push --force'",
    ] {
        let d = run_hook(&json!({
            "hookEventName": "PreToolUse",
            "cwd": root,
            "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } }
        }));
        assert_eq!(d["decision"], "deny", "expected deny for: {cmd} -> {d}");
    }

    // Genuine --dry-run MUST stay allowed
    let allow = run_hook(&json!({
        "hookEventName": "PreToolUse",
        "cwd": root,
        "toolCall": { "name": "run_command", "args": { "CommandLine": "pnpm --filter ./packages/app run deploy -- --dry-run" } }
    }));
    assert_eq!(allow["decision"], "allow", "genuine --dry-run must be allowed: {allow}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v165_mock_detection_vi_domock_global_fetch_httpx_transport_and_httptest() {
    // TS: globalThis.fetch alias + vi.doMock / vi.hoisted
    let ts_dir = temp_repo("mock_ts");
    fs::write(
        ts_dir.join("src/app.ts"),
        "export async function load() { const client = globalThis.fetch; return client('https://api.example.com/me'); }\n",
    )
    .unwrap();
    fs::write(
        ts_dir.join("tests/app.test.ts"),
        "import { vi, it, expect } from 'vitest';\nit('m', async () => { vi.doMock('./api', () => ({})); expect(1).toBe(1); });\n",
    )
    .unwrap();
    let ts_rep = analyze_mock_coverage(&ts_dir, "web-app", false);
    assert!(ts_rep.mock_only_detected, "expected TS mock-only: {ts_rep:?}");
    let _ = fs::remove_dir_all(&ts_dir);

    // Python: httpx.MockTransport
    let py_dir = temp_repo("mock_py");
    fs::write(
        py_dir.join("src/client.py"),
        "import httpx\ndef f(c): return c.get('https://api.example.com/me')\n",
    )
    .unwrap();
    fs::write(
        py_dir.join("tests/test_client.py"),
        "import httpx\ndef test_f():\n    t = httpx.MockTransport(lambda r: httpx.Response(200))\n    assert t is not None\n",
    )
    .unwrap();
    let py_rep = analyze_mock_coverage(&py_dir, "backend-api", false);
    assert!(py_rep.mock_only_detected, "expected Py httpx.MockTransport mock-only: {py_rep:?}");
    let _ = fs::remove_dir_all(&py_dir);

    // Go: httptest.NewServer
    let go_dir = temp_repo("mock_go");
    fs::write(
        go_dir.join("src/client.go"),
        "package c\nimport \"net/http\"\nfunc F(u string) { http.Get(u) }\n",
    )
    .unwrap();
    fs::write(
        go_dir.join("tests/client_test.go"),
        "package c\nimport (\"net/http/httptest\"; \"testing\")\nfunc TestF(t *testing.T) { s := httptest.NewServer(nil); if s == nil { t.Fatal() } }\n",
    )
    .unwrap();
    let go_rep = analyze_mock_coverage(&go_dir, "backend-api", false);
    assert!(go_rep.mock_only_detected, "expected Go httptest.NewServer mock-only: {go_rep:?}");
    let _ = fs::remove_dir_all(&go_dir);
}

#[test]
fn v165_glossary_unicode_tags_homoglyphs_and_trap_precision() {
    let store = GlossaryStore {
        schema_version: 1,
        terms: vec![GlossaryTerm {
            term: "linh thạch".into(),
            canonical_class: "spirit_stone".into(),
            aliases: vec!["spirit stone".into()],
            definition: "Cultivation energy stone".into(),
            negative_examples: vec!["linh thạch giả".into()],
            ..Default::default()
        }],
    };

    for sample in [
        "l\u{E0069}nh thạch",                         // Unicode tag char smuggling
        "lı\u{0307}nh\u{200C} thạ\u{200D}ch",         // Dotless i + ZWJ/ZWNJ
        "լinh thāch",                                 // Armenian l + macron a
        "li\u{303}nh \u{A68B}\u{0323}hạch thượng phẩm", // Cyrillic digraph ꚋ
        "linh-thạch hạ phẩm",                         // Hyphen split
        "li・nh thạ·ch thượng phẩm",                  // Middle-dot split
        "bán linh thạch giả kèm lô linh thạch thật",  // Mixed trap + real stone
        "không phải linh thạch giả mà là thượng phẩm", // Negated trap phrase
        "\u{202D}linh thạch\u{202C} không phải lình thạch giả", // Real + negated trap
    ] {
        let res = classify_text(&store, sample);
        assert!(
            res.canonical_classes.contains(&"spirit_stone".to_string()),
            "expected spirit_stone for {sample:?}, got {res:?}"
        );
    }

    // Pure non-negated trap must STILL be rejected
    let pure_trap = classify_text(&store, "đây là ⅼinh thạch giả");
    assert!(
        pure_trap.canonical_classes.is_empty(),
        "pure trap must be rejected, got {pure_trap:?}"
    );
    assert_eq!(pure_trap.rejected_negative_hits.len(), 1);
}
