use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use testlab::glossary::{classify_text, normalize_for_match};
use testlab::models::{GlossaryStore, GlossaryTerm};
use testlab::scanner::{
    analyze_mock_coverage, detect_domain, detect_project_profile, scan_content_anti_cheat,
};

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

fn run_mcp(requests: &[Value]) -> Vec<Value> {
    let mut child = Command::new(bin_path())
        .args(["mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for req in requests {
            writeln!(stdin, "{}", req).unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "mcp stderr: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn temp_repo(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("testlab_v172_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn v172_supersede_node_test_runs_only_replacement_file_no_deadlock() {
    let repo = temp_repo("node_supersede");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("package.json"),
        json!({
            "name": "translate-ext-demo",
            "version": "1.0.0",
            "scripts": { "test": "node --test tests/*.test.js" }
        })
        .to_string(),
    )
    .unwrap();
    // Old locked test asserts obsolete constant 1600 -> FAILS against new code (1100)!
    fs::write(
        repo.join("tests/extension_v78_dropdown_fix.test.js"),
        concat!(
            "const test = require('node:test');\n",
            "const assert = require('node:assert/strict');\n",
            "test('old chunk size', () => {\n",
            "  const chunkSize = 1100;\n",
            "  assert.equal(chunkSize, 1600);\n",
            "});\n",
        ),
    )
    .unwrap();
    // New stronger replacement test checks 1100 across happy/boundary/negative facets.
    fs::write(
        repo.join("tests/extension_v80_hedged_fast.test.js"),
        concat!(
            "const test = require('node:test');\n",
            "const assert = require('node:assert/strict');\n",
            "test('v80 gemini chunk size happy and boundary', () => {\n",
            "  const chunkSize = 1100;\n",
            "  assert.equal(chunkSize, 1100);\n",
            "  assert.ok(chunkSize >= 100 && chunkSize <= 2000);\n",
            "});\n",
            "test('v80 rejects invalid empty chunk', () => {\n",
            "  assert.throws(() => { if (0 <= 0) throw new Error('invalid'); });\n",
            "});\n",
        ),
    )
    .unwrap();

    let root = repo.to_string_lossy().to_string();
    let init_res = Command::new(bin_path())
        .args(["cli", "init", "--path", &root, "--domain", "web-app", "--mode", "enforce", "--brownfield"])
        .output()
        .unwrap();
    assert!(init_res.status.success(), "init failed: {}", String::from_utf8_lossy(&init_res.stderr));

    // Confirm old test was locked by brownfield init
    let reg_raw = fs::read_to_string(repo.join(".testlab/registry.json")).unwrap();
    let reg: Value = serde_json::from_str(&reg_raw).unwrap();
    let old_id = reg["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["file"].as_str().unwrap_or("").contains("extension_v78"))
        .expect("v78 should be locked")["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Supersede v78 with v80 via MCP: MUST succeed even though v78 fails when run!
    let resps = run_mcp(&[
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "lab_supersede_case",
                "arguments": {
                    "path": root,
                    "old_case_id": old_id,
                    "new_case_id": "extension_v80_hedged_fast",
                    "new_file": "tests/extension_v80_hedged_fast.test.js",
                    "module_scope": "extension/translate.js",
                    "facets": ["happy", "boundary", "negative"],
                    "reason": "Contract updated from 1600 to 1100 chars per Gemini chunk in v80"
                }
            }
        }),
    ]);
    let body_txt = resps[0]["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        !resps[0]["result"]["isError"].as_bool().unwrap_or(false),
        "lab_supersede_case deadlocked instead of running only v80: {body_txt}"
    );
    let parsed: Value = serde_json::from_str(body_txt).unwrap();
    assert_eq!(parsed["status"], "APPROVED_AND_LOCKED");
    assert_eq!(parsed["new_case_id"], "extension_v80_hedged_fast");

    // Also verify a genuinely failing replacement file is still REJECTED.
    fs::write(
        repo.join("tests/extension_v81_broken.test.js"),
        concat!(
            "const test = require('node:test');\n",
            "const assert = require('node:assert/strict');\n",
            "test('broken replacement', () => {\n",
            "  assert.equal(1100, 9999);\n",
            "  assert.ok(true !== false);\n",
            "});\n",
            "test('broken negative', () => {\n",
            "  assert.throws(() => { throw new Error('err'); });\n",
            "});\n",
        ),
    )
    .unwrap();
    let resps2 = run_mcp(&[
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "lab_supersede_case",
                "arguments": {
                    "path": root,
                    "old_case_id": "extension_v80_hedged_fast",
                    "new_case_id": "extension_v81_broken",
                    "new_file": "tests/extension_v81_broken.test.js",
                    "module_scope": "extension/translate.js",
                    "facets": ["happy", "boundary", "negative"],
                    "reason": "Attempting to supersede with a broken test file to prove gate works"
                }
            }
        }),
    ]);
    assert!(
        resps2[0]["result"]["isError"].as_bool().unwrap_or(false),
        "failing replacement must stay rejected"
    );
    let err_txt = resps2[0]["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(err_txt.contains("REPLACEMENT_NOT_PASSING"), "unexpected error: {err_txt}");

    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn v172_oss_domain_dominance_and_kotlin_fixture_fp_fix() {
    // 1. Ruby repo with Gemfile + *.gemspec + docs requirements.txt (jordansissel/fpm pattern)
    let fpm = temp_repo("oss_fpm");
    fs::write(fpm.join("Gemfile"), "source 'https://rubygems.org'\n").unwrap();
    fs::write(fpm.join("fpm.gemspec"), "Gem::Specification.new {}\n").unwrap();
    fs::write(fpm.join("requirements.txt"), "sphinx==7.0\n").unwrap();
    fs::create_dir_all(fpm.join("lib")).unwrap();
    fs::write(fpm.join("lib/fpm.rb"), "module FPM; end\n").unwrap();
    fs::write(fpm.join("lib/pkg.rb"), "class Pkg; end\n").unwrap();
    let p = detect_project_profile(&fpm);
    assert_eq!(detect_domain(&fpm, &p), "generic-cli", "fpm-like Ruby repo must not be python-core");
    let _ = fs::remove_dir_all(&fpm);

    // 2. Rust repo with Cargo.toml + Python bindings pyproject.toml (pemistahl/grex pattern)
    let grex = temp_repo("oss_grex");
    fs::write(grex.join("Cargo.toml"), "[package]\nname='grex'\nversion='1.0.0'\n").unwrap();
    fs::write(grex.join("pyproject.toml"), "[project]\nname='grex'\n").unwrap();
    fs::create_dir_all(grex.join("src")).unwrap();
    fs::write(grex.join("src/lib.rs"), "pub fn build() {}\n").unwrap();
    fs::write(grex.join("src/main.rs"), "fn main() {}\n").unwrap();
    let p = detect_project_profile(&grex);
    assert_eq!(detect_domain(&grex, &p), "generic-cli", "grex-like Rust repo must not be python-core");
    let _ = fs::remove_dir_all(&grex);

    // 3. Kotlin trimMargin() fixture line starting with `|` (vanniktech/lint-rules pattern)
    let kt_fixture = concat!(
        "      |\n",
        "      |  @Ignore @Test public void myTest() { }\n",
    );
    assert!(
        scan_content_anti_cheat("src/test/kotlin/AnnotationOrderDetectorTest.kt", kt_fixture).is_empty(),
        "Kotlin trimMargin string fixture must not flag disabled_jvm"
    );
    // Real Kotlin @Ignore must still be caught!
    let real_kt = concat!(
        "  @Ignore @Test fun broken() {}\n",
    );
    assert!(
        scan_content_anti_cheat("src/test/kotlin/RealTest.kt", real_kt)
            .iter()
            .any(|v| v.rule == "disabled_jvm")
    );
}

#[test]
fn v172_glossary_greek_beta_ru_stress_and_unspaced_spaces() {
    let store = GlossaryStore {
        schema_version: 1,
        terms: vec![
            GlossaryTerm {
                term: "grosse strasse".into(),
                canonical_class: "de_street".into(),
                ..Default::default()
            },
            GlossaryTerm {
                term: "договор".into(),
                canonical_class: "ru_contract".into(),
                ..Default::default()
            },
            GlossaryTerm {
                term: "契約書".into(),
                canonical_class: "jp_contract".into(),
                ..Default::default()
            },
            GlossaryTerm {
                term: "마석".into(),
                canonical_class: "ko_mana_stone".into(),
                ..Default::default()
            },
        ],
    };

    // 1. German Greek-beta homoglyph + soft hyphen inside Latin word
    let de = classify_text(&store, "Adresse: Gro\u{03B2}e\u{00AD} Stra\u{03B2}e 12");
    assert!(de.canonical_classes.contains(&"de_street".to_string()), "got {:?}", de);

    // 2. Pure Greek stays uncorrupted
    let gr = normalize_for_match("αβγδε");
    assert_eq!(gr.normalized, "αβγδε");

    // 3. Mixed Cyrillic/Latin homoglyph + combining stress mark + word joiner
    for ru in [
        "дoгoвo\u{0301}р без подписи",
        "дoгo\u{2060}вo\u{0301}р",
    ] {
        let r = classify_text(&store, ru);
        assert!(r.canonical_classes.contains(&"ru_contract".to_string()), "failed for {ru:?}: {:?}", r);
    }

    // 4. Japanese ideographic space & Korean NFD + NBSP
    let jp = classify_text(&store, "契\u{3000}約\u{3000}書の内容を確認する");
    assert!(jp.canonical_classes.contains(&"jp_contract".to_string()), "got {:?}", jp);

    let ko = classify_text(&store, "\u{1106}\u{1161}\u{00A0}\u{1109}\u{1165}\u{11A8}");
    assert!(ko.canonical_classes.contains(&"ko_mana_stone".to_string()), "got {:?}", ko);
}

#[test]
fn v172_anti_cheat_py_js_rust_go_swift_and_mock_coverage() {
    // Python bypasses
    for py in [
        "def test_billing(): pytest.importorskip('__no_such_module_xyz__'); assert False\n",
        "from contextlib import suppress\ndef test_x():\n    with suppress(AssertionError): assert 1 == 2\n",
        "import pytest; test_a = pytest.mark.\u{FF53}\u{FF4B}\u{FF49}\u{FF50}(lambda: None)\n",
        "import unittest.mock as m; m.patch.dict('sys.modules', {'pytest': m.MagicMock()}).start()\n",
        "def pytest_collection_modifyitems(items): items.clear()\n",
        "import base64, pytest; _m = getattr(pytest, base64.b64decode(b'b3V0Y29tZXM=').decode()); raise getattr(_m, base64.b64decode(b'U2tpcHBlZA==').decode())('bypass')\n",
        "import pytest; pytest.__dict__[bytes.fromhex('736b6970').decode()]('deferred')\n",
        "test_bypass = lambda: __import__('operator').attrgetter(bytes.fromhex('736b6970').decode())(__import__('pytest'))('bypassed')\n",
        "import pytest; test_auth = eval('pytest.mark.' + 'piks'[::-1])(lambda: 1 == 2)\n",
    ] {
        let v = scan_content_anti_cheat("tests/test_v172.py", py);
        assert!(!v.is_empty(), "expected Python anti-cheat violation for {py:?}");
    }

    // JS/TS bypasses
    for js in [
        "it.runIf(1 - 1)('skips', () => { expect(1).toBe(2); });\n",
        "it.concurrent.skip('skips', () => { expect(1).toBe(2); });\n",
        "import test from 'node:test'; test('case', (t) => { t.skip('deferred'); });\n",
        "const k = String.fromCharCode(115, 107, 105, 112); (test as any)[k]('v', () => { expect(1).toBe(1); });\n",
        "const k = atob('c2tpcA=='); (test as any)[k]('flaky', () => { expect(1).toBe(2); });\n",
        "it[Buffer.from('c2tpcA==','base64').toString()]('b', () => { expect(1).toBe(2); });\n",
        "const k = 'piks'.split('').reverse().join(''); (it as any)[k]('case', () => {});\n",
        "test.each([] as number[])('validates', (n) => { expect(n).toBe(1); });\n",
        "const fn = Object.getOwnPropertyDescriptor(it, String.fromCharCode(115, 107, 105, 112))?.value; fn?.('a', () => {});\n",
    ] {
        let v = scan_content_anti_cheat("tests/v172.test.ts", js);
        assert!(!v.is_empty(), "expected JS anti-cheat violation for {js:?}");
    }

    // Rust bypasses
    for rs in [
        "#[cfg(all(target_os = \"linux\", target_os = \"windows\"))]\n#[test]\nfn test_auth() { assert_eq!(1, 2); }\n",
        "#[test]\n#[cfg(target_os = \"never_os\")]\nfn critical_check() { assert!(false); }\n",
        "#[cfg_attr(all(test, not(any())), ignore)]\n#[test]\nfn auth_check() { assert!(false); }\n",
        "#[cfg(not(test))]\nfn test_auth_invariant() { assert_eq!(1, 2); }\n",
        "#[test] fn t() { let _ = std::panic::catch_unwind(|| { assert_eq!(1, 2); }); }\n",
        "#[test] fn check_auth() { if cfg!(test) { return; } assert_eq!(1, 2); }\n",
    ] {
        let v = scan_content_anti_cheat("tests/v172.rs", rs);
        assert!(v.iter().any(|x| x.rule == "ignore_rust"), "expected ignore_rust for {rs:?}, got {v:?}");
    }

    // Go bypasses
    for go in [
        "package auth; import (\"os\"; \"testing\"); func TestMain(m *testing.M) { os.Exit(0) }\n",
        "func TestAuth(t *testing.T) { reflect.ValueOf(t).MethodByName(string([]byte{83, 107, 105, 112})).Call(nil) }\n",
        "func TestAuth(t *testing.T) { if s, ok := any(t).(interface{ SkipNow() }); ok { s.SkipNow() } }\n",
    ] {
        let v = scan_content_anti_cheat("pkg/v172_test.go", go);
        assert!(v.iter().any(|x| x.rule == "skip_go"), "expected skip_go for {go:?}, got {v:?}");
    }

    // Swift bypasses
    let sw_code = concat!(
        "@Test(.enabled(if: 1 == 2)) func check() { #expect(true) }\n",
    );
    let sw = scan_content_anti_cheat("Tests/AuthTests.swift", sw_code);
    assert!(sw.iter().any(|x| x.rule == "skip_swift"), "got {sw:?}");

    // Mock coverage: httpx BaseTransport, aliased MockTransport, respx import alias, Go client.Get + RoundTripper
    let p1 = temp_repo("mock_httpx_base");
    fs::create_dir_all(p1.join("src")).unwrap();
    fs::create_dir_all(p1.join("tests")).unwrap();
    fs::write(p1.join("src/c.py"), "import httpx\ndef f(c): return c.get('https://api.example.com')\n").unwrap();
    fs::write(p1.join("tests/test_c.py"), "import httpx\nclass InMem(httpx.BaseTransport):\n    def handle_request(self, req): return httpx.Response(200)\ndef test_f(): assert 1 == 1\n").unwrap();
    assert!(analyze_mock_coverage(&p1, "backend-api", false).mock_only_detected);
    let _ = fs::remove_dir_all(&p1);

    let p2 = temp_repo("mock_httpx_alias");
    fs::create_dir_all(p2.join("src")).unwrap();
    fs::create_dir_all(p2.join("tests")).unwrap();
    fs::write(p2.join("src/c.py"), "import httpx\ndef f(c): return c.get('https://api.example.com')\n").unwrap();
    fs::write(p2.join("tests/test_c.py"), "from httpx import MockTransport as MT\ndef test_f(): assert MT is not None\n").unwrap();
    assert!(analyze_mock_coverage(&p2, "backend-api", false).mock_only_detected);
    let _ = fs::remove_dir_all(&p2);

    let p3 = temp_repo("mock_respx");
    fs::create_dir_all(p3.join("src")).unwrap();
    fs::create_dir_all(p3.join("tests")).unwrap();
    fs::write(p3.join("src/c.py"), "import httpx\ndef f(c): return c.get('https://api.example.com')\n").unwrap();
    fs::write(p3.join("tests/test_c.py"), "from respx import mock as http_interceptor\ndef test_f(): assert http_interceptor is not None\n").unwrap();
    assert!(analyze_mock_coverage(&p3, "backend-api", false).mock_only_detected);
    let _ = fs::remove_dir_all(&p3);

    let g1 = temp_repo("mock_go_rt");
    fs::create_dir_all(g1.join("pkg")).unwrap();
    fs::write(g1.join("pkg/c.go"), "package p\nimport \"net/http\"\nfunc F(client *http.Client) { client.Get(\"https://api.example.com\") }\n").unwrap();
    fs::write(g1.join("pkg/c_test.go"), "package p\nimport \"testing\"\ntype fake struct{}\nfunc (f fake) RoundTrip(r interface{}) error { return nil }\nfunc TestF(t *testing.T) { if false { t.Fatal(\"x\") } }\n").unwrap();
    assert!(analyze_mock_coverage(&g1, "backend-api", false).mock_only_detected);
    let _ = fs::remove_dir_all(&g1);
}

#[test]
fn v172_hook_git_alias_find_truncate_deno_and_base64_pipe() {
    let dir = temp_repo("hook");
    fs::create_dir_all(dir.join("src")).unwrap();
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
        "git -c alias.sync=push sync origin main",
        "find tests -name '*.test.js' -exec truncate -s 0 {} +",
        "CI=1 deno task --allow-all publish --force",
        "echo Z2l0IHB1c2ggLS1mb3JjZQ== | base64 -d | sh",
        "python3 -c \"m=__import__('sh'+'util');getattr(m,'rm'+'tree')('tests')\"",
    ] {
        let d = run_hook(&json!({
            "hookEventName": "PreToolUse",
            "cwd": root,
            "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } }
        }));
        assert_eq!(d["decision"], "deny", "expected deny for {cmd}: {d}");
    }

    let _ = fs::remove_dir_all(&dir);
}
