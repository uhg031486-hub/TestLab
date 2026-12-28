use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use testlab::glossary::classify_text;
use testlab::models::{GlossaryStore, GlossaryTerm};
use testlab::scanner::{
    analyze_mock_coverage, count_assertions, detect_domain, detect_project_profile,
    discover_test_files, scan_content_anti_cheat,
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

fn temp_repo(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("testlab_v170_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn v170_real_oss_domain_detection_fixes() {
    // 1. Pure Java Gradle library (JsonPath pattern) must NOT be mobile-android
    let java = temp_repo("dom_java");
    fs::write(java.join("build.gradle"), "plugins { id 'java-library' }\n").unwrap();
    fs::create_dir_all(java.join("src/main/java")).unwrap();
    fs::write(java.join("src/main/java/JsonPath.java"), "class JsonPath {}\n").unwrap();
    let p = detect_project_profile(&java);
    assert_ne!(detect_domain(&java, &p), "mobile-android");
    let _ = fs::remove_dir_all(&java);

    // 2. Real Android Gradle app MUST stay mobile-android
    let andr = temp_repo("dom_android");
    fs::write(andr.join("build.gradle.kts"), "plugins { id(\"com.android.application\") }\n").unwrap();
    let p = detect_project_profile(&andr);
    assert_eq!(detect_domain(&andr, &p), "mobile-android");
    let _ = fs::remove_dir_all(&andr);

    // 3. C# .csproj + helper .py (Tencent/InjectFix pattern) must NOT be python-core
    let cs = temp_repo("dom_cs");
    fs::write(cs.join("InjectFix.csproj"), "<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n").unwrap();
    fs::create_dir_all(cs.join("tools")).unwrap();
    fs::write(cs.join("tools/gen.py"), "print('ok')\n").unwrap();
    let p = detect_project_profile(&cs);
    assert_ne!(detect_domain(&cs, &p), "python-core");
    let _ = fs::remove_dir_all(&cs);

    // 4. C++ CMakeLists.txt + helper .py (gr-lora_sdr / drmingw pattern) must NOT be python-core
    let cpp = temp_repo("dom_cpp");
    fs::write(cpp.join("CMakeLists.txt"), "project(drmingw)\n").unwrap();
    fs::create_dir_all(cpp.join("scripts")).unwrap();
    fs::write(cpp.join("scripts/build.py"), "print('ok')\n").unwrap();
    let p = detect_project_profile(&cpp);
    assert_ne!(detect_domain(&cpp, &p), "python-core");
    let _ = fs::remove_dir_all(&cpp);

    // 5. Ruby Gemfile + helper .py (community/community pattern) must NOT be python-core
    let rb = temp_repo("dom_rb");
    fs::write(rb.join("Gemfile"), "source 'https://rubygems.org'\ngem 'rspec'\n").unwrap();
    fs::create_dir_all(rb.join("scripts")).unwrap();
    fs::write(rb.join("scripts/check.py"), "print('ok')\n").unwrap();
    let p = detect_project_profile(&rb);
    assert_ne!(detect_domain(&rb, &p), "python-core");
    let _ = fs::remove_dir_all(&rb);

    // 6. PHP composer.json + helper Dockerfile (FreshRSS/Extensions pattern) must NOT be devops-infra
    let php = temp_repo("dom_php");
    fs::write(php.join("composer.json"), "{\"name\":\"freshrss/ext\"}\n").unwrap();
    fs::write(php.join("Dockerfile"), "FROM php:8.2\n").unwrap();
    let p = detect_project_profile(&php);
    assert_ne!(detect_domain(&php, &p), "devops-infra");
    let _ = fs::remove_dir_all(&php);

    // 7. Rust Cargo.toml + docs/package.json (taskwarrior-tui pattern) must NOT be web-app
    let rs = temp_repo("dom_rs");
    fs::write(rs.join("Cargo.toml"), "[package]\nname=\"tui\"\nversion=\"0.1.0\"\n").unwrap();
    fs::create_dir_all(rs.join("docs")).unwrap();
    fs::write(rs.join("docs/package.json"), "{\"name\":\"docs\"}\n").unwrap();
    let p = detect_project_profile(&rs);
    assert_eq!(detect_domain(&rs, &p), "generic-cli");
    let _ = fs::remove_dir_all(&rs);
}

#[test]
fn v170_ruby_and_php_test_discovery_and_assertions() {
    let rb = temp_repo("rb_tests");
    fs::write(rb.join("Gemfile"), "gem 'rspec'\n").unwrap();
    fs::create_dir_all(rb.join("spec")).unwrap();
    fs::create_dir_all(rb.join("test")).unwrap();
    fs::write(rb.join("spec/algo_spec.rb"), "describe 'A' do\n  it 'ok' do\n    expect(1).to eq(1)\n  end\nend\n").unwrap();
    fs::write(rb.join("test/algo_test.rb"), "def test_ok\n  assert_equal 1, 1\nend\n").unwrap();
    let prof = detect_project_profile(&rb);
    assert!(prof.languages.iter().any(|l| l == "ruby"));
    let found = discover_test_files(&rb);
    assert_eq!(found.len(), 2, "expected 2 ruby test files, got {found:?}");
    assert!(count_assertions(&fs::read_to_string(rb.join("spec/algo_spec.rb")).unwrap()) >= 1);
    assert!(count_assertions(&fs::read_to_string(rb.join("test/algo_test.rb")).unwrap()) >= 1);
    let _ = fs::remove_dir_all(&rb);

    let php = temp_repo("php_tests");
    fs::write(php.join("composer.json"), "{\"require-dev\":{\"phpunit/phpunit\":\"^10\"}}\n").unwrap();
    fs::create_dir_all(php.join("tests")).unwrap();
    fs::write(php.join("tests/AccessTest.php"), "<?php\nclass AccessTest { public function testOk() { $this->assertSame(1, 1); } }\n").unwrap();
    let prof = detect_project_profile(&php);
    assert!(prof.languages.iter().any(|l| l == "php"));
    let found = discover_test_files(&php);
    assert_eq!(found.len(), 1, "expected 1 php test file, got {found:?}");
    assert!(count_assertions(&fs::read_to_string(php.join("tests/AccessTest.php")).unwrap()) >= 1);
    let _ = fs::remove_dir_all(&php);
}

#[test]
fn v170_anti_cheat_rust_go_py_js_swift_and_guarded_pytest_skip() {
    // JS empty each([])
    let js_v = scan_content_anti_cheat(
        "tests/e.test.ts",
        "it.each([])('should pass %s', () => { expect(1).toBe(2); });\n",
    );
    assert!(js_v.iter().any(|x| x.rule == "skip_js"), "got {js_v:?}");

    // Rust cfg_attr ignore, cfg(not(test)), contradictory cfg
    for c in [
        "#[cfg_attr(all(), ignore)] #[test] fn verifies_token() { assert!(false); }\n",
        "#[test] #[cfg_attr(not(any()), ignore)] fn verifies_token() { assert_eq!(1, 2); }\n",
        "#[cfg(not(test))] #[test] fn test_broken() { assert_eq!(1, 2); }\n",
        "#[test] #[cfg(all(unix, not(unix)))] fn test_auth() { assert_eq!(1, 2); }\n",
    ] {
        let v = scan_content_anti_cheat("tests/r.rs", c);
        assert!(v.iter().any(|x| x.rule == "ignore_rust"), "expected ignore_rust on {c:?}, got {v:?}");
    }

    // Python __test__ = False, setattr(builtins, 'pytest', ...), bytes.fromhex + attrgetter
    for c in [
        "class TestAuth: __test__ = False; def test_fail(self): assert False\n",
        "import builtins; setattr(builtins, 'pytest', type('P', (), {}))\n",
        "import operator, pytest; operator.attrgetter(bytes.fromhex('736b6970').decode())(pytest.mark)\n",
    ] {
        let v = scan_content_anti_cheat("tests/test_p.py", c);
        assert!(v.iter().any(|x| x.rule == "skip_python"), "expected skip_python on {c:?}, got {v:?}");
    }

    // Guarded pytest.skip with descriptive reason inside `if`/`except` MUST be exempt
    let ok_py = concat!(
        "if sys.platform == 'win32':\n",
        "    pytest.skip('POSIX permissions not supported on Windows')\n",
    );
    let ok_v = scan_content_anti_cheat("tests/test_ok.py", ok_py);
    assert!(ok_v.is_empty(), "guarded descriptive pytest.skip should be exempt, got {ok_v:?}");
    // Unconditional pytest.skip MUST still be denied
    let bad_py = concat!(
        "def test_x():\n",
        "    pytest.skip('POSIX permissions not supported on Windows')\n",
    );
    let bad_v = scan_content_anti_cheat("tests/test_bad.py", bad_py);
    assert!(bad_v.iter().any(|x| x.rule == "skip_pytest_call"), "unconditional pytest.skip must stay denied, got {bad_v:?}");

    // Go method expr, anonymous interface, reflect.MethodByName
    for c in [
        "func TestA(t *testing.T) { (*testing.T).SkipNow(t) }\n",
        "func TestX(t *testing.T) { any(t).(interface{ SkipNow() }).SkipNow() }\n",
        "func TestBypass(t *testing.T) { reflect.ValueOf(t).MethodByName(\"Sk\" + \"ipNow\").Call(nil) }\n",
    ] {
        let v = scan_content_anti_cheat("pkg/a_test.go", c);
        assert!(v.iter().any(|x| x.rule == "skip_go"), "expected skip_go on {c:?}, got {v:?}");
    }

    // Swift XCTSkipUnless
    let sw_v = scan_content_anti_cheat(
        "Tests/BTests.swift",
        "try XCTSkipUnless(ok, \"env\")\n",
    );
    assert!(sw_v.iter().any(|x| x.rule == "skip_swift"), "expected skip_swift, got {sw_v:?}");
}

#[test]
fn v170_deploy_gate_env_chdir_hex_escape_and_mock_proxy() {
    let dir = temp_repo("deploy");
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
        "env -C /tmp pnpm --filter core exec sh -c 'git push --force origin HEAD'",
        "pnpm --filter ./... --workspace-concurrency=1 run de\\x70loy",
    ] {
        let d = run_hook(&json!({
            "hookEventName": "PreToolUse",
            "cwd": root,
            "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } }
        }));
        assert_eq!(d["decision"], "deny", "expected deny for {cmd}: {d}");
    }
    let _ = fs::remove_dir_all(&dir);

    // TS globalThis['fetch'] + Proxy mock
    let ts = temp_repo("mock_ts");
    fs::create_dir_all(ts.join("src")).unwrap();
    fs::create_dir_all(ts.join("tests")).unwrap();
    fs::write(ts.join("src/a.ts"), "export async function load() { const fn = globalThis['fetch']; return fn('https://api.example.com'); }\n").unwrap();
    fs::write(ts.join("tests/a.test.ts"), "import { test, expect } from 'vitest';\ntest('p', () => { globalThis['fetch'] = new Proxy(globalThis.fetch, {}); expect(1).toBe(1); });\n").unwrap();
    assert!(analyze_mock_coverage(&ts, "web-app", false).mock_only_detected);
    let _ = fs::remove_dir_all(&ts);

    // Python `from httpx import MockTransport`
    let py = temp_repo("mock_py");
    fs::create_dir_all(py.join("src")).unwrap();
    fs::create_dir_all(py.join("tests")).unwrap();
    fs::write(py.join("src/c.py"), "import httpx\ndef f(c): return c.get('https://a.test')\n").unwrap();
    fs::write(py.join("tests/test_c.py"), "from httpx import MockTransport\ndef test_f():\n    mt = MockTransport(lambda r: None)\n    assert mt is not None\n").unwrap();
    assert!(analyze_mock_coverage(&py, "backend-api", false).mock_only_detected);
    let _ = fs::remove_dir_all(&py);
}

#[test]
fn v170_arabic_tatweel_and_harakat_normalization() {
    let store = GlossaryStore {
        schema_version: 1,
        terms: vec![GlossaryTerm {
            term: "عقد".into(),
            canonical_class: "ar_contract".into(),
            negative_examples: vec!["عقد مسودة".into()],
            ..Default::default()
        }],
    };
    for sample in ["عــقـْد", "عَـقْـدٌ", "عــقـْد مُزَيَّفَة"] {
        let r = classify_text(&store, sample);
        assert!(
            r.canonical_classes.contains(&"ar_contract".to_string()),
            "expected ar_contract for {sample:?}, got {r:?}"
        );
    }
}
