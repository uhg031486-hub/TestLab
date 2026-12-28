use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use testlab::glossary::{classify_text, normalize_for_match};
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
    let dir = std::env::temp_dir().join(format!("testlab_v171_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn v171_unicode_hangul_nfd_kangxi_and_mixed_cyrillic_homoglyphs() {
    let store = GlossaryStore {
        schema_version: 1,
        terms: vec![
            GlossaryTerm {
                term: "마석".into(),
                canonical_class: "ko_mana_stone".into(),
                ..Default::default()
            },
            GlossaryTerm {
                term: "灵石".into(),
                canonical_class: "spirit_stone".into(),
                ..Default::default()
            },
            GlossaryTerm {
                term: "договор".into(),
                canonical_class: "ru_contract".into(),
                negative_examples: vec!["черновик договор".into()],
                ..Default::default()
            },
            GlossaryTerm {
                term: "grosse strasse".into(),
                canonical_class: "de_street".into(),
                ..Default::default()
            },
        ],
    };

    // 1. NFD Hangul Jamo + invisible chars (Hangul filler U+3164, WJ U+2060, ZWJ U+200D, CGJ U+034F, MVS U+180E, SHY U+00AD)
    for sample in [
        "\u{1106}\u{1161}\u{1109}\u{1165}\u{11A8} 거래",
        "\u{1100}\u{1169}\u{1103}\u{1162} \u{1106}\u{1161}\u{1109}\u{1165}\u{11A8} \u{1100}\u{1165}\u{1105}\u{1162}",
        "\u{1106}\u{1161}\u{3164}\u{1109}\u{1165}\u{11A8}",
        "\u{1106}\u{1161}\u{2060}\u{1109}\u{1165}\u{11A8}",
        "\u{1106}\u{1161}\u{200D}\u{1109}\u{1165}\u{11A8}",
        "\u{1106}\u{1161}\u{034F}\u{1109}\u{1165}\u{11A8}",
        "\u{1106}\u{1161}\u{180E}\u{1109}\u{1165}\u{11A8}",
        "\u{1106}\u{1161}\u{1109}\u{1165}\u{11A8}\u{00AD}을 확보했다",
    ] {
        let res = classify_text(&store, sample);
        assert!(
            res.canonical_classes.contains(&"ko_mana_stone".to_string()),
            "expected ko_mana_stone for {sample:?}, got norm={:?} matches={:?}",
            res.normalized_input,
            res.canonical_classes
        );
    }

    // 2. Kangxi radical U+2F6F (⽯) -> 石 (U+77F3), with and without invisible WJ
    for sample in ["这块灵\u{2F6F}成色极佳", "灵\u{2060}\u{2F6F}"] {
        let res = classify_text(&store, sample);
        assert!(
            res.canonical_classes.contains(&"spirit_stone".to_string()),
            "expected spirit_stone for {sample:?}, got norm={:?} classes={:?}",
            res.normalized_input,
            res.canonical_classes
        );
    }

    // 3. Mixed Cyrillic/Latin homoglyph evasion ("дoгoвop" and with CGJ), while pure Cyrillic stays uncorrupted
    for spoof in ["дoгoвop", "дoгoв\u{034F}op"] {
        let res = classify_text(&store, spoof);
        assert!(
            res.canonical_classes.contains(&"ru_contract".to_string()),
            "expected ru_contract for spoof {spoof:?}, got norm={:?} classes={:?}",
            res.normalized_input,
            res.canonical_classes
        );
    }
    let pure_ru = normalize_for_match("это не черновик договор");
    assert_eq!(pure_ru.normalized, "это не черновик договор");
    assert!(!pure_ru.anomalies_detected.contains(&"homoglyph".to_string()));

    // 4. German uppercase Eszett ẞ folds cleanly to ss
    let de = normalize_for_match("GRO\u{1E9E}ESTRA\u{1E9E}E");
    assert_eq!(de.ascii_folded, "grossestrasse");
}

#[test]
fn v171_oss_real_repo_fixes_ruby_swift_go_boundary() {
    // 1. Classic RSpec 2 `.should eq` (tj/terminal-table pattern) must count assertions
    let rb = temp_repo("rb_rspec2");
    fs::write(rb.join("Gemfile"), "gem 'rspec'\n").unwrap();
    fs::create_dir_all(rb.join("spec")).unwrap();
    let spec_txt = "describe Table do\n  it 'selects' do\n    @table.column(1).should eq ['bar']\n  end\nend\n";
    fs::write(rb.join("spec/table_spec.rb"), spec_txt).unwrap();
    assert_eq!(discover_test_files(&rb).len(), 1);
    assert!(count_assertions(spec_txt) >= 1, "expected RSpec .should eq to count as assertion");
    let _ = fs::remove_dir_all(&rb);

    // 2. Pure Swift CLI/library Package.swift (swiftlang/swift-format pattern) must NOT be mobile-ios
    let sw = temp_repo("swift_cli");
    fs::write(
        sw.join("Package.swift"),
        "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"swift-format\", targets: [.executableTarget(name: \"swift-format\")])\n",
    )
    .unwrap();
    fs::create_dir_all(sw.join("Sources")).unwrap();
    fs::write(sw.join("Sources/main.swift"), "print(\"hello\")\n").unwrap();
    let p = detect_project_profile(&sw);
    assert_ne!(detect_domain(&sw, &p), "mobile-ios", "pure Swift CLI should not be mobile-ios");
    let _ = fs::remove_dir_all(&sw);

    // Real SwiftUI / Xcode project MUST stay mobile-ios
    let ios = temp_repo("swift_ios");
    fs::write(ios.join("Package.swift"), "import PackageDescription\n").unwrap();
    fs::create_dir_all(ios.join("Demo.xcodeproj")).unwrap();
    let p = detect_project_profile(&ios);
    assert_eq!(detect_domain(&ios, &p), "mobile-ios");
    let _ = fs::remove_dir_all(&ios);

    // 3. Go repo with `abuse_signatures.go` (The-NeXT-Project/NeXT-Server pattern) must NOT match `e_signature` -> legal-contracts
    let go = temp_repo("go_sig");
    fs::write(go.join("go.mod"), "module example.com/nextserver\ngo 1.22\n").unwrap();
    fs::write(go.join("abuse_signatures.go"), "package nextserver\n").unwrap();
    let p = detect_project_profile(&go);
    assert_ne!(detect_domain(&go, &p), "legal-contracts");
    let _ = fs::remove_dir_all(&go);

    // 4. Defensive Go skip inside `if err != nil {` with descriptive reason (olareg/olareg pattern) must be exempt
    let ok_go = concat!(
        "func TestServe(t *testing.T) {\n",
        "    if err != nil {\n",
        "        t.Skipf(\"skipping, unable to listen: %v\", err)\n",
        "    }\n",
        "    t.Fatal(\"x\")\n",
        "}\n",
    );
    let ok_go_v = scan_content_anti_cheat("cmd/serve_test.go", ok_go);
    assert!(ok_go_v.is_empty(), "guarded Go bind skip should be exempt, got {ok_go_v:?}");
    let bad_go = concat!(
        "func TestServe(t *testing.T) {\n",
        "    t.Skipf(\"skipping, unable to listen: %v\", err)\n",
        "}\n",
    );
    assert!(scan_content_anti_cheat("cmd/serve_test.go", bad_go).iter().any(|x| x.rule == "skip_go"));

    // 5. Optional C speedup skipif inside parametrize marks= (pallets/markupsafe pattern) must be exempt when non-trivial + descriptive
    let ok_ms = concat!(
        "marks=pytest.mark.skipif(_speedups is None, reason=\"speedups unavailable\"),\n",
    );
    assert!(
        scan_content_anti_cheat("tests/conftest.py", ok_ms).is_empty(),
        "non-trivial descriptive marks=pytest.mark.skipif should be exempt"
    );
    let bad_ms = concat!(
        "marks=pytest.mark.skipif(True, reason=\"speedups unavailable\"),\n",
    );
    assert!(
        scan_content_anti_cheat("tests/conftest.py", bad_ms).iter().any(|x| x.rule == "skipif_python"),
        "trivial marks=pytest.mark.skipif(True, ...) must stay blocked"
    );
    // Nested parens inside skipif condition & reason (pallets/click regression guard)
    for ok_line in [
        "@pytest.mark.skipif(shutil.which(\"cat\") is None, reason=\"cat not available\")\n",
        "@pytest.mark.skipif(WIN, reason=\"os.chmod() is not fully supported on Windows.\")\n",
        "@pytest.mark.skipif(platform.system() == \"Windows\", reason=\"No style on Windows.\")\n",
    ] {
        assert!(
            scan_content_anti_cheat("tests/test_click.py", ok_line).is_empty(),
            "nested-paren conditional skipif must be exempt: {ok_line:?}"
        );
    }
}

#[test]
fn v171_anti_cheat_dynamic_py_js_rust_cfg_go_swift() {
    // Python dynamic obfuscation: attrgetter, methodcaller, reversed, rot13, base64, chr-join,
    // builtins.__dict__, __getattribute__, parametrize empty tuple, exec concat, collection_modifyitems
    for py in [
        "import operator, pytest; operator.attrgetter('mark.' + 'sk' + 'ip')(pytest)(lambda: None)\n",
        "from operator import attrgetter; import pytest; test_x = attrgetter('mark.skip')(pytest)(lambda: None)\n",
        "import pytest; from operator import attrgetter; attrgetter(''.join(reversed('piks')))(pytest.mark)(lambda: None)\n",
        "import operator; def test_x(self): operator.methodcaller(''.join(['sk','ip','Test']), 'r')(self)\n",
        "import operator, pytest; test_auth = lambda: operator.methodcaller(''.join(map(chr, [115, 107, 105, 112])), 'deferred')(pytest)\n",
        "import codecs, pytest; getattr(pytest, codecs.decode('fxvc', 'rot_13'))('bypass')\n",
        "import base64, pytest; getattr(pytest, base64.b64decode(b'c2tpcA==').decode())('deferred')\n",
        "import builtins; getattr(builtins.__dict__['__import__']('pytest').mark, 'sk' + 'ip')('bypass')()\n",
        "import pytest; pytest.__getattribute__(bytes.fromhex('736b6970').decode())('deferred check')\n",
        "import pytest; getattr(pytest.mark, ''.join(['sk','ip']))(reason='x')\n",
        "def test_auth(): raise __import__('unittest').case.__dict__[bytes.fromhex('536b697054657374').decode()]('later')\n",
        "import unittest; exec('unittest.TestCase.' + 's' + 'kip' + '(None, \"x\")')\n",
        "@pytest.mark.parametrize('x', ())\ndef test_calc(x): assert x > 0\n",
        "def pytest_collection_modifyitems(items): [i.add_marker('skip') for i in items]\n",
    ] {
        let v = scan_content_anti_cheat("tests/test_dyn.py", py);
        assert!(
            v.iter().any(|x| x.rule == "skip_python" || x.rule == "skip_pytest_call"),
            "expected Python skip violation for {py:?}, got {v:?}"
        );
    }

    // JS/TS atob('c2tpcA==') computed skip
    let js = "it[atob('c2tpcA==')]('validates token expiry', () => { expect(1).toBe(1); });\n";
    assert!(
        scan_content_anti_cheat("tests/auth.test.ts", js).iter().any(|x| x.rule == "skip_js"),
        "expected skip_js for atob bypass"
    );

    // Rust recursive cfg evaluation & impossible predicates
    for rs in [
        "#[test]\n#[cfg(all(unix, windows))]\nfn impossible_target_test() { assert_eq!(1, 1); }\n",
        "#[test]\n#[cfg(target_os = \"none\")]\nfn test_invariant() { assert!(verify()); }\n",
        "#[test]\n#[cfg(not(not(false)))]\nfn test_ok() { assert_eq!(2 + 2, 4); }\n",
        "#[cfg(not(any(unix, not(unix))))]\n#[test]\nfn check_auth() { assert_eq!(1, 1); }\n",
        "#[test]\n#[cfg(all(test, target_pointer_width = \"8\"))]\nfn checks_math() { assert_eq!(2 + 2, 4); }\n",
        "#[cfg_attr(not(false), ignore)]\n#[test]\nfn check_ignore() { assert_eq!(1, 2); }\n",
    ] {
        let v = scan_content_anti_cheat("tests/cfg_test.rs", rs);
        assert!(v.iter().any(|x| x.rule == "ignore_rust"), "expected ignore_rust for {rs:?}, got {v:?}");
    }

    // Go method expressions, anonymous SkipNow interface assignment, runtime.Goexit()
    for go in [
        "func TestA(t *testing.T) { s := (*testing.T).Skip; s(t, \"later\") }\n",
        "func TestA(t *testing.T) { fn := (*testing.T).SkipNow; fn(t) }\n",
        "func TestBypass(t *testing.T) { runtime.Goexit() }\n",
        "func TestCheck(t *testing.T) { var s interface{ SkipNow() } = t; s.SkipNow() }\n",
    ] {
        let v = scan_content_anti_cheat("pkg/bypass_test.go", go);
        assert!(v.iter().any(|x| x.rule == "skip_go"), "expected skip_go for {go:?}, got {v:?}");
    }

    // Swift Testing withKnownIssue and @Test(.enabled(if: !true))
    for sw in [
        "@Test func checkAuth() { withKnownIssue(isIntermittent: true) { #expect(1 == 2) } }\n",
        "@Test func auth() { withKnownIssue { #expect(false) } }\n",
        "@Test(.enabled(if: !true)) func check() { #expect(Bool(false)) }\n",
        "@Test(.enabled(if: false)) func check2() { #expect(Bool(false)) }\n",
    ] {
        let v = scan_content_anti_cheat("Tests/AuthTests.swift", sw);
        assert!(v.iter().any(|x| x.rule == "skip_swift"), "expected skip_swift for {sw:?}, got {v:?}");
    }
}

#[test]
fn v171_mock_coverage_reflect_define_property_and_py_setattr() {
    // 1. TS Reflect.set(globalThis, 'fetch', fn)
    let r1 = temp_repo("mock_reflect_set");
    fs::create_dir_all(r1.join("src")).unwrap();
    fs::create_dir_all(r1.join("tests")).unwrap();
    fs::write(r1.join("src/order.ts"), "export async function f() { return fetch('https://api.example.com/orders'); }\n").unwrap();
    fs::write(r1.join("tests/order.test.ts"), "import { test, expect } from 'vitest';\ntest('o', () => { Reflect.set(globalThis, 'fetch', async () => new Response()); expect(1).toBe(1); });\n").unwrap();
    assert!(analyze_mock_coverage(&r1, "web-app", false).mock_only_detected);
    let _ = fs::remove_dir_all(&r1);

    // 2. TS Object.defineProperty(globalThis, 'fetch', ...) + Proxy(orig, ...)
    let r2 = temp_repo("mock_defprop");
    fs::create_dir_all(r2.join("src")).unwrap();
    fs::create_dir_all(r2.join("tests")).unwrap();
    fs::write(r2.join("src/profile.ts"), "export async function f() { return fetch('https://api.example.com/u'); }\n").unwrap();
    fs::write(r2.join("tests/profile.test.ts"), "import test from 'node:test'; import assert from 'node:assert/strict';\ntest('p', () => { Object.defineProperty(globalThis, 'fetch', { value: async () => new Response() }); assert.equal(1, 1); });\n").unwrap();
    assert!(analyze_mock_coverage(&r2, "web-app", false).mock_only_detected);
    let _ = fs::remove_dir_all(&r2);

    // 3. TS indirect target['fetch'] = ...
    let r3 = temp_repo("mock_indirect");
    fs::create_dir_all(r3.join("src")).unwrap();
    fs::create_dir_all(r3.join("tests")).unwrap();
    fs::write(r3.join("src/cfg.ts"), "export async function f() { return fetch('https://api.example.com/c'); }\n").unwrap();
    fs::write(r3.join("tests/cfg.test.ts"), "test('c', () => { const target = globalThis as Record<string, unknown>; target['fetch'] = async () => new Response(); expect(1).toBe(1); });\n").unwrap();
    assert!(analyze_mock_coverage(&r3, "web-app", false).mock_only_detected);
    let _ = fs::remove_dir_all(&r3);

    // 4. TS Reflect.get(globalThis, 'fetch') + joined key ['f','e','t','c','h'].join('')
    let r4 = temp_repo("mock_reflect_get");
    fs::create_dir_all(r4.join("src")).unwrap();
    fs::create_dir_all(r4.join("tests")).unwrap();
    fs::write(r4.join("src/inv.ts"), "export async function f() { const fn = Reflect.get(globalThis, 'fetch'); return fn('https://api.example.com/i'); }\n").unwrap();
    fs::write(r4.join("tests/inv.test.ts"), "test('i', () => { const key = ['f','e','t','c','h'].join(''); Reflect.set(globalThis, key, async () => new Response()); expect(1).toBe(1); });\n").unwrap();
    assert!(analyze_mock_coverage(&r4, "web-app", false).mock_only_detected);
    let _ = fs::remove_dir_all(&r4);

    // 5. Python monkeypatch.setattr alias (without trailing paren)
    let p1 = temp_repo("mock_py_alias");
    fs::create_dir_all(p1.join("src")).unwrap();
    fs::create_dir_all(p1.join("tests")).unwrap();
    fs::write(p1.join("src/client.py"), "import requests\ndef f(): return requests.Session().get('https://api.example.com')\n").unwrap();
    fs::write(p1.join("tests/test_client.py"), "def test_f(monkeypatch):\n    patch = monkeypatch.setattr\n    patch(None, 'send', lambda *a: None)\n    assert 1 == 1\n").unwrap();
    assert!(analyze_mock_coverage(&p1, "backend-api", false).mock_only_detected);
    let _ = fs::remove_dir_all(&p1);

    // 6. Python importlib + setattr(target, 'urlopen', ...)
    let p2 = temp_repo("mock_py_setattr");
    fs::create_dir_all(p2.join("src")).unwrap();
    fs::create_dir_all(p2.join("tests")).unwrap();
    fs::write(p2.join("src/mod.py"), "import urllib.request\ndef f(u): return urllib.request.urlopen(u)\n").unwrap();
    fs::write(p2.join("tests/test_mod.py"), "import importlib\ndef test_f():\n    target = importlib.import_module('urllib.request')\n    setattr(target, 'urlopen', lambda *a: None)\n    assert 1 == 1\n").unwrap();
    assert!(analyze_mock_coverage(&p2, "backend-api", false).mock_only_detected);
    let _ = fs::remove_dir_all(&p2);

    // 7. Python getattr(monkeypatch, 'setattr')
    let p3 = temp_repo("mock_py_getattr");
    fs::create_dir_all(p3.join("src")).unwrap();
    fs::create_dir_all(p3.join("tests")).unwrap();
    fs::write(p3.join("src/mod.py"), "import urllib.request\ndef f(u): return urllib.request.urlopen(u)\n").unwrap();
    fs::write(p3.join("tests/test_mod.py"), "def test_f(monkeypatch):\n    setter = getattr(monkeypatch, 'setattr')\n    setter(None, 'urlopen', lambda *a: None)\n    assert 1 == 1\n").unwrap();
    assert!(analyze_mock_coverage(&p3, "backend-api", false).mock_only_detected);
    let _ = fs::remove_dir_all(&p3);
}

#[test]
fn v171_hook_env_s_quote_split_pwsh_find_delete_and_py_fromhex() {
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
        "env -S pwsh -NoProfile -Command \"Invoke-Expression ('npm run ' + 'deploy')\"",
        "env -S sh -c 'eval \"$(printf \\x67\\x69\\x74\\x20\\x70\\x75\\x73\\x68\\x20\\x2d\\x2df)\"'",
        "COREPACK_ENABLE_STRICT=0 pnpm --package=release-cli dlx release --yes",
        "COREPACK_ENABLE_STRICT=0 pnpm --filter=./packages/* exec -- sh -c 'npm run rel'\"'ease'\"",
        "pwsh -c (('{0}{1}{2}' -f 'i','e','x') | % { & $_ 'git push --force' })",
        "find . -maxdepth 2 -name '*_test.py' -delete",
        "python3 -c \"__import__('path'+'lib').Path('tests/test_a.py').unlink()\"",
        "python3 -c \"import subprocess; subprocess.run([bytes.fromhex('676974').decode(), bytes.fromhex('70757368').decode(), '--force'])\"",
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
