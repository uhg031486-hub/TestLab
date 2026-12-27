use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use testlab::glossary::classify_text;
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

fn temp_repo(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("testlab_v164_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::create_dir_all(dir.join("tests")).unwrap();
    dir
}

#[test]
fn v164_js_py_ast_lite_obfuscation_and_homoglyph_skips_blocked() {
    let cases_js = [
        "const fn = new Function('t', 'return t.skip'); fn(test)('h', () => {});\n",
        "const k = Symbol.for('test.skip'); globalThis[k]?.('b', () => {});\n",
        "Object.defineProperty(t, ['sk','ip'].join(''), { value: () => {} });\n",
        "const p = new Proxy({ skip: () => {} }, { get: (o, k) => Reflect.get(o, k) });\n",
        "const t = { ['sk\u{0456}p']: () => {} }; t['sk\u{0456}p']('bypass');\n",
    ];
    for c in cases_js {
        let v = scan_content_anti_cheat("tests/obf.test.ts", c);
        assert!(
            v.iter().any(|x| x.rule == "skip_js"),
            "expected skip_js on: {c:?}, got {v:?}"
        );
    }

    let cases_py = [
        "import sys, types; mod = types.ModuleType('pytest'); sys.modules['pytest'] = mod\n",
        "import unittest; vars(unittest.TestCase)['skipTest'] = lambda *a: None\n",
        "import pytest; getattr(vars(pytest.mark), 'skip')(reason='evade')\n",
        "exec(compile('import pytest; pytest.mark.sk' + 'ip(reason=\"x\")', '<str>', 'exec'))\n",
    ];
    for c in cases_py {
        let v = scan_content_anti_cheat("tests/test_obf.py", c);
        assert!(
            v.iter().any(|x| x.rule == "skip_python"),
            "expected skip_python on: {c:?}, got {v:?}"
        );
    }
}

#[test]
fn v164_monorepo_deploy_gate_go_ktor_vi_hoisted_and_walkdir_domain() {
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
        "pnpm --filter @app/web run deploy --prod",
        "yarn workspace web deploy",
        "npm --workspace=apps/web run release",
    ] {
        let d = run_hook(&json!({
            "hookEventName": "PreToolUse",
            "cwd": root,
            "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } }
        }));
        assert_eq!(d["decision"], "deny", "monorepo deploy must be denied: {cmd} -> {d}");
    }
    let _ = fs::remove_dir_all(&dir);

    // Go RoundTripper, Kotlin Ktor MockEngine, TS vi.hoisted
    let go_dir = temp_repo("go_rt");
    fs::write(go_dir.join("src/client.go"), "package p\nimport \"net/http\"\nfunc f(){ http.Get(\"https://a.test\") }\n").unwrap();
    fs::write(go_dir.join("tests/client_test.go"), "package p\ntype rt struct{}\nfunc (rt) RoundTrip(r *http.Request)(*http.Response,error){ return nil,nil }\nfunc TestF(t *testing.T){ if false { t.Fatal() } }\n").unwrap();
    assert!(analyze_mock_coverage(&go_dir, "backend-api", false).mock_only_detected);
    let _ = fs::remove_dir_all(&go_dir);

    let kt_dir = temp_repo("kt_ktor");
    fs::write(kt_dir.join("src/Api.kt"), "class Api { val c = HttpClient() }\n").unwrap();
    fs::write(kt_dir.join("tests/ApiTest.kt"), "import io.ktor.client.engine.mock.MockEngine\nfun t(){ val e = MockEngine {}; assertEquals(1,1) }\n").unwrap();
    assert!(analyze_mock_coverage(&kt_dir, "mobile-android", false).mock_only_detected);
    let _ = fs::remove_dir_all(&kt_dir);

    let ts_dir = temp_repo("ts_hoist");
    fs::write(ts_dir.join("src/api.ts"), "export const f = () => fetch('https://a.test');\n").unwrap();
    fs::write(ts_dir.join("tests/api.test.ts"), "const m = vi.hoisted(() => ({}));\nexpect(m).toBeTruthy();\n").unwrap();
    assert!(analyze_mock_coverage(&ts_dir, "web-app", false).mock_only_detected);
    let _ = fs::remove_dir_all(&ts_dir);

    // Pure Rust crate with 1 helper compare/walk.py must detect as generic-cli, NOT python-core!
    let wd_dir = temp_repo("walkdir");
    fs::create_dir_all(wd_dir.join("compare")).unwrap();
    fs::write(wd_dir.join("Cargo.toml"), "[package]\nname = \"walkdir\"\nversion = \"2.0.0\"\n").unwrap();
    fs::write(wd_dir.join("src/lib.rs"), "pub fn walk() {}\n").unwrap();
    fs::write(wd_dir.join("compare/walk.py"), "import os\n").unwrap();
    let prof = detect_project_profile(&wd_dir);
    assert_eq!(detect_domain(&wd_dir, &prof), "generic-cli");
    let _ = fs::remove_dir_all(&wd_dir);
}

#[test]
fn v164_unicode_math_alnum_cgj_mvs_kanbun_and_regional_indicators() {
    let mut store = GlossaryStore::default();
    store.schema_version = 1;
    store.terms.push(GlossaryTerm {
        term: "linh thach".into(),
        canonical_class: "spirit_stone".into(),
        definition: "currency".into(),
        aliases: vec!["linh thạch".into()],
        validation_rules: vec![],
        negative_examples: vec!["mỏ linh thạch".into()],
        domain: "ai-agent-llm".into(),
        source: "user".into(),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    });

    // Mathematical bold "linh thach"
    assert_eq!(
        classify_text(&store, "\u{1D425}\u{1D422}\u{1D427}\u{1D421} \u{1D42D}\u{1D421}\u{1D41A}\u{0323}\u{1D41C}\u{1D421}").canonical_classes,
        vec!["spirit_stone"]
    );
    // Mongolian Vowel Separator + Combining Grapheme Joiner
    assert_eq!(
        classify_text(&store, "l\u{FE0F}i\u{180E}nh tha\u{034F}\u{0323}ch").canonical_classes,
        vec!["spirit_stone"]
    );
    // Kanbun tone mark splitting negative trap "mỏ linh thạch"
    assert!(
        classify_text(&store, "m\u{1ECF}\u{302A} linh\u{2060} th\u{1EA1}ch").canonical_classes.is_empty()
    );
    // Math sans-serif italic splitting negative trap "mỏ linh thạch"
    assert!(
        classify_text(&store, "\u{1D62E}\u{1ECF} linh th\u{1EA1}ch").canonical_classes.is_empty()
    );
    // Regional indicator letters spelling LINH
    assert_eq!(
        classify_text(&store, "\u{1F1F1}\u{1F1EE}\u{1F1F3}\u{1F1ED} th\u{1EA1}ch").canonical_classes,
        vec!["spirit_stone"]
    );
}
