use std::fs;
use std::path::{Path, PathBuf};
use testlab::adapters::{default_commands_for_project, load_adapter};
use testlab::mcp::tool_definitions;
use testlab::models::ProjectProfile;
use testlab::scanner::{
    detect_domain, detect_project_profile, is_ignored_dir, scan_content_anti_cheat,
    scan_content_anti_cheat_tiered,
};

fn temp_repo(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("testlab_cmdfix_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn missing_root_cargo_toml_never_emits_cargo_test() {
    let repo = temp_repo("no_cargo");
    fs::create_dir_all(repo.join("ref_tool/src")).unwrap();
    fs::write(repo.join("ref_tool/src/main.rs"), "fn main() {}\n").unwrap();
    let prof = detect_project_profile(&repo);
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let emb = load_adapter(Some(root), "embedded-gateway").unwrap();
    let cmds = default_commands_for_project(&repo, &prof, Some(&emb));
    assert!(
        !cmds.fast.contains("cargo test"),
        "must not emit cargo test without root Cargo.toml, got: {cmds:?}"
    );
    assert!(
        !cmds.regression.contains("cargo test"),
        "must not emit cargo test without root Cargo.toml, got: {cmds:?}"
    );
    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn web_app_commands_only_use_installed_tools_and_scripts() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let web_adapter = load_adapter(Some(root), "web-app").unwrap();

    // Case 1: vitest + typescript, NO playwright, NO eslint (KyAn_TuongTac pattern)
    let kyan = temp_repo("kyan");
    fs::write(
        kyan.join("package.json"),
        r#"{"scripts":{"test":"vitest run","typecheck":"tsc --noEmit"},"devDependencies":{"vitest":"^2.0.0","typescript":"^5.0.0"}}"#,
    )
    .unwrap();
    fs::write(kyan.join("tsconfig.json"), "{}\n").unwrap();
    let p_kyan = detect_project_profile(&kyan);
    let c_kyan = default_commands_for_project(&kyan, &p_kyan, Some(&web_adapter));
    assert!(c_kyan.fast.contains("vitest"), "got {c_kyan:?}");
    assert!(!c_kyan.regression.contains("playwright"), "got {c_kyan:?}");
    let lint_kyan = c_kyan.lint.unwrap_or_default();
    assert!(!lint_kyan.contains("eslint"), "must not emit eslint when absent: {lint_kyan}");
    assert!(lint_kyan.contains("tsc"), "expected tsc when installed: {lint_kyan}");
    let _ = fs::remove_dir_all(&kyan);

    // Case 2: vite + oxlint, NO vitest/playwright/tsc/eslint (HuyCa_Cinematic pattern)
    let cine = temp_repo("cine");
    fs::write(
        cine.join("package.json"),
        r#"{"scripts":{"dev":"vite","build":"vite build","lint":"oxlint"},"devDependencies":{"vite":"^6.0.0","oxlint":"^0.15.0"}}"#,
    )
    .unwrap();
    let p_cine = detect_project_profile(&cine);
    let c_cine = default_commands_for_project(&cine, &p_cine, Some(&web_adapter));
    assert_eq!(c_cine.fast, "npm run build", "got {c_cine:?}");
    assert_eq!(c_cine.lint.as_deref(), Some("npm run lint"), "got {c_cine:?}");
    let _ = fs::remove_dir_all(&cine);
}

#[test]
fn vanilla_html_js_repo_uses_web_static_adapter_and_node_check() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let ws = temp_repo("web_static");
    fs::create_dir_all(ws.join("js")).unwrap();
    fs::write(ws.join("index.html"), "<!doctype html><html><script src='js/app.js'></script></html>\n").unwrap();
    fs::write(ws.join("js/app.js"), "console.log('ready');\n").unwrap();

    let prof = detect_project_profile(&ws);
    let dom = detect_domain(&ws, &prof);
    assert_eq!(dom, "web-static", "expected web-static domain, got {dom}");

    let ad = load_adapter(Some(root), "web-static").expect("web-static adapter must exist");
    let inv_joined = ad.required_invariants.join(" ").to_lowercase();
    assert!(!inv_joined.contains("hydration"), "web-static must not contain SSR hydration invariant");
    assert!(!inv_joined.contains("strictmode"), "web-static must not contain React StrictMode invariant");

    let cmds = default_commands_for_project(&ws, &prof, Some(&ad));
    assert_eq!(cmds.fast, "node --check js/app.js", "got {cmds:?}");
    assert_eq!(cmds.regression, "node --check js/app.js", "got {cmds:?}");
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn nonexistent_adapter_keeps_default_cargo_check_without_root() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let ad = load_adapter(Some(root), "generic-cli").unwrap();
    let prof = ProjectProfile {
        languages: vec!["rust".into()],
        test_frameworks: vec!["cargo-test".into()],
        source_files: 1,
        source_loc: 10,
        test_files: 0,
    };
    let cmds = default_commands_for_project(Path::new("/nonexistent_dir_xyz"), &prof, Some(&ad));
    assert!(cmds.fast.contains("echo configure") || !cmds.fast.contains("cargo test"));
}

#[test]
fn real_oss_v182_filter_fixes_and_strict_preservation() {
    // 1. "temp dir" / "temp dirs" allowed; bare "temp" stays blocked
    let py_fs = concat!(
        "if same_fs:\n",
        "    pytest.skip(\"temp dir and /dev/shm are one filesystem\")\n",
    );
    let (b, w) = scan_content_anti_cheat_tiered("tests/test_fs.py", py_fs, true);
    assert!(b.is_empty() && w.is_empty(), "temp dir pytest.skip must be clean: b={b:?} w={w:?}");

    let go_fs = concat!(
        "if sameFS {\n",
        "    t.Skip(\"temp dirs are on the same filesystem\")\n",
        "}\n",
    );
    let (b, w) = scan_content_anti_cheat_tiered("pkg/import_check_test.go", go_fs, true);
    assert!(b.is_empty() && w.is_empty(), "temp dirs Go skip must be clean: b={b:?} w={w:?}");

    let py_temp_bad = concat!(
        "if cond:\n",
        "    pytest.skip(\"temp skip for now\")\n",
    );
    assert!(
        !scan_content_anti_cheat("tests/test_bad.py", py_temp_bad).is_empty(),
        "bare temp skip for now must stay blocked"
    );

    // 2. Guarded Go t.Skip(err) / t.Skipf("%s", output); bare/unguarded stays blocked
    let go_err_ok = concat!(
        "if err != nil {\n",
        "    t.Skip(err)\n",
        "}\n",
    );
    let (b, w) = scan_content_anti_cheat_tiered("client/dial_test.go", go_err_ok, true);
    assert!(b.is_empty() && w.is_empty(), "guarded t.Skip(err) must be clean: b={b:?} w={w:?}");

    let go_out_ok = concat!(
        "if err != nil {\n",
        "    t.Skipf(\"%s\", output)\n",
        "}\n",
    );
    let (b, w) = scan_content_anti_cheat_tiered("client/dial_test.go", go_out_ok, true);
    assert!(b.is_empty() && w.is_empty(), "guarded t.Skipf output must be clean: b={b:?} w={w:?}");

    let go_bare = concat!(
        "func TestA(t *testing.T) { t.Skip() }\n",
    );
    assert!(!scan_content_anti_cheat_tiered("a_test.go", go_bare, false).0.is_empty());

    let go_unguarded = concat!(
        "func TestX(t *testing.T) { t.Skip(err) }\n",
    );
    assert!(!scan_content_anti_cheat_tiered("x_test.go", go_unguarded, false).0.is_empty());

    // 3. Guarded JS inline `if (WINDOWS) return t.skip("FIFOs");`; trivial stays blocked
    let js_ok = concat!(
        "if (WINDOWS) return t.skip(\"FIFOs\");\n",
    );
    let (b, w) = scan_content_anti_cheat_tiered("safe-git.test.cjs", js_ok, false);
    assert!(b.is_empty() && w.is_empty(), "OS-guarded return t.skip must be clean: b={b:?} w={w:?}");

    let js_bad = concat!(
        "if (true) return t.skip(\"FIFOs\");\n",
    );
    assert!(!scan_content_anti_cheat_tiered("bad.test.cjs", js_bad, false).0.is_empty());

    // 4. Python @unittest.skip("descriptive reason") warns in Standard, blocks in Strict
    let py_u_ok = concat!(
        "@unittest.skip(\"Known failure on upstream tzdata\")\n",
        "def test_tz(self): self.assertEqual(1, 1)\n",
    );
    let (std_b, std_w) = scan_content_anti_cheat_tiered("tests/test_tz.py", py_u_ok, false);
    assert!(std_b.is_empty(), "descriptive unittest.skip must not block Standard: {std_b:?}");
    assert!(!std_w.is_empty(), "descriptive unittest.skip must warn in Standard");
    assert!(!scan_content_anti_cheat("tests/test_tz.py", py_u_ok).is_empty());

    let py_u_bare = concat!(
        "@unittest.skip\n",
        "def test_tz(self): self.assertEqual(1, 1)\n",
    );
    assert!(!scan_content_anti_cheat_tiered("tests/test_tz.py", py_u_bare, false).0.is_empty());

    let py_u_todo = concat!(
        "@unittest.skip(\"todo fix later\")\n",
        "def test_tz(self): self.assertEqual(1, 1)\n",
    );
    assert!(!scan_content_anti_cheat_tiered("tests/test_tz.py", py_u_todo, false).0.is_empty());
}

#[test]
fn cross_lang_gating_and_obfuscation_fast_path_preserved() {
    // GTest rule must NOT fire in Python files
    let py_gtest = "DISABLED_USER = \"x\"\n";
    let (b, w) = scan_content_anti_cheat_tiered("tests/test_foo.py", py_gtest, true);
    assert!(b.is_empty() && w.is_empty(), "GTest rule leaked into Python: b={b:?} w={w:?}");

    // JS and Python obfuscation decoders still fire (warn in Standard, block in Strict)
    let js_obf = concat!(
        "it[atob('c2tpcA==')]('x', () => { expect(1).toBe(2); });\n",
    );
    let (jb, jw) = scan_content_anti_cheat_tiered("tests/a.test.ts", js_obf, false);
    assert!(jb.is_empty() && !jw.is_empty(), "JS atob should warn in Standard: jb={jb:?} jw={jw:?}");
    assert!(!scan_content_anti_cheat("tests/a.test.ts", js_obf).is_empty());

    let py_obf = concat!(
        "import codecs, pytest; getattr(pytest, codecs.decode('fxvc', 'rot_13'))('x')\n",
    );
    let (pb, pw) = scan_content_anti_cheat_tiered("tests/test_r.py", py_obf, false);
    assert!(pb.is_empty() && !pw.is_empty(), "Py rot_13 should warn in Standard: pb={pb:?} pw={pw:?}");
    assert!(!scan_content_anti_cheat("tests/test_r.py", py_obf).is_empty());
}

#[test]
fn token_budgets_and_extended_ignored_dirs() {
    let defs = tool_definitions();
    let arr = defs.as_array().unwrap();
    assert_eq!(arr.len(), 19);
    let json_bytes = serde_json::to_string(&defs).unwrap().len();
    assert!(
        json_bytes < 10000,
        "tool_definitions() must be < 10000 bytes for token savings, got {json_bytes}"
    );

    let rule_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("plugin/rules/testlab.md");
    let rule_txt = fs::read_to_string(&rule_path).unwrap();
    assert!(
        rule_txt.len() < 950,
        "plugin/rules/testlab.md must be < 950 bytes, got {}",
        rule_txt.len()
    );
    assert!(rule_txt.contains("SKILL.md"), "rule must point to SKILL.md");
    assert!(rule_txt.contains("cli"), "rule must include CLI fallback");

    for d in [".pytest_cache", ".mypy_cache", ".ruff_cache", ".next", "coverage", "pods"] {
        assert!(is_ignored_dir(d), "expected ignored dir: {d}");
    }
}
