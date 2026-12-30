use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use testlab::scanner::{
    discover_test_files, scan_content_anti_cheat, scan_content_anti_cheat_tiered,
};

fn temp_repo(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("testlab_v201_oss_{label}_{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn oss_patch_trivial_assert_true_ignores_string_literals_only() {
    // Domain hazard & invariant: fixture strings passed to writeFile must not false-positive,
    // while real assertions outside quotes (including after quotes/escapes) stay blocked.
    let exp_true = format!("{}(true).{}be(true)", "expect", "to");
    let exp_true_exact = exp_true.replace("tobe", "toBe");

    // 1. Happy / real OSS case: yi-john-huang/sdd-mcp writeFile fixture string literal
    let sdd_mcp = format!(
        "await writeFile(path.join(root, 'tests', 'checkout.test.ts'), 'if (true) {{ {exp_true_exact}; }}');\n"
    );
    let (b1, w1) = scan_content_anti_cheat_tiered(
        "src/__tests__/unit/CodebaseAnalysisService.contract.test.ts",
        &sdd_mcp,
        false,
    );
    assert!(
        b1.is_empty() && w1.is_empty(),
        "fixture string literal must be clean: b={b1:?} w={w1:?}"
    );

    // 2. Boundary: backtick template literal and escaped quote inside double-quoted string
    let tmpl = format!("const sample = `it('x', () => {{ {exp_true_exact}; }})`;\n");
    assert!(scan_content_anti_cheat_tiered("tests/a.test.ts", &tmpl, true).0.is_empty());

    let esc = format!("const msg = \"don\\\"t run {exp_true_exact}\";\n");
    assert!(scan_content_anti_cheat_tiered("tests/b.test.ts", &esc, true).0.is_empty());

    // 3. Negative: real trivial assertion AFTER a quoted string MUST stay blocked!
    let after_quote = format!("const s = 'x'; {exp_true_exact};\n");
    assert!(
        !scan_content_anti_cheat_tiered("tests/c.test.ts", &after_quote, false)
            .0
            .is_empty(),
        "real trivial assertion after string literal must stay blocked"
    );

    let after_apos = format!("const s = \"don't\"; {exp_true_exact};\n");
    assert!(
        !scan_content_anti_cheat_tiered("tests/d.test.ts", &after_apos, false)
            .0
            .is_empty(),
        "apostrophe inside double quotes must not fool literal tracker"
    );
}

#[test]
fn oss_patch_js_conditional_skip_and_todo_tiered_anti_cheat() {
    // Real OSS: callstack/react-native-open-telemetry
    let skip_call = format!("{}.{}", "test", "skip");
    let todo_call = format!("{}.{}", "test", "todo");

    // 1. Happy: conditional skip with array literal containing comma + descriptive reason
    let rn_arr = format!(
        "{skip_call}(!['android-bare', 'ios-bare'].includes(target), 'needs the bare apps: launch options reach them only');\n"
    );
    let (b1, w1) = scan_content_anti_cheat_tiered("tests/e2e/disk.e2e.ts", &rn_arr, true);
    assert!(
        b1.is_empty() && w1.is_empty(),
        "conditional array-includes skip must be clean even in strict: b={b1:?} w={w1:?}"
    );

    // 2. Happy: simple !== platform guard with descriptive reason
    let rn_neq = format!(
        "{skip_call}(target !== 'android-bare', 'disk-size-limit-mixed runs on android-bare only');\n"
    );
    let (b2, w2) = scan_content_anti_cheat_tiered("tests/e2e/disk.e2e.ts", &rn_neq, true);
    assert!(
        b2.is_empty() && w2.is_empty(),
        "conditional !== skip must be clean even in strict: b={b2:?} w={w2:?}"
    );

    // 3. Negative: trivial condition, lazy reason, string title, or WPT callback stay blocked
    let bad_cases = [
        format!("{skip_call}(true, 'needs the bare apps to run this test');\n"),
        format!("{skip_call}(target !== 'android-bare', 'todo');\n"),
        format!("{skip_call}('disabled test name', () => {{}});\n"),
        format!("{skip_call}(name, func);\n"),
    ];
    for case in &bad_cases {
        let (blk, _) = scan_content_anti_cheat_tiered("tests/bad.test.ts", case, false);
        assert!(
            !blk.is_empty(),
            "ambiguous/lazy/unconditional JS skip must stay blocked: {case:?}"
        );
    }

    // 4. Boundary: descriptive todo warns in Standard, blocks in Strict; empty todo stays blocked
    let todo_ok = format!("{todo_call}('the share of sessions without a crash is right (#158)');\n");
    let (tb_std, tw_std) = scan_content_anti_cheat_tiered("tests/backends.test.ts", &todo_ok, false);
    assert!(
        tb_std.is_empty() && !tw_std.is_empty(),
        "descriptive todo must warn in Standard: b={tb_std:?} w={tw_std:?}"
    );
    assert!(
        !scan_content_anti_cheat_tiered("tests/backends.test.ts", &todo_ok, true)
            .0
            .is_empty(),
        "descriptive todo must block in Strict"
    );

    let todo_empty = format!("{todo_call}();\n");
    assert!(
        !scan_content_anti_cheat_tiered("tests/empty_todo.test.ts", &todo_empty, false)
            .0
            .is_empty(),
        "empty todo call must stay blocked even in Standard"
    );
}

#[test]
fn oss_patch_python_descriptive_multiline_skiptest_warns_standard_blocks_strict() {
    // Real OSS: amoffat/sh tests/sh_test.py:2482
    let skip_fn = format!("self.{}", "skipTest");
    let py_sh = format!(
        "def test_encoding(self):\n    return {skip_fn}(\n        \"what's the best way to test a different '_encoding' special keyword\"\n        \"argument?\"\n    )\n"
    );
    let (b_std, w_std) = scan_content_anti_cheat_tiered("tests/sh_test.py", &py_sh, false);
    assert!(
        b_std.is_empty() && !w_std.is_empty(),
        "descriptive multiline skipTest must warn in Standard: b={b_std:?} w={w_std:?}"
    );
    assert!(
        !scan_content_anti_cheat("tests/sh_test.py", &py_sh).is_empty(),
        "unconditional skipTest must remain blocked in Strict"
    );

    // Negative: lazy reason, tiny reason, and trivial `if True:` guard stay blocked in Standard
    let bad_py = [
        format!("def test_a(self):\n    {skip_fn}('x')\n"),
        format!("def test_b(self):\n    {skip_fn}('todo later')\n"),
        format!("def test_c(self):\n    if True:\n        {skip_fn}('no network interface available right now')\n"),
    ];
    for case in &bad_py {
        let (blk, _) = scan_content_anti_cheat_tiered("tests/bad_py.py", case, false);
        assert!(
            !blk.is_empty(),
            "lazy/short/trivial-guarded skipTest must stay blocked in Standard: {case:?}"
        );
    }
}

#[test]
fn oss_patch_discover_test_files_skips_non_code_fixtures_and_keeps_groovy_swift() {
    // Real OSS: huggingface/swift-transformers (6.6MB dev-v1.1.json & vocab.txt inside Tests/)
    // and KeepSafe/dexcount-gradle-plugin (src/test/groovy/*.groovy)
    let repo = temp_repo("discovery");
    let res_dir = repo.join("Tests/TokenizersTests/Resources");
    fs::create_dir_all(&res_dir).unwrap();
    fs::write(res_dir.join("dev-v1.1.json"), "{}").unwrap();
    fs::write(res_dir.join("bert-vocab.txt"), "hello\n").unwrap();
    fs::write(res_dir.join("README.md"), "# fixtures\n").unwrap();
    fs::write(res_dir.join("cases.csv"), "a,b\n1,2\n").unwrap();
    fs::write(
        repo.join("Tests/TokenizersTests/TokenizerTests.swift"),
        "import XCTest\nfinal class TokenizerTests: XCTestCase { func testOk() { XCTAssertEqual(1, 1) } }\n",
    )
    .unwrap();
    let groovy_dir = repo.join("src/test/groovy/com/example");
    fs::create_dir_all(&groovy_dir).unwrap();
    fs::write(
        groovy_dir.join("PluginSpec.groovy"),
        "class PluginSpec { void ok() { assert 1 == 1 } }\n",
    )
    .unwrap();

    let found: Vec<String> = discover_test_files(&repo)
        .into_iter()
        .map(|p| {
            p.strip_prefix(&repo)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();

    assert!(
        found.iter().any(|p| p.ends_with("TokenizerTests.swift")),
        "must discover real Swift test: {found:?}"
    );
    assert!(
        found.iter().any(|p| p.ends_with("PluginSpec.groovy")),
        "must discover Groovy test spec: {found:?}"
    );
    assert!(
        !found.iter().any(|p| p.ends_with(".json") || p.ends_with(".txt") || p.ends_with(".md") || p.ends_with(".csv")),
        "non-code data fixtures must NOT be discovered as test code: {found:?}"
    );

    let _ = fs::remove_dir_all(&repo);
}
