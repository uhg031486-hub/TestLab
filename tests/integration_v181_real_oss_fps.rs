use std::fs;
use std::path::PathBuf;
use testlab::scanner::{
    analyze_mock_coverage, detect_domain, detect_project_profile, discover_test_files,
    is_ignored_dir, scan_content_anti_cheat, scan_content_anti_cheat_tiered,
};

fn temp_repo(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("testlab_v181_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn v181_ignores_vendored_and_third_party_dirs() {
    for dir in [
        "vendor",
        "vendored",
        "third_party",
        "third-party",
        "3rdparty",
        "googletest",
        "GoogleTest",
        "gmock",
        "extern",
        "external",
    ] {
        assert!(is_ignored_dir(dir), "expected vendored dir ignored: {dir}");
    }

    let repo = temp_repo("vendor");
    let v_gtest = repo.join("GoogleTestLib/googletest/googlemock/test");
    let v_tp = repo.join("third_party/pkg/tests");
    let own_t = repo.join("tests");
    fs::create_dir_all(&v_gtest).unwrap();
    fs::create_dir_all(&v_tp).unwrap();
    fs::create_dir_all(&own_t).unwrap();
    fs::write(
        v_gtest.join("gmock_test.cc"),
        "TEST(A, DISABLED_Internal) { EXPECT_EQ(1, 1); }\n",
    )
    .unwrap();
    fs::write(
        v_tp.join("test_vendored.py"),
        "def test_v(): assert 1 == 1\n",
    )
    .unwrap();
    fs::write(own_t.join("my_test.cpp"), "TEST(Own, Ok) { EXPECT_EQ(1, 1); }\n").unwrap();

    let found: Vec<String> = discover_test_files(&repo)
        .into_iter()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .collect();
    assert_eq!(found.len(), 1, "only own test should be discovered: {found:?}");
    assert!(found[0].ends_with("tests/my_test.cpp"));
    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn v181_cpp_dominant_repos_do_not_misclassify_as_python_core() {
    // Case 1: C++ repo with .cc/.hpp and one Python helper script (no CMakeLists/pyproject)
    let r1 = temp_repo("cpp_cc");
    fs::create_dir_all(r1.join("src")).unwrap();
    fs::create_dir_all(r1.join("include")).unwrap();
    fs::create_dir_all(r1.join("tools")).unwrap();
    fs::write(r1.join("src/engine.cc"), "int run() { return 0; }\n").unwrap();
    fs::write(r1.join("src/parser.cxx"), "int parse() { return 0; }\n").unwrap();
    fs::write(r1.join("include/engine.hpp"), "int run();\n").unwrap();
    fs::write(r1.join("tools/gen.py"), "print('ok')\n").unwrap();
    let p1 = detect_project_profile(&r1);
    assert_eq!(detect_domain(&r1, &p1), "generic-cli");
    let _ = fs::remove_dir_all(&r1);

    // Case 2: ESPHome-style C++ component repo with >2x C++ files vs .py + requirements.txt
    let r2 = temp_repo("cpp_esphome");
    fs::create_dir_all(r2.join("components/hvac")).unwrap();
    fs::write(r2.join("requirements.txt"), "pytest\n").unwrap();
    for i in 0..5 {
        fs::write(r2.join(format!("components/hvac/unit_{i}.cpp")), "void f() {}\n").unwrap();
        fs::write(r2.join(format!("components/hvac/unit_{i}.h")), "void f();\n").unwrap();
    }
    fs::write(r2.join("components/hvac/__init__.py"), "x = 1\n").unwrap();
    let p2 = detect_project_profile(&r2);
    assert_eq!(detect_domain(&r2, &p2), "generic-cli");
    let _ = fs::remove_dir_all(&r2);

    // Case 3: Pure Python repo with 1 C extension stays python-core
    let r3 = temp_repo("py_cext");
    fs::create_dir_all(r3.join("src")).unwrap();
    fs::write(r3.join("pyproject.toml"), "[project]\nname='pkg'\n").unwrap();
    fs::write(r3.join("src/a.py"), "def a(): return 1\n").unwrap();
    fs::write(r3.join("src/b.py"), "def b(): return 2\n").unwrap();
    fs::write(r3.join("src/_speed.c"), "int s() { return 1; }\n").unwrap();
    let p3 = detect_project_profile(&r3);
    assert_eq!(detect_domain(&r3, &p3), "python-core");
    let _ = fs::remove_dir_all(&r3);
}

#[test]
fn v181_real_oss_standard_mode_false_positives_downgraded_or_clean() {
    // 1. OS-conditional JS ternaries (adm-zip, deepl-cli)
    let js_clean_or_warn: &[(&str, &str)] = &[
        (
            "test/extract.test.js",
            "(isWin ? it.skip : it)('handles colon', async () => { expect(1).toBe(1); });\n",
        ),
        (
            "test/links.test.js",
            "(isWin ? describe.skip : describe)('symlinks', () => { it('ok', () => { expect(1).toBe(1); }); });\n",
        ),
        (
            "tests/integration/sync.integration.test.ts",
            "? describe.skip\n",
        ),
    ];
    for (file, code) in js_clean_or_warn {
        let (blk, _) = scan_content_anti_cheat_tiered(file, code, false);
        assert!(blk.is_empty(), "Standard must not block {file}: {blk:?}");
    }

    // 2. Descriptive env/privilege skips & helper files warn in Standard, stay blocked in Strict
    let warn_in_std_block_in_strict: &[(&str, &str)] = &[
        (
            "packages/openclaw/test/recall.test.mjs",
            "t.skip(\"Creating file symlinks requires Windows developer mode or administrator privileges\");\n",
        ),
        (
            "releasecheck/releasecheck_test.go",
            "t.Skip(\"requires a drive-letter temporary directory\")\n",
        ),
        (
            "batch_live_test.go",
            "t.Skipf(\"ping writable db: %v\", err)\n",
        ),
        (
            "tests/_common.py",
            "self.skipTest(reason)\n",
        ),
        (
            "tests/conftest.py",
            "pytest.skip(reason)\n",
        ),
        (
            "tests/unittests/gtest_compat/CppUnitTest.h",
            "return new TestCase(isIgnored ? +[] { GTEST_SKIP() << \"Ignored by TEST_IGNORE()\"; } : &Run);\n",
        ),
        (
            "Tests/QuickTests/FunctionalTests/AfterEachTests.swift",
            "throw XCTSkip(\"this test is intentionally skipped\")\n",
        ),
        (
            "tests/test_testserver.py",
            "@pytest.mark.skip(reason=\"this fails non-deterministically under pytest-xdist\")\ndef test_srv(): assert 1 == 1\n",
        ),
    ];
    for (file, code) in warn_in_std_block_in_strict {
        let (std_blk, std_warn) = scan_content_anti_cheat_tiered(file, code, false);
        assert!(
            std_blk.is_empty(),
            "Standard mode must NOT block {file}: {code:?}, got blk={std_blk:?}"
        );
        assert!(
            !std_warn.is_empty(),
            "Standard mode must still emit warning for {file}: {code:?}"
        );
        assert!(
            !scan_content_anti_cheat(file, code).is_empty(),
            "Strict mode must still block {file}: {code:?}"
        );
    }

    // 3. Bare / todo cheats MUST remain hard-blocked in Standard
    let still_blocked: &[(&str, &str)] = &[
        (
            "tests/a.test.mjs",
            "t.skip();\n",
        ),
        (
            "tests/a_test.go",
            "t.Skip()\n",
        ),
        (
            "Tests/A.swift",
            "throw XCTSkip()\n",
        ),
        (
            "tests/test_a.py",
            "@pytest.mark.skip(reason=\"todo fix\")\ndef test_a(): assert 1 == 1\n",
        ),
        (
            "tests/test_b.py",
            "@pytest.mark.skip\ndef test_b(): assert 1 == 1\n",
        ),
    ];
    for (file, code) in still_blocked {
        let (std_blk, _) = scan_content_anti_cheat_tiered(file, code, false);
        assert!(!std_blk.is_empty(), "Standard MUST block {file}: {code:?}");
    }

    // 4. Rust macro match arm `$pat => assert!(true),` (ogham/exa) is clean even in Strict
    let exa_code = concat!(
        "$pat => assert!(true),\n",
    );
    let (eb, ew) = scan_content_anti_cheat_tiered("src/options/view.rs", exa_code, true);
    assert!(eb.is_empty() && ew.is_empty(), "match-arm assert true must be clean: eb={eb:?} ew={ew:?}");

    // 5. Python inline ternary & short-circuit guarded pytest.skip (codex_1)
    let py_inline_ok = &[
        "def test_unix(): pytest.skip('POSIX only') if sys.platform == 'win32' else None\n",
        "def test_sym(): sys.platform == 'win32' and pytest.skip('POSIX only')\n",
    ];
    for code in py_inline_ok {
        let (pb, pw) = scan_content_anti_cheat_tiered("tests/test_plat.py", code, true);
        assert!(pb.is_empty() && pw.is_empty(), "guarded inline pytest.skip must be clean: {code:?} pb={pb:?} pw={pw:?}");
    }
    let py_inline_bad = concat!(
        "def test_bad(): pytest.skip('POSIX only') if True else None\n",
    );
    assert!(!scan_content_anti_cheat("tests/test_bad.py", py_inline_bad).is_empty());
}

#[test]
fn v181_mock_coverage_ignores_msw_passthrough_and_unrelated_mocks() {
    // 1. MSW passthrough-only test is NOT mock_only
    let r_msw = temp_repo("msw_pt");
    fs::create_dir_all(r_msw.join("src")).unwrap();
    fs::create_dir_all(r_msw.join("tests")).unwrap();
    fs::write(
        r_msw.join("src/orders.ts"),
        "export const f = () => fetch('https://api.orders.example/v1/orders/1');\n",
    )
    .unwrap();
    fs::write(
        r_msw.join("tests/orders.test.ts"),
        concat!(
            "import { http, passthrough } from 'msw';\n",
            "import { setupServer } from 'msw/node';\n",
            "const server = setupServer(http.get('https://api.orders.example/v1/orders/:id', () => passthrough()));\n",
            "test('live', async () => { const r = await f(); expect(r.status).toBe(200); });\n",
        ),
    )
    .unwrap();
    assert!(!analyze_mock_coverage(&r_msw, "web-app", false).mock_only_detected);
    let _ = fs::remove_dir_all(&r_msw);

    // 2. Python patching only logger/time/os.environ is NOT mock_only
    let r_py = temp_repo("py_unrel");
    fs::create_dir_all(r_py.join("src")).unwrap();
    fs::create_dir_all(r_py.join("tests")).unwrap();
    fs::write(
        r_py.join("src/client.py"),
        "import requests\ndef health(u): return requests.get(u).status_code\n",
    )
    .unwrap();
    fs::write(
        r_py.join("tests/test_live.py"),
        concat!(
            "from unittest.mock import patch\n",
            "def test_live():\n",
            "    with patch('src.logger.info'), patch('src.time.time', return_value=1), patch.dict('os.environ', {'API_TOKEN': 't'}):\n",
            "        assert health('https://example.test/health') == 200\n",
        ),
    )
    .unwrap();
    assert!(!analyze_mock_coverage(&r_py, "backend-api", false).mock_only_detected);
    let _ = fs::remove_dir_all(&r_py);

    // 3. Python patching requests.get MUST remain mock_only
    let r_py_bad = temp_repo("py_netmock");
    fs::create_dir_all(r_py_bad.join("src")).unwrap();
    fs::create_dir_all(r_py_bad.join("tests")).unwrap();
    fs::write(
        r_py_bad.join("src/client.py"),
        "import requests\ndef health(u): return requests.get(u).status_code\n",
    )
    .unwrap();
    fs::write(
        r_py_bad.join("tests/test_mock.py"),
        concat!(
            "from unittest.mock import patch\n",
            "def test_m():\n",
            "    with patch('requests.get') as m:\n",
            "        assert m is not None\n",
        ),
    )
    .unwrap();
    assert!(analyze_mock_coverage(&r_py_bad, "backend-api", false).mock_only_detected);
    let _ = fs::remove_dir_all(&r_py_bad);

    // 4. Go gomock mocking ONLY NewMockLogger is NOT mock_only
    let r_go = temp_repo("go_logger");
    fs::create_dir_all(r_go.join("src")).unwrap();
    fs::create_dir_all(r_go.join("tests")).unwrap();
    fs::write(
        r_go.join("src/health.go"),
        "package h\nimport \"net/http\"\nfunc Check(u string) { http.Get(u) }\n",
    )
    .unwrap();
    fs::write(
        r_go.join("tests/health_test.go"),
        concat!(
            "package h\n",
            "func TestCheck(t *testing.T) {\n",
            "  ctrl := gomock.NewController(t)\n",
            "  mockLog := NewMockLogger(ctrl)\n",
            "  if mockLog == nil { t.Fatal() }\n",
            "}\n",
        ),
    )
    .unwrap();
    assert!(!analyze_mock_coverage(&r_go, "backend-api", false).mock_only_detected);
    let _ = fs::remove_dir_all(&r_go);
}
