use std::fs;
use std::path::PathBuf;
use testlab::scanner::{
    analyze_mock_coverage, count_assertions, detect_domain, detect_project_profile,
    discover_test_files,
};

fn temp_repo(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("testlab_v182_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn v182_spring_boot_pom_and_go_with_docs_nextjs_domain_fixes() {
    // 1. Java Maven Spring Boot repo (apache/dubbo-spring-boot-project pattern) -> backend-api
    let sb = temp_repo("spring_boot");
    fs::write(
        sb.join("pom.xml"),
        "<project><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>\n",
    )
    .unwrap();
    fs::create_dir_all(sb.join("src/main/java")).unwrap();
    fs::write(sb.join("src/main/java/App.java"), "class App {}\n").unwrap();
    let p_sb = detect_project_profile(&sb);
    assert_eq!(detect_domain(&sb, &p_sb), "backend-api");
    let _ = fs::remove_dir_all(&sb);

    // 2. Go repo with docs/package.json containing next/react (docs site) MUST NOT become web-app
    let go = temp_repo("go_docs");
    fs::write(go.join("go.mod"), "module example.com/netconf\ngo 1.22\n").unwrap();
    fs::create_dir_all(go.join("docs")).unwrap();
    fs::write(
        go.join("docs/package.json"),
        "{\"dependencies\":{\"next\":\"15.0.0\",\"react\":\"19.0.0\"}}\n",
    )
    .unwrap();
    fs::write(go.join("client.go"), "package netconf\nfunc Connect() {}\n").unwrap();
    let p_go = detect_project_profile(&go);
    assert_eq!(detect_domain(&go, &p_go), "generic-cli");
    let _ = fs::remove_dir_all(&go);
}

#[test]
fn v182_boost_test_assertions_and_gradle_functional_cpp_test_discovery() {
    // 1. Boost.Test assertions count > 0
    let boost_code = concat!(
        "#define BOOST_TEST_MODULE redis_test\n",
        "BOOST_AUTO_TEST_CASE(ping_ok) {\n",
        "    BOOST_TEST(1 == 1);\n",
        "    BOOST_CHECK_EQUAL(2, 2);\n",
        "    BOOST_REQUIRE(true);\n",
        "}\n",
    );
    assert!(
        count_assertions(boost_code) >= 3,
        "expected >=3 Boost.Test assertions, got {}",
        count_assertions(boost_code)
    );

    // 2. Discovery includes Kotlin functionalTest/integrationTest & C++ _test.cc/_tests.cpp
    let repo = temp_repo("discovery");
    fs::create_dir_all(repo.join("mod/src/functionalTest/kotlin/pkg")).unwrap();
    fs::create_dir_all(repo.join("mod/src/integrationTest/java/pkg")).unwrap();
    fs::create_dir_all(repo.join("test")).unwrap();
    fs::write(
        repo.join("mod/src/functionalTest/kotlin/pkg/VerifyPlugin.kt"),
        "class VerifyPlugin { fun t() { assertEquals(1, 1) } }\n",
    )
    .unwrap();
    fs::write(
        repo.join("mod/src/integrationTest/java/pkg/VerifyApi.java"),
        "class VerifyApi { void t() { assertEquals(1, 1); } }\n",
    )
    .unwrap();
    fs::write(
        repo.join("test/frame_test.cc"),
        "TEST(Frame, Ok) { EXPECT_EQ(1, 1); }\n",
    )
    .unwrap();
    let found: Vec<String> = discover_test_files(&repo)
        .into_iter()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .collect();
    assert_eq!(found.len(), 3, "expected 3 discovered test files, got {found:?}");
    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn v182_mock_coverage_ignores_js_console_and_logger_spies() {
    // 1. JS/TS spying only on console.error / logger.info / Date.now is NOT mock_only
    let r_ok = temp_repo("js_spy_ok");
    fs::create_dir_all(r_ok.join("src")).unwrap();
    fs::create_dir_all(r_ok.join("tests")).unwrap();
    fs::write(
        r_ok.join("src/api.ts"),
        "export const ping = () => fetch('https://example.test/ping');\n",
    )
    .unwrap();
    fs::write(
        r_ok.join("tests/api.test.ts"),
        concat!(
            "import { vi, expect, test } from 'vitest';\n",
            "test('live ping logs error', async () => {\n",
            "  const spy = vi.spyOn(console, 'error').mockImplementation(() => {});\n",
            "  const r = await fetch('http://127.0.0.1:8787/ping');\n",
            "  expect(r.status).toBe(200);\n",
            "  expect(spy).toHaveBeenCalledTimes(0);\n",
            "});\n",
        ),
    )
    .unwrap();
    assert!(!analyze_mock_coverage(&r_ok, "web-app", false).mock_only_detected);
    let _ = fs::remove_dir_all(&r_ok);

    // 2. JS/TS spying on globalThis.fetch MUST remain mock_only
    let r_bad = temp_repo("js_spy_fetch");
    fs::create_dir_all(r_bad.join("src")).unwrap();
    fs::create_dir_all(r_bad.join("tests")).unwrap();
    fs::write(
        r_bad.join("src/api.ts"),
        "export const ping = () => fetch('https://example.test/ping');\n",
    )
    .unwrap();
    fs::write(
        r_bad.join("tests/api.test.ts"),
        concat!(
            "import { vi, expect, test } from 'vitest';\n",
            "test('mocked fetch', async () => {\n",
            "  vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('ok'));\n",
            "  expect(1).toBe(1);\n",
            "});\n",
        ),
    )
    .unwrap();
    assert!(analyze_mock_coverage(&r_bad, "web-app", false).mock_only_detected);
    let _ = fs::remove_dir_all(&r_bad);
}
