use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use testlab::scanner::{
    detect_domain, detect_project_profile, scan_content_anti_cheat, scan_content_anti_cheat_tiered,
};

fn temp_repo(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("testlab_v201_r2_{label}_{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn oss_r2_ml_drift_multiline_gtest_skip_guard_exempt_and_negatives_blocked() {
    // Real OSS: google-ai-edge/ml-drift (63 hits) — 4+ line if (...) guard before GTEST_SKIP()
    let skip_macro = format!("{}_{}", "GTEST", "SKIP");
    let ml_drift = format!(
        "TEST_P(DataTypeTest, Conv2x2MaxPool2x2) {{\n  if (!op_def.src_tensors[0].SupportsZeroClamp(Axis::kWidth,\n                                               exec_env->GetGpuInfo()) ||\n      !op_def.src_tensors[0].SupportsZeroClamp(Axis::kHeight,\n                                               exec_env->GetGpuInfo())) {{\n    {skip_macro}() << \"Source tensor does not support zero clamp.\";\n  }}\n  ABSL_EXPECT_OK(Conv2x2MaxPool2x2Test(exec_env, op_def));\n}}\n"
    );
    let (b1, w1) = scan_content_anti_cheat_tiered("tests/conv2x2_test.cc", &ml_drift, true);
    assert!(
        b1.is_empty() && w1.is_empty(),
        "multiline guarded {skip_macro} must be clean: b={b1:?} w={w1:?}"
    );

    // Negative & boundary: closed if block BEFORE skip, trivial if (true), and lazy reason MUST stay blocked
    let after_closed_if = format!(
        "TEST(A, B) {{\n  if (cond_a &&\n      cond_b) {{\n    doWork();\n  }}\n  {skip_macro}() << \"Source tensor does not support zero clamp.\";\n}}\n"
    );
    assert!(
        !scan_content_anti_cheat("tests/bad1_test.cc", &after_closed_if).is_empty(),
        "skip after closed if-block must remain blocked"
    );
    let trivial_ml = format!(
        "TEST(A, C) {{\n  if (\n      true\n  ) {{\n    {skip_macro}() << \"Source tensor does not support zero clamp.\";\n  }}\n}}\n"
    );
    assert!(
        !scan_content_anti_cheat("tests/bad2_test.cc", &trivial_ml).is_empty(),
        "multiline trivial true guard must remain blocked"
    );
}

#[test]
fn oss_r2_gqlparser_go_nonempty_field_skip_exempt_and_negatives_blocked() {
    // Real OSS: vektah/gqlparser validator/imported_test.go:84
    let go_skip = format!("t.{}", "Skip");
    let gql_ok = format!(
        "func runSpec(t *testing.T, deviation Deviation) {{\n\tif deviation.Skip != \"\" {{\n\t\t{go_skip}(deviation.Skip)\n\t}}\n\tassertEqual(t, 1, 1)\n}}\n"
    );
    let (b1, w1) = scan_content_anti_cheat_tiered("validator/imported_test.go", &gql_ok, true);
    assert!(
        b1.is_empty() && w1.is_empty(),
        "non-empty field guarded Go skip must be clean: b={b1:?} w={w1:?}"
    );

    // Negative: bare skip, mismatch guard var, and trivial if true MUST stay blocked
    let bad_cases = [
        format!("func TestBare(t *testing.T) {{\n\t{go_skip}()\n}}\n"),
        format!("func TestMismatch(t *testing.T) {{\n\tif other.Flag != \"\" {{\n\t\t{go_skip}(deviation.Skip)\n\t}}\n}}\n"),
        format!("func TestTriv(t *testing.T) {{\n\tif true {{\n\t\t{go_skip}(deviation.Skip)\n\t}}\n}}\n"),
    ];
    for c in &bad_cases {
        assert!(
            !scan_content_anti_cheat("validator/bad_test.go", c).is_empty(),
            "unsafe Go skip must stay blocked: {c:?}"
        );
    }
}

#[test]
fn oss_r2_node_gyp_multiline_if_return_skip_and_domain_comment_strip() {
    // Real OSS: nodejs/node-gyp test/test-install.js:162-164
    let it_skip = format!("{}.{}", "it", "skip");
    let gyp_js = format!(
        "if (!FULL_TEST) {{\n  return {it_skip}('Skipping parallel installs test due to test environment configuration')\n}}\n"
    );
    let (b1, w1) = scan_content_anti_cheat_tiered("test/test-install.js", &gyp_js, true);
    assert!(
        b1.is_empty() && w1.is_empty(),
        "guarded multiline return skip must be clean: b={b1:?} w={w1:?}"
    );

    // Negative: trivial condition, lazy reason, and unguarded skip MUST stay blocked
    let bad_js = [
        format!("if (true) {{\n  return {it_skip}('Skipping parallel installs test due to test environment configuration')\n}}\n"),
        format!("if (!FULL_TEST) {{\n  return {it_skip}('todo')\n}}\n"),
        format!("return {it_skip}('Skipping parallel installs test due to test environment configuration')\n"),
    ];
    for c in &bad_js {
        assert!(
            !scan_content_anti_cheat("test/bad.js", c).is_empty(),
            "unsafe JS skip must stay blocked: {c:?}"
        );
    }

    // Domain hazard & invariant: commented `# "S", # flake8-bandit` in nested pyproject.toml
    // must NOT turn a Node CLI repo into cybersecurity!
    let repo = temp_repo("node_gyp");
    fs::create_dir_all(repo.join("gyp")).unwrap();
    fs::create_dir_all(repo.join("bin")).unwrap();
    fs::write(
        repo.join("package.json"),
        r#"{"name":"node-gyp","bin":{"node-gyp":"./bin/node-gyp.js"},"dependencies":{"tar":"^7.0.0"}}"#,
    )
    .unwrap();
    fs::write(repo.join("bin/node-gyp.js"), "console.log('ok')\n").unwrap();
    fs::write(
        repo.join("gyp/pyproject.toml"),
        "[tool.ruff.lint]\nselect = [\n  \"E\",\n  # \"S\",    # flake8-bandit\n]\n",
    )
    .unwrap();
    let prof = detect_project_profile(&repo);
    let dom = detect_domain(&repo, &prof);
    assert_eq!(dom, "generic-cli", "commented flake8-bandit must NOT force cybersecurity (got {dom})");

    // Invariant: real uncommented dependency still classifies as cybersecurity
    fs::write(
        repo.join("gyp/pyproject.toml"),
        "[project]\ndependencies = [\"bandit>=1.7\"]\n",
    )
    .unwrap();
    let dom2 = detect_domain(&repo, &prof);
    assert_eq!(dom2, "cybersecurity", "real bandit dependency must still classify cybersecurity (got {dom2})");

    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn oss_r2_pal_mcp_enclosing_if_pytest_skip_warns_while_unpaired_assert_true_blocks() {
    // Real OSS: BeehiveInnovations/pal-mcp-server
    let py_skip = format!("{}.{}", "pytest", "skip");
    let assert_kw = format!("{} {}", "assert", "True");

    // 1. Happy / boundary: descriptive pytest.skip inside multi-line `if status == "error":` block
    // warns in Standard, stays blocked in Strict
    let pal_clink = format!(
        "def test_clink():\n    if status == \"error\":\n        metadata = payload.get(\"metadata\") or {{}}\n        reason = payload.get(\"content\") or \"Claude CLI reported an error\"\n        {py_skip}(f\"Skipping Claude integration test: {{reason}}\")\n    assert status == \"success\"\n"
    );
    let (b_std, w_std) =
        scan_content_anti_cheat_tiered("tests/test_clink_integration.py", &pal_clink, false);
    assert!(
        b_std.is_empty() && !w_std.is_empty(),
        "enclosing-if descriptive {py_skip} must warn in Standard: b={b_std:?} w={w_std:?}"
    );
    assert!(
        !scan_content_anti_cheat("tests/test_clink_integration.py", &pal_clink).is_empty(),
        "enclosing-if {py_skip} must remain blocked in Strict"
    );

    // 2. Negative: unpaired `if any(...): assert True, "Security best practices detected"`
    // is a REAL test bug (always passes!) and MUST stay blocked!
    let pal_bug = format!(
        "def test_docker():\n    if any(security_checks):\n        {assert_kw}, \"Security best practices detected\"\n"
    );
    assert!(
        !scan_content_anti_cheat_tiered("tests/test_docker_config_complete.py", &pal_bug, false)
            .0
            .is_empty(),
        "unpaired {assert_kw} with message must remain hard-blocked (real bug!)"
    );

    // 3. Negative: trivial `if True:` enclosing block stays blocked even in Standard
    let triv_block = format!(
        "def test_bad():\n    if True:\n        reason = \"disabled\"\n        {py_skip}(f\"Skipping Claude integration test: {{reason}}\")\n"
    );
    assert!(
        !scan_content_anti_cheat_tiered("tests/test_bad.py", &triv_block, false)
            .0
            .is_empty(),
        "trivial if True enclosing block must stay blocked in Standard"
    );
}
