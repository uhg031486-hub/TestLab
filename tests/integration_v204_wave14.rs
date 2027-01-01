use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use testlab::glossary::classify_text;
use testlab::models::{GlossaryStore, GlossaryTerm};
use testlab::scanner::{scan_content_anti_cheat, scan_content_anti_cheat_tiered};
use testlab::security::scan_output_internal;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("testlab_w14_{tag}_{}_{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn wave14_scanner_js_string_literals_multiline_go_swift_pytest() {
    // W14-01: lo1tuma/eslint-plugin-mocha — JS/TS test keywords inside string literals must NOT trigger
    let mocha = r#"
const calls1 = findCalls('wrap(it.only("example", function () {}).timeout(1000).retries(2));', []);
const calls2 = findCalls('with (it("example", function () {})) {}', []);
const calls3 = findCalls('it.skip("disabled", function () {});', []);
"#;
    let mv = scan_content_anti_cheat("source/ast/find-mocha-variable-calls.test.ts", mocha);
    assert!(
        mv.iter().all(|v| !matches!(v.rule.as_str(), "only_js" | "skip_js" | "empty_test_js")),
        "JS test keywords inside string literals must not trigger anti-cheat: {mv:?}"
    );
    // Guard: real it.only outside string literal must still trigger
    let real_only = "it.only('focused', () => { expect(1).toBe(1); });\n";
    assert!(
        scan_content_anti_cheat("tests/real.test.ts", real_only)
            .iter()
            .any(|v| v.rule == "only_js"),
        "real it.only must still trigger only_js"
    );

    // W14-02: mark-when/antemeridiem — multiline test.skip with trailing comma and platform/env guard
    let ts_ml = r#"
test("native pickers", async () => {
  test.skip(
    process.platform !== "darwin" ||
      process.env.MERIDIEM_NATIVE_PICKERS !== "1",
    "Requires a macOS operator to select native OS file/folder panels",
  );
  await runCheck();
});
"#;
    let tsv = scan_content_anti_cheat("tests/desktop-local/native.spec.ts", ts_ml);
    assert!(
        tsv.iter().all(|v| v.rule != "skip_js"),
        "multiline conditional test.skip with trailing comma must not trigger skip_js: {tsv:?}"
    );

    // W14-03: uber-go/nilaway — b.Skip(message) inside enclosing `if dir == ""` with `const message =`
    let go_nilaway = r#"
func BenchmarkNilAway(b *testing.B) {
	if dir == "" {
		const message = "set NILAWAY_BENCH_FX_DIR with .github/scripts/prepare-fx-benchmark.sh"
		if os.Getenv("NILAWAY_BENCH_REQUIRE_FX") == "1" {
			b.Fatal(message)
		}

		b.Skip(message)
	}
}
"#;
    let gnv = scan_content_anti_cheat("nilaway_bench_test.go", go_nilaway);
    assert!(
        gnv.iter().all(|v| v.rule != "skip_go"),
        "guarded b.Skip(message) in nilaway pattern must not trigger skip_go: {gnv:?}"
    );

    // W14-04: hybridgroup/yzma — 3-part concat `"no " + env + " skipping test"` inside `if model == ""`
    let go_yzma = r#"
func typedTestDecider(t *testing.T, env string) {
	model := os.Getenv(env)
	if model == "" {
		t.Skip("no " + env + " skipping test")
	}
}
"#;
    let gyv = scan_content_anti_cheat("exp/decide/model_test.go", go_yzma);
    assert!(
        gyv.iter().all(|v| v.rule != "skip_go"),
        "3-part concat t.Skip inside env guard must not trigger skip_go: {gyv:?}"
    );

    // W14-05: pointfreeco/swift-case-paths — XCTSkipIf env check warns (not blocks) in Standard mode
    let sw = r#"
func testDeprecated() throws {
  try XCTSkipIf(ProcessInfo.processInfo.environment["CI"] != nil)
}
"#;
    let (sw_blk, _sw_warn) =
        scan_content_anti_cheat_tiered("Tests/CasePathsTests/DeprecatedTests.swift", sw, false);
    assert!(
        sw_blk.iter().all(|v| v.rule != "skip_swift"),
        "XCTSkipIf(ProcessInfo.processInfo.environment[...]) must not block in Standard mode: {sw_blk:?}"
    );

    // W14-06: einops & stable-baselines3 — bare pytest.skip() under non-trivial `if` warns in Standard mode
    let py_cond = r#"
def test_backend():
    if not is_backend_tested("torch"):
        pytest.skip()
    assert 1 + 1 == 2
"#;
    let (py_blk, py_warn) =
        scan_content_anti_cheat_tiered("einops/tests/test_examples.py", py_cond, false);
    assert!(
        py_blk.iter().all(|v| v.rule != "skip_pytest_call"),
        "bare pytest.skip() under non-trivial if must not block in Standard mode: {py_blk:?}"
    );
    assert!(
        py_warn.iter().any(|v| v.rule == "skip_pytest_call"),
        "bare pytest.skip() under non-trivial if should still warn in Standard mode"
    );
    let py_triv = "def test_bad():\n    if True:\n        pytest.skip()\n";
    let (triv_blk, _) =
        scan_content_anti_cheat_tiered("tests/test_bad.py", py_triv, false);
    assert!(
        triv_blk.iter().any(|v| v.rule == "skip_pytest_call"),
        "if True: pytest.skip() must stay blocked even in Standard mode"
    );
}

#[test]
fn wave14_oss_security_fps_and_guards() {
    // W14-07: mizzy/serverspec — grep regex matching encrypted PEM header
    let d1 = temp_dir("serverspec_grep");
    fs::create_dir_all(d1.join("lib")).unwrap();
    fs::write(
        d1.join("lib/x509_private_key.rb"),
        "def encrypted?\n  @runner.run_command(\"grep -Ewq \\\"^(Proc-Type.*ENCRYPTED|-----BEGIN ENCRYPTED PRIVATE KEY-----)$\\\" #{name}\").exit_status == 0\nend\n",
    )
    .unwrap();
    let r1 = scan_output_internal(&d1, &["lib".into()], true, false, false).unwrap();
    assert_eq!(
        r1.blocking.len(),
        0,
        "grep regex for PEM header must not block: {:?}",
        r1.blocking
    );
    let _ = fs::remove_dir_all(&d1);

    // W14-08: nix-community/nh — low-entropy dummy ghp_ token (len=24, <=4 unique chars)
    let d2 = temp_dir("nh_dummy_ghp");
    fs::create_dir_all(d2.join("src")).unwrap();
    let dummy_ghp = format!("{}{}bbb", "ghp_", "1".repeat(17));
    fs::write(
        d2.join("src/command.rs"),
        format!("#[cfg(test)]\nmod tests {{\n  #[test] fn t() {{ let _ = \"{dummy_ghp}\"; }}\n}}\n"),
    )
    .unwrap();
    let r2 = scan_output_internal(&d2, &["src".into()], true, false, false).unwrap();
    assert_eq!(
        r2.blocking.len(),
        0,
        "low-entropy dummy ghp token must not block: {:?}",
        r2.blocking
    );
    let _ = fs::remove_dir_all(&d2);

    // W14-09: Get-Concord-AI/concord-mcp — FAKE_KEY in test harness (but prod still blocks!)
    let d3 = temp_dir("concord_fake_key");
    fs::create_dir_all(d3.join("test/e2e")).unwrap();
    fs::create_dir_all(d3.join("src")).unwrap();
    let fake_sk = format!("{}-{}-{}9xQ2mZ7pL4kR8wT1vN5y", "sk", "ant", "api03");
    fs::write(
        d3.join("test/e2e/harnesses.ts"),
        format!("const FAKE_KEY = '{fake_sk}';\n"),
    )
    .unwrap();
    let r3 = scan_output_internal(&d3, &["test".into()], true, false, false).unwrap();
    assert_eq!(
        r3.blocking.len(),
        0,
        "FAKE_KEY in test file must not block: {:?}",
        r3.blocking
    );
    fs::write(
        d3.join("src/prod.ts"),
        format!("const API_KEY = '{fake_sk}';\n"),
    )
    .unwrap();
    let r3_prod = scan_output_internal(&d3, &["src".into()], true, false, false).unwrap();
    assert!(
        !r3_prod.blocking.is_empty(),
        "real-looking sk-ant key in src/prod.ts MUST still block"
    );
    let _ = fs::remove_dir_all(&d3);

    // W14-10: str4d/rage — AGE-SECRET-KEY inside Rust #[cfg(test)] vs outside
    let d4 = temp_dir("rage_cfg_test");
    fs::create_dir_all(d4.join("src")).unwrap();
    let age_body = "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LQPZRY9X8GF2TVDW0S3JN54KHCE";
    let age_tok = format!("{}{age_body}", "AGE-SECRET-KEY-1");
    fs::write(
        d4.join("src/identity.rs"),
        format!("pub fn ok() {{}}\n#[cfg(test)]\nmod tests {{\n  const TEST_SK: &str = \"{age_tok}\";\n}}\n"),
    )
    .unwrap();
    let r4_test = scan_output_internal(&d4, &["src".into()], true, false, false).unwrap();
    assert_eq!(
        r4_test.blocking.len(),
        0,
        "AGE-SECRET-KEY inside #[cfg(test)] must downgrade to warning: {:?}",
        r4_test.blocking
    );
    fs::write(
        d4.join("src/leaked.rs"),
        format!("pub const LIVE_SK: &str = \"{age_tok}\";\n"),
    )
    .unwrap();
    let r4_live = scan_output_internal(&d4, &["src".into()], true, false, false).unwrap();
    assert!(
        r4_live.blocking.iter().any(|f| f.rule_id == "SECRET_AGE_SECRET_KEY"),
        "AGE-SECRET-KEY outside #[cfg(test)] MUST still block"
    );
    let _ = fs::remove_dir_all(&d4);

    // W14-11: clue/reactphp-redis — README.md localhost Redis URL with ignored user
    let d5 = temp_dir("reactphp_redis_readme");
    fs::write(
        d5.join("README.md"),
        "```php\n$redis = new RedisClient('redis://ignored:h%40llo@localhost');\n```\n",
    )
    .unwrap();
    let r5 = scan_output_internal(&d5, &["README.md".into()], true, false, false).unwrap();
    assert_eq!(
        r5.blocking.len(),
        0,
        "README.md redis://ignored:***@localhost must not block: {:?}",
        r5.blocking
    );
    let _ = fs::remove_dir_all(&d5);
}

#[test]
fn wave14_glossary_korean_negation_suffix() {
    let store = GlossaryStore {
        terms: vec![GlossaryTerm {
            term: "마석".to_string(),
            canonical_class: "ko_mana_stone".to_string(),
            aliases: vec![],
            definition: "mana stone".to_string(),
            validation_rules: vec![],
            negative_examples: vec![],
            domain: "*".to_string(),
            source: "user".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let neg = classify_text(&store, "이 광물은 마석이 아니라 일반 석영입니다.");
    assert!(
        !neg.canonical_classes.contains(&"ko_mana_stone".to_string()),
        "Korean negation suffix '마석이 아니라' must suppress match: {neg:?}"
    );
    let pos = classify_text(&store, "동굴에서 순수한 마석을 채굴했습니다.");
    assert!(
        pos.canonical_classes.contains(&"ko_mana_stone".to_string()),
        "positive Korean sentence containing '마석' must still match: {pos:?}"
    );
}
