use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use testlab::glossary::classify_text;
use testlab::mcp::{audit_integrity, init_lab_with_options};
use testlab::models::{EnforcementMode, GlossaryStore, GlossaryTerm};
use testlab::scanner::{analyze_mock_coverage, scan_content_anti_cheat};
use testlab::security::scan_output_internal;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("testlab_w12_{tag}_{}_{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn wave12_xcbeautify_audit_skips_non_code_testdata_and_fit_helper_fp() {
    // W12-01: Non-code .txt log files inside Tests/.../TestData must not be scanned as test code in audit_integrity
    let d = temp_dir("xcbeautify_txt");
    fs::create_dir_all(d.join("Tests/MyLibTests/TestData")).unwrap();
    fs::write(
        d.join("Tests/MyLibTests/SampleTests.swift"),
        "import XCTest\nfinal class SampleTests: XCTestCase { func testOk() { XCTAssertEqual(1, 1) } }\n",
    )
    .unwrap();
    // Simulate a large log fixture containing text that looks like skipped tests
    let mut log_fixture = String::new();
    for _ in 0..500 {
        log_fixture.push_str("Test Case 'foo' it.skip('fake log line', () => {});\n");
    }
    fs::write(
        d.join("Tests/MyLibTests/TestData/large_xcodebuild_log.txt"),
        log_fixture,
    )
    .unwrap();
    init_lab_with_options(&d, Some("generic-cli"), true, EnforcementMode::Enforce, false, &[])
        .unwrap();
    let audit = audit_integrity(&d).unwrap();
    assert_eq!(
        audit["anti_cheat_violations"].as_array().unwrap().len(),
        0,
        "non-code .txt fixture inside TestData must not trigger anti_cheat_violations: {audit}"
    );
    let _ = fs::remove_dir_all(&d);

    // W12-02: archimedes-codes/pi-archimedes ANSI helper fit("hello world", 8) must NOT trigger skip_js
    let ts_helper = r#"
import { describe, it, expect } from 'vitest';
describe('ansi fit', () => {
  it('truncates ascii', () => {
    const result = fit("hello world", 8);
    expect(result.length).toBe(8);
  });
  it('truncates cjk', () => {
    const out = fit("中日", 3);
    expect(out).toBeTruthy();
  });
});
"#;
    let helper_viols = scan_content_anti_cheat("packages/diff/src/ansi/manip.test.ts", ts_helper);
    assert!(
        helper_viols.iter().all(|v| v.rule != "skip_js"),
        "ANSI helper fit(str, width) must not trigger skip_js: {helper_viols:?}"
    );

    // Real Jasmine focused test `fit("focused", () => {})` MUST still trigger skip_js!
    let ts_real_fit = r#"
describe('suite', () => {
  fit("focused test", () => {
    expect(1).toBe(1);
  });
});
"#;
    let real_viols = scan_content_anti_cheat("tests/focused.spec.ts", ts_real_fit);
    assert!(
        real_viols.iter().any(|v| v.rule == "skip_js"),
        "real Jasmine fit(\"focused\", () => {{}}) must still trigger skip_js"
    );

    // W12-03: Go gomock non-network Cache interface mock alongside real http.Client call
    let d_go = temp_dir("go_gomock_cache");
    fs::write(
        d_go.join("profile.go"),
        "package profile\nimport \"net/http\"\ntype Cache interface { Get(string) (string, bool) }\nfunc Fetch(c *http.Client, url string) error { _, err := c.Get(url); return err }\n",
    )
    .unwrap();
    fs::write(
        d_go.join("profile_test.go"),
        "package profile\nimport (\"testing\"; \"go.uber.org/mock/gomock\")\nfunc TestFetch(t *testing.T) {\n\tctrl := gomock.NewController(t)\n\tm := NewMockCache(ctrl)\n\tif m == nil { t.Fatal() }\n\tif err := Fetch(nil, \"https://staging.example.com\"); err != nil { t.Fatal(err) }\n}\n",
    )
    .unwrap();
    let m_go = analyze_mock_coverage(&d_go, "backend-api", false);
    assert!(
        !m_go.mock_only_detected,
        "Go NewMockCache alongside real HTTP should NOT flag mock_only: {m_go:?}"
    );
    let _ = fs::remove_dir_all(&d_go);
}

#[test]
fn wave12_oss_aws_example_db_fixtures_and_dummy_llm_keys() {
    // W12-04: Official AWS doc example keys must not block
    let d_aws = temp_dir("aws_example");
    fs::create_dir_all(d_aws.join("tests")).unwrap();
    let aws_doc1 = format!("{}IOSFODNN7EXAMPLE", "AKIA");
    let aws_doc2 = format!("{}I44QH8DHBEXAMPLE", "AKIA");
    fs::write(
        d_aws.join("tests/test_capture.py"),
        format!("def test_redact():\n    k1 = \"{aws_doc1}\"\n    k2 = \"{aws_doc2}\"\n    assert k1 != k2\n"),
    )
    .unwrap();
    let r_aws = scan_output_internal(&d_aws, &["tests".into()], true, false, false).unwrap();
    assert_eq!(
        r_aws.blocking.len(),
        0,
        "official AWS doc EXAMPLE keys must not block: {:?}",
        r_aws.blocking
    );
    let _ = fs::remove_dir_all(&d_aws);

    // Non-example AWS key in production config MUST still block
    let d_aws_real = temp_dir("aws_real");
    let aws_synth_real = format!("{}Z9X8C7V6B5N4M3L2", "AKIA");
    fs::write(
        d_aws_real.join("prod.env"),
        format!("AWS_ACCESS_KEY_ID={aws_synth_real}\n"),
    )
    .unwrap();
    let r_aws_real = scan_output_internal(&d_aws_real, &[".".into()], false, false, false).unwrap();
    assert!(
        !r_aws_real.blocking.is_empty(),
        "non-example AWS key in prod.env must still block"
    );
    let _ = fs::remove_dir_all(&d_aws_real);

    // W12-05: tomehq/tome & upper/db DSN test fixtures
    let d_db = temp_dir("db_fixtures");
    fs::create_dir_all(d_db.join("tests")).unwrap();
    let tome_dsn = format!("{}//{}:{}@host/db", "postgresql:", "user", "sample-private");
    let upper_dsn = format!("{}//{}:{}@localhost/jedis", "postgres:", "anakin", "skywalker");
    fs::write(
        d_db.join("tests/connection_test.go"),
        format!("package db\nvar a = \"{tome_dsn}\"\nvar b = \"{upper_dsn}\"\n"),
    )
    .unwrap();
    let r_db = scan_output_internal(&d_db, &["tests".into()], true, false, false).unwrap();
    assert_eq!(
        r_db.blocking.len(),
        0,
        "doc-host sample-private & localhost test DSN fixtures must not block: {:?}",
        r_db.blocking
    );
    let _ = fs::remove_dir_all(&d_db);

    // W12-06: SuperClaude dummy test LLM keys in tests/
    let d_llm = temp_dir("superclaude_llm");
    fs::create_dir_all(d_llm.join("tests")).unwrap();
    let dummy_oai = format!("{}-{}{}", "sk", "proj", "-OpenAIKey1234567890");
    let dummy_ant = format!("{}-{}{}", "sk", "ant-api03", "-AnthropicKey123456");
    fs::write(
        d_llm.join("tests/test_doctor_models.py"),
        format!("def test_redact():\n    a = \"{dummy_oai}\"\n    b = \"{dummy_ant}\"\n    assert a and b\n"),
    )
    .unwrap();
    let r_llm = scan_output_internal(&d_llm, &["tests".into()], true, false, false).unwrap();
    assert_eq!(
        r_llm.blocking.len(),
        0,
        "synthetic OpenAIKey1234567890 / AnthropicKey123456 test keys must not block: {:?}",
        r_llm.blocking
    );
    let _ = fs::remove_dir_all(&d_llm);
}

#[test]
fn wave12_multilingual_ar_ja_ko_glossary() {
    let store = GlossaryStore {
        schema_version: 1,
        terms: vec![
            GlossaryTerm {
                term: "عقد".to_string(),
                canonical_class: "ar_contract".to_string(),
                aliases: vec![],
                definition: "contract".to_string(),
                validation_rules: vec![],
                negative_examples: vec![],
                domain: "*".to_string(),
                source: "user".to_string(),
                ..Default::default()
            },
            GlossaryTerm {
                term: "契約書".to_string(),
                canonical_class: "jp_contract".to_string(),
                aliases: vec![],
                definition: "contract".to_string(),
                validation_rules: vec![],
                negative_examples: vec![],
                domain: "*".to_string(),
                source: "user".to_string(),
                ..Default::default()
            },
            GlossaryTerm {
                term: "마석".to_string(),
                canonical_class: "ko_mana_stone".to_string(),
                aliases: vec![],
                definition: "mana stone".to_string(),
                validation_rules: vec![],
                negative_examples: vec![],
                domain: "*".to_string(),
                source: "user".to_string(),
                ..Default::default()
            },
        ],
    };

    // Arabic `وَعَـقْـد` (`و` clitic + tashkeel + tatweel) MUST match ar_contract
    let ar_ok = classify_text(&store, "وَعَـقْـد الإيجار موقّع بين الطرفين");
    assert!(
        ar_ok.canonical_classes.contains(&"ar_contract".to_string()),
        "Arabic clitic و + tashkeel/tatweel must match ar_contract: {ar_ok:?}"
    );

    // Japanese `契約書の草案` (contract draft) must NOT match jp_contract
    let ja_draft = classify_text(&store, "契約書の草案を確認してください");
    assert!(
        !ja_draft.canonical_classes.contains(&"jp_contract".to_string()),
        "Japanese draft phrase 契約書の草案 must suppress jp_contract: {ja_draft:?}"
    );

    // Korean `가짜 마석 거래를 중단하고 마석광산을 폐쇄했습니다.` (fake + mine compound) must NOT match ko_mana_stone
    let ko_trap = classify_text(&store, "가짜 마석 거래를 중단하고 마석광산을 폐쇄했습니다.");
    assert!(
        !ko_trap.canonical_classes.contains(&"ko_mana_stone".to_string()),
        "Korean fake + 마석광산 must suppress ko_mana_stone: {ko_trap:?}"
    );
}
