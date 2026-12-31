use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use testlab::glossary::classify_text;
use testlab::models::{GlossaryStore, GlossaryTerm};
use testlab::scanner::{
    analyze_mock_coverage, detect_domain, detect_project_profile, is_test_file,
    scan_content_anti_cheat,
};
use testlab::security::scan_output_internal;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("testlab_w13_{tag}_{}_{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn wave13_scanner_swift_string_gtest_phpt_codex1_and_codex2() {
    // W13-01: swiftlang/swift-corelibs-xctest — XCTSkip inside XCTFail string literal must NOT trigger skip_swift
    let sw = r#"
func testSkip_viaSetUpWithError() {
    XCTFail("should not happen due to XCTSkip in setUpWithError()")
}
"#;
    let sw_v = scan_content_anti_cheat("Tests/Functional/SkippingTestCase/main.swift", sw);
    assert!(
        sw_v.iter().all(|v| v.rule != "skip_swift"),
        "XCTSkip inside XCTFail string literal must not trigger skip_swift: {sw_v:?}"
    );

    // W13-02: google/array_record — multiline GTEST_SKIP()\n << "descriptive reason";
    let cc = r#"
TEST(WriterTest, Ratio) {
  if (options.pad_to_block_boundary()) {
    GTEST_SKIP()
        << "Padded boundaries are known to have bad compression ratio.";
  }
}
"#;
    let cc_v = scan_content_anti_cheat("cpp/array_record_writer_test.cc", cc);
    assert!(
        cc_v.iter().all(|v| v.rule != "skip_gtest"),
        "guarded multiline GTEST_SKIP with descriptive reason must not trigger skip_gtest: {cc_v:?}"
    );

    // W13-03: php-amqp/php-amqp — .phpt files recognized as test files with code ext
    assert!(is_test_file(std::path::Path::new("tests/amqpconnection_construct_basic.phpt")));
    assert!(testlab::scanner::has_test_code_ext(std::path::Path::new("tests/amqpconnection_construct_basic.phpt")));

    // W13-04: conan-io/conan-clion-plugin — Kotlin Gradle project must NOT be python-core
    let d_kt = temp_dir("conan_clion");
    fs::write(
        d_kt.join("build.gradle.kts"),
        "plugins { id(\"org.jetbrains.kotlin.jvm\") version \"2.0.0\" }\n",
    )
    .unwrap();
    fs::create_dir_all(d_kt.join("src/main/kotlin")).unwrap();
    fs::write(d_kt.join("src/main/kotlin/Plugin.kt"), "class Plugin {}\n").unwrap();
    let prof_kt = detect_project_profile(&d_kt);
    let dom_kt = detect_domain(&d_kt, &prof_kt);
    assert_ne!(dom_kt, "python-core", "Kotlin Gradle project must not be python-core");
    let _ = fs::remove_dir_all(&d_kt);

    // W13-05: codex_1 guarded skips (`or pytest.skip(...)`, single-line `if ...: pytest.skip(...)`, `if (...) { test.skip(true, '...') }`)
    let py_or = "import os, pytest\ndef test_gpu():\n    os.getenv('ENABLE_GPU') or pytest.skip('GPU hardware required for test')\n    assert 2 + 2 == 4\n";
    assert!(
        scan_content_anti_cheat("tests/test_gpu.py", py_or).iter().all(|v| v.rule != "skip_pytest_call"),
        "short-circuit `or pytest.skip(...)` with reason must not trigger skip_pytest_call"
    );
    let py_inline_if = "import os, pytest\ndef test_live():\n    if not os.getenv('RUN_LIVE_TESTS'): pytest.skip('requires live endpoint env')\n    assert check_health() == 200\n";
    assert!(
        scan_content_anti_cheat("tests/test_live.py", py_inline_if).iter().all(|v| v.rule != "skip_pytest_call"),
        "single-line `if cond: pytest.skip(...)` with reason must not trigger skip_pytest_call"
    );
    let ts_if_skip = "test('live', async ({ page }) => {\n  if (!process.env.LIVE_RATES_TOKEN) { test.skip(true, 'requires live API token'); }\n  await page.goto('/rates');\n});\n";
    assert!(
        scan_content_anti_cheat("tests/live.spec.ts", ts_if_skip).iter().all(|v| v.rule != "skip_js"),
        "guarded `if (!env) {{ test.skip(true, reason); }}` must not trigger skip_js"
    );

    // W13-06: codex_2 — Kotlin MockK `coEvery {`, Python `patch("client.logger.info")`, and docstring mention
    let d_kt_m = temp_dir("kt_coevery");
    fs::write(
        d_kt_m.join("Api.kt"),
        "class Api { suspend fun get() = fetch(\"https://api.example.com\") }\n",
    )
    .unwrap();
    fs::write(
        d_kt_m.join("ApiTest.kt"),
        "import io.mockk.coEvery\nimport io.mockk.mockk\nimport kotlin.test.Test\nimport kotlin.test.assertEquals\nclass ApiTest {\n  @Test fun t() {\n    val api = mockk<Api>()\n    coEvery { api.get() } returns \"ok\"\n    assertEquals(\"ok\", \"ok\")\n  }\n}\n",
    )
    .unwrap();
    assert!(
        analyze_mock_coverage(&d_kt_m, "backend-api", false).mock_only_detected,
        "Kotlin MockK coEvery must count as mocked"
    );
    let _ = fs::remove_dir_all(&d_kt_m);

    let d_py_log = temp_dir("py_client_logger");
    fs::write(
        d_py_log.join("client.py"),
        "import requests\ndef fetch_account(u): return requests.get(u).json()\n",
    )
    .unwrap();
    fs::write(
        d_py_log.join("test_client.py"),
        "from unittest.mock import patch\nfrom client import fetch_account\ndef test_acc():\n    with patch('client.logger.info') as m:\n        assert fetch_account('https://staging.example.com')\n",
    )
    .unwrap();
    assert!(
        !analyze_mock_coverage(&d_py_log, "backend-api", false).mock_only_detected,
        "patch('client.logger.info') alongside real HTTP must NOT flag mock_only"
    );
    let _ = fs::remove_dir_all(&d_py_log);

    let d_py_doc = temp_dir("py_docstring_mock");
    fs::write(
        d_py_doc.join("status.py"),
        "import requests\ndef health(u): return requests.get(u).status_code\n",
    )
    .unwrap();
    fs::write(
        d_py_doc.join("test_status.py"),
        "from status import health\ndef test_live():\n    \"\"\"Contract test. Do NOT use unittest.mock.patch here.\"\"\"\n    assert health('https://staging.example.com/health') == 200\n",
    )
    .unwrap();
    assert!(
        !analyze_mock_coverage(&d_py_doc, "backend-api", false).mock_only_detected,
        "mentioning unittest.mock.patch in a docstring must NOT flag mock_only"
    );
    let _ = fs::remove_dir_all(&d_py_doc);
}

#[test]
fn wave13_oss_security_fps() {
    // W13-07: dsh-doublecheck sequential AKIA1234567890ABCDEF & rk-skills synthetic ...0000000000
    let d1 = temp_dir("seq_aws_synth");
    fs::create_dir_all(d1.join("tests")).unwrap();
    let seq_aws = format!("{}1234567890ABCDEF", "AKIA");
    let synth_ant = format!("sk-ant-rkprobe-synthetic-anthropic-{}", "0".repeat(10));
    let synth_ghs = format!("ghs_rkprobeSyntheticJobToken{}", "0".repeat(12));
    let wh_test = format!("{}_dGVzdC1zaWduaW5nLXNlY3JldA==", "whsec");
    fs::write(
        d1.join("tests/gate.spec.ts"),
        format!("const a = '{seq_aws}';\nconst b = '{synth_ant}';\nconst c = '{synth_ghs}';\nconst d = '{wh_test}';\n"),
    )
    .unwrap();
    let r1 = scan_output_internal(&d1, &["tests".into()], true, false, false).unwrap();
    assert_eq!(
        r1.blocking.len(),
        0,
        "sequential/synthetic test secrets should not block: {:?}",
        r1.blocking
    );
    let _ = fs::remove_dir_all(&d1);

    // W13-08: binance-trade-bot commented tgram://123456789:... example + dysnomia JSDoc joke Discord token
    let d2 = temp_dir("comment_tg_discord");
    fs::create_dir_all(d2.join("config")).unwrap();
    let tg_ex = format!("123456789:{}{}", "AABx8iXjE5C-vG4SDhf6", "ARgdFgxYxhuHb4A");
    let dc_joke = format!("{}IHlvdSAgdHJpZWQgMTEx.O5rKAA.dQw4w9WgXcQ_wpV-gGA4PSk_", "MTEx");
    fs::write(
        d2.join("config/apprise_example.yml"),
        format!("# For example:\n# - tgram://{tg_ex}/-606743502\n"),
    )
    .unwrap();
    fs::write(
        d2.join("config/Client.js"),
        format!("/** @param {{String}} token (e.g. `Bot {dc_joke}`) */\n"),
    )
    .unwrap();
    let r2 = scan_output_internal(&d2, &["config".into()], true, false, false).unwrap();
    assert_eq!(
        r2.blocking.len(),
        0,
        "commented example Telegram/Discord tokens should not block: {:?}",
        r2.blocking
    );
    let _ = fs::remove_dir_all(&d2);

    // W13-09: dsh-connect-trae single-line JSON doc PEM ellipsis `-----BEGIN PRIVATE KEY-----…`
    let d3 = temp_dir("pem_ellipsis_doc");
    fs::create_dir_all(d3.join("docs")).unwrap();
    fs::write(
        d3.join("docs/INTL_SG_EVIDENCE.md"),
        "Example: `{\"privateKeyPEM\":\"-----BEGIN PRIVATE KEY-----…\",\"publicKeyPEM\":\"-----BEGIN PUBLIC KEY-----…\"}`\n",
    )
    .unwrap();
    let r3 = scan_output_internal(&d3, &["docs".into()], true, false, false).unwrap();
    assert_eq!(
        r3.blocking.len(),
        0,
        "doc JSON PEM ellipsis snippet must not block: {:?}",
        r3.blocking
    );
    let _ = fs::remove_dir_all(&d3);

    // W13-10: aperture `postgres://user:pass123456@db.example.com/app` + check-if-email-exists `postgres:postgres@postgres` + open-foundry `upgrade-test@postgresql`
    let d4 = temp_dir("db_compose_fps");
    fs::create_dir_all(d4.join("tests/upgrade")).unwrap();
    let ap_dsn = format!("{}//{}:{}@db.example.com/app", "postgres:", "user", "pass123456");
    let re_dsn = format!("{}//{}:{}@postgres:5432/reacher_db", "postgres:", "postgres", "postgres");
    let of_dsn = format!("{}//{}:{}@postgresql:5432/openfoundry", "postgres:", "openfoundry", "upgrade-test");
    fs::write(
        d4.join("tests/upgrade/compose.yaml"),
        format!("a: \"{ap_dsn}\"\nb: \"{re_dsn}\"\nc: \"{of_dsn}\"\n"),
    )
    .unwrap();
    let r4 = scan_output_internal(&d4, &["tests".into()], true, false, false).unwrap();
    assert_eq!(
        r4.blocking.len(),
        0,
        "test/compose dummy Postgres DSNs should not block: {:?}",
        r4.blocking
    );
    let _ = fs::remove_dir_all(&d4);
}

#[test]
fn wave13_multilingual_de_ar_ru_ja_glossary() {
    let store = GlossaryStore {
        schema_version: 1,
        terms: vec![
            GlossaryTerm {
                term: "große straße".to_string(),
                canonical_class: "de_street".to_string(),
                aliases: vec!["großen straße".to_string()],
                definition: "street".to_string(),
                validation_rules: vec![],
                negative_examples: vec![],
                domain: "*".to_string(),
                source: "user".to_string(),
                ..Default::default()
            },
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
                term: "договор".to_string(),
                canonical_class: "ru_contract".to_string(),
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
        ],
    };

    // German capital sharp-s `GROẞEN STRAẞE` -> must match de_street
    let de = classify_text(&store, "Das Büro liegt in der GROẞEN STRAẞE 14.");
    assert!(
        de.canonical_classes.contains(&"de_street".to_string()),
        "German GROẞEN STRAẞE must match de_street: {de:?}"
    );

    // Arabic decade `مر عقد كامل` & negated template `هذا ليس عقد ملزم ولا يُعتد به، بل مجرد نموذج عقد تجريبي للمراجعة فقط.`
    let ar1 = classify_text(&store, "مر عقد كامل دون أي تغيير في السياسة");
    assert!(!ar1.canonical_classes.contains(&"ar_contract".to_string()), "ar decade FP: {ar1:?}");
    let ar2 = classify_text(&store, "هذا ليس عقد ملزم ولا يُعتد به، بل مجرد نموذج عقد تجريبي للمراجعة فقط.");
    assert!(!ar2.canonical_classes.contains(&"ar_contract".to_string()), "ar template FP: {ar2:?}");

    // Russian draft/terminated/invalid
    let ru1 = classify_text(&store, "Это лишь черновик без подписи, официальный договор не заключён.");
    assert!(!ru1.canonical_classes.contains(&"ru_contract".to_string()), "ru not-signed FP: {ru1:?}");
    let ru2 = classify_text(&store, "Образец: договор недействителен и расторгнут");
    assert!(!ru2.canonical_classes.contains(&"ru_contract".to_string()), "ru invalid FP: {ru2:?}");

    // Japanese sample/template
    let ja1 = classify_text(&store, "※この契約書は見本です（法的効力なし）");
    assert!(!ja1.canonical_classes.contains(&"jp_contract".to_string()), "ja sample FP: {ja1:?}");
    let ja2 = classify_text(&store, "契約書テンプレート（見本・未署名）のダウンロード");
    assert!(!ja2.canonical_classes.contains(&"jp_contract".to_string()), "ja template FP: {ja2:?}");
}
