use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use testlab::glossary::classify_text;
use testlab::models::{GlossaryStore, GlossaryTerm};
use testlab::scanner::{
    analyze_mock_coverage, detect_domain, detect_project_profile, scan_content_anti_cheat,
};
use testlab::security::scan_output_internal;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("testlab_w11_{tag}_{}_{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn wave11_oss_security_fps_and_sourcemap_sensitive_sources() {
    // W11-01: tbxark/mcp-proxy Go comment example URL ("https://user:SECRET#frag@h/p")
    let dir1 = temp_dir("mcp_proxy");
    fs::create_dir_all(dir1.join("internal/config")).unwrap();
    let comment_url = format!("{}//{}:{}#frag@{}/p", "https:", "user", "SECRET", "h");
    fs::write(
        dir1.join("internal/config/validate.go"),
        format!(
            "package config\n// like a port (\"{comment_url}\" yields `invalid port`)\nfunc Validate() {{}}\n"
        ),
    )
    .unwrap();
    let r1 = scan_output_internal(&dir1, &["internal".into()], true, false, false).unwrap();
    assert_eq!(
        r1.blocking.len(),
        0,
        "mcp-proxy doc comment placeholder URL should not block: {:?}",
        r1.blocking
    );
    let _ = fs::remove_dir_all(&dir1);

    // W11-02: team-telnyx/telnyx-cli sequential dummy Tailscale key in *_test.go
    let dir2 = temp_dir("telnyx_tskey");
    fs::create_dir_all(dir2.join("pkg/cmd")).unwrap();
    let fake_tskey = format!("tskey-auth-k1{}2{}", "AbCdEfGh", "IjKlMnOpQrStUv");
    fs::write(
        dir2.join("pkg/cmd/tailscalesubnetrouter_test.go"),
        format!(
            "package cmd\nfunc TestCreate() string {{\n\treturn \"{fake_tskey}\"\n}}\n"
        ),
    )
    .unwrap();
    let r2 = scan_output_internal(&dir2, &["pkg".into()], true, false, false).unwrap();
    assert_eq!(
        r2.blocking.len(),
        0,
        "sequential alpha dummy Tailscale key in *_test.go should not block: {:?}",
        r2.blocking
    );
    let _ = fs::remove_dir_all(&dir2);

    // Real Tailscale key in output must still block
    let dir2b = temp_dir("real_tskey");
    let real_like_tskey = format!("tskey-auth-{}{}", "k9Xp2Qm7Zr4L", "v8Bn1Wc6Jy3H");
    fs::write(
        dir2b.join("config.env"),
        format!("TS_AUTHKEY={real_like_tskey}\n"),
    )
    .unwrap();
    let r2b = scan_output_internal(&dir2b, &[".".into()], false, false, false).unwrap();
    assert!(
        !r2b.blocking.is_empty(),
        "non-sequential Tailscale key must still block"
    );
    let _ = fs::remove_dir_all(&dir2b);

    // W11-03: Synthetic all-zero Google API key placeholders (codex_8 r2094 / r2139)
    let dir3 = temp_dir("google_zero_fp");
    fs::create_dir_all(dir3.join("dist")).unwrap();
    let zero_key1 = format!("AIzaSy{}", "0".repeat(33));
    let zero_key2 = format!("AIzaSy{}TEST", "0".repeat(29));
    fs::write(
        dir3.join("dist/config.js"),
        format!("export const a = \"{zero_key1}\";\nexport const b = \"{zero_key2}\";\n"),
    )
    .unwrap();
    let r3 = scan_output_internal(&dir3, &["dist".into()], false, false, false).unwrap();
    assert_eq!(
        r3.blocking.len(),
        0,
        "synthetic all-zero Google API key placeholders should not block: {:?}",
        r3.blocking
    );
    let _ = fs::remove_dir_all(&dir3);

    // W11-04: Sourcemap sources[] referencing sensitive files (.env.local, id_rsa, *.pem)
    let dir4 = temp_dir("sourcemap_env");
    fs::create_dir_all(dir4.join("dist")).unwrap();
    fs::write(
        dir4.join("dist/app.js.map"),
        r#"{"version":3,"file":"app.js","sources":["../.env.local","../src/app.js"],"sourcesContent":["export const x = 1;","export const y = 2;"],"mappings":"AAAA"}"#,
    )
    .unwrap();
    let r4 = scan_output_internal(&dir4, &["dist".into()], false, false, false).unwrap();
    assert!(
        r4.blocking
            .iter()
            .chain(r4.warnings.iter())
            .any(|f| f.rule_id == "SOURCEMAP_SENSITIVE_SOURCE"),
        "expected SOURCEMAP_SENSITIVE_SOURCE finding, got blocking={:?} warnings={:?}",
        r4.blocking,
        r4.warnings
    );
    let _ = fs::remove_dir_all(&dir4);

    // W11-05: kolesa-team/go-webp guarded Go capability skips ("no SSE4.1", "mmap: %v")
    let go_src = "package resample\nimport \"testing\"\nfunc TestSSE(t *testing.T) {\n\tif cpuMax < sse41 {\n\t\tt.Skip(\"no SSE4.1\")\n\t}\n\tif err != nil {\n\t\tt.Skipf(\"mmap: %v\", err)\n\t}\n}\n";
    let cheats = scan_content_anti_cheat("internal/resample/contract_amd64_test.go", go_src);
    assert!(
        cheats.iter().all(|c| c.rule != "skip_go"),
        "guarded hardware/syscall Go skips should not trigger skip_go: {:?}",
        cheats
    );
}

#[test]
fn wave11_mock_only_blindspots_and_false_positives() {
    // W11-06a: TS node:test t.mock.method(globalThis, "fetch", ...)
    let d1 = temp_dir("node_mock_method");
    fs::create_dir_all(d1.join("src")).unwrap();
    fs::create_dir_all(d1.join("tests")).unwrap();
    fs::write(
        d1.join("src/api.ts"),
        "export async function getUser(id: string) { return fetch(`https://api.example.com/u/${id}`); }\n",
    )
    .unwrap();
    fs::write(
        d1.join("tests/api.test.ts"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\ntest('u', async (t) => {\n  t.mock.method(globalThis, 'fetch', async () => new Response('ok'));\n  assert.equal(1, 1);\n});\n",
    )
    .unwrap();
    let m1 = analyze_mock_coverage(&d1, "web-app", false);
    assert!(
        m1.mock_only_detected,
        "node:test mock.method on fetch should count as mocked: {:?}",
        m1
    );
    let _ = fs::remove_dir_all(&d1);

    // W11-06b: Go manual interface HTTPDoer stub
    let d2 = temp_dir("go_manual_stub");
    fs::write(
        d2.join("billing.go"),
        "package billing\nimport \"net/http\"\ntype HTTPDoer interface { Do(*http.Request) (*http.Response, error) }\nfunc Fetch(c HTTPDoer) error { _, err := c.Do(nil); return err }\n",
    )
    .unwrap();
    fs::write(
        d2.join("billing_test.go"),
        "package billing\nimport (\n\t\"io\"\n\t\"net/http\"\n\t\"strings\"\n\t\"testing\"\n)\ntype stubDoer struct{}\nfunc (stubDoer) Do(req *http.Request) (*http.Response, error) {\n\treturn &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(\"ok\"))}, nil\n}\nfunc TestFetch(t *testing.T) {\n\tif err := Fetch(stubDoer{}); err != nil { t.Fatal(err) }\n}\n",
    )
    .unwrap();
    let m2 = analyze_mock_coverage(&d2, "backend-api", false);
    assert!(
        m2.mock_only_detected,
        "Go manual HTTPDoer stub should count as mocked: {:?}",
        m2
    );
    let _ = fs::remove_dir_all(&d2);

    // W11-06c: Python aliased `import responses as r` + `@r.activate` + `r.add(...)`
    let d3 = temp_dir("py_resp_alias");
    fs::write(
        d3.join("weather.py"),
        "import requests\ndef get_w(): return requests.get('https://api.example.com/w').json()\n",
    )
    .unwrap();
    fs::write(
        d3.join("test_weather.py"),
        "import responses as r\n@r.activate\ndef test_w():\n    r.add(r.GET, 'https://api.example.com/w', json={'ok': True})\n    assert True\n",
    )
    .unwrap();
    let m3 = analyze_mock_coverage(&d3, "backend-api", false);
    assert!(
        m3.mock_only_detected,
        "aliased responses library should count as mocked: {:?}",
        m3
    );
    let _ = fs::remove_dir_all(&d3);

    // W11-07: Python respx pass_through live endpoint should NOT count as mock-only
    let d4 = temp_dir("py_respx_pt");
    fs::write(
        d4.join("svc.py"),
        "import httpx\ndef fetch_status(url): return httpx.get(url).status_code\n",
    )
    .unwrap();
    fs::write(
        d4.join("test_svc.py"),
        "import respx\nfrom svc import fetch_status\ndef test_live():\n    with respx.mock(assert_all_mocked=False, assert_all_called=False) as router:\n        router.get('https://api.example.com/health').pass_through()\n        assert fetch_status('https://api.example.com/health') == 200\n",
    )
    .unwrap();
    let m4 = analyze_mock_coverage(&d4, "backend-api", false);
    assert!(
        !m4.mock_only_detected,
        "respx pass_through live call must NOT be flagged mock_only: {:?}",
        m4
    );
    let _ = fs::remove_dir_all(&d4);

    // W11-08a: Python unrelated MagicMock logger alongside real HTTP call
    let d5 = temp_dir("py_mock_logger");
    fs::write(
        d5.join("orders.py"),
        "import requests\ndef fetch_order(base_url, logger):\n    r = requests.get(f'{base_url}/orders')\n    logger.info('ok')\n    return r.json()\n",
    )
    .unwrap();
    fs::write(
        d5.join("test_orders.py"),
        "from unittest.mock import MagicMock\nfrom orders import fetch_order\ndef test_live():\n    mock_logger = MagicMock()\n    data = fetch_order('https://sandbox.orders.internal', mock_logger)\n    assert data['id'] == '1'\n",
    )
    .unwrap();
    let m5 = analyze_mock_coverage(&d5, "backend-api", false);
    assert!(
        !m5.mock_only_detected,
        "unrelated mock_logger alongside real HTTP should NOT flag mock_only: {:?}",
        m5
    );
    let _ = fs::remove_dir_all(&d5);

    // W11-08b: Go unwired httptest.NewServer (srv.URL / srv.Client never referenced)
    let d6 = temp_dir("go_httptest_unwired");
    fs::write(
        d6.join("inv.go"),
        "package billing\nimport \"net/http\"\nfunc FetchInvoice(id string) int { r, _ := http.Get(\"https://api.example.com/inv/\" + id); return r.StatusCode }\n",
    )
    .unwrap();
    fs::write(
        d6.join("inv_test.go"),
        "package billing\nimport (\n\t\"net/http\"\n\t\"net/http/httptest\"\n\t\"testing\"\n)\nfunc TestLive(t *testing.T) {\n\tsrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))\n\tdefer srv.Close()\n\tif FetchInvoice(\"inv_1\") != 200 { t.Fatal(\"bad\") }\n}\n",
    )
    .unwrap();
    let m6 = analyze_mock_coverage(&d6, "backend-api", false);
    assert!(
        !m6.mock_only_detected,
        "unwired Go httptest.NewServer should NOT flag mock_only: {:?}",
        m6
    );
    let _ = fs::remove_dir_all(&d6);

    // W11-08c: Kotlin unrelated mockk<Clock>() alongside real HttpURLConnection
    let d7 = temp_dir("kt_mock_clock");
    fs::write(
        d7.join("InvoiceClient.kt"),
        "import java.net.HttpURLConnection\nimport java.net.URL\nclass InvoiceClient(val baseUrl: String) { fun fetch(): String = URL(baseUrl).readText() }\n",
    )
    .unwrap();
    fs::write(
        d7.join("InvoiceClientTest.kt"),
        "import io.mockk.every\nimport io.mockk.mockk\nimport java.time.Clock\nimport java.time.Instant\nimport org.junit.jupiter.api.Test\nimport org.junit.jupiter.api.Assertions.assertTrue\nclass InvoiceClientTest {\n  @Test fun live() {\n    val clock = mockk<Clock>()\n    every { clock.instant() } returns Instant.now()\n    assertTrue(InvoiceClient(\"https://staging.example.com\").fetch().contains(\"ok\"))\n  }\n}\n",
    )
    .unwrap();
    let m7 = analyze_mock_coverage(&d7, "backend-api", false);
    assert!(
        !m7.mock_only_detected,
        "Kotlin mockk<Clock> with real HTTP should NOT flag mock_only: {:?}",
        m7
    );
    let _ = fs::remove_dir_all(&d7);

    // W11-08d: TS MSW onUnhandledRequest:'bypass' cross-file mismatch (/v1/health mocked, source fetches /v1/charges)
    let d8 = temp_dir("ts_msw_crossfile");
    fs::create_dir_all(d8.join("src")).unwrap();
    fs::write(
        d8.join("src/payments.ts"),
        "export async function createCharge(n: number) {\n  return fetch('https://api.payments.example/v1/charges', { method: 'POST' });\n}\n",
    )
    .unwrap();
    fs::write(
        d8.join("payments.test.ts"),
        "import { setupServer } from 'msw/node';\nimport { http, HttpResponse } from 'msw';\nimport { test, expect } from 'vitest';\nimport { createCharge } from './src/payments';\nconst server = setupServer(http.get('https://api.payments.example/v1/health', () => HttpResponse.json({ ok: true })));\nserver.listen({ onUnhandledRequest: 'bypass' });\ntest('charge', async () => { const c = await createCharge(49); expect(c).toBeTruthy(); });\n",
    )
    .unwrap();
    let m8 = analyze_mock_coverage(&d8, "web-app", false);
    assert!(
        !m8.mock_only_detected,
        "MSW bypass where source calls unmocked route must NOT flag mock_only: {:?}",
        m8
    );
    let _ = fs::remove_dir_all(&d8);
}

#[test]
fn wave11_bom_and_multilingual_glossary() {
    // W11-09: Leading UTF-8 BOM in filename (e.g. \ufeffschema/orders.graphql)
    let d_bom = temp_dir("bom_graphql");
    fs::create_dir_all(d_bom.join("\u{feff}schema")).unwrap();
    fs::write(
        d_bom.join("\u{feff}schema/orders.graphql"),
        "type Order { id: ID! total: Int! }\ntype Query { order(id: ID!): Order }\n",
    )
    .unwrap();
    let prof = detect_project_profile(&d_bom);
    let dom = detect_domain(&d_bom, &prof);
    assert_eq!(
        dom, "backend-api",
        "UTF-8 BOM filename prefix must not break backend-api detection, got {dom}"
    );
    let _ = fs::remove_dir_all(&d_bom);

    // W11-10: Multilingual Arabic definite prefix + negation clitic + decade polysemy + ZH toponym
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
                term: "灵石".to_string(),
                canonical_class: "spirit_stone".to_string(),
                aliases: vec![],
                definition: "spirit stone".to_string(),
                validation_rules: vec![],
                negative_examples: vec![],
                domain: "*".to_string(),
                source: "user".to_string(),
                ..Default::default()
            },
        ],
    };

    // Arabic definite article `ال` (`العقد`) with tashkeel/tatweel must match!
    let ar_pos = classify_text(&store, "تم توقيع العَـقْـد الرسمي بحضور الطرفين أمس");
    assert!(
        ar_pos.canonical_classes.contains(&"ar_contract".to_string()),
        "Arabic definite article العقد with tashkeel/tatweel must match ar_contract: {:?}",
        ar_pos
    );

    // Arabic clitic negation `وليست عقد ملزم` must NOT match!
    let ar_neg = classify_text(&store, "هذه مجرد مسودة أولية وليست عقد ملزم قانونياً.");
    assert!(
        !ar_neg.canonical_classes.contains(&"ar_contract".to_string()),
        "Arabic وليست negation must suppress ar_contract: {:?}",
        ar_neg
    );

    // Arabic decade polysemy `أكثر من عقد` must NOT match!
    let ar_dec = classify_text(&store, "مضى أكثر من عقد على تأسيس الشركة دون تغيير.");
    assert!(
        !ar_dec.canonical_classes.contains(&"ar_contract".to_string()),
        "Arabic decade phrase أكثر من عقد must suppress ar_contract: {:?}",
        ar_dec
    );

    // Chinese toponym `灵石县` must NOT match spirit stone!
    let zh_place = classify_text(&store, "我们在山西省灵石县出差三天。");
    assert!(
        !zh_place.canonical_classes.contains(&"spirit_stone".to_string()),
        "Chinese toponym 灵石县 must suppress spirit_stone: {:?}",
        zh_place
    );
}
