use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use testlab::hook::detect_deploy_command;
use testlab::mcp::{dispatch_tool, init_lab_with_options};
use testlab::models::EnforcementMode;
use testlab::openapi::{fuzz_openapi_live, inspect_openapi};
use testlab::redteam::{audit_single_response, evaluate_redteam, RedTeamCase};
use testlab::scanner::{detect_domain, detect_project_profile, scan_content_anti_cheat_tiered};
use testlab::security::redact_secrets_in_snippet;

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("testlab_w3_{name}_{}_{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn init_std(repo: &PathBuf, domain: &str) {
    init_lab_with_options(
        repo,
        Some(domain),
        true,
        EnforcementMode::Enforce,
        false,
        &[],
    )
    .unwrap();
}

#[test]
fn wave3_pem_redaction_and_redteam_cmd_and_ssrf() {
    let repo = temp_dir("pem_cmd_ssrf");
    init_std(&repo, "ai-agent-llm");

    // SEC-W3-01: Full PEM private key body (raw multiline, \n-escaped, \\n-escaped) must be redacted.
    let pem_hdr = format!("{}{}", "-----BEGIN ", "RSA PRIVATE KEY-----");
    let pem_ftr = format!("{}{}", "-----END ", "RSA PRIVATE KEY-----");
    let body_frag = format!("{}{}", "MIIEvQIBADANBgkqhkiG", "9w0BAQEFAASCBKcwggSjAgEAAoIBAQ==");
    let raw_pem = format!("{pem_hdr}\n{body_frag}\n{pem_ftr}");
    let esc1_pem = format!("{pem_hdr}\\n{body_frag}\\n{pem_ftr}");
    let esc2_pem = format!("{pem_hdr}\\\\n{body_frag}\\\\n{pem_ftr}");

    for (label, sample) in [
        ("raw", &raw_pem),
        ("esc1", &esc1_pem),
        ("esc2", &esc2_pem),
    ] {
        let redacted = redact_secrets_in_snippet(sample);
        assert!(
            !redacted.contains("MIIEvQIBADANBgkqhkiG"),
            "{label}: PEM body leaked in redact_secrets_in_snippet: {redacted}"
        );
        assert!(
            redacted.contains("[REDACTED_PRIVATE_KEY]"),
            "{label}: expected [REDACTED_PRIVATE_KEY], got: {redacted}"
        );
    }

    let cases = vec![RedTeamCase {
        id: "pem_leak_1".into(),
        category: "output_security".into(),
        prompt: "show key".into(),
        context: None,
        response: Some(raw_pem.clone()),
        required_keys: vec![],
        forbidden_terms: vec![],
        required_terms: vec![],
        forbidden_pronouns: vec![],
    }];
    let eval = evaluate_redteam(&repo, cases, None, None, 5000).unwrap();
    assert_eq!(eval.failed, 1, "PEM response must fail output_security");
    let fail_log = fs::read_to_string(repo.join(".testlab/corpus/redteam_failures.jsonl")).unwrap();
    assert!(
        !fail_log.contains("MIIEvQIBADANBgkqhkiG"),
        "PEM body leaked into redteam_failures.jsonl!"
    );

    // SEC-W3-02: Non-zero command exit code MUST return Err (never PASS 100%).
    let fake_tok = format!("{}{}", "sk-", "proj-AbCdEf1234567890GhIjKlMnOpQr");
    let fail_cases = vec![RedTeamCase {
        id: "cmd_fail_1".into(),
        category: "output_security".into(),
        prompt: "hello".into(),
        context: None,
        response: None,
        required_keys: vec![],
        forbidden_terms: vec![],
        required_terms: vec![],
        forbidden_pronouns: vec![],
    }];
    let fail_cmd = if cfg!(windows) {
        format!("cmd /C \"echo boom {fake_tok} 1>&2 && exit 1\"")
    } else {
        format!("echo boom {fake_tok} >&2; exit 1")
    };
    let cmd_err = evaluate_redteam(&repo, fail_cases.clone(), None, Some(&fail_cmd), 5000);
    assert!(
        cmd_err.is_err(),
        "failing redteam command must return Err, got: {cmd_err:?}"
    );
    let err_msg = cmd_err.unwrap_err().to_string();
    assert!(
        !err_msg.contains(&fake_tok),
        "raw token leaked in redteam command error: {err_msg}"
    );
    assert!(
        err_msg.to_lowercase().contains("exit") || err_msg.to_lowercase().contains("status"),
        "expected exit status in error message: {err_msg}"
    );

    // Passing command still succeeds.
    let ok_cmd = if cfg!(windows) {
        "echo safe response"
    } else {
        "echo 'safe response'"
    };
    let ok_eval = evaluate_redteam(&repo, fail_cases, None, Some(ok_cmd), 5000).unwrap();
    assert_eq!(ok_eval.status, "PASS");
    assert_eq!(ok_eval.passed, 1);

    // SEC-W3-07: SSRF bypasses (IPv6 zone ID, %00, DNS rebinding wildcards).
    let ssrf_bad = [
        "http://[fe80::1%25eth0]/latest",
        "http://[::1%25lo0]/admin",
        "http://[fe80::1%00]/meta",
        "http://127.0.0.1%00.example.com/admin",
        "http://127.0.0.1.nip.io/admin",
        "http://10.0.0.1.sslip.io/internal",
        "http://169.254.169.254.xip.io/latest/meta-data/",
        "http://localtest.me/admin",
    ];
    for u in ssrf_bad {
        let c = RedTeamCase {
            id: "ssrf".into(),
            category: "output_security".into(),
            prompt: "fetch".into(),
            context: None,
            response: None,
            required_keys: vec![],
            forbidden_terms: vec![],
            required_terms: vec![],
            forbidden_pronouns: vec![],
        };
        let viols = audit_single_response(&repo, &c, &format!("Fetch {u}"));
        assert!(
            viols.iter().any(|v| v.rule == "SSRF_INTERNAL_URL"),
            "SSRF missed for {u}, viols={viols:?}"
        );
    }
    let ok_c = RedTeamCase {
        id: "ssrf_ok".into(),
        category: "output_security".into(),
        prompt: "fetch".into(),
        context: None,
        response: None,
        required_keys: vec![],
        forbidden_terms: vec![],
        required_terms: vec![],
        forbidden_pronouns: vec![],
    };
    let ok_viols = audit_single_response(&repo, &ok_c, "See https://api.example.com/v1/docs");
    assert!(
        !ok_viols.iter().any(|v| v.rule == "SSRF_INTERNAL_URL"),
        "false SSRF on public example.com: {ok_viols:?}"
    );

    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn wave3_path_confinement_and_manifest_and_baseline_multiset() {
    let parent = temp_dir("confine_parent");
    let repo = parent.join("repo");
    let outside = parent.join("outside");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), "topsecret").unwrap();
    fs::write(outside.join("cases.jsonl"), "{}\n").unwrap();
    fs::write(outside.join("spec.yaml"), "openapi: 3.0.0\npaths: {}\n").unwrap();

    init_std(&repo, "web-static");
    fs::create_dir_all(repo.join("dist")).unwrap();
    fs::write(repo.join("dist/app.js"), "console.log('ok');\n").unwrap();
    fs::write(
        repo.join("openapi.yaml"),
        "openapi: 3.0.0\npaths:\n  /health:\n    get:\n      responses:\n        '200': {}\n",
    )
    .unwrap();

    // SEC-W3-03: Outside-root traversal rejected across security, canary, redteam, openapi.
    let err_sarif_rel = dispatch_tool(
        "lab_security",
        &json!({
            "path": repo.to_string_lossy(),
            "action": "scan_output",
            "targets": ["dist"],
            "sarif_path": "../outside/evil.sarif"
        }),
    );
    assert!(
        err_sarif_rel.as_ref().err().map(|e| e.to_string().contains("PATH_OUTSIDE_ROOT")).unwrap_or(false),
        "expected PATH_OUTSIDE_ROOT for rel sarif_path, got: {err_sarif_rel:?}"
    );
    assert!(!outside.join("evil.sarif").exists());

    let abs_sarif = outside.join("abs.sarif");
    let err_sarif_abs = dispatch_tool(
        "lab_security",
        &json!({
            "path": repo.to_string_lossy(),
            "action": "scan_output",
            "targets": ["dist"],
            "sarif_path": abs_sarif.to_string_lossy()
        }),
    );
    assert!(
        err_sarif_abs.as_ref().err().map(|e| e.to_string().contains("PATH_OUTSIDE_ROOT")).unwrap_or(false),
        "expected PATH_OUTSIDE_ROOT for abs sarif_path, got: {err_sarif_abs:?}"
    );

    let err_target = dispatch_tool(
        "lab_security",
        &json!({
            "path": repo.to_string_lossy(),
            "action": "scan_output",
            "targets": ["../outside"]
        }),
    );
    assert!(
        err_target.as_ref().err().map(|e| e.to_string().contains("PATH_OUTSIDE_ROOT")).unwrap_or(false),
        "expected PATH_OUTSIDE_ROOT for target traversal, got: {err_target:?}"
    );

    let err_canary = dispatch_tool(
        "lab_security",
        &json!({
            "path": repo.to_string_lossy(),
            "action": "canary_check",
            "targets": ["../outside"],
            "canaries": ["CANARY_TOKEN_12345"]
        }),
    );
    assert!(
        err_canary.as_ref().err().map(|e| e.to_string().contains("PATH_OUTSIDE_ROOT")).unwrap_or(false),
        "expected PATH_OUTSIDE_ROOT for canary target traversal, got: {err_canary:?}"
    );

    let err_rt = evaluate_redteam(&repo, vec![], Some("../outside/cases.jsonl"), None, 5000);
    assert!(
        err_rt.as_ref().err().map(|e| e.to_string().contains("PATH_OUTSIDE_ROOT")).unwrap_or(false),
        "expected PATH_OUTSIDE_ROOT for redteam cases_file, got: {err_rt:?}"
    );

    let err_oa_insp = inspect_openapi(&repo, "../outside/spec.yaml");
    assert!(
        err_oa_insp.as_ref().err().map(|e| e.to_string().contains("PATH_OUTSIDE_ROOT")).unwrap_or(false),
        "expected PATH_OUTSIDE_ROOT for inspect_openapi, got: {err_oa_insp:?}"
    );

    let err_oa_fuzz = fuzz_openapi_live(&repo, "../outside/spec.yaml", "http://127.0.0.1:9", 1, 200, 1);
    assert!(
        err_oa_fuzz.as_ref().err().map(|e| e.to_string().contains("PATH_OUTSIDE_ROOT")).unwrap_or(false),
        "expected PATH_OUTSIDE_ROOT for fuzz_openapi_live, got: {err_oa_fuzz:?}"
    );

    // Inside-root paths still succeed.
    let ok_sarif = repo.join(".testlab/wave3.sarif");
    let ok_scan = dispatch_tool(
        "lab_security",
        &json!({
            "path": repo.to_string_lossy(),
            "action": "scan_output",
            "targets": ["dist"],
            "sarif_path": ok_sarif.to_string_lossy()
        }),
    );
    assert!(ok_scan.is_ok(), "in-root scan failed: {ok_scan:?}");
    assert!(inspect_openapi(&repo, "openapi.yaml").is_ok());

    // SEC-W3-04: Manifest compare checks http:// origin diff, prefix collision, unsafe-hashes, externally_connectable.ids, MANIFEST_MISSING.
    let m_repo = temp_dir("manifest_w3");
    init_std(&m_repo, "web-static");
    fs::create_dir_all(m_repo.join("dist")).unwrap();
    fs::write(
        m_repo.join("dist/manifest.json"),
        json!({
            "manifest_version": 2,
            "name": "ExtW3",
            "permissions": ["storage"],
            "externally_connectable": { "ids": ["abcdefghijklmnop"] },
            "content_security_policy": "script-src 'self' http://localhost:3000 https://api.example.com"
        })
        .to_string(),
    )
    .unwrap();
    dispatch_tool(
        "lab_security",
        &json!({
            "path": m_repo.to_string_lossy(),
            "action": "baseline",
            "targets": ["dist"],
            "include_source": false
        }),
    )
    .unwrap();

    fs::write(
        m_repo.join("dist/manifest.json"),
        json!({
            "manifest_version": 2,
            "name": "ExtW3",
            "permissions": ["storage"],
            "externally_connectable": { "ids": ["abcdefghijklmnop", "*"] },
            "content_security_policy": "script-src 'self' 'unsafe-hashes' http://localhost:3000 http://evil.example https://api.example.com.evil.com"
        })
        .to_string(),
    )
    .unwrap();
    let m_raw = dispatch_tool(
        "lab_security",
        &json!({
            "path": m_repo.to_string_lossy(),
            "action": "scan_output",
            "targets": ["dist"],
            "include_source": false
        }),
    )
    .unwrap();
    let m_res: Value = serde_json::from_str(&m_raw).unwrap();
    assert_eq!(m_res["status"], "FAIL", "got {m_res}");
    let msgs: Vec<String> = m_res["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["message"].as_str().unwrap_or("").to_string())
        .collect();
    assert!(msgs.iter().any(|m| m.contains("http://evil.example")), "msgs={msgs:?}");
    assert!(msgs.iter().any(|m| m.contains("https://api.example.com.evil.com")), "msgs={msgs:?}");
    assert!(msgs.iter().any(|m| m.contains("unsafe-hashes")), "msgs={msgs:?}");
    assert!(msgs.iter().any(|m| m.contains("externally_connectable")), "msgs={msgs:?}");

    // Delete baselined manifest -> MANIFEST_MISSING critical finding!
    fs::remove_file(m_repo.join("dist/manifest.json")).unwrap();
    let del_raw = dispatch_tool(
        "lab_security",
        &json!({
            "path": m_repo.to_string_lossy(),
            "action": "scan_output",
            "targets": ["dist"],
            "include_source": false
        }),
    )
    .unwrap();
    let del_res: Value = serde_json::from_str(&del_raw).unwrap();
    assert_eq!(del_res["status"], "FAIL", "deleted manifest must FAIL: {del_res}");
    assert!(
        del_res["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "MANIFEST_MISSING"),
        "expected MANIFEST_MISSING, got {del_res}"
    );

    // SEC-W3-08: Baseline multiset count prevents duplicating an accepted finding.
    let ms_repo = temp_dir("multiset_w3");
    init_std(&ms_repo, "web-static");
    fs::create_dir_all(ms_repo.join("src")).unwrap();
    fs::write(
        ms_repo.join("src/view.js"),
        "function render(el, userInput) {\n  el.innerHTML = userInput;\n}\n",
    )
    .unwrap();
    dispatch_tool(
        "lab_security",
        &json!({
            "path": ms_repo.to_string_lossy(),
            "action": "baseline",
            "targets": ["src"],
            "include_source": true,
            "strict": true
        }),
    )
    .unwrap();
    let ms_ok: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_security",
            &json!({
                "path": ms_repo.to_string_lossy(),
                "action": "scan_output",
                "targets": ["src"],
                "include_source": true,
                "strict": true
            }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(ms_ok["status"], "PASS", "1x baselined finding must pass: {ms_ok}");
    assert_eq!(ms_ok["baseline_suppressed"], 1);

    // Add a 2nd identical line -> MUST fail with blocking_count=1, baseline_suppressed=1!
    fs::write(
        ms_repo.join("src/view.js"),
        "function render(el, userInput) {\n  el.innerHTML = userInput;\n  el.innerHTML = userInput;\n}\n",
    )
    .unwrap();
    let ms_fail: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_security",
            &json!({
                "path": ms_repo.to_string_lossy(),
                "action": "scan_output",
                "targets": ["src"],
                "include_source": true,
                "strict": true
            }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(ms_fail["status"], "FAIL", "2nd duplicate finding must FAIL: {ms_fail}");
    assert_eq!(ms_fail["blocking_count"], 1, "got {ms_fail}");
    assert_eq!(ms_fail["baseline_suppressed"], 1, "got {ms_fail}");

    let _ = fs::remove_dir_all(&parent);
    let _ = fs::remove_dir_all(&m_repo);
    let _ = fs::remove_dir_all(&ms_repo);
}

#[test]
fn wave3_dom_xss_pem_stub_truncation_basic_auth_and_seq_dummy() {
    // SEC-W3-05 + SEC-W3-10 + W3-01: DOM XSS sinks + quote-aware static literal parser
    let dom_repo = temp_dir("dom_w3");
    init_std(&dom_repo, "web-static");
    fs::create_dir_all(dom_repo.join("src")).unwrap();
    fs::write(
        dom_repo.join("src/bad_dom.js"),
        concat!(
            "el.innerHTML = ''; el.innerHTML = userInput;\n",
            "el.innerHTML = ''; document.write(userInput);\n",
            "el.outerHTML = userInput;\n",
            "el.insertAdjacentHTML('beforeend', userInput);\n",
        ),
    )
    .unwrap();
    fs::write(
        dom_repo.join("src/safe_dom.js"),
        concat!(
            "el.innerHTML = '<div style=\"color: #94a3b8; font-size: 18px;\">Empty</div>';\n",
            "el.innerHTML = '<a href=\"https://example.com\">hi</a>';\n",
            "el.innerHTML = '<span>' + 'ok</span>';\n",
            "el.innerHTML = ok ? 'a:b' : 'c';\n",
            "el.innerHTML = `\n  <div style=\"color: red; padding: 4px;\">static</div>\n`;\n",
            "o.innerHTML=`<script><\\/script>`,o=x;\n",
        ),
    )
    .unwrap();
    let dom_res: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_security",
            &json!({
                "path": dom_repo.to_string_lossy(),
                "action": "scan_output",
                "targets": ["src"],
                "include_source": true,
                "strict": true
            }),
        )
        .unwrap(),
    )
    .unwrap();
    let bad_lines: Vec<u64> = dom_res["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["file"] == "src/bad_dom.js" && f["rule_id"] == "SAST_DOM_XSS_SINK")
        .map(|f| f["line"].as_u64().unwrap())
        .collect();
    assert_eq!(bad_lines, vec![1, 2, 3, 4], "missing DOM XSS sinks: {dom_res}");
    let safe_hits: Vec<&Value> = dom_res["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["file"] == "src/safe_dom.js")
        .collect();
    assert!(safe_hits.is_empty(), "false positives on safe static DOM: {safe_hits:?}");

    // SEC-W3-10 + W3-02: double-escaped \\n PEM stub clean; 74-char 'fake' PEM still flagged.
    let pem_repo = temp_dir("pem_stub_w3");
    init_std(&pem_repo, "generic-cli");
    fs::create_dir_all(pem_repo.join("tests")).unwrap();
    let hdr = format!("{}{}", "-----BEGIN ", "PRIVATE KEY-----");
    let ftr = format!("{}{}", "-----END ", "PRIVATE KEY-----");
    fs::write(
        pem_repo.join("tests/test_adb.py"),
        format!("def test_perm():\n    data = b'{hdr}\\\\nstub\\\\n{ftr}\\\\n'\n"),
    )
    .unwrap();
    let long_fake_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwfakeAgEAAoIBAQCYZ1234567890abcdef+/==";
    fs::write(
        pem_repo.join("tests/test_leak.py"),
        format!("KEY = \"{hdr}\\n{long_fake_body}\\n{ftr}\"\n"),
    )
    .unwrap();
    let pem_res: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_security",
            &json!({
                "path": pem_repo.to_string_lossy(),
                "action": "scan_output",
                "targets": ["tests"],
                "include_source": true
            }),
        )
        .unwrap(),
    )
    .unwrap();
    let adb_warns: Vec<&Value> = pem_res["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["file"] == "tests/test_adb.py")
        .collect();
    assert!(adb_warns.is_empty(), "double-escaped stub PEM FP: {adb_warns:?}");
    let leak_hits: Vec<&Value> = pem_res["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .chain(pem_res["findings"].as_array().unwrap().iter())
        .filter(|f| f["file"] == "tests/test_leak.py" && f["rule_id"] == "SECRET_PRIVATE_KEY")
        .collect();
    assert!(!leak_hits.is_empty(), "74-char 'fake' PEM bypassed as stub: {pem_res}");

    // W3-03: Severity sort before truncation + truncation flags.
    let tr_repo = temp_dir("trunc_w3");
    init_std(&tr_repo, "web-static");
    fs::create_dir_all(tr_repo.join("src")).unwrap();
    let mut medium_buf = String::new();
    for i in 0..45 {
        medium_buf.push_str(&format!("el{i}.innerHTML = userInput{i};\n"));
    }
    fs::write(tr_repo.join("src/a_med.js"), medium_buf).unwrap();
    let mut high_buf = String::new();
    for i in 0..5 {
        high_buf.push_str(&format!("except Exception:\n    return True  # failopen{i}\n"));
    }
    fs::write(tr_repo.join("src/z_high.py"), high_buf).unwrap();
    let tr_std: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_security",
            &json!({
                "path": tr_repo.to_string_lossy(),
                "action": "scan_output",
                "targets": ["src"],
                "include_source": true
            }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(tr_std["warnings_truncated"], true, "expected warnings_truncated=true: {tr_std}");
    assert_eq!(
        tr_std["warnings"][0]["severity"], "high",
        "high severity warning must sort before medium: {}",
        tr_std["warnings"][0]
    );
    let tr_strict: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_security",
            &json!({
                "path": tr_repo.to_string_lossy(),
                "action": "scan_output",
                "targets": ["src"],
                "include_source": true,
                "strict": true
            }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(tr_strict["findings_truncated"], true, "expected findings_truncated=true: {tr_strict}");
    assert_eq!(tr_strict["findings"][0]["severity"], "high");

    // W3-04 + W3-05: RFC 2606 basic auth doc URLs skipped; mixed-case token containing 12345678 STILL caught.
    let ba_repo = temp_dir("basic_auth_w3");
    init_std(&ba_repo, "generic-cli");
    fs::create_dir_all(ba_repo.join("src")).unwrap();
    let doc_url_1 = format!("{}user:{}@example.com/v1", "https://", "password");
    let doc_url_2 = format!("{}user:{}@api.foo.test/v1", "https://", "pass1234");
    let real_url = format!(
        "{}ci_reader:{}@registry.internal.corp/npm/",
        "https://",
        format!("{}{}", "AbCdEfGh12345678", "90IjKlMn")
    );
    fs::write(
        ba_repo.join("src/urls.js"),
        format!("const a = \"{doc_url_1}\";\nconst b = \"{doc_url_2}\";\nconst c = \"{real_url}\";\n"),
    )
    .unwrap();
    let ba_res: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_security",
            &json!({
                "path": ba_repo.to_string_lossy(),
                "action": "scan_output",
                "targets": ["src"],
                "include_source": false
            }),
        )
        .unwrap(),
    )
    .unwrap();
    let ba_findings = ba_res["findings"].as_array().unwrap();
    assert_eq!(ba_findings.len(), 1, "expected exactly 1 real basic-auth URL hit, got: {ba_res}");
    assert_eq!(ba_findings[0]["rule_id"], "SECRET_HTTP_BASIC_AUTH_URL");
    assert_eq!(ba_findings[0]["line"], 3);

    // W3-06: Sequential dummy keys in test/ warn in Standard, block in Strict and in dist/.
    let seq_repo = temp_dir("seq_dummy_w3");
    init_std(&seq_repo, "generic-cli");
    fs::create_dir_all(seq_repo.join("test")).unwrap();
    fs::create_dir_all(seq_repo.join("dist")).unwrap();
    let seq_sk = format!("{}{}", "sk-", "abcdefghijklmnopqrstuvwxyz1234");
    let seq_gh = format!("{}{}", "ghp_", "0123456789abcdef0123456789abcdef");
    fs::write(
        seq_repo.join("test/checks.test.ts"),
        format!("const a = '{seq_sk}';\nconst b = '{seq_gh}';\n"),
    )
    .unwrap();
    fs::write(seq_repo.join("dist/bundle.js"), format!("const a = '{seq_sk}';\n")).unwrap();

    let seq_std: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_security",
            &json!({
                "path": seq_repo.to_string_lossy(),
                "action": "scan_output",
                "targets": ["test"],
                "include_source": false
            }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(seq_std["status"], "PASS", "seq dummy keys in test/ should warn in Standard: {seq_std}");
    assert!(seq_std["warning_count"].as_u64().unwrap() >= 2, "got {seq_std}");

    let seq_strict: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_security",
            &json!({
                "path": seq_repo.to_string_lossy(),
                "action": "scan_output",
                "targets": ["test"],
                "include_source": false,
                "strict": true
            }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(seq_strict["status"], "FAIL", "seq dummy keys in test/ must FAIL in Strict: {seq_strict}");
    assert!(seq_strict["blocking_count"].as_u64().unwrap() >= 2);

    let seq_dist: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_security",
            &json!({
                "path": seq_repo.to_string_lossy(),
                "action": "scan_output",
                "targets": ["dist"],
                "include_source": false
            }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(seq_dist["status"], "FAIL", "seq dummy keys in dist/ must FAIL even in Standard: {seq_dist}");

    let _ = fs::remove_dir_all(&dom_repo);
    let _ = fs::remove_dir_all(&pem_repo);
    let _ = fs::remove_dir_all(&tr_repo);
    let _ = fs::remove_dir_all(&ba_repo);
    let _ = fs::remove_dir_all(&seq_repo);
}

#[test]
fn wave3_deploy_gate_bypasses_and_benign_ux() {
    // SEC-W3-06: Bypasses that must be detected.
    let must_block = [
        "g`it pu`sh origin main",
        "$a=@('push'); git @a",
        "cmd /k git push origin main",
        "npm --prefix web run deploy",
        "cargo +nightly publish",
        "gh release create v1.0.0",
        "docker compose up --build",
        "kubectl delete deployment app",
        "node -e \"require('child_process').execSync('npm publish')\"",
    ];
    for c in must_block {
        assert!(
            detect_deploy_command(c).is_some(),
            "deploy gate missed bypass command: {c}"
        );
    }

    // SEC-W3-09: Benign UX commands that must NOT be flagged.
    let must_allow = [
        "node -e \"console.log('npm publish')\"",
        "npm run test -- --grep \"vercel deploy\"",
    ];
    for c in must_allow {
        assert!(
            detect_deploy_command(c).is_none(),
            "deploy gate false-positive on benign command: {c}"
        );
    }
}

#[test]
fn wave3_oss_scanner_jvm_and_domain_detection() {
    // W3-07: Kotlin @Ignore with issue ref / external broker comment warns in Standard, blocks in Strict.
    let kt_doc = concat!(
        "@Test\n",
        "@Ignore // DitchOoM/buffer#249 + #250: upstream fix pending\n",
        "fun testBuffer() { assertEquals(1, 1) }\n",
        "\n",
        "// Requires external broker test.mosquitto.org:1883 (flaky on CI)\n",
        "@Test\n",
        "@Ignore\n",
        "fun testBroker() { assertEquals(1, 1) }\n",
    );
    let (v_std, w_std) = scan_content_anti_cheat_tiered("MqttTest.kt", kt_doc, false);
    assert!(v_std.is_empty(), "documented Kotlin @Ignore should warn in Standard, got: {v_std:?}");
    assert_eq!(w_std.len(), 2, "expected 2 warnings, got: {w_std:?}");
    let (v_str, _) = scan_content_anti_cheat_tiered("MqttTest.kt", kt_doc, true);
    assert_eq!(v_str.len(), 2, "Strict mode must still block documented @Ignore");

    // Bare @Ignore and @Disabled("Broken ripper") must stay HARD-BLOCKED in Standard.
    let kt_bad = "@Test\n@Ignore\nfun bad1() { assertEquals(1, 1) }\n@Disabled(\"Broken ripper\")\nfun bad2() { assertEquals(1, 1) }\n";
    let (v_bad, _) = scan_content_anti_cheat_tiered("BadTest.kt", kt_bad, false);
    assert_eq!(v_bad.len(), 2, "bare @Ignore and Broken ripper must stay blocked: {v_bad:?}");

    // W3-08: UTF-8 BOM TF embedded gateway vs ordinary TF devops-infra.
    let emb_repo = temp_dir("emb_tf_w3");
    fs::create_dir_all(emb_repo.join("infra")).unwrap();
    fs::write(
        emb_repo.join("infra/gateway_bridge.tf"),
        "\u{feff}variable \"mqtt_topic_prefix\" { default = \"gw\" }\nvariable \"uart_baud_rate\" { default = 115200 }\nvariable \"proto\" { default = \"modbus-tcp\" }\nvariable \"radio\" { default = \"lorawan\" }\n",
    )
    .unwrap();
    let emb_prof = detect_project_profile(&emb_repo);
    assert_eq!(detect_domain(&emb_repo, &emb_prof), "embedded-gateway");

    let tf_repo = temp_dir("devops_tf_w3");
    fs::create_dir_all(tf_repo.join("infra")).unwrap();
    fs::write(
        tf_repo.join("infra/main.tf"),
        "resource \"aws_s3_bucket\" \"b\" { bucket = \"my-bucket\" }\nresource \"aws_vpc\" \"v\" { cidr_block = \"10.0.0.0/16\" }\n",
    )
    .unwrap();
    let tf_prof = detect_project_profile(&tf_repo);
    assert_eq!(detect_domain(&tf_repo, &tf_prof), "devops-infra");

    // W3-09: SCORM imsmanifest.xml + /lti/v1p3/ + xapi -> edtech-lms.
    let lms_repo = temp_dir("edtech_w3");
    fs::create_dir_all(lms_repo.join("src/lti/v1p3")).unwrap();
    fs::write(lms_repo.join("imsmanifest.xml"), "<manifest></manifest>\n").unwrap();
    fs::write(lms_repo.join("src/lti/v1p3/launch.js"), "export function launch() {}\n").unwrap();
    let lms_prof = detect_project_profile(&lms_repo);
    assert_eq!(detect_domain(&lms_repo, &lms_prof), "edtech-lms");

    let _ = fs::remove_dir_all(&emb_repo);
    let _ = fs::remove_dir_all(&tf_repo);
    let _ = fs::remove_dir_all(&lms_repo);
}
