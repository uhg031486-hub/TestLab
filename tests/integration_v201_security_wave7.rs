use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use testlab::contracts::register_contract;
use testlab::glossary::classify_text;
use testlab::hook::{detect_deploy_command, handle_hook, HostFormat};
use testlab::hub::sync_hub;
use testlab::mcp::{dispatch_tool, init_lab_with_options};
use testlab::models::{
    ContractInputType, ContractParam, ContractSpec, EnforcementMode, GlossaryStore, GlossaryTerm,
};
use testlab::scanner::scan_content_anti_cheat_tiered;
use testlab::storage::save_glossary;
use testlab::variants::{generate_corpus_jsonl, CorpusConfig};

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("testlab_w7_{name}_{}_{nanos}", std::process::id()));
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
fn wave7_ssrf_hub_contracts_variants_mcp_and_hook_hardening() {
    let hub_a = temp_dir("hub_a");
    let hub_b = temp_dir("hub_b");
    let repo = temp_dir("hook_w7");
    let outside = temp_dir("outside_w7");
    init_std(&repo, "backend-api");
    let cwd = repo.to_string_lossy().to_string();

    // SEC-W7-01: SSRF bypasses (`\` in authority, IPv4-compatible IPv6) + query token sanitization
    let q_tok = format!("{}{}", "SYNTH_QUERY_", "SECRET_99");
    for bad_url in [
        "https://127.0.0.1\\evil.example/sync".to_string(),
        "https://[::127.0.0.1]/sync".to_string(),
        format!("http://127.0.0.1:9/sync?token={q_tok}"),
    ] {
        let err = sync_hub(&hub_a, None, Some(&bad_url), Some("tok")).unwrap_err();
        let es = err.to_string();
        assert!(es.contains("HUB_SYNC_URL_UNSAFE"), "expected HUB_SYNC_URL_UNSAFE for {bad_url}, got: {es}");
        assert!(!es.contains(&q_tok), "query token leaked in error: {es}");
    }

    // SEC-W7-02: remote_dir blocklist bypasses (\\?\, Program Files, .testlab)
    let bad_dirs: Vec<PathBuf> = if cfg!(windows) {
        vec![
            PathBuf::from(r"\\?\C:\Windows\Temp\tl_w7_bad"),
            PathBuf::from(r"C:\Program Files\tl_w7_bad"),
            repo.join(".testlab"),
        ]
    } else {
        vec![PathBuf::from("/usr/local/tl_w7_bad"), repo.join(".testlab")]
    };
    for bd in bad_dirs {
        let err = sync_hub(&hub_a, Some(&bd), None, None).unwrap_err();
        assert!(
            err.to_string().contains("HUB_REMOTE_DIR_UNSAFE"),
            "expected HUB_REMOTE_DIR_UNSAFE for {}, got: {err}",
            bd.display()
        );
    }
    assert_eq!(sync_hub(&hub_a, Some(&hub_b), None, None).unwrap()["status"], "SYNCED");

    // SEC-W7-03: contracts.rs spec.id path traversal
    let bad_spec = ContractSpec {
        id: "../../../../escaped_outside_repo".into(),
        target_symbol: "f".into(),
        module_scope: "src".into(),
        language: None,
        params: vec![ContractParam {
            name: "x".into(),
            param_type: ContractInputType::Int { min: 0, max: 10 },
        }],
        requires: vec![],
        ensures: vec!["x >= 0".into()],
        result_expr: None,
        samples: vec![],
        formal_command: None,
        requirement_ids: vec![],
        status: Default::default(),
        last_checked_variants: 0,
        last_counterexample: None,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    };
    assert!(
        register_contract(&repo, bad_spec).is_err(),
        "register_contract must reject traversal spec.id"
    );

    // SEC-W7-04: MCP lab_register_case / lab_supersede_case & corpus junction confinement
    let out_test = outside.join("outside_test.py");
    fs::write(&out_test, "def test_ok():\n    assert 1 + 1 == 2\n").unwrap();
    let e_reg = dispatch_tool(
        "lab_register_case",
        &json!({
            "path": cwd,
            "id": "ext_case",
            "file": out_test.to_string_lossy(),
            "module_scope": "tests",
            "facets": ["happy"]
        }),
    )
    .unwrap_err();
    assert!(e_reg.to_string().contains("PATH_OUTSIDE_ROOT"), "lab_register_case escaped: {e_reg}");

    let e_sup = dispatch_tool(
        "lab_supersede_case",
        &json!({
            "path": cwd,
            "old_case_id": "missing",
            "new_case_id": "ext_new",
            "new_file": out_test.to_string_lossy(),
            "reason": "replace",
            "module_scope": "tests",
            "facets": ["happy"]
        }),
    )
    .unwrap_err();
    assert!(e_sup.to_string().contains("PATH_OUTSIDE_ROOT"), "lab_supersede_case escaped: {e_sup}");

    #[cfg(windows)]
    {
        let corpus_dir = repo.join(".testlab").join("corpus");
        if corpus_dir.exists() {
            let _ = fs::remove_dir_all(&corpus_dir);
        }
        let mk_ok = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &corpus_dir.to_string_lossy(),
                &outside.to_string_lossy(),
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if mk_ok {
            let j_err = generate_corpus_jsonl(&repo, None, "junc_escape", &CorpusConfig { count: 2, ..Default::default() })
                .unwrap_err();
            let _ = fs::remove_dir(&corpus_dir);
            assert!(
                j_err.to_string().contains("PATH_OUTSIDE_ROOT"),
                "corpus junction write escaped: {j_err}"
            );
        }
    }

    // SEC-W7-05: hook.rs tamper bypasses
    let tamper_cmds = [
        "/bin/rm -r .testlab",
        "\\rm -r .testlab",
        "tar xf evil.tar .testlab",
        "tar xf evil.tar --exclude=.testlab .testlab",
        "robocopy empty .testlab /MIR",
        "rsync -a --delete /tmp/empty/ .testlab/",
        "find .testlab -delete",
        "unzip -o evil.zip -d .testlab",
        "bash -c $'rm -rf \\x2e\\x74estlab'",
        "install /dev/null .testlab/state.json",
        "ln -sf /tmp/x .testlab/state.json",
        "attrib +h .testlab",
        "icacls .testlab /deny Everyone:F",
    ];
    for c in tamper_cmds {
        let payload = json!({
            "hookEventName": "PreToolUse",
            "cwd": cwd,
            "toolCall": { "name": "run_command", "args": { "CommandLine": c } }
        });
        let (out, _) = handle_hook("pre-tool", HostFormat::Antigravity, &payload.to_string());
        assert!(out.contains("\"deny\""), "tamper cmd bypassed hook: {c} -> {out}");
    }
    for ok_cmd in [
        "tar -czf dist/pkg.tar.gz --exclude=.testlab src",
        "cat .testlab/audit.log",
    ] {
        let payload = json!({
            "hookEventName": "PreToolUse",
            "cwd": cwd,
            "toolCall": { "name": "run_command", "args": { "CommandLine": ok_cmd } }
        });
        let (out, _) = handle_hook("pre-tool", HostFormat::Antigravity, &payload.to_string());
        assert!(!out.contains("\"deny\""), "benign cmd falsely denied: {ok_cmd} -> {out}");
    }

    // SEC-W7-06: deploy gate bypasses
    let must_block = [
        "git -c alias.a=b -c alias.b=push a",
        "git -calias.p=push p",
        "powershell -fi deploy.ps1",
        "cmd /V:ON /C \"set A=git&&set B=push&&!A! !B!\"",
        "npx wrangler --env prod deploy",
        "dotnet nuget push pkg.nupkg",
        "gem push mygem-1.0.gem",
        "mvn deploy",
        "gradle publish",
        "goreleaser release",
    ];
    for c in must_block {
        assert!(detect_deploy_command(c).is_some(), "deploy gate missed: {c}");
    }
    for ok in ["mvn test", "gradle test", "dotnet test", "wrangler whoami"] {
        assert!(detect_deploy_command(ok).is_none(), "deploy gate FP on: {ok}");
    }

    let _ = fs::remove_dir_all(&hub_a);
    let _ = fs::remove_dir_all(&hub_b);
    let _ = fs::remove_dir_all(&repo);
    let _ = fs::remove_dir_all(&outside);
}

#[test]
fn wave7_security_perf_unicode_map_cfg_test_nested_dirs_netrc_and_ci_docker() {
    let repo = temp_dir("sec_w7");
    init_std(&repo, "backend-api");
    fs::create_dir_all(repo.join("dist")).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join(".github/workflows")).unwrap();

    // W7-01: 1.5 MB JSON with 1 CJK char must scan fast (<1500ms even in debug)
    let mut big_json = String::with_capacity(1_600_000);
    big_json.push_str("{\"note\":\"人\",\"items\":[\n");
    for i in 0..20_000 {
        if i > 0 {
            big_json.push_str(",\n");
        }
        big_json.push_str(&format!(
            "{{\"id\":{i},\"name\":\"plan-entry-{i}\",\"region\":\"us-east-1\",\"price\":\"12.99\"}}"
        ));
    }
    big_json.push_str("\n]}");
    fs::write(repo.join("dist/plans.json"), &big_json).unwrap();
    let perf_res: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_security",
            &json!({ "path": repo.to_string_lossy(), "action": "scan_output", "targets": ["dist/plans.json"], "include_source": false }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(perf_res["status"], "PASS");
    let dur_ms = perf_res["duration_ms"].as_u64().unwrap_or(99_999);
    assert!(dur_ms < 1500, "unicode regex perf regression: {dur_ms}ms");

    // SEC-W7-07: .map non-array sourcesContent + \u00XX decode + canary
    let sk_rest = format!("{}{}", "k-AbCdEfGh", "IjKlMnOpQrStUvWx123");
    let sk = format!("s{sk_rest}");
    fs::write(
        repo.join("dist/str.js.map"),
        json!({ "version": 3, "sources": ["a.js"], "sourcesContent": sk, "mappings": "AAAA" }).to_string(),
    )
    .unwrap();
    fs::write(
        repo.join("dist/obj.js.map"),
        json!({ "version": 3, "sources": ["a.js"], "sourcesContent": { "k": sk } }).to_string(),
    )
    .unwrap();
    fs::write(
        repo.join("dist/esc.js.map"),
        format!("{{\"version\":3,\"file\":\"\\u0073{sk_rest}\"}}"),
    )
    .unwrap();
    let map_res: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_security",
            &json!({ "path": repo.to_string_lossy(), "action": "scan_output", "targets": ["dist/str.js.map", "dist/obj.js.map", "dist/esc.js.map"], "include_source": false }),
        )
        .unwrap(),
    )
    .unwrap();
    let map_findings = map_res["findings"].as_array().unwrap();
    for mf in ["dist/str.js.map", "dist/obj.js.map", "dist/esc.js.map"] {
        assert!(
            map_findings.iter().any(|f| f["file"] == mf && f["rule_id"] == "SECRET_LLM_OR_API_KEY"),
            "missed secret in {mf}: {map_res}"
        );
    }
    let canary = "CANARY_W7_MAP_ESC_55";
    fs::write(
        repo.join("dist/cnry.js.map"),
        format!("{{\"version\":3,\"file\":\"\\u0043{}\"}}", &canary[1..]),
    )
    .unwrap();
    let cnry_res: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_security",
            &json!({ "path": repo.to_string_lossy(), "action": "canary_check", "targets": ["dist/cnry.js.map"], "canaries": [canary] }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(cnry_res["status"], "FAIL", "missed \\u00XX canary in .map file field: {cnry_res}");

    // SEC-W7-08: rust_cfg_test_line_set raw string & lifetime
    let pem_hdr = format!("{}{}", "-----BEGIN ", "PRIVATE KEY-----");
    let pem_ftr = format!("{}{}", "-----END ", "PRIVATE KEY-----");
    let pem_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQD11223344556677+/==";
    fs::write(
        repo.join("src/pem.rs"),
        format!(
            "#[cfg(test)]\nmod tests {{\n  fn h() {{\n    let s = r#\"a\"{{\"b\"#;\n    let lt: &'static str = \"ok\";\n    assert_eq!(s.len() + lt.len(), 7);\n  }}\n}}\npub const PROD_KEY: &str = r#\"{pem_hdr}\n{pem_body}\n{pem_ftr}\"#;\n"
        ),
    )
    .unwrap();
    let pem_res: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_security",
            &json!({ "path": repo.to_string_lossy(), "action": "scan_output", "targets": ["src/pem.rs"], "include_source": false }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(pem_res["status"], "FAIL", "raw-string quote bug downgraded prod PEM: {pem_res}");

    // SEC-W7-09: nested build/ & out/ scanned while Gradle build/intermediates/ skipped
    let nested = temp_dir("nested_w7");
    init_std(&nested, "web-static");
    for sub in ["packages/app/build", "packages/app/out", "packages/app/dist"] {
        fs::create_dir_all(nested.join(sub)).unwrap();
        fs::write(nested.join(sub).join("bundle.js"), format!("export const K = '{sk}';\n")).unwrap();
    }
    fs::create_dir_all(nested.join("launcher/app/build/intermediates/incremental")).unwrap();
    fs::write(
        nested.join("launcher/app/build/intermediates/incremental/module.xml"),
        "<m path=\"C:\\Users\\alice\\Android\\Sdk\" />\n",
    )
    .unwrap();
    let n_res: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_security",
            &json!({ "path": nested.to_string_lossy(), "action": "scan_output", "include_source": false }),
        )
        .unwrap(),
    )
    .unwrap();
    let n_findings = n_res["findings"].as_array().unwrap();
    assert_eq!(n_findings.len(), 3, "expected exactly 3 nested bundle findings (no intermediates): {n_res}");
    for sub in ["packages/app/build/bundle.js", "packages/app/out/bundle.js", "packages/app/dist/bundle.js"] {
        assert!(n_findings.iter().any(|f| f["file"] == sub), "missing nested output {sub}: {n_res}");
    }

    // SEC-W7-10: tightened is_netrc_placeholder_pw catches high-entropy {...}, $..., ${...}
    let pw_brace = format!("{{{}}}", "Abc123RealXy99");
    let pw_dollar = format!("${}", "XK9M2Q7R4P8L5N1");
    let pw_db = format!("${{{}}}", "Abc123RealXy99Zz1");
    fs::write(
        repo.join("dist/.netrc"),
        format!(
            "machine a.example login u password {pw_brace}\nmachine b.example login u password {pw_dollar}\nmachine c.example login u password {pw_db}\nmachine d.example login u password {{netrc_pw}}\nmachine e.example login u password $NETRC_PASS\n"
        ),
    )
    .unwrap();
    let netrc_res: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_security",
            &json!({ "path": repo.to_string_lossy(), "action": "scan_output", "targets": ["dist/.netrc"], "include_source": false }),
        )
        .unwrap(),
    )
    .unwrap();
    let netrc_cnt = netrc_res["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == "SECRET_NETRC_PASSWORD")
        .count();
    assert_eq!(netrc_cnt, 3, "expected 3 real .netrc hits (not 2 templates): {netrc_res}");

    // Extra 3 Stream 1 checks: same-line stub+real PEM, multi-stage Dockerfile root inheritance, @refs/heads/main
    fs::write(
        repo.join("dist/keys.txt"),
        format!("dummy=\"{pem_hdr}{pem_ftr}\" real=\"{pem_hdr}\\n{pem_body}\\n{pem_ftr}\"\n"),
    )
    .unwrap();
    fs::write(
        repo.join("Dockerfile"),
        "FROM alpine:3.19 AS base\nUSER root\nFROM base\nCMD [\"sh\"]\n",
    )
    .unwrap();
    fs::write(
        repo.join(".github/workflows/ci.yml"),
        "on: push\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@refs/heads/main\n",
    )
    .unwrap();
    let ex_res: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_security",
            &json!({ "path": repo.to_string_lossy(), "action": "scan_output", "targets": ["dist/keys.txt", "Dockerfile", ".github/workflows/ci.yml"], "include_source": false }),
        )
        .unwrap(),
    )
    .unwrap();
    let ex_all: Vec<&Value> = ex_res["findings"].as_array().unwrap().iter().chain(ex_res["warnings"].as_array().unwrap()).collect();
    assert!(ex_all.iter().any(|f| f["file"] == "dist/keys.txt" && f["rule_id"] == "SECRET_PRIVATE_KEY"), "missed real PEM after stub: {ex_res}");
    assert!(ex_all.iter().any(|f| f["file"] == "Dockerfile" && f["rule_id"] == "DOCKERFILE_USER_ROOT"), "missed inherited USER root: {ex_res}");
    assert!(ex_all.iter().any(|f| f["file"] == ".github/workflows/ci.yml" && f["rule_id"] == "CI_UNPINNED_ACTION"), "missed @refs/heads/main: {ex_res}");

    let _ = fs::remove_dir_all(&repo);
    let _ = fs::remove_dir_all(&nested);
}

#[test]
fn wave7_real_oss_pem_rust_sdk_slack_go_emby_swift_cantic_and_multilingual_glossary() {
    let repo = temp_dir("oss_w7");
    init_std(&repo, "backend-api");
    fs::create_dir_all(repo.join("scripts")).unwrap();
    fs::create_dir_all(repo.join("crates/rmcp/src/transport")).unwrap();
    fs::create_dir_all(repo.join("test")).unwrap();
    fs::create_dir_all(repo.join(".github/workflows")).unwrap();
    fs::create_dir_all(repo.join("php/test")).unwrap();

    // W7-02: ForbidAd4TieBa separate PEM_PRIVATE_BEGIN / PEM_PRIVATE_END constants
    let pem_hdr = format!("{}{}", "-----BEGIN ", "PRIVATE KEY-----");
    let pem_ftr = format!("{}{}", "-----END ", "PRIVATE KEY-----");
    fs::write(
        repo.join("scripts/SignManifest.java"),
        format!("private static final String PEM_PRIVATE_BEGIN = \"{pem_hdr}\";\nprivate static final String PEM_PRIVATE_END = \"{pem_ftr}\";\n"),
    )
    .unwrap();

    // W7-03: modelcontextprotocol/rust-sdk loopback/RFC2606 basic-auth URLs in #[cfg(test)]
    fs::write(
        repo.join("crates/rmcp/src/transport/auth.rs"),
        "#[cfg(test)]\nmod tests {\n  const A: &str = \"http://callback-user:callback-pass@127.0.0.1:41001/callback?ticket=t\";\n  const B: &str = \"https://user:in-url-value@auth.example.com/token?key=\";\n}\n",
    )
    .unwrap();

    // W7-04: excid3/noticed placeholder Slack webhook
    let slack_wh = format!(
        "https://hooks.slack.com/services/{}/{}/{}",
        "T00000000",
        "B00000000",
        "X".repeat(24)
    );
    fs::write(
        repo.join("test/api_client_test.rb"),
        format!("Noticed::ApiClient.filtered_url('{slack_wh}')\n"),
    )
    .unwrap();

    // W7-05: go-emby ci-test-password on localhost
    fs::write(
        repo.join(".github/workflows/publish.yml"),
        format!("      TEST_DATABASE_URL: {}emby:{}@localhost:5432/emby_test?sslmode=disable\n", "postgres://", "ci-test-password"),
    )
    .unwrap();

    // W7-09: vzdr/cantic-maze dummy DB URL in php/test/
    fs::write(
        repo.join("php/test/vectors.mjs"),
        format!("const u = \"{}shop:{}@db7.internal/shop\";\n", "postgres://", "hunter2x"),
    )
    .unwrap();

    let res: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_security",
            &json!({ "path": repo.to_string_lossy(), "action": "scan_output", "targets": ["scripts", "crates", "test", ".github", "php"], "include_source": false }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(res["status"], "PASS", "W7-02..05/09 should pass in Standard: {res}");
    assert!(
        !res["warnings"].as_array().unwrap().iter().any(|w| w["file"] == "scripts/SignManifest.java"),
        "expected 0 warnings on SignManifest.java: {res}"
    );
    assert!(
        !res["warnings"].as_array().unwrap().iter().any(|w| w["file"] == "test/api_client_test.rb"),
        "expected 0 warnings on placeholder Slack webhook: {res}"
    );

    let strict_cantic: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_security",
            &json!({ "path": repo.to_string_lossy(), "action": "scan_output", "targets": ["php/test/vectors.mjs"], "include_source": false, "strict": true }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(strict_cantic["status"], "FAIL", "cantic-maze dummy DB must still block in Strict: {strict_cantic}");

    // W7-06: Swift XCTSkipUnless runtime flag vs unconditional XCTSkipIf(true, ...)
    let (sw_ok, _) = scan_content_anti_cheat_tiered(
        "Tests/CompatabilityTest.swift",
        "func testCompat() throws {\n  try XCTSkipUnless(compatibilityTestEnabled)\n  XCTAssertEqual(1, 1)\n}\n",
        false,
    );
    assert!(sw_ok.is_empty(), "XCTSkipUnless(flag) should be exempt: {sw_ok:?}");
    let (sw_bad, _) = scan_content_anti_cheat_tiered(
        "Tests/BadTest.swift",
        "func testBad() throws {\n  try XCTSkipIf(true, \"TODO: broken\")\n  XCTAssertEqual(1, 1)\n}\n",
        false,
    );
    assert!(!sw_bad.is_empty(), "XCTSkipIf(true, TODO) must still violate");

    // W7-07 + W7-08 + W7-10: Multilingual glossary traps
    let store = GlossaryStore {
        schema_version: 1,
        terms: vec![
            GlossaryTerm {
                term: "contrat".into(),
                canonical_class: "fr_contract".into(),
                aliases: vec![],
                definition: "French legal contract".into(),
                ..Default::default()
            },
            GlossaryTerm {
                term: "عقد".into(),
                canonical_class: "ar_contract".into(),
                aliases: vec![],
                definition: "Arabic legal contract".into(),
                ..Default::default()
            },
            GlossaryTerm {
                term: "마석".into(),
                canonical_class: "ko_mana_stone".into(),
                aliases: vec![],
                definition: "Mana stone".into(),
                ..Default::default()
            },
        ],
    };
    save_glossary(&repo, &store).unwrap();

    for trap in [
        "Ce projet de contrat fictif et annulé n'a aucune valeur juridique.",
        "هذا عـقـد مزور وغير ملزم",
        "오늘 오후 마석역 2번 출구 앞에서 만나 마석 중앙시장에 다녀왔다",
        "ارتدت عقد لؤلؤ جميل في الحفل بعد عقد كامل من الغياب",
    ] {
        let c = classify_text(&store, trap);
        assert!(c.canonical_classes.is_empty(), "glossary trap falsely matched '{trap}': {:?}", c.canonical_classes);
    }
    assert_eq!(classify_text(&store, "Le contrat signé entre les parties est valide.").canonical_classes, vec!["fr_contract"]);
    assert_eq!(classify_text(&store, "وقع الطرفان عقد عمل رسمي جديد").canonical_classes, vec!["ar_contract"]);
    assert_eq!(classify_text(&store, "마석 10개를 수집했다").canonical_classes, vec!["ko_mana_stone"]);

    let _ = fs::remove_dir_all(&repo);
}
