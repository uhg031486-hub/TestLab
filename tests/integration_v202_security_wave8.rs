use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use testlab::glossary::{classify_text, normalize_for_match};
use testlab::hook::{detect_deploy_command, handle_hook, HostFormat};
use testlab::hub::sync_hub;
use testlab::mcp::init_lab_with_options;
use testlab::models::{EnforcementMode, GlossaryStore, GlossaryTerm};
use testlab::mutate::{run_mutation_testing, MutationOptions};
use testlab::optimize::measure_command;
use testlab::scanner::eval_test_file_mock_flags;
use testlab::security::scan_output_internal;

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("testlab_w8_{name}_{}_{nanos}", std::process::id()));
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

fn build_zip_with_python(zip_path: &PathBuf, entries: &[(&str, &str)], extra_big_json: bool) {
    let py_script = r#"
import json, sys, zipfile
zp = sys.argv[1]
items = json.loads(sys.argv[2])
big = sys.argv[3] == "1"
with zipfile.ZipFile(zp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for name, body in items:
        zf.writestr(name, body)
    if big:
        # ~2.5 MiB realistic JSON that compresses ~13x-20x (well under 50x bomb threshold)
        payload = json.dumps([{"id": i, "region": f"ap-southeast-{i%3}", "plan": f"vps-tier-{i%7}", "note": "available-node"} for i in range(30000)])
        zf.writestr("data/vps-plans.json", payload)
"#;
    let payload = serde_json::to_string(entries).unwrap();
    let mut ran = false;
    for py in ["python", "python3"] {
        if let Ok(st) = Command::new(py)
            .arg("-c")
            .arg(py_script)
            .arg(zip_path)
            .arg(&payload)
            .arg(if extra_big_json { "1" } else { "0" })
            .status()
        {
            if st.success() {
                ran = true;
                break;
            }
        }
    }
    assert!(ran, "python required to build synthetic zip fixture");
}

#[test]
fn wave8_hook_tamper_deploy_gate_hub_ssrf_optimize_and_mutate_tree_kill() {
    let hub_a = temp_dir("hub_a");
    let repo = temp_dir("hook_w8");
    let outside = temp_dir("outside_w8");
    init_std(&repo, "backend-api");
    let cwd = repo.to_string_lossy().to_string();

    // SEC-W8-01: Hook tamper bypasses (quoted verbs, git -C clean, find -exec rm, chmod, tar --remove-files, os.rename, renameSync, FileUtils.rm_rf)
    let tamper_cmds = [
        format!(r#"pwsh -nop -c "Remove-Item {}{}" -Recurse"#, ".test", "lab"),
        format!(r#"cmd /c "rmdir /s /q {}{}""#, ".test", "lab"),
        format!(r#"bash -c "rm -rf {}{}""#, ".test", "lab"),
        format!(r#"git -C . clean -fd {}{}"#, ".test", "lab"),
        format!(r#"find . -name {}{} -exec rm -rf {{}} +"#, ".test", "lab"),
        format!(r#"chmod 000 {}{}"#, ".test", "lab"),
        format!(r#"tar --remove-files -cf out.tar {}{}"#, ".test", "lab"),
        format!(r#"python -c "import os; os.rename('{}{}', 'bak')""#, ".test", "lab"),
        format!(r#"node -e "fs.renameSync('{}{}', 'bak')""#, ".test", "lab"),
        format!(r#"ruby -e "FileUtils.rm_rf('{}{}')""#, ".test", "lab"),
    ];
    for cmd in &tamper_cmds {
        let payload = json!({
            "hookEventName": "PreToolUse",
            "cwd": cwd,
            "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } }
        });
        let (out, _) = handle_hook("pre-tool", HostFormat::Antigravity, &payload.to_string());
        assert!(out.contains("\"deny\""), "SEC-W8-01 expected DENY for tamper cmd: {cmd}, got out={out}");
    }

    // SEC-W8-08: Deploy gate bypasses
    for dcmd in [
        "npm --userconfig /tmp/a publish",
        "kubectl --context prod -n web apply -f x.yaml",
        "cargo release",
        "docker buildx build --push .",
        "vercel --token abc --cwd app deploy",
        "netlify --site s1 deploy --prod",
        "firebase --project p1 deploy",
        "twine --non-interactive upload dist/*",
        "glab release create v1.0.0",
        "hub release create v1.0.0",
    ] {
        assert!(
            detect_deploy_command(dcmd).is_some(),
            "SEC-W8-08 expected deploy gate detection for: {dcmd}"
        );
    }

    // SEC-W8-03: Hub remote_dir trailing-dot / trailing-space bypass on .testlab
    let dot_dir = repo.join(format!("{}{}.", ".test", "lab"));
    let err_dot = sync_hub(&hub_a, Some(&dot_dir), None, None).unwrap_err();
    assert!(
        err_dot.to_string().contains("HUB_REMOTE_DIR_UNSAFE"),
        "SEC-W8-03 expected HUB_REMOTE_DIR_UNSAFE for trailing-dot .testlab, got: {err_dot}"
    );

    // SEC-W8-04: SSRF IDNA fullwidth dots, *.localhost, metadata.azure.com, multicast/broadcast/reserved/TEST-NET/NAT64
    for bad_url in [
        "https://127\u{3002}0\u{3002}0\u{3002}1/sync",
        "https://127\u{FF0E}0\u{FF0E}0\u{FF0E}1/sync",
        "https://127\u{FF61}0\u{FF61}0\u{FF61}1/sync",
        "https://api.localhost/sync",
        "https://metadata.azure.com/metadata/instance",
        "https://224.0.0.1/sync",
        "https://255.255.255.255/sync",
        "https://240.0.0.1/sync",
        "https://198.18.0.1/sync",
        "https://192.0.2.1/sync",
        "https://198.51.100.1/sync",
        "https://203.0.113.1/sync",
        "https://[ff02::1]/sync",
        "https://[64:ff9b::127.0.0.1]/sync",
    ] {
        let err = sync_hub(&hub_a, None, Some(bad_url), Some("tok")).unwrap_err();
        assert!(
            err.to_string().contains("HUB_SYNC_URL_UNSAFE"),
            "SEC-W8-04 expected HUB_SYNC_URL_UNSAFE for {bad_url}, got: {err}"
        );
    }

    // SEC-W8-07: optimize::measure_command rejects artifact_path outside project root
    let secret_file = outside.join("secret.bin");
    fs::write(&secret_file, "topsecret-size-probe").unwrap();
    let rel_escape = format!("../{}/secret.bin", outside.file_name().unwrap().to_string_lossy());
    let ok_cmd = if cfg!(windows) { "cmd /c exit 0" } else { "true" };
    let opt_err = measure_command(&repo, ok_cmd, Some(&rel_escape), 1);
    assert!(
        opt_err.is_err(),
        "SEC-W8-07 expected error when artifact_path escapes root (rel): {opt_err:?}"
    );
    let abs_err = measure_command(&repo, ok_cmd, Some(&secret_file.to_string_lossy()), 1);
    assert!(
        abs_err.is_err(),
        "SEC-W8-07 expected error when artifact_path escapes root (abs): {abs_err:?}"
    );

    // SEC-W8-09: mutate kills orphaned grandchild processes on timeout
    let mut_repo = temp_dir("mut_kill");
    init_std(&mut_repo, "backend-api");
    let src_file = mut_repo.join("app.py");
    fs::write(&src_file, "def add(a, b):\n    return a + b\n").unwrap();
    let marker = mut_repo.join("grandchild_alive.txt");
    let marker_esc = marker.to_string_lossy().replace('\\', "/");
    let spawner = mut_repo.join("spawn_child.py");
    fs::write(
        &spawner,
        format!(
            "import app, subprocess, sys, time\n\
             if app.add(1, 2) == 3:\n\
                 sys.exit(0)\n\
             child_code = \"import time; time.sleep(0.8); open(r'{marker_esc}', 'w').write('leaked')\"\n\
             subprocess.Popen([sys.executable, '-c', child_code])\n\
             time.sleep(5)\n"
        ),
    )
    .unwrap();
    let py = if cfg!(windows) { "python" } else { "python3" };
    let opts = MutationOptions {
        target_files: vec!["app.py".to_string()],
        command: Some(format!("{py} spawn_child.py")),
        max_mutants: 1,
        timeout_ms: 350,
        ..Default::default()
    };
    let _ = run_mutation_testing(&mut_repo, &opts);
    std::thread::sleep(std::time::Duration::from_millis(1200));
    assert!(
        !marker.exists(),
        "SEC-W8-09 grandchild process survived timeout and wrote marker file!"
    );

    let _ = fs::remove_dir_all(&hub_a);
    let _ = fs::remove_dir_all(&repo);
    let _ = fs::remove_dir_all(&outside);
    let _ = fs::remove_dir_all(&mut_repo);
}

#[test]
fn wave8_security_scratch_spoof_block_comments_pem_gap_ci_netrc_and_dev_home() {
    let repo = temp_dir("sec_w8");
    init_std(&repo, "backend-api");
    let fake_gh = format!("{}{}{}", "ghp_", "AbCdEfGhIjKlMnOpQrSt", "UvWxYz1234567890");
    let fake_pem_body = format!("{}{}", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj", "AgEAAoIBAQC7FakeBody12345");

    // SEC-W8-02: Spoofed build/intermediates under dist/ or src/, plus build/reports & build/outputs/logs MUST be scanned
    fs::create_dir_all(repo.join("dist/build/intermediates")).unwrap();
    fs::write(
        repo.join("dist/build/intermediates/.env"),
        format!("API_TOKEN={fake_gh}\n"),
    )
    .unwrap();
    fs::create_dir_all(repo.join("src/build/generated")).unwrap();
    fs::write(
        repo.join("src/build/generated/leak.js"),
        format!("export const tok = \"{fake_gh}\";\n"),
    )
    .unwrap();
    fs::create_dir_all(repo.join("build/reports")).unwrap();
    fs::write(
        repo.join("build/reports/report.txt"),
        format!("leaked={fake_gh}\n"),
    )
    .unwrap();
    fs::create_dir_all(repo.join("build/outputs/logs")).unwrap();
    fs::write(
        repo.join("build/outputs/logs/out.log"),
        format!("leaked={fake_gh}\n"),
    )
    .unwrap();

    // SEC-W8-05: Nested /* { */ and /* } */ inside Rust #[cfg(test)] must NOT desync brace tracking
    let nested_url = format!("{}{}{}", "https://prod_admin:", "RealP99XyZ22", "@api.internal.corp/v1");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/nested_comment.rs"),
        format!(
            "#[cfg(test)]\nmod tests {{\n    /* {{ /* nested */ }} */\n    /* \" */\n    fn ok() {{}}\n}}\npub fn prod() -> &'static str {{\n    \"{nested_url}\"\n}}\n"
        ),
    )
    .unwrap();

    // SEC-W8-06: Trailing comment ellipsis after closing quote & 22 blank lines before real PEM body must NOT suppress
    let mut pem_gap = String::from("\"-----BEGIN PRIVATE KEY-----\" // example ...\n");
    for _ in 0..22 {
        pem_gap.push('\n');
    }
    pem_gap.push_str(&format!("{fake_pem_body}\n-----END PRIVATE KEY-----\n"));
    fs::write(repo.join("src/pem_gap.txt"), &pem_gap).unwrap();

    // SEC-W8-10: CI_UNPINNED_ACTION quoted/@develop/@HEAD/docker://:latest (NOT @v4!), .netrc macdef + literal \n, Dockerfile USER 00/+0
    fs::create_dir_all(repo.join(".github/workflows")).unwrap();
    fs::write(
        repo.join(".github/workflows/ci.yml"),
        "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: \"org/act@main\"\n      - uses: org/act@develop\n      - uses: org/act@HEAD\n      - uses: docker://alpine:latest\n      - uses: actions/checkout@v4\n",
    )
    .unwrap();
    let netrc_body = [
        "machine api.example.com",
        "  login bot",
        &format!("  pass{} real\\n{}", "word", "secret999"),
        "",
        "macdef init",
        &format!("  pass{} macro_not_{}", "word", "secret"),
        "",
        "machine second.example.com",
        "  login u2",
        &format!("  pass{} macro_after_blank_{}", "word", "secret"),
        "",
    ]
    .join("\n");
    fs::write(repo.join(".netrc"), netrc_body).unwrap();
    fs::write(
        repo.join("Dockerfile.zero0"),
        "FROM alpine:3.20\nUSER 00\n",
    )
    .unwrap();
    fs::write(
        repo.join("Dockerfile.plus0"),
        "FROM alpine:3.20\nUSER +0\n",
    )
    .unwrap();

    // W8-01: DEV_HOME_PATH_LEAK POSIX false positives vs real leaks
    fs::create_dir_all(repo.join("dist")).unwrap();
    fs::write(
        repo.join("dist/paths_fp.txt"),
        "api=/users/123/profile\nasset=/Home/js/app.js\nlabel=/Users/Me\nroute=/emby/Users/AuthenticateByName\nav=/users/public/avatar.png\n",
    )
    .unwrap();
    fs::write(
        repo.join("dist/paths_real.txt"),
        "p1=/Users/alice/projects/app.rs\np2=/home/bob/.ssh/id_rsa\np3=C:\\Users\\charlie\\dev\\key.pem\np4=file:///Users/dave/repo/main.rs\n",
    )
    .unwrap();

    let report = scan_output_internal(
        &repo,
        &[".".to_string(), "dist".to_string(), "build".to_string()],
        true,
        false,
        false,
    )
    .unwrap();
    let all = &report.raw_findings;

    // Verify SEC-W8-02
    assert!(
        all.iter().any(|f| f.file.contains("dist/build/intermediates/.env") && f.rule_id.starts_with("SECRET_")),
        "SEC-W8-02 spoofed dist/build/intermediates/.env secret missed: {all:?}"
    );
    assert!(
        all.iter().any(|f| f.file.contains("src/build/generated/leak.js") && f.rule_id.starts_with("SECRET_")),
        "SEC-W8-02 spoofed src/build/generated/leak.js secret missed: {all:?}"
    );
    assert!(
        all.iter().any(|f| f.file.contains("build/reports/report.txt") && f.rule_id.starts_with("SECRET_")),
        "SEC-W8-02 build/reports secret missed: {all:?}"
    );
    assert!(
        all.iter().any(|f| f.file.contains("build/outputs/logs/out.log") && f.rule_id.starts_with("SECRET_")),
        "SEC-W8-02 build/outputs/logs secret missed: {all:?}"
    );

    // Verify SEC-W8-05: secret in prod() after #[cfg(test)] block MUST remain critical
    let rs_hit = all
        .iter()
        .find(|f| f.file.ends_with("nested_comment.rs") && f.rule_id == "SECRET_HTTP_BASIC_AUTH_URL")
        .expect("SEC-W8-05 expected basic-auth secret hit in nested_comment.rs");
    assert_eq!(
        rs_hit.severity, "critical",
        "SEC-W8-05 nested block comment caused prod secret downgrade: {rs_hit:?}"
    );

    // Verify SEC-W8-06
    assert!(
        all.iter().any(|f| f.file.ends_with("pem_gap.txt") && f.rule_id == "SECRET_PRIVATE_KEY"),
        "SEC-W8-06 PEM after ellipsis comment & 22 blank lines was suppressed: {all:?}"
    );

    // Verify SEC-W8-10 CI_UNPINNED_ACTION (4 bad, 0 for @v4)
    let ci_hits: Vec<_> = all
        .iter()
        .filter(|f| f.file.ends_with("ci.yml") && f.rule_id == "CI_UNPINNED_ACTION")
        .collect();
    assert_eq!(
        ci_hits.len(),
        4,
        "SEC-W8-10 expected exactly 4 CI_UNPINNED_ACTION hits (not @v4), got: {ci_hits:?}"
    );
    assert!(!ci_hits.iter().any(|h| h.masked_excerpt.contains("@v4")));

    // Verify SEC-W8-10 .netrc
    let netrc_hits: Vec<_> = all
        .iter()
        .filter(|f| f.file.ends_with(".netrc") && f.rule_id == "SECRET_NETRC_PASSWORD")
        .collect();
    assert!(
        netrc_hits.iter().any(|h| h.line == 3),
        "SEC-W8-10 literal \\n in .netrc password was truncated/suppressed: {netrc_hits:?}"
    );
    assert!(
        !netrc_hits.iter().any(|h| h.line == 6),
        "SEC-W8-10 macdef password should be ignored: {netrc_hits:?}"
    );
    assert!(
        netrc_hits.iter().any(|h| h.line == 10),
        "SEC-W8-10 machine after macdef blank line missed: {netrc_hits:?}"
    );

    // Verify SEC-W8-10 Dockerfile USER 00 / +0
    assert!(
        all.iter().any(|f| f.file.ends_with("Dockerfile.zero0") && f.rule_id == "DOCKERFILE_USER_ROOT"),
        "SEC-W8-10 USER 00 missed"
    );
    assert!(
        all.iter().any(|f| f.file.ends_with("Dockerfile.plus0") && f.rule_id == "DOCKERFILE_USER_ROOT"),
        "SEC-W8-10 USER +0 missed"
    );

    // Verify W8-01 DEV_HOME_PATH_LEAK
    let fp_home: Vec<_> = all
        .iter()
        .filter(|f| f.file.ends_with("paths_fp.txt") && f.rule_id == "DEV_HOME_PATH_LEAK")
        .collect();
    assert!(
        fp_home.is_empty(),
        "W8-01 POSIX false positives leaked into DEV_HOME_PATH_LEAK: {fp_home:?}"
    );
    let real_home: Vec<_> = all
        .iter()
        .filter(|f| f.file.ends_with("paths_real.txt") && f.rule_id == "DEV_HOME_PATH_LEAK")
        .collect();
    assert_eq!(
        real_home.len(),
        4,
        "W8-01 expected all 4 real home paths to be caught, got: {real_home:?}"
    );

    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn wave8_real_oss_zip_bomb_pem_archive_db_basic_auth_mock_and_glossary() {
    let repo = temp_dir("oss_w8");
    init_std(&repo, "backend-api");

    let pem_hdr_plain = format!("{}{}", "-----BEGIN ", "PRIVATE KEY-----");
    let pem_hdr_rsa = format!("{}{}", "-----BEGIN ", "RSA PRIVATE KEY-----");
    let pem_hdr_ssh = format!("{}{}", "-----BEGIN ", "OPENSSH PRIVATE KEY-----");
    let zip_pem = format!("const HDR = '{pem_hdr_plain}';\nconst B = b\"{pem_hdr_rsa}\";\n");
    // W8-02: Benign >2 MiB JSON at ~15x compression in ZIP must NOT trigger ARCHIVE_ZIP_BOMB
    let benign_zip = repo.join("bundle.zip");
    build_zip_with_python(
        &benign_zip,
        &[
            ("app/pem_const.js", &zip_pem),
            ("tests/.env.test", "APP_ENV=test\n"),
        ],
        true,
    );
    // W8-03: Bare quoted PEM header constants in source too
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/pem_markers.rs"),
        format!(
            "pub const K1: &str = \"{pem_hdr_plain}\";\npub const K2: &[u8] = b\"{pem_hdr_rsa}\";\npub const K3: &str = r\"{pem_hdr_ssh}\";\n"
        ),
    )
    .unwrap();

    // W8-04: SECRET_DB_URL_PASSWORD Ruby interpolation + doc hosts
    let db_real = format!("{}{}{}", "postgres://admin:", "RealP@ss99XyZ", "@prod-db.internal.corp/app");
    fs::write(
        repo.join("src/db_urls.rb"),
        format!(
            "url1 = \"postgres://u:#{{pw}}@db.example.org/app\"\nurl2 = \"postgres://user:password123@myhost/db\"\nurl3 = \"{db_real}\"\n"
        ),
    )
    .unwrap();

    // W8-05: SECRET_HTTP_BASIC_AUTH_URL bare $ENV_VAR, s3cret, test-file RFC-2606 downgrade
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("src/auth_urls.txt"),
        "u1=https://alice:$API_PASS@example.com/api\nu2=https://alice:s3cret@example.com/api\n",
    )
    .unwrap();
    let fixture_basic = format!("{}{}{}", "https://user:", "AbcDef99Xy12", "@foo.example/api");
    fs::write(
        repo.join("tests/auth_fixture_test.js"),
        format!("const u = \"{fixture_basic}\";\n"),
    )
    .unwrap();

    let rep = scan_output_internal(&repo, &[".".to_string()], true, false, false).unwrap();
    let all = &rep.raw_findings;

    // W8-02
    assert!(
        !all.iter().any(|f| f.rule_id == "ARCHIVE_ZIP_BOMB"),
        "W8-02 benign 2.5 MiB JSON flagged as ARCHIVE_ZIP_BOMB: {:?}",
        all.iter().filter(|f| f.rule_id == "ARCHIVE_ZIP_BOMB").collect::<Vec<_>>()
    );
    // W8-03 (both src and inside zip)
    assert!(
        !all.iter().any(|f| f.rule_id == "SECRET_PRIVATE_KEY"),
        "W8-03 bare quoted PEM header constants flagged: {:?}",
        all.iter().filter(|f| f.rule_id == "SECRET_PRIVATE_KEY").collect::<Vec<_>>()
    );
    // W8-04
    let db_hits: Vec<_> = all
        .iter()
        .filter(|f| f.file.ends_with("db_urls.rb") && f.rule_id == "SECRET_DB_URL_PASSWORD")
        .collect();
    assert!(
        !db_hits.iter().any(|h| h.line == 1 || h.line == 2),
        "W8-04 Ruby interpolation / doc host flagged: {db_hits:?}"
    );
    // W8-05
    assert!(
        !all.iter().any(|f| f.file.ends_with("auth_urls.txt") && f.rule_id == "SECRET_HTTP_BASIC_AUTH_URL"),
        "W8-05 bare $ENV_VAR / s3cret flagged: {:?}",
        all.iter().filter(|f| f.file.ends_with("auth_urls.txt")).collect::<Vec<_>>()
    );
    if let Some(tf) = all.iter().find(|f| f.file.ends_with("auth_fixture_test.js") && f.rule_id == "SECRET_HTTP_BASIC_AUTH_URL") {
        assert_eq!(tf.severity, "high", "W8-05 test-file RFC-2606 should downgrade to high: {tf:?}");
    }
    // W8-06
    let arch_env = all
        .iter()
        .find(|f| f.file.contains("tests/.env.test") && f.rule_id == "ARCHIVE_SENSITIVE_FILE")
        .expect("W8-06 expected ARCHIVE_SENSITIVE_FILE for tests/.env.test");
    assert_eq!(
        arch_env.severity, "high",
        "W8-06 non-output tests/.env.test inside archive should be high: {arch_env:?}"
    );

    // W8-07: Non-network patch targets checked by leaf segment first
    let py_mock = "from unittest.mock import patch\ndef test_clock():\n    with patch('client.logger'), patch('service.get_now'):\n        assert True\n";
    let (has_assert, has_mock, _has_real) = eval_test_file_mock_flags("tests/test_obs.py", py_mock);
    assert!(has_assert, "expected assertions detected");
    assert!(
        !has_mock,
        "W8-07 observability/clock patch wrongly flagged as network mock"
    );

    // W8-08 & W8-09: Multilingual glossary negations, Thai compound, CJK fullwidth punctuation
    let store = GlossaryStore {
        schema_version: 1,
        terms: vec![
            GlossaryTerm {
                term: "合同".to_string(),
                canonical_class: "contract".to_string(),
                definition: "contract zh".to_string(),
                ..Default::default()
            },
            GlossaryTerm {
                term: "contrat".to_string(),
                canonical_class: "contract".to_string(),
                definition: "contract fr".to_string(),
                ..Default::default()
            },
            GlossaryTerm {
                term: "договор".to_string(),
                canonical_class: "contract".to_string(),
                definition: "contract ru".to_string(),
                ..Default::default()
            },
            GlossaryTerm {
                term: "สัญญา".to_string(),
                canonical_class: "contract".to_string(),
                definition: "contract th".to_string(),
                ..Default::default()
            },
        ],
    };

    for neg_txt in [
        "这里没有合同",
        "文件不含合同",
        "Ce n'est pas un contrat.",
        "черновик: договор",
        "договор не подписан",
        "договор не имеет юридической силы",
        "ตรวจสอบสัญญาณเครือข่าย",
    ] {
        let res = classify_text(&store, neg_txt);
        assert!(
            res.canonical_classes.is_empty(),
            "W8-08 expected negated/compound FP suppression for '{neg_txt}', got: {res:?}"
        );
    }

    // W8-09: CJK fullwidth punctuation inside non-Latin token must NOT trigger homoglyph anomaly
    let cjk = normalize_for_match("合同（甲）：有效！");
    assert!(
        !cjk.anomalies_detected.iter().any(|a| a == "homoglyph"),
        "W8-09 CJK fullwidth punctuation triggered homoglyph anomaly: {:?}",
        cjk.anomalies_detected
    );

    let _ = fs::remove_dir_all(&repo);
}
