use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use testlab::scanner::{
    analyze_mock_coverage, detect_domain, detect_project_profile, has_any_assertion,
    scan_content_anti_cheat,
};
use testlab::security::scan_output_internal;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("testlab_w15_{tag}_{}_{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn wave15_mocha_template_literal_ava_assertions_and_ghidramcp_domain() {
    // W15-01: lo1tuma/eslint-plugin-mocha — empty/skip/only inside multiline JS template literal
    let rule_tester = r#"
ruleTester.run('consistent-interface', consistentInterfaceRule, {
    valid: [
        {
            code: `describe('foo', () => {
                it('bar', () => {});
            });`,
            options: [{ interface: 'BDD' }]
        },
        {
            code: `suite('foo', () => {
                test('bar', () => {});
            });`,
            options: [{ interface: 'TDD' }]
        }
    ]
});
"#;
    let viols = scan_content_anti_cheat("source/rules/consistent-interface.test.ts", rule_tester);
    assert!(
        viols.iter().all(|v| !matches!(v.rule.as_str(), "empty_test_js" | "skip_js" | "only_js")),
        "JS test keywords inside multiline template literal must not trigger anti-cheat: {viols:?}"
    );
    // Negative guard: real empty test outside template literal must still trigger
    let real_empty = "const s = `ok`;\nit('empty real', () => {});\n";
    assert!(
        scan_content_anti_cheat("tests/real.test.ts", real_empty)
            .iter()
            .any(|v| v.rule == "empty_test_js"),
        "real empty test after closing template literal must still trigger empty_test_js"
    );

    // W15-02: sindresorhus/ky — AVA assertions recognized so real HTTP tests are counted
    let ava_real = "import test from 'ava';\ntest('ok', async t => { t.is(await fetch('http://127.0.0.1:8080').then(r => r.status), 200); });\n";
    assert!(
        has_any_assertion(ava_real),
        "AVA t.is(...) must be recognized as a real assertion"
    );
    let d_ky = temp_dir("ky_ava");
    fs::create_dir_all(d_ky.join("source")).unwrap();
    fs::create_dir_all(d_ky.join("test")).unwrap();
    fs::write(d_ky.join("source/index.ts"), "export const go = (u: string) => fetch(u);\n").unwrap();
    fs::write(
        d_ky.join("test/mocked.ts"),
        "import test from 'ava';\nimport ky from '../source/index.js';\ntest('m', async t => { const r = await ky('https://example.com', { fetch: async u => new Response(String(u)) }).text(); t.is(r, 'https://example.com'); });\n",
    )
    .unwrap();
    fs::write(
        d_ky.join("test/real.ts"),
        "import test from 'ava';\nimport ky from '../source/index.js';\ntest('r', async t => { const s = await ky('http://127.0.0.1:9999/ok').text(); t.is(s, 'ok'); });\n",
    )
    .unwrap();
    let mc = analyze_mock_coverage(&d_ky, "web-app", false);
    assert!(
        mc.total_test_files >= 2 && !mc.mock_only_detected,
        "AVA repo with real + mocked tests must not trigger mock_only_detected: {mc:?}"
    );
    let _ = fs::remove_dir_all(&d_ky);

    // W15-03: LaurieWired/GhidraMCP — Python `mcp` / `fastmcp` dependency classifies as ai-agent-llm
    let d_mcp = temp_dir("ghidra_mcp");
    fs::write(
        d_mcp.join("pyproject.toml"),
        "[project]\nname = \"ghidra-mcp\"\ndependencies = [\n  \"mcp>=1.30,<2\",\n  \"requests>=2.32,<3\",\n]\n",
    )
    .unwrap();
    fs::write(d_mcp.join("bridge_mcp_ghidra.py"), "print('ok')\n").unwrap();
    let prof = detect_project_profile(&d_mcp);
    let dom = detect_domain(&d_mcp, &prof);
    assert_eq!(dom, "ai-agent-llm", "Python mcp server must classify as ai-agent-llm, got {dom}");
    let _ = fs::remove_dir_all(&d_mcp);
}

#[test]
fn wave15_oss_security_omniauth_sn0int_and_duckdb_archive() {
    // W15-04: omniauth/omniauth — official GitHub Docs example OAuth token (len=40)
    let d1 = temp_dir("omniauth_doc_tok");
    fs::create_dir_all(d1.join("duel")).unwrap();
    let gh_doc = format!("{}{}{}", "gho_16C7", "e42F29bf19806f12345687fe5104f", "B4a");
    assert_eq!(gh_doc.len(), 40);
    fs::write(
        d1.join("duel/duel_helper.rb"),
        format!("{{'token' => '{gh_doc}', 'expires' => true}}\n"),
    )
    .unwrap();
    let r1 = scan_output_internal(&d1, &["duel".into()], true, false, false).unwrap();
    assert_eq!(
        r1.blocking.len(),
        0,
        "official GitHub Docs example gho_ token must not block: {:?}",
        r1.blocking
    );
    let _ = fs::remove_dir_all(&d1);

    // W15-05: kpcyrd/sn0int — docker-compose.yml postgres://postgres:postgres@db/registry
    let d2 = temp_dir("sn0int_compose");
    fs::create_dir_all(d2.join("sn0int-registry")).unwrap();
    let dsn = format!("{}://{}:{}@db/registry", "postgres", "postgres", "postgres");
    fs::write(
        d2.join("sn0int-registry/docker-compose.yml"),
        format!("services:\n  web:\n    environment:\n      - DATABASE_URL={dsn}\n"),
    )
    .unwrap();
    let r2 = scan_output_internal(&d2, &["sn0int-registry".into()], true, false, false).unwrap();
    assert_eq!(
        r2.blocking.len(),
        0,
        "container-host postgres://postgres:postgres@db in docker-compose must not block: {:?}",
        r2.blocking
    );
    let _ = fs::remove_dir_all(&d2);

    // W15-06: tobilg/duckdb-differential — sensitive file inside a tar.gz living under test/fixtures/
    let d3 = temp_dir("duckdb_fixture_tar");
    let fix_dir = d3.join("test/fixtures/merge");
    fs::create_dir_all(&fix_dir).unwrap();
    // Build a minimal .tar.gz containing an entry named "engine.sqlite" using POSIX ustar header + deflate
    let mut tar = vec![0u8; 512];
    let name = b"engine.sqlite";
    tar[..name.len()].copy_from_slice(name);
    tar[100..107].copy_from_slice(b"0000644");
    tar[108..115].copy_from_slice(b"0000000");
    tar[116..123].copy_from_slice(b"0000000");
    tar[124..135].copy_from_slice(b"00000000005");
    tar[136..147].copy_from_slice(b"00000000000");
    tar[148..156].copy_from_slice(b"        ");
    tar[156] = b'0';
    tar[257..263].copy_from_slice(b"ustar\0");
    tar[263..265].copy_from_slice(b"00");
    let chksum: u32 = tar.iter().map(|&b| b as u32).sum();
    let cks = format!("{chksum:06o}\0 ");
    tar[148..156].copy_from_slice(cks.as_bytes());
    let mut data_blk = vec![0u8; 512];
    data_blk[..5].copy_from_slice(b"hello");
    tar.extend_from_slice(&data_blk);
    tar.extend_from_slice(&[0u8; 1024]);
    let mut gz = Vec::new();
    // Minimal RFC 1952 gzip wrapping a single uncompressed DEFLATE block (BFINAL=1, BTYPE=00)
    gz.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03]);
    let len = tar.len() as u16;
    gz.push(0x01); // BFINAL=1, BTYPE=00 (stored)
    gz.extend_from_slice(&len.to_le_bytes());
    gz.extend_from_slice(&(!len).to_le_bytes());
    gz.extend_from_slice(&tar);
    // CRC32 (IEEE) + ISIZE
    let mut crc: u32 = 0xffff_ffff;
    for &b in &tar {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
        }
    }
    gz.extend_from_slice(&(!crc).to_le_bytes());
    gz.extend_from_slice(&(tar.len() as u32).to_le_bytes());
    fs::write(fix_dir.join("v1.0.0-release.tar.gz"), &gz).unwrap();
    let r3 = scan_output_internal(&d3, &["test".into()], true, false, false).unwrap();
    assert_eq!(
        r3.blocking.len(),
        0,
        "archive inside test/fixtures/ containing engine.sqlite must downgrade to warning: {:?}",
        r3.blocking
    );
    let _ = fs::remove_dir_all(&d3);
}
