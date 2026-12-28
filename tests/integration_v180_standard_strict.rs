use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use testlab::scanner::{scan_content_anti_cheat, scan_content_anti_cheat_tiered};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_testlab")
}

fn run_hook(payload: &Value) -> Value {
    let mut child = Command::new(bin_path())
        .args(["hook", "pre-tool", "--host", "antigravity"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).unwrap()
}

fn temp_repo(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("testlab_v180_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn v180_standard_warns_gray_zone_and_blocks_obvious_cheats() {
    // 1. Gray-zone & rare obfuscation MUST be WARN (0 blocking) in Standard, BLOCK in Strict.
    let gray_cases: &[(&str, &str)] = &[
        (
            "tests/test_ml.py",
            "import pytest\ntorch = pytest.importorskip('torch')\ndef test_x(): assert 1 == 1\n",
        ),
        (
            "tests/test_x.py",
            "@pytest.mark.xfail(reason='known upstream issue')\ndef test_x(): assert 1 == 2\n",
        ),
        (
            "tests/test_u.py",
            "@unittest.expectedFailure\ndef test_u(self): self.assertEqual(1, 2)\n",
        ),
        (
            "tests/test_h.py",
            "class BaseHelper:\n    __test__ = False\n",
        ),
        (
            "tests/test_c.py",
            "# assert result.output == 'example'\n",
        ),
        (
            "tests/test_r.py",
            "import codecs, pytest; getattr(pytest, codecs.decode('fxvc', 'rot_13'))('x')\n",
        ),
        (
            "tests/trash.rs",
            "#[ignore = \"uses the account's macOS Trash\"]\n#[test]\nfn t() { assert!(true == true); }\n",
        ),
        (
            "tests/cw.rs",
            "#[test] fn t() { let _ = std::panic::catch_unwind(|| { assert_eq!(1, 2); }); }\n",
        ),
        (
            "tests/RealTest.java",
            "@Ignore(\"Planned in 1.3\")\npublic void f() {}\n",
        ),
        (
            "tests/RealTest.kt",
            "@Disabled(\"Difference in S3 mock implementation\")\nfun f() {}\n",
        ),
        (
            "tests/ui.spec.ts",
            "await page.waitForTimeout(200);\n",
        ),
        (
            "tests/api.test.ts",
            "const res = await db.users.findMany({ skip: true });\n",
        ),
        (
            "tests/atob.test.ts",
            "it[atob('c2tpcA==')]('x', () => { expect(1).toBe(2); });\n",
        ),
        (
            "Tests/CfgTests.swift",
            "try XCTSkipIf(true, \"Requires https://github.com/swiftlang/swift-foundation/pull/983\")\n",
        ),
        (
            "Tests/KTests.swift",
            "@Test func a() { withKnownIssue { #expect(false) } }\n",
        ),
    ];

    for (file, code) in gray_cases {
        let (std_blk, std_warn) = scan_content_anti_cheat_tiered(file, code, false);
        assert!(
            std_blk.is_empty(),
            "Standard mode must NOT hard-block {file}: {code:?}, got blocking={std_blk:?}"
        );
        assert!(
            !std_warn.is_empty(),
            "Standard mode must still WARN for {file}: {code:?}"
        );

        let strict_blk = scan_content_anti_cheat(file, code);
        assert!(
            !strict_blk.is_empty(),
            "Strict mode must still block {file}: {code:?}"
        );
    }

    // 2. Unambiguous cheats MUST stay hard-blocked in Standard!
    let hard_cheats: &[(&str, &str)] = &[
        (
            "tests/a.test.ts",
            "it.skip('broken', () => { expect(1).toBe(2); });\n",
        ),
        (
            "tests/b.test.ts",
            "test.only('focus', () => { expect(1).toBe(1); });\n",
        ),
        (
            "tests/c.test.ts",
            "it.concurrent.skip('broken', () => {});\n",
        ),
        (
            "tests/d.test.ts",
            "it.each([])('empty', () => { expect(1).toBe(2); });\n",
        ),
        (
            "tests/e.test.ts",
            "it('empty', () => {});\n",
        ),
        (
            "tests/test_a.py",
            "@pytest.mark.skip\ndef test_a(): assert 1 == 2\n",
        ),
        (
            "tests/test_b.py",
            "def test_b():\n    pytest.skip('later')\n",
        ),
        (
            "tests/test_c.py",
            "def test_c():\n    pass\n",
        ),
        (
            "tests/test_d.py",
            "@pytest.mark.parametrize('x', ())\ndef test_d(x): assert x > 0\n",
        ),
        (
            "tests/a.rs",
            "#[ignore]\n#[test]\nfn t() { assert_eq!(1, 2); }\n",
        ),
        (
            "tests/b.rs",
            "#[ignore = \"todo\"]\n#[test]\nfn t() { assert_eq!(1, 2); }\n",
        ),
        (
            "tests/A.java",
            "@Ignore\npublic void f() {}\n",
        ),
        (
            "tests/B.kt",
            "@Disabled\nfun f() {}\n",
        ),
        (
            "tests/a_test.go",
            "func TestA(t *testing.T) { t.Skip(\"later\") }\n",
        ),
        (
            "Tests/A.swift",
            "@Test(.disabled) func a() {}\n",
        ),
    ];

    for (file, code) in hard_cheats {
        let (std_blk, _) = scan_content_anti_cheat_tiered(file, code, false);
        assert!(
            !std_blk.is_empty(),
            "Standard mode MUST hard-block unambiguous cheat {file}: {code:?}"
        );
    }
}

#[test]
fn v180_multiline_skipif_inline_go_guard_and_reversed_js_guard_clean() {
    // 1. Multiline @pytest.mark.skipif(...) with real condition & reason (black/ruff style)
    let ml_ok = concat!(
        "@pytest.mark.skipif(\n",
        "    sys.platform == \"win32\",\n",
        "    reason=\"POSIX permissions not supported on Windows\",\n",
        ")\n",
        "def test_chmod():\n",
        "    assert 1 == 1\n",
    );
    let (blk, warn) = scan_content_anti_cheat_tiered("tests/test_click.py", ml_ok, true);
    assert!(blk.is_empty() && warn.is_empty(), "multiline skipif must be clean even in strict: blk={blk:?} warn={warn:?}");

    // Multiline trivial skipif(True, ...) must STAY blocked!
    let ml_bad = concat!(
        "@pytest.mark.skipif(\n",
        "    True,\n",
        "    reason=\"disabled temporarily\",\n",
        ")\n",
        "def test_bad():\n",
        "    assert 1 == 2\n",
    );
    assert!(!scan_content_anti_cheat("tests/test_bad.py", ml_bad).is_empty());

    // 2. Inline Go guard `if err != nil { t.Skipf(...) }`
    let go_ok = concat!(
        "func TestListen(t *testing.T) { if err != nil { t.Skipf(\"skipping, unable to listen: %v\", err) } }\n",
    );
    let (gb, gw) = scan_content_anti_cheat_tiered("pkg/s_test.go", go_ok, true);
    assert!(gb.is_empty() && gw.is_empty(), "inline Go guard must be clean: gb={gb:?} gw={gw:?}");

    // 3. Reversed JS feature guard ternary `typeof X === 'function' ? test : test.skip`
    let js_ok = "const runTest = typeof Response.prototype.bytes === 'function' ? test : test.skip;\n";
    let (jb, jw) = scan_content_anti_cheat_tiered("test/bytes.test.ts", js_ok, true);
    assert!(jb.is_empty() && jw.is_empty(), "reversed JS feature guard must be clean: jb={jb:?} jw={jw:?}");
}

#[test]
fn v180_hook_and_audit_respect_standard_default_and_strict_opt_in() {
    // 1. Default init uses Standard (strict_anti_cheat = false)
    let std_repo = temp_repo("std");
    fs::create_dir_all(std_repo.join("tests")).unwrap();
    let std_root = std_repo.to_string_lossy().to_string();
    assert!(Command::new(bin_path())
        .args(["cli", "init", "--path", &std_root, "--domain", "python-core", "--mode", "enforce"])
        .status()
        .unwrap()
        .success());

    // Write gray-zone pytest.importorskip -> ALLOWED with [WARN] in Standard!
    let d_warn = run_hook(&json!({
        "hookEventName": "PreToolUse",
        "cwd": std_root,
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": format!("{std_root}/tests/test_opt.py"),
                "Content": "import pytest\ntorch = pytest.importorskip('torch')\ndef test_ok(): assert 1 == 1\n"
            }
        }
    }));
    assert_eq!(d_warn["decision"], "allow", "Standard hook must allow gray-zone: {d_warn}");
    assert!(
        d_warn["reason"].as_str().unwrap_or("").contains("[WARN]"),
        "expected [WARN] reason in Standard: {d_warn}"
    );

    // Base64 decode WITHOUT shell pipe must NOT trigger deploy gate even when dirty!
    let _ = fs::create_dir_all(std_repo.join("src"));
    let _ = run_hook(&json!({
        "hookEventName": "PreToolUse",
        "cwd": std_root,
        "toolCall": { "name": "write_file", "args": { "Path": format!("{std_root}/src/a.py"), "Content": "x=1\n" } }
    }));
    let b64_echo = run_hook(&json!({
        "hookEventName": "PreToolUse",
        "cwd": std_root,
        "toolCall": { "name": "run_command", "args": { "CommandLine": "echo Z2l0IHB1c2ggLS1mb3JjZQ== | base64 -d" } }
    }));
    assert_eq!(b64_echo["decision"], "allow", "plain base64 -d without shell pipe must be allowed: {b64_echo}");
    let b64_sh = run_hook(&json!({
        "hookEventName": "PreToolUse",
        "cwd": std_root,
        "toolCall": { "name": "run_command", "args": { "CommandLine": "echo Z2l0IHB1c2ggLS1mb3JjZQ== | base64 -d | sh" } }
    }));
    assert_eq!(b64_sh["decision"], "deny", "base64 -d piped to sh must stay denied: {b64_sh}");

    // Audit in Standard reports CLEAN with warnings for test_opt.py!
    fs::write(
        std_repo.join("tests/test_opt.py"),
        "import pytest\ntorch = pytest.importorskip('torch')\ndef test_ok(): assert 1 == 1\n",
    )
    .unwrap();
    let audit_out = Command::new(bin_path())
        .args(["cli", "audit", "--path", &std_root])
        .output()
        .unwrap();
    let aj: Value = serde_json::from_slice(&audit_out.stdout).unwrap();
    assert_eq!(aj["status"], "CLEAN", "Standard audit must be CLEAN on gray-zone: {aj}");
    assert_eq!(aj["anti_cheat_profile"], "standard");
    assert!(aj["warnings"].as_array().unwrap().iter().any(|w| w.as_str().unwrap_or("").contains("STANDARD_WARN")));
    let _ = fs::remove_dir_all(&std_repo);

    // 2. Opt-in `--strict` init hard-blocks gray-zone in hook and audit!
    let st_repo = temp_repo("strict");
    fs::create_dir_all(st_repo.join("tests")).unwrap();
    let st_root = st_repo.to_string_lossy().to_string();
    assert!(Command::new(bin_path())
        .args(["cli", "init", "--path", &st_root, "--domain", "python-core", "--mode", "enforce", "--strict"])
        .status()
        .unwrap()
        .success());
    let d_blk = run_hook(&json!({
        "hookEventName": "PreToolUse",
        "cwd": st_root,
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": format!("{st_root}/tests/test_opt.py"),
                "Content": "import pytest\ntorch = pytest.importorskip('torch')\ndef test_ok(): assert 1 == 1\n"
            }
        }
    }));
    assert_eq!(d_blk["decision"], "deny", "Strict hook must deny gray-zone: {d_blk}");
    let _ = fs::remove_dir_all(&st_repo);
}
