use testlab::glossary::classify_text;
use testlab::models::{GlossaryStore, GlossaryTerm};
use testlab::scanner::scan_content_anti_cheat;

#[test]
fn v163_guarded_skiptest_and_gtest_skip_exempt_while_lazy_skips_denied() {
    // Legitimate guarded Python self.skipTest (cleanyourtv_repo pattern)
    let py_ok = r#"
def test_listens_on_loopback_only(self):
    try:
        probe.connect(("192.0.2.1", 9))
        lan = probe.getsockname()[0]
    except OSError:
        self.skipTest("no network interface besides loopback")
    if lan.startswith("127."):
        self.skipTest("no network interface besides loopback")
    self.assertTrue(True)
"#;
    let vp_ok = scan_content_anti_cheat("tests/test_relay.py", py_ok);
    assert!(vp_ok.is_empty(), "guarded env skipTest must be exempt: {vp_ok:?}");

    // Unconditional / trivial / lazy self.skipTest MUST remain denied
    let py_bad1 =
        "def test_a(self):\n    self.skipTest('x')\n";
    let py_bad2 =
        "def test_b(self):\n    if True:\n        self.skipTest('no network interface available right now')\n";
    let py_bad3 =
        "def test_c(self):\n    if missing:\n        self.skipTest('todo later')\n";
    assert!(scan_content_anti_cheat("tests/test_bad1.py", py_bad1).iter().any(|v| v.rule == "skip_python"));
    assert!(scan_content_anti_cheat("tests/test_bad2.py", py_bad2).iter().any(|v| v.rule == "skip_python"));
    assert!(scan_content_anti_cheat("tests/test_bad3.py", py_bad3).iter().any(|v| v.rule == "skip_python"));

    // Legitimate guarded C++ GTEST_SKIP (Metalio_EInk4_Plus_Firmware patterns)
    let cpp_ok = r#"
TEST(TimezoneOffsets, Check) {
#if !CP_TZ_HAS_POSIX_TZ
  GTEST_SKIP() << "needs a libc that parses POSIX DST rules; the Windows CRT does not";
#endif
}
TEST(EpubPipelineTest, MatchesGolden) {
  if (std::getenv("UPDATE_GOLDENS")) {
    GTEST_SKIP() << "golden regenerated: " << goldenPath;
  }
}
TEST(StarredPageRelayout, Relayout) {
  if (starred.empty()) GTEST_SKIP() << "no page with text";
}
"#;
    let vc_ok = scan_content_anti_cheat("test/FooTest.cpp", cpp_ok);
    assert!(vc_ok.is_empty(), "guarded GTEST_SKIP must be exempt: {vc_ok:?}");

    // Unconditional / lazy GTEST_SKIP MUST remain denied
    let cpp_bad1 =
        "TEST(Foo, Bar) {\n  GTEST_SKIP() << \"skipped for now\";\n}\n";
    let cpp_bad2 =
        "TEST(Foo, Baz) {\n  if (true) GTEST_SKIP() << \"needs a libc that parses POSIX rules\";\n}\n";
    assert!(scan_content_anti_cheat("test/Bad1Test.cpp", cpp_bad1).iter().any(|v| v.rule == "skip_gtest"));
    assert!(scan_content_anti_cheat("test/Bad2Test.cpp", cpp_bad2).iter().any(|v| v.rule == "skip_gtest"));
}

#[test]
fn v163_closed_loop_vars_sysmodules_and_variation_selector_fixes() {
    let py_vars =
        "vars(pytest)['skip']('later')\n";
    let py_sys =
        "sys.modules['pytest'].skip('later')\n";
    assert!(scan_content_anti_cheat("tests/test_v.py", py_vars).iter().any(|v| v.rule == "skip_python"));
    assert!(scan_content_anti_cheat("tests/test_s.py", py_sys).iter().any(|v| v.rule == "skip_python"));

    let mut store = GlossaryStore::default();
    store.schema_version = 1;
    store.terms.push(GlossaryTerm {
        term: "linh thach".into(),
        canonical_class: "spirit_stone".into(),
        definition: "currency".into(),
        aliases: vec!["linh thạch".into()],
        validation_rules: vec![],
        negative_examples: vec!["linh thạch giả".into()],
        domain: "ai-agent-llm".into(),
        source: "user".into(),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    });
    let res = classify_text(&store, "li\u{FE0F}nh tha\u{0323}\u{FE0E}ch");
    assert_eq!(res.canonical_classes, vec!["spirit_stone".to_string()], "got: {res:?}");
}
