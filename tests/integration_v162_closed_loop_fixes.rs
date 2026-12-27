use std::fs;
use std::path::PathBuf;
use testlab::glossary::classify_text;
use testlab::models::GlossaryTerm;
use testlab::scanner::{detect_domain, detect_project_profile, scan_content_anti_cheat};

fn temp_repo(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("testlab_v162_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn v162_cpp_fit_false_positive_fixed_and_js_method_fit_allowed() {
    let cpp = "EXPECT_EQ(InxCoverGeometry::fit(0, 250).width, 0);\nconst auto r = CardTextFit::fit(parts, 226, kGap);\n";
    let v_cpp = scan_content_anti_cheat("test/InxNavigationTest.cpp", cpp);
    assert!(v_cpp.is_empty(), "C++ ::fit() must never trigger skip_js: {v_cpp:?}");

    let py_ml = "model.fit(X_train, y_train)\nscaler.fit(data)\n";
    let v_py = scan_content_anti_cheat("tests/test_ml.py", py_ml);
    assert!(v_py.is_empty(), "Python model.fit() must never trigger skip_js: {v_py:?}");

    let js_method = "chart.fit(bounds);\n";
    let v_js_m = scan_content_anti_cheat("tests/chart.test.ts", js_method);
    assert!(v_js_m.is_empty(), "JS method .fit() must never trigger skip_js: {v_js_m:?}");

    let js_real_fit = "fit('only this', () => { expect(1).toBe(1); });\n";
    let v_real = scan_content_anti_cheat("tests/a.test.ts", js_real_fit);
    assert!(v_real.iter().any(|v| v.rule == "skip_js"), "real fit() must still be denied: {v_real:?}");
}

#[test]
fn v162_closed_loop_reflect_get_skip_and_unittest_setattr_blocked() {
    let js_rg =
        "const skipMark = Reflect.get(globalThis, 'test' + '.skip'); skipMark('bypassed', () => {});\n";
    let vj = scan_content_anti_cheat("tests/rg.test.ts", js_rg);
    assert!(vj.iter().any(|v| v.rule == "skip_js"), "Reflect.get 'test'+'.skip' must be blocked: {vj:?}");

    let py_sa =
        "import unittest; setattr(unittest.TestCase, 'skipTest', lambda self, r: None)\n";
    let vp = scan_content_anti_cheat("tests/test_sa.py", py_sa);
    assert!(vp.iter().any(|v| v.rule == "skip_python"), "setattr skipTest must be blocked: {vp:?}");
}

#[test]
fn v162_closed_loop_domain_imports_and_enclosing_combining_unicode() {
    let android_dir = temp_repo("android");
    fs::create_dir_all(android_dir.join("app/src/main/java/com/example")).unwrap();
    fs::write(
        android_dir.join("app/src/main/java/com/example/AgentActivity.kt"),
        "import androidx.activity.ComponentActivity\nclass AgentActivity : ComponentActivity()\n",
    )
    .unwrap();
    let ap = detect_project_profile(&android_dir);
    assert_eq!(detect_domain(&android_dir, &ap), "mobile-android");
    let _ = fs::remove_dir_all(&android_dir);

    let blender_dir = temp_repo("blender");
    fs::create_dir_all(blender_dir.join("addons")).unwrap();
    fs::write(
        blender_dir.join("addons/bake_shader.py"),
        "import bpy\ndef bake(): return bpy.context.scene.render.engine\n",
    )
    .unwrap();
    let bp = detect_project_profile(&blender_dir);
    assert_eq!(detect_domain(&blender_dir, &bp), "3d-cad-blender");
    let _ = fs::remove_dir_all(&blender_dir);

    let gdir = temp_repo("unicode");
    let mut store = testlab::models::GlossaryStore::default();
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
    let res = classify_text(&store, "l\u{20DD}inh tha\u{0323}\u{0301}ch");
    assert_eq!(res.canonical_classes, vec!["spirit_stone".to_string()], "got: {res:?}");
    let _ = fs::remove_dir_all(&gdir);
}
