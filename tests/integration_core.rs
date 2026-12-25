use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use testlab::mcp::{audit_integrity, dispatch_tool};

fn fresh_temp_project(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("testlab_int_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::create_dir_all(dir.join("tests")).unwrap();
    fs::write(dir.join("src/lib.rs"), "pub fn add(a: i32, b: i32) -> i32 { a + b }\n").unwrap();
    dir
}

#[test]
fn end_to_end_init_register_reject_shallow_lock_audit_and_tamper() {
    let dir = fresh_temp_project("lifecycle");
    let root = dir.to_string_lossy().to_string();

    // 1. Init greenfield
    let init_out = dispatch_tool(
        "lab_init",
        &json!({ "path": root, "domain": "generic-cli", "mode": "enforce" }),
    )
    .unwrap();
    let init_v: Value = serde_json::from_str(&init_out).unwrap();
    assert_eq!(init_v["status"], "INITIALIZED");
    assert_eq!(init_v["domain"], "generic-cli");

    // 2. Reject shallow single-assert happy test
    let shallow_path = dir.join("tests/shallow_test.rs");
    fs::write(&shallow_path, "fn test_ok() { assert_eq!(1, 1); }\n").unwrap();
    let err = dispatch_tool(
        "lab_register_case",
        &json!({
            "path": root,
            "id": "case_shallow",
            "file": "tests/shallow_test.rs",
            "module_scope": "src/",
            "summary": "shallow test"
        }),
    );
    assert!(err.is_err(), "shallow test should have been rejected");

    // 3. Reject cheating test with skip/ignore
    let cheat_path = dir.join("tests/cheat_test.rs");
    fs::write(
        &cheat_path,
        "#[ignore]\nfn test_boundary_invalid() { assert_eq!(0, 0); assert!(true == !false); assert_ne!(1, 2); }\n",
    )
    .unwrap();
    let err2 = dispatch_tool(
        "lab_register_case",
        &json!({
            "path": root,
            "id": "case_cheat",
            "file": "tests/cheat_test.rs",
            "module_scope": "src/",
            "summary": "cheating test"
        }),
    );
    assert!(err2.is_err(), "cheating test should have been rejected");

    // 4. Accept & lock rich multi-faceted test
    let rich_path = dir.join("tests/rich_test.rs");
    fs::write(
        &rich_path,
        r#"
#[test]
fn add_valid_boundary_negative_invariant() {
    let cases = [
        (1, 2, 3),
        (0, 0, 0),
        (-5, 5, 0),
        (100, -1, 99),
    ];
    for (a, b, expected) in cases {
        assert_eq!(a + b, expected);
        assert_eq!(b + a, expected);
    }
    assert!(i32::MAX.checked_add(1).is_none());
}
"#,
    )
    .unwrap();
    let ok = dispatch_tool(
        "lab_register_case",
        &json!({
            "path": root,
            "id": "case_rich",
            "file": "tests/rich_test.rs",
            "module_scope": "src/",
            "facets": ["happy", "boundary", "negative", "invariant"],
            "summary": "multi-faceted arithmetic contract",
            "lock": true
        }),
    )
    .unwrap();
    let ok_v: Value = serde_json::from_str(&ok).unwrap();
    assert_eq!(ok_v["status"], "LOCKED");

    // Remove the temporary rejected test files so audit checks the clean locked state.
    let _ = fs::remove_file(&shallow_path);
    let _ = fs::remove_file(&cheat_path);

    let clean = audit_integrity(&dir).unwrap();
    assert_eq!(clean["status"], "CLEAN", "audit: {clean}");

    // 5. Modify locked test directly -> audit MUST catch SHA-256 mismatch
    fs::write(&rich_path, "// tampered\nfn x() { assert_eq!(1, 1); }\n").unwrap();
    let dirty = audit_integrity(&dir).unwrap();
    assert_eq!(dirty["status"], "VIOLATION");
    assert_eq!(dirty["hash_mismatches"].as_array().unwrap().len(), 1);

    // 6. Memory query returns only relevant locked case (brief default + detailed mode)
    let mem = dispatch_tool("lab_memory_query", &json!({ "path": root, "module_scope": "src/" })).unwrap();
    let mem_v: Value = serde_json::from_str(&mem).unwrap();
    assert_eq!(mem_v["cases"].as_array().unwrap().len(), 1);
    let mem_full = dispatch_tool("lab_memory_query", &json!({ "path": root, "module_scope": "src/", "brief": false })).unwrap();
    let mem_full_v: Value = serde_json::from_str(&mem_full).unwrap();
    assert_eq!(mem_full_v["matched_cases"].as_array().unwrap().len(), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn brownfield_init_locks_existing_tests_and_rubric_gate_works() {
    let dir = fresh_temp_project("brownfield");
    fs::write(
        dir.join("tests/legacy_test.rs"),
        "#[test]\nfn legacy_ok() { assert_eq!(2 + 2, 4); }\n",
    )
    .unwrap();

    let out = dispatch_tool(
        "lab_init",
        &json!({ "path": dir.to_string_lossy(), "brownfield": true }),
    )
    .unwrap();
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["baseline_locked_tests"], 1);

    // Weak rubric rejected
    let weak = dispatch_tool(
        "lab_save_domain_rubric",
        &json!({
            "path": dir.to_string_lossy(),
            "domain": "custom-medical",
            "display_name": "Medical Device",
            "invariants": ["safe"],
            "domain_hazards": ["crash"],
            "oracle_command": "pytest",
            "min_variants": 100
        }),
    );
    assert!(weak.is_err());

    // Strong evidenced rubric accepted
    let strong = dispatch_tool(
        "lab_save_domain_rubric",
        &json!({
            "path": dir.to_string_lossy(),
            "domain": "custom-medical",
            "display_name": "Medical Device",
            "invariants": ["bounded dose", "fail-safe alarm", "deterministic state"],
            "domain_hazards": ["sensor drift", "power brownout", "stuck valve"],
            "oracle_command": "pytest -q",
            "min_variants": 100000,
            "research_sources": [
                { "title": "IEC 62304", "url": "https://www.iso.org", "finding": "class C testing" },
                { "title": "FDA Guidance", "url": "https://www.fda.gov", "finding": "boundary verification" }
            ]
        }),
    )
    .unwrap();
    let sv: Value = serde_json::from_str(&strong).unwrap();
    assert_eq!(sv["status"], "SAVED");

    let _ = fs::remove_dir_all(&dir);
}
