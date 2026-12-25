use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use testlab::mcp::dispatch_tool;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempProject(PathBuf);

impl TempProject {
    fn new(name: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "testlab_v12_companion_{}_{}_{}",
            name,
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join("tests")).unwrap();
        fs::write(
            dir.join("src/payout.rs"),
            "pub fn compute_payout(amount: f64, units: i64) -> f64 { if units > 0 { amount } else { 0.0 } }\n",
        )
        .unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempProject {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn mock_rag_glossary_normalizes_vietnamese_nfd_homoglyphs_and_rejects_negative_traps() {
    let proj = TempProject::new("rag_glossary");
    let root = proj.path().to_string_lossy().to_string();

    dispatch_tool("lab_init", &json!({ "path": root, "domain": "fintech-accounting" })).unwrap();

    // Seed Mock RAG terms into lab_glossary
    let rag_terms = [
        json!({
            "path": root,
            "action": "register",
            "term": "phiếu hoàn tiền",
            "canonical_class": "settlement_payout",
            "aliases": ["refund slip", "hoàn tiền", "payout voucher"],
            "definition": "Authorized refund settlement payout slip",
            "validation_rules": ["payout.amount >= 0", "units > 0"],
            "negative_examples": ["phiếu hoàn tiền nháp", "draft refund slip"]
        }),
        json!({
            "path": root,
            "action": "register",
            "term": "hợp đồng",
            "canonical_class": "legal_contract",
            "aliases": ["contract", "agreement"],
            "definition": "Executed commercial contract",
            "validation_rules": ["signed_at required"],
            "negative_examples": ["hợp đồng nháp", "sample agreement"]
        }),
    ];
    for term_req in &rag_terms {
        let res: Value =
            serde_json::from_str(&dispatch_tool("lab_glossary", term_req).unwrap()).unwrap();
        assert_eq!(res["status"], "SAVED");
    }

    // 1. Precomposed Vietnamese diacritics
    let c_vi: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_glossary",
            &json!({"path": root, "action": "classify", "text": "Xác nhận phiếu hoàn tiền đơn #99"}),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(c_vi["canonical_classes"], json!(["settlement_payout"]));

    // 2. NFD decomposed combining marks
    let c_nfd: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_glossary",
            &json!({"path": root, "action": "classify", "text": "ho\u{0323}\u{0302}p đo\u{0302}\u{0300}ng thanh toan"}),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(c_nfd["canonical_classes"], json!(["legal_contract"]));
    let nfd_anoms = c_nfd["anomalies_detected"].as_array().unwrap();
    assert!(nfd_anoms.iter().any(|a| a == "nfd_combining"));

    // 3. Cyrillic homoglyphs + zero-width characters
    let c_homo: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_glossary",
            &json!({"path": root, "action": "classify", "text": "rеfund\u{200B} slір #42"}),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(c_homo["canonical_classes"], json!(["settlement_payout"]));
    let homo_anoms = c_homo["anomalies_detected"].as_array().unwrap();
    assert!(homo_anoms.iter().any(|a| a == "homoglyph"));
    assert!(homo_anoms.iter().any(|a| a == "zero_width"));

    // 4. Negative-example false-positive trap rejection
    let trap_inputs = [
        "đây là phiếu hoàn tiền nháp chưa duyệt",
        "internal draft refund slip preview",
        "bản hợp đồng nháp tham khảo",
    ];
    for trap in trap_inputs {
        let c_trap: Value = serde_json::from_str(
            &dispatch_tool(
                "lab_glossary",
                &json!({"path": root, "action": "classify", "text": trap}),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(
            c_trap["matches"].as_array().unwrap().is_empty(),
            "trap '{trap}' should be rejected, got: {c_trap}"
        );
        assert!(
            !c_trap["rejected_negative_hits"].as_array().unwrap().is_empty(),
            "trap '{trap}' should record rejected_negative_hits"
        );
    }
}

#[test]
fn requirement_lifecycle_rejects_unknown_and_promotes_only_after_real_pass() {
    let proj = TempProject::new("req_lifecycle");
    let dir = proj.path();
    let root = dir.to_string_lossy().to_string();

    dispatch_tool("lab_init", &json!({ "path": root, "domain": "generic-cli" })).unwrap();
    let mut manifest = testlab::storage::load_manifest(dir).unwrap();
    manifest.commands.fast = "echo 1 passed".to_string();
    testlab::storage::save_manifest(dir, &manifest).unwrap();

    // Register REQ-101 ("must")
    let reg_req: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_requirement",
            &json!({
                "path": root,
                "action": "register",
                "id": "REQ-101",
                "title": "Non-negative settlement payout",
                "description": "Payout amount must be >= 0 and units > 0",
                "priority": "must"
            }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(reg_req["status"], "ACTIVE");

    // Write valid multi-faceted test file
    fs::write(
        dir.join("tests/payout_contract_test.rs"),
        r#"
#[test]
fn payout_valid_boundary_negative_invariant() {
    let cases = [
        (10.0, 1),
        (0.0, 1),
        (55.5, 3),
        (100.0, 2),
    ];
    for (amt, u) in cases {
        assert!(amt >= 0.0);
        assert!(u > 0);
    }
    assert_ne!(1, 2);
}
"#,
    )
    .unwrap();

    // Unknown requirement_ids MUST be rejected when auto_create_requirement is false
    let unknown_res = dispatch_tool(
        "lab_register_case",
        &json!({
            "path": root,
            "id": "case_bad_req",
            "file": "tests/payout_contract_test.rs",
            "module_scope": "src/",
            "facets": ["happy", "boundary", "negative", "invariant"],
            "summary": "Unknown req check",
            "requirement_ids": ["REQ-UNKNOWN"]
        }),
    );
    assert!(
        unknown_res.is_err(),
        "expected UNKNOWN_REQUIREMENT_ID error"
    );
    assert!(unknown_res
        .unwrap_err()
        .to_string()
        .contains("UNKNOWN_REQUIREMENT_ID"));

    // Lock case with REQ-101 -> REQ-101 MUST stay Active (no fake-green promotion on register/lock)
    let lock_res: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_register_case",
            &json!({
                "path": root,
                "id": "case_req_101",
                "file": "tests/payout_contract_test.rs",
                "module_scope": "src/",
                "facets": ["happy", "boundary", "negative", "invariant"],
                "summary": "REQ-101 payout contract",
                "lock": true,
                "requirement_ids": ["REQ-101"]
            }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(lock_res["status"], "LOCKED");

    let status_before: Value = serde_json::from_str(
        &dispatch_tool("lab_requirement", &json!({"path": root, "action": "status"})).unwrap(),
    )
    .unwrap();
    assert_eq!(status_before["active"], 1);
    assert_eq!(status_before["verified"], 0);
    assert_eq!(status_before["requirements"][0]["status"], "active");

    // Builtin stress-only run MUST NOT promote Active -> Verified
    dispatch_tool(
        "lab_run",
        &json!({"path": root, "tier": "stress", "variants": 1000}),
    )
    .unwrap();
    let status_after_stress: Value = serde_json::from_str(
        &dispatch_tool("lab_requirement", &json!({"path": root, "action": "status"})).unwrap(),
    )
    .unwrap();
    assert_eq!(status_after_stress["active"], 1);
    assert_eq!(status_after_stress["verified"], 0);

    // Real passing lab_run(fast) promotes REQ-101 -> Verified and lab_requirement(verify) passes
    let run_ok: Value = serde_json::from_str(
        &dispatch_tool("lab_run", &json!({"path": root, "tier": "fast"})).unwrap(),
    )
    .unwrap();
    assert_eq!(run_ok["status"], "PASS");

    let verify_after: Value = serde_json::from_str(
        &dispatch_tool("lab_requirement", &json!({"path": root, "action": "verify"})).unwrap(),
    )
    .unwrap();
    assert_eq!(verify_after["status"], "PASS");
    assert_eq!(verify_after["verified"], 1);
    assert!(verify_after["uncovered_must"].as_array().unwrap().is_empty());
}

#[test]
fn explicit_and_implicit_terminology_inherited_entity_b_caught_and_fixed() {
    let proj = TempProject::new("entity_a_to_b");
    let dir = proj.path();
    let root = dir.to_string_lossy().to_string();

    dispatch_tool("lab_init", &json!({ "path": root, "domain": "fintech-accounting" })).unwrap();
    // Underlying test command exits 0 cleanly (simulating unit tests that forgot Entity B)
    let mut manifest = testlab::storage::load_manifest(dir).unwrap();
    manifest.commands.fast = "echo 1 passed".to_string();
    testlab::storage::save_manifest(dir, &manifest).unwrap();

    // Register glossary term mapping Vietnamese/English refund phrases -> "settlement_payout"
    dispatch_tool(
        "lab_glossary",
        &json!({
            "path": root,
            "action": "register",
            "term": "phiếu hoàn tiền",
            "canonical_class": "settlement_payout",
            "aliases": ["refund slip", "hoàn tiền"],
            "definition": "Payout slip settled to customer"
        }),
    )
    .unwrap();

    // Record bug on Entity A (OrderInvoice); RefundSlipB is NOT listed in covered_entities!
    dispatch_tool(
        "lab_entity_family",
        &json!({
            "path": root,
            "action": "record_bug",
            "id": "fam_settlement",
            "family_name": "SettlementPayouts",
            "origin_entity": "OrderInvoice",
            "covered_entities": ["CreditNote"],
            "bug_pattern": "negative or NaN payout.amount and zero units",
            "invariant_rule": "payout.amount >= 0 and units > 0",
            "glossary_class": "settlement_payout",
            "module_scope": "src/",
            "forbidden_source_regex": "allow_negative_payout",
            "payload_assertions": [
                {"op": "non_negative", "field": "payout.amount"},
                {"op": "positive", "field": "units"}
            ]
        }),
    )
    .unwrap();

    // 1. Implicit Entity B (RefundSlipB, absent from covered_entities) verified via glossary_class inheritance
    let bad_implicit_payloads = [
        json!({"entity": "RefundSlipB", "payload": {"doc": "phiếu hoàn tiền", "payout": {"amount": -25.0}, "units": 1}}),
        json!({"entity": "RefundSlipB", "payload": {"doc": "refund slip", "payout": {"amount": "NaN"}, "units": 1}}),
        json!({"entity": "RefundSlipB", "payload": {"doc": "phiếu hoàn tiền", "units": 1}}),
    ];
    for bad_case in bad_implicit_payloads {
        let rep: Value = serde_json::from_str(
            &dispatch_tool(
                "lab_entity_family",
                &json!({
                    "path": root,
                    "action": "verify",
                    "payloads": [bad_case]
                }),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(rep["status"], "FAIL", "implicit RefundSlipB must fail: {rep}");
        let violations = rep["violations"].as_array().unwrap();
        assert!(
            violations.iter().any(|v| v["entity"] == "RefundSlipB"),
            "violations must identify RefundSlipB: {rep}"
        );
    }

    // 2. Attach broken RefundSlipB sample payload + forbidden source pattern -> lab_run(fast) MUST FAIL even though fast command exits 0
    let mut fam_store = testlab::storage::load_entity_families(dir);
    fam_store.families[0].sample_payloads.push(testlab::models::EntityPayloadCase {
        entity: "RefundSlipB".to_string(),
        payload: json!({"doc": "phiếu hoàn tiền", "payout": {"amount": -10.0}, "units": 0}),
    });
    testlab::storage::save_entity_families(dir, &fam_store).unwrap();
    fs::write(
        dir.join("src/refund_slip_b.rs"),
        "pub fn RefundSlipB_bypass() -> bool { let allow_negative_payout = true; allow_negative_payout }\n",
    )
    .unwrap();

    let run_fail: Value = serde_json::from_str(
        &dispatch_tool("lab_run", &json!({"path": root, "tier": "fast"})).unwrap(),
    )
    .unwrap();
    assert_eq!(run_fail["status"], "FAIL", "lab_run must fail on RefundSlipB: {run_fail}");
    let failures = run_fail["failures"].as_array().unwrap();
    assert!(
        failures
            .iter()
            .any(|f| f["test_name"].as_str().unwrap_or("").contains("RefundSlipB")),
        "lab_run failures must identify RefundSlipB: {run_fail}"
    );

    // 3. Fix RefundSlipB payload and source -> both lab_entity_family(verify) and lab_run(fast) return PASS
    let mut fam_store_fixed = testlab::storage::load_entity_families(dir);
    fam_store_fixed.families[0].sample_payloads = vec![testlab::models::EntityPayloadCase {
        entity: "RefundSlipB".to_string(),
        payload: json!({"doc": "phiếu hoàn tiền", "payout": {"amount": 50.0}, "units": 2}),
    }];
    testlab::storage::save_entity_families(dir, &fam_store_fixed).unwrap();
    fs::write(
        dir.join("src/refund_slip_b.rs"),
        "pub fn refund_slip_b_safe(amount: f64, units: i64) -> bool { amount >= 0.0 && units > 0 }\n",
    )
    .unwrap();

    let verify_ok: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_entity_family",
            &json!({
                "path": root,
                "action": "verify",
                "payloads": [{
                    "entity": "RefundSlipB",
                    "payload": {"doc": "phiếu hoàn tiền", "payout": {"amount": 50.0}, "units": 2}
                }]
            }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(verify_ok["status"], "PASS", "fixed verify failed: {verify_ok}");

    let run_ok: Value = serde_json::from_str(
        &dispatch_tool("lab_run", &json!({"path": root, "tier": "fast"})).unwrap(),
    )
    .unwrap();
    assert_eq!(run_ok["status"], "PASS", "fixed lab_run failed: {run_ok}");
}
