use crate::glossary::classify_text;
use crate::models::{
    DomainAdapter, EntityFamilyRule, EntityFamilyStore, EntityPayloadCase, PayloadAssertion,
};
use crate::scanner::{discover_test_files, is_ignored_dir, is_source_ext, is_test_file};
use crate::storage::{
    load_entity_families, load_glossary, load_manifest, normalize_rel_path, save_entity_families,
};
use anyhow::Result;
use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FamilyViolation {
    pub family_id: String,
    pub entity: String,
    pub kind: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FamilyVerifyReport {
    pub status: String,
    pub families_checked: usize,
    pub payloads_evaluated: usize,
    pub violations: Vec<FamilyViolation>,
}

pub fn lookup_dot_path<'a>(val: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = val;
    for seg in path.split('.').filter(|s| !s.is_empty()) {
        match cur {
            Value::Object(map) => {
                cur = map.get(seg)?;
            }
            Value::Array(arr) => {
                let idx: usize = seg.parse().ok()?;
                cur = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(cur)
}

fn extract_finite_f64(val: Option<&Value>, field: &str) -> std::result::Result<f64, String> {
    match val {
        None => Err(format!("field '{field}' is missing")),
        Some(Value::Null) => Err(format!("field '{field}' is null")),
        Some(Value::Number(n)) => match n.as_f64() {
            Some(f) if f.is_finite() => Ok(f),
            _ => Err(format!("field '{field}' is non-finite (NaN/Infinity)")),
        },
        Some(Value::String(s)) => {
            let low = s.trim().to_ascii_lowercase();
            if matches!(
                low.as_str(),
                "nan" | "inf" | "+inf" | "-inf" | "infinity" | "+infinity" | "-infinity"
            ) {
                Err(format!("field '{field}' has non-finite sentinel '{s}'"))
            } else {
                Err(format!("field '{field}' expected numeric, got string '{s}'"))
            }
        }
        Some(other) => Err(format!(
            "field '{field}' expected numeric, got {}",
            value_type_name(other)
        )),
    }
}

fn value_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

pub fn evaluate_payload_assertions(assertions: &[PayloadAssertion], payload: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    for assertion in assertions {
        match assertion {
            PayloadAssertion::NonNegative { field } => {
                match extract_finite_f64(lookup_dot_path(payload, field), field) {
                    Ok(v) if v >= 0.0 => {}
                    Ok(v) => errors.push(format!("NonNegative violated: '{field}' = {v} (< 0)")),
                    Err(e) => errors.push(format!("NonNegative violated: {e}")),
                }
            }
            PayloadAssertion::Positive { field } => {
                match extract_finite_f64(lookup_dot_path(payload, field), field) {
                    Ok(v) if v > 0.0 => {}
                    Ok(v) => errors.push(format!("Positive violated: '{field}' = {v} (<= 0)")),
                    Err(e) => errors.push(format!("Positive violated: {e}")),
                }
            }
            PayloadAssertion::RequiredField { field } => match lookup_dot_path(payload, field) {
                None | Some(Value::Null) => {
                    errors.push(format!("RequiredField violated: '{field}' is missing or null"))
                }
                Some(Value::String(s)) if s.trim().is_empty() => {
                    errors.push(format!("RequiredField violated: '{field}' is empty/whitespace"))
                }
                Some(_) => {}
            },
            PayloadAssertion::ForbiddenRegex { field, pattern } => {
                match Regex::new(pattern) {
                    Ok(re) => {
                        if let Some(val) = lookup_dot_path(payload, field) {
                            let text = match val {
                                Value::String(s) => Some(s.clone()),
                                Value::Null => None,
                                other => Some(other.to_string()),
                            };
                            if let Some(t) = text {
                                if re.is_match(&t) {
                                    errors.push(format!(
                                        "ForbiddenRegex violated: '{field}' matched /{pattern}/"
                                    ));
                                }
                            }
                        }
                    }
                    Err(e) => errors.push(format!(
                        "ForbiddenRegex invalid pattern '{pattern}' on '{field}': {e}"
                    )),
                }
            }
            PayloadAssertion::SumEquals {
                items_field,
                item_key,
                total_field,
                tolerance,
            } => {
                let total_res = extract_finite_f64(lookup_dot_path(payload, total_field), total_field);
                let items_val = lookup_dot_path(payload, items_field);
                match (items_val, total_res) {
                    (Some(Value::Array(arr)), Ok(total)) => {
                        let mut sum = 0.0_f64;
                        let mut item_err = None;
                        for (idx, item) in arr.iter().enumerate() {
                            let item_path = format!("{items_field}[{idx}].{item_key}");
                            match extract_finite_f64(lookup_dot_path(item, item_key), &item_path) {
                                Ok(v) => sum += v,
                                Err(e) => {
                                    item_err = Some(e);
                                    break;
                                }
                            }
                        }
                        if let Some(e) = item_err {
                            errors.push(format!("SumEquals violated: {e}"));
                        } else if !tolerance.is_finite() || *tolerance < 0.0 {
                            errors.push(format!("SumEquals invalid tolerance {tolerance}"));
                        } else if (sum - total).abs() > *tolerance {
                            errors.push(format!(
                                "SumEquals violated: sum({items_field}.{item_key}) = {sum} != {total_field} = {total} (tol={tolerance})"
                            ));
                        }
                    }
                    (Some(Value::Array(_)), Err(e)) => {
                        errors.push(format!("SumEquals violated: {e}"));
                    }
                    (Some(other), _) => errors.push(format!(
                        "SumEquals violated: '{items_field}' expected array, got {}",
                        value_type_name(other)
                    )),
                    (None, _) => {
                        errors.push(format!("SumEquals violated: '{items_field}' is missing"))
                    }
                }
            }
            PayloadAssertion::MaxLength { field, max_chars } => {
                if let Some(val) = lookup_dot_path(payload, field) {
                    match val {
                        Value::Null => {}
                        Value::String(s) => {
                            let len = s.chars().count();
                            if len > *max_chars {
                                errors.push(format!(
                                    "MaxLength violated: '{field}' has {len} chars (> {max_chars})"
                                ));
                            }
                        }
                        Value::Array(a) => {
                            if a.len() > *max_chars {
                                errors.push(format!(
                                    "MaxLength violated: '{field}' has {} items (> {max_chars})",
                                    a.len()
                                ));
                            }
                        }
                        other => errors.push(format!(
                            "MaxLength violated: '{field}' expected string/array, got {}",
                            value_type_name(other)
                        )),
                    }
                }
            }
            PayloadAssertion::MinLength { field, min_chars } => {
                match lookup_dot_path(payload, field) {
                    None | Some(Value::Null) => {
                        if *min_chars > 0 {
                            errors.push(format!(
                                "MinLength violated: '{field}' is missing/null (< {min_chars})"
                            ));
                        }
                    }
                    Some(Value::String(s)) => {
                        let len = s.chars().count();
                        if len < *min_chars {
                            errors.push(format!(
                                "MinLength violated: '{field}' has {len} chars (< {min_chars})"
                            ));
                        }
                    }
                    Some(Value::Array(a)) => {
                        if a.len() < *min_chars {
                            errors.push(format!(
                                "MinLength violated: '{field}' has {} items (< {min_chars})",
                                a.len()
                            ));
                        }
                    }
                    Some(other) => errors.push(format!(
                        "MinLength violated: '{field}' expected string/array, got {}",
                        value_type_name(other)
                    )),
                }
            }
            PayloadAssertion::Range { field, min, max } => {
                match extract_finite_f64(lookup_dot_path(payload, field), field) {
                    Ok(v) if v >= *min && v <= *max => {}
                    Ok(v) => errors.push(format!(
                        "Range violated: '{field}' = {v} outside [{min}, {max}]"
                    )),
                    Err(e) => errors.push(format!("Range violated: {e}")),
                }
            }
            PayloadAssertion::MonotonicNonDecreasing { array_field } => {
                match lookup_dot_path(payload, array_field) {
                    Some(Value::Array(arr)) => {
                        let mut prev: Option<f64> = None;
                        for (idx, item) in arr.iter().enumerate() {
                            let item_name = format!("{array_field}[{idx}]");
                            match extract_finite_f64(Some(item), &item_name) {
                                Ok(curr) => {
                                    if let Some(p) = prev {
                                        if curr < p {
                                            errors.push(format!(
                                                "MonotonicNonDecreasing violated: {item_name} = {curr} < previous {p}"
                                            ));
                                            break;
                                        }
                                    }
                                    prev = Some(curr);
                                }
                                Err(e) => {
                                    errors.push(format!("MonotonicNonDecreasing violated: {e}"));
                                    break;
                                }
                            }
                        }
                    }
                    Some(other) => errors.push(format!(
                        "MonotonicNonDecreasing violated: '{array_field}' expected array, got {}",
                        value_type_name(other)
                    )),
                    None => errors.push(format!(
                        "MonotonicNonDecreasing violated: '{array_field}' is missing"
                    )),
                }
            }
        }
    }
    errors
}

fn flatten_json_text(val: &Value, out: &mut String) {
    match val {
        Value::String(s) => {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(s);
        }
        Value::Array(arr) => {
            for item in arr {
                flatten_json_text(item, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push_str(k);
                flatten_json_text(v, out);
            }
        }
        _ => {}
    }
}

pub fn entity_matches_rule(
    rule: &EntityFamilyRule,
    payload_case: &EntityPayloadCase,
    glossary: &crate::models::GlossaryStore,
) -> bool {
    if payload_case.entity.eq_ignore_ascii_case(&rule.origin_entity)
        || rule
            .covered_entities
            .iter()
            .any(|e| e.eq_ignore_ascii_case(&payload_case.entity))
    {
        return true;
    }

    if let Some(target_cls) = &rule.glossary_class {
        if !target_cls.trim().is_empty() && !glossary.terms.is_empty() {
            let mut text = payload_case.entity.clone();
            flatten_json_text(&payload_case.payload, &mut text);
            let cls = classify_text(glossary, &text);
            if cls
                .canonical_classes
                .iter()
                .any(|c| c.eq_ignore_ascii_case(target_cls))
            {
                return true;
            }
        }
    }
    false
}

pub fn verify_entity_families(
    project_root: &Path,
    extra_payloads: &[EntityPayloadCase],
    family_filter: Option<&str>,
) -> FamilyVerifyReport {
    let store = load_entity_families(project_root);
    let glossary = load_glossary(project_root);
    let ws_mod_roots: Vec<std::path::PathBuf> = load_manifest(project_root)
        .ok()
        .map(|m| {
            m.workspace_modules
                .into_iter()
                .map(|wm| project_root.join(wm.path))
                .collect()
        })
        .unwrap_or_default();
    let mut families_checked = 0usize;
    let mut payloads_evaluated = 0usize;
    let mut violations = Vec::new();

    let mut test_corpus_lower: Option<String> = None;

    for rule in &store.families {
        if let Some(ff) = family_filter {
            if rule.id != ff && !rule.family_name.eq_ignore_ascii_case(ff) {
                continue;
            }
        }
        families_checked += 1;

        // 1. Evaluate sample payloads attached to the rule
        if !rule.payload_assertions.is_empty() {
            for sample in &rule.sample_payloads {
                payloads_evaluated += 1;
                for err in evaluate_payload_assertions(&rule.payload_assertions, &sample.payload) {
                    violations.push(FamilyViolation {
                        family_id: rule.id.clone(),
                        entity: sample.entity.clone(),
                        kind: "payload_invariant".to_string(),
                        detail: err,
                    });
                }
            }

            // 2. Evaluate caller-supplied extra_payloads (explicit or glossary-inherited Entity B)
            for extra in extra_payloads {
                if entity_matches_rule(rule, extra, &glossary) {
                    payloads_evaluated += 1;
                    for err in evaluate_payload_assertions(&rule.payload_assertions, &extra.payload)
                    {
                        violations.push(FamilyViolation {
                            family_id: rule.id.clone(),
                            entity: extra.entity.clone(),
                            kind: "payload_invariant".to_string(),
                            detail: err,
                        });
                    }
                }
            }
        }

        // 3. Source anti-pattern scan across sibling entities
        if let Some(pat) = &rule.forbidden_source_regex {
            if !pat.trim().is_empty() {
                match Regex::new(pat) {
                    Ok(re) => {
                        let clean_scope = rule.module_scope.trim_end_matches('*').trim_end_matches('/');
                        let scan_roots: Vec<std::path::PathBuf> = if clean_scope.is_empty() {
                            if !ws_mod_roots.is_empty() {
                                ws_mod_roots.clone()
                            } else {
                                vec![project_root.to_path_buf()]
                            }
                        } else {
                            vec![project_root.join(clean_scope)]
                        };
                        for scan_root in scan_roots {
                            if !scan_root.exists() {
                                continue;
                            }
                            for entry in WalkDir::new(&scan_root)
                                .into_iter()
                                .filter_entry(|e| {
                                    let name = e.file_name().to_string_lossy();
                                    !(e.file_type().is_dir() && is_ignored_dir(&name))
                                })
                                .flatten()
                            {
                                if !entry.file_type().is_file() {
                                    continue;
                                }
                                let p = entry.path();
                                let rel = normalize_rel_path(project_root, p);
                                if rel.starts_with(".testlab/")
                                    || rel.contains("/.testlab/")
                                    || rel == "src/scanner.rs"
                                    || rel.ends_with("/src/scanner.rs")
                                    || rel == "src/families.rs"
                                    || rel.ends_with("/src/families.rs")
                                    || rel == "src/variants.rs"
                                    || rel.ends_with("/src/variants.rs")
                                {
                                    continue;
                                }
                                let ext = p
                                    .extension()
                                    .and_then(|s| s.to_str())
                                    .unwrap_or("")
                                    .to_lowercase();
                                if !is_source_ext(&ext) || is_test_file(p) {
                                    continue;
                                }
                                if let Ok(content) = fs::read_to_string(p) {
                                    for (idx, line) in content.lines().enumerate() {
                                        let trimmed = line.trim();
                                        if trimmed.starts_with("//")
                                            || (trimmed.starts_with('#') && !trimmed.starts_with("#["))
                                        {
                                            continue;
                                        }
                                        if re.is_match(line) {
                                            violations.push(FamilyViolation {
                                                family_id: rule.id.clone(),
                                                entity: rel.clone(),
                                                kind: "forbidden_source_pattern".to_string(),
                                                detail: format!("{rel}:{} matched /{pat}/", idx + 1),
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => violations.push(FamilyViolation {
                        family_id: rule.id.clone(),
                        entity: "*".to_string(),
                        kind: "forbidden_source_pattern".to_string(),
                        detail: format!("invalid regex '{pat}': {e}"),
                    }),
                }
            }
        }

        // 4. Sibling entity test-matrix coverage check
        if rule.require_all_entities_in_tests && !rule.origin_entity.trim().is_empty() {
            let corpus = test_corpus_lower.get_or_insert_with(|| {
                let mut buf = String::new();
                let test_files = if !ws_mod_roots.is_empty() {
                    let mut all = Vec::new();
                    for mr in &ws_mod_roots {
                        if mr.exists() {
                            all.extend(discover_test_files(mr));
                        }
                    }
                    all
                } else {
                    discover_test_files(project_root)
                };
                for tf in test_files {
                    if let Ok(content) = fs::read_to_string(&tf) {
                        buf.push_str(&content.to_lowercase());
                        buf.push('\n');
                    }
                }
                buf
            });
            if corpus.contains(&rule.origin_entity.to_lowercase()) {
                for sib in &rule.covered_entities {
                    if !sib.trim().is_empty() && !corpus.contains(&sib.to_lowercase()) {
                        violations.push(FamilyViolation {
                            family_id: rule.id.clone(),
                            entity: sib.clone(),
                            kind: "missing_sibling_test_coverage".to_string(),
                            detail: format!(
                                "origin_entity '{}' is tested, but sibling '{}' is absent from discovered test files",
                                rule.origin_entity, sib
                            ),
                        });
                    }
                }
            }
        }
    }

    FamilyVerifyReport {
        status: if violations.is_empty() {
            "PASS".to_string()
        } else {
            "FAIL".to_string()
        },
        families_checked,
        payloads_evaluated,
        violations,
    }
}

pub fn seed_entity_families_from_adapter(
    project_root: &Path,
    adapter: &DomainAdapter,
    activate_anti_patterns: bool,
) -> Result<usize> {
    let mut store: EntityFamilyStore = load_entity_families(project_root);
    if store.schema_version == 0 {
        store.schema_version = 1;
    }
    let mut added = 0usize;

    for af in &adapter.entity_families {
        if store.families.iter().any(|f| f.id == af.id) {
            continue;
        }
        store.families.push(EntityFamilyRule {
            id: af.id.clone(),
            family_name: af.family_name.clone(),
            origin_entity: af.example_entities.first().cloned().unwrap_or_default(),
            covered_entities: af.example_entities.clone(),
            bug_pattern: af.shared_invariant.clone(),
            invariant_rule: af.shared_invariant.clone(),
            glossary_class: None,
            module_scope: "*".to_string(),
            forbidden_source_regex: if activate_anti_patterns {
                af.anti_pattern_regex.clone()
            } else {
                None
            },
            require_all_entities_in_tests: false,
            payload_assertions: Vec::new(),
            sample_payloads: Vec::new(),
            requirement_ids: Vec::new(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        });
        added += 1;
    }

    save_entity_families(project_root, &store)?;
    Ok(added)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{GlossaryStore, GlossaryTerm};
    use crate::storage::save_glossary;
    use serde_json::json;

    #[test]
    fn payload_assertions_fail_strictly_on_nan_inf_missing_null_and_sum_mismatch() {
        let assertions = vec![
            PayloadAssertion::NonNegative {
                field: "payout.amount".into(),
            },
            PayloadAssertion::Positive {
                field: "units".into(),
            },
            PayloadAssertion::RequiredField {
                field: "currency".into(),
            },
            PayloadAssertion::SumEquals {
                items_field: "lines".into(),
                item_key: "sub".into(),
                total_field: "total".into(),
                tolerance: 1e-6,
            },
            PayloadAssertion::MonotonicNonDecreasing {
                array_field: "timestamps".into(),
            },
        ];

        // Valid payload
        let good = json!({
            "payout": { "amount": 0.0 },
            "units": 2,
            "currency": "VND",
            "lines": [{ "sub": 10.5 }, { "sub": 4.5 }],
            "total": 15.0,
            "timestamps": [100, 100, 200]
        });
        assert!(evaluate_payload_assertions(&assertions, &good).is_empty());

        // NaN sentinel + null + missing + negative + non-monotonic
        let bad = json!({
            "payout": { "amount": "NaN" },
            "units": 0,
            "currency": "   ",
            "lines": [{ "sub": 10.0 }, { "sub": "Infinity" }],
            "total": 10.0,
            "timestamps": [100, 90]
        });
        let errs = evaluate_payload_assertions(&assertions, &bad);
        assert_eq!(errs.len(), 5, "expected 5 failures, got: {errs:?}");

        let bad_total = json!({
            "payout": { "amount": 1.0 },
            "units": 1,
            "currency": "USD",
            "lines": [{ "sub": 10.0 }],
            "total": "NaN",
            "timestamps": [1, 2]
        });
        let errs_total = evaluate_payload_assertions(&assertions, &bad_total);
        assert_eq!(errs_total.len(), 1);
        assert!(errs_total[0].contains("SumEquals violated") && errs_total[0].contains("total"));
    }

    #[test]
    fn implicit_entity_b_inherits_assertions_via_glossary_and_source_scan_works() {
        let dir = std::env::temp_dir().join(format!("testlab_families_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join("tests")).unwrap();

        // Register glossary term mapping Vietnamese/English payout terms -> settlement_payout
        save_glossary(
            &dir,
            &GlossaryStore {
                schema_version: 1,
                terms: vec![GlossaryTerm {
                    term: "phiếu hoàn tiền".into(),
                    canonical_class: "settlement_payout".into(),
                    aliases: vec!["refund slip".into(), "refundslipb".into()],
                    definition: "Refund payout document".into(),
                    ..Default::default()
                }],
            },
        )
        .unwrap();

        // Register EntityFamilyRule on OrderInvoice (does NOT list RefundSlipB in covered_entities)
        save_entity_families(
            &dir,
            &EntityFamilyStore {
                schema_version: 1,
                families: vec![EntityFamilyRule {
                    id: "fam_payout".into(),
                    family_name: "SettlementPayouts".into(),
                    origin_entity: "OrderInvoice".into(),
                    covered_entities: vec!["CreditNote".into()],
                    bug_pattern: "negative payout".into(),
                    invariant_rule: "payout.amount >= 0".into(),
                    glossary_class: Some("settlement_payout".into()),
                    module_scope: "src/".into(),
                    forbidden_source_regex: Some(r"allow_negative_payout".into()),
                    require_all_entities_in_tests: true,
                    payload_assertions: vec![PayloadAssertion::NonNegative {
                        field: "payout.amount".into(),
                    }],
                    sample_payloads: vec![],
                    requirement_ids: vec![],
                    ..Default::default()
                }],
            },
        )
        .unwrap();

        // Create a source file containing forbidden regex, plus test covering OrderInvoice but missing CreditNote
        fs::write(
            dir.join("src/refund.rs"),
            "pub fn run() { let allow_negative_payout = true; }\n",
        )
        .unwrap();
        fs::write(
            dir.join("tests/invoice_test.rs"),
            "#[test]\nfn test_order_invoice() { assert_eq!(1, 1); /* OrderInvoice */ }\n",
        )
        .unwrap();

        // Implicit Entity B ("RefundSlipB") triggers payload_invariant via glossary_class
        let report = verify_entity_families(
            &dir,
            &[EntityPayloadCase {
                entity: "RefundSlipB".into(),
                payload: json!({ "doc_type": "phiếu hoàn tiền", "payout": { "amount": -50 } }),
            }],
            None,
        );
        assert_eq!(report.status, "FAIL");
        assert!(report
            .violations
            .iter()
            .any(|v| v.kind == "payload_invariant" && v.entity == "RefundSlipB"));
        assert!(report
            .violations
            .iter()
            .any(|v| v.kind == "forbidden_source_pattern" && v.entity == "src/refund.rs"));
        assert!(report
            .violations
            .iter()
            .any(|v| v.kind == "missing_sibling_test_coverage" && v.entity == "CreditNote"));

        let _ = fs::remove_dir_all(&dir);
    }
}
