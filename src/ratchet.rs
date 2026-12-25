use crate::models::{CaseStatus, Facet, RatchetFloor, Registry, ScanReport};

#[derive(Debug, Clone)]
pub struct SupersedeDecision {
    pub approved: bool,
    pub reasons: Vec<String>,
}

pub fn level_for_loc(loc: usize) -> u8 {
    if loc < 500 {
        1
    } else if loc < 3_000 {
        2
    } else if loc < 15_000 {
        3
    } else {
        4
    }
}

pub fn floor_for_level(level: u8) -> RatchetFloor {
    match level {
        1 => RatchetFloor {
            level: 1,
            min_facets: 2,
            min_variants_per_case: 3,
            min_locked_cases: 0,
            min_assertions_total: 0,
            min_variants_executed: 1_000,
            peak_passed: 0,
        },
        2 => RatchetFloor {
            level: 2,
            min_facets: 3,
            min_variants_per_case: 5,
            min_locked_cases: 0,
            min_assertions_total: 0,
            min_variants_executed: 10_000,
            peak_passed: 0,
        },
        3 => RatchetFloor {
            level: 3,
            min_facets: 4,
            min_variants_per_case: 8,
            min_locked_cases: 0,
            min_assertions_total: 0,
            min_variants_executed: 100_000,
            peak_passed: 0,
        },
        _ => RatchetFloor {
            level: 4,
            min_facets: 5,
            min_variants_per_case: 12,
            min_locked_cases: 0,
            min_assertions_total: 0,
            min_variants_executed: 1_000_000,
            peak_passed: 0,
        },
    }
}

/// Ratchet strictly moves UP — never lowers any threshold.
pub fn escalate_ratchet(current: &RatchetFloor, loc: usize, passed: usize, assertions_total: usize, variants_executed: u64, locked_cases: usize) -> RatchetFloor {
    let target_lvl = level_for_loc(loc).max(current.level);
    let target = floor_for_level(target_lvl);
    RatchetFloor {
        level: target_lvl,
        min_facets: current.min_facets.max(target.min_facets),
        min_variants_per_case: current.min_variants_per_case.max(target.min_variants_per_case),
        min_locked_cases: current.min_locked_cases.max(locked_cases),
        min_assertions_total: current.min_assertions_total.max(assertions_total),
        min_variants_executed: current.min_variants_executed.max(variants_executed),
        peak_passed: current.peak_passed.max(passed),
    }
}

pub fn validate_new_case(
    floor: &RatchetFloor,
    declared_facets: &[Facet],
    scan: &ScanReport,
    brownfield_baseline: bool,
) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    if !scan.violations.is_empty() {
        errors.push(format!(
            "ANTI_CHEAT: {} violation(s) detected (first: {} at line {})",
            scan.violations.len(),
            scan.violations[0].rule,
            scan.violations[0].line
        ));
    }
    if scan.assertions == 0 {
        errors.push("SHALLOW_TEST: test file has 0 real assertions".to_string());
    }
    if !brownfield_baseline {
        if scan.variants < floor.min_variants_per_case {
            errors.push(format!(
                "SHALLOW_TEST: found {} variant(s), Level {} requires >= {}",
                scan.variants, floor.level, floor.min_variants_per_case
            ));
        }
        let mut combined_facets: Vec<Facet> = declared_facets.to_vec();
        for f in &scan.facets_detected {
            if !combined_facets.contains(f) {
                combined_facets.push(*f);
            }
        }
        if combined_facets.len() < floor.min_facets {
            errors.push(format!(
                "SHALLOW_TEST: covers {} facet(s), Level {} requires >= {} (facets: happy, boundary, negative, state_order, domain_hazard, invariant)",
                combined_facets.len(),
                floor.level,
                floor.min_facets
            ));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Autonomous Supersede Gate (4 strict technical conditions):
/// 1. Reason >= 20 chars
/// 2. Replacement scan passes Anti-Cheat + Multi-Facet + variant checks
/// 3. Replacement passed real test execution (`replacement_passed == true`)
/// 4. Total locked cases & assertions after supersede >= previous floor
pub fn validate_supersede(
    floor: &RatchetFloor,
    registry: &Registry,
    old_case_id: &str,
    reason: &str,
    replacement_scan: &ScanReport,
    replacement_facets: &[Facet],
    replacement_passed: bool,
) -> SupersedeDecision {
    let mut reasons = Vec::new();
    let Some(old_case) = registry
        .cases
        .iter()
        .find(|c| c.id == old_case_id && c.status == CaseStatus::Locked)
    else {
        return SupersedeDecision {
            approved: false,
            reasons: vec![format!("OLD_CASE_NOT_FOUND_OR_NOT_LOCKED: {old_case_id}")],
        };
    };

    if reason.trim().len() < 20 {
        reasons.push("REASON_TOO_SHORT: reason must be >= 20 characters explaining why the contract changed".to_string());
    }

    if let Err(errs) = validate_new_case(floor, replacement_facets, replacement_scan, false) {
        for e in errs {
            reasons.push(format!("REPLACEMENT_INVALID: {e}"));
        }
    }

    if !replacement_passed {
        reasons.push("REPLACEMENT_NOT_PASSING: replacement test must PASS real execution before superseding".to_string());
    }

    if replacement_scan.assertions < old_case.assertion_count {
        reasons.push(format!(
            "ASSERTION_RATCHET_REGRESSION: replacement has {} assertion(s), old case had {}",
            replacement_scan.assertions, old_case.assertion_count
        ));
    }

    if replacement_scan.variants < old_case.variant_count {
        reasons.push(format!(
            "VARIANT_RATCHET_REGRESSION: replacement has {} variant(s), old case had {}",
            replacement_scan.variants, old_case.variant_count
        ));
    }

    SupersedeDecision {
        approved: reasons.is_empty(),
        reasons,
    }
}

pub fn check_run_ratchet(floor: &RatchetFloor, passed: usize, failed: usize, skipped: usize) -> Result<(), String> {
    if failed > 0 {
        return Err(format!("FAIL: {failed} test(s) failed"));
    }
    if skipped > 0 {
        return Err(format!("RATCHET_VIOLATION: {skipped} skipped test(s) detected"));
    }
    if passed < floor.peak_passed {
        return Err(format!(
            "RATCHET_VIOLATION: passed={passed} dropped below peak_passed={}",
            floor.peak_passed
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AntiCheatViolation, TestCaseRecord, TestKind};
    use chrono::Utc;

    fn sample_scan(assertions: usize, variants: usize, facets: Vec<Facet>, violations: Vec<AntiCheatViolation>) -> ScanReport {
        ScanReport {
            file: "tests/sample.rs".into(),
            assertions,
            variants,
            facets_detected: facets,
            violations,
            sha256: "abc".into(),
        }
    }

    #[test]
    fn ratchet_never_decreases_even_if_loc_shrinks() {
        let base = floor_for_level(3);
        let next = escalate_ratchet(&base, 200, 50, 200, 500_000, 10);
        assert_eq!(next.level, 3);
        assert_eq!(next.min_facets, 4);
        assert_eq!(next.min_variants_per_case, 8);
        assert_eq!(next.min_variants_executed, 500_000);
        assert_eq!(next.peak_passed, 50);

        let reduced = escalate_ratchet(&next, 100, 20, 100, 1_000, 5);
        assert_eq!(reduced.peak_passed, 50);
        assert_eq!(reduced.min_assertions_total, 200);
        assert_eq!(reduced.min_variants_executed, 500_000);
        assert_eq!(reduced.min_locked_cases, 10);
    }

    #[test]
    fn shallow_test_rejected_and_multi_facet_accepted() {
        let floor = floor_for_level(2);
        let shallow = sample_scan(1, 1, vec![Facet::Happy], vec![]);
        assert!(validate_new_case(&floor, &[], &shallow, false).is_err());

        let strong = sample_scan(
            5,
            6,
            vec![Facet::Happy, Facet::Boundary, Facet::Negative],
            vec![],
        );
        assert!(validate_new_case(&floor, &[], &strong, false).is_ok());

        // Brownfield baseline accepts legacy tests with >=1 assertion & 0 cheat violations.
        assert!(validate_new_case(&floor, &[], &shallow, true).is_ok());
    }

    #[test]
    fn supersede_blocks_weak_and_approves_strong_replacement() {
        let floor = floor_for_level(1);
        let reg = Registry {
            schema_version: 1,
            cases: vec![TestCaseRecord {
                id: "case_old".into(),
                file: "tests/old.rs".into(),
                module_scope: "src/".into(),
                kind: TestKind::Contract,
                status: CaseStatus::Locked,
                sha256: "oldhash".into(),
                facets: vec![Facet::Happy, Facet::Boundary],
                variant_count: 4,
                assertion_count: 4,
                summary: "old contract".into(),
                registered_at: Utc::now(),
                locked_at: Some(Utc::now()),
                superseded_by: None,
                supersede_reason: None,
                ..Default::default()
            }],
            invariants: vec![],
        };

        let weak_rep = sample_scan(2, 2, vec![Facet::Happy], vec![]);
        let bad = validate_supersede(&floor, &reg, "case_old", "short", &weak_rep, &[], false);
        assert!(!bad.approved);
        assert!(bad.reasons.len() >= 4);

        let strong_rep = sample_scan(5, 6, vec![Facet::Happy, Facet::Boundary, Facet::Negative], vec![]);
        let ok = validate_supersede(
            &floor,
            &reg,
            "case_old",
            "Switched API response envelope from array to paginated object per spec v2",
            &strong_rep,
            &[],
            true,
        );
        assert!(ok.approved, "unexpected rejection: {:?}", ok.reasons);
    }
}
