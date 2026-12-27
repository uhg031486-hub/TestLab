use crate::models::{CorpusEntry, StressSummary};
use crate::ratchet::{escalate_ratchet, floor_for_level, level_for_loc, validate_new_case};
use crate::scanner::{count_assertions, count_variants, detect_facets, scan_content_anti_cheat};
use crate::storage::{append_audit, load_corpus_entries, load_manifest, save_corpus_entry};
use crate::variants::{
    evaluate_builtin_oracle_item, generate_variant_item, GeneratedCorpusItem, VariantContext,
};
use chrono::Utc;
use rayon::prelude::*;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

/// Fast deterministic SplitMix64 PRNG (zero external deps, fully reproducible per seed).
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }

    #[inline]
    pub fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() % bound as u64) as usize
    }
}

/// Auto-shrink an integer input to the smallest failing value.
pub fn shrink_i64<F>(mut failing: i64, predicate_fails: F) -> i64
where
    F: Fn(i64) -> bool,
{
    let mut step = failing.abs().max(1);
    while step > 0 {
        let candidate = if failing > 0 {
            failing - step
        } else if failing < 0 {
            failing + step
        } else {
            break;
        };
        if predicate_fails(candidate) {
            failing = candidate;
        } else {
            step /= 2;
        }
    }
    // Check 0 and +/-1 explicitly
    for c in [0_i64, 1, -1] {
        if c.abs() < failing.abs() && predicate_fails(c) {
            failing = c;
        }
    }
    failing
}

/// Built-in high-speed parallel property/invariant stress kernel.
/// Validates TestLab's own core invariants across 100k - 10M+ deterministic variants using `rayon`.
pub fn run_builtin_stress(
    project_root: &Path,
    target: &str,
    variants: u64,
    seed: u64,
) -> StressSummary {
    let start = Instant::now();
    let corpus = load_corpus_entries(project_root, Some(target));
    let corpus_replayed = corpus.len();

    let failed = AtomicBool::new(false);
    let executed = AtomicU64::new(0);
    let first_fail: Mutex<Option<(u64, serde_json::Value, String)>> = Mutex::new(None);

    let variant_ctx = if target == "horizontal_variants" {
        let domain = load_manifest(project_root).ok().map(|m| m.domain);
        Some(VariantContext::load(project_root, domain.as_deref()))
    } else {
        None
    };

    // Phase 1: Replay frozen corpus reproducers first.
    for entry in &corpus {
        let replay_err = if target == "horizontal_variants" {
            if let (Some(ctx), Ok(item)) = (
                variant_ctx.as_ref(),
                serde_json::from_value::<GeneratedCorpusItem>(entry.minimal_input.clone()),
            ) {
                evaluate_builtin_oracle_item(&item, &ctx.glossary, &ctx.families)
            } else {
                verify_builtin_input(target, entry.seed, &entry.minimal_input)
            }
        } else {
            verify_builtin_input(target, entry.seed, &entry.minimal_input)
        };
        if let Some(reason) = replay_err {
            failed.store(true, Ordering::Relaxed);
            *first_fail.lock().unwrap() = Some((entry.seed, entry.minimal_input.clone(), reason));
            break;
        }
    }

    // Phase 2: Parallel chunked exploration with rayon.
    if !failed.load(Ordering::Relaxed) {
        let num_threads = rayon::current_num_threads().max(1) as u64;
        let chunks = (num_threads * 16).min(variants.max(1));
        let per_chunk = (variants + chunks - 1) / chunks;

        (0..chunks).into_par_iter().for_each(|chunk_idx| {
            if failed.load(Ordering::Relaxed) {
                return;
            }
            let chunk_start = chunk_idx * per_chunk;
            let chunk_end = (chunk_start + per_chunk).min(variants);
            let mut rng = SplitMix64::new(seed ^ chunk_idx.wrapping_mul(0xd6e8feb86659fd93));
            let mut local_count = 0u64;

            for idx in chunk_start..chunk_end {
                if local_count & 0x3ff == 0 && failed.load(Ordering::Relaxed) {
                    break;
                }
                local_count += 1;
                if let Some(ctx) = variant_ctx.as_ref() {
                    let item = generate_variant_item(idx, &mut rng, ctx);
                    if let Some(reason) =
                        evaluate_builtin_oracle_item(&item, &ctx.glossary, &ctx.families)
                    {
                        if !failed.swap(true, Ordering::Relaxed) {
                            let rep = serde_json::to_value(&item).unwrap_or(item.input);
                            *first_fail.lock().unwrap() = Some((seed ^ idx, rep, reason));
                        }
                        break;
                    }
                } else {
                    let r = rng.next_u64();
                    if let Some((input, reason)) = check_builtin_variant(target, idx, r, &mut rng) {
                        if !failed.swap(true, Ordering::Relaxed) {
                            *first_fail.lock().unwrap() = Some((seed ^ idx, input, reason));
                        }
                        break;
                    }
                }
            }
            executed.fetch_add(local_count, Ordering::Relaxed);
        });
    }

    let variants_executed = executed.load(Ordering::Relaxed) + corpus_replayed as u64;
    let duration_ms = start.elapsed().as_millis() as u64;
    let variants_per_sec = if duration_ms > 0 {
        variants_executed.saturating_mul(1000) / duration_ms
    } else {
        variants_executed.saturating_mul(1000)
    };

    let fail_info = first_fail.into_inner().unwrap();
    let mut frozen_new_corpus = 0usize;
    let (status, failures_found, minimal_reproducer, failure_reason) = match fail_info {
        Some((fail_seed, min_input, reason)) => {
            let entry = CorpusEntry {
                id: format!("{}_{}", target, fail_seed),
                target: target.to_string(),
                seed: fail_seed,
                minimal_input: min_input.clone(),
                failure_reason: reason.clone(),
                frozen_at: Utc::now(),
            };
            if save_corpus_entry(project_root, &entry).is_ok() {
                frozen_new_corpus = 1;
            }
            let _ = append_audit(
                project_root,
                "STRESS_FAIL_FROZEN",
                None,
                &format!("target={target} seed={fail_seed} reason={reason}"),
                "stress-engine",
            );
            ("FAIL".to_string(), 1, Some(min_input), Some(reason))
        }
        None => ("PASS".to_string(), 0, None, None),
    };

    let mut optimization_hints = Vec::new();
    if crate::storage::lab_exists(project_root) {
        let mut st = crate::storage::load_state(project_root);
        st.last_stress_at = Some(Utc::now());
        st.last_stress_passed = Some(failures_found == 0);
        if failures_found == 0 {
            let prev_peak = st
                .peak_variants_per_sec_by_target
                .get(target)
                .copied()
                .unwrap_or(0);
            if prev_peak > 0 && variants_per_sec < (prev_peak * 70) / 100 {
                optimization_hints.push(format!(
                    "THROUGHPUT_DROP ({target}): {} variants/s vs peak {} variants/s (>30% drop) — check allocations/locking in hot path",
                    variants_per_sec, prev_peak
                ));
            }
            if variants_per_sec > prev_peak {
                st.peak_variants_per_sec_by_target
                    .insert(target.to_string(), variants_per_sec);
            }
            if variants_per_sec > st.peak_variants_per_sec {
                st.peak_variants_per_sec = variants_per_sec;
            }
        }
        // Note: never clears dirty_code_edits or overwrites last_run_passed
        let _ = crate::storage::save_state(project_root, &st);
    }

    StressSummary {
        status,
        target: target.to_string(),
        seed,
        variants_executed,
        corpus_replayed,
        failures_found,
        frozen_new_corpus,
        duration_ms,
        variants_per_sec,
        minimal_reproducer,
        failure_reason,
        optimization_hints,
    }
}

fn verify_builtin_input(target: &str, seed: u64, input: &serde_json::Value) -> Option<String> {
    if target == "ratchet_monotonic" {
        let loc1 = input.get("loc1").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        let loc2 = input.get("loc2").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        let f1 = floor_for_level(level_for_loc(loc1));
        let f2 = escalate_ratchet(&f1, loc2, 0, 0, 0, 0);
        if f2.level < f1.level || f2.min_facets < f1.min_facets {
            return Some(format!("ratchet regressed: {:?} -> {:?}", f1, f2));
        }
    } else if target == "prng_determinism" {
        let mut a = SplitMix64::new(seed);
        let mut b = SplitMix64::new(seed);
        if a.next_u64() != b.next_u64() {
            return Some("PRNG non-deterministic".into());
        }
    }
    None
}

#[inline]
fn check_builtin_variant(
    target: &str,
    idx: u64,
    r: u64,
    rng: &mut SplitMix64,
) -> Option<(serde_json::Value, String)> {
    match target {
        "ratchet_monotonic" | "core_invariants" => {
            // Property 1: Ratchet strict monotonicity over arbitrary LOC, passed, assertions, variants.
            let loc1 = (r % 50_000) as usize;
            let loc2 = (rng.next_u64() % 50_000) as usize;
            let passed1 = (r >> 16) as usize % 5_000;
            let passed2 = (rng.next_u64() >> 16) as usize % 5_000;
            let v1 = (r & 0xfffff) * 10;
            let v2 = rng.next_u64() % 2_000_000;

            let f0 = floor_for_level(level_for_loc(loc1));
            let f1 = escalate_ratchet(&f0, loc1, passed1, passed1 * 2, v1, passed1 / 2);
            let f2 = escalate_ratchet(&f1, loc2, passed2, passed2 * 2, v2, passed2 / 2);

            if f2.level < f1.level
                || f2.min_facets < f1.min_facets
                || f2.min_variants_per_case < f1.min_variants_per_case
                || f2.min_locked_cases < f1.min_locked_cases
                || f2.min_assertions_total < f1.min_assertions_total
                || f2.min_variants_executed < f1.min_variants_executed
                || f2.peak_passed < f1.peak_passed
            {
                return Some((
                    serde_json::json!({"loc1": loc1, "loc2": loc2, "passed1": passed1, "passed2": passed2, "v1": v1, "v2": v2}),
                    "ratchet monotonicity violated".into(),
                ));
            }

            // Property 2: PRNG determinism check every 64th variant.
            if idx & 63 == 0 {
                let mut a = SplitMix64::new(r);
                let mut b = SplitMix64::new(r);
                if a.next_u64() != b.next_u64() || a.next_u64() != b.next_u64() {
                    return Some((serde_json::json!({"seed": r}), "SplitMix64 non-deterministic".into()));
                }
            }

            // Property 3: Scanner + validate_new_case consistency every 1024th variant (regex is heavier).
            if idx & 1023 == 0 {
                let (label, sample) = match r % 4 {
                    0 => ("tests/fuzz.test.ts", "it.skip('x', () => {});"),
                    1 => ("tests/test_fuzz.py", "@pytest.mark.skip\ndef test_a(): pass"),
                    2 => ("tests/fuzz.rs", "fn test_ok() { assert_eq!(1, 1); }"),
                    _ => ("tests/fuzz.rs", "fn test_boundary_invalid_invariant() { assert_eq!(0, 0); assert!(true == !false); assert!(x.is_err()); }"),
                };
                let violations = scan_content_anti_cheat(label, sample);
                let assertions = count_assertions(sample);
                let variants = count_variants(sample, assertions);
                let facets = detect_facets(sample);
                if r % 4 == 0 && !violations.iter().any(|v| v.rule == "skip_js") {
                    return Some((serde_json::json!({"sample": sample}), "missed skip_js".into()));
                }
                if r % 4 == 1 && !violations.iter().any(|v| v.rule == "skip_python") {
                    return Some((serde_json::json!({"sample": sample}), "missed skip_python".into()));
                }
                let scan = crate::models::ScanReport {
                    file: "tests/fuzz.rs".into(),
                    assertions,
                    variants,
                    facets_detected: facets,
                    violations,
                    sha256: "fuzz".into(),
                };
                if (r % 4 <= 1) && validate_new_case(&f0, &[], &scan, false).is_ok() {
                    return Some((serde_json::json!({"sample": sample}), "accepted cheating test".into()));
                }
            }
            None
        }
        "prng_determinism" => {
            let mut a = SplitMix64::new(r);
            let mut b = SplitMix64::new(r);
            if a.next_u64() != b.next_u64() {
                Some((serde_json::json!({"seed": r}), "SplitMix64 mismatch".into()))
            } else {
                None
            }
        }
        _ => check_builtin_variant("core_invariants", idx, r, rng),
    }
}

/// Run an external project stress command with TESTLAB_* env vars injected.
pub fn run_external_stress(
    project_root: &Path,
    cmd: &str,
    target: &str,
    variants: u64,
    seed: u64,
) -> anyhow::Result<StressSummary> {
    let start = Instant::now();
    let corpus_dir = crate::storage::lab_root(project_root).join(crate::models::CORPUS_DIR);
    let corpus_replayed = load_corpus_entries(project_root, Some(target)).len();

    let output = run_shell(project_root, cmd, &[
        ("TESTLAB_VARIANTS", variants.to_string()),
        ("TESTLAB_SEED", seed.to_string()),
        ("TESTLAB_TARGET", target.to_string()),
        ("TESTLAB_CORPUS_DIR", corpus_dir.to_string_lossy().to_string()),
    ])?;

    let duration_ms = start.elapsed().as_millis() as u64;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let _ = crate::storage::write_last_run_log(project_root, &combined);

    let mut reported_variants = variants;
    let mut reproducer: Option<serde_json::Value> = None;
    for line in combined.lines() {
        if let Some(rest) = line.strip_prefix("TESTLAB_METRICS:") {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(rest.trim()) {
                if let Some(n) = v.get("variants_executed").and_then(|x| x.as_u64()) {
                    reported_variants = n;
                }
                if let Some(rep) = v.get("minimal_reproducer") {
                    reproducer = Some(rep.clone());
                }
            }
        }
    }

    let ok = output.status.success();
    let variants_per_sec = if duration_ms > 0 {
        reported_variants.saturating_mul(1000) / duration_ms
    } else {
        reported_variants.saturating_mul(1000)
    };

    if crate::storage::lab_exists(project_root) {
        let mut st = crate::storage::load_state(project_root);
        st.last_stress_at = Some(Utc::now());
        st.last_stress_passed = Some(ok);
        let _ = crate::storage::save_state(project_root, &st);
    }

    Ok(StressSummary {
        status: if ok { "PASS".into() } else { "FAIL".into() },
        target: target.to_string(),
        seed,
        variants_executed: reported_variants,
        corpus_replayed,
        failures_found: if ok { 0 } else { 1 },
        frozen_new_corpus: 0,
        duration_ms,
        variants_per_sec,
        minimal_reproducer: reproducer,
        failure_reason: if ok {
            None
        } else {
            Some(combined.lines().take(12).collect::<Vec<_>>().join("\n"))
        },
        optimization_hints: vec![],
    })
}

pub fn run_shell(
    cwd: &Path,
    cmd: &str,
    extra_env: &[(&str, String)],
) -> anyhow::Result<std::process::Output> {
    let mut c = if cfg!(windows) {
        let mut p = Command::new("cmd");
        p.arg("/C").arg(cmd);
        p
    } else {
        let mut p = Command::new("sh");
        p.arg("-c").arg(cmd);
        p
    };
    c.current_dir(cwd);
    for (k, v) in extra_env {
        c.env(k, v);
    }
    Ok(c.output()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shrink_finds_minimal_failing_value() {
        let min = shrink_i64(987_654, |x| x >= 100);
        assert_eq!(min, 100);

        let min_neg = shrink_i64(-5000, |x| x <= -12);
        assert_eq!(min_neg, -12);
    }

    #[test]
    fn builtin_stress_runs_100k_variants_fast_and_deterministically() {
        let dir = std::env::temp_dir().join(format!("testlab_stress_unit_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let res = run_builtin_stress(&dir, "core_invariants", 100_000, 123456);
        assert_eq!(res.status, "PASS", "unexpected fail: {:?}", res.failure_reason);
        assert_eq!(res.variants_executed, 100_000);
        assert_eq!(res.failures_found, 0);

        let h_res = run_builtin_stress(&dir, "horizontal_variants", 2_000, 123456);
        assert_eq!(h_res.status, "PASS", "horizontal fail: {:?}", h_res.failure_reason);
        assert_eq!(h_res.variants_executed, 2_000);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
