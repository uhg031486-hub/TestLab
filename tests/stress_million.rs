use std::fs;
use testlab::stress::{run_builtin_stress, shrink_i64, SplitMix64};

#[test]
fn stress_one_million_variants_parallel_invariant_verification() {
    let dir = std::env::temp_dir().join(format!("testlab_1m_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let res = run_builtin_stress(&dir, "core_invariants", 1_000_000, 0xCAFE_BABE_DEAD_BEEF);
    eprintln!(
        "1M Stress Result: status={} variants={} duration_ms={} throughput={}/sec",
        res.status, res.variants_executed, res.duration_ms, res.variants_per_sec
    );
    assert_eq!(res.status, "PASS", "failure: {:?}", res.failure_reason);
    assert_eq!(res.variants_executed, 1_000_000);
    assert_eq!(res.failures_found, 0);

    // Determinism & shrinking edge checks
    let mut r1 = SplitMix64::new(999);
    let mut r2 = SplitMix64::new(999);
    for _ in 0..10_000 {
        assert_eq!(r1.next_u64(), r2.next_u64());
    }
    assert_eq!(shrink_i64(1_000_000, |x| x >= 777), 777);
    assert_eq!(shrink_i64(-1_000_000, |x| x <= -42), -42);

    let _ = fs::remove_dir_all(&dir);
}
