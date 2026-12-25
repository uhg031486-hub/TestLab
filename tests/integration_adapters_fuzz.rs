use serde_json::json;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use testlab::adapters::{list_adapters, load_adapter};
use testlab::families::seed_entity_families_from_adapter;
use testlab::glossary::seed_glossary_from_adapter;
use testlab::mcp::init_lab;
use testlab::models::{
    EnforcementMode, EntityFamilyRule, EntityFamilyStore, GlossaryStore, GlossaryTerm,
    PayloadAssertion,
};
use testlab::storage::{
    load_corpus_entries, open_corpus_writer, save_entity_families, save_glossary,
};
use testlab::variants::{
    fuzz_corpus_stream, generate_corpus_jsonl, inspect_corpus_jsonl, CorpusConfig,
    GeneratedCorpusItem, VariantAxis,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempLab(PathBuf);

impl TempLab {
    fn new(label: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "testlab_v12_fuzz_{}_{}_{}",
            label,
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempLab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn all_26_adapters_load_and_seed_cleanly() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let names = list_adapters(Some(manifest_dir));
    assert_eq!(names.len(), 26, "expected 26 adapters, found: {names:?}");

    for domain in &names {
        let adapter = load_adapter(Some(manifest_dir), domain)
            .unwrap_or_else(|| panic!("failed to load adapter {domain}"));
        assert_eq!(adapter.id, *domain);

        let lab = TempLab::new(domain);
        let init_v = init_lab(lab.path(), Some(domain), false, EnforcementMode::Enforce)
            .unwrap_or_else(|e| panic!("init_lab failed for {domain}: {e}"));
        assert_eq!(init_v["domain"], *domain);

        let g_res = seed_glossary_from_adapter(lab.path(), &adapter)
            .unwrap_or_else(|e| panic!("glossary seed failed for {domain}: {e}"));
        assert!(g_res.total >= 5, "{domain} seeded {} terms", g_res.total);

        let f_added = seed_entity_families_from_adapter(lab.path(), &adapter, false)
            .unwrap_or_else(|e| panic!("family seed failed for {domain}: {e}"));
        assert!(f_added >= 2, "{domain} seeded {f_added} families");
    }
}

#[test]
fn six_axis_streaming_50k_and_250k_benchmark_within_bounds() {
    let lab = TempLab::new("stream_bench");
    init_lab(lab.path(), Some("fintech-accounting"), false, EnforcementMode::Enforce).unwrap();

    // 50,004 items across all 6 orthogonal axes
    let cfg_50k = CorpusConfig {
        count: 50_004,
        seed: 20261225,
        max_memory_mb: 64,
        timeout_ms: 15_000,
        max_file_bytes: 128 * 1024 * 1024,
    };
    let gen_50k = generate_corpus_jsonl(lab.path(), Some("fintech-accounting"), "bench_50k", &cfg_50k)
        .unwrap();
    assert_eq!(gen_50k.status, "GENERATED");
    assert_eq!(gen_50k.generated_count, 50_004);
    assert_eq!(gen_50k.axes_counts.len(), 6, "axes: {:?}", gen_50k.axes_counts);
    for axis in VariantAxis::all() {
        assert_eq!(
            gen_50k.axes_counts.get(axis.as_str()).copied().unwrap_or(0),
            8_334,
            "uneven axis count for {}",
            axis.as_str()
        );
    }

    let insp = inspect_corpus_jsonl(lab.path(), &gen_50k.file).unwrap();
    assert_eq!(insp.total_rows, 50_004);
    assert_eq!(insp.axes_counts.len(), 6);

    let fuzz_50k = fuzz_corpus_stream(lab.path(), &gen_50k.file, "bench_50k", &cfg_50k, None).unwrap();
    assert_eq!(
        fuzz_50k.status, "PASS",
        "50k builtin fuzz failed: {:?}",
        fuzz_50k.failure_reason
    );
    assert_eq!(fuzz_50k.variants_executed, 50_004);

    // 250,000-record bounded streaming benchmark (max_memory_mb=64, timeout_ms=15_000)
    let cfg_250k = CorpusConfig {
        count: 250_000,
        seed: 999_001,
        max_memory_mb: 64,
        timeout_ms: 15_000,
        max_file_bytes: 128 * 1024 * 1024,
    };
    let gen_250k = generate_corpus_jsonl(lab.path(), Some("fintech-accounting"), "bench_250k", &cfg_250k)
        .unwrap();
    assert_eq!(gen_250k.status, "GENERATED");
    assert_eq!(gen_250k.generated_count, 250_000);
    assert!(
        gen_250k.duration_ms < 15_000,
        "250k generation took {}ms (>15000ms)",
        gen_250k.duration_ms
    );

    let fuzz_250k =
        fuzz_corpus_stream(lab.path(), &gen_250k.file, "bench_250k", &cfg_250k, None).unwrap();
    assert_eq!(
        fuzz_250k.status, "PASS",
        "250k fuzz failed: {:?}",
        fuzz_250k.failure_reason
    );
    assert_eq!(fuzz_250k.variants_executed, 250_000);
    assert!(
        fuzz_250k.duration_ms < 15_000,
        "250k fuzz took {}ms (>15000ms)",
        fuzz_250k.duration_ms
    );
}

#[test]
fn external_command_batch_check_and_injected_failures_freeze_reproducers() {
    let lab = TempLab::new("ext_and_freeze");
    init_lab(lab.path(), Some("generic-cli"), false, EnforcementMode::Enforce).unwrap();

    save_glossary(
        lab.path(),
        &GlossaryStore {
            schema_version: 1,
            terms: vec![GlossaryTerm {
                term: "phiếu thu".into(),
                canonical_class: "receipt_doc".into(),
                aliases: vec!["receipt".into()],
                definition: "Cash receipt".into(),
                negative_examples: vec!["phiếu thu nháp".into()],
                ..Default::default()
            }],
        },
    )
    .unwrap();

    save_entity_families(
        lab.path(),
        &EntityFamilyStore {
            schema_version: 1,
            families: vec![EntityFamilyRule {
                id: "fam_receipt".into(),
                family_name: "Receipts".into(),
                origin_entity: "CashReceipt".into(),
                covered_entities: vec!["RefundReceipt".into()],
                bug_pattern: "negative or NaN".into(),
                invariant_rule: "amount >= 0".into(),
                payload_assertions: vec![PayloadAssertion::NonNegative {
                    field: "amount".into(),
                }],
                ..Default::default()
            }],
        },
    )
    .unwrap();

    let cfg = CorpusConfig {
        count: 60,
        seed: 777,
        max_memory_mb: 64,
        timeout_ms: 15_000,
        max_file_bytes: 128 * 1024 * 1024,
    };
    let clean = generate_corpus_jsonl(lab.path(), None, "ext_clean", &cfg).unwrap();

    // External command PASS
    let ext_pass_cmd = "echo batch_ok";
    let ext_pass = fuzz_corpus_stream(
        lab.path(),
        &clean.file,
        "ext_pass_target",
        &cfg,
        Some(ext_pass_cmd),
    )
    .unwrap();
    assert_eq!(ext_pass.status, "PASS");
    assert_eq!(ext_pass.variants_executed, 60);

    // External command FAIL freezes reproducer
    let ext_fail_cmd = if cfg!(windows) {
        let script = lab.path().join("fail_batch.cmd");
        fs::write(
            &script,
            "@echo off\r\nif not exist \"%TESTLAB_CORPUS_BATCH_FILE%\" exit /b 2\r\necho TESTLAB_METRICS:{\"minimal_reproducer\":{\"id\":\"ext_row_1\"},\"failure_reason\":\"external_batch_rejected\"}\r\nexit /b 1\r\n",
        )
        .unwrap();
        script.to_string_lossy().to_string()
    } else {
        let script = lab.path().join("fail_batch.sh");
        fs::write(
            &script,
            "#!/bin/sh\ntest -f \"$TESTLAB_CORPUS_BATCH_FILE\" || exit 2\necho 'TESTLAB_METRICS:{\"minimal_reproducer\":{\"id\":\"ext_row_1\"},\"failure_reason\":\"external_batch_rejected\"}'\nexit 1\n",
        )
        .unwrap();
        format!("sh {}", script.to_string_lossy())
    };
    let ext_fail = fuzz_corpus_stream(
        lab.path(),
        &clean.file,
        "ext_fail_target",
        &cfg,
        Some(&ext_fail_cmd),
    )
    .unwrap();
    assert_eq!(ext_fail.status, "FAIL");
    assert_eq!(
        ext_fail.failure_reason.as_deref(),
        Some("external_batch_rejected")
    );
    assert_eq!(ext_fail.frozen_new_corpus, 1);
    assert_eq!(
        load_corpus_entries(lab.path(), Some("ext_fail_target")).len(),
        1
    );

    // Injected NaN, negative, and trap failures freeze minimal reproducers in .testlab/corpus/
    let injected = [
        (
            "inj_nan",
            GeneratedCorpusItem {
                id: "bad_nan".into(),
                axis: VariantAxis::Boundary,
                pattern_name: "nan_amount".into(),
                input: json!({"amount": "NaN"}),
                expected_class: None,
                entity: Some("RefundReceipt".into()),
            },
            "NonNegative",
        ),
        (
            "inj_neg",
            GeneratedCorpusItem {
                id: "bad_neg".into(),
                axis: VariantAxis::Boundary,
                pattern_name: "neg_amount".into(),
                input: json!({"amount": -99}),
                expected_class: None,
                entity: Some("RefundReceipt".into()),
            },
            "-99",
        ),
        (
            "inj_trap",
            GeneratedCorpusItem {
                id: "bad_trap".into(),
                axis: VariantAxis::Terminology,
                pattern_name: "trap_mismatch".into(),
                input: json!("đây là phiếu thu nháp"),
                expected_class: Some("receipt_doc".into()),
                entity: None,
            },
            "expected_class_missed",
        ),
    ];

    for (target, item, expected_msg) in injected {
        let rel = format!(".testlab/corpus/{target}.jsonl");
        let p = lab.path().join(&rel);
        let mut w = open_corpus_writer(&p).unwrap();
        writeln!(w, "{}", serde_json::to_string(&item).unwrap()).unwrap();
        w.flush().unwrap();

        let res = fuzz_corpus_stream(lab.path(), &rel, target, &cfg, None).unwrap();
        assert_eq!(res.status, "FAIL", "expected FAIL for {target}");
        assert!(
            res.failure_reason
                .as_deref()
                .unwrap_or("")
                .contains(expected_msg),
            "{target} reason mismatch: {:?}",
            res.failure_reason
        );
        assert_eq!(res.frozen_new_corpus, 1);
        let frozen = load_corpus_entries(lab.path(), Some(target));
        assert_eq!(frozen.len(), 1, "expected frozen entry for {target}");
    }
}
