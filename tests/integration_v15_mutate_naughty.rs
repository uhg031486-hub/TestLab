use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use testlab::mcp::dispatch_tool;
use testlab::variants::{NAUGHTY_STRINGS, VariantAxis};

fn temp_repo(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("testlab_v15_int_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::create_dir_all(dir.join("tests")).unwrap();
    dir
}

#[test]
fn v15_lab_mutate_dry_run_weak_vs_strong_and_clean_restore() {
    let dir = temp_repo("mutate");
    let root = dir.to_string_lossy().to_string();
    let src_file = dir.join("src/discount.py");
    let orig = "def eligible_vip(points):\n    return points >= 100\n";
    fs::write(&src_file, orig).unwrap();

    dispatch_tool("lab_init", &json!({ "path": root, "domain": "python-core" })).unwrap();

    // 1. Dry run previews mutants without touching disk
    let dry: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_mutate",
            &json!({
                "path": root,
                "target_files": ["src/discount.py"],
                "command": "python test_weak.py",
                "dry_run": true
            }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(dry["status"], "DRY_RUN");
    assert!(dry["total_candidates"].as_u64().unwrap() >= 1);
    assert_eq!(dry["mutants_run"], 0);
    assert_eq!(fs::read_to_string(&src_file).unwrap(), orig);

    // 2. Weak test suite misses exact boundary 100 -> mutant survives
    fs::write(
        dir.join("test_weak.py"),
        "from src.discount import eligible_vip\nassert eligible_vip(500) is True\n",
    )
    .unwrap();
    let weak: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_mutate",
            &json!({
                "path": root,
                "target_files": ["src/discount.py"],
                "command": "python test_weak.py",
                "max_mutants": 5,
                "timeout_ms": 5000
            }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(weak["status"], "WEAK_TESTS");
    assert!(weak["survived"].as_u64().unwrap() >= 1);
    assert_eq!(weak["restored_clean"], true);
    assert_eq!(fs::read_to_string(&src_file).unwrap(), orig);

    // 3. Strong test suite hits boundary 100 and 99 -> mutant killed (100% score)
    fs::write(
        dir.join("test_strong.py"),
        "from src.discount import eligible_vip\nassert eligible_vip(100) is True\nassert eligible_vip(99) is False\n",
    )
    .unwrap();
    let strong: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_mutate",
            &json!({
                "path": root,
                "target_files": ["src/discount.py"],
                "command": "python test_strong.py",
                "max_mutants": 5,
                "timeout_ms": 5000
            }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(strong["status"], "PASS");
    assert_eq!(strong["survived"], 0);
    assert_eq!(strong["mutation_score_pct"], 100.0);
    assert_eq!(strong["restored_clean"], true);
    assert_eq!(fs::read_to_string(&src_file).unwrap(), orig);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v15_naughty_strings_bank_integrated_into_extreme_corpus_axis() {
    assert!(NAUGHTY_STRINGS.len() >= 70);
    let dir = temp_repo("naughty");
    let root = dir.to_string_lossy().to_string();
    dispatch_tool("lab_init", &json!({ "path": root, "domain": "web-app" })).unwrap();

    let gen: Value = serde_json::from_str(
        &dispatch_tool(
            "lab_corpus",
            &json!({ "path": root, "action": "generate", "name": "naughty_r1", "count": 1200, "seed": 42 }),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(gen["generated_count"], 1200);

    let corpus_path = dir.join(".testlab/corpus/naughty_r1.jsonl");
    let text = fs::read_to_string(&corpus_path).unwrap();
    let naughty_hits = text
        .lines()
        .filter(|l| l.contains("\"pattern_name\":\"naughty_"))
        .count();
    assert!(naughty_hits >= 15, "expected naughty_* entries in extreme axis, got {naughty_hits}");

    // Ensure generated items include real industrial edge classes
    let inspect = testlab::variants::inspect_corpus_jsonl(&dir, ".testlab/corpus/naughty_r1.jsonl").unwrap();
    assert!(inspect.axes_counts.get(VariantAxis::Extreme.as_str()).copied().unwrap_or(0) > 0);
    assert!(text.contains("\"naughty_"));

    let _ = fs::remove_dir_all(&dir);
}
