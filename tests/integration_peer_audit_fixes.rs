use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use testlab::mcp::{dispatch_tool, init_lab_with_options};
use testlab::models::{EnforcementMode, RunTier};
use testlab::runner::execute_run;
use testlab::storage::{load_entity_families, load_glossary, load_manifest, save_manifest};

fn temp_repo(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("testlab_peer_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn domain_migration_evicts_stale_adapter_glossary_and_families_even_if_manifest_already_changed() {
    let repo = temp_repo("migrate");
    fs::create_dir_all(repo.join("js")).unwrap();
    fs::write(
        repo.join("index.html"),
        "<!doctype html><html><script src='js/app.js'></script></html>\n",
    )
    .unwrap();
    fs::write(repo.join("js/app.js"), "console.log('hi');\n").unwrap();

    fs::create_dir_all(repo.join(".testlab/adapters")).unwrap();
    let ad_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("adapters");
    for f in ["web-app.json", "web-static.json"] {
        fs::copy(ad_root.join(f), repo.join(".testlab/adapters").join(f)).unwrap();
    }

    // Start as web-app
    init_lab_with_options(&repo, Some("web-app"), true, EnforcementMode::Enforce, false, &[])
        .unwrap();
    let g_before = load_glossary(&repo);
    assert!(
        g_before.terms.iter().any(|t| t.term == "ssr_hydration_determinism"),
        "expected web-app term before migration"
    );

    // Add a user-owned glossary term & user-owned family that MUST survive migration
    dispatch_tool(
        "lab_glossary",
        &json!({
            "path": repo.to_string_lossy(),
            "action": "register",
            "term": "custom_user_term",
            "canonical_class": "user_domain",
            "definition": "Custom user term that must survive domain migration."
        }),
    )
    .unwrap();
    dispatch_tool(
        "lab_entity_family",
        &json!({
            "path": repo.to_string_lossy(),
            "action": "record_bug",
            "id": "custom_user_guard",
            "family_name": "Custom User Guard",
            "origin_entity": "EntityA",
            "covered_entities": ["EntityB"],
            "bug_pattern": "User custom rule",
            "invariant_rule": "Must survive adapter migration"
        }),
    )
    .unwrap();

    // Simulate partial manual migration: manifest.domain flipped to web-static while old web-app seeds linger
    let mut m = load_manifest(&repo).unwrap();
    m.domain = "web-static".to_string();
    save_manifest(&repo, &m).unwrap();

    // Re-init with web-static must evict stale web-app adapter glossary + unedited web-app families
    init_lab_with_options(
        &repo,
        Some("web-static"),
        true,
        EnforcementMode::Enforce,
        false,
        &[],
    )
    .unwrap();

    let g_after = load_glossary(&repo);
    assert!(
        !g_after.terms.iter().any(|t| t.term == "ssr_hydration_determinism" || t.term == "bfcache_logout_invalidation"),
        "stale web-app glossary terms must be evicted: {:?}",
        g_after.terms
    );
    assert!(
        g_after.terms.iter().any(|t| t.term == "custom_user_term"),
        "user glossary term must be preserved"
    );
    assert!(
        g_after.terms.iter().any(|t| t.source == "adapter:web-static"),
        "web-static glossary terms must be seeded"
    );

    let f_after = load_entity_families(&repo);
    let fids: Vec<&str> = f_after.families.iter().map(|f| f.id.as_str()).collect();
    assert!(
        !fids.contains(&"web_ugc_renderers") && !fids.contains(&"web_e2e_specs"),
        "stale unedited web-app families must be evicted: {fids:?}"
    );
    assert!(
        fids.contains(&"custom_user_guard"),
        "user family must be preserved: {fids:?}"
    );
    assert!(
        fids.contains(&"web_static_dom_renderers") && fids.contains(&"web_static_upstream_sources"),
        "web-static families must be seeded: {fids:?}"
    );

    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn corpus_fuzz_and_inspect_accept_name_as_well_as_file() {
    let repo = temp_repo("corpus_name");
    init_lab_with_options(
        &repo,
        Some("generic-cli"),
        true,
        EnforcementMode::Enforce,
        false,
        &[],
    )
    .unwrap();

    let gen_txt = dispatch_tool(
        "lab_corpus",
        &json!({
            "path": repo.to_string_lossy(),
            "action": "generate",
            "name": "smoke_box",
            "count": 50
        }),
    )
    .unwrap();
    let gen_v: serde_json::Value = serde_json::from_str(&gen_txt).unwrap();
    assert_eq!(gen_v["generated_count"], 50);

    let insp_txt = dispatch_tool(
        "lab_corpus",
        &json!({
            "path": repo.to_string_lossy(),
            "action": "inspect",
            "name": "smoke_box"
        }),
    )
    .expect("corpus inspect must accept name");
    let insp_v: serde_json::Value = serde_json::from_str(&insp_txt).unwrap();
    assert_eq!(insp_v["total_rows"], 50);

    let fuzz_txt = dispatch_tool(
        "lab_corpus",
        &json!({
            "path": repo.to_string_lossy(),
            "action": "fuzz",
            "name": "smoke_box"
        }),
    )
    .expect("corpus fuzz must accept name");
    let fuzz_v: serde_json::Value = serde_json::from_str(&fuzz_txt).unwrap();
    assert_eq!(fuzz_v["status"], "PASS");

    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn skill_docs_match_27_adapters_and_list_web_static() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for rel in ["plugin/skills/testlab/SKILL.md", "skills/testlab/SKILL.md"] {
        let txt = fs::read_to_string(root.join(rel)).unwrap();
        assert!(
            !txt.contains("26 domain adapters")
                && !txt.contains("26 real-world domains")
                && !txt.contains("26 Shipped Domain Adapters"),
            "{rel} still references 26 adapters"
        );
        assert!(txt.contains("27"), "{rel} must mention 27 adapters");
        assert!(txt.contains("`web-static`"), "{rel} must list `web-static`");
    }
}

#[test]
fn syntax_check_regression_run_does_not_escalate_ratchet_locked_up() {
    let repo = temp_repo("syntax_ratchet");
    fs::create_dir_all(repo.join("js")).unwrap();
    fs::write(
        repo.join("index.html"),
        "<!doctype html><html><script src='js/app.js'></script></html>\n",
    )
    .unwrap();
    fs::write(repo.join("js/app.js"), "console.log('ready');\n").unwrap();

    init_lab_with_options(
        &repo,
        Some("web-static"),
        true,
        EnforcementMode::Enforce,
        false,
        &[],
    )
    .unwrap();
    let res = execute_run(&repo, RunTier::Regression, None, None).unwrap();
    assert_eq!(res.status, "PASS", "got {res:?}");
    assert_eq!(
        res.ratchet, "SYNTAX_OR_BUILD_ONLY_NO_ESCALATE",
        "syntax-only regression must NOT claim LOCKED_UP, got: {:?}",
        res.ratchet
    );
    let m = load_manifest(&repo).unwrap();
    assert_eq!(
        m.ratchet.peak_passed, 0,
        "peak_passed must remain 0 after syntax-only check"
    );

    let _ = fs::remove_dir_all(&repo);
}
