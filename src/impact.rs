use crate::scanner::{has_test_code_ext, is_ignored_dir, is_test_file};
use crate::storage::{lab_exists, load_entity_families};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImpactPlan {
    pub changed_files: Vec<String>,
    pub fallback_all: bool,
    pub fallback_reason: Option<String>,
    pub impacted_tests: Vec<String>,
    pub total_tests: usize,
    pub matched_families: Vec<String>,
}

fn is_global_config_file(rel_low: &str) -> bool {
    let base = rel_low.rsplit('/').next().unwrap_or(rel_low);
    matches!(
        base,
        "cargo.toml"
            | "cargo.lock"
            | "package.json"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "tsconfig.json"
            | "pyproject.toml"
            | "requirements.txt"
            | "uv.lock"
            | "go.mod"
            | "go.sum"
            | "build.gradle"
            | "build.gradle.kts"
            | "settings.gradle"
            | "settings.gradle.kts"
            | "pom.xml"
            | "conftest.py"
            | "vitest.config.ts"
            | "vitest.config.js"
            | "jest.config.ts"
            | "jest.config.js"
            | "pytest.ini"
            | "setup.cfg"
    )
}

fn file_stem_key(rel: &str) -> String {
    let base = rel.rsplit('/').next().unwrap_or(rel);
    let no_ext = base
        .strip_suffix(".test.ts")
        .or_else(|| base.strip_suffix(".test.tsx"))
        .or_else(|| base.strip_suffix(".test.js"))
        .or_else(|| base.strip_suffix(".spec.ts"))
        .or_else(|| base.strip_suffix(".spec.tsx"))
        .or_else(|| base.strip_suffix(".spec.js"))
        .or_else(|| base.strip_suffix("_test.rs"))
        .or_else(|| base.strip_suffix("_test.go"))
        .or_else(|| base.strip_suffix("_test.py"))
        .or_else(|| base.strip_suffix("_spec.rb"))
        .or_else(|| base.strip_prefix("test_").and_then(|s| s.strip_suffix(".py")))
        .or_else(|| base.rsplit_once('.').map(|(s, _)| s))
        .unwrap_or(base);
    no_ext.to_ascii_lowercase()
}

fn extract_import_tokens(content: &str) -> BTreeSet<String> {
    static JS_IMP_RE: OnceLock<Regex> = OnceLock::new();
    static PY_IMP_RE: OnceLock<Regex> = OnceLock::new();
    static RS_USE_RE: OnceLock<Regex> = OnceLock::new();

    let js_re = JS_IMP_RE.get_or_init(|| {
        Regex::new(r#"(?:from|require\s*\(|import\s*\()\s*['\x22]([^'\x22]+)['\x22]"#).unwrap()
    });
    let py_re = PY_IMP_RE.get_or_init(|| {
        Regex::new(r"(?m)^\s*(?:from\s+([A-Za-z0-9_.]+)\s+import|import\s+([A-Za-z0-9_.]+))").unwrap()
    });
    let rs_re = RS_USE_RE.get_or_init(|| {
        Regex::new(r"(?m)\b(?:crate|super)::([a-zA-Z_][a-zA-Z0-9_]*)").unwrap()
    });

    let mut tokens = BTreeSet::new();
    for cap in js_re.captures_iter(content) {
        let raw = cap[1].replace('\\', "/");
        if let Some(last) = raw.rsplit('/').next() {
            let clean = last
                .trim_end_matches(".js")
                .trim_end_matches(".ts")
                .trim_end_matches(".mjs")
                .trim_end_matches(".cjs")
                .to_ascii_lowercase();
            if clean.len() >= 2 && clean != "index" {
                tokens.insert(clean);
            }
        }
    }
    for cap in py_re.captures_iter(content) {
        let raw = cap.get(1).or_else(|| cap.get(2)).map(|m| m.as_str()).unwrap_or("");
        if let Some(last) = raw.rsplit('.').next() {
            let clean = last.to_ascii_lowercase();
            if clean.len() >= 2 {
                tokens.insert(clean);
            }
        }
    }
    for cap in rs_re.captures_iter(content) {
        let clean = cap[1].to_ascii_lowercase();
        if clean.len() >= 2 {
            tokens.insert(clean);
        }
    }
    tokens
}

pub fn select_impacted_tests(project_root: &Path, changed_files: &[String]) -> ImpactPlan {
    let norm_changed: Vec<String> = changed_files
        .iter()
        .map(|s| s.replace('\\', "/").trim_start_matches("./").to_string())
        .filter(|s| !s.is_empty())
        .collect();

    if norm_changed.is_empty() {
        return ImpactPlan {
            changed_files: Vec::new(),
            fallback_all: false,
            fallback_reason: None,
            impacted_tests: Vec::new(),
            total_tests: 0,
            matched_families: Vec::new(),
        };
    }

    for f in &norm_changed {
        let low = f.to_ascii_lowercase();
        if is_global_config_file(&low) {
            let reason = format!("Global build/dependency file modified: {f}");
            return ImpactPlan {
                changed_files: norm_changed,
                fallback_all: true,
                fallback_reason: Some(reason),
                impacted_tests: Vec::new(),
                total_tests: 0,
                matched_families: Vec::new(),
            };
        }
    }

    // Discover all test files in project
    let mut test_files = Vec::new();
    for entry in WalkDir::new(project_root)
        .follow_links(false)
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
        if is_test_file(p) && has_test_code_ext(p) {
            let rel = p
                .strip_prefix(project_root)
                .unwrap_or(p)
                .to_string_lossy()
                .replace('\\', "/");
            test_files.push(rel);
        }
    }
    test_files.sort();
    let total_tests = test_files.len();

    let mut target_stems: BTreeSet<String> = BTreeSet::new();
    let mut impacted: BTreeSet<String> = BTreeSet::new();
    let test_set: BTreeSet<&str> = test_files.iter().map(String::as_str).collect();

    for cf in &norm_changed {
        if test_set.contains(cf.as_str()) {
            impacted.insert(cf.clone());
        } else {
            let stem = file_stem_key(cf);
            if stem.len() >= 2 && stem != "index" && stem != "main" && stem != "mod" && stem != "__init__" {
                target_stems.insert(stem);
            }
        }
    }

    // 1-hop reverse import graph from source files (so editing util.ts picked up by auth.ts -> auth.test.ts)
    let mut rev_imports: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut test_imports: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for tf in &test_files {
        let abs = project_root.join(tf);
        if let Ok(txt) = fs::read_to_string(&abs) {
            test_imports.insert(tf.clone(), extract_import_tokens(&txt));
        }
    }
    for entry in WalkDir::new(project_root)
        .follow_links(false)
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
        if is_test_file(p) || !has_test_code_ext(p) {
            continue;
        }
        let rel = p
            .strip_prefix(project_root)
            .unwrap_or(p)
            .to_string_lossy()
            .replace('\\', "/");
        let owner_stem = file_stem_key(&rel);
        if owner_stem.len() < 2 {
            continue;
        }
        if let Ok(meta) = fs::metadata(p) {
            if meta.len() > 256 * 1024 {
                continue;
            }
        }
        if let Ok(txt) = fs::read_to_string(p) {
            for tok in extract_import_tokens(&txt) {
                rev_imports.entry(tok).or_default().insert(owner_stem.clone());
            }
        }
    }

    // Expand target_stems by 1 hop through reverse imports
    let direct = target_stems.clone();
    for stem in &direct {
        if let Some(parents) = rev_imports.get(stem) {
            for p in parents {
                target_stems.insert(p.clone());
            }
        }
    }

    // Match entity families referencing any changed file stem or name
    let mut matched_families = Vec::new();
    if lab_exists(project_root) {
        let store = load_entity_families(project_root);
        for fam in &store.families {
            let hit = norm_changed.iter().any(|cf| {
                let cf_low = cf.to_ascii_lowercase();
                fam.covered_entities
                    .iter()
                    .any(|e| !e.is_empty() && cf_low.contains(&e.to_ascii_lowercase()))
            });
            if hit {
                matched_families.push(fam.id.clone());
                for ent in &fam.covered_entities {
                    let e_low = ent.to_ascii_lowercase();
                    if e_low.len() >= 3 {
                        target_stems.insert(e_low);
                    }
                }
            }
        }
    }

    // Select tests whose stem matches OR whose imports overlap target_stems
    for tf in &test_files {
        let tf_low = tf.to_ascii_lowercase();
        let tf_stem = file_stem_key(tf);
        if target_stems.contains(&tf_stem)
            || target_stems
                .iter()
                .any(|s| s.len() >= 4 && tf_low.contains(s))
        {
            impacted.insert(tf.clone());
            continue;
        }
        if let Some(imps) = test_imports.get(tf) {
            if imps.iter().any(|tok| target_stems.contains(tok)) {
                impacted.insert(tf.clone());
            }
        }
    }

    ImpactPlan {
        changed_files: norm_changed,
        fallback_all: false,
        fallback_reason: None,
        impacted_tests: impacted.into_iter().collect(),
        total_tests,
        matched_families,
    }
}
