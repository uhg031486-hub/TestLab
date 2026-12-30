use crate::models::{
    AuditEntry, CorpusEntry, ContractsStore, DomainRubric, EntityFamilyStore, GlossaryStore,
    LabCheckpoint, LabManifest, Registry, RequirementsStore, SessionState, TestCaseRecord,
    ARCHIVE_FILE, AUDIT_LOG_FILE, CHECKPOINT_FILE, CONTRACTS_FILE, CORPUS_DIR,
    DOMAIN_RUBRIC_FILE, FAMILIES_FILE, GLOSSARY_FILE, INVARIANTS_FILE, LAB_DIR,
    LAST_RUN_LOG_FILE, MANIFEST_FILE, REGISTRY_FILE, REQUIREMENTS_FILE,
    RESEARCH_CACHE_FILE, RESEARCH_NOTES_FILE, STATE_FILE,
};
use anyhow::{Context, Result};
use chrono::Utc;
use serde::{de::DeserializeOwned, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn lab_root(project_root: &Path) -> PathBuf {
    project_root.join(LAB_DIR)
}

pub fn lab_exists(project_root: &Path) -> bool {
    lab_root(project_root).join(MANIFEST_FILE).is_file()
}

pub fn ensure_lab_dirs(project_root: &Path) -> Result<PathBuf> {
    let root = lab_root(project_root);
    fs::create_dir_all(root.join(CORPUS_DIR))
        .with_context(|| format!("failed to create {}", root.display()))?;
    Ok(root)
}

pub fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create parent dir {}", parent.display()))?;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file"),
        std::process::id(),
        seq
    );
    let tmp_path = path.with_file_name(tmp_name);
    {
        let mut f = fs::File::create(&tmp_path)
            .with_context(|| format!("failed to create temp file {}", tmp_path.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    // Windows rename fails if destination exists; remove destination first if present.
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    fs::rename(&tmp_path, path)
        .with_context(|| format!("failed to rename {} -> {}", tmp_path.display(), path.display()))?;
    Ok(())
}

pub fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let json = serde_json::to_vec_pretty(value)?;
    atomic_write_bytes(path, &json)
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let data = fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let val = serde_json::from_str(&data)
        .with_context(|| format!("failed to parse JSON in {}", path.display()))?;
    Ok(val)
}

pub fn load_manifest(project_root: &Path) -> Result<LabManifest> {
    read_json(&lab_root(project_root).join(MANIFEST_FILE))
}

pub fn save_manifest(project_root: &Path, manifest: &LabManifest) -> Result<()> {
    ensure_lab_dirs(project_root)?;
    atomic_write_json(&lab_root(project_root).join(MANIFEST_FILE), manifest)
}

pub fn load_registry(project_root: &Path) -> Result<Registry> {
    let p = lab_root(project_root).join(REGISTRY_FILE);
    if !p.exists() {
        return Ok(Registry {
            schema_version: 1,
            cases: Vec::new(),
            invariants: Vec::new(),
        });
    }
    read_json(&p)
}

pub fn save_registry(project_root: &Path, registry: &Registry) -> Result<()> {
    ensure_lab_dirs(project_root)?;
    atomic_write_json(&lab_root(project_root).join(REGISTRY_FILE), registry)
}

pub fn load_state(project_root: &Path) -> SessionState {
    let p = lab_root(project_root).join(STATE_FILE);
    read_json(&p).unwrap_or_default()
}

pub fn save_state(project_root: &Path, state: &SessionState) -> Result<()> {
    ensure_lab_dirs(project_root)?;
    atomic_write_json(&lab_root(project_root).join(STATE_FILE), state)
}

pub fn load_rubric(project_root: &Path) -> Option<DomainRubric> {
    let p = lab_root(project_root).join(DOMAIN_RUBRIC_FILE);
    read_json(&p).ok()
}

pub fn save_rubric(project_root: &Path, rubric: &DomainRubric) -> Result<()> {
    ensure_lab_dirs(project_root)?;
    atomic_write_json(&lab_root(project_root).join(DOMAIN_RUBRIC_FILE), rubric)
}

pub fn load_checkpoint(project_root: &Path) -> Option<LabCheckpoint> {
    let p = lab_root(project_root).join(CHECKPOINT_FILE);
    read_json(&p).ok()
}

pub fn save_checkpoint(project_root: &Path, cp: &LabCheckpoint) -> Result<()> {
    ensure_lab_dirs(project_root)?;
    atomic_write_json(&lab_root(project_root).join(CHECKPOINT_FILE), cp)
}

pub fn clear_checkpoint(project_root: &Path) -> Result<()> {
    let p = lab_root(project_root).join(CHECKPOINT_FILE);
    if p.exists() {
        fs::remove_file(p)?;
    }
    Ok(())
}

pub fn append_archive_case(project_root: &Path, record: &TestCaseRecord) -> Result<()> {
    ensure_lab_dirs(project_root)?;
    let path = lab_root(project_root).join(ARCHIVE_FILE);
    let line = format!("{}\n", serde_json::to_string(record)?);
    let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
    f.write_all(line.as_bytes())?;
    Ok(())
}

pub fn append_audit(project_root: &Path, action: &str, case_id: Option<&str>, detail: &str, actor: &str) -> Result<()> {
    ensure_lab_dirs(project_root)?;
    let entry = AuditEntry {
        timestamp: Utc::now(),
        action: action.to_string(),
        case_id: case_id.map(|s| s.to_string()),
        detail: detail.to_string(),
        actor: actor.to_string(),
    };
    let line = format!("{}\n", serde_json::to_string(&entry)?);
    let path = lab_root(project_root).join(AUDIT_LOG_FILE);
    let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
    f.write_all(line.as_bytes())?;
    Ok(())
}

pub fn write_invariants_md(project_root: &Path, content: &str) -> Result<()> {
    ensure_lab_dirs(project_root)?;
    atomic_write_bytes(&lab_root(project_root).join(INVARIANTS_FILE), content.as_bytes())
}

pub fn append_research_notes(project_root: &Path, section: &str) -> Result<()> {
    ensure_lab_dirs(project_root)?;
    let path = lab_root(project_root).join(RESEARCH_NOTES_FILE);
    let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
    writeln!(f, "{}\n", section)?;
    Ok(())
}

pub fn write_last_run_log(project_root: &Path, content: &str) -> Result<PathBuf> {
    ensure_lab_dirs(project_root)?;
    let p = lab_root(project_root).join(LAST_RUN_LOG_FILE);
    atomic_write_bytes(&p, content.as_bytes())?;
    Ok(p)
}

pub fn load_research_cache(project_root: &Path) -> BTreeMap<String, crate::models::ResearchResult> {
    let p = lab_root(project_root).join(RESEARCH_CACHE_FILE);
    read_json(&p).unwrap_or_default()
}

pub fn save_research_cache(
    project_root: &Path,
    cache: &BTreeMap<String, crate::models::ResearchResult>,
) -> Result<()> {
    ensure_lab_dirs(project_root)?;
    atomic_write_json(&lab_root(project_root).join(RESEARCH_CACHE_FILE), cache)
}

pub fn load_glossary(project_root: &Path) -> GlossaryStore {
    let p = lab_root(project_root).join(GLOSSARY_FILE);
    if !p.is_file() {
        return GlossaryStore {
            schema_version: 1,
            terms: Vec::new(),
        };
    }
    read_json(&p).unwrap_or_else(|_| GlossaryStore {
        schema_version: 1,
        terms: Vec::new(),
    })
}

pub fn save_glossary(project_root: &Path, store: &GlossaryStore) -> Result<()> {
    ensure_lab_dirs(project_root)?;
    atomic_write_json(&lab_root(project_root).join(GLOSSARY_FILE), store)
}

pub fn load_requirements(project_root: &Path) -> RequirementsStore {
    let p = lab_root(project_root).join(REQUIREMENTS_FILE);
    if !p.is_file() {
        return RequirementsStore {
            schema_version: 1,
            requirements: Vec::new(),
        };
    }
    read_json(&p).unwrap_or_else(|_| RequirementsStore {
        schema_version: 1,
        requirements: Vec::new(),
    })
}

pub fn save_requirements(project_root: &Path, store: &RequirementsStore) -> Result<()> {
    ensure_lab_dirs(project_root)?;
    atomic_write_json(&lab_root(project_root).join(REQUIREMENTS_FILE), store)
}

pub fn load_entity_families(project_root: &Path) -> EntityFamilyStore {
    let p = lab_root(project_root).join(FAMILIES_FILE);
    if !p.is_file() {
        return EntityFamilyStore {
            schema_version: 1,
            families: Vec::new(),
        };
    }
    read_json(&p).unwrap_or_else(|_| EntityFamilyStore {
        schema_version: 1,
        families: Vec::new(),
    })
}

pub fn save_entity_families(project_root: &Path, store: &EntityFamilyStore) -> Result<()> {
    ensure_lab_dirs(project_root)?;
    atomic_write_json(&lab_root(project_root).join(FAMILIES_FILE), store)
}

pub fn load_contracts(project_root: &Path) -> ContractsStore {
    let p = lab_root(project_root).join(CONTRACTS_FILE);
    if !p.is_file() {
        return ContractsStore {
            schema_version: 1,
            contracts: Vec::new(),
        };
    }
    read_json(&p).unwrap_or_else(|_| ContractsStore {
        schema_version: 1,
        contracts: Vec::new(),
    })
}

pub fn save_contracts(project_root: &Path, store: &ContractsStore) -> Result<()> {
    ensure_lab_dirs(project_root)?;
    atomic_write_json(&lab_root(project_root).join(CONTRACTS_FILE), store)
}

pub fn open_corpus_writer(path: &Path) -> Result<BufWriter<fs::File>> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create corpus dir {}", parent.display()))?;
    }
    let file = fs::File::create(path)
        .with_context(|| format!("failed to create corpus file {}", path.display()))?;
    Ok(BufWriter::with_capacity(64 * 1024, file))
}

pub fn stream_corpus_batches<T, F>(path: &Path, batch_size: usize, mut on_batch: F) -> Result<usize>
where
    T: DeserializeOwned,
    F: FnMut(Vec<T>) -> Result<bool>,
{
    let cap = batch_size.max(1);
    let file = fs::File::open(path)
        .with_context(|| format!("failed to open corpus file {}", path.display()))?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut line = String::new();
    let mut batch = Vec::with_capacity(cap);
    let mut total = 0usize;
    let mut line_no = 0usize;

    loop {
        line.clear();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            break;
        }
        line_no += 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let item: T = serde_json::from_str(trimmed).with_context(|| {
            format!(
                "failed to parse JSONL line {} in {}",
                line_no,
                path.display()
            )
        })?;
        batch.push(item);
        total += 1;
        if batch.len() >= cap {
            let chunk = std::mem::replace(&mut batch, Vec::with_capacity(cap));
            if !on_batch(chunk)? {
                return Ok(total);
            }
        }
    }
    if !batch.is_empty() {
        let _ = on_batch(batch)?;
    }
    Ok(total)
}

pub fn save_corpus_entry(project_root: &Path, entry: &CorpusEntry) -> Result<PathBuf> {
    ensure_lab_dirs(project_root)?;
    let safe_id: String = entry
        .id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    let p = lab_root(project_root).join(CORPUS_DIR).join(format!("{safe_id}.json"));
    atomic_write_json(&p, entry)?;
    Ok(p)
}

pub fn load_corpus_entries(project_root: &Path, target: Option<&str>) -> Vec<CorpusEntry> {
    let dir = lab_root(project_root).join(CORPUS_DIR);
    let Ok(rd) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        if let Ok(item) = read_json::<CorpusEntry>(&p) {
            if let Some(t) = target {
                if item.target != t {
                    continue;
                }
            }
            out.push(item);
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_encode(&hasher.finalize())
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    Ok(sha256_bytes(&bytes))
}

pub fn blake3_bytes(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

pub fn blake3_file(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    Ok(blake3_bytes(&bytes))
}

pub(crate) fn strip_windows_verbatim(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let cleaned = strip_windows_verbatim(path);
    let mut out = PathBuf::new();
    for comp in cleaned.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub(crate) fn resolve_canonicalish(path: &Path) -> PathBuf {
    let lex = lexical_normalize(path);
    let mut cur = lex.as_path();
    let mut tail = Vec::new();
    while !cur.exists() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        } else {
            break;
        }
        if let Some(parent) = cur.parent() {
            cur = parent;
        } else {
            break;
        }
    }
    let mut base = if cur.exists() {
        fs::canonicalize(cur)
            .map(|p| strip_windows_verbatim(&p))
            .unwrap_or_else(|_| cur.to_path_buf())
    } else {
        lex.clone()
    };
    if cur.exists() {
        for part in tail.into_iter().rev() {
            base.push(part);
        }
    }
    lexical_normalize(&base)
}

fn components_match(a: &Component<'_>, b: &Component<'_>) -> bool {
    #[cfg(windows)]
    {
        a.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        a.as_os_str() == b.as_os_str()
    }
}

/// Returns true iff `target_path` resolves inside `project_root` (or equals it),
/// handling relative paths, `..` traversal, Windows verbatim prefixes, slash styles,
/// and Windows drive-letter/path case insensitivity — even for files not yet created.
pub fn is_path_inside_root(project_root: &Path, target_path: &Path) -> bool {
    let abs_target = if target_path.is_absolute() {
        target_path.to_path_buf()
    } else {
        project_root.join(target_path)
    };
    let norm_root = resolve_canonicalish(project_root);
    let norm_target = resolve_canonicalish(&abs_target);
    let root_comps: Vec<Component<'_>> = norm_root.components().collect();
    let target_comps: Vec<Component<'_>> = norm_target.components().collect();
    if target_comps.len() < root_comps.len() {
        return false;
    }
    root_comps
        .iter()
        .zip(target_comps.iter())
        .all(|(r, t)| components_match(r, t))
}

/// Returns true iff `target_path` is inside `project_root` AND, for polyglot
/// workspaces (`!manifest.workspace_modules.is_empty()`), belongs to one of the
/// declared `workspace_modules` paths.
pub fn is_path_in_workspace_scope(
    project_root: &Path,
    manifest: &LabManifest,
    target_path: &Path,
) -> bool {
    if !is_path_inside_root(project_root, target_path) {
        return false;
    }
    if manifest.workspace_modules.is_empty() {
        return true;
    }
    let rel = normalize_rel_path(project_root, target_path).to_lowercase();
    manifest.workspace_modules.iter().any(|wm| {
        let mp = wm
            .path
            .trim()
            .replace('\\', "/")
            .trim_start_matches("./")
            .trim_matches('/')
            .to_lowercase();
        mp == "." || (!mp.is_empty() && (rel == mp || rel.starts_with(&format!("{mp}/"))))
    })
}

/// Compares two directory paths with canonicalization and Windows case-insensitivity.
pub fn paths_equal(a: &Path, b: &Path) -> bool {
    let na = resolve_canonicalish(a);
    let nb = resolve_canonicalish(b);
    let ac: Vec<Component<'_>> = na.components().collect();
    let bc: Vec<Component<'_>> = nb.components().collect();
    ac.len() == bc.len() && ac.iter().zip(bc.iter()).all(|(x, y)| components_match(x, y))
}

pub fn normalize_rel_path(project_root: &Path, path: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(project_root) {
        return rel.to_string_lossy().replace('\\', "/");
    }
    if is_path_inside_root(project_root, path) {
        let abs_target = if path.is_absolute() {
            path.to_path_buf()
        } else {
            project_root.join(path)
        };
        let norm_root = resolve_canonicalish(project_root);
        let norm_target = resolve_canonicalish(&abs_target);
        let root_len = norm_root.components().count();
        let mut rel = PathBuf::new();
        for comp in norm_target.components().skip(root_len) {
            rel.push(comp.as_os_str());
        }
        return rel.to_string_lossy().replace('\\', "/");
    }
    path.to_string_lossy().replace('\\', "/")
}

pub fn compute_module_hash(project_root: &Path, scope_prefix: &str) -> String {
    let clean = scope_prefix.trim_end_matches('*').trim_end_matches('/');
    let target = if clean.is_empty() {
        project_root.to_path_buf()
    } else {
        project_root.join(clean)
    };
    if !target.exists() {
        return "missing".to_string();
    }
    let mut files: Vec<PathBuf> = if target.is_file() {
        vec![target]
    } else {
        walkdir::WalkDir::new(&target)
            .into_iter()
            .filter_entry(|e| {
                let name = e.file_name().to_string_lossy();
                !matches!(
                    name.as_ref(),
                    "target" | "node_modules" | ".git" | ".testlab" | "dist" | "build" | "__pycache__"
                )
            })
            .flatten()
            .filter(|e| e.file_type().is_file())
            .map(|e| e.path().to_path_buf())
            .collect()
    };
    files.sort();
    let mut hasher = blake3::Hasher::new();
    for f in files {
        let rel = normalize_rel_path(project_root, &f);
        hasher.update(rel.as_bytes());
        if let Ok(bytes) = fs::read(&f) {
            hasher.update(&bytes);
        }
    }
    hasher.finalize().to_hex().to_string()
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("testlab_storage_{}_{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn atomic_json_round_trip_and_overwrite() {
        let dir = temp_dir("roundtrip");
        let reg_path = lab_root(&dir).join(REGISTRY_FILE);
        let reg = Registry {
            schema_version: 1,
            cases: vec![],
            invariants: vec![crate::models::InvariantEntry {
                id: "inv_1".into(),
                module_scope: "src/".into(),
                rule: "Never lose data".into(),
                source: "user".into(),
                created_at: Utc::now(),
            }],
        };
        save_registry(&dir, &reg).unwrap();
        assert!(reg_path.exists());
        let loaded = load_registry(&dir).unwrap();
        assert_eq!(loaded.invariants.len(), 1);
        assert_eq!(loaded.invariants[0].id, "inv_1");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sha256_and_blake3_change_on_edit() {
        let dir = temp_dir("hashes");
        let p = dir.join("sample.txt");
        fs::write(&p, b"alpha").unwrap();
        let s1 = sha256_file(&p).unwrap();
        let b1 = blake3_file(&p).unwrap();
        fs::write(&p, b"beta").unwrap();
        let s2 = sha256_file(&p).unwrap();
        let b2 = blake3_file(&p).unwrap();
        assert_ne!(s1, s2);
        assert_ne!(b1, b2);
        assert_eq!(s1.len(), 64);
        assert_eq!(b1.len(), 64);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corpus_and_audit_log_persist() {
        let dir = temp_dir("corpus_audit");
        append_audit(&dir, "INIT", None, "created lab", "agent").unwrap();
        let entry = CorpusEntry {
            id: "bug/001:x".into(),
            target: "parser".into(),
            seed: 42,
            minimal_input: serde_json::json!([-1, 0]),
            failure_reason: "overflow".into(),
            frozen_at: Utc::now(),
        };
        save_corpus_entry(&dir, &entry).unwrap();
        let loaded = load_corpus_entries(&dir, Some("parser"));
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].seed, 42);
        assert!(load_corpus_entries(&dir, Some("other")).is_empty());
        let audit = fs::read_to_string(lab_root(&dir).join(AUDIT_LOG_FILE)).unwrap();
        assert!(audit.contains("INIT"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn checkpoint_and_archive_round_trip() {
        let dir = temp_dir("cp_archive");
        let cp = LabCheckpoint {
            task: "Add compact rehydration".into(),
            active_modules: vec!["src/hook.rs".into()],
            pending_failures: vec![],
            next_step: "Run cargo test --release".into(),
            notes: vec!["Keep <=200 tokens".into()],
            updated_at: Utc::now(),
        };
        save_checkpoint(&dir, &cp).unwrap();
        let loaded = load_checkpoint(&dir).unwrap();
        assert_eq!(loaded.task, "Add compact rehydration");
        clear_checkpoint(&dir).unwrap();
        assert!(load_checkpoint(&dir).is_none());

        let rec = TestCaseRecord {
            id: "old_001".into(),
            file: "tests/old.rs".into(),
            module_scope: "src/".into(),
            kind: crate::models::TestKind::Contract,
            status: crate::models::CaseStatus::Superseded,
            sha256: "abc".into(),
            facets: vec![],
            variant_count: 3,
            assertion_count: 3,
            summary: "retired".into(),
            registered_at: Utc::now(),
            locked_at: None,
            superseded_by: Some("new_001".into()),
            supersede_reason: Some("Contract upgraded cleanly to v2".into()),
            ..Default::default()
        };
        append_archive_case(&dir, &rec).unwrap();
        let arch = fs::read_to_string(lab_root(&dir).join(ARCHIVE_FILE)).unwrap();
        assert!(arch.contains("old_001"));
        assert!(arch.contains("new_001"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v12_stores_default_when_absent_and_round_trip() {
        let dir = temp_dir("v12_stores");
        assert!(load_glossary(&dir).terms.is_empty());
        assert!(load_requirements(&dir).requirements.is_empty());
        assert!(load_entity_families(&dir).families.is_empty());

        let gs = GlossaryStore {
            schema_version: 1,
            terms: vec![crate::models::GlossaryTerm {
                term: "hợp đồng".into(),
                canonical_class: "contract_doc".into(),
                definition: "Legal agreement".into(),
                ..Default::default()
            }],
        };
        save_glossary(&dir, &gs).unwrap();
        assert_eq!(load_glossary(&dir).terms.len(), 1);

        let rs = RequirementsStore {
            schema_version: 1,
            requirements: vec![crate::models::RequirementRecord {
                id: "REQ-1".into(),
                title: "Must validate".into(),
                description: "Non-negative".into(),
                ..Default::default()
            }],
        };
        save_requirements(&dir, &rs).unwrap();
        assert_eq!(load_requirements(&dir).requirements.len(), 1);

        let fs_store = EntityFamilyStore {
            schema_version: 1,
            families: vec![crate::models::EntityFamilyRule {
                id: "fam_1".into(),
                family_name: "Money".into(),
                origin_entity: "InvoiceA".into(),
                bug_pattern: "negative".into(),
                invariant_rule: "amount >= 0".into(),
                ..Default::default()
            }],
        };
        save_entity_families(&dir, &fs_store).unwrap();
        assert_eq!(load_entity_families(&dir).families.len(), 1);

        let corpus_path = lab_root(&dir).join(CORPUS_DIR).join("stream_test.jsonl");
        {
            let mut w = open_corpus_writer(&corpus_path).unwrap();
            for i in 0..5 {
                writeln!(w, "{}", serde_json::json!({"idx": i})).unwrap();
            }
            w.flush().unwrap();
        }
        let mut batches = 0usize;
        let count = stream_corpus_batches::<serde_json::Value, _>(&corpus_path, 2, |chunk| {
            batches += 1;
            assert!(!chunk.is_empty());
            Ok(true)
        })
        .unwrap();
        assert_eq!(count, 5);
        assert_eq!(batches, 3);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn path_containment_handles_relative_case_traversal_and_scratch() {
        let dir = temp_dir("containment");
        let outside = temp_dir("containment_outside");
        let src_dir = dir.join("src");
        fs::create_dir_all(&src_dir).unwrap();
        let in_repo_existing = src_dir.join("app.py");
        fs::write(&in_repo_existing, "print('ok')\n").unwrap();

        assert!(is_path_inside_root(&dir, Path::new("src/app.py")));
        assert!(is_path_inside_root(&dir, Path::new("src/new_uncreated.py")));
        assert!(is_path_inside_root(&dir, &in_repo_existing));
        assert_eq!(normalize_rel_path(&dir, &in_repo_existing), "src/app.py");

        // Windows drive-letter / casing variation
        #[cfg(windows)]
        {
            let dir_str = dir.to_string_lossy();
            let swapped = if let Some(first) = dir_str.chars().next() {
                let flipped = if first.is_ascii_uppercase() {
                    first.to_ascii_lowercase()
                } else {
                    first.to_ascii_uppercase()
                };
                format!("{flipped}{}", &dir_str[first.len_utf8()..])
            } else {
                dir_str.to_string()
            };
            let alt_file = PathBuf::from(swapped).join("src").join("app.py");
            assert!(is_path_inside_root(&dir, &alt_file));
            assert_eq!(normalize_rel_path(&dir, &alt_file), "src/app.py");
        }

        // Out-of-repo scratch path and traversal
        let scratch = outside
            .join(".gemini")
            .join("antigravity")
            .join("brain")
            .join("123")
            .join("scratch")
            .join("tmp.py");
        assert!(!is_path_inside_root(&dir, &scratch));
        assert!(!is_path_inside_root(&dir, Path::new("../containment_outside/foo.py")));
        assert!(!is_path_inside_root(&dir, Path::new("src/../../containment_outside/foo.py")));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }
}
