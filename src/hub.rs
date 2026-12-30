use crate::storage::atomic_write_bytes;
use anyhow::{bail, Result};
use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

pub const INBOX_FILE: &str = "inbox.jsonl";
pub const LESSONS_FILE: &str = "lessons.jsonl";

static HUB_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubFinding {
    pub id: String,
    pub ts: String,
    pub from_project: String,
    pub target_project: String,
    pub severity: String,
    pub title: String,
    pub evidence: String,
    pub status: String, // "open" | "resolved"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubLesson {
    pub id: String,
    pub ts: String,
    pub domain: String,
    pub stack: String,
    pub kind: String, // "optimization" | "bug_prevention" | "filter"
    pub title: String,
    pub technique: String,
    #[serde(default)]
    pub measured_gain: String,
    #[serde(default)]
    pub source_project: String,
}

pub fn validate_hub_dir_path(dir: &Path) -> Result<()> {
    let raw_s = dir.to_string_lossy();
    if raw_s.trim().is_empty() {
        bail!("HUB_DIR_UNSAFE: hub_dir must not be empty");
    }
    if dir.components().any(|c| matches!(c, std::path::Component::ParentDir))
        || dir.parent().is_none()
    {
        bail!(
            "HUB_DIR_UNSAFE: hub_dir must not contain '..' or be a filesystem root ({})",
            dir.display()
        );
    }
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| ".".to_string());
    let default_canon = crate::storage::resolve_canonicalish(&PathBuf::from(home).join(".testlab").join("hub"))
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_lowercase();
    let canon = crate::storage::resolve_canonicalish(dir);
    let rlow = canon
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_lowercase()
        .split('/')
        .map(|seg| seg.trim_end_matches(|c| c == '.' || c == ' '))
        .collect::<Vec<_>>()
        .join("/");
    if rlow == default_canon {
        return Ok(());
    }
    let blocked_exact = [
        "/etc",
        "/usr",
        "/bin",
        "/sbin",
        "/proc",
        "/sys",
        "/boot",
        "c:/windows",
        "c:/program files",
        "c:/program files (x86)",
    ];
    let blocked_pfx = [
        "/etc/",
        "/usr/",
        "/bin/",
        "/sbin/",
        "/proc/",
        "/sys/",
        "/boot/",
        "c:/windows/",
        "c:/program files/",
        "c:/program files (x86)/",
    ];
    if blocked_exact.iter().any(|b| rlow == *b)
        || blocked_pfx.iter().any(|p| rlow.starts_with(p))
        || rlow == ".testlab"
        || rlow.ends_with("/.testlab")
        || rlow.contains("/.testlab/")
    {
        bail!(
            "HUB_DIR_UNSAFE: hub_dir targets a protected system or .testlab directory ({})",
            dir.display()
        );
    }
    Ok(())
}

pub fn resolve_hub_dir(override_dir: Option<&str>) -> PathBuf {
    if let Some(d) = override_dir.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(d);
    }
    if let Ok(env_d) = std::env::var("TESTLAB_HUB_DIR") {
        if !env_d.trim().is_empty() {
            return PathBuf::from(env_d.trim());
        }
    }
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".testlab").join("hub")
}

pub fn resolve_hub_dir_checked(override_dir: Option<&str>) -> Result<PathBuf> {
    let dir = resolve_hub_dir(override_dir);
    if override_dir.map(str::trim).filter(|s| !s.is_empty()).is_some() {
        validate_hub_dir_path(&dir)?;
    }
    Ok(dir)
}

pub fn redact_sensitive(input: &str) -> String {
    static RE_WIN_USER: OnceLock<Regex> = OnceLock::new();
    static RE_UNIX_USER: OnceLock<Regex> = OnceLock::new();
    static RE_TOKENS: OnceLock<Regex> = OnceLock::new();
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();

    let s1 = RE_WIN_USER
        .get_or_init(|| Regex::new(r"(?i)[A-Z]:[/\\]Users[/\\][^/\\\s'\x22]+").unwrap())
        .replace_all(input, "<USER_HOME>");
    let s2 = RE_UNIX_USER
        .get_or_init(|| Regex::new(r"(?:/Users|/home)/[^/\s'\x22]+").unwrap())
        .replace_all(&s1, "<USER_HOME>");
    let s3 = RE_TOKENS
        .get_or_init(|| {
            Regex::new(r"(?:ghp_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|AIza[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{16,})")
                .unwrap()
        })
        .replace_all(&s2, "<REDACTED_TOKEN>");
    let s4 = RE_BEARER
        .get_or_init(|| Regex::new(r"(?i)(?:Bearer|Basic)\s+[A-Za-z0-9._\-+/=]{8,}").unwrap())
        .replace_all(&s3, "<REDACTED_AUTH>")
        .into_owned();
    crate::security::redact_secrets_in_snippet(&s4)
}

fn next_id(prefix: &str) -> String {
    let seq = HUB_SEQ.fetch_add(1, Ordering::Relaxed);
    format!(
        "{prefix}_{}_{}_{}",
        Utc::now().timestamp_millis(),
        std::process::id(),
        seq
    )
}

fn load_jsonl<T: for<'de> Deserialize<'de>>(path: &Path) -> Vec<T> {
    let Ok(txt) = fs::read_to_string(path) else {
        return Vec::new();
    };
    txt.lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<T>(l).ok())
        .collect()
}

fn write_jsonl<T: Serialize>(path: &Path, items: &[T]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut buf = String::new();
    for it in items {
        buf.push_str(&serde_json::to_string(it)?);
        buf.push('\n');
    }
    atomic_write_bytes(path, buf.as_bytes())
}

fn append_jsonl<T: Serialize>(path: &Path, item: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let line = format!("{}\n", serde_json::to_string(item)?);
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    f.write_all(line.as_bytes())?;
    Ok(())
}

pub fn report_finding(
    hub_dir: &Path,
    from_project: &str,
    target_project: &str,
    severity: &str,
    title: &str,
    evidence: &str,
) -> Result<HubFinding> {
    validate_hub_dir_path(hub_dir)?;
    if title.trim().is_empty() || target_project.trim().is_empty() {
        bail!("lab_hub report requires 'target_project' and 'title'");
    }
    let f = HubFinding {
        id: next_id("hf"),
        ts: Utc::now().to_rfc3339(),
        from_project: redact_sensitive(from_project.trim()),
        target_project: redact_sensitive(target_project.trim()),
        severity: if severity.trim().is_empty() {
            "med".to_string()
        } else {
            severity.trim().to_lowercase()
        },
        title: redact_sensitive(title.trim()),
        evidence: redact_sensitive(evidence.trim()),
        status: "open".to_string(),
        resolution: None,
    };
    append_jsonl(&hub_dir.join(INBOX_FILE), &f)?;
    Ok(f)
}

pub fn open_findings_for_project(hub_dir: &Path, project_name: &str) -> Vec<HubFinding> {
    let p = hub_dir.join(INBOX_FILE);
    if !p.is_file() {
        return Vec::new();
    }
    let target_low = project_name.trim().to_lowercase();
    load_jsonl::<HubFinding>(&p)
        .into_iter()
        .filter(|f| {
            f.status == "open"
                && (f.target_project == "*" || f.target_project.to_lowercase() == target_low)
        })
        .collect()
}

pub fn query_inbox(
    hub_dir: &Path,
    target_project: Option<&str>,
    include_resolved: bool,
) -> Vec<HubFinding> {
    let p = hub_dir.join(INBOX_FILE);
    if !p.is_file() {
        return Vec::new();
    }
    let t_low = target_project
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
    load_jsonl::<HubFinding>(&p)
        .into_iter()
        .filter(|f| include_resolved || f.status == "open")
        .filter(|f| match &t_low {
            Some(t) => f.target_project == "*" || f.target_project.to_lowercase() == *t,
            None => true,
        })
        .collect()
}

pub fn resolve_finding(hub_dir: &Path, id: &str, resolution: &str) -> Result<HubFinding> {
    if id.trim().is_empty() {
        bail!("lab_hub resolve requires 'id'");
    }
    let path = hub_dir.join(INBOX_FILE);
    let mut items = load_jsonl::<HubFinding>(&path);
    let Some(found) = items.iter_mut().find(|f| f.id == id.trim()) else {
        bail!("finding '{id}' not found in hub inbox");
    };
    found.status = "resolved".to_string();
    found.resolution = Some(redact_sensitive(resolution.trim()));
    let cloned = found.clone();
    write_jsonl(&path, &items)?;
    Ok(cloned)
}

pub fn publish_lesson(
    hub_dir: &Path,
    domain: &str,
    stack: &str,
    kind: &str,
    title: &str,
    technique: &str,
    measured_gain: &str,
    source_project: &str,
) -> Result<HubLesson> {
    if title.trim().is_empty() || technique.trim().is_empty() {
        bail!("lab_hub publish_lesson requires 'title' and 'technique'");
    }
    let lesson = HubLesson {
        id: next_id("hl"),
        ts: Utc::now().to_rfc3339(),
        domain: if domain.trim().is_empty() {
            "*".to_string()
        } else {
            redact_sensitive(domain.trim())
        },
        stack: if stack.trim().is_empty() {
            "*".to_string()
        } else {
            redact_sensitive(stack.trim())
        },
        kind: if kind.trim().is_empty() {
            "optimization".to_string()
        } else {
            redact_sensitive(kind.trim())
        },
        title: redact_sensitive(title.trim()),
        technique: redact_sensitive(technique.trim()),
        measured_gain: redact_sensitive(measured_gain.trim()),
        source_project: redact_sensitive(source_project.trim()),
    };
    append_jsonl(&hub_dir.join(LESSONS_FILE), &lesson)?;
    Ok(lesson)
}

pub fn query_lessons(
    hub_dir: &Path,
    domain: Option<&str>,
    stack: Option<&str>,
    limit: usize,
) -> Vec<HubLesson> {
    let p = hub_dir.join(LESSONS_FILE);
    if !p.is_file() {
        return Vec::new();
    }
    let d_low = domain
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
    let s_low = stack
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
    let mut items: Vec<HubLesson> = load_jsonl::<HubLesson>(&p)
        .into_iter()
        .filter(|l| match &d_low {
            Some(d) => l.domain == "*" || l.domain.to_lowercase() == *d,
            None => true,
        })
        .filter(|l| match &s_low {
            Some(s) => l.stack == "*" || l.stack.to_lowercase() == *s,
            None => true,
        })
        .collect();
    items.reverse();
    items.truncate(limit.max(1));
    items
}

pub fn top_lessons_for_domain(hub_dir: &Path, domain: &str, limit: usize) -> Vec<HubLesson> {
    query_lessons(hub_dir, Some(domain), None, limit)
}

fn merge_findings(a: &[HubFinding], b: &[HubFinding]) -> Vec<HubFinding> {
    let mut map: BTreeMap<String, HubFinding> = BTreeMap::new();
    for it in a.iter().chain(b.iter()) {
        match map.get(&it.id) {
            Some(prev) if prev.status == "resolved" && it.status != "resolved" => {}
            _ => {
                map.insert(it.id.clone(), it.clone());
            }
        }
    }
    map.into_values().collect()
}

fn merge_lessons(a: &[HubLesson], b: &[HubLesson]) -> Vec<HubLesson> {
    let mut map: BTreeMap<String, HubLesson> = BTreeMap::new();
    for it in a.iter().chain(b.iter()) {
        map.entry(it.id.clone()).or_insert_with(|| it.clone());
    }
    map.into_values().collect()
}

pub fn sync_hub(
    hub_dir: &Path,
    remote_dir: Option<&Path>,
    sync_url: Option<&str>,
    token: Option<&str>,
) -> Result<Value> {
    let local_findings = load_jsonl::<HubFinding>(&hub_dir.join(INBOX_FILE));
    let local_lessons = load_jsonl::<HubLesson>(&hub_dir.join(LESSONS_FILE));

    if let Some(rdir) = remote_dir {
        if rdir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
            || rdir.parent().is_none()
        {
            bail!(
                "HUB_REMOTE_DIR_UNSAFE: remote_dir must not contain '..' or be a filesystem root ({})",
                rdir.display()
            );
        }
        let canon = crate::storage::resolve_canonicalish(rdir);
        let rlow = canon
            .to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_lowercase()
            .split('/')
            .map(|seg| seg.trim_end_matches(|c| c == '.' || c == ' '))
            .collect::<Vec<_>>()
            .join("/");
        let blocked_exact = [
            "/etc",
            "/usr",
            "/bin",
            "/sbin",
            "/proc",
            "/sys",
            "/boot",
            "c:/windows",
            "c:/program files",
            "c:/program files (x86)",
        ];
        let blocked_pfx = [
            "/etc/",
            "/usr/",
            "/bin/",
            "/sbin/",
            "/proc/",
            "/sys/",
            "/boot/",
            "c:/windows/",
            "c:/program files/",
            "c:/program files (x86)/",
        ];
        if blocked_exact.iter().any(|b| rlow == *b)
            || blocked_pfx.iter().any(|p| rlow.starts_with(p))
            || rlow == ".testlab"
            || rlow.ends_with("/.testlab")
            || rlow.contains("/.testlab/")
        {
            bail!(
                "HUB_REMOTE_DIR_UNSAFE: remote_dir targets a protected system or .testlab directory ({})",
                rdir.display()
            );
        }
        fs::create_dir_all(hub_dir)?;
        fs::create_dir_all(rdir)?;
        let remote_findings = load_jsonl::<HubFinding>(&rdir.join(INBOX_FILE));
        let remote_lessons = load_jsonl::<HubLesson>(&rdir.join(LESSONS_FILE));
        let mf = merge_findings(&local_findings, &remote_findings);
        let ml = merge_lessons(&local_lessons, &remote_lessons);
        write_jsonl(&hub_dir.join(INBOX_FILE), &mf)?;
        write_jsonl(&rdir.join(INBOX_FILE), &mf)?;
        write_jsonl(&hub_dir.join(LESSONS_FILE), &ml)?;
        write_jsonl(&rdir.join(LESSONS_FILE), &ml)?;
        return Ok(json!({
            "status": "SYNCED",
            "mode": "directory",
            "findings_total": mf.len(),
            "lessons_total": ml.len()
        }));
    }

    if let Some(url) = sync_url.map(str::trim).filter(|s| !s.is_empty()) {
        if !url.to_ascii_lowercase().starts_with("https://")
            || crate::redteam::is_internal_or_metadata_url(url)
        {
            let sanitized = {
                let no_frag = url.split('#').next().unwrap_or(url);
                let no_query = no_frag.split('?').next().unwrap_or(no_frag);
                if let Some((scheme, rest)) = no_query.split_once("://") {
                    let host_and_path = if let Some((auth, path_part)) = rest.split_once('/') {
                        let host = auth.rsplit('@').next().unwrap_or(auth);
                        format!("{host}/{path_part}")
                    } else {
                        rest.rsplit('@').next().unwrap_or(rest).to_string()
                    };
                    format!("{scheme}://{host_and_path}")
                } else {
                    no_query.to_string()
                }
            };
            bail!(
                "HUB_SYNC_URL_UNSAFE: sync_url must use https:// and must not target loopback, private, or metadata hosts ({sanitized})"
            );
        }
        let payload = json!({
            "findings": local_findings,
            "lessons": local_lessons
        });
        let agent = ureq::AgentBuilder::new()
            .timeout(std::time::Duration::from_secs(15))
            .redirects(0)
            .build();
        let mut req = agent.post(url);
        if let Some(tok) = token.map(str::trim).filter(|s| !s.is_empty()) {
            req = req.set("Authorization", &format!("Bearer {tok}"));
        }
        let resp: Value = req.send_json(payload)?.into_json()?;
        let rf: Vec<HubFinding> = resp
            .get("findings")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let rl: Vec<HubLesson> = resp
            .get("lessons")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let mf = merge_findings(&local_findings, &rf);
        let ml = merge_lessons(&local_lessons, &rl);
        write_jsonl(&hub_dir.join(INBOX_FILE), &mf)?;
        write_jsonl(&hub_dir.join(LESSONS_FILE), &ml)?;
        return Ok(json!({
            "status": "SYNCED",
            "mode": "http",
            "findings_total": mf.len(),
            "lessons_total": ml.len()
        }));
    }

    bail!("lab_hub sync requires 'remote_dir' or 'sync_url'")
}
