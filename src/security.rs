use crate::models::SECURITY_BASELINE_FILE;
use crate::runner::run_command_capture;
use crate::scanner::is_ignored_dir;
use crate::storage::{
    append_audit, atomic_write_bytes, atomic_write_json, ensure_lab_dirs, lab_exists, lab_root,
    load_state, normalize_rel_path, read_json, save_state, sha256_bytes,
};
use anyhow::{bail, Result};
use chrono::Utc;
use rayon::prelude::*;
use regex::{Regex, RegexSet};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::Instant;
use walkdir::WalkDir;

const MAX_TEXT_SCAN_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ARCHIVE_ENTRY_BYTES: usize = 2 * 1024 * 1024;
const MAX_ARCHIVE_TOTAL_BYTES: usize = 32 * 1024 * 1024;
const MAX_ARCHIVE_RATIO: u64 = 50;

const HIGH_RISK_PERMISSIONS: &[&str] = &[
    "<all_urls>",
    "*://*/*",
    "http://*/*",
    "https://*/*",
    "cookies",
    "webrequestblocking",
    "debugger",
    "proxy",
    "nativemessaging",
    "tabs",
    "scripting",
    "clipboardread",
    "management",
    "history",
    "browsingdata",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecurityFinding {
    pub rule_id: String,
    pub severity: String, // "critical" | "high" | "medium" | "low"
    pub file: String,
    pub line: usize,
    pub message: String,
    pub masked_excerpt: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ManifestPosture {
    pub permissions: Vec<String>,
    pub host_permissions: Vec<String>,
    pub optional_permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csp: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SecurityBaseline {
    pub schema_version: u32,
    pub updated_at: String,
    #[serde(default)]
    pub accepted_fingerprints: Vec<String>,
    #[serde(default)]
    pub manifests: BTreeMap<String, ManifestPosture>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DepToolResult {
    pub tool: String,
    pub lockfile: String,
    pub status: String, // "PASS" | "FAIL" | "WARN" | "SKIPPED_TOOL_NOT_INSTALLED"
    pub detail: String,
}

pub fn security_baseline_path(project_root: &Path) -> PathBuf {
    lab_root(project_root).join(SECURITY_BASELINE_FILE)
}

pub fn security_baseline_exists(project_root: &Path) -> bool {
    security_baseline_path(project_root).is_file()
}

pub fn load_security_baseline(project_root: &Path) -> Option<SecurityBaseline> {
    let p = security_baseline_path(project_root);
    if !p.is_file() {
        return None;
    }
    read_json(&p).ok()
}

pub fn save_security_baseline(project_root: &Path, baseline: &SecurityBaseline) -> Result<()> {
    ensure_lab_dirs(project_root)?;
    atomic_write_json(&security_baseline_path(project_root), baseline)
}

pub fn mask_secret(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= 10 {
        return "****".to_string();
    }
    let prefix: String = chars.iter().take(4).collect();
    let suffix: String = chars.iter().rev().take(3).collect::<Vec<_>>().into_iter().rev().collect();
    format!("{prefix}***{suffix}")
}

pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0;
    for c in counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    ent
}

fn is_placeholder_value(val: &str) -> bool {
    let low = val.trim().to_lowercase();
    if low.is_empty() {
        return true;
    }
    let markers = [
        "example",
        "dummy",
        "placeholder",
        "changeme",
        "your_",
        "your-",
        "replace_",
        "replace-",
        "test_key",
        "fake_",
        "sample_",
        "todo",
        "xxxx",
        "00000000",
        "12345678",
        "localhost",
        "<user_home>",
        "<redacted",
        "<token>",
        "${",
        "env(",
        "process.env",
        "os.environ",
    ];
    markers.iter().any(|m| low.contains(m))
}

fn fingerprint_for(rule_id: &str, file: &str, snippet: &str) -> String {
    let norm = format!(
        "{rule_id}|{}|{}",
        file.replace('\\', "/").to_lowercase(),
        snippet.trim().to_lowercase()
    );
    sha256_bytes(norm.as_bytes())[..16].to_string()
}

struct SecretRule {
    rule_id: &'static str,
    severity: &'static str,
    pattern: &'static str,
    needs_entropy: bool,
}

const SECRET_RULES: &[SecretRule] = &[
    SecretRule {
        rule_id: "SECRET_AWS_KEY",
        severity: "critical",
        pattern: r"(?:AKIA|ASIA)[0-9A-Z]{16}",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_GITHUB_TOKEN",
        severity: "critical",
        pattern: r"(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_GOOGLE_API_KEY",
        severity: "critical",
        pattern: r"AIza[0-9A-Za-z_\-]{30,}",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_STRIPE_LIVE_KEY",
        severity: "critical",
        pattern: r"(?:sk|rk)_live_[0-9A-Za-z]{16,}",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_SLACK_TOKEN",
        severity: "critical",
        pattern: r"xox[baprs]-[0-9A-Za-z\-]{10,}",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_LLM_OR_API_KEY",
        severity: "critical",
        pattern: r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_PRIVATE_KEY",
        severity: "critical",
        pattern: r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_DB_URL_PASSWORD",
        severity: "critical",
        pattern: r"(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^:\s/'\x22]+:[^@\s/'\x22]{4,}@[^\s'\x22]+",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_JWT_TOKEN",
        severity: "high",
        pattern: r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_HIGH_ENTROPY",
        severity: "high",
        pattern: r#"(?i)(?:secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|password)\s*[:=]\s*['"]([A-Za-z0-9+/=_\-]{20,})['"]"#,
        needs_entropy: true,
    },
];

fn secret_regex_set() -> &'static RegexSet {
    static SET: OnceLock<RegexSet> = OnceLock::new();
    SET.get_or_init(|| {
        RegexSet::new(SECRET_RULES.iter().map(|r| r.pattern)).expect("valid secret regex set")
    })
}

fn secret_regexes() -> &'static Vec<Regex> {
    static RE: OnceLock<Vec<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        SECRET_RULES
            .iter()
            .map(|r| Regex::new(r.pattern).expect("valid secret regex"))
            .collect()
    })
}

/// Public helper reused by `redteam.rs` to find secrets in text with strict redaction.
/// Returns tuples `(rule_id, severity, line_1idx, masked_excerpt)`.
pub fn find_secret_matches_in_text(text: &str) -> Vec<(&'static str, &'static str, usize, String)> {
    let set = secret_regex_set();
    if !set.is_match(text) {
        return Vec::new();
    }
    let regs = secret_regexes();
    let mut hits = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let matches = set.matches(line);
        if !matches.matched_any() {
            continue;
        }
        for rule_idx in matches.iter() {
            let rule = &SECRET_RULES[rule_idx];
            for cap in regs[rule_idx].captures_iter(line) {
                let raw_val = cap
                    .get(1)
                    .or_else(|| cap.get(0))
                    .map(|m| m.as_str())
                    .unwrap_or("");
                if rule.rule_id == "SECRET_DB_URL_PASSWORD" {
                    let low = raw_val.to_lowercase();
                    if low.contains(":pass@")
                        || low.contains(":password@")
                        || low.contains(":${")
                        || low.contains(":<")
                    {
                        continue;
                    }
                }
                if rule.rule_id == "SECRET_LLM_OR_API_KEY" {
                    let body = raw_val
                        .strip_prefix("sk-proj-")
                        .or_else(|| raw_val.strip_prefix("sk-"))
                        .unwrap_or(raw_val);
                    // Real LLM/API keys contain digits or mixed-case entropy, not pure lowercase English words.
                    let has_digit_or_upper =
                        body.chars().any(|c| c.is_ascii_digit() || c.is_ascii_uppercase());
                    let low_sk = raw_val.to_lowercase();
                    let is_sk_placeholder = ["example", "dummy", "placeholder", "your_", "your-", "changeme", "xxxx", "<token>"]
                        .iter()
                        .any(|m| low_sk.contains(m));
                    if !has_digit_or_upper || is_sk_placeholder {
                        continue;
                    }
                }
                if rule.rule_id == "SECRET_JWT_TOKEN" {
                    // Ignore obvious forged alg:none test header
                    if raw_val.to_lowercase().starts_with("eyjhbgcioijub25l") {
                        continue;
                    }
                }
                if rule.needs_entropy {
                    if is_placeholder_value(raw_val) || shannon_entropy(raw_val) < 3.7 {
                        continue;
                    }
                }
                hits.push((rule.rule_id, rule.severity, idx + 1, mask_secret(raw_val)));
                break;
            }
        }
    }
    hits
}

fn dev_home_path_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:[A-Z]:[/\\]{1,2}Users[/\\]{1,2}|/(?:Users|home)/)([A-Za-z0-9._\-]{2,40})")
            .unwrap()
    })
}

fn find_dev_home_paths(text: &str) -> Vec<(usize, String)> {
    let re = dev_home_path_regex();
    let mut hits = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        for cap in re.captures_iter(line) {
            let user = cap.get(1).map(|m| m.as_str()).unwrap_or("");
            let ul = user.to_lowercase();
            if matches!(
                ul.as_str(),
                "runner" | "runneradmin" | "ubuntu" | "node" | "user" | "username" | "example" | "yourname" | "you" | "admin"
            ) || ul.starts_with('<')
                || ul.starts_with('$')
            {
                continue;
            }
            hits.push((idx + 1, format!("<HOME>/{}", mask_secret(user))));
            break;
        }
    }
    hits
}

struct SastRule {
    rule_id: &'static str,
    severity: &'static str,
    pattern: &'static str,
    message: &'static str,
}

const SAST_RULES: &[SastRule] = &[
    SastRule {
        rule_id: "SAST_TLS_VERIFY_DISABLED",
        severity: "high",
        pattern: r"(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true)",
        message: "TLS certificate verification is disabled.",
    },
    SastRule {
        rule_id: "SAST_UNSAFE_DESERIALIZE",
        severity: "high",
        pattern: r"(?:pickle\.loads?\s*\(|yaml\.load\s*\([^,\n)]*\)\s*$)",
        message: "Potentially unsafe deserialization call.",
    },
    SastRule {
        rule_id: "SAST_SHELL_EXEC_SINK",
        severity: "medium",
        pattern: r"(?:subprocess\.\w+\([^)\n]*shell\s*=\s*True|\bos\.system\s*\()",
        message: "Shell execution sink; validate inputs strictly or pass argv array without shell=True.",
    },
    SastRule {
        rule_id: "SAST_DOM_XSS_SINK",
        severity: "medium",
        pattern: r"(?:dangerouslySetInnerHTML|\.innerHTML\s*=)",
        message: "HTML injection sink; verify input sanitization or use textContent.",
    },
    SastRule {
        rule_id: "SAST_DYNAMIC_EVAL",
        severity: "medium",
        pattern: r"(?:^|[^A-Za-z0-9_])(?:eval\s*\(|new\s+Function\s*\()",
        message: "Dynamic code evaluation sink.",
    },
    SastRule {
        rule_id: "SAST_FAIL_OPEN_AUTH",
        severity: "high",
        pattern: r"(?i)except[^\n:]*:\s*return\s+True\b",
        message: "Exception handler returns True (potential fail-open security check).",
    },
];

fn sast_regex_set() -> &'static RegexSet {
    static SET: OnceLock<RegexSet> = OnceLock::new();
    SET.get_or_init(|| RegexSet::new(SAST_RULES.iter().map(|r| r.pattern)).unwrap())
}

fn is_comment_line(trimmed: &str) -> bool {
    trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with("<!--")
}

fn is_code_ext(ext: &str) -> bool {
    matches!(
        ext,
        "js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" | "py" | "rs" | "go" | "java" | "kt" | "cs" | "rb" | "php"
    )
}

fn is_text_scannable_ext(ext: &str) -> bool {
    is_code_ext(ext)
        || matches!(
            ext,
            "json" | "yaml" | "yml" | "toml" | "env" | "txt" | "log" | "md" | "html" | "htm" | "xml" | "ini" | "cfg" | "conf" | "properties" | "pem" | "key" | "sh" | "ps1" | "bat" | "sql" | "csv" | "svg"
        )
}

fn is_archive_ext(ext: &str) -> bool {
    matches!(ext, "zip" | "apk" | "ipk" | "jar" | "crx" | "whl" | "xpi")
}

fn is_sensitive_filename(rel_lower: &str) -> bool {
    let fname = rel_lower.rsplit('/').next().unwrap_or(rel_lower);
    if matches!(fname, ".env.example" | ".env.sample" | ".env.template" | ".env.dist") {
        return false;
    }
    if fname == ".env" || fname.starts_with(".env.") {
        return true;
    }
    if rel_lower.contains("/.git/") || rel_lower.starts_with(".git/") {
        return true;
    }
    if matches!(fname, "id_rsa" | "id_ed25519" | "id_dsa" | "id_ecdsa" | "credentials.json") {
        return true;
    }
    let ext = fname.rsplit('.').next().unwrap_or("");
    matches!(ext, "pem" | "key" | "p12" | "pfx" | "jks" | "keystore" | "sqlite" | "sqlite3" | "db")
}

fn is_zip_slip_path(entry_name: &str) -> bool {
    if entry_name.contains('\0') {
        return true;
    }
    let norm = entry_name.replace('\\', "/");
    if norm.starts_with('/') || norm.to_lowercase().contains("::$data") {
        return true;
    }
    if norm.len() >= 2 && norm.as_bytes()[0].is_ascii_alphabetic() && norm.as_bytes()[1] == b':' {
        return true;
    }
    norm.split('/').any(|seg| seg == "..")
}

fn scan_text_blob(
    rel_file: &str,
    text: &str,
    check_dev_paths: bool,
    check_sast: bool,
) -> Vec<SecurityFinding> {
    let mut out = Vec::new();
    for (rule_id, severity, line, masked) in find_secret_matches_in_text(text) {
        let msg = format!("Detected {rule_id} in '{rel_file}' (redacted: {masked}).");
        out.push(SecurityFinding {
            rule_id: rule_id.to_string(),
            severity: severity.to_string(),
            file: rel_file.to_string(),
            line,
            message: msg,
            masked_excerpt: masked.clone(),
            fingerprint: fingerprint_for(rule_id, rel_file, &masked),
        });
    }
    if check_dev_paths {
        for (line, masked) in find_dev_home_paths(text) {
            out.push(SecurityFinding {
                rule_id: "DEV_HOME_PATH_LEAK".to_string(),
                severity: "critical".to_string(),
                file: rel_file.to_string(),
                line,
                message: format!("Output exposes local developer home path ({masked})."),
                masked_excerpt: masked.clone(),
                fingerprint: fingerprint_for("DEV_HOME_PATH_LEAK", rel_file, &masked),
            });
        }
    }
    if check_sast {
        let set = sast_regex_set();
        if set.is_match(text) {
            for (idx, line) in text.lines().enumerate() {
                let trimmed = line.trim();
                if is_comment_line(trimmed) {
                    continue;
                }
                let matches = set.matches(line);
                if !matches.matched_any() {
                    continue;
                }
                for r_idx in matches.iter() {
                    let rule = &SAST_RULES[r_idx];
                    let snippet: String = trimmed.chars().take(60).collect();
                    out.push(SecurityFinding {
                        rule_id: rule.rule_id.to_string(),
                        severity: rule.severity.to_string(),
                        file: rel_file.to_string(),
                        line: idx + 1,
                        message: rule.message.to_string(),
                        masked_excerpt: snippet.clone(),
                        fingerprint: fingerprint_for(rule.rule_id, rel_file, &snippet),
                    });
                }
            }
        }
    }
    out
}

fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn inspect_zip_archive(
    archive_path: &Path,
    archive_rel: &str,
) -> (Vec<SecurityFinding>, bool, Vec<(String, String)>) {
    let mut findings = Vec::new();
    let mut deflate_texts = Vec::new();
    let Ok(bytes) = fs::read(archive_path) else {
        return (findings, false, deflate_texts);
    };
    if bytes.len() < 22 {
        return (findings, false, deflate_texts);
    }
    let search_start = bytes.len().saturating_sub(65_557);
    let mut eocd_off = None;
    for i in (search_start..=bytes.len() - 22).rev() {
        if read_u32_le(&bytes, i) == Some(0x0605_4b50) {
            eocd_off = Some(i);
            break;
        }
    }
    let Some(eocd) = eocd_off else {
        return (findings, false, deflate_texts);
    };
    let Some(total_entries) = read_u16_le(&bytes, eocd + 10) else {
        return (findings, false, deflate_texts);
    };
    let Some(cd_size) = read_u32_le(&bytes, eocd + 12) else {
        return (findings, false, deflate_texts);
    };
    let Some(cd_offset) = read_u32_le(&bytes, eocd + 16) else {
        return (findings, false, deflate_texts);
    };

    let mut pos = cd_offset as usize;
    let cd_end = pos.saturating_add(cd_size as usize).min(bytes.len());
    let mut total_uncomp = 0usize;
    let mut has_deflate_text = false;

    for _ in 0..total_entries {
        if pos + 46 > cd_end || read_u32_le(&bytes, pos) != Some(0x0201_4b50) {
            break;
        }
        let method = read_u16_le(&bytes, pos + 10).unwrap_or(0);
        let comp_size = read_u32_le(&bytes, pos + 20).unwrap_or(0) as u64;
        let uncomp_size = read_u32_le(&bytes, pos + 24).unwrap_or(0) as u64;
        let name_len = read_u16_le(&bytes, pos + 28).unwrap_or(0) as usize;
        let extra_len = read_u16_le(&bytes, pos + 30).unwrap_or(0) as usize;
        let comment_len = read_u16_le(&bytes, pos + 32).unwrap_or(0) as usize;
        let local_off = read_u32_le(&bytes, pos + 42).unwrap_or(0) as usize;

        let name_start = pos + 46;
        let name_end = (name_start + name_len).min(bytes.len());
        let entry_name = String::from_utf8_lossy(&bytes[name_start..name_end]).to_string();
        let entry_label = format!("{archive_rel}!{entry_name}");
        pos = name_end + extra_len + comment_len;

        if is_zip_slip_path(&entry_name) {
            findings.push(SecurityFinding {
                rule_id: "ARCHIVE_ZIP_SLIP".to_string(),
                severity: "critical".to_string(),
                file: entry_label.clone(),
                line: 0,
                message: format!("Archive entry '{entry_name}' escapes extraction root (zip-slip)."),
                masked_excerpt: entry_name.chars().take(60).collect(),
                fingerprint: fingerprint_for("ARCHIVE_ZIP_SLIP", archive_rel, &entry_name),
            });
        }
        if is_sensitive_filename(&entry_name.replace('\\', "/").to_lowercase()) {
            findings.push(SecurityFinding {
                rule_id: "ARCHIVE_SENSITIVE_FILE".to_string(),
                severity: "critical".to_string(),
                file: entry_label.clone(),
                line: 0,
                message: format!("Sensitive file '{entry_name}' bundled inside release archive."),
                masked_excerpt: entry_name.chars().take(60).collect(),
                fingerprint: fingerprint_for("ARCHIVE_SENSITIVE_FILE", archive_rel, &entry_name),
            });
        }

        if comp_size > 0 && uncomp_size / comp_size > MAX_ARCHIVE_RATIO {
            continue;
        }
        let ext = entry_name
            .rsplit('.')
            .next()
            .unwrap_or("")
            .to_lowercase();
        let is_text = is_text_scannable_ext(&ext)
            || entry_name.rsplit('/').next().unwrap_or("").starts_with(".env");

        if method == 0 && is_text && uncomp_size as usize <= MAX_ARCHIVE_ENTRY_BYTES {
            if total_uncomp + uncomp_size as usize > MAX_ARCHIVE_TOTAL_BYTES {
                continue;
            }
            if local_off + 30 <= bytes.len() && read_u32_le(&bytes, local_off) == Some(0x0403_4b50) {
                let l_name = read_u16_le(&bytes, local_off + 26).unwrap_or(0) as usize;
                let l_extra = read_u16_le(&bytes, local_off + 28).unwrap_or(0) as usize;
                let d_start = local_off + 30 + l_name + l_extra;
                let d_end = d_start.saturating_add(uncomp_size as usize).min(bytes.len());
                if d_start < d_end {
                    let txt = String::from_utf8_lossy(&bytes[d_start..d_end]).to_string();
                    total_uncomp += txt.len();
                    findings.extend(scan_text_blob(&entry_label, &txt, true, false));
                    deflate_texts.push((entry_label, txt));
                }
            }
        } else if method == 8 && is_text {
            has_deflate_text = true;
        }
    }

    let mut deflate_scanned = false;
    if has_deflate_text {
        if let Some(entries) = read_deflate_entries_with_python(archive_path) {
            deflate_scanned = true;
            for (ename, txt) in entries {
                let label = format!("{archive_rel}!{ename}");
                findings.extend(scan_text_blob(&label, &txt, true, false));
                deflate_texts.push((label, txt));
            }
        }
    }
    (findings, deflate_scanned, deflate_texts)
}

fn read_deflate_entries_with_python(archive_path: &Path) -> Option<Vec<(String, String)>> {
    let py_script = r#"
import json, sys, zipfile
p = sys.argv[1]
max_entry = 2 * 1024 * 1024
max_total = 32 * 1024 * 1024
max_ratio = 50
exts = {"js","mjs","cjs","ts","tsx","jsx","py","rs","go","java","kt","cs","rb","php","json","yaml","yml","toml","env","txt","log","md","html","htm","xml","ini","cfg","conf","properties","pem","key","sh","ps1","bat","sql","csv","svg"}
out = []
total = 0
with zipfile.ZipFile(p, "r") as zf:
    for info in zf.infolist():
        if info.is_dir() or info.compress_type != zipfile.ZIP_DEFLATED:
            continue
        name = info.filename
        base = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
        ext = base.rsplit(".", 1)[-1] if "." in base else ""
        if ext not in exts and not base.startswith(".env"):
            continue
        if info.file_size > max_entry or total + info.file_size > max_total:
            continue
        if info.compress_size > 0 and (info.file_size / info.compress_size) > max_ratio:
            continue
        raw = zf.read(info)
        total += len(raw)
        out.append([name, raw.decode("utf-8", errors="ignore")])
print(json.dumps(out))
"#;
    for py_bin in ["python", "python3"] {
        let out = Command::new(py_bin)
            .arg("-c")
            .arg(py_script)
            .arg(archive_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output();
        if let Ok(o) = out {
            if o.status.success() {
                if let Ok(pairs) = serde_json::from_slice::<Vec<(String, String)>>(&o.stdout) {
                    return Some(pairs);
                }
            }
        }
    }
    None
}

fn extract_manifest_posture(path: &Path) -> Option<ManifestPosture> {
    let fname = path.file_name()?.to_str()?.to_lowercase();
    if fname != "manifest.json" {
        return None;
    }
    let raw = fs::read_to_string(path).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    // Restrict to WebExtension / Chrome Extension manifests
    if val.get("manifest_version").is_none() {
        return None;
    }
    let str_list = |key: &str| -> Vec<String> {
        val.get(key)
            .and_then(|v| v.as_array())
            .map(|arr| {
                let mut set = BTreeSet::new();
                for item in arr {
                    if let Some(s) = item.as_str() {
                        set.insert(s.to_string());
                    }
                }
                set.into_iter().collect()
            })
            .unwrap_or_default()
    };
    let csp = val.get("content_security_policy").map(|v| {
        if let Some(s) = v.as_str() {
            s.to_string()
        } else {
            serde_json::to_string(v).unwrap_or_default()
        }
    });
    Some(ManifestPosture {
        permissions: str_list("permissions"),
        host_permissions: str_list("host_permissions"),
        optional_permissions: str_list("optional_permissions"),
        csp,
    })
}

fn compare_manifests(
    current: &BTreeMap<String, ManifestPosture>,
    baseline: &SecurityBaseline,
) -> Vec<SecurityFinding> {
    let mut findings = Vec::new();
    for (rel, cur) in current {
        let Some(base) = baseline.manifests.get(rel) else {
            continue;
        };
        let check_added = |kind: &str, now: &[String], prev: &[String], out: &mut Vec<SecurityFinding>| {
            let prev_set: BTreeSet<String> = prev.iter().map(|s| s.to_lowercase()).collect();
            for perm in now {
                let pl = perm.to_lowercase();
                if !prev_set.contains(&pl) {
                    let is_high_risk = HIGH_RISK_PERMISSIONS.iter().any(|h| *h == pl);
                    let sev = if is_high_risk { "critical" } else { "high" };
                    out.push(SecurityFinding {
                        rule_id: "PERMISSION_ESCALATION".to_string(),
                        severity: sev.to_string(),
                        file: rel.clone(),
                        line: 0,
                        message: format!(
                            "New {kind} permission '{perm}' added beyond locked security baseline."
                        ),
                        masked_excerpt: perm.clone(),
                        fingerprint: fingerprint_for("PERMISSION_ESCALATION", rel, &format!("{kind}:{pl}")),
                    });
                }
            }
        };
        check_added("permissions", &cur.permissions, &base.permissions, &mut findings);
        check_added("host_permissions", &cur.host_permissions, &base.host_permissions, &mut findings);
        if let Some(cur_csp) = &cur.csp {
            let base_csp = base.csp.as_deref().unwrap_or("").to_lowercase();
            let cur_low = cur_csp.to_lowercase();
            if cur_low.contains("unsafe-eval") && !base_csp.contains("unsafe-eval") {
                findings.push(SecurityFinding {
                    rule_id: "CSP_WEAKENED".to_string(),
                    severity: "critical".to_string(),
                    file: rel.clone(),
                    line: 0,
                    message: "Content-Security-Policy weakened with 'unsafe-eval'.".to_string(),
                    masked_excerpt: "unsafe-eval".to_string(),
                    fingerprint: fingerprint_for("CSP_WEAKENED", rel, "unsafe-eval"),
                });
            }
        }
    }
    findings
}

fn default_output_targets(project_root: &Path) -> Vec<String> {
    let candidates = ["dist", "build", "out", "release", "public"];
    let found: Vec<String> = candidates
        .iter()
        .filter(|d| project_root.join(d).exists())
        .map(|s| s.to_string())
        .collect();
    if found.is_empty() {
        vec![".".to_string()]
    } else {
        found
    }
}

fn is_output_like_target(rel: &str) -> bool {
    let low = rel.replace('\\', "/").to_lowercase();
    let trimmed = low.trim_start_matches("./").trim_end_matches('/');
    !trimmed.is_empty()
        && trimmed != "."
        && matches!(
            trimmed.split('/').next().unwrap_or(""),
            "dist" | "build" | "out" | "release" | "public" | "artifacts"
        )
}

pub struct ScanOutputReport {
    pub raw_findings: Vec<SecurityFinding>,
    pub blocking: Vec<SecurityFinding>,
    pub warnings: Vec<SecurityFinding>,
    pub baseline_suppressed: usize,
    pub manifests: BTreeMap<String, ManifestPosture>,
    pub files_scanned: usize,
    pub archives_scanned: usize,
    pub zip_deflate_scanned: bool,
    pub duration_ms: u64,
}

pub fn scan_output_internal(
    project_root: &Path,
    targets: &[String],
    include_source: bool,
    strict: bool,
    enforce_baseline: bool,
) -> Result<ScanOutputReport> {
    let t0 = Instant::now();
    let eff_targets = if targets.is_empty() {
        default_output_targets(project_root)
    } else {
        targets.to_vec()
    };

    let mut work_items: Vec<(PathBuf, bool)> = Vec::new();
    let mut seen_paths = BTreeSet::new();

    for t in &eff_targets {
        let abs = if Path::new(t).is_absolute() {
            PathBuf::from(t)
        } else {
            project_root.join(t)
        };
        if !abs.exists() {
            continue;
        }
        let explicit_out = t != "." && t != "./" || is_output_like_target(t);
        if abs.is_file() {
            if seen_paths.insert(abs.clone()) {
                work_items.push((abs, explicit_out));
            }
            continue;
        }
        for entry in WalkDir::new(&abs)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                let name = e.file_name().to_string_lossy();
                if e.file_type().is_dir() && is_ignored_dir(&name) {
                    return false;
                }
                if e.file_type().is_dir() && name == ".testlab" {
                    return false;
                }
                true
            })
            .filter_map(|e| e.ok())
        {
            if entry.file_type().is_file() && seen_paths.insert(entry.path().to_path_buf()) {
                let rel = normalize_rel_path(project_root, entry.path());
                let is_out = explicit_out || is_output_like_target(&rel);
                work_items.push((entry.path().to_path_buf(), is_out));
            }
        }
    }

    let mut manifests = BTreeMap::new();
    for (p, _) in &work_items {
        if let Some(m) = extract_manifest_posture(p) {
            manifests.insert(normalize_rel_path(project_root, p), m);
        }
    }

    let per_file: Vec<(Vec<SecurityFinding>, usize, usize, bool)> = work_items
        .par_iter()
        .map(|(p, is_out)| {
            let rel = normalize_rel_path(project_root, p);
            let rel_low = rel.to_lowercase();
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_lowercase();
            let mut fs_findings = Vec::new();
            let mut scanned = 0usize;
            let mut archives = 0usize;
            let mut deflate_ok = false;

            if is_archive_ext(&ext) {
                archives = 1;
                let (af, dok, _) = inspect_zip_archive(p, &rel);
                deflate_ok = dok;
                fs_findings.extend(af);
                return (fs_findings, scanned, archives, deflate_ok);
            }

            if *is_out && is_sensitive_filename(&rel_low) {
                fs_findings.push(SecurityFinding {
                    rule_id: "SENSITIVE_OUTPUT_FILE".to_string(),
                    severity: "critical".to_string(),
                    file: rel.clone(),
                    line: 0,
                    message: format!("Sensitive file '{rel}' present inside output directory."),
                    masked_excerpt: rel.rsplit('/').next().unwrap_or(&rel).to_string(),
                    fingerprint: fingerprint_for("SENSITIVE_OUTPUT_FILE", &rel, "file"),
                });
            }
            if *is_out && ext == "map" {
                fs_findings.push(SecurityFinding {
                    rule_id: "SOURCEMAP_IN_OUTPUT".to_string(),
                    severity: "medium".to_string(),
                    file: rel.clone(),
                    line: 0,
                    message: format!("Production source map '{rel}' exposes original source code."),
                    masked_excerpt: rel.rsplit('/').next().unwrap_or(&rel).to_string(),
                    fingerprint: fingerprint_for("SOURCEMAP_IN_OUTPUT", &rel, "map"),
                });
            }

            let is_test = rel_low.contains("/tests/")
                || rel_low.starts_with("tests/")
                || rel_low.contains("_test.")
                || rel_low.contains(".test.")
                || rel_low.contains(".spec.");
            let should_scan_text = is_text_scannable_ext(&ext)
                || p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with(".env"))
                    .unwrap_or(false);
            if should_scan_text {
                if let Ok(meta) = fs::metadata(p) {
                    if meta.len() <= MAX_TEXT_SCAN_BYTES {
                        if let Ok(txt) = fs::read_to_string(p) {
                            scanned = 1;
                            let do_sast = include_source && is_code_ext(&ext) && !is_test;
                            let check_dev_paths = *is_out;
                            let mut hits = scan_text_blob(&rel, &txt, check_dev_paths, do_sast);
                            // Test fixtures outside output dirs often embed dummy PEM headers;
                            // warn in Standard mode while still blocking in Strict mode and outputs.
                            if !*is_out && is_test {
                                for h in &mut hits {
                                    if h.rule_id == "SECRET_PRIVATE_KEY" {
                                        h.severity = "high".to_string();
                                    }
                                }
                            }
                            fs_findings.extend(hits);
                        }
                    }
                }
            }
            (fs_findings, scanned, archives, deflate_ok)
        })
        .collect();

    let mut raw_findings = Vec::new();
    let mut files_scanned = 0usize;
    let mut archives_scanned = 0usize;
    let mut zip_deflate_scanned = false;
    for (ff, sc, ar, dok) in per_file {
        raw_findings.extend(ff);
        files_scanned += sc;
        archives_scanned += ar;
        if dok {
            zip_deflate_scanned = true;
        }
    }

    // Directly inspect .git/config (tiny single file, no history walk) for plaintext remote credentials.
    let git_cfg_path = project_root.join(".git").join("config");
    if git_cfg_path.is_file() {
        if let Ok(cfg_txt) = fs::read_to_string(&git_cfg_path) {
            static GIT_CRED_RE: OnceLock<Regex> = OnceLock::new();
            let re = GIT_CRED_RE.get_or_init(|| {
                Regex::new(r"(?i)https?://([^/\s@]+)@([^\s/]+/[^\s]+)").unwrap()
            });
            for (idx, line) in cfg_txt.lines().enumerate() {
                if let Some(cap) = re.captures(line) {
                    let cred = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                    let host_path = cap.get(2).map(|m| m.as_str()).unwrap_or("");
                    if cred.is_empty() || is_placeholder_value(cred) {
                        continue;
                    }
                    let masked = mask_secret(cred);
                    raw_findings.push(SecurityFinding {
                        rule_id: "GIT_REMOTE_CREDENTIAL_LEAK".to_string(),
                        severity: "critical".to_string(),
                        file: ".git/config".to_string(),
                        line: idx + 1,
                        message: format!(
                            "Embedded credential detected in Git remote URL (redacted: https://{masked}@{host_path}). Rotate the token and use credential helper (e.g. `gh auth setup-git`)."
                        ),
                        masked_excerpt: masked.clone(),
                        fingerprint: fingerprint_for("GIT_REMOTE_CREDENTIAL_LEAK", ".git/config", &masked),
                    });
                }
            }
        }
    }

    let baseline_opt = if enforce_baseline {
        load_security_baseline(project_root)
    } else {
        None
    };
    if let Some(ref base) = baseline_opt {
        raw_findings.extend(compare_manifests(&manifests, base));
    }

    let accepted: BTreeSet<String> = baseline_opt
        .as_ref()
        .map(|b| b.accepted_fingerprints.iter().cloned().collect())
        .unwrap_or_default();

    let mut blocking = Vec::new();
    let mut warnings = Vec::new();
    let mut baseline_suppressed = 0usize;

    for f in &raw_findings {
        if f.rule_id != "PERMISSION_ESCALATION"
            && f.rule_id != "CSP_WEAKENED"
            && accepted.contains(&f.fingerprint)
        {
            baseline_suppressed += 1;
            continue;
        }
        let is_block = if strict {
            matches!(f.severity.as_str(), "critical" | "high" | "medium")
        } else {
            f.severity == "critical"
        };
        if is_block {
            blocking.push(f.clone());
        } else {
            warnings.push(f.clone());
        }
    }

    Ok(ScanOutputReport {
        raw_findings,
        blocking,
        warnings,
        baseline_suppressed,
        manifests,
        files_scanned,
        archives_scanned,
        zip_deflate_scanned,
        duration_ms: t0.elapsed().as_millis() as u64,
    })
}

pub fn write_sarif_report(path: &Path, findings: &[SecurityFinding]) -> Result<()> {
    let mut rule_ids = BTreeSet::new();
    let mut rules_json = Vec::new();
    let mut results_json = Vec::new();

    for f in findings {
        if rule_ids.insert(f.rule_id.clone()) {
            rules_json.push(json!({
                "id": f.rule_id,
                "shortDescription": { "text": f.rule_id },
                "defaultConfiguration": {
                    "level": if f.severity == "critical" || f.severity == "high" { "error" } else { "warning" }
                }
            }));
        }
        results_json.push(json!({
            "ruleId": f.rule_id,
            "level": if f.severity == "critical" || f.severity == "high" { "error" } else { "warning" },
            "message": { "text": f.message },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": f.file.replace('\\', "/") },
                    "region": { "startLine": f.line.max(1) }
                }
            }],
            "partialFingerprints": { "testlabFingerprint": f.fingerprint }
        }));
    }

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "TestLab",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules_json
                }
            },
            "results": results_json
        }]
    });
    atomic_write_bytes(path, serde_json::to_string_pretty(&sarif)?.as_bytes())
}

fn url_encode_simple(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn encode_b64(input: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn run_canary_check(
    project_root: &Path,
    targets: &[String],
    canaries: &[String],
    command: Option<&str>,
) -> Result<Value> {
    if canaries.is_empty() {
        bail!("lab_security canary_check requires at least one canary string in 'canaries'");
    }
    let variants: Vec<(String, String, &'static str)> = canaries
        .iter()
        .filter(|c| !c.trim().is_empty())
        .flat_map(|c| {
            let masked = mask_secret(c);
            let url_enc = url_encode_simple(c);
            let b64 = encode_b64(c.as_bytes());
            let mut v = vec![(c.clone(), masked.clone(), "plain")];
            if url_enc != *c {
                v.push((url_enc, masked.clone(), "url_encoded"));
            }
            v.push((b64, masked, "base64"));
            v
        })
        .collect();

    let mut leaks: Vec<Value> = Vec::new();
    let check_blob = |src: &str, text: &str, out: &mut Vec<Value>| {
        for (needle, masked, enc) in &variants {
            if text.contains(needle.as_str()) {
                out.push(json!({
                    "source": src,
                    "encoding": enc,
                    "canary_masked": masked
                }));
            }
        }
    };

    if let Some(cmd) = command.map(str::trim).filter(|s| !s.is_empty()) {
        let envs = vec![("TESTLAB_CANARY_SECRET", canaries.join(","))];
        let out = run_command_capture(project_root, cmd, &envs)?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        check_blob("command:stdout", &stdout, &mut leaks);
        check_blob("command:stderr", &stderr, &mut leaks);
    }

    let eff_targets = if targets.is_empty() {
        default_output_targets(project_root)
    } else {
        targets.to_vec()
    };
    let mut files_checked = 0usize;
    for t in &eff_targets {
        let abs = if Path::new(t).is_absolute() {
            PathBuf::from(t)
        } else {
            project_root.join(t)
        };
        if !abs.exists() {
            continue;
        }
        let iter: Vec<PathBuf> = if abs.is_file() {
            vec![abs]
        } else {
            WalkDir::new(&abs)
                .follow_links(false)
                .into_iter()
                .filter_entry(|e| {
                    e.depth() == 0
                        || (!is_ignored_dir(&e.file_name().to_string_lossy())
                            && e.file_name() != ".testlab")
                })
                .filter_map(|e| e.ok())
                .filter(|e| e.file_type().is_file())
                .map(|e| e.path().to_path_buf())
                .collect()
        };
        for p in iter {
            let rel = normalize_rel_path(project_root, &p);
            let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("").to_lowercase();
            if is_archive_ext(&ext) {
                let (_, _, texts) = inspect_zip_archive(&p, &rel);
                for (label, txt) in texts {
                    files_checked += 1;
                    check_blob(&label, &txt, &mut leaks);
                }
            } else if let Ok(meta) = fs::metadata(&p) {
                if meta.len() <= MAX_TEXT_SCAN_BYTES {
                    if let Ok(txt) = fs::read_to_string(&p) {
                        files_checked += 1;
                        check_blob(&rel, &txt, &mut leaks);
                    }
                }
            }
        }
    }

    let passed = leaks.is_empty();
    if lab_exists(project_root) {
        let _ = append_audit(
            project_root,
            if passed { "SECURITY_CANARY_PASS" } else { "SECURITY_CANARY_FAIL" },
            None,
            &format!("canaries={} files={} leaks={}", canaries.len(), files_checked, leaks.len()),
            "security",
        );
    }
    Ok(json!({
        "status": if passed { "PASS" } else { "FAIL" },
        "canaries_checked": canaries.len(),
        "files_checked": files_checked,
        "leak_count": leaks.len(),
        "leaks": leaks.into_iter().take(20).collect::<Vec<_>>()
    }))
}

fn tool_exists(bin: &str) -> bool {
    let checker = if cfg!(windows) { "where" } else { "which" };
    Command::new(checker)
        .arg(bin)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn run_audit_deps(project_root: &Path) -> Result<Value> {
    let lockfiles = [
        ("Cargo.lock", "cargo-audit"),
        ("package-lock.json", "npm"),
        ("requirements.txt", "pip-audit"),
        ("pnpm-lock.yaml", "osv-scanner"),
        ("yarn.lock", "osv-scanner"),
        ("go.sum", "osv-scanner"),
    ];
    let present: Vec<(&str, &str)> = lockfiles
        .iter()
        .copied()
        .filter(|(lf, _)| project_root.join(lf).is_file())
        .collect();
    if present.is_empty() {
        return Ok(json!({
            "status": "SKIPPED_NO_LOCKFILE",
            "results": []
        }));
    }

    let has_osv = tool_exists("osv-scanner");
    let has_trivy = tool_exists("trivy");
    let mut results: Vec<DepToolResult> = Vec::new();
    let mut any_fail = false;
    let mut any_ran = false;

    for (lf, preferred) in &present {
        let cmd_opt = if has_osv {
            Some(("osv-scanner", format!("osv-scanner scan source --lockfile={lf}")))
        } else if *preferred == "cargo-audit" && tool_exists("cargo-audit") {
            Some(("cargo-audit", "cargo audit".to_string()))
        } else if *preferred == "npm" && tool_exists("npm") {
            Some(("npm", "npm audit --omit=dev --audit-level=high".to_string()))
        } else if *preferred == "pip-audit" && tool_exists("pip-audit") {
            Some(("pip-audit", format!("pip-audit -r {lf}")))
        } else if has_trivy {
            Some(("trivy", format!("trivy fs --severity HIGH,CRITICAL --exit-code 1 .")))
        } else {
            None
        };

        let Some((tool, cmd)) = cmd_opt else {
            results.push(DepToolResult {
                tool: preferred.to_string(),
                lockfile: lf.to_string(),
                status: "SKIPPED_TOOL_NOT_INSTALLED".to_string(),
                detail: format!("Neither osv-scanner, trivy, nor {preferred} is installed on PATH."),
            });
            continue;
        };

        any_ran = true;
        let out = run_command_capture(project_root, &cmd, &[]);
        match out {
            Ok(o) if o.status.success() => {
                results.push(DepToolResult {
                    tool: tool.to_string(),
                    lockfile: lf.to_string(),
                    status: "PASS".to_string(),
                    detail: format!("'{cmd}' exited 0"),
                });
            }
            Ok(o) => {
                any_fail = true;
                let txt = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                );
                let tail: String = txt.lines().rev().take(8).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join(" | ");
                results.push(DepToolResult {
                    tool: tool.to_string(),
                    lockfile: lf.to_string(),
                    status: "FAIL".to_string(),
                    detail: tail.chars().take(400).collect(),
                });
            }
            Err(e) => {
                results.push(DepToolResult {
                    tool: tool.to_string(),
                    lockfile: lf.to_string(),
                    status: "WARN".to_string(),
                    detail: format!("failed to execute '{cmd}': {e}"),
                });
            }
        }
    }

    let status = if any_fail {
        "FAIL"
    } else if !any_ran {
        "SKIPPED_TOOL_NOT_INSTALLED"
    } else {
        "PASS"
    };
    Ok(json!({
        "status": status,
        "results": results
    }))
}

pub fn handle_security_action(
    project_root: &Path,
    action: &str,
    targets: &[String],
    include_source: bool,
    strict_override: Option<bool>,
    sarif_path: Option<&str>,
    canaries: &[String],
    command: Option<&str>,
    enforce_baseline: bool,
) -> Result<Value> {
    let strict = strict_override.unwrap_or_else(|| {
        crate::storage::load_manifest(project_root)
            .map(|m| m.strict_anti_cheat)
            .unwrap_or(false)
    });

    match action {
        "scan_output" => {
            let report = scan_output_internal(
                project_root,
                targets,
                include_source,
                strict,
                enforce_baseline,
            )?;
            let mut sarif_out = None;
            if let Some(sp) = sarif_path.map(str::trim).filter(|s| !s.is_empty()) {
                let p = if Path::new(sp).is_absolute() {
                    PathBuf::from(sp)
                } else {
                    project_root.join(sp)
                };
                write_sarif_report(&p, &report.raw_findings)?;
                sarif_out = Some(normalize_rel_path(project_root, &p));
            }
            let passed = report.blocking.is_empty();
            if lab_exists(project_root) {
                let mut st = load_state(project_root);
                st.last_security_at = Some(Utc::now());
                st.last_security_passed = Some(passed);
                let _ = save_state(project_root, &st);
                let _ = append_audit(
                    project_root,
                    if passed { "SECURITY_SCAN_PASS" } else { "SECURITY_SCAN_FAIL" },
                    None,
                    &format!(
                        "blocking={} warnings={} suppressed={} files={} archives={}",
                        report.blocking.len(),
                        report.warnings.len(),
                        report.baseline_suppressed,
                        report.files_scanned,
                        report.archives_scanned
                    ),
                    "security",
                );
            }
            Ok(json!({
                "status": if passed { "PASS" } else { "FAIL" },
                "profile": if strict { "strict" } else { "standard" },
                "files_scanned": report.files_scanned,
                "archives_scanned": report.archives_scanned,
                "zip_deflate_scanned": report.zip_deflate_scanned,
                "duration_ms": report.duration_ms,
                "blocking_count": report.blocking.len(),
                "warning_count": report.warnings.len(),
                "baseline_suppressed": report.baseline_suppressed,
                "sarif_path": sarif_out,
                "findings": report.blocking.into_iter().take(40).collect::<Vec<_>>(),
                "warnings": report.warnings.into_iter().take(30).collect::<Vec<_>>()
            }))
        }
        "baseline" => {
            if !lab_exists(project_root) {
                bail!("TestLab not initialized here; call lab_init first.");
            }
            let report = scan_output_internal(project_root, targets, include_source, strict, false)?;
            let critical_secrets: Vec<&SecurityFinding> = report
                .raw_findings
                .iter()
                .filter(|f| f.severity == "critical")
                .collect();
            if !critical_secrets.is_empty() {
                let rules: Vec<&str> = critical_secrets.iter().map(|f| f.rule_id.as_str()).collect();
                bail!(
                    "BASELINE_REFUSED: cannot suppress {} CRITICAL security finding(s) ({}). Fix them before locking baseline.",
                    critical_secrets.len(),
                    rules.join(", ")
                );
            }
            let accepted: Vec<String> = report
                .raw_findings
                .iter()
                .map(|f| f.fingerprint.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let baseline = SecurityBaseline {
                schema_version: 1,
                updated_at: Utc::now().to_rfc3339(),
                accepted_fingerprints: accepted.clone(),
                manifests: report.manifests.clone(),
            };
            save_security_baseline(project_root, &baseline)?;
            let mut st = load_state(project_root);
            st.last_security_at = Some(Utc::now());
            st.last_security_passed = Some(true);
            let _ = save_state(project_root, &st);
            let _ = append_audit(
                project_root,
                "SECURITY_BASELINE_SAVED",
                None,
                &format!("accepted={} manifests={}", accepted.len(), report.manifests.len()),
                "security",
            );
            Ok(json!({
                "status": "BASELINE_SAVED",
                "accepted_findings": accepted.len(),
                "locked_manifests": report.manifests.len()
            }))
        }
        "canary_check" => run_canary_check(project_root, targets, canaries, command),
        "audit_deps" => run_audit_deps(project_root),
        "status" => {
            let b = load_security_baseline(project_root);
            let st = load_state(project_root);
            Ok(json!({
                "baseline_exists": b.is_some(),
                "accepted_findings": b.as_ref().map(|x| x.accepted_fingerprints.len()).unwrap_or(0),
                "locked_manifests": b.as_ref().map(|x| x.manifests.len()).unwrap_or(0),
                "last_security_at": st.last_security_at,
                "last_security_passed": st.last_security_passed
            }))
        }
        _ => bail!("invalid lab_security action '{action}' (use scan_output|canary_check|audit_deps|baseline|status)"),
    }
}
