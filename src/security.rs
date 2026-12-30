use crate::models::SECURITY_BASELINE_FILE;
use crate::runner::run_command_capture;
use crate::scanner::is_ignored_dir;
use crate::storage::{
    append_audit, atomic_write_bytes, atomic_write_json, ensure_lab_dirs, is_path_inside_root,
    lab_exists, lab_root, load_state, normalize_rel_path, read_json, save_state, sha256_bytes,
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
    #[serde(default)]
    pub optional_host_permissions: Vec<String>,
    #[serde(default)]
    pub content_script_matches: Vec<String>,
    #[serde(default)]
    pub externally_connectable: Vec<String>,
    #[serde(default)]
    pub web_accessible_resources: Vec<String>,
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
    pub accepted_counts: BTreeMap<String, usize>,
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
        "yourpassword",
        "yourpasswd",
        "yourtoken",
        "yourpass",
        "yoursecret",
        "yourkey",
        "replace_",
        "replace-",
        "test_key",
        "fake_",
        "sample_",
        "todo",
        "xxxx",
        "localhost",
        "<user_home>",
        "<redacted",
        "<token>",
        "${",
        "env(",
        "process.env",
        "os.environ",
    ];
    if markers.iter().any(|m| low.contains(m)) {
        return true;
    }
    if matches!(
        low.as_str(),
        "12345678" | "123456789" | "1234567890" | "00000000" | "password" | "password123" | "pass1234"
    ) || low.chars().all(|c| matches!(c, '0' | 'x' | '*'))
    {
        return true;
    }
    let trimmed = val.trim();
    if low.contains("12345678")
        && !(trimmed.chars().any(|c| c.is_ascii_uppercase())
            && trimmed.chars().any(|c| c.is_ascii_lowercase()))
        && shannon_entropy(trimmed) < 3.5
    {
        return true;
    }
    if ["next_public_", "vite_", "react_app_", "public_"]
        .iter()
        .any(|p| low.starts_with(p))
    {
        return true;
    }
    if trimmed.len() >= 12
        && trimmed.contains('_')
        && trimmed
            .chars()
            .all(|c| c.is_ascii_uppercase() || c == '_')
    {
        return true;
    }
    false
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
        pattern: r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_GITHUB_TOKEN",
        severity: "critical",
        pattern: r"(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_GITLAB_TOKEN",
        severity: "critical",
        pattern: r"\bglpat-[A-Za-z0-9_\-]{20,}",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_HF_TOKEN",
        severity: "critical",
        pattern: r"\bhf_[A-Za-z0-9]{30,}",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_NPM_TOKEN",
        severity: "critical",
        pattern: r"\bnpm_[A-Za-z0-9]{36}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_PYPI_TOKEN",
        severity: "critical",
        pattern: r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_TELEGRAM_BOT_TOKEN",
        severity: "critical",
        pattern: r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_SENDGRID_KEY",
        severity: "critical",
        pattern: r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b",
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
        rule_id: "SECRET_SLACK_WEBHOOK",
        severity: "critical",
        pattern: r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_DISCORD_BOT_TOKEN",
        severity: "critical",
        pattern: r"\b[MN][A-Za-z0-9]{23,27}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,38}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_AZURE_STORAGE_KEY",
        severity: "critical",
        pattern: r"(?i)\bAccountKey=([A-Za-z0-9+/=]{40,90})(?:;|$|\s)",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_AWS_SECRET_KEY",
        severity: "critical",
        pattern: r#"(?i)aws_secret_access_key\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?"#,
        needs_entropy: true,
    },
    SecretRule {
        rule_id: "SECRET_HTTP_BASIC_AUTH_URL",
        severity: "critical",
        pattern: r"https?://[^:\s/'\x22@]+:[^\s/'\x22]{6,}@[A-Za-z0-9._\-]+(?::\d+)?(?:/[^\s'\x22]*)?",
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
        pattern: r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----|PuTTY-User-Key-File-[23]:",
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
        rule_id: "SECRET_BEARER_TOKEN",
        severity: "high",
        pattern: r#"(?i)authorization\s*[:=]\s*['"]?bearer\s+([A-Za-z0-9_\-\.]{24,})"#,
        needs_entropy: true,
    },
    SecretRule {
        rule_id: "SECRET_STRIPE_WEBHOOK",
        severity: "critical",
        pattern: r"\bwhsec_[A-Za-z0-9]{24,}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_SUPABASE_TOKEN",
        severity: "critical",
        pattern: r"\bsbp_[a-f0-9]{32,}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_LINEAR_KEY",
        severity: "critical",
        pattern: r"\blin_api_[A-Za-z0-9]{24,}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_NOTION_TOKEN",
        severity: "critical",
        pattern: r"\bntn_[A-Za-z0-9]{30,}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_TWILIO_KEY",
        severity: "high",
        pattern: r"\bSK[0-9a-f]{32}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_MAILGUN_KEY",
        severity: "critical",
        pattern: r"\bkey-[0-9a-f]{32}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_GCP_SERVICE_ACCOUNT",
        severity: "critical",
        pattern: r#""private_key_id"\s*:\s*"([0-9a-f]{32,48})""#,
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_NETRC_PASSWORD",
        severity: "critical",
        pattern: r#"(?i)\bmachine\s+\S+\s+login\s+\S+\s+password\s+([^\s'"<>]{8,})"#,
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_HIGH_ENTROPY",
        severity: "high",
        pattern: r#"(?i)(?:[A-Z0-9_]*(?:secret|api[_-]?key|access[_-]?token|_?auth[_-]?token|client[_-]?secret|private[_-]?key|api[_-]?token|openai[_-]?key|cloudflare[_-]?api[_-]?token|credential|dd[_-]?key|datadog[_-]?(?:api|app)[_-]?key)|password)\s*[:=]\s*['"]?([A-Za-z0-9+/=_\-]{20,})['"]?"#,
        needs_entropy: true,
    },
];

fn secret_regex_set() -> &'static regex::bytes::RegexSet {
    static SET: OnceLock<regex::bytes::RegexSet> = OnceLock::new();
    SET.get_or_init(|| {
        regex::bytes::RegexSetBuilder::new(SECRET_RULES.iter().map(|r| r.pattern))
            .unicode(false)
            .build()
            .expect("valid secret regex set")
    })
}

fn secret_regexes() -> &'static Vec<regex::bytes::Regex> {
    static RE: OnceLock<Vec<regex::bytes::Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        SECRET_RULES
            .iter()
            .map(|r| {
                regex::bytes::RegexBuilder::new(r.pattern)
                    .unicode(false)
                    .build()
                    .expect("valid secret regex")
            })
            .collect()
    })
}

fn is_sequential_dummy_secret(raw_val: &str) -> bool {
    let mut body = raw_val.trim();
    for pfx in [
        "sk-proj-",
        "sk-",
        "sk_live_",
        "sk_test_",
        "rk_live_",
        "rk_test_",
        "pk_live_",
        "pk_test_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "hf_",
        "npm_",
        "AIza",
        "xoxb-",
    ] {
        if let Some(rest) = body.strip_prefix(pfx) {
            body = rest;
            break;
        }
    }
    let bytes: Vec<u8> = body.bytes().map(|b| b.to_ascii_lowercase()).collect();
    if bytes.len() < 16 {
        return false;
    }
    let seq_pairs = bytes
        .windows(2)
        .filter(|w| w[0].is_ascii_alphanumeric() && w[1].is_ascii_alphanumeric() && w[0].abs_diff(w[1]) <= 1)
        .count();
    seq_pairs * 100 >= (bytes.len() - 1) * 70
}

/// Public helper reused by `redteam.rs` to find secrets in text with strict redaction.
/// Returns tuples `(rule_id, severity, line_1idx, masked_excerpt)`.
pub fn find_secret_matches_in_text(text: &str) -> Vec<(&'static str, &'static str, usize, String)> {
    find_secret_matches_in_text_opts(text, false)
}

pub fn find_secret_matches_in_text_opts(
    text: &str,
    is_test_non_output: bool,
) -> Vec<(&'static str, &'static str, usize, String)> {
    let set = secret_regex_set();
    let regs = secret_regexes();
    let mut hits = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    if set.is_match(text.as_bytes()) {
        for (idx, line) in lines.iter().enumerate() {
            let matches = set.matches(line.as_bytes());
            if !matches.matched_any() {
                continue;
            }
            for rule_idx in matches.iter() {
                let rule = &SECRET_RULES[rule_idx];
                for cap in regs[rule_idx].captures_iter(line.as_bytes()) {
                    let raw_val = cap
                        .get(1)
                        .or_else(|| cap.get(0))
                        .and_then(|m| std::str::from_utf8(m.as_bytes()).ok())
                        .unwrap_or("");
                    if rule.rule_id == "SECRET_NETRC_PASSWORD" {
                        if is_netrc_placeholder_pw(raw_val) {
                            continue;
                        }
                    }
                    if rule.rule_id == "SECRET_GCP_SERVICE_ACCOUNT"
                        && !(text.contains("service_account") || text.contains("client_email"))
                    {
                        continue;
                    }
                    let mut is_test_db_container_fixture = false;
                    if rule.rule_id == "SECRET_DB_URL_PASSWORD" {
                        let low = raw_val.to_lowercase();
                        if low.contains(":pass@")
                            || low.contains(":password@")
                            || low.contains(":${")
                            || low.contains(":<")
                        {
                            continue;
                        }
                        if let Some((creds, host_part)) = low.rsplit_once('@') {
                            let host = host_part.split(&[':', '/'][..]).next().unwrap_or(host_part);
                            let is_local = host == "localhost" || host == "127.0.0.1";
                            let is_container_host = matches!(
                                host,
                                "postgres" | "mysql" | "redis" | "mongo" | "mongodb" | "db" | "database"
                            );
                            let no_scheme = creds.split_once("://").map(|(_, r)| r).unwrap_or(creds);
                            let (user, pw) = no_scheme.split_once(':').unwrap_or(("", no_scheme));
                            if is_placeholder_value(pw) {
                                continue;
                            }
                            if is_local
                                && (pw.starts_with("pass")
                                    || pw.contains("test-password")
                                    || pw.contains("ci-test")
                                    || pw.ends_with("-password")
                                    || pw.ends_with("_password")
                                    || (!user.is_empty() && user == pw)
                                    || matches!(pw, "dev" | "test" | "postgres" | "root" | "admin" | "secret"))
                            {
                                continue;
                            }
                            if is_test_non_output
                                && (is_container_host
                                    || host.ends_with(".internal")
                                    || host.ends_with(".local")
                                    || host.ends_with(".test"))
                                && ((!user.is_empty() && user == pw)
                                    || pw.starts_with("hunter2")
                                    || matches!(
                                        pw,
                                        "secret" | "test" | "dev" | "pass" | "password" | "admin" | "postgres" | "root"
                                    ))
                            {
                                is_test_db_container_fixture = true;
                            }
                        }
                    }
                    if rule.rule_id == "SECRET_HTTP_BASIC_AUTH_URL" {
                        let low = raw_val.to_lowercase();
                        if low.contains(":<") || low.contains(":${") {
                            continue;
                        }
                        if let Some((creds, host_part)) = low.rsplit_once('@') {
                            let pw = creds.rsplit(':').next().unwrap_or("");
                            if is_placeholder_value(pw)
                                || (pw.starts_with('<') && pw.ends_with('>'))
                                || pw.starts_with("${")
                            {
                                continue;
                            }
                            let host = host_part.split(&[':', '/'][..]).next().unwrap_or(host_part);
                            let is_local_or_rfc2606 = host == "localhost"
                                || host == "127.0.0.1"
                                || matches!(host, "host" | "myhost" | "example" | "example.com" | "example.org" | "example.net")
                                || host.ends_with(".example.com")
                                || host.ends_with(".example.org")
                                || host.ends_with(".example.net")
                                || host.ends_with(".example")
                                || host.ends_with(".invalid")
                                || host.ends_with(".test");
                            if is_local_or_rfc2606
                                && (pw.starts_with("pass")
                                    || pw.starts_with("pwd")
                                    || pw.starts_with("mypa")
                                    || pw.starts_with("s3cr3t")
                                    || pw.ends_with("-pass")
                                    || pw.ends_with("_pass")
                                    || matches!(
                                        pw,
                                        "dev" | "test" | "admin" | "secret" | "token" | "key" | "123456" | "12345678" | "mypassword" | "s3cr3tpass" | "in-url-value" | "callback-pass"
                                    ))
                            {
                                continue;
                            }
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
                    if rule.rule_id == "SECRET_JWT_TOKEN" || rule.rule_id == "SECRET_BEARER_TOKEN" {
                        // Ignore obvious forged alg:none test header
                        if raw_val.to_lowercase().starts_with("eyjhbgcioijub25l") {
                            continue;
                        }
                    }
                    if rule.rule_id == "SECRET_BEARER_TOKEN" {
                        let has_digit_or_upper = raw_val
                            .chars()
                            .any(|c| c.is_ascii_digit() || c.is_ascii_uppercase());
                        if !has_digit_or_upper {
                            continue;
                        }
                    }
                    if rule.rule_id == "SECRET_SLACK_WEBHOOK" {
                        let segs: Vec<&str> = raw_val.rsplit('/').take(3).collect();
                        if segs.len() == 3 {
                            let tok_seg = segs[0];
                            let b_seg = segs[1];
                            let t_seg = segs[2];
                            let tok_uniq = tok_seg.bytes().collect::<BTreeSet<u8>>().len();
                            let tb_dummy = t_seg[1..].bytes().all(|b| matches!(b, b'0' | b'x' | b'X'))
                                && b_seg[1..].bytes().all(|b| matches!(b, b'0' | b'x' | b'X'));
                            if tok_uniq <= 2 || is_placeholder_value(tok_seg) || tb_dummy {
                                continue;
                            }
                        }
                    }
                    if matches!(
                        rule.rule_id,
                        "SECRET_GITHUB_TOKEN"
                            | "SECRET_GITLAB_TOKEN"
                            | "SECRET_HF_TOKEN"
                            | "SECRET_NPM_TOKEN"
                            | "SECRET_GOOGLE_API_KEY"
                            | "SECRET_STRIPE_LIVE_KEY"
                            | "SECRET_STRIPE_WEBHOOK"
                            | "SECRET_SUPABASE_TOKEN"
                            | "SECRET_LINEAR_KEY"
                            | "SECRET_NOTION_TOKEN"
                            | "SECRET_TWILIO_KEY"
                            | "SECRET_MAILGUN_KEY"
                    ) {
                        let mut body = raw_val;
                        for pfx in [
                            "github_pat_",
                            "ghp_",
                            "gho_",
                            "ghu_",
                            "ghs_",
                            "ghr_",
                            "glpat-",
                            "hf_",
                            "npm_",
                            "AIza",
                            "sk_live_",
                            "rk_live_",
                            "whsec_",
                            "sbp_",
                            "lin_api_",
                            "ntn_",
                            "key-",
                            "SK",
                        ] {
                            if let Some(rest) = body.strip_prefix(pfx) {
                                body = rest;
                                break;
                            }
                        }
                        let uniq = body.bytes().collect::<BTreeSet<u8>>().len();
                        if is_placeholder_value(raw_val)
                            || is_placeholder_value(body)
                            || (body.len() >= 8 && uniq <= 2)
                        {
                            continue;
                        }
                    }
                    if rule.needs_entropy {
                        if is_placeholder_value(raw_val) || shannon_entropy(raw_val) < 3.7 {
                            continue;
                        }
                    }
                    let masked = mask_secret(raw_val);
                    if rule.rule_id == "SECRET_HIGH_ENTROPY"
                        && hits.iter().any(|(rid, _, ln, m)| {
                            *ln == idx + 1 && *rid != "SECRET_HIGH_ENTROPY" && *m == masked
                        })
                    {
                        continue;
                    }
                    let is_test_basic_fixture = if is_test_non_output
                        && rule.rule_id == "SECRET_HTTP_BASIC_AUTH_URL"
                    {
                        let low = raw_val.to_lowercase();
                        if let Some((creds, _)) = low.rsplit_once('@') {
                            let no_scheme = creds.split_once("://").map(|(_, r)| r).unwrap_or(creds);
                            let (user, pw) = no_scheme.split_once(':').unwrap_or(("", no_scheme));
                            shannon_entropy(pw) < 3.6
                                || (matches!(user, "user" | "alice" | "bob" | "test" | "demo" | "foo" | "admin")
                                    && shannon_entropy(pw) < 3.9)
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    let sev = if is_test_non_output
                        && rule.severity == "critical"
                        && rule.rule_id != "SECRET_PRIVATE_KEY"
                        && (is_sequential_dummy_secret(raw_val)
                            || is_test_basic_fixture
                            || is_test_db_container_fixture)
                    {
                        "high"
                    } else {
                        rule.severity
                    };
                    hits.push((rule.rule_id, sev, idx + 1, masked));
                    break;
                }
            }
        }
    }
    // Two-line JSON/YAML secret assignments: `"apiKey":\n  "<tok>"` or `client_secret:\n  <tok>`
    static ML_KEY_RE: OnceLock<Regex> = OnceLock::new();
    static ML_VAL_RE: OnceLock<Regex> = OnceLock::new();
    let key_re = ML_KEY_RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:['"]?[A-Z0-9_]*(?:secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|api[_-]?token|openai[_-]?key|cloudflare[_-]?api[_-]?token)['"]?)\s*:\s*$"#).unwrap()
    });
    let val_re = ML_VAL_RE.get_or_init(|| {
        Regex::new(r#"^\s*['"]?([A-Za-z0-9+/=_\-]{20,})['"]?\s*,?\s*$"#).unwrap()
    });
    for (idx, line) in lines.iter().enumerate() {
        if !key_re.is_match(line.trim_end()) {
            continue;
        }
        if let Some(next_line) = lines.get(idx + 1) {
            if let Some(cap) = val_re.captures(next_line) {
                let raw_val = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                if !is_placeholder_value(raw_val) && shannon_entropy(raw_val) >= 3.7 {
                    let already = hits.iter().any(|(_, _, ln, _)| *ln == idx + 1 || *ln == idx + 2);
                    if !already {
                        hits.push(("SECRET_HIGH_ENTROPY", "high", idx + 2, mask_secret(raw_val)));
                    }
                }
            }
        }
    }
    hits
}

pub fn redact_secrets_in_snippet(snippet: &str) -> String {
    static PEM_FULL_RE: OnceLock<Regex> = OnceLock::new();
    static PEM_TRUNC_RE: OnceLock<Regex> = OnceLock::new();
    let pem_full = PEM_FULL_RE.get_or_init(|| {
        Regex::new(r"(?s)-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----.*?-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----").unwrap()
    });
    let pem_trunc = PEM_TRUNC_RE.get_or_init(|| {
        Regex::new(r"(?s)-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----(?:[\r\n]|\\{1,2}[rn])+[A-Za-z0-9+/=\s\\nr-]{16,}").unwrap()
    });
    let mut out = pem_full.replace_all(snippet, "[REDACTED_PRIVATE_KEY]").into_owned();
    out = pem_trunc.replace_all(&out, "[REDACTED_PRIVATE_KEY]").into_owned();
    let set = secret_regex_set();
    if set.is_match(out.as_bytes()) {
        let regs = secret_regexes();
        let matched_indices: Vec<usize> = set.matches(out.as_bytes()).into_iter().collect();
        for rule_idx in matched_indices {
            let re = &regs[rule_idx];
            let replaced = re.replace_all(out.as_bytes(), |cap: &regex::bytes::Captures| {
                let raw = cap
                    .get(1)
                    .or_else(|| cap.get(0))
                    .and_then(|m| std::str::from_utf8(m.as_bytes()).ok())
                    .unwrap_or("");
                if cap.get(1).is_some() {
                    let full = cap
                        .get(0)
                        .and_then(|m| std::str::from_utf8(m.as_bytes()).ok())
                        .unwrap_or("");
                    full.replace(raw, &mask_secret(raw)).into_bytes()
                } else {
                    mask_secret(raw).into_bytes()
                }
            });
            out = String::from_utf8_lossy(&replaced).into_owned();
        }
    }
    // Also scrub unmatched high-entropy literals inside quotes or after `=`/`eval(...)`
    static GEN_TOK_RE: OnceLock<Regex> = OnceLock::new();
    let gen_re = GEN_TOK_RE.get_or_init(|| {
        Regex::new(r#"(?:=\s*|['"])([A-Za-z0-9+/=_\-]{20,})(?:['"]|[;\s,)]|$)"#).unwrap()
    });
    let mut scrubs: Vec<(String, String)> = Vec::new();
    for cap in gen_re.captures_iter(&out) {
        let tok = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        if !tok.contains("***") && !is_placeholder_value(tok) && shannon_entropy(tok) >= 3.7 {
            scrubs.push((tok.to_string(), mask_secret(tok)));
        }
    }
    for (raw, masked) in scrubs {
        out = out.replace(&raw, &masked);
    }
    out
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
        pattern: r"(?:verify\s*=\s*(?:False|0)\b|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true)",
        message: "TLS certificate verification is disabled.",
    },
    SastRule {
        rule_id: "SAST_UNSAFE_DESERIALIZE",
        severity: "high",
        pattern: r"(?:pickle\.loads?\s*\(|marshal\.loads?\s*\(|\bunserialize\s*\(|new\s+ObjectInputStream\s*\(|yaml\.load\s*\([^)\n]*(?:UnsafeLoader|FullLoader)|yaml\.load\s*\([^,\n)]*\)\s*(?:#.*|;.*)?$)",
        message: "Potentially unsafe deserialization call.",
    },
    SastRule {
        rule_id: "SAST_SQL_INJECTION",
        severity: "high",
        pattern: r#"(?i)(?:\.execute\s*\(\s*(?:f['"][^'"]*\b(?:select|insert|update|delete)\b[^'"]*\{|['"][^'"]*\b(?:select|insert|update|delete)\b[^'"]*['"]\s*(?:\+|%|\.\s*format\s*\())|\.query\s*\(\s*(?:`[^`]*\b(?:select|insert|update|delete)\b[^`]*\$\{|['"][^'"]*\b(?:select|insert|update|delete)\b[^'"]*['"]\s*\+))"#,
        message: "Potential SQL injection via string interpolation; use parameterized queries.",
    },
    SastRule {
        rule_id: "SAST_SHELL_EXEC_SINK",
        severity: "medium",
        pattern: r#"(?:subprocess\.\w+\([^)\n]*shell\s*=\s*True|\bos\.system\s*\(|Command::new\s*\(\s*"(?:sh|bash|cmd|powershell|pwsh)"\s*\)\s*\.arg\s*\(\s*"(?:-c|/c|/C)"|exec\.Command\s*\(\s*"(?:sh|bash|cmd)"\s*,\s*"(?:-c|/c|/C)"|\b(?:shell_exec|passthru|proc_open)\s*\(|Runtime\.getRuntime\s*\(\s*\)\s*\.exec\s*\()"#,
        message: "Shell execution sink; validate inputs strictly or pass argv array without shell=True.",
    },
    SastRule {
        rule_id: "SAST_DOM_XSS_SINK",
        severity: "medium",
        pattern: r"(?:dangerouslySetInnerHTML|\.(?:innerHTML|outerHTML)\s*\+?=|\bdocument\.write(?:ln)?\s*\(|\.\s*insertAdjacentHTML\s*\()",
        message: "HTML injection sink; verify input sanitization or use textContent.",
    },
    SastRule {
        rule_id: "SAST_DYNAMIC_EVAL",
        severity: "medium",
        pattern: r#"(?:(?:^|[^A-Za-z0-9_.])(?:eval\s*\??\.?\(|exec\s*\(|new\s+Function\s*\()|\(\s*0\s*,\s*eval\s*\)\s*\(|\b(?:globalThis|window|self)\s*(?:\.\s*eval\s*\(|\[\s*['"]eval['"]\s*\]\s*\()|\b(?:setTimeout|setInterval)\s*\(\s*(?:['"][^'"]*['"]\s*\+|`[^`]*\$\{))"#,
        message: "Dynamic code evaluation sink.",
    },
    SastRule {
        rule_id: "SAST_FAIL_OPEN_AUTH",
        severity: "high",
        pattern: r"(?i)(?:except[^\n:]*:\s*return\s+True\b|\bcatch\s*(?:\([^)]*\))?\s*\{\s*(?:/\*[^*]*\*/\s*)*return\s+true\b|\bif\s+err\s*!=\s*nil\s*\{\s*(?:/\*[^*]*\*/\s*)*return\s+true\b)",
        message: "Exception/error handler returns true (potential fail-open security check).",
    },
];

fn sast_regex_set() -> &'static RegexSet {
    static SET: OnceLock<RegexSet> = OnceLock::new();
    SET.get_or_init(|| RegexSet::new(SAST_RULES.iter().map(|r| r.pattern)).unwrap())
}

fn sast_regexes() -> &'static Vec<Regex> {
    static RE: OnceLock<Vec<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        SAST_RULES
            .iter()
            .map(|r| Regex::new(r.pattern).expect("valid SAST regex"))
            .collect()
    })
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
            "json" | "map" | "yaml" | "yml" | "toml" | "env" | "txt" | "log" | "md" | "html" | "htm" | "xml" | "ini" | "cfg" | "conf" | "properties" | "pem" | "key" | "sh" | "ps1" | "bat" | "sql" | "csv" | "svg" | "tf" | "tfvars" | "hcl" | "dockerfile"
        )
}

fn is_archive_ext(ext: &str) -> bool {
    matches!(ext, "zip" | "apk" | "ipk" | "jar" | "crx" | "whl" | "xpi")
}

fn is_tar_gz_path(rel_lower: &str) -> bool {
    rel_lower.ends_with(".tar.gz")
        || rel_lower.ends_with(".tgz")
        || rel_lower.ends_with(".tar.bz2")
        || rel_lower.ends_with(".tbz2")
        || rel_lower.ends_with(".tar.xz")
        || rel_lower.ends_with(".txz")
        || rel_lower.ends_with(".tar")
}

fn sniff_archive_kind(path: &Path, ext: &str, rel_low: &str) -> Option<(&'static str, bool)> {
    if is_tar_gz_path(rel_low) {
        return Some(("tar", true));
    }
    if is_archive_ext(ext) {
        return Some(("zip", true));
    }
    if is_text_scannable_ext(ext) {
        return None;
    }
    let Ok(mut f) = fs::File::open(path) else {
        return None;
    };
    use std::io::Read;
    let mut magic = [0u8; 6];
    let n = f.read(&mut magic).unwrap_or(0);
    if n >= 4
        && (&magic[..4] == b"PK\x03\x04" || &magic[..4] == b"PK\x05\x06" || &magic[..4] == b"PK\x07\x08")
    {
        return Some(("zip", false));
    }
    if (n >= 2 && &magic[..2] == b"\x1f\x8b")
        || (n >= 3 && &magic[..3] == b"BZh")
        || (n >= 6 && &magic[..6] == b"\xfd7zXZ\x00")
    {
        return Some(("tar", false));
    }
    None
}

fn decode_text_with_utf16_variants(raw: &[u8]) -> String {
    let mut out = String::from_utf8_lossy(raw).into_owned();
    let probe = &raw[..raw.len().min(4096)];
    if probe.contains(&0u8) && raw.len() >= 4 {
        let pairs_le: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let le_s = String::from_utf16_lossy(&pairs_le);
        if le_s.chars().filter(|c| c.is_ascii_alphanumeric()).count() >= 4 {
            out.push('\n');
            out.push_str(&le_s);
        }
        let pairs_be: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        let be_s = String::from_utf16_lossy(&pairs_be);
        if be_s.chars().filter(|c| c.is_ascii_alphanumeric()).count() >= 4 {
            out.push('\n');
            out.push_str(&be_s);
        }
    }
    out
}

fn skip_hws(lines: &[&str], li: usize, mut col: usize) -> (usize, usize) {
    while li < lines.len() {
        let bytes = lines[li].as_bytes();
        while col < bytes.len() && matches!(bytes[col], b' ' | b'\t') {
            col += 1;
        }
        if col < bytes.len() {
            break;
        }
        break;
    }
    (li, col)
}

fn consume_static_js_str_depth(
    lines: &[&str],
    mut li: usize,
    mut col: usize,
    depth: usize,
) -> Option<(usize, usize)> {
    if depth > 4 {
        return None;
    }
    let bytes = lines.get(li)?.as_bytes();
    let q = *bytes.get(col)?;
    if !matches!(q, b'\'' | b'"' | b'`') {
        return None;
    }
    col += 1;
    let start_li = li;
    while li < lines.len() && li - start_li <= 30 {
        let lb = lines[li].as_bytes();
        while col < lb.len() {
            let b = lb[col];
            if b == b'\\' {
                col += 2;
                continue;
            }
            if q == b'`' && b == b'$' && lb.get(col + 1) == Some(&b'{') {
                let (eli, ecol) = consume_static_js_expr_depth(lines, li, col + 2, depth + 1)?;
                let (cli, ccol) = skip_hws(lines, eli, ecol);
                if lines.get(cli)?.as_bytes().get(ccol) != Some(&b'}') {
                    return None;
                }
                li = cli;
                col = ccol + 1;
                break;
            }
            if b == q {
                return Some((li, col + 1));
            }
            col += 1;
        }
        if col > 0 && lines[li].as_bytes().get(col.saturating_sub(1)) == Some(&b'}') && q == b'`' && col < lines[li].len() {
            continue;
        }
        if q != b'`' {
            return None;
        }
        li += 1;
        col = 0;
    }
    None
}

fn consume_static_js_concat_depth(
    lines: &[&str],
    li: usize,
    col: usize,
    depth: usize,
) -> Option<(usize, usize)> {
    let (mut cur_li, mut cur_col) = skip_hws(lines, li, col);
    let (nli, ncol) = consume_static_js_str_depth(lines, cur_li, cur_col, depth)?;
    cur_li = nli;
    cur_col = ncol;
    for _ in 0..16 {
        let (ws_li, ws_col) = skip_hws(lines, cur_li, cur_col);
        let Some(lb) = lines.get(ws_li).map(|s| s.as_bytes()) else { break };
        if lb.get(ws_col) == Some(&b'+') {
            let (ali, acol) = skip_hws(lines, ws_li, ws_col + 1);
            let (nli2, ncol2) = consume_static_js_str_depth(lines, ali, acol, depth)?;
            cur_li = nli2;
            cur_col = ncol2;
        } else {
            break;
        }
    }
    Some((cur_li, cur_col))
}

fn consume_static_js_expr(lines: &[&str], li: usize, col: usize) -> Option<(usize, usize)> {
    consume_static_js_expr_depth(lines, li, col, 0)
}

fn is_valid_js_expr_terminator(line: &str, col: usize) -> bool {
    let tail = line.get(col..).unwrap_or("").trim_start();
    tail.is_empty()
        || tail.starts_with(';')
        || tail.starts_with(',')
        || tail.starts_with(')')
        || tail.starts_with('}')
        || tail.starts_with("//")
        || tail.starts_with("/*")
}

fn consume_static_js_expr_depth(
    lines: &[&str],
    li: usize,
    col: usize,
    depth: usize,
) -> Option<(usize, usize)> {
    if depth > 4 {
        return None;
    }
    let (sli, scol) = skip_hws(lines, li, col);
    if let Some((eli, ecol)) = consume_static_js_concat_depth(lines, sli, scol, depth) {
        return Some((eli, ecol));
    }
    // Support ternary `cond ? 'a:b' : 'c'` where `?` and `:` are outside quotes/parens.
    let line = lines.get(sli)?;
    let lb = line.as_bytes();
    let mut i = scol;
    let mut quote: Option<u8> = None;
    let mut pdepth = 0i32;
    let mut qmark = None;
    while i < lb.len() {
        let b = lb[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
        } else {
            match b {
                b'\'' | b'"' | b'`' => quote = Some(b),
                b'(' | b'[' | b'{' => pdepth += 1,
                b')' | b']' | b'}' => {
                    if pdepth <= 0 {
                        break;
                    }
                    pdepth -= 1;
                }
                b';' | b',' if pdepth <= 0 => break,
                b'/' if lb.get(i + 1) == Some(&b'/') => break,
                b'?' if pdepth == 0 => {
                    qmark = Some(i);
                    break;
                }
                _ => {}
            }
        }
        i += 1;
    }
    let qp = qmark?;
    let (b1_li, b1_col) = consume_static_js_concat_depth(lines, sli, qp + 1, depth)?;
    let (c_li, c_col) = skip_hws(lines, b1_li, b1_col);
    if lines.get(c_li)?.as_bytes().get(c_col) != Some(&b':') {
        return None;
    }
    consume_static_js_concat_depth(lines, c_li, c_col + 1, depth)
}

fn is_all_dom_xss_sinks_static(lines: &[&str], line_idx: usize, sink_re: &Regex) -> bool {
    let line = lines[line_idx];
    let mut saw_real_sink = false;
    for m in sink_re.find_iter(line) {
        let off = m
            .as_str()
            .find(|c: char| c.is_ascii_alphanumeric())
            .unwrap_or(0);
        if crate::scanner::is_match_inside_string_literal(line, m.start() + off) {
            continue;
        }
        saw_real_sink = true;
        let matched = m.as_str();
        if matched.contains("dangerouslySetInnerHTML") {
            return false;
        }
        if matched.ends_with('=') {
            if line.as_bytes().get(m.end()) == Some(&b'=') {
                continue;
            }
            let Some((eli, ecol)) = consume_static_js_expr(lines, line_idx, m.end()) else {
                return false;
            };
            if !is_valid_js_expr_terminator(lines[eli], ecol) {
                return false;
            }
        } else if matched.contains("insertAdjacentHTML") {
            let Some((a1_li, a1_col)) = consume_static_js_expr(lines, line_idx, m.end()) else {
                return false;
            };
            let (sep_li, sep_col) = skip_hws(lines, a1_li, a1_col);
            if lines[sep_li].as_bytes().get(sep_col) != Some(&b',') {
                return false;
            }
            let Some((a2_li, a2_col)) = consume_static_js_expr(lines, sep_li, sep_col + 1) else {
                return false;
            };
            let (end_li, end_col) = skip_hws(lines, a2_li, a2_col);
            if lines[end_li].as_bytes().get(end_col) != Some(&b')') {
                return false;
            }
        } else if matched.contains("document.write") {
            let mut cur_li = line_idx;
            let mut cur_col = m.end();
            let mut ok_close = false;
            for _ in 0..8 {
                let Some((ali, acol)) = consume_static_js_expr(lines, cur_li, cur_col) else {
                    return false;
                };
                let (sli, scol) = skip_hws(lines, ali, acol);
                let b = lines[sli].as_bytes().get(scol).copied();
                if b == Some(b')') {
                    ok_close = true;
                    break;
                } else if b == Some(b',') {
                    cur_li = sli;
                    cur_col = scol + 1;
                } else {
                    return false;
                }
            }
            if !ok_close {
                return false;
            }
        } else {
            return false;
        }
    }
    saw_real_sink
}

fn is_pem_header_marker_constant(text: &str, line_1idx: usize) -> bool {
    let lines: Vec<&str> = text.lines().collect();
    let Some(line) = lines.get(line_1idx.saturating_sub(1)) else {
        return false;
    };
    static B64_BODY_RE: OnceLock<Regex> = OnceLock::new();
    let b64_re = B64_BODY_RE.get_or_init(|| Regex::new(r"[A-Za-z0-9+/=]{24,}").unwrap());
    // W6-04: Standalone BEGIN + END marker pair arguments with zero body chars between them
    // (e.g. `parseDERFromPEM(bytes, "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----")`).
    if let (Some(b_pos), Some(e_pos)) = (line.find("-----BEGIN "), line.find("-----END ")) {
        if e_pos > b_pos && !b64_re.is_match(line) {
            if let Some(hdr_end_rel) = line[b_pos + 11..e_pos].find("-----") {
                let between = &line[b_pos + 11 + hdr_end_rel + 5..e_pos];
                let has_body_char = between
                    .chars()
                    .any(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='));
                if !has_body_char {
                    return true;
                }
            }
        }
        return false;
    }
    if line.contains("-----END ") {
        return false;
    }
    // W6-05: Single-line doc example with ellipsis (e.g. `- "-----BEGIN OPENSSH PRIVATE KEY----- ..."`).
    if let Some(b_pos) = line.find("-----BEGIN ") {
        if let Some(hdr_end_rel) = line[b_pos + 11..].find("-----") {
            let after_hdr = &line[b_pos + 11 + hdr_end_rel + 5..];
            if (after_hdr.contains("...") || after_hdr.contains('…')) && !b64_re.is_match(after_hdr)
            {
                let has_later_body = lines
                    .iter()
                    .skip(line_1idx)
                    .take(20)
                    .take_while(|nl| !nl.contains("-----BEGIN "))
                    .any(|nl| b64_re.is_match(nl));
                if !has_later_body {
                    return true;
                }
            }
        }
    }
    static HDR_LIT_RE: OnceLock<Regex> = OnceLock::new();
    let lit_re = HDR_LIT_RE.get_or_init(|| {
        Regex::new(r#"['"]-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----(?:\\r|\\n|\s)*['"]"#).unwrap()
    });
    if !lit_re.is_match(line) {
        return false;
    }
    static END_LIT_RE: OnceLock<Regex> = OnceLock::new();
    let end_lit_re = END_LIT_RE.get_or_init(|| {
        Regex::new(r#"['"]-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----(?:\\r|\\n|\s)*['"]"#).unwrap()
    });
    for nl in lines.iter().skip(line_1idx).take(40) {
        if nl.contains("-----BEGIN ") {
            if b64_re.is_match(nl) {
                return false;
            }
            // Separate PEM block starts on a later line (e.g. next string constant); stop lookahead.
            break;
        }
        if b64_re.is_match(nl) {
            return false;
        }
        if nl.contains("-----END ") {
            // W7-02: Standalone END marker constant line right after BEGIN marker constant (no base64 body).
            if end_lit_re.is_match(nl) {
                break;
            }
            return false;
        }
    }
    let up = line.to_uppercase();
    [
        "HEADER", "MARKER", "PREFIX", "START", "DELIMITER", "BOUNDARY", "LABEL",
        "PATTERN", "REGEX", "PEM_",
    ]
    .iter()
    .any(|k| up.contains(k))
        || [
            ".startsWith(",
            ".endsWith(",
            ".contains(",
            ".indexOf(",
            ".replace(",
            ".split(",
            ".strip_prefix(",
            "re.compile(",
        ]
        .iter()
        .any(|k| line.contains(k))
}

fn is_stub_pem_in_text(text: &str, line_1idx: usize) -> bool {
    let lines: Vec<&str> = text.lines().collect();
    let Some(line) = lines.get(line_1idx.saturating_sub(1)) else {
        return false;
    };
    let body_low = if let Some(start) = line.find("-----BEGIN ") {
        let after = &line[start..];
        let norm = after
            .replace("\\\\n", "\n")
            .replace("\\\\r", "")
            .replace("\\n", "\n")
            .replace("\\r", "");
        if let Some(end_pos) = norm.find("-----END ") {
            let hdr_end_opt = norm
                .find("-----\n")
                .map(|p| p + 6)
                .or_else(|| {
                    norm.get(11..end_pos)
                        .and_then(|s| s.find("-----").map(|p| 11 + p + 5))
                });
            if let Some(hdr_end) = hdr_end_opt {
                if hdr_end <= end_pos {
                    let between = &norm[hdr_end..end_pos];
                    static B64_RUN_RE: OnceLock<Regex> = OnceLock::new();
                    let b64_re = B64_RUN_RE.get_or_init(|| Regex::new(r"[A-Za-z0-9+/=]{24,}").unwrap());
                    // W6-06: CI shell wrapper constructing PEM from an env var (e.g. `echo ...; printf '%s\n' "$ASC_KEY_P8" | tr ...; echo ...`).
                    let looks_shell_wrap = ["\"$", "'$", "${", "printf ", "echo ", "tr "]
                        .iter()
                        .any(|tok| between.contains(tok));
                    if looks_shell_wrap && !b64_re.is_match(between) {
                        return true;
                    }
                    between.to_lowercase()
                } else {
                    String::new()
                }
            } else {
                String::new()
            }
        } else {
            let mut acc = String::new();
            let mut found_end = false;
            for nl in lines.iter().skip(line_1idx).take(20) {
                if nl.contains("-----END ") {
                    found_end = true;
                    break;
                }
                acc.push_str(nl);
                acc.push('\n');
            }
            if !found_end {
                return false;
            }
            acc.to_lowercase()
        }
    } else {
        return false;
    };
    if body_low.is_empty() {
        return false;
    }
    let b64_chars = body_low
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/' || *c == '=')
        .count();
    let has_stub_word = [
        "stub", "dummy", "fake", "example", "placeholder", "synthetic", "<key>", "<private",
        "<redacted", "...",
    ]
    .iter()
    .any(|w| body_low.contains(w));
    b64_chars < 40 || (has_stub_word && b64_chars < 60)
}

fn centered_excerpt(line: &str, match_byte: usize, width: usize) -> String {
    let w = width.max(60);
    let char_pos = line[..match_byte.min(line.len())].chars().count();
    let pad_start = char_pos.saturating_sub(220);
    let padded: String = line.chars().skip(pad_start).take(w + 440).collect();
    let redacted = redact_secrets_in_snippet(&padded);
    let anchor: String = line[match_byte.min(line.len())..]
        .chars()
        .take(12)
        .collect();
    let start_char = if !anchor.is_empty() {
        redacted
            .find(&anchor)
            .map(|b| redacted[..b].chars().count().saturating_sub(15))
            .unwrap_or_else(|| (char_pos - pad_start).saturating_sub(15))
    } else {
        (char_pos - pad_start).saturating_sub(15)
    };
    redacted.chars().skip(start_char).take(w).collect()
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
    if matches!(
        fname,
        "id_rsa"
            | "id_ed25519"
            | "id_dsa"
            | "id_ecdsa"
            | "credentials.json"
            | "google-services.json"
            | ".npmrc"
            | ".pypirc"
            | ".netrc"
    ) || (fname.starts_with("service-account") && fname.ends_with(".json"))
    {
        return true;
    }
    let ext = fname.rsplit('.').next().unwrap_or("");
    matches!(
        ext,
        "pem" | "key" | "p8" | "p12" | "pfx" | "jks" | "keystore" | "sqlite" | "sqlite3" | "db"
    )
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
    if norm.split('/').any(|seg| seg == ".." || seg.contains(':')) {
        return true;
    }
    false
}

fn decode_json_unicode_ascii(s: &str) -> String {
    if !s.contains("\\u00") {
        return s.to_string();
    }
    static UNI_RE: OnceLock<Regex> = OnceLock::new();
    let re = UNI_RE.get_or_init(|| Regex::new(r"(?i)\\u00([0-9a-f]{2})").unwrap());
    re.replace_all(s, |cap: &regex::Captures| {
        if let Ok(b) = u8::from_str_radix(&cap[1], 16) {
            if (0x20..=0x7e).contains(&b) {
                return (b as char).to_string();
            }
        }
        cap[0].to_string()
    })
    .into_owned()
}

fn collect_json_strings(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::String(s) if !s.is_empty() => out.push(s.clone()),
        Value::Array(arr) => {
            for v in arr {
                collect_json_strings(v, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_json_strings(v, out);
            }
        }
        _ => {}
    }
}

fn is_netrc_placeholder_pw(pw: &str) -> bool {
    let clean_pw = pw
        .split("\\n")
        .next()
        .unwrap_or(pw)
        .split("\\r")
        .next()
        .unwrap_or("")
        .trim_matches('"')
        .trim_matches('\'');
    let inner_opt = clean_pw
        .strip_prefix("{{")
        .and_then(|s| s.strip_suffix("}}"))
        .or_else(|| clean_pw.strip_prefix("${").and_then(|s| s.strip_suffix('}')))
        .or_else(|| clean_pw.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
        .or_else(|| {
            clean_pw.strip_prefix('$').filter(|rest| {
                !rest.is_empty()
                    && rest
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            })
        });
    if let Some(inner) = inner_opt {
        let ilow = inner.to_ascii_lowercase();
        let has_kw = [
            "pass",
            "pw",
            "pwd",
            "token",
            "secret",
            "key",
            "user",
            "netrc",
            "example",
            "dummy",
            "placeholder",
            "your_",
            "changeme",
            "test",
            "fake",
        ]
        .iter()
        .any(|k| ilow.contains(k));
        return has_kw || is_placeholder_value(inner);
    }
    is_placeholder_value(clean_pw)
}

fn rust_cfg_test_line_set(lines: &[&str]) -> BTreeSet<usize> {
    let mut set = BTreeSet::new();
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim_start();
        if trimmed.starts_with("#[cfg(test)]") {
            let mut started_block = false;
            let mut brace_depth = 0i32;
            let mut raw_hashes: Option<usize> = None;
            let mut quote: Option<char> = None;
            let mut prev_bs = false;
            let mut j = i;
            while j < lines.len() {
                let bytes = lines[j].as_bytes();
                set.insert(j + 1);
                let mut ended_stmt = false;
                let mut k = 0usize;
                while k < bytes.len() {
                    let b = bytes[k];
                    if let Some(need_hashes) = raw_hashes {
                        if b == b'"' {
                            let mut h = 0usize;
                            while h < need_hashes && k + 1 + h < bytes.len() && bytes[k + 1 + h] == b'#' {
                                h += 1;
                            }
                            if h == need_hashes {
                                raw_hashes = None;
                                k += 1 + need_hashes;
                                continue;
                            }
                        }
                        k += 1;
                        continue;
                    }
                    if let Some(q) = quote {
                        if prev_bs {
                            prev_bs = false;
                        } else if b == b'\\' {
                            prev_bs = true;
                        } else if b == q as u8 {
                            quote = None;
                        }
                        k += 1;
                        continue;
                    }
                    if b == b'/' && k + 1 < bytes.len() && bytes[k + 1] == b'/' {
                        break;
                    }
                    // Detect Rust raw string literal r#"..."# / br#"..."# / cr#"..."#
                    if b == b'r'
                        && (k == 0
                            || !bytes[k - 1].is_ascii_alphanumeric()
                            || ((bytes[k - 1] == b'b' || bytes[k - 1] == b'c')
                                && (k == 1 || !bytes[k - 2].is_ascii_alphanumeric())))
                    {
                        let mut h = 0usize;
                        while k + 1 + h < bytes.len() && bytes[k + 1 + h] == b'#' {
                            h += 1;
                        }
                        if k + 1 + h < bytes.len() && bytes[k + 1 + h] == b'"' {
                            raw_hashes = Some(h);
                            k += 2 + h;
                            continue;
                        }
                    }
                    if b == b'"' {
                        quote = Some('"');
                        k += 1;
                        continue;
                    }
                    if b == b'\'' {
                        // Skip Rust lifetimes ('a, 'static, '_) rather than opening a char literal
                        let is_char_lit = (k + 2 < bytes.len() && bytes[k + 2] == b'\'')
                            || (k + 3 < bytes.len() && bytes[k + 1] == b'\\' && bytes[k + 3] == b'\'');
                        if is_char_lit {
                            quote = Some('\'');
                        }
                        k += 1;
                        continue;
                    }
                    if b == b'{' {
                        started_block = true;
                        brace_depth += 1;
                    } else if b == b'}' && started_block {
                        brace_depth -= 1;
                        if brace_depth <= 0 {
                            ended_stmt = true;
                            break;
                        }
                    } else if b == b';' && !started_block {
                        ended_stmt = true;
                        break;
                    }
                    k += 1;
                }
                if ended_stmt {
                    i = j;
                    break;
                }
                j += 1;
                i = j;
            }
        }
        i += 1;
    }
    set
}

fn scan_text_blob(
    rel_file: &str,
    text: &str,
    check_dev_paths: bool,
    check_sast: bool,
    is_test_non_output: bool,
) -> Vec<SecurityFinding> {
    scan_text_blob_inner(rel_file, text, check_dev_paths, check_sast, is_test_non_output, 0)
}

fn scan_text_blob_inner(
    rel_file: &str,
    text: &str,
    check_dev_paths: bool,
    check_sast: bool,
    is_test_non_output: bool,
    map_depth: usize,
) -> Vec<SecurityFinding> {
    let rel_low = rel_file.replace('\\', "/").to_lowercase();
    let fname_low = rel_low.rsplit('/').next().unwrap_or(&rel_low);
    // W5-01 + SEC-W6-08: Decode sourcemap sourcesContent AND metadata fields with bounded depth.
    if rel_low.ends_with(".map") && map_depth < 2 {
        if let Ok(mut val) = serde_json::from_str::<Value>(text) {
            if val.get("sourcesContent").is_some() || val.get("sourceRoot").is_some() {
                let mut map_out = Vec::new();
                if let Some(arr) = val.get("sourcesContent").and_then(|v| v.as_array()) {
                    for (si, item) in arr.iter().enumerate() {
                        if let Some(sc) = item.as_str() {
                            let mut hits = scan_text_blob_inner(
                                rel_file,
                                sc,
                                check_dev_paths,
                                false,
                                false,
                                map_depth + 1,
                            );
                            for h in &mut hits {
                                h.message = format!("{} (sourcesContent[{si}])", h.message);
                            }
                            map_out.extend(hits);
                        }
                    }
                }
                if val.get("sourcesContent").and_then(|v| v.as_array()).is_some() {
                    if let Some(obj) = val.as_object_mut() {
                        obj.remove("sourcesContent");
                    }
                }
                let mut meta_strings = Vec::new();
                collect_json_strings(&val, &mut meta_strings);
                if !meta_strings.is_empty() {
                    let meta_txt = meta_strings.join("\n");
                    let meta_hits = scan_text_blob_inner(
                        rel_file,
                        &meta_txt,
                        check_dev_paths,
                        false,
                        false,
                        map_depth + 1,
                    );
                    for mh in meta_hits {
                        if !map_out
                            .iter()
                            .any(|e| e.rule_id == mh.rule_id && e.masked_excerpt == mh.masked_excerpt)
                        {
                            map_out.push(mh);
                        }
                    }
                }
                return map_out;
            }
        }
    }
    let mut out = Vec::new();
    for (rule_id, severity, line, masked) in
        find_secret_matches_in_text_opts(text, is_test_non_output)
    {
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
    // SEC-W6-09: Multiline `.netrc` parser (`machine ...\n  login ...\n  password <pw>`)
    if fname_low == ".netrc" {
        static NETRC_PW_LINE_RE: OnceLock<Regex> = OnceLock::new();
        let pw_re = NETRC_PW_LINE_RE
            .get_or_init(|| Regex::new(r"(?i)^\s*password\s+([^\s]+)").unwrap());
        let mut in_machine = false;
        for (idx, line) in text.lines().enumerate() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if t.to_ascii_lowercase().starts_with("machine ") || t.eq_ignore_ascii_case("default") {
                in_machine = true;
                continue;
            }
            if in_machine {
                if let Some(cap) = pw_re.captures(line) {
                    let pw = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                    if !pw.is_empty()
                        && !is_netrc_placeholder_pw(pw)
                        && !out.iter().any(|f| f.rule_id == "SECRET_NETRC_PASSWORD" && f.line == idx + 1)
                    {
                        let masked = mask_secret(pw);
                        out.push(SecurityFinding {
                            rule_id: "SECRET_NETRC_PASSWORD".to_string(),
                            severity: "critical".to_string(),
                            file: rel_file.to_string(),
                            line: idx + 1,
                            message: format!(
                                "Detected SECRET_NETRC_PASSWORD in '{rel_file}' (redacted: {masked})."
                            ),
                            masked_excerpt: masked.clone(),
                            fingerprint: fingerprint_for("SECRET_NETRC_PASSWORD", rel_file, &masked),
                        });
                    }
                }
            }
        }
    }
    // SEC-W5-07 + SEC-W7-07: Scan JSON / sourcemap \u00XX-escaped secrets
    if (rel_low.ends_with(".json") || rel_low.ends_with(".map")) && text.contains("\\u00") {
        let dec = decode_json_unicode_ascii(text);
        for (rule_id, severity, line, masked) in
            find_secret_matches_in_text_opts(&dec, is_test_non_output)
        {
            if !out.iter().any(|f| f.rule_id == rule_id && f.line == line) {
                let msg = format!("Detected {rule_id} (unicode-escaped) in '{rel_file}' (redacted: {masked}).");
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
        }
    }
    // SEC-W5-03 + SEC-W6-10 + W6-09: Supply-chain / CI / Dockerfile checks
    if rel_low.contains("/.github/workflows/") || rel_low.starts_with(".github/workflows/") {
        if rel_low.ends_with(".yml") || rel_low.ends_with(".yaml") {
            static WF_PERM_RE: OnceLock<Regex> = OnceLock::new();
            static WF_INJ_RE: OnceLock<Regex> = OnceLock::new();
            static WF_UNPINNED_RE: OnceLock<Regex> = OnceLock::new();
            static WF_PR_HEAD_RE: OnceLock<Regex> = OnceLock::new();
            let perm_re = WF_PERM_RE.get_or_init(|| Regex::new(r"(?i)\bpermissions\s*:\s*write-all\b").unwrap());
            let inj_re = WF_INJ_RE.get_or_init(|| {
                Regex::new(r"(?i)\$\{\{\s*(?:github\.event\.(?:issue|pull_request|comment|review|discussion|head_commit)\.(?:title|body|head\.ref|message)|github\.head_ref\b)").unwrap()
            });
            let unpinned_re = WF_UNPINNED_RE.get_or_init(|| {
                Regex::new(r"(?i)^\s*(?:-\s*)?uses\s*:\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@(?:(?:refs/heads/)?(?:main|master)|latest)\b").unwrap()
            });
            let pr_head_re = WF_PR_HEAD_RE.get_or_init(|| {
                Regex::new(r"(?i)github\.event\.pull_request\.head\b").unwrap()
            });
            let has_pr_target = text.lines().any(|l| {
                let t = l.trim_start();
                !t.starts_with('#') && t.contains("pull_request_target")
            });
            let mut emitted_pr_target = false;
            let mut run_block_indent: Option<usize> = None;
            for (idx, line) in text.lines().enumerate() {
                let t = line.trim_start();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                let indent = line.len() - t.len();
                let mut in_run_ctx = false;
                if let Some(ri) = run_block_indent {
                    if indent > ri {
                        in_run_ctx = true;
                    } else {
                        run_block_indent = None;
                    }
                }
                let stripped_item = t.strip_prefix("- ").map(str::trim_start).unwrap_or(t);
                if let Some(after_run) = stripped_item.strip_prefix("run:") {
                    in_run_ctx = true;
                    let ar = after_run.trim();
                    if ar == "|" || ar == ">" || ar == "|-" || ar == ">-" || ar == "|+" || ar == ">+" || ar.is_empty() {
                        run_block_indent = Some(indent + if t.starts_with("- ") { 2 } else { 0 });
                    }
                }
                if perm_re.is_match(line) {
                    out.push(SecurityFinding {
                        rule_id: "CI_WRITE_ALL_PERMISSIONS".to_string(),
                        severity: "high".to_string(),
                        file: rel_file.to_string(),
                        line: idx + 1,
                        message: "GitHub Actions workflow grants permissions: write-all.".to_string(),
                        masked_excerpt: "permissions: write-all".to_string(),
                        fingerprint: fingerprint_for("CI_WRITE_ALL_PERMISSIONS", rel_file, "write-all"),
                    });
                }
                if has_pr_target && !emitted_pr_target && pr_head_re.is_match(line) {
                    emitted_pr_target = true;
                    let ex: String = t.chars().take(60).collect();
                    out.push(SecurityFinding {
                        rule_id: "CI_PR_TARGET_CHECKOUT".to_string(),
                        severity: "high".to_string(),
                        file: rel_file.to_string(),
                        line: idx + 1,
                        message: "pull_request_target workflow references untrusted pull_request.head.".to_string(),
                        masked_excerpt: ex.clone(),
                        fingerprint: fingerprint_for("CI_PR_TARGET_CHECKOUT", rel_file, &ex),
                    });
                }
                if unpinned_re.is_match(line) {
                    let ex: String = t.chars().take(60).collect();
                    out.push(SecurityFinding {
                        rule_id: "CI_UNPINNED_ACTION".to_string(),
                        severity: "medium".to_string(),
                        file: rel_file.to_string(),
                        line: idx + 1,
                        message: "GitHub Action pinned to mutable branch/tag (@main/@master/@latest).".to_string(),
                        masked_excerpt: ex.clone(),
                        fingerprint: fingerprint_for("CI_UNPINNED_ACTION", rel_file, &ex),
                    });
                }
                if in_run_ctx && inj_re.is_match(line) {
                    let ex: String = t.chars().take(60).collect();
                    out.push(SecurityFinding {
                        rule_id: "CI_WORKFLOW_SCRIPT_INJECTION".to_string(),
                        severity: "high".to_string(),
                        file: rel_file.to_string(),
                        line: idx + 1,
                        message: "Untrusted github.event expression interpolated in workflow run step.".to_string(),
                        masked_excerpt: ex.clone(),
                        fingerprint: fingerprint_for("CI_WORKFLOW_SCRIPT_INJECTION", rel_file, &ex),
                    });
                }
            }
        }
    }
    if fname_low == "dockerfile" || fname_low.starts_with("dockerfile.") {
        static DK_PIPE_RE: OnceLock<Regex> = OnceLock::new();
        static DK_REMOTE_ADD_RE: OnceLock<Regex> = OnceLock::new();
        static DK_USER_RE: OnceLock<Regex> = OnceLock::new();
        let pipe_re = DK_PIPE_RE.get_or_init(|| {
            Regex::new(r"(?i)(?:curl|wget)\b[^\n|]*\|\s*(?:(?:sudo|env)\s+|/(?:usr/)?bin/)*(?:sh|bash)\b").unwrap()
        });
        let add_re = DK_REMOTE_ADD_RE.get_or_init(|| {
            Regex::new(r"(?i)^\s*ADD\s+(?:--\S+\s+)*https?://").unwrap()
        });
        let user_re = DK_USER_RE.get_or_init(|| {
            Regex::new(r"(?i)^\s*USER\s+([^\s:#]+)").unwrap()
        });
        static DK_FROM_RE: OnceLock<Regex> = OnceLock::new();
        let from_re = DK_FROM_RE.get_or_init(|| {
            Regex::new(r"(?i)^\s*FROM\s+(?:--\S+\s+)*([^\s]+)(?:\s+AS\s+([^\s]+))?").unwrap()
        });
        let mut stage_users: BTreeMap<String, Option<(usize, String)>> = BTreeMap::new();
        let mut cur_stage_alias: Option<String> = None;
        let mut last_user: Option<(usize, String)> = None;
        for (idx, line) in text.lines().enumerate() {
            let t = line.trim_start();
            if t.starts_with('#') || t.is_empty() {
                continue;
            }
            if let Some(cap) = from_re.captures(line) {
                if let Some(alias) = cur_stage_alias.take() {
                    stage_users.insert(alias, last_user.clone());
                }
                let base_img = cap[1].to_ascii_lowercase();
                last_user = stage_users.get(&base_img).cloned().flatten();
                cur_stage_alias = cap.get(2).map(|m| m.as_str().to_ascii_lowercase());
                continue;
            }
            if let Some(cap) = user_re.captures(line) {
                last_user = Some((idx + 1, cap[1].to_ascii_lowercase()));
            }
            if add_re.is_match(line) {
                let ex: String = t.chars().take(60).collect();
                out.push(SecurityFinding {
                    rule_id: "DOCKERFILE_REMOTE_ADD".to_string(),
                    severity: "high".to_string(),
                    file: rel_file.to_string(),
                    line: idx + 1,
                    message: "Dockerfile uses remote ADD http(s):// without integrity check.".to_string(),
                    masked_excerpt: ex.clone(),
                    fingerprint: fingerprint_for("DOCKERFILE_REMOTE_ADD", rel_file, &ex),
                });
            }
            if pipe_re.is_match(line) {
                let ex: String = t.chars().take(60).collect();
                out.push(SecurityFinding {
                    rule_id: "SUPPLY_CHAIN_PIPE_SH".to_string(),
                    severity: "high".to_string(),
                    file: rel_file.to_string(),
                    line: idx + 1,
                    message: "Dockerfile pipes remote download directly into shell.".to_string(),
                    masked_excerpt: ex.clone(),
                    fingerprint: fingerprint_for("SUPPLY_CHAIN_PIPE_SH", rel_file, &ex),
                });
            }
        }
        if let Some((ln, u)) = last_user {
            if u == "root" || u == "0" {
                out.push(SecurityFinding {
                    rule_id: "DOCKERFILE_USER_ROOT".to_string(),
                    severity: "medium".to_string(),
                    file: rel_file.to_string(),
                    line: ln,
                    message: "Dockerfile final stage runs as USER root/0.".to_string(),
                    masked_excerpt: format!("USER {u}"),
                    fingerprint: fingerprint_for("DOCKERFILE_USER_ROOT", rel_file, "user_root"),
                });
            }
        }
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
        let regs = sast_regexes();
        let is_py = rel_file.to_lowercase().ends_with(".py");
        let lines: Vec<&str> = text.lines().collect();
        let mut in_py_triple: Option<&str> = None;
        if set.is_match(text) {
            for (idx, line) in lines.iter().enumerate() {
                let trimmed = line.trim();
                if is_py {
                    if let Some(delim) = in_py_triple {
                        if trimmed.contains(delim) {
                            in_py_triple = None;
                        }
                        continue;
                    }
                    let c_dq = trimmed.matches("\"\"\"").count();
                    let c_sq = trimmed.matches("'''").count();
                    if c_dq % 2 == 1 {
                        in_py_triple = Some("\"\"\"");
                        continue;
                    }
                    if c_sq % 2 == 1 {
                        in_py_triple = Some("'''");
                        continue;
                    }
                }
                if is_comment_line(trimmed) {
                    continue;
                }
                let matches = set.matches(line);
                if !matches.matched_any() {
                    continue;
                }
                for r_idx in matches.iter() {
                    let rule = &SAST_RULES[r_idx];
                    if rule.rule_id == "SAST_DOM_XSS_SINK"
                        && is_all_dom_xss_sinks_static(&lines, idx, &regs[r_idx])
                    {
                        continue;
                    }
                    if rule.rule_id == "SAST_DYNAMIC_EVAL"
                        && (rel_low.ends_with(".min.js") || rel_low.ends_with(".min.mjs"))
                    {
                        let all_global_this_polyfill = regs[r_idx].find_iter(line).all(|m| {
                            let off = m
                                .as_str()
                                .find(|c: char| c.is_ascii_alphanumeric())
                                .unwrap_or(0);
                            let tail = &line[m.start() + off..];
                            let is_polyfill = tail.starts_with("new Function(\"return this\")")
                                || tail.starts_with("new Function('return this')");
                            if !is_polyfill {
                                return false;
                            }
                            let rest_low = tail[27..].to_ascii_lowercase();
                            !["constructor", "eval(", "require(", "process", "fetch("]
                                .iter()
                                .any(|bad| rest_low.contains(bad))
                        });
                        if all_global_this_polyfill {
                            continue;
                        }
                    }
                    let mut all_in_str = true;
                    let mut first_match_byte = None;
                    for m in regs[r_idx].find_iter(line) {
                        if first_match_byte.is_none() {
                            first_match_byte = Some(m.start());
                        }
                        let off = if rule.rule_id == "SAST_SQL_INJECTION" {
                            0
                        } else {
                            m.as_str()
                                .find(|c: char| c.is_ascii_alphanumeric())
                                .unwrap_or(0)
                        };
                        if !crate::scanner::is_match_inside_string_literal(line, m.start() + off) {
                            all_in_str = false;
                        }
                    }
                    if all_in_str {
                        continue;
                    }
                    let snippet = centered_excerpt(line, first_match_byte.unwrap_or(0), 60);
                    let snippet_short: String = snippet.chars().take(60).collect();
                    out.push(SecurityFinding {
                        rule_id: rule.rule_id.to_string(),
                        severity: rule.severity.to_string(),
                        file: rel_file.to_string(),
                        line: idx + 1,
                        message: rule.message.to_string(),
                        masked_excerpt: snippet_short.clone(),
                        fingerprint: fingerprint_for(rule.rule_id, rel_file, &snippet_short),
                    });
                }
            }
        }
        // Multiline Python `subprocess.Popen(\n...\nshell=True\n)`
        if is_py {
            static PY_SUBPROC_RE: OnceLock<Regex> = OnceLock::new();
            static SHELL_TRUE_RE: OnceLock<Regex> = OnceLock::new();
            let sp_re = PY_SUBPROC_RE.get_or_init(|| {
                Regex::new(r"\bsubprocess\.(?:Popen|run|call|check_output|check_call)\s*\(").unwrap()
            });
            let st_re = SHELL_TRUE_RE.get_or_init(|| Regex::new(r"\bshell\s*=\s*True\b").unwrap());
            for (idx, line) in lines.iter().enumerate() {
                let trimmed = line.trim();
                if is_comment_line(trimmed) || !sp_re.is_match(line) || line.contains(')') {
                    continue;
                }
                for next_line in lines.iter().skip(idx + 1).take(6) {
                    if !is_comment_line(next_line.trim()) && st_re.is_match(next_line) {
                        let snippet = "subprocess(..., shell=True)".to_string();
                        out.push(SecurityFinding {
                            rule_id: "SAST_SHELL_EXEC_SINK".to_string(),
                            severity: "medium".to_string(),
                            file: rel_file.to_string(),
                            line: idx + 1,
                            message: "Shell execution sink; validate inputs strictly or pass argv array without shell=True.".to_string(),
                            masked_excerpt: snippet.clone(),
                            fingerprint: fingerprint_for("SAST_SHELL_EXEC_SINK", rel_file, &snippet),
                        });
                        break;
                    }
                    if next_line.contains(')') {
                        break;
                    }
                }
            }
        }
        // Two-line Python / JS / Go fail-open handlers
        static PY_EXCEPT_HEAD_RE: OnceLock<Regex> = OnceLock::new();
        static BRACE_ERR_HEAD_RE: OnceLock<Regex> = OnceLock::new();
        let exc_re = PY_EXCEPT_HEAD_RE.get_or_init(|| Regex::new(r"(?i)^except\b[^:]*:\s*$").unwrap());
        let brace_re = BRACE_ERR_HEAD_RE.get_or_init(|| {
            Regex::new(r"(?i)(?:\bcatch\s*(?:\([^)]*\))?\s*\{\s*$|\bif\s+err\s*!=\s*nil\s*\{\s*$)").unwrap()
        });
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if is_comment_line(trimmed) {
                continue;
            }
            if brace_re.is_match(trimmed) {
                for next_line in lines.iter().skip(idx + 1).take(3) {
                    let nt = next_line.trim();
                    if nt.is_empty() || is_comment_line(nt) {
                        continue;
                    }
                    if nt == "return true"
                        || nt == "return true;"
                        || nt.starts_with("return true ")
                        || nt.starts_with("return true;")
                    {
                        let snippet = format!("{trimmed} return true");
                        let snippet_short: String = snippet.chars().take(60).collect();
                        out.push(SecurityFinding {
                            rule_id: "SAST_FAIL_OPEN_AUTH".to_string(),
                            severity: "high".to_string(),
                            file: rel_file.to_string(),
                            line: idx + 1,
                            message: "Exception/error handler returns true (potential fail-open security check).".to_string(),
                            masked_excerpt: snippet_short.clone(),
                            fingerprint: fingerprint_for("SAST_FAIL_OPEN_AUTH", rel_file, &snippet_short),
                        });
                    }
                    break;
                }
                continue;
            }
            if !exc_re.is_match(trimmed) {
                continue;
            }
            let base_indent = line.chars().take_while(|c| *c == ' ' || *c == '\t').count();
            let mut seen = 0usize;
            for next_line in lines.iter().skip(idx + 1) {
                let nt = next_line.trim();
                if nt.is_empty() || is_comment_line(nt) {
                    continue;
                }
                seen += 1;
                let ni = next_line.chars().take_while(|c| *c == ' ' || *c == '\t').count();
                if ni <= base_indent {
                    break;
                }
                if nt == "return True" || nt.starts_with("return True ") || nt.starts_with("return True#") {
                    let snippet = "except: return True".to_string();
                    out.push(SecurityFinding {
                        rule_id: "SAST_FAIL_OPEN_AUTH".to_string(),
                        severity: "high".to_string(),
                        file: rel_file.to_string(),
                        line: idx + 1,
                        message: "Exception handler returns True (potential fail-open security check).".to_string(),
                        masked_excerpt: snippet.clone(),
                        fingerprint: fingerprint_for("SAST_FAIL_OPEN_AUTH", rel_file, &snippet),
                    });
                    break;
                }
                if seen >= 2 {
                    break;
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

fn merge_str_vec(dst: &mut Vec<String>, src: &[String]) {
    let mut set: BTreeSet<String> = dst.iter().cloned().collect();
    for s in src {
        if set.insert(s.clone()) {
            dst.push(s.clone());
        }
    }
}

fn merge_manifest_posture(dst: &mut ManifestPosture, src: ManifestPosture) {
    merge_str_vec(&mut dst.permissions, &src.permissions);
    merge_str_vec(&mut dst.host_permissions, &src.host_permissions);
    merge_str_vec(&mut dst.optional_permissions, &src.optional_permissions);
    merge_str_vec(&mut dst.optional_host_permissions, &src.optional_host_permissions);
    merge_str_vec(&mut dst.content_script_matches, &src.content_script_matches);
    merge_str_vec(&mut dst.externally_connectable, &src.externally_connectable);
    merge_str_vec(&mut dst.web_accessible_resources, &src.web_accessible_resources);
    if let Some(sc) = src.csp {
        match dst.csp.as_mut() {
            Some(dc) if !dc.contains(&sc) => {
                dc.push(' ');
                dc.push_str(&sc);
            }
            None => dst.csp = Some(sc),
            _ => {}
        }
    }
}

fn insert_manifest_merged(
    map: &mut BTreeMap<String, ManifestPosture>,
    key: String,
    posture: ManifestPosture,
) {
    if let Some(existing) = map.get_mut(&key) {
        merge_manifest_posture(existing, posture);
    } else {
        map.insert(key, posture);
    }
}

fn inspect_zip_archive(
    archive_path: &Path,
    archive_rel: &str,
    is_out: bool,
    is_declared: bool,
) -> (Vec<SecurityFinding>, bool, Vec<(String, String)>, BTreeMap<String, ManifestPosture>) {
    let mut findings = Vec::new();
    let mut deflate_texts = Vec::new();
    let mut archive_manifests = BTreeMap::new();
    let Ok(bytes) = fs::read(archive_path) else {
        return (findings, false, deflate_texts, archive_manifests);
    };
    if bytes.len() < 22 {
        return (findings, false, deflate_texts, archive_manifests);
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
        if is_declared {
            findings.push(SecurityFinding {
                rule_id: "ARCHIVE_CORRUPT".to_string(),
                severity: if is_out { "critical" } else { "high" }.to_string(),
                file: archive_rel.to_string(),
                line: 0,
                message: format!("Archive '{archive_rel}' is truncated or missing ZIP EOCD header."),
                masked_excerpt: archive_rel.rsplit('/').next().unwrap_or(archive_rel).to_string(),
                fingerprint: fingerprint_for("ARCHIVE_CORRUPT", archive_rel, "no_eocd"),
            });
        }
        return (findings, false, deflate_texts, archive_manifests);
    };
    let Some(total_entries) = read_u16_le(&bytes, eocd + 10) else {
        return (findings, false, deflate_texts, archive_manifests);
    };
    let Some(cd_size) = read_u32_le(&bytes, eocd + 12) else {
        return (findings, false, deflate_texts, archive_manifests);
    };
    let Some(cd_offset) = read_u32_le(&bytes, eocd + 16) else {
        return (findings, false, deflate_texts, archive_manifests);
    };

    let mut pos = cd_offset as usize;
    let cd_end = pos.saturating_add(cd_size as usize).min(bytes.len());
    let mut total_uncomp = 0usize;
    let mut has_deflate_text = false;
    let mut seen_exact_names: BTreeSet<String> = BTreeSet::new();
    let mut seen_lower_names: BTreeSet<String> = BTreeSet::new();

    for _ in 0..total_entries {
        if pos + 46 > cd_end || read_u32_le(&bytes, pos) != Some(0x0201_4b50) {
            break;
        }
        let gpbf = read_u16_le(&bytes, pos + 8).unwrap_or(0);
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
        let entry_norm = entry_name.replace('\\', "/");
        let entry_norm_low = entry_norm.to_lowercase();
        let entry_base_low = entry_norm_low.rsplit('/').next().unwrap_or(&entry_norm_low);
        pos = name_end + extra_len + comment_len;

        if !seen_exact_names.insert(entry_norm.clone()) {
            findings.push(SecurityFinding {
                rule_id: "ARCHIVE_DUPLICATE_ENTRY".to_string(),
                severity: "critical".to_string(),
                file: entry_label.clone(),
                line: 0,
                message: format!("Duplicate entry name '{entry_name}' inside archive '{archive_rel}'."),
                masked_excerpt: entry_name.chars().take(60).collect(),
                fingerprint: fingerprint_for("ARCHIVE_DUPLICATE_ENTRY", archive_rel, &entry_norm_low),
            });
        } else if !seen_lower_names.insert(entry_norm_low.clone()) {
            let arch_low = archive_rel.to_lowercase();
            let is_android_res = (arch_low.ends_with(".apk")
                || arch_low.ends_with(".aab")
                || arch_low.ends_with(".ap_"))
                && entry_norm_low.starts_with("res/");
            if !is_android_res {
                findings.push(SecurityFinding {
                    rule_id: "ARCHIVE_CASE_COLLISION".to_string(),
                    severity: "medium".to_string(),
                    file: entry_label.clone(),
                    line: 0,
                    message: format!("Case-only entry name collision '{entry_name}' inside archive '{archive_rel}'."),
                    masked_excerpt: entry_name.chars().take(60).collect(),
                    fingerprint: fingerprint_for("ARCHIVE_CASE_COLLISION", archive_rel, &entry_norm_low),
                });
            }
        }
        if gpbf & 0x1 != 0 {
            findings.push(SecurityFinding {
                rule_id: "ARCHIVE_ENCRYPTED_ENTRY".to_string(),
                severity: if is_out { "critical" } else { "high" }.to_string(),
                file: entry_label.clone(),
                line: 0,
                message: format!("Encrypted entry '{entry_name}' inside archive cannot be inspected."),
                masked_excerpt: entry_name.chars().take(60).collect(),
                fingerprint: fingerprint_for("ARCHIVE_ENCRYPTED_ENTRY", archive_rel, &entry_norm_low),
            });
            continue;
        }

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
        if is_sensitive_filename(&entry_norm_low) {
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

        let ext = entry_base_low.rsplit('.').next().unwrap_or("");
        if ext == "map" {
            findings.push(SecurityFinding {
                rule_id: "SOURCEMAP_IN_OUTPUT".to_string(),
                severity: "medium".to_string(),
                file: entry_label.clone(),
                line: 0,
                message: format!("Source map '{entry_name}' bundled inside release archive."),
                masked_excerpt: entry_base_low.to_string(),
                fingerprint: fingerprint_for("SOURCEMAP_IN_OUTPUT", archive_rel, &entry_name),
            });
        }

        if comp_size > 0 && uncomp_size / comp_size > MAX_ARCHIVE_RATIO {
            findings.push(SecurityFinding {
                rule_id: "ARCHIVE_ZIP_BOMB".to_string(),
                severity: "critical".to_string(),
                file: entry_label.clone(),
                line: 0,
                message: format!(
                    "Archive entry '{entry_name}' exceeds max compression ratio ({}x > {MAX_ARCHIVE_RATIO}x).",
                    uncomp_size / comp_size
                ),
                masked_excerpt: entry_name.chars().take(60).collect(),
                fingerprint: fingerprint_for("ARCHIVE_ZIP_BOMB", archive_rel, &entry_name),
            });
            continue;
        }
        let is_nested_arch = is_archive_ext(ext) || is_tar_gz_path(&entry_norm_low);
        let is_text = is_text_scannable_ext(ext)
            || matches!(entry_base_low, ".npmrc" | ".pypirc" | ".netrc" | "dockerfile")
            || entry_base_low.starts_with(".env")
            || entry_base_low.starts_with("dockerfile.");

        if is_nested_arch || (!is_text && uncomp_size <= 256 * 1024 && uncomp_size > 0) {
            has_deflate_text = true;
            if method != 0 {
                continue;
            }
        }
        if method == 0 && is_nested_arch && uncomp_size as usize <= MAX_ARCHIVE_ENTRY_BYTES {
            // Defer nested archives to Python recursive helper (avoids duplicate alerts).
            continue;
        } else if method == 8 && is_nested_arch {
            has_deflate_text = true;
            continue;
        }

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
                    let txt = decode_text_with_utf16_variants(&bytes[d_start..d_end]);
                    total_uncomp += txt.len();
                    if entry_base_low == "manifest.json" {
                        if let Some(m) = extract_manifest_posture_str(&txt) {
                            insert_manifest_merged(&mut archive_manifests, entry_label.clone(), m);
                        }
                    }
                    findings.extend(scan_text_blob(&entry_label, &txt, true, false, false));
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
            for (kind, ename, txt) in entries {
                if kind == "__ZIP_BOMB__" {
                    let label = format!("{archive_rel}!{ename}");
                    findings.push(SecurityFinding {
                        rule_id: "ARCHIVE_ZIP_BOMB".to_string(),
                        severity: "critical".to_string(),
                        file: label,
                        line: 0,
                        message: format!(
                            "DEFLATE entry '{ename}' exceeds max uncompressed size or compression ratio ({MAX_ARCHIVE_RATIO}x)."
                        ),
                        masked_excerpt: ename.chars().take(60).collect(),
                        fingerprint: fingerprint_for("ARCHIVE_ZIP_BOMB", archive_rel, &ename),
                    });
                    continue;
                }
                if kind == "__CORRUPT__" {
                    let label = format!("{archive_rel}!{ename}");
                    findings.push(SecurityFinding {
                        rule_id: "ARCHIVE_CORRUPT".to_string(),
                        severity: if is_out { "critical" } else { "high" }.to_string(),
                        file: label,
                        line: 0,
                        message: format!("Nested archive '{ename}' is corrupt and cannot be verified."),
                        masked_excerpt: ename.chars().take(60).collect(),
                        fingerprint: fingerprint_for("ARCHIVE_CORRUPT", archive_rel, &ename),
                    });
                    continue;
                }
                if kind == "__ENCRYPTED__" {
                    let label = format!("{archive_rel}!{ename}");
                    findings.push(SecurityFinding {
                        rule_id: "ARCHIVE_ENCRYPTED_ENTRY".to_string(),
                        severity: if is_out { "critical" } else { "high" }.to_string(),
                        file: label,
                        line: 0,
                        message: format!("Encrypted entry '{ename}' inside archive cannot be inspected."),
                        masked_excerpt: ename.chars().take(60).collect(),
                        fingerprint: fingerprint_for("ARCHIVE_ENCRYPTED_ENTRY", archive_rel, &ename),
                    });
                    continue;
                }
                let label = format!("{archive_rel}!{ename}");
                let leaf = ename.rsplit('!').next().unwrap_or(&ename);
                let norm_low = leaf.replace('\\', "/").to_lowercase();
                let base_low = norm_low.rsplit('/').next().unwrap_or(&norm_low);
                if kind == "__LINK__" {
                    if is_zip_slip_path(&txt) || is_zip_slip_path(leaf) {
                        findings.push(SecurityFinding {
                            rule_id: "ARCHIVE_ZIP_SLIP".to_string(),
                            severity: "critical".to_string(),
                            file: label,
                            line: 0,
                            message: format!("Nested archive link '{leaf}' -> '{txt}' escapes root."),
                            masked_excerpt: txt.chars().take(60).collect(),
                            fingerprint: fingerprint_for("ARCHIVE_ZIP_SLIP", archive_rel, &ename),
                        });
                    }
                    continue;
                }
                if ename.contains('!') {
                    if is_zip_slip_path(leaf) {
                        findings.push(SecurityFinding {
                            rule_id: "ARCHIVE_ZIP_SLIP".to_string(),
                            severity: "critical".to_string(),
                            file: label.clone(),
                            line: 0,
                            message: format!("Nested archive entry '{leaf}' escapes extraction root."),
                            masked_excerpt: leaf.chars().take(60).collect(),
                            fingerprint: fingerprint_for("ARCHIVE_ZIP_SLIP", archive_rel, &ename),
                        });
                    }
                    if is_sensitive_filename(&norm_low) {
                        findings.push(SecurityFinding {
                            rule_id: "ARCHIVE_SENSITIVE_FILE".to_string(),
                            severity: "critical".to_string(),
                            file: label.clone(),
                            line: 0,
                            message: format!("Sensitive file '{leaf}' bundled inside nested archive."),
                            masked_excerpt: leaf.chars().take(60).collect(),
                            fingerprint: fingerprint_for("ARCHIVE_SENSITIVE_FILE", archive_rel, &ename),
                        });
                    }
                    if base_low.ends_with(".map") {
                        findings.push(SecurityFinding {
                            rule_id: "SOURCEMAP_IN_OUTPUT".to_string(),
                            severity: "medium".to_string(),
                            file: label.clone(),
                            line: 0,
                            message: format!("Source map '{leaf}' bundled inside nested archive."),
                            masked_excerpt: base_low.to_string(),
                            fingerprint: fingerprint_for("SOURCEMAP_IN_OUTPUT", archive_rel, &ename),
                        });
                    }
                }
                if kind == "__TEXT__" || kind == "__BIN__" {
                    if kind == "__TEXT__" && base_low == "manifest.json" {
                        if let Some(m) = extract_manifest_posture_str(&txt) {
                            insert_manifest_merged(&mut archive_manifests, label.clone(), m);
                        }
                    }
                    findings.extend(scan_text_blob(&label, &txt, kind == "__TEXT__", false, false));
                    deflate_texts.push((label, txt));
                }
            }
        }
    }
    (findings, deflate_scanned, deflate_texts, archive_manifests)
}

fn inspect_tar_gz_archive(
    archive_path: &Path,
    archive_rel: &str,
    is_out: bool,
    is_declared: bool,
) -> (Vec<SecurityFinding>, bool, Vec<(String, String)>, BTreeMap<String, ManifestPosture>) {
    let mut findings = Vec::new();
    let mut texts = Vec::new();
    let mut manifests = BTreeMap::new();
    let py_script = r#"
import io, json, sys, tarfile, zipfile
p = sys.argv[1]
max_entry = 2 * 1024 * 1024
max_bin = 256 * 1024
max_total = 32 * 1024 * 1024
max_ratio = 50
max_entries = 2000
exts = {"js","mjs","cjs","ts","tsx","jsx","py","rs","go","java","kt","cs","rb","php","json","map","yaml","yml","toml","env","txt","log","md","html","htm","xml","ini","cfg","conf","properties","pem","key","sh","ps1","bat","sql","csv","svg","tf","tfvars","hcl","dockerfile"}
zip_exts = {"zip","apk","ipk","jar","crx","whl","xpi"}
tar_sfx = (".tar.gz",".tgz",".tar.bz2",".tbz2",".tar.xz",".txz",".tar")
out = []
total = 0
seen = 0

def dec(raw):
    s = raw.decode("utf-8", errors="ignore")
    if b"\x00" in raw[:4096] and len(raw) >= 4:
        for enc in ("utf-16-le", "utf-16-be"):
            try:
                u = raw.decode(enc, errors="ignore")
                if sum(1 for c in u if c.isascii() and c.isalnum()) >= 4:
                    s += "\n" + u
            except Exception:
                pass
    return s

def is_tar_name(n):
    return any(n.endswith(s) for s in tar_sfx)

def scan_zf(zf, prefix, depth):
    global total, seen
    for info in zf.infolist():
        if seen >= max_entries:
            break
        if info.is_dir():
            continue
        seen += 1
        name = prefix + info.filename
        low = info.filename.replace("\\", "/").lower()
        base = low.rsplit("/", 1)[-1]
        ext = base.rsplit(".", 1)[-1] if "." in base else ""
        if info.flag_bits & 0x1:
            out.append(["__ENCRYPTED__", name, ""])
            continue
        if (ext in zip_exts or is_tar_name(low)) and depth < 4:
            if info.file_size > max_entry or total + info.file_size > max_total:
                out.append(["__ZIP_BOMB__", name, ""])
                continue
            try:
                with zf.open(info, "r") as fp:
                    zraw = fp.read(max_entry + 1)
            except RuntimeError:
                out.append(["__ENCRYPTED__", name, ""])
                continue
            if len(zraw) > max_entry:
                out.append(["__ZIP_BOMB__", name, ""])
                continue
            try:
                if ext in zip_exts or zraw[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
                    with zipfile.ZipFile(io.BytesIO(zraw), "r") as inner:
                        scan_zf(inner, name + "!", depth + 1)
                else:
                    with tarfile.open(fileobj=io.BytesIO(zraw), mode="r:*") as itf:
                        scan_tf(itf, name + "!", depth + 1)
            except Exception:
                out.append(["__CORRUPT__", name, ""])
            continue
        is_txt = ext in exts or base.startswith(".env") or base in (".npmrc",".pypirc",".netrc","dockerfile") or base.startswith("dockerfile.")
        if info.compress_size > 0 and (info.file_size / info.compress_size) > max_ratio:
            out.append(["__ZIP_BOMB__", name, ""])
            continue
        if info.file_size > max_entry or total + info.file_size > max_total:
            out.append(["__ZIP_BOMB__", name, ""])
            continue
        if not is_txt and info.file_size > max_bin:
            out.append(["__META__", name, ""])
            continue
        try:
            with zf.open(info, "r") as fp:
                raw = fp.read(max_entry + 1)
        except RuntimeError:
            out.append(["__ENCRYPTED__", name, ""])
            continue
        if len(raw) > max_entry or (info.compress_size > 0 and (len(raw) / info.compress_size) > max_ratio):
            out.append(["__ZIP_BOMB__", name, ""])
            continue
        if total + len(raw) > max_total:
            continue
        total += len(raw)
        out.append(["__TEXT__" if is_txt else "__BIN__", name, dec(raw)])

def scan_tf(tf, prefix, depth):
    global total, seen
    for m in tf.getmembers():
        if seen >= max_entries:
            break
        seen += 1
        name = prefix + m.name
        if m.issym() or m.islnk():
            out.append(["__LINK__", name, m.linkname or ""])
            continue
        if not m.isfile():
            continue
        low = m.name.replace("\\", "/").lower()
        base = low.rsplit("/", 1)[-1]
        ext = base.rsplit(".", 1)[-1] if "." in base else ""
        if m.size > max_entry or total + m.size > max_total:
            out.append(["__META__", name, ""])
            continue
        if (ext in zip_exts or is_tar_name(low)) and depth < 4:
            f = tf.extractfile(m)
            if f is None:
                continue
            zraw = f.read(max_entry + 1)
            if len(zraw) > max_entry:
                out.append(["__BOMB__", name, ""])
                continue
            try:
                if ext in zip_exts or zraw[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
                    with zipfile.ZipFile(io.BytesIO(zraw), "r") as inner:
                        scan_zf(inner, name + "!", depth + 1)
                else:
                    with tarfile.open(fileobj=io.BytesIO(zraw), mode="r:*") as itf:
                        scan_tf(itf, name + "!", depth + 1)
            except Exception:
                out.append(["__CORRUPT__", name, ""])
            continue
        is_txt = ext in exts or base.startswith(".env") or base in (".npmrc",".pypirc",".netrc","dockerfile") or base.startswith("dockerfile.")
        if not is_txt and m.size > max_bin:
            out.append(["__META__", name, ""])
            continue
        f = tf.extractfile(m)
        if f is None:
            continue
        raw = f.read(max_entry + 1)
        if len(raw) > max_entry:
            out.append(["__BOMB__", name, ""])
            continue
        total += len(raw)
        out.append(["__TEXT__" if is_txt else "__BIN__", name, dec(raw)])

with tarfile.open(p, "r:*") as tf:
    scan_tf(tf, "", 0)
print(json.dumps(out))
"#;
    for py_bin in ["python", "python3"] {
        let Ok(o) = Command::new(py_bin)
            .arg("-c")
            .arg(py_script)
            .arg(archive_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
        else {
            continue;
        };
        if !o.status.success() {
            if is_declared {
                findings.push(SecurityFinding {
                    rule_id: "ARCHIVE_CORRUPT".to_string(),
                    severity: if is_out { "critical" } else { "high" }.to_string(),
                    file: archive_rel.to_string(),
                    line: 0,
                    message: format!("Failed to read tar archive '{archive_rel}'."),
                    masked_excerpt: archive_rel.rsplit('/').next().unwrap_or(archive_rel).to_string(),
                    fingerprint: fingerprint_for("ARCHIVE_CORRUPT", archive_rel, "targz_err"),
                });
            }
            return (findings, false, texts, manifests);
        }
        let Ok(rows) = serde_json::from_slice::<Vec<(String, String, String)>>(&o.stdout) else {
            return (findings, false, texts, manifests);
        };
        for (kind, ename, txt) in rows {
            let label = format!("{archive_rel}!{ename}");
            let leaf = ename.rsplit('!').next().unwrap_or(&ename);
            let norm_low = leaf.replace('\\', "/").to_lowercase();
            let base_low = norm_low.rsplit('/').next().unwrap_or(&norm_low);
            if kind == "__LINK__" {
                if is_zip_slip_path(&txt) || is_zip_slip_path(leaf) {
                    findings.push(SecurityFinding {
                        rule_id: "ARCHIVE_ZIP_SLIP".to_string(),
                        severity: "critical".to_string(),
                        file: label.clone(),
                        line: 0,
                        message: format!("Archive link '{leaf}' -> '{txt}' escapes extraction root."),
                        masked_excerpt: txt.chars().take(60).collect(),
                        fingerprint: fingerprint_for("ARCHIVE_ZIP_SLIP", archive_rel, &format!("{ename}->{txt}")),
                    });
                }
                continue;
            }
            if kind == "__ENCRYPTED__" {
                findings.push(SecurityFinding {
                    rule_id: "ARCHIVE_ENCRYPTED_ENTRY".to_string(),
                    severity: if is_out { "critical" } else { "high" }.to_string(),
                    file: label,
                    line: 0,
                    message: format!("Encrypted entry '{leaf}' inside archive cannot be inspected."),
                    masked_excerpt: leaf.chars().take(60).collect(),
                    fingerprint: fingerprint_for("ARCHIVE_ENCRYPTED_ENTRY", archive_rel, &ename),
                });
                continue;
            }
            if kind == "__CORRUPT__" {
                findings.push(SecurityFinding {
                    rule_id: "ARCHIVE_CORRUPT".to_string(),
                    severity: if is_out { "critical" } else { "high" }.to_string(),
                    file: label,
                    line: 0,
                    message: format!("Nested archive '{leaf}' is corrupt."),
                    masked_excerpt: leaf.chars().take(60).collect(),
                    fingerprint: fingerprint_for("ARCHIVE_CORRUPT", archive_rel, &ename),
                });
                continue;
            }
            if kind == "__BOMB__" || kind == "__ZIP_BOMB__" {
                findings.push(SecurityFinding {
                    rule_id: "ARCHIVE_ZIP_BOMB".to_string(),
                    severity: "critical".to_string(),
                    file: label,
                    line: 0,
                    message: format!("tar archive entry '{leaf}' exceeds max uncompressed size."),
                    masked_excerpt: leaf.chars().take(60).collect(),
                    fingerprint: fingerprint_for("ARCHIVE_ZIP_BOMB", archive_rel, &ename),
                });
                continue;
            }
            if is_zip_slip_path(leaf) {
                findings.push(SecurityFinding {
                    rule_id: "ARCHIVE_ZIP_SLIP".to_string(),
                    severity: "critical".to_string(),
                    file: label.clone(),
                    line: 0,
                    message: format!("Archive entry '{leaf}' escapes extraction root (zip-slip)."),
                    masked_excerpt: leaf.chars().take(60).collect(),
                    fingerprint: fingerprint_for("ARCHIVE_ZIP_SLIP", archive_rel, &ename),
                });
            }
            if is_sensitive_filename(&norm_low) {
                findings.push(SecurityFinding {
                    rule_id: "ARCHIVE_SENSITIVE_FILE".to_string(),
                    severity: "critical".to_string(),
                    file: label.clone(),
                    line: 0,
                    message: format!("Sensitive file '{leaf}' bundled inside release archive."),
                    masked_excerpt: leaf.chars().take(60).collect(),
                    fingerprint: fingerprint_for("ARCHIVE_SENSITIVE_FILE", archive_rel, &ename),
                });
            }
            if base_low.ends_with(".map") {
                findings.push(SecurityFinding {
                    rule_id: "SOURCEMAP_IN_OUTPUT".to_string(),
                    severity: "medium".to_string(),
                    file: label.clone(),
                    line: 0,
                    message: format!("Source map '{leaf}' bundled inside release archive."),
                    masked_excerpt: base_low.to_string(),
                    fingerprint: fingerprint_for("SOURCEMAP_IN_OUTPUT", archive_rel, &ename),
                });
            }
            if kind == "__TEXT__" || kind == "__BIN__" {
                if kind == "__TEXT__" && base_low == "manifest.json" {
                    if let Some(m) = extract_manifest_posture_str(&txt) {
                        insert_manifest_merged(&mut manifests, label.clone(), m);
                    }
                }
                findings.extend(scan_text_blob(&label, &txt, kind == "__TEXT__", false, false));
                texts.push((label, txt));
            }
        }
        return (findings, true, texts, manifests);
    }
    (findings, false, texts, manifests)
}

fn read_deflate_entries_with_python(archive_path: &Path) -> Option<Vec<(String, String, String)>> {
    read_zip_entries_with_python(archive_path, false)
}

fn read_zip_entries_with_python(
    archive_path: &Path,
    include_store: bool,
) -> Option<Vec<(String, String, String)>> {
    let py_script = r#"
import io, json, sys, tarfile, zipfile
p = sys.argv[1]
inc_store = sys.argv[2] == "1"
max_entry = 2 * 1024 * 1024
max_bin = 256 * 1024
max_total = 32 * 1024 * 1024
max_ratio = 50
max_entries = 2000
exts = {"js","mjs","cjs","ts","tsx","jsx","py","rs","go","java","kt","cs","rb","php","json","map","yaml","yml","toml","env","txt","log","md","html","htm","xml","ini","cfg","conf","properties","pem","key","sh","ps1","bat","sql","csv","svg","tf","tfvars","hcl","dockerfile"}
zip_exts = {"zip","apk","ipk","jar","crx","whl","xpi"}
tar_sfx = (".tar.gz",".tgz",".tar.bz2",".tbz2",".tar.xz",".txz",".tar")
out = []
total = 0
seen = 0

def dec(raw):
    s = raw.decode("utf-8", errors="ignore")
    if b"\x00" in raw[:4096] and len(raw) >= 4:
        for enc in ("utf-16-le", "utf-16-be"):
            try:
                u = raw.decode(enc, errors="ignore")
                if sum(1 for c in u if c.isascii() and c.isalnum()) >= 4:
                    s += "\n" + u
            except Exception:
                pass
    return s

def is_tar_name(n):
    return any(n.endswith(s) for s in tar_sfx)

def scan_tf(tf, prefix, depth):
    global total, seen
    for m in tf.getmembers():
        if seen >= max_entries:
            break
        seen += 1
        name = prefix + m.name
        if m.issym() or m.islnk():
            out.append(["__LINK__", name, m.linkname or ""])
            continue
        if not m.isfile():
            continue
        low = m.name.replace("\\", "/").lower()
        base = low.rsplit("/", 1)[-1]
        ext = base.rsplit(".", 1)[-1] if "." in base else ""
        if m.size > max_entry or total + m.size > max_total:
            out.append(["__ZIP_BOMB__", name, ""])
            continue
        if (ext in zip_exts or is_tar_name(low)) and depth < 4:
            f = tf.extractfile(m)
            if f is None:
                continue
            zraw = f.read(max_entry + 1)
            if len(zraw) > max_entry:
                out.append(["__ZIP_BOMB__", name, ""])
                continue
            try:
                if ext in zip_exts or zraw[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
                    with zipfile.ZipFile(io.BytesIO(zraw), "r") as inner:
                        scan_zf(inner, name + "!", depth + 1)
                else:
                    with tarfile.open(fileobj=io.BytesIO(zraw), mode="r:*") as itf:
                        scan_tf(itf, name + "!", depth + 1)
            except Exception:
                out.append(["__CORRUPT__", name, ""])
            continue
        is_txt = ext in exts or base.startswith(".env") or base in (".npmrc",".pypirc",".netrc","dockerfile") or base.startswith("dockerfile.")
        if not is_txt and m.size > max_bin:
            out.append(["__META__", name, ""])
            continue
        f = tf.extractfile(m)
        if f is None:
            continue
        raw = f.read(max_entry + 1)
        if len(raw) > max_entry:
            out.append(["__ZIP_BOMB__", name, ""])
            continue
        total += len(raw)
        out.append(["__TEXT__" if is_txt else "__BIN__", name, dec(raw)])

def scan_zf(zf, prefix, depth):
    global total, seen
    for info in zf.infolist():
        if seen >= max_entries:
            break
        if info.is_dir():
            continue
        seen += 1
        name = prefix + info.filename
        low = info.filename.replace("\\", "/").lower()
        base = low.rsplit("/", 1)[-1]
        ext = base.rsplit(".", 1)[-1] if "." in base else ""
        if info.flag_bits & 0x1:
            out.append(["__ENCRYPTED__", name, ""])
            continue
        if (ext in zip_exts or is_tar_name(low)) and depth < 4:
            if info.file_size > max_entry or total + info.file_size > max_total:
                out.append(["__ZIP_BOMB__", name, ""])
                continue
            try:
                with zf.open(info, "r") as fp:
                    zraw = fp.read(max_entry + 1)
            except RuntimeError:
                out.append(["__ENCRYPTED__", name, ""])
                continue
            if len(zraw) > max_entry:
                out.append(["__ZIP_BOMB__", name, ""])
                continue
            try:
                if ext in zip_exts or zraw[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
                    with zipfile.ZipFile(io.BytesIO(zraw), "r") as inner:
                        scan_zf(inner, name + "!", depth + 1)
                else:
                    with tarfile.open(fileobj=io.BytesIO(zraw), mode="r:*") as itf:
                        scan_tf(itf, name + "!", depth + 1)
            except Exception:
                out.append(["__CORRUPT__", name, ""])
            continue
        is_txt = ext in exts or base.startswith(".env") or base in (".npmrc",".pypirc",".netrc","dockerfile") or base.startswith("dockerfile.")
        if not inc_store and info.compress_type != zipfile.ZIP_DEFLATED and depth == 0 and is_txt:
            continue
        if not is_txt and info.file_size > max_bin:
            if depth >= 1:
                out.append(["__META__", name, ""])
            continue
        if info.compress_size > 0 and (info.file_size / info.compress_size) > max_ratio:
            out.append(["__ZIP_BOMB__", name, ""])
            continue
        if info.file_size > max_entry or total + info.file_size > max_total:
            out.append(["__ZIP_BOMB__", name, ""])
            continue
        try:
            with zf.open(info, "r") as fp:
                raw = fp.read(max_entry + 1)
        except RuntimeError:
            out.append(["__ENCRYPTED__", name, ""])
            continue
        if len(raw) > max_entry or (info.compress_size > 0 and (len(raw) / info.compress_size) > max_ratio):
            out.append(["__ZIP_BOMB__", name, ""])
            continue
        if total + len(raw) > max_total:
            continue
        total += len(raw)
        out.append(["__TEXT__" if is_txt else "__BIN__", name, dec(raw)])

with zipfile.ZipFile(p, "r") as zf:
    scan_zf(zf, "", 0)
print(json.dumps(out))
"#;
    for py_bin in ["python", "python3"] {
        let out = Command::new(py_bin)
            .arg("-c")
            .arg(py_script)
            .arg(archive_path)
            .arg(if include_store { "1" } else { "0" })
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output();
        if let Ok(o) = out {
            if o.status.success() {
                if let Ok(rows) = serde_json::from_slice::<Vec<(String, String, String)>>(&o.stdout) {
                    return Some(rows);
                }
            }
        }
    }
    None
}

fn extract_manifest_posture_str(raw: &str) -> Option<ManifestPosture> {
    let val: Value = serde_json::from_str(raw).ok()?;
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
    let mut cs_matches = BTreeSet::new();
    if let Some(arr) = val.get("content_scripts").and_then(|v| v.as_array()) {
        for cs in arr {
            if let Some(ms) = cs.get("matches").and_then(|v| v.as_array()) {
                for m in ms {
                    if let Some(s) = m.as_str() {
                        cs_matches.insert(s.to_string());
                    }
                }
            }
        }
    }
    let mut ext_conn = BTreeSet::new();
    if let Some(ec) = val.get("externally_connectable").and_then(|v| v.as_object()) {
        for key in ["matches", "ids"] {
            if let Some(ms) = ec.get(key).and_then(|v| v.as_array()) {
                for m in ms {
                    if let Some(s) = m.as_str() {
                        ext_conn.insert(s.to_string());
                    }
                }
            }
        }
    }
    let mut war_set = BTreeSet::new();
    if let Some(arr) = val.get("web_accessible_resources").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                war_set.insert(s.to_string());
            } else if let Some(obj) = item.as_object() {
                for key in ["resources", "matches"] {
                    if let Some(sub) = obj.get(key).and_then(|v| v.as_array()) {
                        for sv in sub {
                            if let Some(s) = sv.as_str() {
                                war_set.insert(s.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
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
        optional_host_permissions: str_list("optional_host_permissions"),
        content_script_matches: cs_matches.into_iter().collect(),
        externally_connectable: ext_conn.into_iter().collect(),
        web_accessible_resources: war_set.into_iter().collect(),
        csp,
    })
}

fn compare_manifests(
    project_root: &Path,
    scanned_targets: &[String],
    current: &BTreeMap<String, ManifestPosture>,
    malformed: &[String],
    baseline: &SecurityBaseline,
) -> Vec<SecurityFinding> {
    let mut findings = Vec::new();
    let norm_targets: Vec<String> = scanned_targets
        .iter()
        .map(|t| t.replace('\\', "/").trim_start_matches("./").trim_end_matches('/').to_lowercase())
        .collect();
    let covers_all = norm_targets.iter().any(|t| t.is_empty() || t == ".");
    let norm_mkey = |s: &str| -> String {
        if cfg!(windows) {
            s.replace('\\', "/").to_lowercase()
        } else {
            s.replace('\\', "/")
        }
    };
    let cur_keys: BTreeSet<String> = current.keys().map(|k| norm_mkey(k)).collect();
    let mal_keys: BTreeSet<String> = malformed.iter().map(|k| norm_mkey(k)).collect();
    let base_by_key: BTreeMap<String, &ManifestPosture> = baseline
        .manifests
        .iter()
        .map(|(k, v)| (norm_mkey(k), v))
        .collect();
    for rel in baseline.manifests.keys() {
        let nk = norm_mkey(rel);
        if !cur_keys.contains(&nk) && !mal_keys.contains(&nk) {
            let disk_part = rel.split("!/").next().unwrap_or(rel);
            let rel_low = rel.replace('\\', "/").to_lowercase();
            let covered = covers_all
                || norm_targets.iter().any(|t| rel_low == *t || rel_low.starts_with(&format!("{t}/")));
            if covered || !project_root.join(disk_part).exists() {
                findings.push(SecurityFinding {
                    rule_id: "MANIFEST_MISSING".to_string(),
                    severity: "critical".to_string(),
                    file: rel.clone(),
                    line: 0,
                    message: format!(
                        "Baselined manifest '{rel}' is missing or no longer a valid WebExtension manifest."
                    ),
                    masked_excerpt: "missing".to_string(),
                    fingerprint: fingerprint_for("MANIFEST_MISSING", rel, "missing"),
                });
            }
        }
    }
    for rel in malformed {
        if base_by_key.contains_key(&norm_mkey(rel)) {
            findings.push(SecurityFinding {
                rule_id: "MANIFEST_MALFORMED".to_string(),
                severity: "critical".to_string(),
                file: rel.clone(),
                line: 0,
                message: format!("Baselined manifest '{rel}' is malformed JSON and cannot be verified."),
                masked_excerpt: "malformed json".to_string(),
                fingerprint: fingerprint_for("MANIFEST_MALFORMED", rel, "json"),
            });
        }
    }
    for (rel, cur) in current {
        let Some(base) = base_by_key.get(&norm_mkey(rel)).copied() else {
            for (kind, perms) in [
                ("permissions", &cur.permissions),
                ("host_permissions", &cur.host_permissions),
                ("optional_permissions", &cur.optional_permissions),
                ("optional_host_permissions", &cur.optional_host_permissions),
                ("content_scripts.matches", &cur.content_script_matches),
                ("externally_connectable", &cur.externally_connectable),
                ("web_accessible_resources", &cur.web_accessible_resources),
            ] {
                for perm in perms {
                    let pl = perm.to_lowercase();
                    if pl == "*" || HIGH_RISK_PERMISSIONS.iter().any(|h| *h == pl) {
                        findings.push(SecurityFinding {
                            rule_id: "PERMISSION_ESCALATION".to_string(),
                            severity: "critical".to_string(),
                            file: rel.clone(),
                            line: 0,
                            message: format!(
                                "Unbaselined manifest '{rel}' requests high-risk {kind} permission '{perm}'."
                            ),
                            masked_excerpt: perm.clone(),
                            fingerprint: fingerprint_for("PERMISSION_ESCALATION", rel, &format!("{kind}:{pl}")),
                        });
                    }
                }
            }
            continue;
        };
        let check_added = |kind: &str, now: &[String], prev: &[String], out: &mut Vec<SecurityFinding>| {
            let prev_set: BTreeSet<String> = prev.iter().map(|s| s.to_lowercase()).collect();
            for perm in now {
                let pl = perm.to_lowercase();
                if !prev_set.contains(&pl) {
                    let is_high_risk = pl == "*" || HIGH_RISK_PERMISSIONS.iter().any(|h| *h == pl);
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
        check_added("optional_permissions", &cur.optional_permissions, &base.optional_permissions, &mut findings);
        check_added("optional_host_permissions", &cur.optional_host_permissions, &base.optional_host_permissions, &mut findings);
        check_added("content_scripts.matches", &cur.content_script_matches, &base.content_script_matches, &mut findings);
        check_added("externally_connectable", &cur.externally_connectable, &base.externally_connectable, &mut findings);
        check_added("web_accessible_resources", &cur.web_accessible_resources, &base.web_accessible_resources, &mut findings);
        if let Some(cur_csp) = &cur.csp {
            let base_csp = base.csp.as_deref().unwrap_or("").to_lowercase();
            let cur_low = cur_csp.to_lowercase();
            for tok in [
                "unsafe-eval",
                "unsafe-inline",
                "unsafe-hashes",
                "wasm-unsafe-eval",
                "http://",
                "data:",
                "blob:",
            ] {
                if cur_low.contains(tok) && !base_csp.contains(tok) {
                    findings.push(SecurityFinding {
                        rule_id: "CSP_WEAKENED".to_string(),
                        severity: "critical".to_string(),
                        file: rel.clone(),
                        line: 0,
                        message: format!("Content-Security-Policy weakened with '{tok}'."),
                        masked_excerpt: tok.to_string(),
                        fingerprint: fingerprint_for("CSP_WEAKENED", rel, tok),
                    });
                }
            }
            let has_star = |s: &str| {
                s.split(|c: char| c.is_whitespace() || c == ';' || c == '"' || c == '\'')
                    .any(|t| t == "*")
            };
            if has_star(&cur_low) && !has_star(&base_csp) {
                findings.push(SecurityFinding {
                    rule_id: "CSP_WEAKENED".to_string(),
                    severity: "critical".to_string(),
                    file: rel.clone(),
                    line: 0,
                    message: "Content-Security-Policy weakened with wildcard '*'.".to_string(),
                    masked_excerpt: "*".to_string(),
                    fingerprint: fingerprint_for("CSP_WEAKENED", rel, "*"),
                });
            }
            static CSP_ORIGIN_RE: OnceLock<Regex> = OnceLock::new();
            let o_re = CSP_ORIGIN_RE
                .get_or_init(|| Regex::new(r"https?://[a-z0-9.*\-]+(?::\d+)?").unwrap());
            let base_origins: BTreeSet<&str> = o_re.find_iter(&base_csp).map(|m| m.as_str()).collect();
            for m in o_re.find_iter(&cur_low) {
                let origin = m.as_str();
                if !base_origins.contains(origin) {
                    findings.push(SecurityFinding {
                        rule_id: "CSP_WEAKENED".to_string(),
                        severity: "critical".to_string(),
                        file: rel.clone(),
                        line: 0,
                        message: format!("Content-Security-Policy added new external origin '{origin}'."),
                        masked_excerpt: origin.to_string(),
                        fingerprint: fingerprint_for("CSP_WEAKENED", rel, origin),
                    });
                }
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
        && trimmed.split('/').any(|seg| {
            matches!(
                seg,
                "dist" | "build" | "out" | "release" | "public" | "artifacts"
            )
        })
}

fn is_fixture_like_path(rel_low: &str) -> bool {
    rel_low.contains("/testdata/")
        || rel_low.starts_with("testdata/")
        || rel_low.contains("/examples/")
        || rel_low.starts_with("examples/")
        || rel_low.contains("/dummy/")
        || rel_low.ends_with(".example")
}

fn is_build_scratch_dir(path: &Path, name_low: &str) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let parent_name = parent.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase());
    if parent_name.as_deref() == Some("build")
        && matches!(
            name_low,
            "intermediates"
                | "generated"
                | "tmp"
                | "kotlin"
                | "cmakefiles"
                | "obj"
                | "deriveddata"
                | "caches"
                | "reports"
        )
    {
        return true;
    }
    if parent_name.as_deref() == Some("outputs") && matches!(name_low, "logs" | "mapping") {
        let gp_is_build = parent
            .parent()
            .and_then(|gp| gp.file_name())
            .map(|n| n.to_string_lossy().eq_ignore_ascii_case("build"))
            .unwrap_or(false);
        if gp_is_build {
            return true;
        }
    }
    false
}

fn is_source_like_target(rel_low: &str) -> bool {
    matches!(
        rel_low.trim_start_matches("./").split('/').next().unwrap_or(""),
        "src" | "crates" | "lib" | "packages" | "internal" | "cmd"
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

    let mut work_items: Vec<(PathBuf, bool, bool)> = Vec::new();
    let mut seen_paths = BTreeSet::new();

    for t in &eff_targets {
        let abs = if Path::new(t).is_absolute() {
            PathBuf::from(t)
        } else {
            project_root.join(t)
        };
        if !is_path_inside_root(project_root, &abs) {
            bail!("PATH_OUTSIDE_ROOT: target '{}' escapes project root", t);
        }
        if !abs.exists() {
            continue;
        }
        let explicit_out = t != "." && t != "./" || is_output_like_target(t);
        if abs.is_file() {
            if seen_paths.insert(abs.clone()) {
                let rel = normalize_rel_path(project_root, &abs);
                let rel_low = rel.to_lowercase();
                let is_fixture_path = is_fixture_like_path(&rel_low);
                let is_out = is_output_like_target(&rel)
                    || (explicit_out
                        && !crate::scanner::is_test_file(&abs)
                        && !is_fixture_path
                        && !is_source_like_target(&rel_low));
                work_items.push((abs, is_out, explicit_out));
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
                let name_low = name.to_ascii_lowercase();
                if e.file_type().is_dir() {
                    if is_build_scratch_dir(e.path(), &name_low) {
                        return false;
                    }
                    if !matches!(name_low.as_str(), "dist" | "build" | "out" | "release")
                        && is_ignored_dir(&name)
                    {
                        return false;
                    }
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
                let rel_low = rel.to_lowercase();
                let is_fixture_path = is_fixture_like_path(&rel_low);
                let is_out = is_output_like_target(&rel)
                    || (explicit_out
                        && !crate::scanner::is_test_file(entry.path())
                        && !is_fixture_path
                        && !is_source_like_target(&rel_low));
                work_items.push((entry.path().to_path_buf(), is_out, explicit_out));
            }
        }
    }

    let mut manifests = BTreeMap::new();
    let mut malformed_manifests = Vec::new();
    for (p, _, _) in &work_items {
        let fname_low = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_lowercase();
        if fname_low == "manifest.json" {
            let rel = normalize_rel_path(project_root, p);
            if let Ok(raw) = fs::read_to_string(p) {
                if serde_json::from_str::<Value>(&raw).is_err() {
                    malformed_manifests.push(rel);
                } else if let Some(m) = extract_manifest_posture_str(&raw) {
                    manifests.insert(rel, m);
                }
            }
        }
    }

    let per_file: Vec<(Vec<SecurityFinding>, usize, usize, bool, BTreeMap<String, ManifestPosture>)> = work_items
        .par_iter()
        .map(|(p, is_out, explicit_out)| {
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

            if let Some((arch_kind, is_declared)) = sniff_archive_kind(p, &ext, &rel_low) {
                archives = 1;
                let (af, dok, _, am) = if arch_kind == "tar" {
                    inspect_tar_gz_archive(p, &rel, *is_out, is_declared)
                } else {
                    inspect_zip_archive(p, &rel, *is_out, is_declared)
                };
                deflate_ok = dok;
                fs_findings.extend(af);
                return (fs_findings, scanned, archives, deflate_ok, am);
            }

            let is_test = crate::scanner::is_test_file(p);
            let is_fixture_path = is_fixture_like_path(&rel_low);
            let is_test_or_fixture = is_test || is_fixture_path;
            if (*is_out || (*explicit_out && !is_test_or_fixture)) && is_sensitive_filename(&rel_low) {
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
            let fname_low = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_lowercase();
            let should_scan_text = is_text_scannable_ext(&ext)
                || fname_low.starts_with(".env")
                || matches!(fname_low.as_str(), ".npmrc" | ".pypirc" | ".netrc" | "dockerfile")
                || fname_low.starts_with("dockerfile.");
            if should_scan_text {
                if let Ok(meta) = fs::metadata(p) {
                    if meta.len() <= MAX_TEXT_SCAN_BYTES {
                        if let Ok(raw_bytes) = fs::read(p) {
                            let txt = String::from_utf8_lossy(&raw_bytes);
                            scanned = 1;
                            let is_large_minified = (rel_low.ends_with(".min.js")
                                || rel_low.ends_with(".min.mjs"))
                                && meta.len() > 65_536;
                            let do_sast = include_source
                                && is_code_ext(&ext)
                                && !is_test_or_fixture
                                && !is_large_minified;
                            let check_dev_paths = *is_out;
                            let mut hits = scan_text_blob(
                                &rel,
                                &txt,
                                check_dev_paths,
                                do_sast,
                                !*is_out && is_test_or_fixture,
                            );
                            // Always skip standalone PEM header marker constants (e.g. parser constants).
                            hits.retain(|h| {
                                !(h.rule_id == "SECRET_PRIVATE_KEY"
                                    && is_pem_header_marker_constant(&txt, h.line))
                            });
                            // Skip explicit stub/placeholder PEM blocks (e.g. <SYNTHETIC_KEY>, stub, dummy)
                            // across tests and non-test source/output.
                            hits.retain(|h| {
                                !(h.rule_id == "SECRET_PRIVATE_KEY"
                                    && is_stub_pem_in_text(&txt, h.line))
                            });
                            // Non-output tests, fixtures, gitleaks:allow, Rust #[cfg(test)], and .env.example
                            // downgrade critical secret hits to high (warn in Standard, block in Strict/output).
                            if !*is_out {
                                let txt_lines: Vec<&str> = txt.lines().collect();
                                let rs_cfg_test_lines = if ext == "rs" {
                                    rust_cfg_test_line_set(&txt_lines)
                                } else {
                                    BTreeSet::new()
                                };
                                for h in &mut hits {
                                    let has_gitleaks_allow = (h.line.saturating_sub(3)..h.line)
                                        .filter_map(|li| txt_lines.get(li))
                                        .any(|l| l.to_lowercase().contains("gitleaks:allow"));
                                    let in_rs_cfg_test = rs_cfg_test_lines.contains(&h.line);
                                    let in_scanner_test_ctx = is_test_or_fixture
                                        && matches!(
                                            h.rule_id.as_str(),
                                            "SECRET_GOOGLE_API_KEY" | "SECRET_LLM_OR_API_KEY"
                                        )
                                        && (h.line.saturating_sub(3)..=h.line.saturating_add(1))
                                            .filter_map(|li| txt_lines.get(li))
                                            .any(|l| {
                                                let ll = l.to_lowercase();
                                                [
                                                    "findsecret",
                                                    "detectsecret",
                                                    "scansecret",
                                                    "redact",
                                                    "sanitize",
                                                    "masksecret",
                                                    "scrub",
                                                ]
                                                .iter()
                                                .any(|kw| ll.contains(kw))
                                            });
                                    if (h.rule_id == "SECRET_PRIVATE_KEY"
                                        && (is_test_or_fixture || in_rs_cfg_test))
                                        || (h.rule_id == "SECRET_HTTP_BASIC_AUTH_URL"
                                            && in_rs_cfg_test)
                                    {
                                        h.severity = "high".to_string();
                                    } else if h.severity == "critical"
                                        && ((has_gitleaks_allow && (is_test_or_fixture || in_rs_cfg_test))
                                            || in_scanner_test_ctx
                                            || (h.rule_id == "SECRET_DB_URL_PASSWORD"
                                                && (rel_low.ends_with(".example")
                                                    || rel_low.contains("/dummy/"))))
                                    {
                                        h.severity = "high".to_string();
                                    }
                                }
                            }
                            fs_findings.extend(hits);
                        }
                    }
                }
            }
            (fs_findings, scanned, archives, deflate_ok, BTreeMap::new())
        })
        .collect();

    let mut raw_findings = Vec::new();
    let mut files_scanned = 0usize;
    let mut archives_scanned = 0usize;
    let mut zip_deflate_scanned = false;
    for (ff, sc, ar, dok, am) in per_file {
        raw_findings.extend(ff);
        files_scanned += sc;
        archives_scanned += ar;
        if dok {
            zip_deflate_scanned = true;
        }
        for (k, v) in am {
            insert_manifest_merged(&mut manifests, k, v);
        }
    }

    // Directly inspect .git/config (supporting worktree `.git` gitdir file) for plaintext remote credentials.
    if let Some(git_cfg_path) = resolve_git_config_path(project_root) {
        if let Ok(raw_bytes) = fs::read(&git_cfg_path) {
            let cfg_txt = String::from_utf8_lossy(&raw_bytes);
            static GIT_CRED_RE: OnceLock<Regex> = OnceLock::new();
            static GIT_EXTRA_HDR_RE: OnceLock<Regex> = OnceLock::new();
            let re = GIT_CRED_RE.get_or_init(|| {
                Regex::new(r"(?i)https?://([^/\s@]+)@([^\s/]+/[^\s]+)").unwrap()
            });
            let hdr_re = GIT_EXTRA_HDR_RE.get_or_init(|| {
                Regex::new(r#"(?i)extraheader\s*=\s*authorization\s*:\s*(?:basic|bearer)\s+([^\s'"]+)"#).unwrap()
            });
            for (idx, line) in cfg_txt.lines().enumerate() {
                if let Some(cap) = re.captures(line) {
                    let cred = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                    let host_path = cap.get(2).map(|m| m.as_str()).unwrap_or("");
                    if cred.is_empty() || is_placeholder_value(cred) {
                        continue;
                    }
                    let cred_low = cred.to_lowercase();
                    let looks_token_prefix = [
                        "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "x-access-token", "oauth2",
                    ]
                    .iter()
                    .any(|pfx| cred_low.starts_with(pfx));
                    let looks_secret_user = cred.contains(':')
                        || looks_token_prefix
                        || (cred.len() >= 16 && shannon_entropy(cred) >= 3.7);
                    if !looks_secret_user {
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
                if let Some(cap) = hdr_re.captures(line) {
                    let hdr_val = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                    if hdr_val.is_empty() || is_placeholder_value(hdr_val) {
                        continue;
                    }
                    let masked = mask_secret(hdr_val);
                    raw_findings.push(SecurityFinding {
                        rule_id: "GIT_REMOTE_CREDENTIAL_LEAK".to_string(),
                        severity: "critical".to_string(),
                        file: ".git/config".to_string(),
                        line: idx + 1,
                        message: format!(
                            "Embedded HTTP Authorization extraheader detected in .git/config (redacted: {masked}). Rotate the token and use credential helper."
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
        raw_findings.extend(compare_manifests(
            project_root,
            &eff_targets,
            &manifests,
            &malformed_manifests,
            base,
        ));
    }

    let mut remaining: BTreeMap<String, usize> = BTreeMap::new();
    if let Some(ref base) = baseline_opt {
        for fp in &base.accepted_fingerprints {
            let cnt = base.accepted_counts.get(fp).copied().unwrap_or(1);
            remaining.insert(fp.clone(), cnt);
        }
        for (fp, cnt) in &base.accepted_counts {
            remaining.entry(fp.clone()).or_insert(*cnt);
        }
    }

    let mut blocking = Vec::new();
    let mut warnings = Vec::new();
    let mut baseline_suppressed = 0usize;

    for f in &raw_findings {
        let unsuppressible = matches!(
            f.rule_id.as_str(),
            "PERMISSION_ESCALATION" | "CSP_WEAKENED" | "MANIFEST_MALFORMED" | "MANIFEST_MISSING"
        );
        if !unsuppressible {
            if let Some(rem) = remaining.get_mut(&f.fingerprint) {
                if *rem > 0 {
                    *rem -= 1;
                    baseline_suppressed += 1;
                    continue;
                }
            }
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

fn resolve_git_config_path(project_root: &Path) -> Option<PathBuf> {
    let dot_git = project_root.join(".git");
    if dot_git.is_dir() {
        let cfg = dot_git.join("config");
        if cfg.is_file() {
            return Some(cfg);
        }
    } else if dot_git.is_file() {
        if let Ok(txt) = fs::read_to_string(&dot_git) {
            for line in txt.lines() {
                if let Some(rest) = line.trim().strip_prefix("gitdir:") {
                    let gd = rest.trim();
                    let gd_path = if Path::new(gd).is_absolute() {
                        PathBuf::from(gd)
                    } else {
                        project_root.join(gd)
                    };
                    let cfg = gd_path.join("config");
                    if cfg.is_file() {
                        return Some(cfg);
                    }
                }
            }
        }
    }
    None
}

fn encode_hex_lower(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn encode_b64_url(input: &[u8]) -> String {
    encode_b64(input)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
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
            let url_enc_lo = {
                let mut out = String::with_capacity(url_enc.len());
                let bytes = url_enc.as_bytes();
                let mut i = 0;
                while i < bytes.len() {
                    if bytes[i] == b'%' && i + 2 < bytes.len() {
                        out.push('%');
                        out.push((bytes[i + 1] as char).to_ascii_lowercase());
                        out.push((bytes[i + 2] as char).to_ascii_lowercase());
                        i += 3;
                    } else {
                        out.push(bytes[i] as char);
                        i += 1;
                    }
                }
                out
            };
            let b64 = encode_b64(c.as_bytes());
            let b64_unpad = b64.trim_end_matches('=').to_string();
            let b64_url = encode_b64_url(c.as_bytes());
            let mut v = vec![(c.clone(), masked.clone(), "plain")];
            if c.len() >= 8 {
                let rev: String = c.chars().rev().collect();
                if rev != *c {
                    v.push((rev, masked.clone(), "reversed"));
                }
            }
            if url_enc != *c {
                v.push((url_enc.clone(), masked.clone(), "url_encoded"));
            }
            if url_enc_lo != *c && url_enc_lo != url_enc {
                v.push((url_enc_lo, masked.clone(), "url_encoded_lower"));
            }
            if c.contains(' ') {
                v.push((url_enc.replace("%20", "+"), masked.clone(), "url_encoded_plus"));
            }
            v.push((b64.clone(), masked.clone(), "base64"));
            if b64_unpad != b64 {
                v.push((b64_unpad.clone(), masked.clone(), "base64_unpadded"));
            }
            if b64_url != b64 && b64_url != b64_unpad {
                v.push((b64_url, masked.clone(), "base64url"));
            }
            if c.len() >= 6 {
                let hex_lo = encode_hex_lower(c.as_bytes());
                let hex_hi = hex_lo.to_uppercase();
                v.push((hex_lo, masked.clone(), "hex_lower"));
                v.push((hex_hi, masked.clone(), "hex_upper"));
            }
            let dbl_url = url_encode_simple(&url_enc);
            if dbl_url != url_enc {
                let dbl_lo = {
                    let mut out = String::with_capacity(dbl_url.len());
                    let bytes = dbl_url.as_bytes();
                    let mut i = 0;
                    while i < bytes.len() {
                        if bytes[i] == b'%' && i + 2 < bytes.len() {
                            out.push('%');
                            out.push((bytes[i + 1] as char).to_ascii_lowercase());
                            out.push((bytes[i + 2] as char).to_ascii_lowercase());
                            i += 3;
                        } else {
                            out.push(bytes[i] as char);
                            i += 1;
                        }
                    }
                    out
                };
                v.push((dbl_url, masked.clone(), "double_url_encoded"));
                v.push((dbl_lo, masked.clone(), "double_url_encoded_lower"));
            }
            if c.contains('/') {
                v.push((c.replace('/', "\\/"), masked.clone(), "json_escaped_slash"));
            }
            let json_uni_lo: String = c
                .bytes()
                .map(|b| {
                    if b.is_ascii_alphanumeric() {
                        (b as char).to_string()
                    } else {
                        format!("\\u{b:04x}")
                    }
                })
                .collect();
            let json_uni_hi: String = c
                .bytes()
                .map(|b| {
                    if b.is_ascii_alphanumeric() {
                        (b as char).to_string()
                    } else {
                        format!("\\u{b:04X}")
                    }
                })
                .collect();
            if json_uni_lo != *c {
                v.push((json_uni_lo, masked.clone(), "json_unicode_lower"));
                v.push((json_uni_hi, masked.clone(), "json_unicode_upper"));
            }
            v
        })
        .collect();

    let utf16_variants: Vec<(Vec<u8>, String, &'static str)> = canaries
        .iter()
        .filter(|c| !c.trim().is_empty())
        .flat_map(|c| {
            let masked = mask_secret(c);
            let le: Vec<u8> = c.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
            let be: Vec<u8> = c.encode_utf16().flat_map(|u| u.to_be_bytes()).collect();
            vec![(le, masked.clone(), "utf16le"), (be, masked, "utf16be")]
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
        let compact: String = text.chars().filter(|ch| !ch.is_ascii_whitespace()).collect();
        if compact.len() != text.len() {
            for c in canaries.iter().filter(|c| c.len() >= 10 && !c.chars().any(char::is_whitespace)) {
                if compact.contains(c.as_str()) {
                    out.push(json!({
                        "source": src,
                        "encoding": "whitespace_split",
                        "canary_masked": mask_secret(c)
                    }));
                }
            }
        }
    };
    let check_bytes = |src: &str, raw: &[u8], out: &mut Vec<Value>| {
        for (pat, masked, enc) in &utf16_variants {
            if !pat.is_empty() && raw.windows(pat.len()).any(|w| w == pat.as_slice()) {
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
        check_bytes("command:stdout", &out.stdout, &mut leaks);
        check_bytes("command:stderr", &out.stderr, &mut leaks);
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
        if !is_path_inside_root(project_root, &abs) {
            bail!("PATH_OUTSIDE_ROOT: target '{}' escapes project root", t);
        }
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
                    if e.depth() == 0 {
                        return true;
                    }
                    let name = e.file_name().to_string_lossy();
                    let name_low = name.to_ascii_lowercase();
                    if name == ".testlab" {
                        return false;
                    }
                    if e.file_type().is_dir() {
                        if is_build_scratch_dir(e.path(), &name_low) {
                            return false;
                        }
                        if matches!(name_low.as_str(), "dist" | "build" | "out" | "release") {
                            return true;
                        }
                    }
                    !is_ignored_dir(&name)
                })
                .filter_map(|e| e.ok())
                .filter(|e| e.file_type().is_file())
                .map(|e| e.path().to_path_buf())
                .collect()
        };
        for p in iter {
            let rel = normalize_rel_path(project_root, &p);
            let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("").to_lowercase();
            let rel_low = rel.to_lowercase();
            if let Some((arch_kind, is_declared)) = sniff_archive_kind(&p, &ext, &rel_low) {
                let (_, _, texts, _) = if arch_kind == "tar" {
                    inspect_tar_gz_archive(&p, &rel, is_output_like_target(&rel), is_declared)
                } else {
                    inspect_zip_archive(&p, &rel, is_output_like_target(&rel), is_declared)
                };
                for (label, txt) in texts {
                    files_checked += 1;
                    check_blob(&label, &txt, &mut leaks);
                }
            } else if let Ok(meta) = fs::metadata(&p) {
                if meta.len() <= MAX_TEXT_SCAN_BYTES {
                    if let Ok(raw_bytes) = fs::read(&p) {
                        let txt = String::from_utf8_lossy(&raw_bytes);
                        files_checked += 1;
                        let before_leaks = leaks.len();
                        check_blob(&rel, &txt, &mut leaks);
                        check_bytes(&rel, &raw_bytes, &mut leaks);
                        if ext == "map" && leaks.len() == before_leaks {
                            if txt.contains("\\u00") {
                                let dec = decode_json_unicode_ascii(&txt);
                                check_blob(&rel, &dec, &mut leaks);
                            }
                            if leaks.len() == before_leaks {
                                if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                                    let mut all_strs = Vec::new();
                                    collect_json_strings(&val, &mut all_strs);
                                    for (si, sc) in all_strs.iter().enumerate() {
                                        let sc_label = format!("{rel}#json[{si}]");
                                        check_blob(&sc_label, sc, &mut leaks);
                                        if sc.contains("\\u00") {
                                            let dec = decode_json_unicode_ascii(sc);
                                            check_blob(&sc_label, &dec, &mut leaks);
                                        }
                                    }
                                }
                            }
                        }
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
                if !is_path_inside_root(project_root, &p) {
                    bail!("PATH_OUTSIDE_ROOT: sarif_path '{}' escapes project root", sp);
                }
                write_sarif_report(&p, &report.raw_findings)?;
                sarif_out = Some(normalize_rel_path(project_root, &p));
            }
            let sev_rank = |s: &str| -> u8 {
                match s {
                    "critical" => 0,
                    "high" => 1,
                    "medium" => 2,
                    _ => 3,
                }
            };
            let mut blocking = report.blocking;
            let mut warnings = report.warnings;
            blocking.sort_by(|a, b| {
                (sev_rank(&a.severity), a.file.as_str(), a.line).cmp(&(
                    sev_rank(&b.severity),
                    b.file.as_str(),
                    b.line,
                ))
            });
            warnings.sort_by(|a, b| {
                (sev_rank(&a.severity), a.file.as_str(), a.line).cmp(&(
                    sev_rank(&b.severity),
                    b.file.as_str(),
                    b.line,
                ))
            });
            let blocking_count = blocking.len();
            let warning_count = warnings.len();
            let findings_truncated = blocking_count > 40;
            let warnings_truncated = warning_count > 30;
            let passed = blocking_count == 0;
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
                        blocking_count,
                        warning_count,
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
                "blocking_count": blocking_count,
                "warning_count": warning_count,
                "findings_truncated": findings_truncated,
                "warnings_truncated": warnings_truncated,
                "baseline_suppressed": report.baseline_suppressed,
                "sarif_path": sarif_out,
                "findings": blocking.into_iter().take(40).collect::<Vec<_>>(),
                "warnings": warnings.into_iter().take(30).collect::<Vec<_>>()
            }))
        }
        "baseline" => {
            if !lab_exists(project_root) {
                bail!("TestLab not initialized here; call lab_init first.");
            }
            let report = scan_output_internal(project_root, targets, include_source, strict, false)?;
            let refused_findings: Vec<&SecurityFinding> = report
                .raw_findings
                .iter()
                .filter(|f| {
                    f.severity == "critical"
                        || (f.severity == "high"
                            && (f.rule_id.starts_with("SECRET_")
                                || matches!(
                                    f.rule_id.as_str(),
                                    "SAST_SQL_INJECTION"
                                        | "SAST_FAIL_OPEN_AUTH"
                                        | "SAST_UNSAFE_DESERIALIZE"
                                        | "SAST_TLS_VERIFY_DISABLED"
                                )))
                })
                .collect();
            if !refused_findings.is_empty() {
                let rules: Vec<&str> = refused_findings.iter().map(|f| f.rule_id.as_str()).collect();
                bail!(
                    "BASELINE_REFUSED: cannot suppress {} CRITICAL/HIGH security finding(s) ({}). Fix them before locking baseline.",
                    refused_findings.len(),
                    rules.join(", ")
                );
            }
            let mut accepted_counts: BTreeMap<String, usize> = BTreeMap::new();
            for f in &report.raw_findings {
                *accepted_counts.entry(f.fingerprint.clone()).or_insert(0) += 1;
            }
            let accepted: Vec<String> = accepted_counts.keys().cloned().collect();
            let baseline = SecurityBaseline {
                schema_version: 1,
                updated_at: Utc::now().to_rfc3339(),
                accepted_fingerprints: accepted.clone(),
                accepted_counts,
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
