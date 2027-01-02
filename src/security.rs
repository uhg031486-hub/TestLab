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
        pattern: r"\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_AWS_BEDROCK_KEY",
        severity: "critical",
        pattern: r"\b(?:ABSK[A-Za-z0-9+/]{100,269}={0,2}|bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t[A-Za-z0-9_\-]{12,})",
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
        pattern: r"\b(?:glpat|gldt|glrt|glptt|glft|glimt|glsoat|glffct|glagent|gloas)-[A-Za-z0-9_\-]{20,}|\bglcbt-[A-Za-z0-9]{1,5}_[A-Za-z0-9_\-]{20,}\b|\bGR1348941[A-Za-z0-9_\-]{20,}",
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
        rule_id: "SECRET_RUBYGEMS_TOKEN",
        severity: "critical",
        pattern: r"\brubygems_[a-f0-9]{48}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_CRATESIO_TOKEN",
        severity: "critical",
        pattern: r"\bcio[A-Za-z0-9]{32}\b",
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
        rule_id: "SECRET_SHOPIFY_TOKEN",
        severity: "critical",
        pattern: r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_SLACK_TOKEN",
        severity: "critical",
        pattern: r"xox[baprs]-[0-9A-Za-z\-]{10,}",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_SLACK_APP_TOKEN",
        severity: "critical",
        pattern: r"(?i)\bxapp-\d-[A-Z0-9]+-\d+-[a-z0-9]{16,}\b",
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
        pattern: r"(?i)\bAccountKey=([A-Za-z0-9+/=]{40,90})(?:;|$|[ \t])",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_AWS_SECRET_KEY",
        severity: "critical",
        pattern: r#"(?i)aws_secret_access_key[ \t]*[:=][ \t]*['"]?([A-Za-z0-9/+=]{40})['"]?"#,
        needs_entropy: true,
    },
    SecretRule {
        rule_id: "SECRET_HTTP_BASIC_AUTH_URL",
        severity: "critical",
        pattern: r"https?://[^:\s/'\x22@]+:[^\s/'\x22]{6,}@[A-Za-z0-9._\-]+(?::\d+)?(?:/[^\s'\x22]*)?",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_ANTHROPIC_KEY",
        severity: "critical",
        pattern: r"\bsk-ant-(?:api03|admin01)-[A-Za-z0-9_\-]{40,}",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_OPENROUTER_KEY",
        severity: "critical",
        pattern: r"\bsk-or-v1-[a-f0-9]{48,}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_GROQ_KEY",
        severity: "critical",
        pattern: r"\bgsk_[A-Za-z0-9]{40,}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_PERPLEXITY_KEY",
        severity: "critical",
        pattern: r"\bpplx-[A-Za-z0-9]{40,}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_XAI_KEY",
        severity: "critical",
        pattern: r"\bxai-[A-Za-z0-9_\-]{32,}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_REPLICATE_KEY",
        severity: "critical",
        pattern: r"\br8_[A-Za-z0-9]{32,}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_DIGITALOCEAN_TOKEN",
        severity: "critical",
        pattern: r"\bdo[opr]_v1_[a-f0-9]{64}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_DOCKER_PAT",
        severity: "critical",
        pattern: r"\bdckr_pat_[A-Za-z0-9_\-]{24,}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_PLANETSCALE_TOKEN",
        severity: "critical",
        pattern: r"\bpscale_(?:tkn|oauth|pw)_[A-Za-z0-9_=\.-]{32,64}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_VAULT_TOKEN",
        severity: "critical",
        pattern: r"\bhv[sb]\.[A-Za-z0-9_\-]{24,}",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_TERRAFORM_TOKEN",
        severity: "critical",
        pattern: r"\b[a-z0-9]{14}\.atlasv1\.[a-zA-Z0-9\-_=]{50,75}",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_GRAFANA_TOKEN",
        severity: "critical",
        pattern: r"\b(?:glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}|glc_[A-Za-z0-9+/=]{32,}|eyJrIjoi[A-Za-z0-9]{70,400}={0,3})",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_DATABRICKS_TOKEN",
        severity: "critical",
        pattern: r"\bdapi[a-f0-9]{32}(?:-\d)?\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_DOPPLER_TOKEN",
        severity: "critical",
        pattern: r"\bdp\.pt\.[A-Za-z0-9]{40,}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_FLYIO_TOKEN",
        severity: "critical",
        pattern: r"\b(?:fo1_[A-Za-z0-9_\-]{40,}|fm[12][ar]?_[A-Za-z0-9+/=]{80,})",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_PULUMI_TOKEN",
        severity: "critical",
        pattern: r"\bpul-[a-f0-9]{40}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_SENTRY_TOKEN",
        severity: "critical",
        pattern: r"\bsntry[us]_[A-Za-z0-9+/=_]{40,}",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_POSTMAN_KEY",
        severity: "critical",
        pattern: r"\bPMAK-[a-fA-F0-9]{24}-[a-fA-F0-9]{34}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_AGE_SECRET_KEY",
        severity: "critical",
        pattern: r"AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_1PASSWORD_KEY",
        severity: "critical",
        pattern: r"\bA3-[A-Z0-9]{6}-(?:[A-Z0-9]{11}|[A-Z0-9]{6}-[A-Z0-9]{5})-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_TAILSCALE_KEY",
        severity: "critical",
        pattern: r"\btskey-(?:auth|api)-[A-Za-z0-9\-_]{16,}",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_CLOUDFLARE_ORIGIN_CA",
        severity: "critical",
        pattern: r"\bv1\.0-[a-f0-9]{24}-[a-f0-9]{146}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_ALIBABA_KEY",
        severity: "critical",
        pattern: r"\bLTAI[A-Za-z0-9]{20}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_HEROKU_KEY",
        severity: "critical",
        pattern: r"\bHRKU-AA[0-9A-Za-z_\-]{58}\b",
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
        pattern: r#"(?i)authorization[ \t]*[:=][ \t]*['"]?bearer[ \t]+([A-Za-z0-9_\-\.]{24,})"#,
        needs_entropy: true,
    },
    SecretRule {
        rule_id: "SECRET_BASIC_AUTH_HEADER",
        severity: "high",
        pattern: r#"(?i)authorization[ \t]*[:=][ \t]*['"]?basic[ \t]+([A-Za-z0-9+/=]{12,})"#,
        needs_entropy: false,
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
        pattern: r#""private_key_id"[ \t]*:[ \t]*"([0-9a-f]{32,48})""#,
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_NETRC_PASSWORD",
        severity: "critical",
        pattern: r#"(?i)\bmachine[ \t]+[^ \t\r\n]+[ \t]+login[ \t]+[^ \t\r\n]+[ \t]+password[ \t]+([^\s'"<>]{8,})"#,
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_HIGH_ENTROPY",
        severity: "high",
        pattern: r#"(?i)(?:[A-Z0-9_]*(?:secret|api[_-]?key|access[_-]?token|_?auth[_-]?token|client[_-]?secret|private[_-]?key|api[_-]?token|openai[_-]?key|cloudflare[_-]?api[_-]?token|credential|dd[_-]?key|datadog[_-]?(?:api|app)[_-]?key|password|passwd))[ \t]*[:=][ \t]*['"]?([A-Za-z0-9+/=_\-]{20,})['"]?"#,
        needs_entropy: true,
    },
    SecretRule {
        rule_id: "SECRET_HIGH_ENTROPY",
        severity: "high",
        pattern: r#"(?i)\b[A-Z0-9_]*(?:password|passwd|[_-]pass)[ \t]*[:=][ \t]*['"]?([A-Za-z0-9+/=_\-!@#$%^&*?.~]{14,})['"]?"#,
        needs_entropy: true,
    },
    // Gitleaks Tier-2 high-signal prefix pack (Wave 10)
    SecretRule {
        rule_id: "SECRET_AIRTABLE_PAT",
        severity: "critical",
        pattern: r"\bpat[A-Za-z0-9]{14}\.[a-f0-9]{64}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_ARTIFACTORY_TOKEN",
        severity: "critical",
        pattern: r"\b(?:AKCp[A-Za-z0-9]{69}|cmVmd[A-Za-z0-9]{59})\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_DYNATRACE_TOKEN",
        severity: "critical",
        pattern: r"\bdt0c01\.[A-Za-z0-9]{24}\.[A-Za-z0-9]{64}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_NEWRELIC_KEY",
        severity: "critical",
        pattern: r"\bNRAK-[A-Z0-9]{27}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_FIGMA_TOKEN",
        severity: "critical",
        pattern: r"\bfigd_[A-Za-z0-9_\-]{40,}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_VERCEL_TOKEN",
        severity: "critical",
        pattern: r"\bvc[pk]_[A-Za-z0-9_\-]{24,}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_NETLIFY_TOKEN",
        severity: "critical",
        pattern: r"\bnfp_[A-Za-z0-9_\-]{36,}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_NEON_API_KEY",
        severity: "critical",
        pattern: r"\bnapi_[a-z0-9]{50,}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_DISCORD_WEBHOOK",
        severity: "critical",
        pattern: r"https://discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9_\-]{60,}",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_SENDINBLUE_KEY",
        severity: "critical",
        pattern: r"\bxkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_SHIPPO_TOKEN",
        severity: "critical",
        pattern: r"\bshippo_live_[a-fA-F0-9]{40}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_SQUARE_TOKEN",
        severity: "critical",
        pattern: r"\bsq0(?:atp|csp)-[A-Za-z0-9_\-]{22,60}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_RAZORPAY_KEY",
        severity: "critical",
        pattern: r"\brzp_live_[A-Za-z0-9]{14,}\b",
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_NUGET_PASSWORD",
        severity: "high",
        pattern: r#"(?i)<add[ \t]+key="(?:ClearText)?Password"[ \t]+value="([^"\r\n]{8,})"[ \t]*/>"#,
        needs_entropy: false,
    },
    SecretRule {
        rule_id: "SECRET_AZURE_SAS_TOKEN",
        severity: "critical",
        pattern: r"(?i)https://[a-z0-9\-]+\.(?:blob|file|queue|table)\.core\.windows\.net/[^\s'\x22<>]*[?&]sig=[A-Za-z0-9%+/=]{32,}",
        needs_entropy: false,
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
        "AKIA",
        "ASIA",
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
        "tskey-auth-",
        "tskey-api-",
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
    if seq_pairs * 100 >= (bytes.len() - 1) * 70 {
        return true;
    }
    // Catch alphabetical sequential dummies with interleaved digits (e.g. `k1AbCdEfGh2IjKlMnOpQrStUv`).
    let alpha_bytes: Vec<u8> = bytes.iter().copied().filter(|b| b.is_ascii_alphabetic()).collect();
    if alpha_bytes.len() >= 14 {
        let a_seq = alpha_bytes
            .windows(2)
            .filter(|w| w[0].abs_diff(w[1]) <= 1)
            .count();
        if a_seq * 100 >= (alpha_bytes.len() - 1) * 75 {
            return true;
        }
    }
    false
}

/// Public helper reused by `redteam.rs` to find secrets in text with strict redaction.
/// Returns tuples `(rule_id, severity, line_1idx, masked_excerpt)`.
pub fn find_secret_matches_in_text(text: &str) -> Vec<(&'static str, &'static str, usize, String)> {
    find_secret_matches_in_text_opts(text, false)
}

fn decode_b64_opt(s: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace() && *b != b'=').collect();
    if clean.len() < 4 {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    let mut i = 0;
    while i + 1 < clean.len() {
        let b0 = val(clean[i])?;
        let b1 = val(clean[i + 1])?;
        out.push((b0 << 2) | (b1 >> 4));
        if i + 2 < clean.len() {
            let b2 = val(clean[i + 2])?;
            out.push((b1 << 4) | (b2 >> 2));
            if i + 3 < clean.len() {
                let b3 = val(clean[i + 3])?;
                out.push((b2 << 6) | b3);
            }
        }
        i += 4;
    }
    Some(out)
}

pub fn find_secret_matches_in_text_opts(
    text: &str,
    is_test_non_output: bool,
) -> Vec<(&'static str, &'static str, usize, String)> {
    let set = secret_regex_set();
    let regs = secret_regexes();
    let mut hits: Vec<(&'static str, &'static str, usize, String)> = Vec::new();
    let bytes = text.as_bytes();
    let matched_set = set.matches(bytes);
    if matched_set.matched_any() {
        let mut line_starts: Vec<usize> = Vec::with_capacity(64);
        line_starts.push(0);
        for (bi, &b) in bytes.iter().enumerate() {
            if b == b'\n' {
                line_starts.push(bi + 1);
            }
        }
        let mut seen_rule_line: BTreeSet<(usize, usize)> = BTreeSet::new();
        for rule_idx in matched_set.iter() {
            let rule = &SECRET_RULES[rule_idx];
            for cap in regs[rule_idx].captures_iter(bytes) {
                let m0 = cap.get(0).unwrap();
                let line_idx = line_starts.partition_point(|&s| s <= m0.start()).saturating_sub(1);
                let line_1idx = line_idx + 1;
                if !seen_rule_line.insert((rule_idx, line_1idx)) {
                    continue;
                }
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
                if rule.rule_id == "SECRET_CRATESIO_TOKEN" {
                    let body = raw_val.strip_prefix("cio").unwrap_or(raw_val);
                    if !body.chars().any(|c| c.is_ascii_digit()) || shannon_entropy(body) < 3.6 {
                        continue;
                    }
                }
                if rule.rule_id == "SECRET_TAILSCALE_KEY" {
                    let body = raw_val
                        .strip_prefix("tskey-auth-")
                        .or_else(|| raw_val.strip_prefix("tskey-api-"))
                        .unwrap_or(raw_val);
                    if is_placeholder_value(raw_val)
                        || is_placeholder_value(body)
                        || !body.chars().any(|c| c.is_ascii_digit())
                    {
                        continue;
                    }
                }
                if rule.rule_id == "SECRET_NUGET_PASSWORD" && is_placeholder_value(raw_val) {
                    continue;
                }
                if rule.rule_id == "SECRET_DISCORD_WEBHOOK" {
                    let low = raw_val.to_ascii_lowercase();
                    if low.contains("example") || is_placeholder_value(raw_val) {
                        continue;
                    }
                }
                if rule.rule_id == "SECRET_BASIC_AUTH_HEADER" {
                    if let Some(dec) = decode_b64_opt(raw_val).and_then(|v| String::from_utf8(v).ok()) {
                        let dl = dec.to_lowercase();
                        if matches!(
                            dl.as_str(),
                            "user:pass" | "user:password" | "admin:admin" | "admin:password" | "test:test" | "foo:bar" | "username:password"
                        ) {
                            continue;
                        }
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
                        || low.contains(":#{")
                        || low.contains(":<")
                    {
                        continue;
                    }
                    if let Some((creds, host_part)) = low.rsplit_once('@') {
                        let host = host_part.split(&[':', '/'][..]).next().unwrap_or(host_part);
                        let is_local = host == "localhost" || host == "127.0.0.1";
                        let is_doc_host = matches!(host, "myhost" | "host");
                        let is_rfc1918 = {
                            let octs: Vec<u8> = host.split('.').filter_map(|p| p.parse::<u8>().ok()).collect();
                            octs.len() == 4
                                && (octs[0] == 10
                                    || (octs[0] == 192 && octs[1] == 168)
                                    || (octs[0] == 172 && (16..=31).contains(&octs[1])))
                        };
                        let is_container_host = matches!(
                            host,
                            "postgres" | "postgresql" | "mysql" | "mariadb" | "redis" | "mongo" | "mongodb" | "rabbitmq" | "db" | "database"
                        );
                        let no_scheme = creds.split_once("://").map(|(_, r)| r).unwrap_or(creds);
                        let (user, pw) = no_scheme.split_once(':').unwrap_or(("", no_scheme));
                        if is_placeholder_value(pw) {
                            continue;
                        }
                        let is_compose_default = is_container_host
                            && !user.is_empty()
                            && user == pw
                            && matches!(
                                pw,
                                "postgres" | "root" | "admin" | "test" | "dev" | "mysql" | "mariadb"
                            );
                        if is_compose_default
                            || ((is_local || is_doc_host || (is_test_non_output && is_container_host))
                            && (user == "ignored"
                                || pw.starts_with("pass")
                                || pw.starts_with("pwd")
                                || pw.starts_with("mypa")
                                || pw.starts_with("s3cret")
                                || pw.starts_with("s3cr3t")
                                || pw.starts_with("sample-")
                                || pw.starts_with("sample_")
                                || pw.starts_with("upgrade-test")
                                || pw.contains("test-password")
                                || pw.contains("ci-test")
                                || pw.ends_with("-password")
                                || pw.ends_with("_password")
                                || pw.ends_with("-test")
                                || (!user.is_empty() && user == pw)
                                || matches!(pw, "dev" | "test" | "postgres" | "root" | "admin" | "secret" | "s3cret" | "s3cr3t" | "password" | "changeme")))
                        {
                            continue;
                        }
            let is_example_or_dummy_host = matches!(
                host,
                "example.com" | "example.org" | "example.net" | "example" | "localhost" | "127.0.0.1"
            ) || host.ends_with(".example.com")
                || host.ends_with(".example.org")
                || host.ends_with(".example.net")
                || host.ends_with(".example");
            if is_test_non_output
                && (is_local
                    || (is_example_or_dummy_host
                        && (pw.starts_with("pass")
                            || pw.starts_with("pwd")
                            || pw.starts_with("s3cret")
                            || pw.starts_with("sample")
                            || pw.starts_with("test")
                            || pw.starts_with("dummy")
                            || (!user.is_empty() && user == pw)))
                    || ((is_container_host
                        || is_rfc1918
                        || host.ends_with(".internal")
                        || host.ends_with(".local")
                        || host.ends_with(".test"))
                        && ((!user.is_empty() && user == pw)
                            || pw.starts_with("hunter2")
                            || pw.contains("password")
                            || matches!(
                                pw,
                                "secret" | "s3cret" | "s3cr3t" | "test" | "dev" | "pass" | "password" | "admin" | "postgres" | "root"
                            ))))
            {
                is_test_db_container_fixture = true;
            }
                    }
                }
                if rule.rule_id == "SECRET_GOOGLE_API_KEY" {
                    let body = raw_val
                        .strip_prefix("AIzaSy")
                        .or_else(|| raw_val.strip_prefix("AIza"))
                        .unwrap_or(raw_val);
                    let zero_count = body.bytes().filter(|b| *b == b'0').count();
                    if zero_count >= 20 {
                        continue;
                    }
                }
                if rule.rule_id == "SECRET_HTTP_BASIC_AUTH_URL" {
                    let low = raw_val.to_lowercase();
                    if low.contains(":<") || low.contains(":${") {
                        continue;
                    }
                    if let Some((creds, host_part)) = low.rsplit_once('@') {
                        let raw_pw = creds.rsplit(':').next().unwrap_or("");
                        let pw = raw_pw.split('#').next().unwrap_or(raw_pw);
                        let is_bare_env = pw.starts_with('$')
                            && pw.len() > 1
                            && pw[1..].chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
                        if is_placeholder_value(pw)
                            || (pw.starts_with('<') && pw.ends_with('>'))
                            || pw.starts_with("${")
                            || is_bare_env
                        {
                            continue;
                        }
                        let host = host_part.split(&[':', '/'][..]).next().unwrap_or(host_part);
                        let line_txt = text
                            .lines()
                            .nth(line_1idx.saturating_sub(1))
                            .unwrap_or("")
                            .trim_start();
                        let is_comment_line = line_txt.starts_with("//")
                            || line_txt.starts_with('#')
                            || line_txt.starts_with('*')
                            || line_txt.starts_with("/*");
                        if is_comment_line
                            && (host.len() == 1
                                || matches!(host, "host" | "myhost" | "example" | "example.com" | "example.org" | "example.net")
                                || host.ends_with(".invalid")
                                || host.ends_with(".example"))
                            && matches!(
                                pw,
                                "secret" | "pass" | "password" | "token" | "key" | "pwd" | "changeme" | "s3cret"
                            )
                        {
                            continue;
                        }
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
                                || pw.starts_with("s3cret")
                                || pw.ends_with("-pass")
                                || pw.ends_with("_pass")
                                || matches!(
                                    pw,
                                    "dev" | "test" | "admin" | "secret" | "s3cret" | "token" | "key" | "123456" | "12345678" | "mypassword" | "s3cr3tpass" | "in-url-value" | "callback-pass"
                                ))
                        {
                            continue;
                        }
                    }
                }
                if rule.rule_id == "SECRET_LLM_OR_API_KEY" {
                    if hits.iter().any(|(rid, _, ln, _)| {
                        *ln == line_1idx && matches!(*rid, "SECRET_ANTHROPIC_KEY" | "SECRET_OPENROUTER_KEY")
                    }) {
                        continue;
                    }
                    let body = raw_val
                        .strip_prefix("sk-proj-")
                        .or_else(|| raw_val.strip_prefix("sk-"))
                        .unwrap_or(raw_val);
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
                    let is_gh_doc_example = rule.rule_id == "SECRET_GITHUB_TOKEN"
                        && raw_val.len() == 40
                        && raw_val.starts_with("gho_16C7")
                        && raw_val.ends_with("B4a");
                    let uniq = body.bytes().collect::<BTreeSet<u8>>().len();
                    if is_gh_doc_example
                        || is_placeholder_value(raw_val)
                        || is_placeholder_value(body)
                        || (body.len() >= 8 && uniq <= 2)
                        || (rule.rule_id == "SECRET_GITHUB_TOKEN" && body.len() >= 12 && uniq <= 4)
                    {
                        continue;
                    }
                }
                if rule.needs_entropy {
                    let looks_like_dotted_ident = raw_val.contains('.')
                        && !raw_val.chars().any(|c| c.is_ascii_digit() || "!@#$%^&*".contains(c));
                    if is_placeholder_value(raw_val)
                        || looks_like_dotted_ident
                        || shannon_entropy(raw_val) < 3.6
                    {
                        continue;
                    }
                    if raw_val.len() < 20
                        && !raw_val.chars().any(|c| c.is_ascii_digit() || "!@#$%^&*".contains(c))
                    {
                        continue;
                    }
                }
                let masked = mask_secret(raw_val);
                if rule.rule_id == "SECRET_HIGH_ENTROPY"
                    && hits.iter().any(|(_, _, ln, m)| *ln == line_1idx && *m == masked)
                {
                    continue;
                }
                let is_test_sk_prefix = is_test_non_output
                    && rule.rule_id == "SECRET_LLM_OR_API_KEY"
                    && {
                        let lk = raw_val.to_ascii_lowercase();
                        let line_low = text
                            .lines()
                            .nth(line_1idx.saturating_sub(1))
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let is_fake_var = [
                            "fake_key",
                            "fake_api_key",
                            "dummy_key",
                            "mock_key",
                            "placeholder_key",
                        ]
                        .iter()
                        .any(|kw| line_low.contains(kw));
                        is_fake_var
                            || lk.starts_with("sk-test-")
                            || lk.contains("openaikey")
                            || lk.contains("anthropickey")
                            || lk.contains("synthetic")
                            || lk.contains("1234567890")
                            || lk.ends_with("123456")
                            || lk.ends_with("00000000")
                    };
                let is_test_github_synth = is_test_non_output
                    && rule.rule_id == "SECRET_GITHUB_TOKEN"
                    && {
                        let lk = raw_val.to_ascii_lowercase();
                        lk.contains("synthetic") || lk.ends_with("00000000")
                    };
                let is_test_stripe_wh = is_test_non_output
                    && rule.rule_id == "SECRET_STRIPE_WEBHOOK"
                    && raw_val
                        .strip_prefix("whsec_")
                        .and_then(decode_b64_opt)
                        .and_then(|v| String::from_utf8(v).ok())
                        .map(|s| s.to_ascii_lowercase().contains("test-signing-secret") || s.to_ascii_lowercase().contains("test-secret"))
                        .unwrap_or(false);
                if rule.rule_id == "SECRET_TELEGRAM_BOT_TOKEN" {
                    let line_txt = text
                        .lines()
                        .nth(line_1idx.saturating_sub(1))
                        .unwrap_or("")
                        .trim_start();
                    if (line_txt.starts_with('#') || line_txt.starts_with("//"))
                        && raw_val.starts_with("123456789:")
                    {
                        continue;
                    }
                }
                if rule.rule_id == "SECRET_DISCORD_BOT_TOKEN" {
                    if let Some(seg0) = raw_val.split('.').next() {
                        if let Some(dec) = decode_b64_opt(seg0).and_then(|v| String::from_utf8(v).ok()) {
                            if dec.contains("you  tried") || dec.contains("you tried") {
                                continue;
                            }
                        }
                    }
                }
                let is_test_basic_fixture = if is_test_non_output
                    && rule.rule_id == "SECRET_HTTP_BASIC_AUTH_URL"
                {
                    let low = raw_val.to_lowercase();
                    if let Some((creds, host_part)) = low.rsplit_once('@') {
                        let host = host_part.split(&[':', '/'][..]).next().unwrap_or(host_part);
                        let is_rfc2606 = matches!(host, "example" | "example.com" | "example.org" | "example.net")
                            || host.ends_with(".example.com")
                            || host.ends_with(".example.org")
                            || host.ends_with(".example.net")
                            || host.ends_with(".example")
                            || host.ends_with(".invalid")
                            || host.ends_with(".test");
                        let no_scheme = creds.split_once("://").map(|(_, r)| r).unwrap_or(creds);
                        let (user, pw) = no_scheme.split_once(':').unwrap_or(("", no_scheme));
                        is_rfc2606
                            || shannon_entropy(pw) < 3.6
                            || (matches!(user, "user" | "alice" | "bob" | "test" | "demo" | "foo" | "admin")
                                && shannon_entropy(pw) < 3.9)
                    } else {
                        false
                    }
                } else {
                    false
                };
                let is_test_aws_example = is_test_non_output
                    && rule.rule_id == "SECRET_AWS_KEY"
                    && raw_val.starts_with("AKIA")
                    && raw_val.ends_with("EXAMPLE")
                    && (raw_val.contains("IOSFODNN7") || raw_val.contains("I44QH8DHB"));
                let sev = if is_test_non_output
                    && rule.severity == "critical"
                    && rule.rule_id != "SECRET_PRIVATE_KEY"
                    && (is_sequential_dummy_secret(raw_val)
                        || is_test_basic_fixture
                        || is_test_db_container_fixture
                        || is_test_sk_prefix
                        || is_test_github_synth
                        || is_test_stripe_wh
                        || is_test_aws_example)
                {
                    "high"
                } else {
                    rule.severity
                };
                hits.push((rule.rule_id, sev, line_1idx, masked));
            }
        }
    }
    // Two-line JSON/YAML secret assignments — guarded by single-pass keyword prefilter (W9-10 perf!)
    static ML_PREFILTER: OnceLock<regex::bytes::Regex> = OnceLock::new();
    let ml_pre = ML_PREFILTER.get_or_init(|| {
        regex::bytes::RegexBuilder::new(
            r"(?i)(?:secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|api[_-]?token|openai[_-]?key|cloudflare[_-]?api[_-]?token)",
        )
        .unicode(false)
        .build()
        .unwrap()
    });
    if ml_pre.is_match(bytes) {
        let lines: Vec<&str> = text.lines().collect();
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

fn dev_home_path_regex() -> &'static regex::bytes::Regex {
    static RE: OnceLock<regex::bytes::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::bytes::RegexBuilder::new(
            r"(?:(?i:[A-Za-z]:[/\\]{1,2}Users[/\\]{1,2})|/(?:Users|home)/)([A-Za-z0-9._\-]{2,40})[/\\]",
        )
        .unicode(false)
        .build()
        .unwrap()
    })
}

fn find_dev_home_paths(text: &str) -> Vec<(usize, String)> {
    let re = dev_home_path_regex();
    if !re.is_match(text.as_bytes()) {
        return Vec::new();
    }
    let mut hits = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        for cap in re.captures_iter(line.as_bytes()) {
            let Some(full) = cap.get(0) else { continue };
            let m_start = full.start();
            let is_posix = full.as_bytes().starts_with(b"/");
            if m_start > 0 {
                if let Some(prev) = line.as_bytes().get(m_start - 1) {
                    let bad_prev = if is_posix {
                        prev.is_ascii_alphanumeric() || matches!(prev, b'.' | b'_' | b'-' | b':' | b'\\')
                    } else {
                        prev.is_ascii_alphanumeric() || matches!(prev, b'.' | b'_' | b'-')
                    };
                    if bad_prev {
                        continue;
                    }
                }
            }
            let user = cap
                .get(1)
                .and_then(|m| std::str::from_utf8(m.as_bytes()).ok())
                .unwrap_or("");
            let ul = user.to_lowercase();
            if matches!(
                ul.as_str(),
                "runner"
                    | "runneradmin"
                    | "ubuntu"
                    | "node"
                    | "user"
                    | "username"
                    | "example"
                    | "yourname"
                    | "you"
                    | "admin"
                    | "me"
                    | "to"
                    | "export"
                    | "object"
                    | "recent"
                    | "note"
                    | "js"
                    | "public"
                    | "static"
                    | "shared"
                    | "guest"
                    | "default"
                    | "anonymous"
                    | "root"
            ) || ul.chars().all(|c| c.is_ascii_digit())
                || ul.starts_with('<')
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
        pattern: r"(?:verify\s*=\s*(?:False|0)\b|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|ssl\._create_unverified_context\s*\(|\bCERT_NONE\b)",
        message: "TLS certificate verification is disabled.",
    },
    SastRule {
        rule_id: "SAST_UNSAFE_DESERIALIZE",
        severity: "high",
        pattern: r"(?:pickle\.loads?\s*\(|marshal\.loads?\s*\(|\bunserialize\s*\(|new\s+ObjectInputStream\s*\(|yaml\.unsafe_load\s*\(|yaml\.load\s*\([^)\n]*(?:UnsafeLoader|FullLoader)|yaml\.load\s*\([^,\n)]*\)\s*(?:#.*|;.*)?$)",
        message: "Potentially unsafe deserialization call.",
    },
    SastRule {
        rule_id: "SAST_SQL_INJECTION",
        severity: "high",
        pattern: r#"(?i)(?:\.execute\s*\(\s*(?:f['"][^'"]*\b(?:select|insert|update|delete)\b[^'"]*\{|['"][^'"]*\b(?:select|insert|update|delete)\b[^'"]*['"]\s*(?:\+|%|\.\s*format\s*\())|\.query\s*\(\s*(?:`[^`]*\b(?:select|insert|update|delete)\b[^`]*\$\{|['"][^'"]*\b(?:select|insert|update|delete)\b[^'"]*['"]\s*\+|fmt\.Sprintf\s*\(\s*['"][^'"]*\b(?:select|insert|update|delete)\b))"#,
        message: "Potential SQL injection via string interpolation; use parameterized queries.",
    },
    SastRule {
        rule_id: "SAST_SHELL_EXEC_SINK",
        severity: "medium",
        pattern: r#"(?:subprocess\.\w+\([^)\n]*shell\s*=\s*True|\bos\.system\s*\(|\b(?:child_process|cp)\.(?:exec|execSync)\s*\([^)\n]*(?:\+|\$\{)|Command::new\s*\(\s*"(?:sh|bash|cmd|powershell|pwsh)"\s*\)\s*\.arg\s*\(\s*"(?:-c|/c|/C)"|exec\.Command\s*\(\s*"(?:sh|bash|cmd)"\s*,\s*"(?:-c|/c|/C)"|\b(?:shell_exec|passthru|proc_open)\s*\(|Runtime\.getRuntime\s*\(\s*\)\s*\.exec\s*\()"#,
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
    // Bandit + Gosec + Semgrep Deep SAST pack (Wave 10)
    SastRule {
        rule_id: "SAST_XXE_VULNERABLE",
        severity: "high",
        pattern: r"(?:resolve_entities\s*=\s*True\b|\bLIBXML_NOENT\b|setExpandEntityReferences\s*\(\s*true\s*\))",
        message: "XML parser permits external entity expansion (XXE risk).",
    },
    SastRule {
        rule_id: "SAST_INSECURE_JWT",
        severity: "high",
        pattern: r#"(?i)(?:verify_signature['"]?\s*[:=]\s*False\b|algorithms['"]?\s*[:=]\s*\[\s*['"]none['"]|SigningMethodNone\b)"#,
        message: "JWT verification disabled or accepts unsigned 'none' algorithm.",
    },
    SastRule {
        rule_id: "SAST_WEAK_TLS_VERSION",
        severity: "high",
        pattern: r"(?:\bPROTOCOL_TLSv1(?:_1)?\b|\bPROTOCOL_SSLv[23]\b|\bVersionTLS1[01]\b)",
        message: "Deprecated weak SSL/TLS protocol version configured.",
    },
    SastRule {
        rule_id: "SAST_WORLD_WRITABLE_PERM",
        severity: "medium",
        pattern: r"(?:\bos\.chmod\s*\([^,\n]+,\s*0o?777\b|\bos\.Chmod\s*\([^,\n]+,\s*0o?777\b|\bchmodSync\s*\([^,\n]+,\s*0o?777\b)",
        message: "File permissions set to world-writable/executable (0777).",
    },
    SastRule {
        rule_id: "SAST_NOSQL_WHERE_INJECTION",
        severity: "high",
        pattern: r#"(?i)\$where\s*:\s*(?:"[^"]*"\s*\+|'[^']*'\s*\+|`[^`]*\$\{)"#,
        message: "Dynamic JavaScript expression inside MongoDB $where operator (NoSQL injection).",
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
            "json" | "map" | "yaml" | "yml" | "toml" | "env" | "txt" | "log" | "md" | "html" | "htm" | "xml" | "ini" | "cfg" | "conf" | "properties" | "pem" | "key" | "sh" | "ps1" | "bat" | "sql" | "csv" | "svg" | "tf" | "tfvars" | "hcl" | "tfstate" | "dockerfile" | "bak" | "old" | "orig"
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
    // SEC-W9-05: Detect polyglot files (e.g. PNG/GIF/PDF with appended ZIP EOCD + valid CD signature)
    use std::io::{Seek, SeekFrom};
    if let Ok(meta) = f.metadata() {
        let len = meta.len();
        if len >= 22 {
            let tail_len = len.min(65_557) as usize;
            let tail_start = len - tail_len as u64;
            if f.seek(SeekFrom::Start(tail_start)).is_ok() {
                let mut tail = vec![0u8; tail_len];
                if f.read_exact(&mut tail).is_ok() {
                    for i in (0..=tail.len().saturating_sub(22)).rev() {
                        if &tail[i..i + 4] == b"PK\x05\x06" {
                            if let Some(cd_off) = read_u32_le(&tail, i + 16) {
                                let cd_pos = cd_off as u64;
                                if cd_pos + 4 <= len && f.seek(SeekFrom::Start(cd_pos)).is_ok() {
                                    let mut sig = [0u8; 4];
                                    if f.read_exact(&mut sig).is_ok() && &sig == b"PK\x01\x02" {
                                        return Some(("zip", false));
                                    }
                                }
                            }
                            break;
                        }
                    }
                }
            }
        }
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
    // W14-07: Shell grep / regex pattern matching a PEM header (no base64 body on this or following lines).
    if line.contains("-----BEGIN ")
        && line.contains("PRIVATE KEY-----")
        && !b64_re.is_match(line)
        && (line.contains("grep ") || line.contains(")$") || line.contains("^("))
    {
        let has_later_body = lines
            .iter()
            .skip(line_1idx)
            .filter(|nl| !nl.trim().is_empty())
            .take(40)
            .take_while(|nl| !nl.contains("-----BEGIN "))
            .any(|nl| b64_re.is_match(nl));
        if !has_later_body {
            return true;
        }
    }
    // W6-05 + SEC-W8-06: Single-line doc example with ellipsis strictly inside the same quoted literal (or unquoted line).
    if let Some(b_pos) = line.find("-----BEGIN ") {
        if let Some(hdr_end_rel) = line[b_pos + 11..].find("-----") {
            let after_start = b_pos + 11 + hdr_end_rel + 5;
            let after_hdr_full = &line[after_start..];
            let open_quote = line[..b_pos]
                .chars()
                .next_back()
                .filter(|c| *c == '"' || *c == '\'');
            let after_hdr = if let Some(q) = open_quote {
                after_hdr_full.split(q).next().unwrap_or(after_hdr_full)
            } else {
                after_hdr_full
            };
            if (after_hdr.contains("...") || after_hdr.contains('…')) && !b64_re.is_match(after_hdr)
            {
                let has_later_body = lines
                    .iter()
                    .skip(line_1idx)
                    .filter(|nl| !nl.trim().is_empty())
                    .take(40)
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
        Regex::new(r#"(?:b|r|br|rb)?['"]-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----(?:\\r|\\n|\s)*['"]"#).unwrap()
    });
    if !lit_re.is_match(line) {
        return false;
    }
    static END_LIT_RE: OnceLock<Regex> = OnceLock::new();
    let end_lit_re = END_LIT_RE.get_or_init(|| {
        Regex::new(r#"(?:b|r|br|rb)?['"]-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----(?:\\r|\\n|\s)*['"]"#).unwrap()
    });
    for nl in lines
        .iter()
        .skip(line_1idx)
        .filter(|nl| !nl.trim().is_empty())
        .take(40)
    {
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
    // W8-03: A bare quoted PEM header literal with zero base64 body or non-standalone END in the next 40 non-empty lines is a constant, not a key.
    true
}

fn is_stub_pem_in_text(text: &str, line_1idx: usize) -> bool {
    let lines: Vec<&str> = text.lines().collect();
    let Some(line) = lines.get(line_1idx.saturating_sub(1)) else {
        return false;
    };
        if line.contains("-----BEGIN ")
            && (line.contains("-----…") || line.contains("-----..."))
            && !line.contains("-----END ")
        {
            return true;
        }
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
            | "id_ecdsa_sk"
            | "id_ed25519_sk"
            | "credentials.json"
            | "google-services.json"
            | ".git-credentials"
            | ".htpasswd"
            | ".pgpass"
            | ".my.cnf"
            | ".s3cfg"
            | ".boto"
            | ".dockercfg"
            | "terraform.tfstate"
            | "terraform.tfstate.backup"
            | ".vault-token"
            | "kubeconfig"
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

fn is_symlink_escaping_archive_root(link_path: &str, target: &str) -> bool {
    if target.contains('\0') {
        return true;
    }
    let norm_t = target.replace('\\', "/");
    if norm_t.starts_with('/') || norm_t.to_lowercase().contains("::$data") {
        return true;
    }
    if norm_t.len() >= 2 && norm_t.as_bytes()[0].is_ascii_alphabetic() && norm_t.as_bytes()[1] == b':' {
        return true;
    }
    if norm_t.contains(':') {
        return true;
    }
    let norm_l = link_path.replace('\\', "/");
    let mut stack: Vec<&str> = norm_l
        .rsplit_once('/')
        .map(|(dir, _)| dir.split('/').filter(|s| !s.is_empty() && *s != ".").collect())
        .unwrap_or_default();
    for seg in norm_t.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if stack.pop().is_none() {
                return true;
            }
        } else {
            stack.push(seg);
        }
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
    is_netrc_placeholder_pw_opts(pw, true)
}

fn is_netrc_placeholder_pw_opts(pw: &str, allow_escaped_nl_split: bool) -> bool {
    let clean_pw = if allow_escaped_nl_split {
        pw.split("\\n")
            .next()
            .unwrap_or(pw)
            .split("\\r")
            .next()
            .unwrap_or("")
    } else {
        pw
    }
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
    if matches!(
        clean_pw.to_ascii_lowercase().as_str(),
        "pass" | "pwd" | "secret" | "token"
    ) {
        return true;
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
            let mut block_comment_depth = 0usize;
            let mut j = i;
            while j < lines.len() {
                let bytes = lines[j].as_bytes();
                set.insert(j + 1);
                let mut ended_stmt = false;
                let mut k = 0usize;
                while k < bytes.len() {
                    let b = bytes[k];
                    if block_comment_depth > 0 {
                        if b == b'/' && k + 1 < bytes.len() && bytes[k + 1] == b'*' {
                            block_comment_depth += 1;
                            k += 2;
                            continue;
                        }
                        if b == b'*' && k + 1 < bytes.len() && bytes[k + 1] == b'/' {
                            block_comment_depth -= 1;
                            k += 2;
                            continue;
                        }
                        k += 1;
                        continue;
                    }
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
                    if b == b'/' && k + 1 < bytes.len() && bytes[k + 1] == b'*' {
                        block_comment_depth = 1;
                        k += 2;
                        continue;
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
            if val.get("sourcesContent").is_some() || val.get("sourceRoot").is_some() || val.get("sources").is_some() {
                let mut map_out = Vec::new();
                if let Some(srcs) = val.get("sources").and_then(|v| v.as_array()) {
                    for item in srcs {
                        if let Some(sp) = item.as_str() {
                            let norm_sp = sp.replace('\\', "/").to_ascii_lowercase();
                            let base = norm_sp.rsplit('/').next().unwrap_or(&norm_sp);
                            let is_safe_env = base == ".env.example"
                                || base == ".env.sample"
                                || base == ".env.template"
                                || base == ".env.dist";
                            let is_sensitive = !is_safe_env
                                && (base == ".env"
                                    || base.starts_with(".env.")
                                    || matches!(
                                        base,
                                        "id_rsa"
                                            | "id_ed25519"
                                            | "id_ecdsa"
                                            | ".netrc"
                                            | ".npmrc"
                                            | ".pgpass"
                                            | "credentials.json"
                                            | "service-account.json"
                                    )
                                    || base.ends_with(".pem")
                                    || base.ends_with(".key")
                                    || base.ends_with(".p12")
                                    || base.ends_with(".pfx"));
                            if is_sensitive {
                                let masked = format!("source:{}", base);
                                map_out.push(SecurityFinding {
                                    rule_id: "SOURCEMAP_SENSITIVE_SOURCE".to_string(),
                                    severity: "high".to_string(),
                                    file: rel_file.to_string(),
                                    line: 1,
                                    message: format!(
                                        "Sourcemap '{rel_file}' exposes sensitive source path '{base}'."
                                    ),
                                    masked_excerpt: masked.clone(),
                                    fingerprint: fingerprint_for(
                                        "SOURCEMAP_SENSITIVE_SOURCE",
                                        rel_file,
                                        &masked,
                                    ),
                                });
                            }
                        }
                    }
                }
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
        if rule_id == "SECRET_PRIVATE_KEY"
            && (is_pem_header_marker_constant(text, line) || is_stub_pem_in_text(text, line))
        {
            continue;
        }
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
    // SEC-W6-09 + SEC-W8-10: Multiline `.netrc` parser (`machine ...\n  login ...\n  password <pw>`), ignoring `macdef` blocks until blank line
    if fname_low == ".netrc" {
        static NETRC_PW_LINE_RE: OnceLock<Regex> = OnceLock::new();
        let pw_re = NETRC_PW_LINE_RE
            .get_or_init(|| Regex::new(r"(?i)^\s*password\s+([^\s]+)").unwrap());
        let mut in_machine = false;
        let mut in_macdef = false;
        for (idx, line) in text.lines().enumerate() {
            let t = line.trim();
            if t.is_empty() {
                in_macdef = false;
                continue;
            }
            if in_macdef || t.starts_with('#') {
                continue;
            }
            let tl = t.to_ascii_lowercase();
            if tl.starts_with("macdef ") {
                in_macdef = true;
                in_machine = false;
                continue;
            }
            if tl.starts_with("machine ") || tl == "default" {
                in_machine = true;
                continue;
            }
            if in_machine {
                if let Some(cap) = pw_re.captures(line) {
                    let pw = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                    if !pw.is_empty()
                        && !is_netrc_placeholder_pw_opts(pw, false)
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
                Regex::new(r"(?i)\$\{\{\s*(?:github\.event\.(?:issue|pull_request|comment|review|discussion|head_commit|commits\.\*|pages\.\*|client_payload\.\*)\.(?:title|body|head\.ref|message|page_name)|github\.event\.workflow_run\.head_branch|github\.head_ref\b)").unwrap()
            });
            static WF_INSECURE_CMD_RE: OnceLock<Regex> = OnceLock::new();
            static WF_SECRETS_INHERIT_RE: OnceLock<Regex> = OnceLock::new();
            static WF_GH_ENV_RE: OnceLock<Regex> = OnceLock::new();
            let insecure_cmd_re = WF_INSECURE_CMD_RE.get_or_init(|| {
                Regex::new(r"(?i)ACTIONS_ALLOW_UNSECURE_COMMANDS\s*:\s*['\x22]?true\b").unwrap()
            });
            let secrets_inherit_re = WF_SECRETS_INHERIT_RE.get_or_init(|| {
                Regex::new(r"(?i)^\s*secrets\s*:\s*inherit\b").unwrap()
            });
            let gh_env_re = WF_GH_ENV_RE.get_or_init(|| {
                Regex::new(r"(?i)(?:>>?\s*|\btee\b[^\n]*)(?:['\x22]?\$\{?GITHUB_(?:ENV|PATH)\}?|%(?:GITHUB_(?:ENV|PATH))%|\$env:GITHUB_(?:ENV|PATH))").unwrap()
            });
            // zizmor: artipacked check (actions/checkout without persist-credentials: false + upload-artifact)
            let has_upload_artifact = text.contains("actions/upload-artifact");
            let mut checkout_missing_persist_line: Option<usize> = None;
            if has_upload_artifact {
                let wf_lines: Vec<&str> = text.lines().collect();
                for (li, wl) in wf_lines.iter().enumerate() {
                    let wt = wl.trim_start();
                    if wt.starts_with('#') || !wt.contains("actions/checkout") {
                        continue;
                    }
                    let base_indent = wl.len() - wt.len();
                    let mut has_persist_false = false;
                    for next_l in wf_lines.iter().skip(li + 1).take(12) {
                        let nt = next_l.trim_start();
                        if nt.is_empty() || nt.starts_with('#') {
                            continue;
                        }
                        let ni = next_l.len() - nt.len();
                        if ni <= base_indent && (nt.starts_with("- ") || nt.contains(':')) {
                            break;
                        }
                        if nt.to_ascii_lowercase().contains("persist-credentials")
                            && nt.to_ascii_lowercase().contains("false")
                        {
                            has_persist_false = true;
                            break;
                        }
                    }
                    if !has_persist_false {
                        checkout_missing_persist_line = Some(li + 1);
                        break;
                    }
                }
            }
            if let Some(cln) = checkout_missing_persist_line {
                out.push(SecurityFinding {
                    rule_id: "CI_ARTIPACKED".to_string(),
                    severity: "medium".to_string(),
                    file: rel_file.to_string(),
                    line: cln,
                    message: "actions/checkout omits persist-credentials: false in workflow using upload-artifact.".to_string(),
                    masked_excerpt: "actions/checkout (persist-credentials)".to_string(),
                    fingerprint: fingerprint_for("CI_ARTIPACKED", rel_file, "artipacked"),
                });
            }
            let unpinned_re = WF_UNPINNED_RE.get_or_init(|| {
                Regex::new(r#"(?i)^\s*(?:-\s*)?uses\s*:\s*['"]?(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@(?:(?:refs/heads/)?(?:main|master|develop|head)|latest)|docker://[^\s'"]+:latest)['"]?(?:\s|$|#)"#).unwrap()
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
                if insecure_cmd_re.is_match(line) {
                    out.push(SecurityFinding {
                        rule_id: "CI_INSECURE_COMMANDS".to_string(),
                        severity: "high".to_string(),
                        file: rel_file.to_string(),
                        line: idx + 1,
                        message: "ACTIONS_ALLOW_UNSECURE_COMMANDS enables deprecated dangerous workflow commands.".to_string(),
                        masked_excerpt: "ACTIONS_ALLOW_UNSECURE_COMMANDS: true".to_string(),
                        fingerprint: fingerprint_for("CI_INSECURE_COMMANDS", rel_file, "insecure_cmds"),
                    });
                }
                if secrets_inherit_re.is_match(line) {
                    out.push(SecurityFinding {
                        rule_id: "CI_SECRETS_INHERIT".to_string(),
                        severity: "medium".to_string(),
                        file: rel_file.to_string(),
                        line: idx + 1,
                        message: "Reusable workflow call uses secrets: inherit (overprivileged secrets exposure).".to_string(),
                        masked_excerpt: "secrets: inherit".to_string(),
                        fingerprint: fingerprint_for("CI_SECRETS_INHERIT", rel_file, "secrets_inherit"),
                    });
                }
                if in_run_ctx && gh_env_re.is_match(line) && (line.contains("${{") || line.contains("$")) {
                    let ex: String = t.chars().take(60).collect();
                    out.push(SecurityFinding {
                        rule_id: "CI_GITHUB_ENV_UNTRUSTED".to_string(),
                        severity: "high".to_string(),
                        file: rel_file.to_string(),
                        line: idx + 1,
                        message: "Dynamic value written to GITHUB_ENV/GITHUB_PATH (zizmor github-env risk).".to_string(),
                        masked_excerpt: ex.clone(),
                        fingerprint: fingerprint_for("CI_GITHUB_ENV_UNTRUSTED", rel_file, &ex),
                    });
                }
            }
        }
    }
    // SEC-W9-07: GitLab CI curl|sh & package.json lifecycle scripts
    if fname_low == ".gitlab-ci.yml" || fname_low == ".gitlab-ci.yaml" {
        static GL_PIPE_RE: OnceLock<Regex> = OnceLock::new();
        let gl_re = GL_PIPE_RE.get_or_init(|| {
            Regex::new(r"(?i)(?:curl|wget)\b[^\n|]*\|\s*(?:(?:sudo|env)\s+|/(?:usr/)?bin/)*(?:sh|bash)\b").unwrap()
        });
        for (idx, line) in text.lines().enumerate() {
            let t = line.trim_start();
            if t.starts_with('#') {
                continue;
            }
            if gl_re.is_match(line) {
                let ex: String = t.chars().take(60).collect();
                out.push(SecurityFinding {
                    rule_id: "SUPPLY_CHAIN_PIPE_SH".to_string(),
                    severity: "high".to_string(),
                    file: rel_file.to_string(),
                    line: idx + 1,
                    message: "GitLab CI pipes remote download directly into shell.".to_string(),
                    masked_excerpt: ex.clone(),
                    fingerprint: fingerprint_for("SUPPLY_CHAIN_PIPE_SH", rel_file, &ex),
                });
            }
        }
    }
    if fname_low == "package.json" {
        static PKG_LIFE_RE: OnceLock<Regex> = OnceLock::new();
        let life_re = PKG_LIFE_RE.get_or_init(|| {
            Regex::new(r#"(?i)"(?:preinstall|postinstall|prepare|prepublishonly)"\s*:\s*"([^"]+)""#).unwrap()
        });
        static PKG_DANG_RE: OnceLock<Regex> = OnceLock::new();
        let dang_re = PKG_DANG_RE.get_or_init(|| {
            Regex::new(r"(?i)(?:curl|wget)\b[^|]*\|\s*(?:sh|bash|zsh)\b|\b(?:powershell|pwsh)\b|\bbash\s+-c\b").unwrap()
        });
        for (idx, line) in text.lines().enumerate() {
            if let Some(cap) = life_re.captures(line) {
                let body = &cap[1];
                if dang_re.is_match(body) {
                    let ex: String = body.chars().take(60).collect();
                    out.push(SecurityFinding {
                        rule_id: "SUPPLY_CHAIN_LIFECYCLE_SCRIPT".to_string(),
                        severity: "high".to_string(),
                        file: rel_file.to_string(),
                        line: idx + 1,
                        message: "package.json lifecycle script executes risky shell/remote download command.".to_string(),
                        masked_excerpt: ex.clone(),
                        fingerprint: fingerprint_for("SUPPLY_CHAIN_LIFECYCLE_SCRIPT", rel_file, &ex),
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
                if base_img != "scratch" && !stage_users.contains_key(&base_img) && base_img.ends_with(":latest") {
                    out.push(SecurityFinding {
                        rule_id: "DOCKERFILE_UNPINNED_BASE".to_string(),
                        severity: "medium".to_string(),
                        file: rel_file.to_string(),
                        line: idx + 1,
                        message: "Dockerfile uses unpinned :latest base image (Hadolint DL3007).".to_string(),
                        masked_excerpt: base_img.clone(),
                        fingerprint: fingerprint_for("DOCKERFILE_UNPINNED_BASE", rel_file, &base_img),
                    });
                }
                last_user = stage_users.get(&base_img).cloned().flatten();
                cur_stage_alias = cap.get(2).map(|m| m.as_str().to_ascii_lowercase());
                continue;
            }
            static DK_SUDO_RE: OnceLock<Regex> = OnceLock::new();
            let sudo_re = DK_SUDO_RE.get_or_init(|| {
                Regex::new(r"(?i)^\s*RUN\b[^\n]*\bsudo\b").unwrap()
            });
            static DK_COPY_SENS_RE: OnceLock<Regex> = OnceLock::new();
            let copy_sens_re = DK_COPY_SENS_RE.get_or_init(|| {
                Regex::new(r"(?i)^\s*(?:COPY|ADD)\s+(?:--\S+\s+)*([^\s]+)").unwrap()
            });
            if sudo_re.is_match(line) {
                let ex: String = t.chars().take(60).collect();
                out.push(SecurityFinding {
                    rule_id: "DOCKERFILE_SUDO_USAGE".to_string(),
                    severity: "medium".to_string(),
                    file: rel_file.to_string(),
                    line: idx + 1,
                    message: "Dockerfile invokes sudo inside RUN (Hadolint DL3004).".to_string(),
                    masked_excerpt: ex.clone(),
                    fingerprint: fingerprint_for("DOCKERFILE_SUDO_USAGE", rel_file, &ex),
                });
            }
            static DK_ENV_SECRET_RE: OnceLock<Regex> = OnceLock::new();
            let env_secret_re = DK_ENV_SECRET_RE.get_or_init(|| {
                Regex::new(r#"(?i)^\s*(?:ENV|ARG)\s+([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_?KEY|ACCESS_?TOKEN|AUTH_?TOKEN|PRIVATE_?KEY|CLIENT_?SECRET)[A-Z0-9_]*)\s*[= ]\s*['"]?([^\s'"]+)"#).unwrap()
            });
            if let Some(ecap) = env_secret_re.captures(line) {
                let val = ecap[2].trim();
                if !val.is_empty() && !val.starts_with('$') && !is_placeholder_value(val) {
                    let ex = format!("{}={}", &ecap[1], mask_secret(val));
                    out.push(SecurityFinding {
                        rule_id: "DOCKERFILE_SECRET_ENV_ARG".to_string(),
                        severity: "high".to_string(),
                        file: rel_file.to_string(),
                        line: idx + 1,
                        message: "Dockerfile ENV/ARG embeds hardcoded secret in image layer history (Trivy AVD-DS-0022).".to_string(),
                        masked_excerpt: ex.clone(),
                        fingerprint: fingerprint_for("DOCKERFILE_SECRET_ENV_ARG", rel_file, &ex),
                    });
                }
            }
            if let Some(ccap) = copy_sens_re.captures(line) {
                let src_low = ccap[1].replace('\\', "/").to_ascii_lowercase();
                let src_base = src_low.rsplit('/').next().unwrap_or(&src_low);
                if !matches!(src_base, ".env.example" | ".env.sample" | ".env.template" | ".env.dist")
                    && (src_base == ".env"
                        || (src_base.starts_with(".env.") && !src_base.ends_with(".example"))
                        || matches!(src_base, "id_rsa" | "id_ed25519" | ".netrc" | ".npmrc" | ".pypirc")
                        || src_low.contains(".aws/")
                        || src_low.contains(".ssh/"))
                {
                    let ex: String = t.chars().take(60).collect();
                    out.push(SecurityFinding {
                        rule_id: "DOCKERFILE_COPY_SENSITIVE".to_string(),
                        severity: "high".to_string(),
                        file: rel_file.to_string(),
                        line: idx + 1,
                        message: "Dockerfile COPY/ADD bundles sensitive credential file into image layer.".to_string(),
                        masked_excerpt: ex.clone(),
                        fingerprint: fingerprint_for("DOCKERFILE_COPY_SENSITIVE", rel_file, &ex),
                    });
                }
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
            let u_digits = u.strip_prefix('+').unwrap_or(&u);
            let is_uid_zero = !u_digits.is_empty() && u_digits.chars().all(|c| c == '0');
            if u == "root" || is_uid_zero {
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
    // Trivy-Checks / Checkov IaC pack (Wave 10): Kubernetes, Docker Compose, Terraform
    if (rel_low.ends_with(".yml") || rel_low.ends_with(".yaml"))
        && text.contains("apiVersion:")
        && (text.contains("kind: Deployment")
            || text.contains("kind: Pod")
            || text.contains("kind: DaemonSet")
            || text.contains("kind: StatefulSet")
            || text.contains("kind: Job")
            || text.contains("kind: CronJob"))
    {
        for (idx, line) in text.lines().enumerate() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let tl = t.to_ascii_lowercase();
            let push_k8s = |out: &mut Vec<SecurityFinding>, rid: &str, sev: &str, msg: &str| {
                let ex: String = t.chars().take(60).collect();
                out.push(SecurityFinding {
                    rule_id: rid.to_string(),
                    severity: sev.to_string(),
                    file: rel_file.to_string(),
                    line: idx + 1,
                    message: msg.to_string(),
                    masked_excerpt: ex.clone(),
                    fingerprint: fingerprint_for(rid, rel_file, &format!("{rid}:{}:{}", idx + 1, ex)),
                });
            };
            if tl == "privileged: true" {
                push_k8s(&mut out, "K8S_PRIVILEGED_CONTAINER", "high", "Kubernetes container runs privileged (Trivy KSV017).");
            } else if tl == "hostnetwork: true" || tl == "hostpid: true" || tl == "hostipc: true" {
                push_k8s(&mut out, "K8S_HOST_NAMESPACE", "medium", "Kubernetes pod shares host network/PID/IPC namespace.");
            } else if tl.starts_with("path:") && ["/var/run/docker.sock", "/proc", "/sys", "/etc"].iter().any(|p| tl.contains(p)) {
                push_k8s(&mut out, "K8S_HOST_PATH_SENSITIVE", "high", "Kubernetes mounts sensitive hostPath directory/socket.");
            } else if tl.contains("sys_admin") || tl.contains("net_admin") || tl.contains("net_raw") {
                push_k8s(&mut out, "K8S_DANGEROUS_CAPABILITIES", "high", "Kubernetes grants dangerous Linux capability.");
            } else if tl == "runasuser: 0" {
                push_k8s(&mut out, "K8S_RUN_AS_ROOT", "medium", "Kubernetes container runs as UID 0 (root).");
            } else if tl == "allowprivilegeescalation: true" {
                push_k8s(&mut out, "K8S_ALLOW_PRIV_ESCALATION", "medium", "Kubernetes container allows privilege escalation.");
            }
        }
    }
    if (fname_low.starts_with("docker-compose") || fname_low.starts_with("compose."))
        && (fname_low.ends_with(".yml") || fname_low.ends_with(".yaml"))
    {
        for (idx, line) in text.lines().enumerate() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let tl = t.to_ascii_lowercase();
            if tl == "privileged: true" || tl.contains("/var/run/docker.sock") {
                let ex: String = t.chars().take(60).collect();
                out.push(SecurityFinding {
                    rule_id: "COMPOSE_PRIVILEGED_OR_DOCKER_SOCK".to_string(),
                    severity: "high".to_string(),
                    file: rel_file.to_string(),
                    line: idx + 1,
                    message: "Docker Compose enables privileged mode or mounts host docker.sock.".to_string(),
                    masked_excerpt: ex.clone(),
                    fingerprint: fingerprint_for("COMPOSE_PRIVILEGED_OR_DOCKER_SOCK", rel_file, &format!("{}:{}", idx + 1, ex)),
                });
            }
        }
    }
    if rel_low.ends_with(".tf") {
        let tf_lines: Vec<&str> = text.lines().collect();
        for (idx, line) in tf_lines.iter().enumerate() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with("//") {
                continue;
            }
            let tl = t.to_ascii_lowercase();
            if (tl.contains("from_port") && (tl.contains("= 22") || tl.contains("= 3389") || tl.contains("= 5432") || tl.contains("= 3306") || tl.contains("= 0")))
                && tf_lines
                    .iter()
                    .skip(idx)
                    .take(6)
                    .any(|nl| nl.contains("0.0.0.0/0") || nl.contains("::/0"))
            {
                let ex: String = t.chars().take(60).collect();
                out.push(SecurityFinding {
                    rule_id: "TF_OPEN_ADMIN_SG".to_string(),
                    severity: "high".to_string(),
                    file: rel_file.to_string(),
                    line: idx + 1,
                    message: "Terraform security group exposes admin/DB port to 0.0.0.0/0 or ::/0.".to_string(),
                    masked_excerpt: ex.clone(),
                    fingerprint: fingerprint_for("TF_OPEN_ADMIN_SG", rel_file, &ex),
                });
            }
            if tl.contains("public-read-write")
                || tl.contains("\"public-read\"")
                || (tl.contains("publicly_accessible") && tl.contains("true"))
            {
                let ex: String = t.chars().take(60).collect();
                out.push(SecurityFinding {
                    rule_id: "TF_PUBLIC_STORAGE_OR_DB".to_string(),
                    severity: "high".to_string(),
                    file: rel_file.to_string(),
                    line: idx + 1,
                    message: "Terraform resource allows public storage or database exposure.".to_string(),
                    masked_excerpt: ex.clone(),
                    fingerprint: fingerprint_for("TF_PUBLIC_STORAGE_OR_DB", rel_file, &ex),
                });
            }
            if (tl.contains("storage_encrypted") || tl.contains("encrypted"))
                && tl.contains("= false")
            {
                let ex: String = t.chars().take(60).collect();
                out.push(SecurityFinding {
                    rule_id: "TF_UNENCRYPTED_STORAGE".to_string(),
                    severity: "medium".to_string(),
                    file: rel_file.to_string(),
                    line: idx + 1,
                    message: "Terraform disables storage encryption at rest.".to_string(),
                    masked_excerpt: ex.clone(),
                    fingerprint: fingerprint_for("TF_UNENCRYPTED_STORAGE", rel_file, &ex),
                });
            }
            if (t.contains(r#""Action":"*""#)
                || t.contains(r#""Action": "*""#)
                || t.contains(r#"\"Action\":\"*\""#)
                || t.contains(r#"\"Action\": \"*\""#))
                && (t.contains(r#""Resource":"*""#)
                    || t.contains(r#""Resource": "*""#)
                    || t.contains(r#"\"Resource\":\"*\""#)
                    || t.contains(r#"\"Resource\": \"*\""#))
            {
                out.push(SecurityFinding {
                    rule_id: "TF_IAM_WILDCARD_ADMIN".to_string(),
                    severity: "high".to_string(),
                    file: rel_file.to_string(),
                    line: idx + 1,
                    message: "Terraform IAM policy grants wildcard Action:* on Resource:*.".to_string(),
                    masked_excerpt: "Action:* Resource:*".to_string(),
                    fingerprint: fingerprint_for("TF_IAM_WILDCARD_ADMIN", rel_file, "iam_star"),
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
                        if rule.rule_id == "SAST_NOSQL_WHERE_INJECTION"
                            || (rule.rule_id == "SAST_INSECURE_JWT"
                                && (m.as_str().to_ascii_lowercase().starts_with("verify_signature")
                                    || m.as_str().to_ascii_lowercase().starts_with("algorithms"))
                                && !line.trim_start().starts_with("pattern:"))
                        {
                            all_in_str = false;
                            break;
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
        // Multiline CORS wildcard origin paired with credentials enabled (Bandit/Semgrep/Gosec)
        {
            static CORS_WILD_RE: OnceLock<Regex> = OnceLock::new();
            static CORS_CRED_RE: OnceLock<Regex> = OnceLock::new();
            let wild_re = CORS_WILD_RE.get_or_init(|| {
                Regex::new(r#"(?i)(?:allow_origins\s*=\s*\[\s*['"]\*['"]|access-control-allow-origin['"]?\s*[,:]\s*['"]\*['"])"#).unwrap()
            });
            let cred_re = CORS_CRED_RE.get_or_init(|| {
                Regex::new(r#"(?i)(?:allow_credentials\s*=\s*True\b|access-control-allow-credentials['"]?\s*[,:]\s*['"]?true\b)"#).unwrap()
            });
            for (idx, line) in lines.iter().enumerate() {
                if is_comment_line(line.trim()) || !wild_re.is_match(line) {
                    continue;
                }
                let lo = idx.saturating_sub(12);
                let hi = (idx + 13).min(lines.len());
                if lines[lo..hi].iter().any(|l| !is_comment_line(l.trim()) && cred_re.is_match(l)) {
                    out.push(SecurityFinding {
                        rule_id: "SAST_CORS_WILDCARD_CREDENTIALS".to_string(),
                        severity: "high".to_string(),
                        file: rel_file.to_string(),
                        line: idx + 1,
                        message: "CORS allows wildcard origin '*' combined with credentials enabled.".to_string(),
                        masked_excerpt: "CORS origin=* + credentials=true".to_string(),
                        fingerprint: fingerprint_for("SAST_CORS_WILDCARD_CREDENTIALS", rel_file, "cors_wild_cred"),
                    });
                    break;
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

fn archive_sensitive_severity(
    is_out: bool,
    archive_rel: &str,
    norm_low: &str,
    base_low: &str,
) -> &'static str {
    let arch_low = archive_rel.replace('\\', "/").to_lowercase();
    let arch_in_fixture = arch_low.starts_with("test/")
        || arch_low.starts_with("tests/")
        || arch_low.starts_with("fuzz/")
        || arch_low.starts_with("fixture/")
        || arch_low.starts_with("fixtures/")
        || arch_low.contains("/test/")
        || arch_low.contains("/tests/")
        || arch_low.contains("/fuzz/")
        || arch_low.contains("/fixture/")
        || arch_low.contains("/fixtures/");
    if !is_out
        && (arch_in_fixture
            || matches!(base_low, ".env.test" | ".env.local" | ".env.development")
            || norm_low.starts_with("test/")
            || norm_low.starts_with("tests/")
            || norm_low.starts_with("fuzz/")
            || norm_low.starts_with("fixture/")
            || norm_low.starts_with("fixtures/")
            || norm_low.contains("/test/")
            || norm_low.contains("/tests/")
            || norm_low.contains("/fuzz/")
            || norm_low.contains("/fixture/")
            || norm_low.contains("/fixtures/"))
    {
        "high"
    } else {
        "critical"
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
            let is_test_res_zip = !is_out && {
                let al = archive_rel.replace('\\', "/").to_lowercase();
                al.contains("/src/test/resources/") || al.contains("/tests/fixtures/") || al.contains("/testdata/")
            };
            findings.push(SecurityFinding {
                rule_id: "ARCHIVE_ZIP_SLIP".to_string(),
                severity: if is_test_res_zip { "high" } else { "critical" }.to_string(),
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
                severity: archive_sensitive_severity(is_out, archive_rel, &entry_norm_low, entry_base_low).to_string(),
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

        // SEC-W9-06: Compare CD entry name vs Local File Header entry name (detect spoofed/mismatched headers)
        if local_off + 30 <= bytes.len() && read_u32_le(&bytes, local_off) == Some(0x0403_4b50) {
            let l_name_len = read_u16_le(&bytes, local_off + 26).unwrap_or(0) as usize;
            let ln_start = local_off + 30;
            let ln_end = ln_start.saturating_add(l_name_len).min(bytes.len());
            if ln_start <= ln_end {
                let lfh_name = String::from_utf8_lossy(&bytes[ln_start..ln_end]).to_string();
                if lfh_name != entry_name {
                    findings.push(SecurityFinding {
                        rule_id: "ARCHIVE_HEADER_MISMATCH".to_string(),
                        severity: "critical".to_string(),
                        file: entry_label.clone(),
                        line: 0,
                        message: format!(
                            "ZIP header mismatch: Central Directory '{entry_name}' != Local File Header '{lfh_name}'."
                        ),
                        masked_excerpt: format!("{entry_name} != {lfh_name}").chars().take(60).collect(),
                        fingerprint: fingerprint_for("ARCHIVE_HEADER_MISMATCH", archive_rel, &format!("{entry_name}|{lfh_name}")),
                    });
                    if is_zip_slip_path(&lfh_name) {
                        findings.push(SecurityFinding {
                            rule_id: "ARCHIVE_ZIP_SLIP".to_string(),
                            severity: "critical".to_string(),
                            file: entry_label.clone(),
                            line: 0,
                            message: format!("ZIP Local File Header '{lfh_name}' escapes extraction root."),
                            masked_excerpt: lfh_name.chars().take(60).collect(),
                            fingerprint: fingerprint_for("ARCHIVE_ZIP_SLIP", archive_rel, &lfh_name),
                        });
                    }
                }
            }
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
                if kind == "__DEPTH_EXCEEDED__" {
                    let label = format!("{archive_rel}!{ename}");
                    findings.push(SecurityFinding {
                        rule_id: "ARCHIVE_DEPTH_EXCEEDED".to_string(),
                        severity: if is_out { "critical" } else { "high" }.to_string(),
                        file: label,
                        line: 0,
                        message: format!("Nested archive '{ename}' exceeds max inspection depth (4)."),
                        masked_excerpt: ename.chars().take(60).collect(),
                        fingerprint: fingerprint_for("ARCHIVE_DEPTH_EXCEEDED", archive_rel, &ename),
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
                            severity: archive_sensitive_severity(is_out, archive_rel, &norm_low, base_low).to_string(),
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
                    let check_nested_dev = kind == "__TEXT__"
                        && (is_out
                            || !(base_low.ends_with(".md")
                                || base_low.ends_with(".rst")
                                || base_low.ends_with(".txt")));
                    findings.extend(scan_text_blob(&label, &txt, check_nested_dev, false, false));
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
        if ext in zip_exts or is_tar_name(low):
            if depth >= 4:
                out.append(["__DEPTH_EXCEEDED__", name, ""])
                continue
            if info.file_size > max_entry or total + info.file_size > max_total:
                if (info.compress_size > 0 and (info.file_size / info.compress_size) > max_ratio) or info.file_size > 64 * 1024 * 1024 or total + info.file_size > 256 * 1024 * 1024:
                    out.append(["__ZIP_BOMB__", name, ""])
                else:
                    out.append(["__META__", name, ""])
                continue
            try:
                with zf.open(info, "r") as fp:
                    zraw = fp.read(max_entry + 1)
            except RuntimeError:
                out.append(["__ENCRYPTED__", name, ""])
                continue
            if len(zraw) > max_entry:
                if info.compress_size > 0 and (len(zraw) / info.compress_size) > max_ratio:
                    out.append(["__ZIP_BOMB__", name, ""])
                else:
                    out.append(["__META__", name, ""])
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
            if info.file_size > 64 * 1024 * 1024 or total + info.file_size > 256 * 1024 * 1024:
                out.append(["__ZIP_BOMB__", name, ""])
            else:
                out.append(["__META__", name, ""])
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
            if info.compress_size > 0 and (len(raw) / info.compress_size) > max_ratio:
                out.append(["__ZIP_BOMB__", name, ""])
            else:
                out.append(["__META__", name, ""])
            continue
        if total + len(raw) > max_total:
            continue
        if not is_txt and len(raw) >= 4 and (raw[:4] in (b"PK\x03\x04", b"PK\x05\x06") or raw[:2] == b"\x1f\x8b" or raw[:3] == b"BZh" or raw[:6] == b"\xfd7zXZ\x00"):
            if depth >= 4:
                out.append(["__DEPTH_EXCEEDED__", name, ""])
                continue
            try:
                if raw[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
                    with zipfile.ZipFile(io.BytesIO(raw), "r") as inner:
                        scan_zf(inner, name + "!", depth + 1)
                else:
                    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as itf:
                        scan_tf(itf, name + "!", depth + 1)
            except Exception:
                out.append(["__CORRUPT__", name, ""])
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
        if ext in zip_exts or is_tar_name(low):
            if depth >= 4:
                out.append(["__DEPTH_EXCEEDED__", name, ""])
                continue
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
                if is_zip_slip_path(leaf) || is_symlink_escaping_archive_root(leaf, &txt) {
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
            if kind == "__DEPTH_EXCEEDED__" {
                findings.push(SecurityFinding {
                    rule_id: "ARCHIVE_DEPTH_EXCEEDED".to_string(),
                    severity: if is_out { "critical" } else { "high" }.to_string(),
                    file: label,
                    line: 0,
                    message: format!("Nested archive '{leaf}' exceeds max inspection depth (4)."),
                    masked_excerpt: leaf.chars().take(60).collect(),
                    fingerprint: fingerprint_for("ARCHIVE_DEPTH_EXCEEDED", archive_rel, &ename),
                });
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
                let is_test_res_tar = !is_out && {
                    let al = archive_rel.replace('\\', "/").to_lowercase();
                    al.contains("/src/test/resources/") || al.contains("/tests/fixtures/") || al.contains("/testdata/")
                };
                findings.push(SecurityFinding {
                    rule_id: "ARCHIVE_ZIP_SLIP".to_string(),
                    severity: if is_test_res_tar { "high" } else { "critical" }.to_string(),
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
                    severity: archive_sensitive_severity(is_out, archive_rel, &norm_low, base_low).to_string(),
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
                let check_tar_dev = kind == "__TEXT__"
                    && (is_out
                        || !(base_low.ends_with(".md")
                            || base_low.ends_with(".rst")
                            || base_low.ends_with(".txt")));
                findings.extend(scan_text_blob(&label, &txt, check_tar_dev, false, false));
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
            if m.size > 64 * 1024 * 1024 or total + m.size > 256 * 1024 * 1024:
                out.append(["__ZIP_BOMB__", name, ""])
            else:
                out.append(["__META__", name, ""])
            continue
        if ext in zip_exts or is_tar_name(low):
            if depth >= 4:
                out.append(["__DEPTH_EXCEEDED__", name, ""])
                continue
            f = tf.extractfile(m)
            if f is None:
                continue
            zraw = f.read(max_entry + 1)
            if len(zraw) > max_entry:
                out.append(["__META__", name, ""])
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
            out.append(["__META__", name, ""])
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
        if ext in zip_exts or is_tar_name(low):
            if depth >= 4:
                out.append(["__DEPTH_EXCEEDED__", name, ""])
                continue
            if info.file_size > max_entry or total + info.file_size > max_total:
                if (info.compress_size > 0 and (info.file_size / info.compress_size) > max_ratio) or info.file_size > 64 * 1024 * 1024 or total + info.file_size > 256 * 1024 * 1024:
                    out.append(["__ZIP_BOMB__", name, ""])
                else:
                    out.append(["__META__", name, ""])
                continue
            try:
                with zf.open(info, "r") as fp:
                    zraw = fp.read(max_entry + 1)
            except RuntimeError:
                out.append(["__ENCRYPTED__", name, ""])
                continue
            if len(zraw) > max_entry:
                if info.compress_size > 0 and (len(zraw) / info.compress_size) > max_ratio:
                    out.append(["__ZIP_BOMB__", name, ""])
                else:
                    out.append(["__META__", name, ""])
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
            if info.file_size > 64 * 1024 * 1024 or total + info.file_size > 256 * 1024 * 1024:
                out.append(["__ZIP_BOMB__", name, ""])
            else:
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
        if not is_txt and len(raw) >= 4 and (raw[:4] in (b"PK\x03\x04", b"PK\x05\x06") or raw[:2] == b"\x1f\x8b" or raw[:3] == b"BZh" or raw[:6] == b"\xfd7zXZ\x00"):
            if depth >= 4:
                out.append(["__DEPTH_EXCEEDED__", name, ""])
                continue
            try:
                if raw[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
                    with zipfile.ZipFile(io.BytesIO(raw), "r") as inner:
                        scan_zf(inner, name + "!", depth + 1)
                else:
                    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as itf:
                        scan_tf(itf, name + "!", depth + 1)
            except Exception:
                out.append(["__CORRUPT__", name, ""])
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
        || rel_low.contains("/fixtures/")
        || rel_low.starts_with("fixtures/")
        || rel_low.contains("/testing/")
        || rel_low.contains("/dummy/")
        || rel_low.ends_with(".example")
}

fn is_path_in_build_scratch(rel_low: &str) -> bool {
    let segs: Vec<&str> = rel_low
        .trim_start_matches("./")
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    for (i, seg) in segs.iter().enumerate() {
        if matches!(*seg, "dist" | "release" | "public" | "out" | "artifacts" | "src") {
            return false;
        }
        if *seg == "build" {
            if let Some(next) = segs.get(i + 1) {
                if matches!(
                    *next,
                    "intermediates"
                        | "generated"
                        | "tmp"
                        | "kotlin"
                        | "cmakefiles"
                        | "obj"
                        | "deriveddata"
                        | "caches"
                ) {
                    return true;
                }
            }
        }
    }
    false
}

fn is_build_dev_path_exempt(rel_low: &str) -> bool {
    if is_path_in_build_scratch(rel_low) {
        return true;
    }
    let segs: Vec<&str> = rel_low
        .trim_start_matches("./")
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    for (i, seg) in segs.iter().enumerate() {
        if matches!(*seg, "dist" | "release" | "public" | "out" | "artifacts" | "src") {
            return false;
        }
        if *seg == "build" {
            if segs.get(i + 1) == Some(&"reports") {
                return true;
            }
            if segs.get(i + 1) == Some(&"outputs")
                && matches!(segs.get(i + 2).copied(), Some("logs" | "mapping"))
            {
                return true;
            }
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

            if !is_path_in_build_scratch(&rel_low) {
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
                || fname_low.contains(".env.")
                || fname_low.ends_with(".env")
                || matches!(
                    fname_low.as_str(),
                    ".npmrc"
                        | ".pypirc"
                        | ".netrc"
                        | "dockerfile"
                        | "credentials"
                        | ".git-credentials"
                        | "kubeconfig"
                        | ".htpasswd"
                        | ".pgpass"
                        | ".my.cnf"
                        | ".s3cfg"
                        | ".boto"
                        | ".dockercfg"
                        | ".vault-token"
                        | "secrets"
                        | "id_ecdsa_sk"
                        | "id_ed25519_sk"
                )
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
                            let check_dev_paths = *is_out && !is_build_dev_path_exempt(&rel_low);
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
                            // W9-04: Firebase client API keys in google-services.json / GoogleService-Info.plist
                            // are public client identifiers (restricted by package name + SHA-1), not server secrets.
                            if matches!(fname_low.as_str(), "google-services.json" | "googleservice-info.plist") {
                                for h in &mut hits {
                                    if h.rule_id == "SECRET_GOOGLE_API_KEY" && h.severity == "critical" {
                                        h.severity = "high".to_string();
                                    }
                                }
                            }
                            // Non-output tests, fixtures, gitleaks:allow / trufflehog:ignore, Rust #[cfg(test)], and .env.example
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
                                        .any(|l| {
                                            let ll = l.to_lowercase();
                                            ll.contains("gitleaks:allow") || ll.contains("trufflehog:ignore")
                                        });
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
                                        || (h.rule_id == "SECRET_AGE_SECRET_KEY" && in_rs_cfg_test)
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

    // Directly inspect AI agent / MCP configs (SKILL.md, AGENTS.md, .mcp.json, .cursor/rules/*)
    // for hidden Unicode tag chars, prompt injection, pipe-to-shell, plaintext MCP secrets & shell exec.
    raw_findings.extend(crate::agent_audit::scan_agent_configs(project_root));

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

fn encode_b32(input: &[u8]) -> String {
    const T: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut buf: u32 = 0;
    let mut bits = 0;
    for &b in input {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(T[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(T[((buf << (5 - bits)) & 31) as usize] as char);
    }
    while out.len() % 8 != 0 {
        out.push('=');
    }
    out
}

fn percent_decode_simple(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hx) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hx, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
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
            let b64_rev: String = b64.chars().rev().collect();
            let b32 = encode_b32(c.as_bytes());
            let b32_unpad = b32.trim_end_matches('=').to_string();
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
            if b64_rev != b64 {
                v.push((b64_rev, masked.clone(), "reversed_base64"));
            }
            v.push((b32.clone(), masked.clone(), "base32"));
            if b32_unpad != b32 {
                v.push((b32_unpad, masked.clone(), "base32_unpadded"));
            }
            if c.len() >= 6 {
                let hex_parts: Vec<String> = c.bytes().map(|b| format!("{b:02x}")).collect();
                let hex_lo = hex_parts.join("");
                let hex_hi = hex_lo.to_uppercase();
                let hex_colon = hex_parts.join(":");
                let hex_space = hex_parts.join(" ");
                v.push((hex_lo, masked.clone(), "hex_lower"));
                v.push((hex_hi, masked.clone(), "hex_upper"));
                v.push((hex_colon, masked.clone(), "hex_colon"));
                v.push((hex_space, masked.clone(), "hex_space"));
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
        let mut hit_any = false;
        for (needle, masked, enc) in &variants {
            if text.contains(needle.as_str()) {
                out.push(json!({
                    "source": src,
                    "encoding": enc,
                    "canary_masked": masked
                }));
                hit_any = true;
            }
        }
        let compact: String = text.chars().filter(|ch| !ch.is_ascii_whitespace()).collect();
        if compact.len() != text.len() {
            for (needle, masked, enc) in &variants {
                if matches!(
                    *enc,
                    "base64" | "base64_unpadded" | "base64url" | "reversed_base64" | "base32" | "base32_unpadded" | "hex_lower" | "hex_upper" | "hex_colon"
                ) && compact.contains(needle.as_str())
                {
                    out.push(json!({
                        "source": src,
                        "encoding": format!("{enc}_wrapped"),
                        "canary_masked": masked
                    }));
                    hit_any = true;
                }
            }
            for c in canaries.iter().filter(|c| c.len() >= 10 && !c.chars().any(char::is_whitespace)) {
                if compact.contains(c.as_str()) {
                    out.push(json!({
                        "source": src,
                        "encoding": "whitespace_split",
                        "canary_masked": mask_secret(c)
                    }));
                    hit_any = true;
                }
            }
        }
        if !hit_any && text.contains('%') {
            let pdec = percent_decode_simple(text);
            if pdec != text {
                for (needle, masked, enc) in &variants {
                    if *enc == "plain" && pdec.contains(needle.as_str()) {
                        out.push(json!({
                            "source": src,
                            "encoding": "percent_decoded_full",
                            "canary_masked": masked
                        }));
                    }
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
            let arch_opt = if is_path_in_build_scratch(&rel_low) {
                None
            } else {
                sniff_archive_kind(&p, &ext, &rel_low)
            };
            if let Some((arch_kind, is_declared)) = arch_opt {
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
        "osv" => {
            let offline = targets.iter().any(|t| t == "--offline" || t == "offline");
            let rep = crate::osv::query_osv_batch(project_root, offline)?;
            Ok(serde_json::to_value(rep)?)
        }
        "scan_agent" => {
            let findings = crate::agent_audit::scan_agent_configs(project_root);
            let blocking = findings.iter().filter(|f| f.severity == "critical").count();
            Ok(json!({
                "status": if blocking == 0 { "PASS" } else { "FAIL" },
                "blocking_count": blocking,
                "finding_count": findings.len(),
                "findings": findings
            }))
        }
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
        _ => bail!("invalid lab_security action '{action}' (use scan_output|scan_agent|osv|canary_check|audit_deps|baseline|status)"),
    }
}
