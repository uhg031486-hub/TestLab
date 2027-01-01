use crate::storage::lab_root;
use anyhow::Result;
use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// Builds a `ureq::Agent` wired with `native-tls` so HTTPS works reliably across
/// Windows, macOS, and Linux when `ureq`'s default `rustls` feature is disabled.
pub(crate) fn build_https_agent(timeout: Duration) -> ureq::Agent {
    let mut builder = ureq::AgentBuilder::new().timeout(timeout);
    if let Ok(tls) = native_tls::TlsConnector::new() {
        builder = builder.tls_connector(Arc::new(tls));
    }
    builder.build()
}

const OSV_CACHE_FILE: &str = "osv_cache.json";
const MAX_PACKAGES_PER_QUERY: usize = 500;
const CHUNK_SIZE: usize = 200;
const CACHE_TTL_SECS: i64 = 86_400;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct LockPackage {
    pub ecosystem: String, // "crates.io" | "npm" | "PyPI" | "Go"
    pub name: String,
    pub version: String,
    pub source_file: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvVulnHit {
    pub id: String,
    pub ecosystem: String,
    pub package: String,
    pub version: String,
    pub source_file: String,
    pub severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseFinding {
    pub package: String,
    pub license: String,
    pub project_license: String,
    pub source_file: String,
    pub severity: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvScanReport {
    pub status: String, // "PASS" | "FAIL" | "WARN" | "OFFLINE"
    pub offline: bool,
    pub cache_hit: bool,
    pub packages_parsed: usize,
    pub lockfiles_found: Vec<String>,
    pub vuln_count: usize,
    pub vulns: Vec<OsvVulnHit>,
    pub license_findings: Vec<LicenseFinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OsvCacheEntry {
    lock_hash: String,
    cached_at: String,
    vulns: Vec<OsvVulnHit>,
}

pub fn parse_lockfiles(project_root: &Path) -> Vec<LockPackage> {
    let mut pkgs = BTreeSet::new();

    // 1. Cargo.lock
    let cargo_lock = project_root.join("Cargo.lock");
    if cargo_lock.is_file() {
        if let Ok(txt) = fs::read_to_string(&cargo_lock) {
            let mut cur_name: Option<String> = None;
            let mut cur_ver: Option<String> = None;
            let mut has_source = false;
            let flush = |pkgs: &mut BTreeSet<LockPackage>,
                         n: &mut Option<String>,
                         v: &mut Option<String>,
                         hs: &mut bool| {
                if let (Some(name), Some(version)) = (n.take(), v.take()) {
                    // Skip workspace local packages lacking external registry source when other entries exist,
                    // while keeping explicit versions parsed cleanly.
                    let _ = *hs;
                    if !name.is_empty() && !version.is_empty() {
                        pkgs.insert(LockPackage {
                            ecosystem: "crates.io".to_string(),
                            name,
                            version,
                            source_file: "Cargo.lock".to_string(),
                        });
                    }
                }
                *hs = false;
            };
            for line in txt.lines() {
                let t = line.trim();
                if t == "[[package]]" {
                    flush(&mut pkgs, &mut cur_name, &mut cur_ver, &mut has_source);
                } else if let Some(rest) = t.strip_prefix("name =") {
                    cur_name = Some(rest.trim().trim_matches('"').to_string());
                } else if let Some(rest) = t.strip_prefix("version =") {
                    cur_ver = Some(rest.trim().trim_matches('"').to_string());
                } else if t.starts_with("source =") {
                    has_source = true;
                }
            }
            flush(&mut pkgs, &mut cur_name, &mut cur_ver, &mut has_source);
        }
    }

    // 2. package-lock.json (v2/v3 `packages` and v1 `dependencies`)
    let npm_lock = project_root.join("package-lock.json");
    if npm_lock.is_file() {
        if let Ok(txt) = fs::read_to_string(&npm_lock) {
            if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                if let Some(packages) = val.get("packages").and_then(|v| v.as_object()) {
                    for (k, entry) in packages {
                        if k.is_empty() {
                            continue;
                        }
                        let name = entry
                            .get("name")
                            .and_then(|v| v.as_str())
                            .map(str::to_string)
                            .or_else(|| {
                                k.rsplit("node_modules/")
                                    .next()
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_string)
                            });
                        let ver = entry.get("version").and_then(|v| v.as_str());
                        if let (Some(n), Some(v)) = (name, ver) {
                            if !v.is_empty() {
                                pkgs.insert(LockPackage {
                                    ecosystem: "npm".to_string(),
                                    name: n,
                                    version: v.to_string(),
                                    source_file: "package-lock.json".to_string(),
                                });
                            }
                        }
                    }
                } else if let Some(deps) = val.get("dependencies").and_then(|v| v.as_object()) {
                    for (name, entry) in deps {
                        if let Some(v) = entry.get("version").and_then(|x| x.as_str()) {
                            if !v.is_empty() && !v.starts_with("file:") {
                                pkgs.insert(LockPackage {
                                    ecosystem: "npm".to_string(),
                                    name: name.clone(),
                                    version: v.to_string(),
                                    source_file: "package-lock.json".to_string(),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. pnpm-lock.yaml (`packages:` section keys like `zod@3.23.8:` or `'/ansi-styles/4.3.0':`)
    let pnpm_lock = project_root.join("pnpm-lock.yaml");
    if pnpm_lock.is_file() {
        static PNPM_AT_RE: OnceLock<Regex> = OnceLock::new();
        static PNPM_SLASH_RE: OnceLock<Regex> = OnceLock::new();
        let at_re = PNPM_AT_RE
            .get_or_init(|| Regex::new(r"^['\x22]?(@?[^@\s'(:]+)@([0-9][^'\x22:\s(]*)").unwrap());
        let sl_re = PNPM_SLASH_RE
            .get_or_init(|| Regex::new(r"^['\x22]?/(@?[^/\s]+(?:/[^/\s]+)?)/([0-9][^'\x22:\s(]*)").unwrap());
        if let Ok(txt) = fs::read_to_string(&pnpm_lock) {
            let mut in_packages = false;
            for line in txt.lines() {
                let raw = line.trim_end();
                if raw == "packages:" {
                    in_packages = true;
                    continue;
                }
                if in_packages && !raw.is_empty() && !raw.starts_with(' ') && !raw.starts_with('\t') {
                    in_packages = false;
                    continue;
                }
                if !in_packages {
                    continue;
                }
                // Only top-level package entries under `packages:` (2-space indent)
                if raw.starts_with("  ") && !raw.starts_with("   ") {
                    let key = raw.trim().trim_end_matches(':');
                    if let Some(cap) = at_re.captures(key).or_else(|| sl_re.captures(key)) {
                        pkgs.insert(LockPackage {
                            ecosystem: "npm".to_string(),
                            name: cap[1].to_string(),
                            version: cap[2].to_string(),
                            source_file: "pnpm-lock.yaml".to_string(),
                        });
                    }
                }
            }
        }
    }

    // 4. requirements.txt (pinned `pkg==version`)
    let req_txt = project_root.join("requirements.txt");
    if req_txt.is_file() {
        static PY_PIN_RE: OnceLock<Regex> = OnceLock::new();
        let py_re = PY_PIN_RE
            .get_or_init(|| Regex::new(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?==([A-Za-z0-9._+\-]+)").unwrap());
        if let Ok(txt) = fs::read_to_string(&req_txt) {
            for line in txt.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') || t.starts_with('-') {
                    continue;
                }
                let head = t.split(';').next().unwrap_or(t).trim();
                if let Some(cap) = py_re.captures(head) {
                    pkgs.insert(LockPackage {
                        ecosystem: "PyPI".to_string(),
                        name: cap[1].to_string(),
                        version: cap[2].to_string(),
                        source_file: "requirements.txt".to_string(),
                    });
                }
            }
        }
    }

    // 5. go.sum (`module vX.Y.Z h1:...`)
    let go_sum = project_root.join("go.sum");
    if go_sum.is_file() {
        if let Ok(txt) = fs::read_to_string(&go_sum) {
            for line in txt.lines() {
                let mut parts = line.split_whitespace();
                let (Some(module), Some(ver_raw)) = (parts.next(), parts.next()) else {
                    continue;
                };
                let ver = ver_raw.strip_suffix("/go.mod").unwrap_or(ver_raw);
                if ver.starts_with('v') && !module.is_empty() {
                    pkgs.insert(LockPackage {
                        ecosystem: "Go".to_string(),
                        name: module.to_string(),
                        version: ver.to_string(),
                        source_file: "go.sum".to_string(),
                    });
                }
            }
        }
    }

    pkgs.into_iter().collect()
}

fn detect_project_license(project_root: &Path) -> Option<String> {
    let lic_path = project_root.join("LICENSE");
    if lic_path.is_file() {
        if let Ok(txt) = fs::read_to_string(&lic_path) {
            let head: String = txt.chars().take(600).collect();
            let low = head.to_lowercase();
            if low.contains("mit license") || low.contains("permission is hereby granted, free of charge") {
                return Some("MIT".to_string());
            }
            if low.contains("apache license") && low.contains("2.0") {
                return Some("Apache-2.0".to_string());
            }
            if low.contains("bsd 3-clause") || low.contains("bsd-3-clause") {
                return Some("BSD-3-Clause".to_string());
            }
            if low.contains("isc license") {
                return Some("ISC".to_string());
            }
        }
    }
    let pkg_json = project_root.join("package.json");
    if pkg_json.is_file() {
        if let Ok(txt) = fs::read_to_string(&pkg_json) {
            if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                if let Some(l) = val.get("license").and_then(|v| v.as_str()) {
                    return Some(l.to_string());
                }
            }
        }
    }
    let cargo_toml = project_root.join("Cargo.toml");
    if cargo_toml.is_file() {
        if let Ok(txt) = fs::read_to_string(&cargo_toml) {
            for line in txt.lines() {
                if let Some(rest) = line.trim().strip_prefix("license =") {
                    return Some(rest.trim().trim_matches('"').to_string());
                }
            }
        }
    }
    let npm_lock = project_root.join("package-lock.json");
    if npm_lock.is_file() {
        if let Ok(txt) = fs::read_to_string(&npm_lock) {
            if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                if let Some(l) = val.get("license").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                    return Some(l.to_string());
                }
                if let Some(l) = val
                    .get("packages")
                    .and_then(|p| p.get(""))
                    .and_then(|r| r.get("license"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    return Some(l.to_string());
                }
            }
        }
    }
    None
}

fn is_strong_copyleft(lic: &str) -> bool {
    let up = lic.to_ascii_uppercase();
    up.contains("GPL-2.0")
        || up.contains("GPL-3.0")
        || up.contains("AGPL-")
        || up.contains("SSPL-")
}

fn is_permissive_license(lic: &str) -> bool {
    let up = lic.to_ascii_uppercase();
    matches!(up.as_str(), "MIT" | "APACHE-2.0" | "BSD-2-CLAUSE" | "BSD-3-CLAUSE" | "ISC" | "UNLICENSE" | "0BSD")
}

pub fn check_licenses_in_repo(project_root: &Path) -> Vec<LicenseFinding> {
    let Some(proj_lic) = detect_project_license(project_root) else {
        return Vec::new();
    };
    if !is_permissive_license(&proj_lic) {
        return Vec::new();
    }
    let mut findings = Vec::new();
    let npm_lock = project_root.join("package-lock.json");
    if npm_lock.is_file() {
        if let Ok(txt) = fs::read_to_string(&npm_lock) {
            if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                if let Some(packages) = val.get("packages").and_then(|v| v.as_object()) {
                    for (k, entry) in packages {
                        if k.is_empty() {
                            continue;
                        }
                        let Some(dep_lic) = entry.get("license").and_then(|v| v.as_str()) else {
                            continue;
                        };
                        if is_strong_copyleft(dep_lic) {
                            let pkg_name = entry
                                .get("name")
                                .and_then(|v| v.as_str())
                                .or_else(|| k.rsplit("node_modules/").next())
                                .unwrap_or(k)
                                .to_string();
                            findings.push(LicenseFinding {
                                package: pkg_name.clone(),
                                license: dep_lic.to_string(),
                                project_license: proj_lic.clone(),
                                source_file: "package-lock.json".to_string(),
                                severity: "medium".to_string(),
                                message: format!(
                                    "Dependency '{pkg_name}' uses copyleft license '{dep_lic}' inside permissive '{proj_lic}' project."
                                ),
                            });
                        }
                    }
                }
            }
        }
    }
    findings
}

pub fn query_osv_batch(project_root: &Path, offline: bool) -> Result<OsvScanReport> {
    let all_pkgs = parse_lockfiles(project_root);
    let lockfiles_found: Vec<String> = all_pkgs
        .iter()
        .map(|p| p.source_file.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let license_findings = check_licenses_in_repo(project_root);
    let pkgs: Vec<LockPackage> = all_pkgs.into_iter().take(MAX_PACKAGES_PER_QUERY).collect();
    let packages_parsed = pkgs.len();

    if pkgs.is_empty() {
        return Ok(OsvScanReport {
            status: if license_findings.is_empty() { "PASS" } else { "WARN" }.to_string(),
            offline,
            cache_hit: false,
            packages_parsed: 0,
            lockfiles_found,
            vuln_count: 0,
            vulns: Vec::new(),
            license_findings,
            error: None,
        });
    }

    let mut hasher = blake3::Hasher::new();
    for p in &pkgs {
        hasher.update(format!("{}|{}|{}\n", p.ecosystem, p.name, p.version).as_bytes());
    }
    let lock_hash = hasher.finalize().to_hex().to_string();

    let cache_path = lab_root(project_root).join(OSV_CACHE_FILE);
    if cache_path.is_file() {
        if let Ok(txt) = fs::read_to_string(&cache_path) {
            if let Ok(entry) = serde_json::from_str::<OsvCacheEntry>(&txt) {
                let fresh = chrono::DateTime::parse_from_rfc3339(&entry.cached_at)
                    .map(|dt| (Utc::now() - dt.with_timezone(&Utc)).num_seconds() < CACHE_TTL_SECS)
                    .unwrap_or(false);
                if entry.lock_hash == lock_hash && (fresh || offline) {
                    let status = if !entry.vulns.is_empty() {
                        "FAIL"
                    } else if !license_findings.is_empty() {
                        "WARN"
                    } else {
                        "PASS"
                    };
                    return Ok(OsvScanReport {
                        status: status.to_string(),
                        offline,
                        cache_hit: true,
                        packages_parsed,
                        lockfiles_found,
                        vuln_count: entry.vulns.len(),
                        vulns: entry.vulns,
                        license_findings,
                        error: None,
                    });
                }
            }
        }
    }

    if offline {
        return Ok(OsvScanReport {
            status: if license_findings.is_empty() { "OFFLINE" } else { "WARN" }.to_string(),
            offline: true,
            cache_hit: false,
            packages_parsed,
            lockfiles_found,
            vuln_count: 0,
            vulns: Vec::new(),
            license_findings,
            error: None,
        });
    }

    let mut vulns = Vec::new();
    let agent = build_https_agent(Duration::from_secs(15));

    for chunk in pkgs.chunks(CHUNK_SIZE) {
        let queries: Vec<Value> = chunk
            .iter()
            .map(|p| {
                json!({
                    "version": p.version,
                    "package": {
                        "name": p.name,
                        "ecosystem": p.ecosystem
                    }
                })
            })
            .collect();
        let body = json!({ "queries": queries });
        let resp = match agent
            .post("https://api.osv.dev/v1/querybatch")
            .set("Content-Type", "application/json")
            .send_json(body)
        {
            Ok(r) => r,
            Err(e) => {
                return Ok(OsvScanReport {
                    status: "OFFLINE".to_string(),
                    offline: true,
                    cache_hit: false,
                    packages_parsed,
                    lockfiles_found,
                    vuln_count: vulns.len(),
                    vulns,
                    license_findings,
                    error: Some(format!("OSV API unreachable: {e}")),
                });
            }
        };
        let parsed: Value = match resp.into_json() {
            Ok(v) => v,
            Err(e) => {
                return Ok(OsvScanReport {
                    status: "OFFLINE".to_string(),
                    offline: true,
                    cache_hit: false,
                    packages_parsed,
                    lockfiles_found,
                    vuln_count: vulns.len(),
                    vulns,
                    license_findings,
                    error: Some(format!("OSV JSON decode error: {e}")),
                });
            }
        };
        if let Some(results) = parsed.get("results").and_then(|v| v.as_array()) {
            for (pkg, res) in chunk.iter().zip(results.iter()) {
                if let Some(arr) = res.get("vulns").and_then(|v| v.as_array()) {
                    for v in arr {
                        let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("UNKNOWN");
                        vulns.push(OsvVulnHit {
                            id: id.to_string(),
                            ecosystem: pkg.ecosystem.clone(),
                            package: pkg.name.clone(),
                            version: pkg.version.clone(),
                            source_file: pkg.source_file.clone(),
                            severity: "high".to_string(),
                        });
                    }
                }
            }
        }
    }

    if lab_root(project_root).is_dir() {
        let entry = OsvCacheEntry {
            lock_hash,
            cached_at: Utc::now().to_rfc3339(),
            vulns: vulns.clone(),
        };
        let _ = fs::write(&cache_path, serde_json::to_string_pretty(&entry).unwrap_or_default());
    }

    let status = if !vulns.is_empty() {
        "FAIL"
    } else if !license_findings.is_empty() {
        "WARN"
    } else {
        "PASS"
    };
    Ok(OsvScanReport {
        status: status.to_string(),
        offline: false,
        cache_hit: false,
        packages_parsed,
        lockfiles_found,
        vuln_count: vulns.len(),
        vulns,
        license_findings,
        error: None,
    })
}
