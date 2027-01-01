use crate::mcp::audit_integrity;
use crate::osv::{query_osv_batch, OsvScanReport};
use crate::security::scan_output_internal;
use crate::storage::{lab_exists, load_manifest};
use anyhow::{bail, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreDeduction {
    pub category: String,
    pub points: i32,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoReport {
    pub project: String,
    pub generated_at: String,
    pub domain: String,
    pub score: u8,
    pub grade: String,
    pub locked_cases: usize,
    pub anti_cheat_violations: usize,
    pub anti_cheat_warnings: usize,
    pub mock_only_detected: bool,
    pub security_blocking: usize,
    pub security_warnings: usize,
    pub agent_config_findings: usize,
    pub osv_vulns: usize,
    pub license_warnings: usize,
    pub deductions: Vec<ScoreDeduction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
}

fn grade_for(score: u8) -> &'static str {
    match score {
        90..=100 => "A",
        80..=89 => "B",
        70..=79 => "C",
        55..=69 => "D",
        _ => "F",
    }
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn generate_repo_report(
    project_root: &Path,
    format: &str,
    out_path: Option<&Path>,
    include_osv: bool,
) -> Result<RepoReport> {
    let project = project_root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("project")
        .to_string();
    let domain = if lab_exists(project_root) {
        load_manifest(project_root)
            .map(|m| m.domain)
            .unwrap_or_else(|_| "unknown".to_string())
    } else {
        "uninitialized".to_string()
    };

    let audit_val: Value = if lab_exists(project_root) {
        audit_integrity(project_root).unwrap_or_else(|_| serde_json::json!({}))
    } else {
        serde_json::json!({})
    };
    let locked_cases = audit_val
        .get("locked_cases")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let anti_cheat_violations = audit_val
        .get("anti_cheat_violations")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let anti_cheat_warnings = audit_val
        .get("anti_cheat_warnings")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let mock_only_detected = audit_val
        .get("mock_coverage")
        .and_then(|m| m.get("mock_only_detected"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let sec = scan_output_internal(project_root, &[".".into()], true, false, false)?;
    let security_blocking = sec.blocking.len();
    let security_warnings = sec.warnings.len();
    let agent_config_findings = sec
        .raw_findings
        .iter()
        .filter(|f| f.rule_id.starts_with("AGENT_"))
        .count();

    let osv_rep: OsvScanReport = query_osv_batch(project_root, !include_osv)?;
    let osv_vulns = osv_rep.vuln_count;
    let license_warnings = osv_rep.license_findings.len();

    let mut score: i32 = 100;
    let mut deductions = Vec::new();
    let mut deduct = |cat: &str, pts: i32, reason: String| {
        if pts > 0 {
            score = (score - pts).max(0);
            deductions.push(ScoreDeduction {
                category: cat.to_string(),
                points: pts,
                reason,
            });
        }
    };

    if security_blocking > 0 {
        deduct(
            "security",
            (security_blocking as i32 * 15).min(45),
            format!("{security_blocking} blocking security finding(s)"),
        );
    }
    if security_warnings > 0 {
        deduct(
            "security_warn",
            (security_warnings as i32 * 2).min(12),
            format!("{security_warnings} non-blocking security warning(s)"),
        );
    }
    if anti_cheat_violations > 0 {
        deduct(
            "anti_cheat",
            (anti_cheat_violations as i32 * 10).min(30),
            format!("{anti_cheat_violations} anti-cheat violation(s)"),
        );
    }
    if anti_cheat_warnings > 0 {
        deduct(
            "anti_cheat_warn",
            (anti_cheat_warnings as i32).min(8),
            format!("{anti_cheat_warnings} anti-cheat warning(s)"),
        );
    }
    if mock_only_detected {
        deduct(
            "mock_coverage",
            12,
            "MOCK_ONLY_COVERAGE: zero unmocked contract/integration tests".to_string(),
        );
    }
    if agent_config_findings > 0 {
        deduct(
            "agent_security",
            (agent_config_findings as i32 * 10).min(25),
            format!("{agent_config_findings} AI/MCP config security finding(s)"),
        );
    }
    if osv_vulns > 0 {
        deduct(
            "osv_cve",
            (osv_vulns as i32 * 8).min(25),
            format!("{osv_vulns} vulnerable dependency entry/entries from OSV"),
        );
    }
    if license_warnings > 0 {
        deduct(
            "license",
            (license_warnings as i32 * 4).min(10),
            format!("{license_warnings} copyleft license mismatch warning(s)"),
        );
    }
    if !lab_exists(project_root) {
        deduct(
            "integrity",
            5,
            "TestLab is not initialized in this repository".to_string(),
        );
    }

    let final_score = score.clamp(0, 100) as u8;
    let grade = grade_for(final_score).to_string();
    let generated_at = Utc::now().to_rfc3339();

    let report = RepoReport {
        project,
        generated_at,
        domain,
        score: final_score,
        grade,
        locked_cases,
        anti_cheat_violations,
        anti_cheat_warnings,
        mock_only_detected,
        security_blocking,
        security_warnings,
        agent_config_findings,
        osv_vulns,
        license_warnings,
        deductions,
        output_path: out_path.map(|p| p.to_string_lossy().replace('\\', "/")),
    };

    let fmt = format.trim().to_ascii_lowercase();
    let rendered = match fmt.as_str() {
        "json" => serde_json::to_string_pretty(&report)?,
        "md" | "markdown" => render_markdown(&report),
        "html" => render_html(&report),
        _ => bail!("invalid report format '{format}' (use json|md|html)"),
    };

    if let Some(p) = out_path {
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(p, rendered)?;
    }

    Ok(report)
}

pub fn render_markdown(r: &RepoReport) -> String {
    let mut out = format!(
        "# TestLab Health Report — `{}`\n\n- **Score:** **{}/100** (Grade **`{}`**)\n- **Domain:** `{}`\n- **Generated:** `{}`\n\n| Metric | Value |\n| :--- | ---: |\n| Locked Test Cases | {} |\n| Anti-Cheat Violations | {} |\n| Anti-Cheat Warnings | {} |\n| Mock-Only Detected | {} |\n| Security Blocking | {} |\n| Security Warnings | {} |\n| AI / MCP Config Findings | {} |\n| OSV Vulnerabilities | {} |\n| License Warnings | {} |\n",
        r.project,
        r.score,
        r.grade,
        r.domain,
        r.generated_at,
        r.locked_cases,
        r.anti_cheat_violations,
        r.anti_cheat_warnings,
        r.mock_only_detected,
        r.security_blocking,
        r.security_warnings,
        r.agent_config_findings,
        r.osv_vulns,
        r.license_warnings
    );
    if !r.deductions.is_empty() {
        out.push_str("\n## Score Deductions\n\n");
        for d in &r.deductions {
            out.push_str(&format!("- **-{} pts** (`{}`): {}\n", d.points, d.category, d.reason));
        }
    }
    out
}

pub fn render_html(r: &RepoReport) -> String {
    let accent = match r.grade.as_str() {
        "A" => "#22c55e",
        "B" => "#3b82f6",
        "C" => "#f59e0b",
        "D" => "#f97316",
        _ => "#ef4444",
    };
    let mut ded_rows = String::new();
    for d in &r.deductions {
        ded_rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td style=\"color:#f87171\">-{}</td><td>{}</td></tr>",
            escape_html(&d.category),
            d.points,
            escape_html(&d.reason)
        ));
    }
    if ded_rows.is_empty() {
        ded_rows = "<tr><td colspan=\"3\" style=\"color:#86efac\">No deductions — clean report.</td></tr>".to_string();
    }
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>TestLab Health Report — {project}</title>
<style>
body{{margin:0;padding:32px;background:#0b1120;color:#e2e8f0;font-family:system-ui,-apple-system,Segoe UI,sans-serif}}
.card{{max-width:860px;margin:0 auto;background:#111827;border:1px solid #1f2937;border-radius:16px;padding:28px}}
.hdr{{display:flex;justify-content:space-between;align-items:center;gap:16px;border-bottom:1px solid #1f2937;padding-bottom:18px}}
.grade{{width:72px;height:72px;border-radius:16px;display:flex;align-items:center;justify-content:center;font-size:36px;font-weight:800;color:#0b1120;background:{accent}}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:20px 0}}
.kpi{{background:#0f172a;border:1px solid #1e293b;border-radius:12px;padding:12px 14px}}
.kpi .lbl{{font-size:12px;color:#94a3b8}}
.kpi .val{{font-size:22px;font-weight:700;margin-top:4px}}
table{{width:100%;border-collapse:collapse;margin-top:12px;font-size:14px}}
th,td{{text-align:left;padding:10px;border-bottom:1px solid #1f2937}}
th{{color:#94a3b8;font-weight:600}}
code{{background:#1e293b;padding:2px 6px;border-radius:6px;font-size:12px}}
.foot{{margin-top:18px;font-size:12px;color:#64748b}}
</style>
</head>
<body>
<div class="card">
  <div class="hdr">
    <div>
      <div style="font-size:12px;color:#94a3b8;letter-spacing:.08em;text-transform:uppercase">TestLab Health Report</div>
      <h1 style="margin:6px 0 4px;font-size:26px">{project}</h1>
      <div style="font-size:13px;color:#94a3b8">Score: <strong>{score}/100</strong> · Domain: <code>{domain}</code></div>
    </div>
    <div class="grade">{grade}</div>
  </div>
  <div class="grid">
    <div class="kpi"><div class="lbl">Locked Cases</div><div class="val">{locked}</div></div>
    <div class="kpi"><div class="lbl">Anti-Cheat Violations</div><div class="val">{ac_v}</div></div>
    <div class="kpi"><div class="lbl">Security Blocking</div><div class="val">{sec_b}</div></div>
    <div class="kpi"><div class="lbl">AI / MCP Findings</div><div class="val">{ag}</div></div>
    <div class="kpi"><div class="lbl">OSV Vulnerabilities</div><div class="val">{osv}</div></div>
    <div class="kpi"><div class="lbl">License Warnings</div><div class="val">{lic}</div></div>
  </div>
  <h2 style="font-size:16px;margin-top:20px">Score Deductions</h2>
  <table>
    <thead><tr><th>Category</th><th>Impact</th><th>Detail</th></tr></thead>
    <tbody>{ded_rows}</tbody>
  </table>
  <div class="foot">Generated deterministically by TestLab at {ts} · Self-contained report (zero external assets).</div>
</div>
</body>
</html>"#,
        project = escape_html(&r.project),
        accent = accent,
        score = r.score,
        domain = escape_html(&r.domain),
        grade = escape_html(&r.grade),
        locked = r.locked_cases,
        ac_v = r.anti_cheat_violations,
        sec_b = r.security_blocking,
        ag = r.agent_config_findings,
        osv = r.osv_vulns,
        lic = r.license_warnings,
        ded_rows = ded_rows,
        ts = escape_html(&r.generated_at),
    )
}
