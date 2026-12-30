use crate::hub::{publish_lesson, resolve_hub_dir, top_lessons_for_domain};
use crate::models::CHAMPIONS_FILE;
use crate::runner::run_command_capture;
use crate::storage::{atomic_write_json, ensure_lab_dirs, lab_root, load_manifest, read_json};
use anyhow::{bail, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerfMetrics {
    pub p50_ms: f64,
    pub p95_ms: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_bytes: Option<u64>,
    pub runs: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OptimizationAttempt {
    pub hypothesis: String,
    pub result: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p50_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChampionHistoryEntry {
    pub ts: String,
    pub outcome: String,
    pub technique: String,
    pub metrics: PerfMetrics,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChampionRecord {
    pub target: String,
    pub command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_path: Option<String>,
    pub metrics: PerfMetrics,
    pub min_gain_pct: f64,
    pub noise_pct: f64,
    pub technique: String,
    pub updated_at: String,
    #[serde(default)]
    pub history: Vec<ChampionHistoryEntry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChampionsStore {
    pub schema_version: u32,
    pub champions: BTreeMap<String, ChampionRecord>,
}

pub fn load_champions(project_root: &Path) -> ChampionsStore {
    let p = lab_root(project_root).join(CHAMPIONS_FILE);
    read_json(&p).unwrap_or_else(|_| ChampionsStore {
        schema_version: 1,
        champions: BTreeMap::new(),
    })
}

pub fn save_champions(project_root: &Path, store: &ChampionsStore) -> Result<()> {
    ensure_lab_dirs(project_root)?;
    atomic_write_json(&lab_root(project_root).join(CHAMPIONS_FILE), store)
}

pub fn measure_command(
    project_root: &Path,
    command: &str,
    artifact_path: Option<&str>,
    runs: usize,
) -> Result<PerfMetrics> {
    if command.trim().is_empty() {
        bail!("lab_optimize requires a non-empty 'command'");
    }
    let n = runs.clamp(1, 15);
    // 1 warmup run to populate OS page cache / JIT caches
    let warm = run_command_capture(project_root, command, &[])?;
    if !warm.status.success() {
        let stderr = String::from_utf8_lossy(&warm.stderr);
        bail!("benchmark warmup failed (rc={:?}): {}", warm.status.code(), stderr.trim());
    }

    let mut samples = Vec::with_capacity(n);
    for _ in 0..n {
        let t0 = Instant::now();
        let out = run_command_capture(project_root, command, &[])?;
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            bail!("benchmark run failed (rc={:?}): {}", out.status.code(), stderr.trim());
        }
        samples.push(ms);
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let p50 = samples[samples.len() / 2];
    let p95_idx = ((samples.len() as f64 * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(samples.len() - 1);
    let p95 = samples[p95_idx];

    let artifact_bytes = if let Some(rel) = artifact_path.map(str::trim).filter(|s| !s.is_empty()) {
        let p = if Path::new(rel).is_absolute() {
            PathBuf::from(rel)
        } else {
            project_root.join(rel)
        };
        if !crate::storage::is_path_inside_root(project_root, &p) {
            bail!("PATH_OUTSIDE_ROOT: artifact_path '{}' escapes project root", rel);
        }
        fs::metadata(p).ok().map(|m| m.len())
    } else {
        None
    };

    Ok(PerfMetrics {
        p50_ms: (p50 * 100.0).round() / 100.0,
        p95_ms: (p95 * 100.0).round() / 100.0,
        artifact_bytes,
        runs: n,
    })
}

pub fn record_baseline(
    project_root: &Path,
    target: &str,
    command: &str,
    artifact_path: Option<&str>,
    runs: usize,
    min_gain_pct: f64,
    noise_pct: f64,
) -> Result<Value> {
    if target.trim().is_empty() {
        bail!("lab_optimize record_baseline requires 'target'");
    }
    let metrics = measure_command(project_root, command, artifact_path, runs)?;
    let mut store = load_champions(project_root);
    store.schema_version = 1;
    let rec = ChampionRecord {
        target: target.trim().to_string(),
        command: command.to_string(),
        artifact_path: artifact_path.map(|s| s.to_string()).filter(|s| !s.trim().is_empty()),
        metrics: metrics.clone(),
        min_gain_pct: min_gain_pct.clamp(1.0, 90.0),
        noise_pct: noise_pct.clamp(1.0, 50.0),
        technique: "baseline".to_string(),
        updated_at: Utc::now().to_rfc3339(),
        history: vec![ChampionHistoryEntry {
            ts: Utc::now().to_rfc3339(),
            outcome: "BASELINE".to_string(),
            technique: "baseline".to_string(),
            metrics: metrics.clone(),
        }],
    };
    store.champions.insert(rec.target.clone(), rec.clone());
    save_champions(project_root, &store)?;
    Ok(json!({
        "status": "BASELINE_RECORDED",
        "target": rec.target,
        "metrics": metrics,
        "min_gain_pct": rec.min_gain_pct,
        "noise_pct": rec.noise_pct
    }))
}

pub fn build_challenge(
    project_root: &Path,
    target: &str,
    hub_dir_override: Option<&str>,
) -> Result<Value> {
    let store = load_champions(project_root);
    let Some(champ) = store.champions.get(target.trim()) else {
        bail!("no champion baseline recorded for target '{target}'; call record_baseline first");
    };
    let must_beat_p50 = champ.metrics.p50_ms * (1.0 - champ.min_gain_pct / 100.0);
    let must_beat_bytes = champ
        .metrics
        .artifact_bytes
        .map(|b| ((b as f64) * (1.0 - champ.min_gain_pct / 100.0)).round() as u64);

    let domain = load_manifest(project_root)
        .map(|m| m.domain)
        .unwrap_or_else(|_| "*".to_string());
    let hub_dir = resolve_hub_dir(hub_dir_override);
    let hub_lessons = top_lessons_for_domain(&hub_dir, &domain, 3);

    let mut playbook = vec![
        "1. Eliminate redundant I/O, repeated walks, or algorithmic O(n^2) hotspots first".to_string(),
        "2. Parallelize independent work (rayon/workers) or precompile regexes/indexes once".to_string(),
        "3. Shrink payloads, lazy-load expensive paths, and preserve 100% locked test pass".to_string(),
        "4. If matching baseline, submit >= 2 distinct measured hypotheses for PARITY_VERIFIED".to_string(),
    ];
    for l in hub_lessons {
        playbook.push(format!("Hub lesson [{}]: {} ({})", l.measured_gain, l.title, l.technique));
    }

    Ok(json!({
        "status": "CHALLENGE_ACTIVE",
        "target": champ.target,
        "champion": champ.metrics,
        "must_beat_p50_ms": (must_beat_p50 * 100.0).round() / 100.0,
        "must_beat_artifact_bytes": must_beat_bytes,
        "noise_band_pct": champ.noise_pct,
        "min_gain_pct": champ.min_gain_pct,
        "playbook": playbook
    }))
}

pub fn submit_candidate(
    project_root: &Path,
    target: &str,
    command_override: Option<&str>,
    artifact_override: Option<&str>,
    runs: Option<usize>,
    technique: &str,
    attempts: &[OptimizationAttempt],
    hub_dir_override: Option<&str>,
) -> Result<Value> {
    let mut store = load_champions(project_root);
    let Some(champ) = store.champions.get_mut(target.trim()) else {
        bail!("no champion baseline recorded for target '{target}'");
    };
    let cmd = command_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&champ.command)
        .to_string();
    let art = artifact_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .or_else(|| champ.artifact_path.clone());
    let n = runs.unwrap_or(champ.metrics.runs);

    let cand = measure_command(project_root, &cmd, art.as_deref(), n)?;
    let prev = champ.metrics.clone();

    let noise_factor = 1.0 + champ.noise_pct / 100.0;
    let gain_factor = 1.0 - champ.min_gain_pct / 100.0;

    let time_regressed = prev.p50_ms > 0.0 && cand.p50_ms > prev.p50_ms * noise_factor;
    let size_regressed = match (prev.artifact_bytes, cand.artifact_bytes) {
        (Some(pb), Some(cb)) => pb > 0 && (cb as f64) > (pb as f64) * noise_factor,
        _ => false,
    };

    let time_improved = prev.p50_ms > 0.0 && cand.p50_ms <= prev.p50_ms * gain_factor;
    let size_improved = match (prev.artifact_bytes, cand.artifact_bytes) {
        (Some(pb), Some(cb)) => pb > 0 && (cb as f64) <= (pb as f64) * gain_factor,
        _ => false,
    };

    let tech_clean = if technique.trim().is_empty() {
        "candidate"
    } else {
        technique.trim()
    };

    if time_regressed || size_regressed {
        champ.history.push(ChampionHistoryEntry {
            ts: Utc::now().to_rfc3339(),
            outcome: "REGRESSION_BLOCKED".to_string(),
            technique: tech_clean.to_string(),
            metrics: cand.clone(),
        });
        save_champions(project_root, &store)?;
        return Ok(json!({
            "status": "REGRESSION_BLOCKED",
            "target": target,
            "previous": prev,
            "candidate": cand,
            "time_regressed": time_regressed,
            "size_regressed": size_regressed
        }));
    }

    if time_improved || size_improved {
        let gain_desc = if time_improved && size_improved {
            format!("p50 {:.1}->{:.1}ms, bytes {:?}->{:?}", prev.p50_ms, cand.p50_ms, prev.artifact_bytes, cand.artifact_bytes)
        } else if time_improved {
            format!("p50 {:.1}->{:.1}ms", prev.p50_ms, cand.p50_ms)
        } else {
            format!("bytes {:?}->{:?}", prev.artifact_bytes, cand.artifact_bytes)
        };
        champ.metrics = cand.clone();
        champ.technique = tech_clean.to_string();
        champ.updated_at = Utc::now().to_rfc3339();
        champ.history.push(ChampionHistoryEntry {
            ts: Utc::now().to_rfc3339(),
            outcome: "CHAMPION_PROMOTED".to_string(),
            technique: tech_clean.to_string(),
            metrics: cand.clone(),
        });
        save_champions(project_root, &store)?;

        let m_opt = load_manifest(project_root).ok();
        let hub_dir = resolve_hub_dir(hub_dir_override);
        let _ = publish_lesson(
            &hub_dir,
            m_opt.as_ref().map(|m| m.domain.as_str()).unwrap_or("*"),
            m_opt
                .as_ref()
                .and_then(|m| m.profile.languages.first().map(|s| s.as_str()))
                .unwrap_or("*"),
            "optimization",
            &format!("Champion win on {target}"),
            tech_clean,
            &gain_desc,
            m_opt.as_ref().map(|m| m.project_name.as_str()).unwrap_or("project"),
        );

        return Ok(json!({
            "status": "CHAMPION_PROMOTED",
            "target": target,
            "previous": prev,
            "champion": cand,
            "technique": tech_clean,
            "gain": gain_desc
        }));
    }

    // Parity path: require >= 2 distinct concrete hypotheses tested
    let mut distinct_hyps = std::collections::HashSet::new();
    for a in attempts {
        let h = a.hypothesis.trim().to_lowercase();
        if !h.is_empty() && !a.result.trim().is_empty() {
            distinct_hyps.insert(h);
        }
    }
    if distinct_hyps.len() >= 2 {
        champ.history.push(ChampionHistoryEntry {
            ts: Utc::now().to_rfc3339(),
            outcome: "PARITY_VERIFIED".to_string(),
            technique: tech_clean.to_string(),
            metrics: cand.clone(),
        });
        save_champions(project_root, &store)?;
        return Ok(json!({
            "status": "PARITY_VERIFIED",
            "target": target,
            "previous": prev,
            "candidate": cand,
            "hypotheses_verified": distinct_hyps.len()
        }));
    }

    Ok(json!({
        "status": "PARITY_UNPROVEN",
        "target": target,
        "previous": prev,
        "candidate": cand,
        "message": "Candidate matched baseline without beating min_gain_pct. Submit >= 2 distinct measured optimization attempts (hypothesis + result) to verify parity."
    }))
}
