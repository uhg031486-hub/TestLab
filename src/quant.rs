use crate::scanner::is_ignored_dir;
use anyhow::{bail, Result};
use chrono::{Datelike, NaiveDate, NaiveDateTime, NaiveTime, Timelike, Weekday};
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::OnceLock;
use walkdir::WalkDir;

const EULER_MASCHERONI: f64 = 0.577_215_664_901_532_9;

// ---------------------------------------------------------------------------
// 1. Real-Tick Data Hygiene (MT5 Custom Symbols & Dukascopy CSV)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TickAuditReport {
    pub status: String, // "PASS" | "FAIL"
    pub format_detected: String,
    pub total_rows: usize,
    pub valid_ticks: usize,
    pub invalid_quote_count: usize,
    pub negative_spread_count: usize,
    pub zero_spread_count: usize,
    pub out_of_order_count: usize,
    pub duplicate_ts_count: usize,
    pub spike_count: usize,
    pub session_gap_count: usize,
    pub weekend_gap_count: usize,
    pub rollover_wide_count: usize,
    pub dst_offset_warning: Option<String>,
    pub mean_spread: f64,
    pub max_spread: f64,
    pub samples: Vec<String>,
}

fn parse_ts_flexible(raw: &str) -> Option<NaiveDateTime> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let (date_s, time_s) = s.split_once(' ').or_else(|| s.split_once('T'))?;
    let date = if let Some((a, rest)) = date_s.split_once('.') {
        let (b, c) = rest.split_once('.')?;
        if a.len() == 4 {
            // MT5: YYYY.MM.DD
            NaiveDate::from_ymd_opt(a.parse().ok()?, b.parse().ok()?, c.parse().ok()?)?
        } else {
            // Dukascopy: DD.MM.YYYY
            NaiveDate::from_ymd_opt(c.parse().ok()?, b.parse().ok()?, a.parse().ok()?)?
        }
    } else if date_s.contains('-') {
        let parts: Vec<&str> = date_s.split('-').collect();
        if parts.len() != 3 {
            return None;
        }
        NaiveDate::from_ymd_opt(
            parts[0].parse().ok()?,
            parts[1].parse().ok()?,
            parts[2].parse().ok()?,
        )?
    } else {
        return None;
    };

    let t_clean = time_s.trim_end_matches('Z');
    let (hms, frac) = t_clean.split_once('.').unwrap_or((t_clean, "0"));
    let hms_parts: Vec<&str> = hms.split(':').collect();
    if hms_parts.len() != 3 {
        return None;
    }
    let h: u32 = hms_parts[0].parse().ok()?;
    let m: u32 = hms_parts[1].parse().ok()?;
    let sec: u32 = hms_parts[2].parse().ok()?;
    let mut frac_digits: String = frac.chars().take(9).collect();
    while frac_digits.len() < 9 {
        frac_digits.push('0');
    }
    let ns: u32 = frac_digits.parse().unwrap_or(0);
    let time = NaiveTime::from_hms_nano_opt(h, m, sec, ns)?;
    Some(NaiveDateTime::new(date, time))
}

fn is_weekend_gap(prev: NaiveDateTime, curr: NaiveDateTime) -> bool {
    let dt_secs = (curr - prev).num_seconds();
    if dt_secs < 3600 * 12 {
        return false;
    }
    matches!(prev.weekday(), Weekday::Fri | Weekday::Sat)
        && matches!(curr.weekday(), Weekday::Sun | Weekday::Mon)
}

pub fn audit_ticks_csv(
    path: &Path,
    max_tick_jump_pct: f64,
    max_session_gap_secs: i64,
) -> Result<TickAuditReport> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let mut lines = reader.lines();
    let header_raw = lines.next().transpose()?.unwrap_or_default();
    let sep = if header_raw.contains('\t') { '\t' } else { ',' };
    let h_low = header_raw.to_ascii_lowercase();

    // Detect MT5 vs Dukascopy column mapping
    let is_mt5 = h_low.contains("<date>") || (h_low.contains("<bid>") && h_low.contains("<ask>"));
    let is_duka = h_low.contains("gmt time") || (h_low.contains("ask") && h_low.contains("bid"));
    let format_detected = if is_mt5 {
        "mt5"
    } else if is_duka {
        "dukascopy"
    } else {
        "generic"
    };

    let cols: Vec<String> = header_raw
        .split(sep)
        .map(|c| c.trim().trim_matches(|ch| ch == '<' || ch == '>').to_ascii_lowercase())
        .collect();
    let col_idx = |names: &[&str]| -> Option<usize> {
        cols.iter().position(|c| names.iter().any(|n| c == n))
    };

    let date_i = col_idx(&["date"]);
    let time_i = col_idx(&["time", "gmt time", "timestamp"]);
    let bid_i = col_idx(&["bid"]);
    let ask_i = col_idx(&["ask"]);

    let mut total_rows = 0usize;
    let mut valid_ticks = 0usize;
    let mut invalid_quote_count = 0usize;
    let mut negative_spread_count = 0usize;
    let mut zero_spread_count = 0usize;
    let mut out_of_order_count = 0usize;
    let mut duplicate_ts_count = 0usize;
    let mut spike_count = 0usize;
    let mut session_gap_count = 0usize;
    let mut weekend_gap_count = 0usize;
    let mut rollover_wide_count = 0usize;
    let mut spread_sum = 0.0_f64;
    let mut max_spread = 0.0_f64;
    let mut normal_spreads: Vec<f64> = Vec::new();
    let mut samples: Vec<String> = Vec::new();
    let mut friday_last_hour: Option<u32> = None;

    let mut prev_ts: Option<NaiveDateTime> = None;
    let mut prev_raw_ts: Option<NaiveDateTime> = None;
    let mut prev_mid: Option<f64> = None;

    let mut push_sample = |msg: String| {
        if samples.len() < 12 {
            samples.push(msg);
        }
    };

    for (line_idx, line_res) in lines.enumerate() {
        let Ok(line) = line_res else {
            continue;
        };
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        total_rows += 1;
        let parts: Vec<&str> = t.split(sep).collect();

        let ts_opt = if let (Some(di), Some(ti)) = (date_i, time_i) {
            if parts.len() > di.max(ti) {
                parse_ts_flexible(&format!("{} {}", parts[di], parts[ti]))
            } else {
                None
            }
        } else if let Some(ti) = time_i {
            parts.get(ti).and_then(|s| parse_ts_flexible(s))
        } else {
            parts.first().and_then(|s| parse_ts_flexible(s))
        };

        let bid_opt = bid_i
            .and_then(|i| parts.get(i))
            .and_then(|s| s.trim().parse::<f64>().ok());
        let ask_opt = ask_i
            .and_then(|i| parts.get(i))
            .and_then(|s| s.trim().parse::<f64>().ok());

        let (Some(ts), Some(bid), Some(ask)) = (ts_opt, bid_opt, ask_opt) else {
            invalid_quote_count += 1;
            push_sample(format!("row {}: unparseable timestamp/quote", line_idx + 2));
            continue;
        };
        if !bid.is_finite() || !ask.is_finite() || bid <= 0.0 || ask <= 0.0 {
            invalid_quote_count += 1;
            push_sample(format!("row {}: non-positive/NaN quote ({bid}, {ask})", line_idx + 2));
            continue;
        }

        if prev_raw_ts == Some(ts) {
            duplicate_ts_count += 1;
            push_sample(format!("row {}: duplicate timestamp {ts}", line_idx + 2));
        } else if let Some(p_ts) = prev_ts {
            let delta = (ts - p_ts).num_milliseconds();
            if delta < 0 {
                out_of_order_count += 1;
                push_sample(format!("row {}: backward timestamp {ts} < {p_ts}", line_idx + 2));
            } else if delta == 0 {
                duplicate_ts_count += 1;
                push_sample(format!("row {}: duplicate timestamp {ts}", line_idx + 2));
            } else if delta / 1000 > max_session_gap_secs {
                if is_weekend_gap(p_ts, ts) {
                    weekend_gap_count += 1;
                } else {
                    session_gap_count += 1;
                    push_sample(format!(
                        "row {}: session gap {}s ({p_ts} -> {ts})",
                        line_idx + 2,
                        delta / 1000
                    ));
                }
            }
        }
        if ts.weekday() == Weekday::Fri {
            friday_last_hour = Some(friday_last_hour.map_or(ts.hour(), |h| h.max(ts.hour())));
        }

        let spread = ask - bid;
        if spread < 0.0 {
            negative_spread_count += 1;
            push_sample(format!("row {}: crossed quote bid={bid} > ask={ask}", line_idx + 2));
        } else if spread == 0.0 {
            zero_spread_count += 1;
        } else {
            spread_sum += spread;
            if spread > max_spread {
                max_spread = spread;
            }
            let hr = ts.hour();
            let in_rollover = matches!(hr, 0 | 21 | 22 | 23) && ts.minute() <= 20;
            if in_rollover {
                if !normal_spreads.is_empty() {
                    let baseline = normal_spreads.iter().sum::<f64>() / normal_spreads.len() as f64;
                    if baseline > 0.0 && spread >= baseline * 4.0 {
                        rollover_wide_count += 1;
                        push_sample(format!(
                            "row {}: rollover spread widening {spread:.6} ({:.1}x baseline)",
                            line_idx + 2,
                            spread / baseline
                        ));
                    }
                }
            } else if normal_spreads.len() < 2000 {
                normal_spreads.push(spread);
            }
        }

        let mid = 0.5 * (bid + ask);
        if let Some(p_mid) = prev_mid {
            let jump = ((mid - p_mid) / p_mid).abs();
            if jump > max_tick_jump_pct {
                spike_count += 1;
                push_sample(format!(
                    "row {}: price spike {:.2}% ({p_mid:.5} -> {mid:.5})",
                    line_idx + 2,
                    jump * 100.0
                ));
            }
        }

        // Keep chronological high-water mark so subsequent ticks compare fairly
        prev_raw_ts = Some(ts);
        if prev_ts.map_or(true, |p| ts >= p) {
            prev_ts = Some(ts);
        }
        // Avoid anchoring prev_mid on a wild single-tick spike
        if prev_mid
            .map(|p| ((mid - p) / p).abs() <= max_tick_jump_pct)
            .unwrap_or(true)
        {
            prev_mid = Some(mid);
        }
        valid_ticks += 1;
    }

    let dst_offset_warning = friday_last_hour.and_then(|h| {
        if h >= 23 {
            Some(format!(
                "Friday ticks extend to hour {h:02}:xx — verify DST/NY-Close broker server offset (e.g. UTC+2/UTC+3)."
            ))
        } else {
            None
        }
    });

    let mean_spread = if valid_ticks > 0 {
        spread_sum / valid_ticks as f64
    } else {
        0.0
    };
    let hard_fail = invalid_quote_count > 0
        || negative_spread_count > 0
        || out_of_order_count > 0
        || spike_count > 0;

    Ok(TickAuditReport {
        status: if hard_fail { "FAIL" } else { "PASS" }.to_string(),
        format_detected: format_detected.to_string(),
        total_rows,
        valid_ticks,
        invalid_quote_count,
        negative_spread_count,
        zero_spread_count,
        out_of_order_count,
        duplicate_ts_count,
        spike_count,
        session_gap_count,
        weekend_gap_count,
        rollover_wide_count,
        dst_offset_warning,
        mean_spread,
        max_spread,
        samples,
    })
}

// ---------------------------------------------------------------------------
// 2. Anti-Lookahead Static Scanner + Freqtrade-style Recursive Drift Check
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LookaheadFinding {
    pub rule_id: String,
    pub severity: String,
    pub file: String,
    pub line: usize,
    pub snippet: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LookaheadReport {
    pub status: String,
    pub files_scanned: usize,
    pub finding_count: usize,
    pub findings: Vec<LookaheadFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecursiveDriftReport {
    pub indicator: String,
    pub period: usize,
    pub windows_checked: Vec<usize>,
    pub max_abs_drift: f64,
    pub tolerance: f64,
    pub has_drift: bool,
    pub values_at_last_bar: Vec<f64>,
}

pub fn check_lookahead_dir(root: &Path) -> Result<LookaheadReport> {
    struct Rule {
        id: &'static str,
        sev: &'static str,
        msg: &'static str,
        re: Regex,
        ext_mask: &'static [&'static str],
    }
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    let rules = RULES.get_or_init(|| {
        vec![
            Rule {
                id: "LOOKAHEAD_SHIFT_NEG",
                sev: "critical",
                msg: "Negative shift(.shift(-n)) pulls future data into historical bars.",
                re: Regex::new(r"\.shift\(\s*-\d+").unwrap(),
                ext_mask: &["py", "ipynb"],
            },
            Rule {
                id: "LOOKAHEAD_CENTER_ROLLING",
                sev: "critical",
                msg: "Centered rolling window (center=True) peeks at future bars.",
                re: Regex::new(r"\.rolling\([^)]*center\s*=\s*True").unwrap(),
                ext_mask: &["py", "ipynb"],
            },
            Rule {
                id: "LOOKAHEAD_BFILL",
                sev: "high",
                msg: "Backward fill (bfill/backfill) leaks future quotes into earlier bars.",
                re: Regex::new(r"(?:\.bfill\s*\(|\.fillna\([^)]*method\s*=\s*['\x22](?:bfill|backfill)['\x22])").unwrap(),
                ext_mask: &["py", "ipynb"],
            },
            Rule {
                id: "MQL5_UNCLOSED_BAR_PRICE",
                sev: "high",
                msg: "Reading shift=0 bar price (iClose/iHigh/iLow/iOpen(..., 0)) on live ticks causes repainting vs closed-bar backtests.",
                re: Regex::new(r"\bi(?:Close|High|Low|Open|Volume)\s*\([^)]*,\s*0\s*\)").unwrap(),
                ext_mask: &["mq4", "mq5", "mqh"],
            },
            Rule {
                id: "MQL5_UNCHECKED_ORDERSEND",
                sev: "high",
                msg: "OrderSend(...) result is unchecked; always inspect retcode (TRADE_RETCODE_DONE).",
                re: Regex::new(r"^\s*OrderSend\s*\(").unwrap(),
                ext_mask: &["mq4", "mq5", "mqh"],
            },
            Rule {
                id: "QUANT_FLOAT_LOT_EQ",
                sev: "medium",
                msg: "Direct floating-point equality on lot/volume risks IEEE-754 drift (0.1+0.2 != 0.3 / INVALID_VOLUME).",
                re: Regex::new(r"(?i)\b(?:lot|lots|volume)\s*==\s*\d+\.\d+").unwrap(),
                ext_mask: &["py", "mq4", "mq5", "mqh", "js", "ts", "rs"],
            },
        ]
    });

    let mut findings = Vec::new();
    let mut files_scanned = 0usize;

    for entry in WalkDir::new(root)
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
        let ext = p
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(ext.as_str(), "py" | "ipynb" | "mq4" | "mq5" | "mqh" | "js" | "ts" | "rs") {
            continue;
        }
        let Ok(txt) = fs::read_to_string(p) else {
            continue;
        };
        files_scanned += 1;
        let rel = p
            .strip_prefix(root)
            .unwrap_or(p)
            .to_string_lossy()
            .replace('\\', "/");

        for (idx, line) in txt.lines().enumerate() {
            let tr = line.trim();
            if tr.starts_with('#') || tr.starts_with("//") {
                continue;
            }
            for r in rules {
                if !r.ext_mask.contains(&ext.as_str()) {
                    continue;
                }
                if r.re.is_match(line) {
                    findings.push(LookaheadFinding {
                        rule_id: r.id.to_string(),
                        severity: r.sev.to_string(),
                        file: rel.clone(),
                        line: idx + 1,
                        snippet: tr.chars().take(100).collect(),
                        message: r.msg.to_string(),
                    });
                }
            }
        }
    }

    let has_crit_or_high = findings
        .iter()
        .any(|f| matches!(f.severity.as_str(), "critical" | "high"));
    Ok(LookaheadReport {
        status: if has_crit_or_high { "FAIL" } else { "PASS" }.to_string(),
        files_scanned,
        finding_count: findings.len(),
        findings,
    })
}

fn eval_indicator_last(slice: &[f64], indicator: &str, period: usize) -> f64 {
    if slice.is_empty() || period == 0 {
        return f64::NAN;
    }
    match indicator.to_ascii_lowercase().as_str() {
        "sma" => {
            if slice.len() < period {
                return f64::NAN;
            }
            let tail = &slice[slice.len() - period..];
            tail.iter().sum::<f64>() / period as f64
        }
        _ => {
            // Standard exponential moving average (alpha = 2 / (period + 1))
            let alpha = 2.0 / (period as f64 + 1.0);
            let mut ema = slice[0];
            for &x in &slice[1..] {
                ema = alpha * x + (1.0 - alpha) * ema;
            }
            ema
        }
    }
}

/// Freqtrade-inspired `recursive-analysis`: evaluates the same indicator at the final bar
/// using progressively shorter lookback windows to detect warmup/EMA initialization drift.
pub fn check_recursive_drift(
    prices: &[f64],
    indicator: &str,
    period: usize,
    windows: &[usize],
    tolerance: f64,
) -> RecursiveDriftReport {
    let mut vals = Vec::new();
    let mut used_windows = Vec::new();
    for &w in windows {
        let len = w.min(prices.len());
        if len < period {
            continue;
        }
        let slice = &prices[prices.len() - len..];
        vals.push(eval_indicator_last(slice, indicator, period));
        used_windows.push(len);
    }
    let mut max_drift = 0.0_f64;
    if vals.len() >= 2 {
        let reference = *vals.last().unwrap();
        for &v in &vals {
            let d = (v - reference).abs();
            if d > max_drift {
                max_drift = d;
            }
        }
    }
    RecursiveDriftReport {
        indicator: indicator.to_string(),
        period,
        windows_checked: used_windows,
        max_abs_drift: max_drift,
        tolerance,
        has_drift: max_drift > tolerance,
        values_at_last_bar: vals,
    }
}

// ---------------------------------------------------------------------------
// 3. Execution Cost Stress & 100k Parallel Monte Carlo Bootstrap (`rayon`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StressTradesReport {
    pub trade_count: usize,
    pub base_net_pnl: f64,
    pub stressed_net_pnl: f64,
    pub triple_swap_trades: usize,
    pub gap_sl_overshoot_count: usize,
    pub mc_iterations: usize,
    pub mc_max_dd_p50: f64,
    pub mc_max_dd_p95: f64,
    pub mc_max_dd_p99: f64,
    pub cvar_95_dd: f64,
    pub risk_of_ruin: f64,
}

#[inline]
fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

pub fn stress_trades_csv(
    path: &Path,
    initial_equity: f64,
    spread_mult: f64,
    extra_slippage_pips: f64,
    pip_value_per_lot: f64,
    mc_iterations: usize,
    seed: u64,
) -> Result<StressTradesReport> {
    let txt = fs::read_to_string(path)?;
    let mut lines = txt.lines();
    let header = lines.next().unwrap_or_default();
    let sep = if header.contains('\t') { '\t' } else { ',' };
    let cols: Vec<String> = header
        .split(sep)
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    let idx = |n: &str| cols.iter().position(|c| c == n);

    let i_entry_t = idx("entry_time");
    let i_exit_t = idx("exit_time");
    let i_side = idx("side");
    let i_lots = idx("lots");
    let i_exit_p = idx("exit_price");
    let i_sl = idx("sl");
    let i_pnl = idx("pnl");
    let i_comm = idx("commission");
    let i_swap = idx("swap");

    let mut base_net_pnl = 0.0_f64;
    let mut stressed_pnls = Vec::new();
    let mut triple_swap_trades = 0usize;
    let mut gap_sl_overshoot_count = 0usize;

    for line in lines {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let parts: Vec<&str> = t.split(sep).collect();
        let get_f = |opt: Option<usize>| -> f64 {
            opt.and_then(|i| parts.get(i))
                .and_then(|s| s.trim().parse::<f64>().ok())
                .unwrap_or(0.0)
        };
        let pnl = get_f(i_pnl);
        let lots = get_f(i_lots).max(0.0);
        let comm = get_f(i_comm).abs();
        let swap = get_f(i_swap);
        let side = i_side
            .and_then(|i| parts.get(i))
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let exit_p = get_f(i_exit_p);
        let sl = get_f(i_sl);

        if sl > 0.0 && exit_p > 0.0 {
            if (side == "buy" && exit_p < sl) || (side == "sell" && exit_p > sl) {
                gap_sl_overshoot_count += 1;
            }
        }

        let mut swap_mult = 1.0_f64;
        if let (Some(et_s), Some(xt_s)) = (
            i_entry_t.and_then(|i| parts.get(i)),
            i_exit_t.and_then(|i| parts.get(i)),
        ) {
            if let (Some(et), Some(xt)) = (parse_ts_flexible(et_s), parse_ts_flexible(xt_s)) {
                if xt.date() > et.date() && et.weekday() == Weekday::Wed {
                    swap_mult = 3.0;
                    triple_swap_trades += 1;
                }
            }
        }

        base_net_pnl += pnl - comm + swap;
        let extra_cost = extra_slippage_pips * pip_value_per_lot * lots * spread_mult.max(1.0);
        let stressed_swap = if swap < 0.0 { swap * swap_mult } else { swap };
        stressed_pnls.push(pnl - comm * spread_mult.max(1.0) + stressed_swap - extra_cost);
    }

    if stressed_pnls.is_empty() {
        bail!("No valid trade rows found in '{}'", path.display());
    }

    let stressed_net_pnl: f64 = stressed_pnls.iter().sum();
    let n_trades = stressed_pnls.len();
    let n_iter = mc_iterations.max(1);

    let mut dds: Vec<f64> = (0..n_iter)
        .into_par_iter()
        .map(|iter_idx| {
            let mut rng = seed ^ ((iter_idx as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) + 1);
            let mut eq = initial_equity;
            let mut peak = initial_equity;
            let mut max_dd_pct = 0.0_f64;
            for _ in 0..n_trades {
                let pick = (xorshift64(&mut rng) as usize) % n_trades;
                eq += stressed_pnls[pick];
                if eq > peak {
                    peak = eq;
                }
                if peak > 0.0 {
                    let dd = (peak - eq) / peak;
                    if dd > max_dd_pct {
                        max_dd_pct = dd;
                    }
                }
            }
            max_dd_pct
        })
        .collect();
    dds.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

    let pct = |p: f64| -> f64 {
        let i = ((dds.len() as f64 - 1.0) * p).round() as usize;
        dds[i.min(dds.len() - 1)]
    };
    let p95_idx = ((dds.len() as f64) * 0.95).floor() as usize;
    let tail = &dds[p95_idx.min(dds.len() - 1)..];
    let cvar_95_dd = tail.iter().sum::<f64>() / tail.len() as f64;
    let ruin_count = dds.iter().filter(|&&d| d >= 0.50).count();

    Ok(StressTradesReport {
        trade_count: n_trades,
        base_net_pnl,
        stressed_net_pnl,
        triple_swap_trades,
        gap_sl_overshoot_count,
        mc_iterations: n_iter,
        mc_max_dd_p50: pct(0.50),
        mc_max_dd_p95: pct(0.95),
        mc_max_dd_p99: pct(0.99),
        cvar_95_dd,
        risk_of_ruin: ruin_count as f64 / n_iter as f64,
    })
}

// ---------------------------------------------------------------------------
// 4. Anti-Overfitting Math: PSR / DSR / MinTRL / CPCV / PBO (Bailey & LdP)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuantStatsReport {
    pub n_obs: usize,
    pub n_trials: usize,
    pub mean_return: f64,
    pub std_return: f64,
    pub skewness: f64,
    pub raw_kurtosis: f64,
    pub sharpe_per_period: f64,
    pub sharpe_annualized: f64,
    pub sortino_annualized: f64,
    pub max_drawdown_pct: f64,
    pub calmar_ratio: f64,
    pub profit_factor: f64,
    pub recovery_factor: f64,
    pub top_trade_concentration: f64,
    pub psr: f64,
    pub expected_max_sr: f64,
    pub dsr: f64,
    pub min_trl: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpcvPboReport {
    pub n_periods: usize,
    pub n_strategies: usize,
    pub n_blocks: usize,
    pub n_splits_eval: usize,
    pub pbo: f64,
    pub median_logit: f64,
}

/// Abramowitz & Stegun erf approximation (max error < 1.5e-7).
fn erf_approx(x: f64) -> f64 {
    let sign = if x < 0.0 { -1.0 } else { 1.0 };
    let ax = x.abs();
    let t = 1.0 / (1.0 + 0.327_591_1 * ax);
    let y = 1.0
        - (((((1.061_405_429 * t - 1.453_152_027) * t) + 1.421_413_741) * t - 0.284_496_736) * t
            + 0.254_829_592)
            * t
            * (-ax * ax).exp();
    sign * y
}

pub fn norm_cdf(z: f64) -> f64 {
    0.5 * (1.0 + erf_approx(z / std::f64::consts::SQRT_2))
}

/// Peter John Acklam inverse standard normal CDF (max error < 1.15e-9).
pub fn norm_ppf(p: f64) -> f64 {
    let pc = p.clamp(1e-12, 1.0 - 1e-12);
    const A: [f64; 6] = [
        -3.969_683_028_665_376e1,
        2.209_460_984_245_205e2,
        -2.759_285_104_469_687e2,
        1.383_577_518_672_690e2,
        -3.066_479_806_614_716e1,
        2.506_628_277_459_239e0,
    ];
    const B: [f64; 5] = [
        -5.447_609_879_822_406e1,
        1.615_858_368_580_409e2,
        -1.556_989_798_598_866e2,
        6.680_131_188_771_972e1,
        -1.328_068_155_288_572e1,
    ];
    const C: [f64; 6] = [
        -7.784_894_002_430_293e-3,
        -3.223_964_580_411_365e-1,
        -2.400_758_277_161_838e0,
        -2.549_732_539_343_734e0,
        4.374_664_141_464_968e0,
        2.938_163_982_698_783e0,
    ];
    const D: [f64; 4] = [
        7.784_695_709_041_462e-3,
        3.224_671_290_700_398e-1,
        2.445_134_137_142_996e0,
        3.754_408_661_907_416e0,
    ];
    let p_low = 0.02425;
    let p_high = 1.0 - p_low;
    if pc < p_low {
        let q = (-2.0 * pc.ln()).sqrt();
        (((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    } else if pc <= p_high {
        let q = pc - 0.5;
        let r = q * q;
        (((((A[0] * r + A[1]) * r + A[2]) * r + A[3]) * r + A[4]) * r + A[5]) * q
            / (((((B[0] * r + B[1]) * r + B[2]) * r + B[3]) * r + B[4]) * r + 1.0)
    } else {
        let q = (-2.0 * (1.0 - pc).ln()).sqrt();
        -(((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    }
}

pub fn compute_quant_stats(
    returns: &[f64],
    periods_per_year: f64,
    n_trials: usize,
    sr_benchmark: f64,
) -> Result<QuantStatsReport> {
    let n = returns.len();
    if n < 3 {
        bail!("compute_quant_stats requires at least 3 return observations");
    }
    let nf = n as f64;
    let mean = returns.iter().sum::<f64>() / nf;
    let var = returns.iter().map(|r| (r - mean).powi(2)).sum::<f64>() / (nf - 1.0);
    let std = var.sqrt();
    let m3 = returns.iter().map(|r| (r - mean).powi(3)).sum::<f64>() / nf;
    let m4 = returns.iter().map(|r| (r - mean).powi(4)).sum::<f64>() / nf;
    let skew = if std > 0.0 { m3 / std.powi(3) } else { 0.0 };
    let kurt = if std > 0.0 { m4 / std.powi(4) } else { 3.0 };

    let sr = if std > 0.0 { mean / std } else { 0.0 };
    let ann_factor = periods_per_year.max(1.0).sqrt();
    let sr_ann = sr * ann_factor;

    let down_var = returns
        .iter()
        .filter(|&&r| r < 0.0)
        .map(|&r| r * r)
        .sum::<f64>()
        / nf;
    let down_std = down_var.sqrt();
    let sortino_ann = if down_std > 0.0 {
        (mean / down_std) * ann_factor
    } else {
        0.0
    };

    let mut eq = 1.0_f64;
    let mut peak = 1.0_f64;
    let mut max_dd = 0.0_f64;
    for &r in returns {
        eq *= (1.0 + r).max(0.0);
        if eq > peak {
            peak = eq;
        }
        if peak > 0.0 {
            let dd = (peak - eq) / peak;
            if dd > max_dd {
                max_dd = dd;
            }
        }
    }
    let total_ret = eq - 1.0;
    let calmar = if max_dd > 0.0 {
        (mean * periods_per_year) / max_dd
    } else {
        0.0
    };
    let gross_profit: f64 = returns.iter().copied().filter(|&r| r > 0.0).sum();
    let gross_loss: f64 = returns
        .iter()
        .copied()
        .filter(|&r| r < 0.0)
        .map(f64::abs)
        .sum();
    let pf = if gross_loss > 0.0 {
        gross_profit / gross_loss
    } else if gross_profit > 0.0 {
        f64::INFINITY
    } else {
        0.0
    };
    let recovery = if max_dd > 0.0 { total_ret / max_dd } else { 0.0 };
    let best_trade = returns.iter().copied().fold(0.0_f64, f64::max);
    let net_sum: f64 = returns.iter().sum();
    let top_conc = if net_sum > 0.0 {
        (best_trade / net_sum).clamp(0.0, 1.0)
    } else {
        0.0
    };

    // Bailey & López de Prado (2012) PSR
    let denom_sq = (1.0 - skew * sr + ((kurt - 1.0) / 4.0) * sr * sr).max(1e-9);
    let denom = denom_sq.sqrt();
    let psr_z = (sr - sr_benchmark) * (nf - 1.0).sqrt() / denom;
    let psr = norm_cdf(psr_z);

    // Bailey & López de Prado (2014) Expected Max SR & DSR
    let trials = n_trials.max(1);
    let expected_max_sr = if trials <= 1 {
        sr_benchmark
    } else {
        let nf_t = trials as f64;
        let z1 = norm_ppf(1.0 - 1.0 / nf_t);
        let z2 = norm_ppf(1.0 - 1.0 / (nf_t * std::f64::consts::E));
        // Standard trial SR variance proxy when individual trial vectors are unavailable
        let sr_std_trials = (1.0 / (nf - 1.0)).sqrt();
        sr_benchmark.max(sr_std_trials * ((1.0 - EULER_MASCHERONI) * z1 + EULER_MASCHERONI * z2))
    };
    let dsr_z = (sr - expected_max_sr) * (nf - 1.0).sqrt() / denom;
    let dsr = norm_cdf(dsr_z);

    // Minimum Track Record Length at 95% confidence (z_0.95 = 1.6448536)
    let gap = sr - sr_benchmark;
    let min_trl = if gap > 1e-9 {
        1.0 + denom_sq * (1.644_853_626_951_472_2 / gap).powi(2)
    } else {
        f64::INFINITY
    };

    Ok(QuantStatsReport {
        n_obs: n,
        n_trials: trials,
        mean_return: mean,
        std_return: std,
        skewness: skew,
        raw_kurtosis: kurt,
        sharpe_per_period: sr,
        sharpe_annualized: sr_ann,
        sortino_annualized: sortino_ann,
        max_drawdown_pct: max_dd,
        calmar_ratio: calmar,
        profit_factor: pf,
        recovery_factor: recovery,
        top_trade_concentration: top_conc,
        psr,
        expected_max_sr,
        dsr,
        min_trl,
    })
}

fn gen_combos(n: usize, k: usize, start: usize, cur: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
    if cur.len() == k {
        out.push(cur.clone());
        return;
    }
    let need = k - cur.len();
    for i in start..=(n - need) {
        cur.push(i);
        gen_combos(n, k, i + 1, cur, out);
        cur.pop();
    }
}

fn block_sharpe(mat: &[Vec<f64>], blocks: &[usize], strat: usize, blk_bounds: &[(usize, usize)]) -> f64 {
    let mut vals = Vec::new();
    for &b in blocks {
        let (s, e) = blk_bounds[b];
        for row in &mat[s..e] {
            vals.push(row[strat]);
        }
    }
    let n = vals.len() as f64;
    if n < 2.0 {
        return 0.0;
    }
    let mean = vals.iter().sum::<f64>() / n;
    let var = vals.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / (n - 1.0);
    let sd = var.sqrt();
    if sd > 1e-12 {
        mean / sd
    } else if mean > 1e-12 {
        1e6
    } else if mean < -1e-12 {
        -1e6
    } else {
        0.0
    }
}

/// Combinatorial Symmetric Cross-Validation (CSCV) Probability of Backtest Overfitting (PBO).
/// `matrix` shape: `T` rows (time periods) x `M` columns (strategy/parameter trials).
pub fn compute_cpcv_pbo(matrix: &[Vec<f64>], n_blocks: usize) -> Result<CpcvPboReport> {
    let t = matrix.len();
    if t < 4 || n_blocks < 2 || n_blocks % 2 != 0 || t < n_blocks {
        bail!("compute_cpcv_pbo requires even n_blocks >= 2 and T >= n_blocks");
    }
    let m = matrix[0].len();
    if m < 2 || matrix.iter().any(|r| r.len() != m) {
        bail!("compute_cpcv_pbo requires a rectangular matrix with >= 2 strategy columns");
    }
    let s = n_blocks.min(12); // Cap C(12,6)=924 for instant deterministic response
    let half = s / 2;

    let mut blk_bounds = Vec::with_capacity(s);
    for b in 0..s {
        let start = b * t / s;
        let end = (b + 1) * t / s;
        blk_bounds.push((start, end));
    }

    let mut combos = Vec::new();
    gen_combos(s, half, 0, &mut Vec::new(), &mut combos);

    let mut logits: Vec<f64> = combos
        .par_iter()
        .map(|is_blocks| {
            let oos_blocks: Vec<usize> = (0..s).filter(|b| !is_blocks.contains(b)).collect();
            let mut best_s = 0usize;
            let mut best_sr = f64::NEG_INFINITY;
            for j in 0..m {
                let sr = block_sharpe(matrix, is_blocks, j, &blk_bounds);
                if sr > best_sr {
                    best_sr = sr;
                    best_s = j;
                }
            }
            let oos_srs: Vec<f64> = (0..m)
                .map(|j| block_sharpe(matrix, &oos_blocks, j, &blk_bounds))
                .collect();
            let target_oos = oos_srs[best_s];
            // 1-indexed ascending rank among M strategies
            let better_or_eq = oos_srs.iter().filter(|&&x| x < target_oos).count() as f64;
            let rank = (better_or_eq + 1.0).clamp(1.0, m as f64);
            let w_bar = (rank / (m as f64 + 1.0)).clamp(1e-6, 1.0 - 1e-6);
            (w_bar / (1.0 - w_bar)).ln()
        })
        .collect();

    let n_splits = logits.len();
    let overfit_cnt = logits.iter().filter(|&&l| l < 0.0).count();
    logits.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let median_logit = logits[n_splits / 2];

    Ok(CpcvPboReport {
        n_periods: t,
        n_strategies: m,
        n_blocks: s,
        n_splits_eval: n_splits,
        pbo: overfit_cnt as f64 / n_splits as f64,
        median_logit,
    })
}

// ---------------------------------------------------------------------------
// 5. Fixed-Point Lot-Step Rounding, Pip Value & Margin Stop-Out Guard
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LotSpec {
    pub symbol: String,
    pub volume_min: f64,
    pub volume_max: f64,
    pub volume_step: f64,
    pub contract_size: f64,
    pub tick_size: f64,
    pub leverage: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LotCheckResult {
    pub raw_lot: f64,
    pub quantized_lot: f64,
    pub valid: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarginCheckResult {
    pub symbol: String,
    pub quantized_lot: f64,
    pub valid: bool,
    pub required_margin: f64,
    pub free_margin: f64,
    pub margin_level_pct: f64,
    pub pip_value_usd: f64,
    pub stop_out_triggered: bool,
}

pub fn quantize_lot_fixed_point(raw_lot: f64, spec: &LotSpec) -> LotCheckResult {
    if !raw_lot.is_finite() || spec.volume_step <= 0.0 {
        return LotCheckResult {
            raw_lot,
            quantized_lot: 0.0,
            valid: false,
            reason: Some("INVALID_VOLUME: non-finite lot or invalid volume_step".to_string()),
        };
    }
    // Scale to exact integer micro-lots (1e6 precision) to eliminate 0.1+0.2 float drift
    const SCALE: f64 = 1_000_000.0;
    let step_u = (spec.volume_step * SCALE).round() as i64;
    let min_u = (spec.volume_min * SCALE).round() as i64;
    let max_u = (spec.volume_max * SCALE).round() as i64;
    let raw_u = (raw_lot * SCALE).round() as i64;

    if raw_u < min_u {
        return LotCheckResult {
            raw_lot,
            quantized_lot: 0.0,
            valid: false,
            reason: Some(format!("INVALID_VOLUME: {raw_lot} < volume_min {}", spec.volume_min)),
        };
    }
    let clamped_u = raw_u.min(max_u);
    let steps = clamped_u / step_u.max(1);
    let snapped_u = steps * step_u.max(1);
    let quantized = snapped_u as f64 / SCALE;
    let valid = snapped_u >= min_u && snapped_u <= max_u;
    LotCheckResult {
        raw_lot,
        quantized_lot: quantized,
        valid,
        reason: if valid {
            None
        } else {
            Some("INVALID_VOLUME: snapped volume outside [volume_min, volume_max]".to_string())
        },
    }
}

pub fn check_symbol_lot_and_margin(
    raw_lot: f64,
    price: f64,
    equity_usd: f64,
    stop_out_level_pct: f64,
    spec: &LotSpec,
) -> MarginCheckResult {
    let q = quantize_lot_fixed_point(raw_lot, spec);
    let lev = spec.leverage.max(1.0);
    let sym_up = spec.symbol.to_ascii_uppercase();
    // Standard Forex/Metals pip sizing
    let pip_size = if sym_up.ends_with("JPY") || sym_up.starts_with("XAU") {
        0.01
    } else {
        0.0001
    };
    let required_margin = (q.quantized_lot * spec.contract_size * price) / lev;
    let free_margin = equity_usd - required_margin;
    let margin_level_pct = if required_margin > 0.0 {
        (equity_usd / required_margin) * 100.0
    } else {
        f64::INFINITY
    };
    let pip_value_usd = if sym_up.ends_with("USD") {
        q.quantized_lot * spec.contract_size * pip_size
    } else if price > 0.0 {
        (q.quantized_lot * spec.contract_size * pip_size) / price
    } else {
        0.0
    };
    let stop_out_triggered = margin_level_pct < stop_out_level_pct;
    MarginCheckResult {
        symbol: spec.symbol.clone(),
        quantized_lot: q.quantized_lot,
        valid: q.valid && !stop_out_triggered && free_margin >= 0.0,
        required_margin,
        free_margin,
        margin_level_pct,
        pip_value_usd,
        stop_out_triggered,
    }
}
