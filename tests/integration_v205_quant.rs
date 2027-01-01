use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use testlab::quant::{
    audit_ticks_csv, check_lookahead_dir, check_recursive_drift, check_symbol_lot_and_margin,
    compute_cpcv_pbo, compute_quant_stats, quantize_lot_fixed_point, stress_trades_csv,
    LotSpec,
};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("testlab_quant_{tag}_{}_{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn quant_audit_ticks_mt5_and_dukascopy_detects_all_anomalies() {
    let d = temp_dir("ticks");
    // MT5 Real-Tick CSV: <DATE> <TIME>,<BID>,<ASK>,<LAST>,<VOLUME>
    let mt5_csv = concat!(
        "<DATE>\t<TIME>\t<BID>\t<ASK>\t<LAST>\t<VOLUME>\n",
        "2026.01.05\t10:00:00.100\t1.08500\t1.08510\t0\t1\n",
        "2026.01.05\t10:00:00.200\t1.08505\t1.08515\t0\t1\n",
        // Crossed / negative spread (bid > ask)
        "2026.01.05\t10:00:00.300\t1.08530\t1.08520\t0\t1\n",
        // Zero spread (bid == ask)
        "2026.01.05\t10:00:00.400\t1.08525\t1.08525\t0\t1\n",
        // Backward timestamp (overlap / out-of-order)
        "2026.01.05\t10:00:00.250\t1.08510\t1.08520\t0\t1\n",
        // Duplicate exact timestamp
        "2026.01.05\t10:00:00.250\t1.08511\t1.08521\t0\t1\n",
        // Bad-tick spike (>1% jump in one tick)
        "2026.01.05\t10:00:01.000\t1.18500\t1.18510\t0\t1\n",
        "2026.01.05\t10:00:01.200\t1.08512\t1.08522\t0\t1\n",
        // Active weekday gap (> 30 min during Monday session)
        "2026.01.05\t11:00:00.000\t1.08515\t1.08525\t0\t1\n",
        // Rollover widening at 22:00 UTC (spread 10x normal)
        "2026.01.05\t22:00:05.000\t1.08400\t1.08520\t0\t1\n",
        // Normal weekend gap (Friday 22:00 -> Sunday 22:05) — must NOT count as session_gap
        "2026.01.09\t21:59:00.000\t1.08500\t1.08510\t0\t1\n",
        "2026.01.11\t22:05:00.000\t1.08520\t1.08530\t0\t1\n",
        // Bad NaN row
        "2026.01.11\t22:05:01.000\tNaN\t1.08530\t0\t1\n",
    );
    let mt5_path = d.join("EURUSD_mt5.csv");
    fs::write(&mt5_path, mt5_csv).unwrap();

    let rep = audit_ticks_csv(&mt5_path, 0.005, 900).unwrap();
    assert_eq!(rep.format_detected, "mt5", "got {rep:?}");
    assert!(rep.negative_spread_count >= 1, "negative_spread missing: {rep:?}");
    assert!(rep.zero_spread_count >= 1, "zero_spread missing: {rep:?}");
    assert!(rep.out_of_order_count >= 1, "out_of_order missing: {rep:?}");
    assert!(rep.duplicate_ts_count >= 1, "duplicate_ts missing: {rep:?}");
    assert!(rep.spike_count >= 1, "spike missing: {rep:?}");
    assert!(rep.session_gap_count >= 1, "session_gap missing: {rep:?}");
    assert!(rep.weekend_gap_count >= 1, "weekend_gap missing: {rep:?}");
    assert!(rep.rollover_wide_count >= 1, "rollover_wide missing: {rep:?}");
    assert!(rep.invalid_quote_count >= 1, "invalid NaN row missing: {rep:?}");
    assert_eq!(rep.status, "FAIL");

    // Clean Dukascopy CSV passes
    let duka_csv = concat!(
        "Gmt time,Ask,Bid,AskVolume,BidVolume\n",
        "05.01.2026 10:00:00.100,1.08510,1.08500,1.5,1.2\n",
        "05.01.2026 10:00:00.500,1.08512,1.08502,1.0,1.0\n",
        "05.01.2026 10:00:01.000,1.08513,1.08503,2.0,1.1\n",
    );
    let duka_path = d.join("EURUSD_duka.csv");
    fs::write(&duka_path, duka_csv).unwrap();
    let clean = audit_ticks_csv(&duka_path, 0.005, 900).unwrap();
    assert_eq!(clean.format_detected, "dukascopy", "got {clean:?}");
    assert_eq!(clean.status, "PASS", "clean dukascopy ticks must PASS: {clean:?}");

    let _ = fs::remove_dir_all(&d);
}

#[test]
fn quant_lookahead_static_multilang_and_recursive_ema_drift() {
    let d = temp_dir("lookahead");
    fs::write(
        d.join("strat.py"),
        "import pandas as pd\ndef sig(df):\n    f = df['close'].shift(-1)\n    r = df['close'].rolling(5, center=True).mean()\n    return df['close'].bfill() > f\n",
    )
    .unwrap();
    fs::write(
        d.join("ea.mq5"),
        "void OnTick() {\n  double c = iClose(_Symbol, _Period, 0);\n  OrderSend(req, res);\n  if (lot == 0.3) return;\n}\n",
    )
    .unwrap();
    fs::write(
        d.join("clean.py"),
        "def sig(df):\n    return df['close'].shift(1) > df['close'].rolling(10).mean()\n",
    )
    .unwrap();

    let rep = check_lookahead_dir(&d).unwrap();
    let has = |rule: &str, file: &str| {
        rep.findings
            .iter()
            .any(|f| f.rule_id == rule && f.file.contains(file))
    };
    assert!(has("LOOKAHEAD_SHIFT_NEG", "strat.py"), "got {rep:?}");
    assert!(has("LOOKAHEAD_CENTER_ROLLING", "strat.py"), "got {rep:?}");
    assert!(has("LOOKAHEAD_BFILL", "strat.py"), "got {rep:?}");
    assert!(has("MQL5_UNCLOSED_BAR_PRICE", "ea.mq5"), "got {rep:?}");
    assert!(has("MQL5_UNCHECKED_ORDERSEND", "ea.mq5"), "got {rep:?}");
    assert!(has("QUANT_FLOAT_LOT_EQ", "ea.mq5"), "got {rep:?}");
    assert!(
        rep.findings.iter().all(|f| !f.file.contains("clean.py")),
        "clean.py must not trigger lookahead findings: {rep:?}"
    );

    // Freqtrade-style recursive-analysis check: slow EMA (span=40) shows warmup drift vs SMA (window=5)
    let prices: Vec<f64> = (0..300)
        .map(|i| 1.08 + (i as f64) * 0.0002 + ((i as f64) * 0.1).sin() * 0.001)
        .collect();
    let drift_ema = check_recursive_drift(&prices, "ema", 40, &[50, 120, 290], 1e-6);
    assert!(drift_ema.has_drift, "EMA(40) with 50-bar warmup must exhibit recursive drift: {drift_ema:?}");
    let drift_sma = check_recursive_drift(&prices, "sma", 5, &[50, 120, 290], 1e-12);
    assert!(!drift_sma.has_drift, "SMA(5) is strictly finite-window and must NOT drift: {drift_sma:?}");

    let _ = fs::remove_dir_all(&d);
}

#[test]
fn quant_stress_trades_costs_triple_swap_and_monte_carlo() {
    let d = temp_dir("stress");
    let trades_csv = concat!(
        "entry_time,exit_time,symbol,side,lots,entry_price,exit_price,sl,tp,pnl,commission,swap\n",
        "2026-01-05 08:00:00,2026-01-05 14:00:00,EURUSD,buy,1.0,1.0800,1.0830,1.0780,1.0830,300.0,7.0,0.0\n",
        "2026-01-06 09:00:00,2026-01-06 15:00:00,EURUSD,sell,1.0,1.0850,1.0870,1.0870,1.0810,-200.0,7.0,0.0\n",
        // Held overnight across Wednesday -> Thursday triggers triple swap!
        "2026-01-07 10:00:00,2026-01-08 10:00:00,EURUSD,buy,1.0,1.0820,1.0860,1.0800,1.0860,400.0,7.0,-5.0\n",
        "2026-01-09 08:00:00,2026-01-09 12:00:00,EURUSD,buy,1.0,1.0840,1.0815,1.0820,1.0880,-250.0,7.0,0.0\n",
        "2026-01-12 08:00:00,2026-01-12 16:00:00,EURUSD,sell,1.0,1.0830,1.0800,1.0850,1.0800,300.0,7.0,0.0\n",
    );
    let path = d.join("trades.csv");
    fs::write(&path, trades_csv).unwrap();

    let rep = stress_trades_csv(&path, 10_000.0, 2.0, 0.5, 10.0, 20_000, 42).unwrap();
    assert_eq!(rep.trade_count, 5);
    assert!(rep.triple_swap_trades >= 1, "Wednesday overnight trade must trigger triple swap: {rep:?}");
    assert!(rep.gap_sl_overshoot_count >= 1, "exit 1.0815 < SL 1.0820 must flag gap overshoot: {rep:?}");
    assert!(rep.stressed_net_pnl < rep.base_net_pnl, "cost stress must reduce net PnL: {rep:?}");
    assert!(rep.mc_iterations == 20_000);
    assert!(rep.mc_max_dd_p99 >= rep.mc_max_dd_p95 && rep.mc_max_dd_p95 >= 0.0);
    assert!((0.0..=1.0).contains(&rep.risk_of_ruin));
    assert!(rep.cvar_95_dd >= rep.mc_max_dd_p95);

    let _ = fs::remove_dir_all(&d);
}

#[test]
fn quant_stats_psr_dsr_minbtl_cpcv_pbo_and_concentration() {
    // Differential check against Bailey & López de Prado formulas:
    // Positive consistent series should have high PSR, while large n_trials deflates DSR significantly.
    let returns = vec![
        0.012, 0.008, -0.003, 0.015, 0.009, 0.004, -0.002, 0.011, 0.007, 0.010,
        0.006, -0.004, 0.013, 0.009, 0.005, 0.008, -0.001, 0.014, 0.006, 0.009,
        0.011, -0.003, 0.010, 0.007, 0.012, 0.008, 0.005, -0.002, 0.009, 0.013,
    ];
    let st_1 = compute_quant_stats(&returns, 252.0, 1, 0.5).unwrap();
    let st_500 = compute_quant_stats(&returns, 252.0, 500, 0.5).unwrap();
    assert!(st_1.psr > 0.99, "strong return series PSR should be > 0.99, got {}", st_1.psr);
    assert!(st_500.dsr < st_1.dsr, "multiple testing (n_trials=500) must strictly deflate DSR: {} vs {}", st_500.dsr, st_1.dsr);
    assert!(st_1.min_trl > 0.0 && st_1.min_trl.is_finite());
    assert!(st_1.profit_factor > 5.0);
    assert!(st_1.top_trade_concentration < 0.2);

    // Extreme single-trade concentration detection
    let lucky = vec![0.50, -0.01, -0.01, 0.01, -0.01, 0.005, -0.005];
    let st_lucky = compute_quant_stats(&lucky, 252.0, 1, 0.1).unwrap();
    assert!(st_lucky.top_trade_concentration > 0.80, "one lucky winner must flag >80% concentration: {st_lucky:?}");

    // CPCV / PBO (CSCV): strategy matrix where every strategy is pure noise alternating across halves
    // produces high PBO (> 0.5) while a strictly dominant strategy produces low PBO (< 0.2).
    let mut dominant_mat: Vec<Vec<f64>> = Vec::new();
    for t in 0..40 {
        let wave = ((t as f64) * 0.7).sin() * 0.005;
        dominant_mat.push(vec![0.02 + wave, -0.005 + wave, -0.01 - wave, 0.0 - wave]);
    }
    let pbo_dom = compute_cpcv_pbo(&dominant_mat, 8).unwrap();
    assert!(pbo_dom.pbo < 0.15, "strictly dominant strategy should have low PBO: {pbo_dom:?}");
    assert_eq!(pbo_dom.n_splits_eval, 70, "C(8,4) must evaluate exactly 70 CSCV splits");

    // Overfit alternating strategies (each wins strongly in its own single 5-bar block out of 8,
    // loses elsewhere — so the IS winner is structurally worse in the disjoint OOS half).
    let mut overfit_mat: Vec<Vec<f64>> = Vec::new();
    for t in 0..40 {
        let blk = t / 5; // 8 blocks
        let noise = ((t as f64) * 1.3).sin() * 0.002;
        let row = (0..8)
            .map(|s| if s == blk { 0.08 + noise } else { -0.01 + noise })
            .collect();
        overfit_mat.push(row);
    }
    let pbo_ovf = compute_cpcv_pbo(&overfit_mat, 8).unwrap();
    assert!(pbo_ovf.pbo >= 0.5, "regime-overfit strategies must exhibit high PBO >= 0.5: {pbo_ovf:?}");
}

#[test]
fn quant_fixed_point_lot_step_prevents_float_drift_and_margin_stopout() {
    let spec = LotSpec {
        symbol: "EURUSD".to_string(),
        volume_min: 0.01,
        volume_max: 50.0,
        volume_step: 0.01,
        contract_size: 100_000.0,
        tick_size: 0.00001,
        leverage: 100.0,
    };
    // Classic 0.1 + 0.2 IEEE-754 float trap = 0.30000000000000004
    let q = quantize_lot_fixed_point(0.1_f64 + 0.2_f64, &spec);
    assert_eq!(q.quantized_lot, 0.30, "must snap exactly to 0.30: {q:?}");
    assert!(q.valid, "0.30 must be valid: {q:?}");

    let q_tiny = quantize_lot_fixed_point(0.004, &spec);
    assert!(!q_tiny.valid, "below volume_min must be invalid: {q_tiny:?}");

    let m = check_symbol_lot_and_margin(0.30, 1.08500, 1_000.0, 50.0, &spec);
    assert!(m.valid && m.required_margin > 300.0 && m.margin_level_pct > 100.0, "got {m:?}");
    assert!((m.pip_value_usd - 3.0).abs() < 0.01, "0.30 lot EURUSD pip value should be $3.00, got {}", m.pip_value_usd);

    // Stop-out trigger when equity barely covers margin
    let m_so = check_symbol_lot_and_margin(10.0, 1.08500, 2_000.0, 50.0, &spec);
    assert!(m_so.stop_out_triggered, "margin level < 50% must flag stop-out: {m_so:?}");
}
