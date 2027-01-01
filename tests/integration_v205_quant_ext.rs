use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use testlab::quant::{
    audit_ticks_bin_v2, check_symbol_spec_parity, diff_rust_vs_mt5_parity, parse_mt5_htm,
    stress_portfolio_csvs, SymbolSpec,
};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("testlab_qext_{tag}_{}_{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn encode_utf16le_bom(s: &str) -> Vec<u8> {
    let mut out = vec![0xFFu8, 0xFEu8];
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

#[test]
fn quant_ext_bin_v2_soa_streaming_audit() {
    let d = temp_dir("binv2");
    // Build synthetic SoA 2IBKCITR file: magic(8) + n(u64 LE) + ts[n](u32) + bid[n](f32) + ask[n](f32)
    let ts: Vec<u32> = vec![
        1_736_071_200, // 2025-01-05 10:00:00 UTC (Sun) -> wait: use Mon 2025-01-06 10:00:00 = 1736157600
        1_736_157_601,
        1_736_157_600, // backward timestamp!
        1_736_157_603, // crossed quote bid > ask
        1_736_157_604, // spike
        1_736_157_605, // normal
    ];
    let bids: Vec<f32> = vec![2625.0, 2625.1, 2625.05, 2626.0, 2900.0, 2625.2];
    let asks: Vec<f32> = vec![2625.2, 2625.3, 2625.25, 2625.5, 2900.2, 2625.4];
    let n = ts.len() as u64;
    let mut buf = Vec::with_capacity(16 + ts.len() * 12);
    buf.extend_from_slice(b"2IBKCITR");
    buf.extend_from_slice(&n.to_le_bytes());
    for v in &ts { buf.extend_from_slice(&v.to_le_bytes()); }
    for v in &bids { buf.extend_from_slice(&v.to_le_bytes()); }
    for v in &asks { buf.extend_from_slice(&v.to_le_bytes()); }
    let p = d.join("XAUUSD_test.bin");
    fs::write(&p, &buf).unwrap();

    let rep = audit_ticks_bin_v2(&p, 0.005, 900).unwrap();
    assert_eq!(rep.format_detected, "bin-v2-soa");
    assert_eq!(rep.total_rows, 6);
    assert!(rep.out_of_order_count >= 1, "got {rep:?}");
    assert!(rep.negative_spread_count >= 1, "got {rep:?}");
    assert!(rep.spike_count >= 1, "got {rep:?}");
    assert_eq!(rep.status, "FAIL");

    // Clean file passes
    let c_ts: Vec<u32> = vec![1_736_157_600, 1_736_157_601, 1_736_157_602];
    let c_bids: Vec<f32> = vec![2625.0, 2625.1, 2625.2];
    let c_asks: Vec<f32> = vec![2625.2, 2625.3, 2625.4];
    let mut cbuf = Vec::new();
    cbuf.extend_from_slice(b"2IBKCITR");
    cbuf.extend_from_slice(&(3u64).to_le_bytes());
    for v in &c_ts { cbuf.extend_from_slice(&v.to_le_bytes()); }
    for v in &c_bids { cbuf.extend_from_slice(&v.to_le_bytes()); }
    for v in &c_asks { cbuf.extend_from_slice(&v.to_le_bytes()); }
    let cp = d.join("XAUUSD_clean.bin");
    fs::write(&cp, &cbuf).unwrap();
    let crep = audit_ticks_bin_v2(&cp, 0.005, 900).unwrap();
    assert_eq!(crep.status, "PASS", "clean bin-v2 must PASS: {crep:?}");

    let _ = fs::remove_dir_all(&d);
}

#[test]
fn quant_ext_parse_mt5_htm_detects_silent_traps_and_warmup_gap() {
    let d = temp_dir("htm");
    // 1. Valid UTF-16LE MT5 report with space-separated numbers and a 5-month cold-start warmup gap!
    let html = concat!(
        "<html><body><table>",
        "<tr><td>Symbol:</td><td>XAUUSD_DUKA</td></tr>",
        "<tr><td>Period:</td><td>M15 (2023.01.01 - 2023.12.31)</td></tr>",
        "<tr><td>Initial Deposit:</td><td>1 000 000.00</td></tr>",
        "<tr><td>History Quality:</td><td>100% real ticks</td></tr>",
        "<tr><td>Bars:</td><td>23547</td><td>Ticks:</td><td>36428750</td><td>Symbols:</td><td>1</td></tr>",
        "<tr><td>Total Net Profit:</td><td>60 392.05</td><td>Balance Drawdown Absolute:</td><td>0.00</td><td>Equity Drawdown Absolute:</td><td>5 535.08</td></tr>",
        "<tr><td>Gross Profit:</td><td>73 391.41</td><td>Balance Drawdown Maximal:</td><td>2 554.20 (0.24%)</td><td>Equity Drawdown Maximal:</td><td>44 579.38 (4.29%)</td></tr>",
        "<tr><td>Profit Factor:</td><td>5.65</td><td>Expected Payoff:</td><td>444.06</td></tr>",
        "<tr><td>Recovery Factor:</td><td>1.35</td><td>Sharpe Ratio:</td><td>1.58</td></tr>",
        "<tr><td>Total Trades:</td><td>136</td></tr>",
        "<tr><td>Deals</td></tr>",
        "<tr><td>Time</td><td>Deal</td><td>Symbol</td><td>Type</td><td>Direction</td><td>Volume</td><td>Price</td><td>Order</td><td>Commission</td><td>Swap</td><td>Profit</td><td>Balance</td><td>Comment</td></tr>",
        "<tr><td>2023.01.01 00:00:00</td><td>1</td><td></td><td>balance</td><td></td><td></td><td></td><td></td><td>0.00</td><td>0.00</td><td>1 000 000.00</td><td>1 000 000.00</td><td></td></tr>",
        "<tr><td>2023.05.20 09:15:00</td><td>2</td><td>XAUUSD_DUKA</td><td>buy</td><td>in</td><td>1.00</td><td>1950.00</td><td>2</td><td>0.00</td><td>0.00</td><td>0.00</td><td>1 000 000.00</td><td>CS_L1</td></tr>",
        "<tr><td>2023.05.21 09:15:00</td><td>3</td><td>XAUUSD_DUKA</td><td>sell</td><td>out</td><td>1.00</td><td>1960.00</td><td>3</td><td>-1.00</td><td>-2.00</td><td>1000.00</td><td>1 001 000.00</td><td>CS_L1</td></tr>",
        "</table></body></html>"
    );
    let hp = d.join("q4_2023.htm");
    fs::write(&hp, encode_utf16le_bom(html)).unwrap();

    let rep = parse_mt5_htm(&hp, 99.0, 50, 45).unwrap();
    assert_eq!(rep.symbol, "XAUUSD_DUKA");
    assert_eq!(rep.history_quality_pct, 100.0);
    assert_eq!(rep.ticks, 36_428_750);
    assert_eq!(rep.total_trades, 136);
    assert!((rep.net_profit - 60_392.05).abs() < 0.01);
    assert!((rep.equity_dd_max_pct - 4.29).abs() < 0.01);
    assert_eq!(rep.deals_count, 2);
    assert!(rep.warmup_gap_days > 45, "expected warmup trap >45d, got {}", rep.warmup_gap_days);
    assert!(rep.warnings.iter().any(|w| w.contains("WARMUP_TRAP")), "got {:?}", rep.warnings);

    // 2. Silent trap report (Ticks=0, HQ=3%) -> FAIL
    let bad_html = concat!(
        "<html><body><table>",
        "<tr><td>Symbol:</td><td>XAUUSDc</td></tr>",
        "<tr><td>Period:</td><td>M0 (1970.01.01 - 1970.01.01)</td></tr>",
        "<tr><td>History Quality:</td><td>3%</td></tr>",
        "<tr><td>Bars:</td><td>0</td><td>Ticks:</td><td>0</td></tr>",
        "<tr><td>Total Net Profit:</td><td>0</td></tr>",
        "<tr><td>Total Trades:</td><td>0</td></tr>",
        "</table></body></html>"
    );
    let bp = d.join("q4_bad.htm");
    fs::write(&bp, encode_utf16le_bom(bad_html)).unwrap();
    let brep = parse_mt5_htm(&bp, 99.0, 50, 45).unwrap();
    assert_eq!(brep.status, "FAIL", "ticks=0/hq=3% must FAIL: {brep:?}");
    assert!(brep.errors.iter().any(|e| e.contains("TICKS_ZERO")));
    assert!(brep.errors.iter().any(|e| e.contains("LOW_HQ")));

    let _ = fs::remove_dir_all(&d);
}

#[test]
fn quant_ext_symbol_spec_parity_and_rust_vs_mt5_diff_parity() {
    let custom = SymbolSpec {
        symbol: "XAUUSD_DUKA".into(),
        contract_size: 100.0, // 100x silent PnL explosion trap!
        tick_value: 1.0,
        tick_size: 0.01,
        volume_min: 0.01,
        volume_step: 0.01,
        digits: 2,
    };
    let broker = SymbolSpec {
        symbol: "XAUUSDc".into(),
        contract_size: 1.0,
        tick_value: 0.01,
        tick_size: 0.01,
        volume_min: 0.01,
        volume_step: 0.01,
        digits: 2,
    };
    let p_bad = check_symbol_spec_parity(&custom, &broker);
    assert_eq!(p_bad.status, "FAIL", "100x contract_size mismatch must FAIL: {p_bad:?}");
    assert!(p_bad.mismatches.iter().any(|m| m.contains("contract_size")));

    let mut fixed = custom.clone();
    fixed.contract_size = 1.0;
    fixed.tick_value = 0.01;
    assert_eq!(check_symbol_spec_parity(&fixed, &broker).status, "PASS");

    // Diff parity (2021 tight match PASS vs 2020 cold-start mismatch FAIL)
    let ok = diff_rust_vs_mt5_parity(100_000.0, 6.09, 102_000.0, 6.07, 15.0, 2.0);
    assert_eq!(ok.status, "PASS", "tight parity must PASS: {ok:?}");
    let fail = diff_rust_vs_mt5_parity(90_000.0, 5.80, 53_100.0, 4.29, 15.0, 2.0);
    assert_eq!(fail.status, "FAIL", "90k vs 53.1k divergence must FAIL: {fail:?}");
}

#[test]
fn quant_ext_multi_night_swap_basket_mc_and_portfolio_simultaneous_eqdd() {
    let d = temp_dir("portfolio");
    let bot_a = concat!(
        "entry_time,exit_time,side,lots,pnl,commission,swap,basket_id\n",
        // Held 10 nights across 2 Wednesdays (Jan 7 & Jan 14 -> 2 triple swaps + 8 normal = 14 swap-nights!)
        "2026-01-05 10:00:00,2026-01-15 10:00:00,buy,1.0,100.0,2.0,0.0,B1\n",
        "2026-01-05 11:00:00,2026-01-15 10:00:00,buy,1.0,-400.0,2.0,0.0,B1\n",
        "2026-01-20 10:00:00,2026-01-21 10:00:00,sell,1.0,500.0,2.0,0.0,B2\n",
    );
    let bot_b = concat!(
        "entry_time,exit_time,side,lots,pnl,commission,swap,basket_id\n",
        "2026-01-06 10:00:00,2026-01-15 10:00:00,buy,1.0,-300.0,2.0,0.0,C1\n",
        "2026-01-20 10:00:00,2026-01-21 10:00:00,buy,1.0,600.0,2.0,0.0,C2\n",
    );
    let pa = d.join("bot_a.csv");
    let pb = d.join("bot_b.csv");
    fs::write(&pa, bot_a).unwrap();
    fs::write(&pb, bot_b).unwrap();

    let rep = stress_portfolio_csvs(
        &[pa, pb],
        10_000.0,
        -10.0, // long swap/lot/night
        -5.0,  // short swap/lot/night
        2,     // Wednesday (0=Mon..6=Sun)
        true,  // basket/cluster MC
        5_000,
        7,
    )
    .unwrap();
    assert_eq!(rep.basket_count, 4, "got {rep:?}");
    assert!(rep.total_swap_cost < -200.0, "multi-night + triple-swap must accumulate strongly: {rep:?}");
    // Simultaneous drawdown on 2026-01-15 combines -400 + -300 + 100 = -600 (6%)
    assert!(rep.simultaneous_max_dd_pct >= 0.055, "true simultaneous DD should reflect stacked bot losses: {rep:?}");
    assert_eq!(rep.mc_iterations, 5_000);
    assert!(rep.mc_basket_dd_p95 >= 0.0);

    let _ = json!(rep.total_swap_cost);
    let _ = fs::remove_dir_all(&d);
}
