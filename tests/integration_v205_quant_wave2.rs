use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use testlab::models::ProjectProfile;
use testlab::quant::{check_lookahead_dir, check_symbol_lot_and_margin, LotSpec};
use testlab::scanner::{analyze_mock_coverage, detect_domain};
use testlab::security::scan_output_internal;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "testlab_qwave2_{tag}_{}_{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn quant_check_lot_cli_and_cent_usd_base_margin() {
    // 1. CLI default contract_size for XAUUSD must be 100 (NOT 100,000 -> r3831 1000x bug!)
    let exe = env!("CARGO_BIN_EXE_testlab");
    let out = Command::new(exe)
        .args([
            "cli", "quant", "check-lot",
            "--symbol", "XAUUSD",
            "--lot", "0.30000000000000004",
            "--price", "2645.5",
            "--equity", "50000",
        ])
        .output()
        .unwrap();
    let j: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("json err {e}; stdout={} stderr={}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)));
    assert_eq!(j["valid"], true, "XAUUSD 0.30 lot on $50k equity must be valid: {j}");
    let req_m = j["required_margin"].as_f64().unwrap();
    assert!((req_m - 793.65).abs() < 0.05, "XAUUSD margin must be ~$793.65, got {req_m}");
    let pip_v = j["pip_value_usd"].as_f64().unwrap();
    assert!((pip_v - 0.30).abs() < 0.005, "XAUUSD 0.30 lot pip (0.01) must be $0.30, got {pip_v}");

    // 2. XAUUSDc cent default contract_size = 1.0 & pip_value_usd must NOT divide by price
    let out_c = Command::new(exe)
        .args([
            "cli", "quant", "check-lot",
            "--symbol", "XAUUSDc",
            "--lot", "1.0",
            "--price", "2645.5",
            "--equity", "1000",
        ])
        .output()
        .unwrap();
    let jc: serde_json::Value = serde_json::from_slice(&out_c.stdout).unwrap_or_else(|e| panic!("json err {e}; stdout={} stderr={}", String::from_utf8_lossy(&out_c.stdout), String::from_utf8_lossy(&out_c.stderr)));
    let pip_c = jc["pip_value_usd"].as_f64().unwrap();
    assert!((pip_c - 0.01).abs() < 0.0005, "XAUUSDc 1.0 lot pip must be $0.01, got {pip_c}");

    // 3. USD-base FX pair USDJPY: 1.0 lot @ 150.0, lev 100 -> margin = $1,000 (NOT $150,000!)
    let spec_jpy = LotSpec {
        symbol: "USDJPY".to_string(),
        volume_min: 0.01,
        volume_max: 100.0,
        volume_step: 0.01,
        contract_size: 100_000.0,
        tick_size: 0.001,
        leverage: 100.0,
    };
    let r_jpy = check_symbol_lot_and_margin(1.0, 150.0, 5_000.0, 50.0, &spec_jpy);
    assert!(r_jpy.valid, "USDJPY 1.0 lot must be valid on $5k equity: {r_jpy:?}");
    assert!((r_jpy.required_margin - 1_000.0).abs() < 0.05, "got {}", r_jpy.required_margin);
}

#[test]
fn security_detects_prefixed_mt5_and_broker_passwords_in_dist() {
    let d = temp_dir("sec_dist_pw");
    fs::create_dir_all(d.join("dist")).unwrap();
    fs::write(
        d.join("dist/config.js"),
        "export const cfg = {\n  mt5Server: 'ProdBroker-Live01',\n  mt5Login: '99112233',\n  mt5Password: 'Xq9#Lm7!Vz4@Kp2&Rw8'\n};\n",
    )
    .unwrap();
    fs::write(
        d.join("dist/trading.env"),
        "MT5_PASSWORD=K9z!mP4#vR8@qL2&xW7\n",
    )
    .unwrap();
    fs::write(
        d.join("dist/safe.env"),
        "MT5_PASSWORD=YOUR_PASSWORD_PLACEHOLDER_HERE\n",
    )
    .unwrap();

    let rep_std = scan_output_internal(&d, &["dist".to_string()], false, false, false).unwrap();
    assert!(
        rep_std.warnings.iter().filter(|f| f.rule_id == "SECRET_HIGH_ENTROPY").count() >= 2,
        "standard mode must surface prefixed MT5 passwords as warnings; raw={:?}",
        rep_std.raw_findings
    );
    let rep = scan_output_internal(&d, &["dist".to_string()], false, true, false).unwrap();
    let pw_hits = rep
        .blocking
        .iter()
        .filter(|f| f.rule_id == "SECRET_HIGH_ENTROPY" && (f.file.contains("config.js") || f.file.contains("trading.env")))
        .count();
    assert!(pw_hits >= 2, "strict mode must block both config.js and trading.env hits, got blocking={:?} warnings={:?}", rep.blocking, rep.warnings);
    assert!(
        rep.raw_findings.iter().all(|f| !f.file.contains("safe.env")),
        "placeholder must not trigger: {:?}",
        rep.raw_findings
    );
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn scanner_mqh_and_backtest_layout_detect_quant_trading_without_vat_fp() {
    // 1. Standalone .mqh header (without .mq5) -> quant-trading
    let d1 = temp_dir("mqh");
    fs::create_dir_all(d1.join("Include/Trade")).unwrap();
    fs::write(
        d1.join("Include/Trade/OrderSendAsync.mqh"),
        "bool CheckFreeMargin(double vol) { return AccountInfoDouble(ACCOUNT_MARGIN_FREE) > vol * 1000.0; }\n",
    )
    .unwrap();
    let prof_empty = ProjectProfile {
        languages: vec![],
        test_frameworks: vec![],
        source_files: 1,
        source_loc: 1,
        test_files: 0,
    };
    assert_eq!(detect_domain(&d1, &prof_empty), "quant-trading", ".mqh standalone must be quant-trading");
    let _ = fs::remove_dir_all(&d1);

    // 2. Python backtest/walk_forward.py + data/sample_ticks.csv -> quant-trading
    let d2 = temp_dir("wf");
    fs::create_dir_all(d2.join("src/backtest")).unwrap();
    fs::create_dir_all(d2.join("data")).unwrap();
    fs::write(
        d2.join("src/backtest/walk_forward.py"),
        "import numpy as np\nimport pandas as pd\ndef compute_sharpe_net_swap(r): return r.mean() / r.std()\n",
    )
    .unwrap();
    fs::write(
        d2.join("data/sample_ticks.csv"),
        "timestamp_ms,bid,ask,volume\n1704067200100,1.10412,1.10415,250\n",
    )
    .unwrap();
    let prof_py = ProjectProfile {
        languages: vec!["python".to_string()],
        test_frameworks: vec![],
        source_files: 1,
        source_loc: 3,
        test_files: 0,
    };
    assert_eq!(detect_domain(&d2, &prof_py), "quant-trading", "backtest/walk_forward + ticks must be quant-trading");
    let _ = fs::remove_dir_all(&d2);

    // 3. Negative guard: VAT/FX accounting ledger must NOT become quant-trading
    let d3 = temp_dir("vat_fx");
    fs::create_dir_all(d3.join("src")).unwrap();
    fs::write(
        d3.join("src/reconcile.py"),
        "from decimal import Decimal\ndef post_invoice_entry(net, vat, fx): return net * vat * fx\n",
    )
    .unwrap();
    fs::write(
        d3.join("pyproject.toml"),
        "[project]\nname = \"vat-ledger\"\ndependencies = [\"sqlalchemy\"]\n",
    )
    .unwrap();
    assert_ne!(detect_domain(&d3, &prof_py), "quant-trading");
    let _ = fs::remove_dir_all(&d3);
}

#[test]
fn scanner_detects_aioresponses_sys_modules_and_prototype_stub_mocks() {
    let d = temp_dir("mocks");
    fs::create_dir_all(d.join("src")).unwrap();
    fs::create_dir_all(d.join("tests")).unwrap();
    fs::write(d.join("src/client.py"), "import aiohttp\nasync def f(s, u): return await s.get(u)\n").unwrap();
    fs::write(
        d.join("tests/test_aio.py"),
        "from aioresponses import aioresponses\ndef test_fx():\n    with aioresponses() as m:\n        m.get('https://api.example.com')\n        assert True\n",
    )
    .unwrap();
    fs::write(
        d.join("tests/test_sysmod.py"),
        "import sys\nfrom types import SimpleNamespace\ndef test_mt5():\n    sys.modules['MetaTrader5'] = SimpleNamespace(copy_ticks_from=lambda *a: [])\n    assert sys.modules['MetaTrader5'] is not None\n",
    )
    .unwrap();
    fs::write(
        d.join("tests/test_proto.ts"),
        "import ccxt from 'ccxt';\nit('f', () => { ccxt.binance.prototype.fetchOrderBook = async () => ({ bids: [[1,1]] }); expect(1).toBe(1); });\n",
    )
    .unwrap();
    let rep = analyze_mock_coverage(&d, "quant-trading", false);
    assert!(rep.mocked_test_files >= 3, "expected all 3 mock-only tests detected: {rep:?}");
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn quant_lookahead_exempts_multiline_freqai_targets_body() {
    let d = temp_dir("freqai_ml");
    fs::write(
        d.join("FreqaiExampleHybridStrategy.py"),
        concat!(
            "class Strat:\n",
            "    def set_freqai_targets(self, dataframe, metadata):\n",
            "        dataframe['&-target'] = np.where(\n",
            "            dataframe['close'].shift(-50) > dataframe['close'],\n",
            "            'up', 'down'\n",
            "        )\n",
            "        return dataframe\n",
            "    def populate_indicators(self, dataframe, metadata):\n",
            "        dataframe['bad'] = dataframe['close'].shift(-5)\n",
            "        return dataframe\n",
        ),
    )
    .unwrap();
    let rep = check_lookahead_dir(&d).unwrap();
    let hits: Vec<_> = rep
        .findings
        .iter()
        .filter(|f| f.rule_id == "LOOKAHEAD_SHIFT_NEG")
        .collect();
    assert_eq!(hits.len(), 1, "must exempt set_freqai_targets body and STILL catch populate_indicators: {rep:?}");
    assert_eq!(hits[0].line, 9, "expected line 9 in populate_indicators, got {hits:?}");
    let _ = fs::remove_dir_all(&d);
}
