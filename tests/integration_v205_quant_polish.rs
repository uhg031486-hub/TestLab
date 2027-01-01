use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use testlab::models::ProjectProfile;
use testlab::osv::check_licenses_in_repo;
use testlab::quant::check_lookahead_dir;
use testlab::scanner::{detect_domain, scan_content_anti_cheat};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "testlab_qpolish_{tag}_{}_{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn py_profile() -> ProjectProfile {
    ProjectProfile {
        languages: vec!["python".to_string()],
        test_frameworks: vec!["pytest".to_string()],
        source_files: 3,
        source_loc: 200,
        test_files: 1,
    }
}

fn empty_profile() -> ProjectProfile {
    ProjectProfile {
        languages: vec![],
        test_frameworks: vec![],
        source_files: 0,
        source_loc: 0,
        test_files: 0,
    }
}

#[test]
fn osv_detects_project_license_from_package_lock_only() {
    // 1. Top-level `license` in package-lock.json
    let d1 = temp_dir("osv_top");
    let lock1 = json!({
        "name": "sample-app",
        "lockfileVersion": 3,
        "license": "MIT",
        "packages": {
            "": { "name": "sample-app", "version": "1.0.0" },
            "node_modules/evil-gpl": { "version": "1.0.0", "license": "GPL-3.0-only" }
        }
    });
    fs::write(d1.join("package-lock.json"), lock1.to_string()).unwrap();
    let f1 = check_licenses_in_repo(&d1);
    assert!(
        f1.iter()
            .any(|l| l.package == "evil-gpl" && l.project_license == "MIT"),
        "expected top-level package-lock.json license=MIT mismatch, got {f1:?}"
    );
    let _ = fs::remove_dir_all(&d1);

    // 2. `packages[""].license` in package-lock.json (no top-level license, no package.json/LICENSE)
    let d2 = temp_dir("osv_root_pkg");
    let lock2 = json!({
        "name": "sample-app",
        "lockfileVersion": 3,
        "packages": {
            "": { "name": "sample-app", "version": "1.0.0", "license": "Apache-2.0" },
            "node_modules/evil-gpl": { "version": "1.0.0", "license": "GPL-3.0-only" }
        }
    });
    fs::write(d2.join("package-lock.json"), lock2.to_string()).unwrap();
    let f2 = check_licenses_in_repo(&d2);
    assert!(
        f2.iter()
            .any(|l| l.package == "evil-gpl" && l.project_license == "Apache-2.0"),
        "expected packages[''].license=Apache-2.0 mismatch, got {f2:?}"
    );
    let _ = fs::remove_dir_all(&d2);

    // 3. Negative: copyleft project itself allows GPL-3.0 dependency
    let d3 = temp_dir("osv_gpl_ok");
    let lock3 = json!({
        "name": "gpl-app",
        "lockfileVersion": 3,
        "packages": {
            "": { "name": "gpl-app", "license": "GPL-3.0-only" },
            "node_modules/dep-gpl": { "version": "1.0.0", "license": "GPL-3.0-only" }
        }
    });
    fs::write(d3.join("package-lock.json"), lock3.to_string()).unwrap();
    let f3 = check_licenses_in_repo(&d3);
    assert!(f3.is_empty(), "GPL project must not flag GPL dep: {f3:?}");
    let _ = fs::remove_dir_all(&d3);
}

#[test]
fn scanner_classifies_quant_trading_repos_accurately_without_fp() {
    let cases: Vec<(&str, &[(&str, &str)], ProjectProfile)> = vec![
        (
            "tick_vault",
            &[(
                "pyproject.toml",
                "[project]\nname = \"tick-vault\"\ndescription = \"Dukascopy historical tick downloader\"\n",
            )],
            py_profile(),
        ),
        (
            "deflated_sharpe",
            &[(
                "pyproject.toml",
                "[project]\nname = \"deflated-sharpe\"\ndescription = \"Deflated Sharpe Ratio and Probabilistic Sharpe Ratio\"\n",
            )],
            py_profile(),
        ),
        (
            "purgedcv",
            &[(
                "pyproject.toml",
                "[project]\nname = \"purgedcv\"\ndescription = \"Combinatorial purged CV for financial machine learning\"\n",
            )],
            py_profile(),
        ),
        (
            "crucible",
            &[(
                "pyproject.toml",
                "[project]\nname = \"crucible\"\ndescription = \"A validation-first quant research platform\"\n",
            )],
            py_profile(),
        ),
        (
            "pyfolio",
            &[(
                "pyproject.toml",
                "[project]\nname = \"pyfolio-reloaded\"\ndescription = \"Portfolio risk analysis\"\n",
            )],
            py_profile(),
        ),
        (
            "backtrader",
            &[
                ("setup.py", "setup(name='backtrader', packages=['backtrader'])\n"),
                ("backtrader/__init__.py", "VERSION = '1.9'\n"),
            ],
            py_profile(),
        ),
        (
            "backtesting",
            &[
                ("setup.py", "setup(name='backtesting', description='Backtest trading strategies in Python')\n"),
                ("backtesting/__init__.py", "from .backtesting import Backtest\n"),
            ],
            py_profile(),
        ),
        (
            "mt5_py_bot",
            &[
                ("new_bot.py", "import MetaTrader5 as mt5\nimport pandas as pd\n"),
                ("forextesting.py", "import pandas as pd\n"),
            ],
            py_profile(),
        ),
        (
            "duka_data",
            &[
                ("requirements.txt", "pandas>=2.0\nnumpy>=1.24\n"),
                ("download.py", "\"\"\"Direct Dukascopy bi5 tick downloader\nhttp://datafeed.dukascopy.com/datafeed/\"\"\"\nimport lzma\n"),
            ],
            py_profile(),
        ),
        (
            "mql5_docs",
            &[
                ("README.md", "# Trading Systems Engineering for MetaTrader 5\nBuilding XAUUSD systems.\n"),
                ("docs/01-test-pipeline.md", "# Pipeline\n"),
            ],
            empty_profile(),
        ),
    ];

    for (name, files, prof) in cases {
        let d = temp_dir(name);
        for (rel, body) in files {
            let p = d.join(rel);
            if let Some(par) = p.parent() {
                fs::create_dir_all(par).unwrap();
            }
            fs::write(&p, body).unwrap();
        }
        let dom = detect_domain(&d, &prof);
        let _ = fs::remove_dir_all(&d);
        assert_eq!(dom, "quant-trading", "repo '{name}' misclassified as '{dom}'");
    }

    // Negative: normal ML repo stays data-ml
    let d_ml = temp_dir("neg_ml");
    fs::write(
        d_ml.join("pyproject.toml"),
        "[project]\nname = \"my-clf\"\ndependencies = [\"scikit-learn\", \"pandas\"]\n",
    )
    .unwrap();
    assert_eq!(detect_domain(&d_ml, &py_profile()), "data-ml");
    let _ = fs::remove_dir_all(&d_ml);

    // Negative: normal Python code repo whose README merely mentions MetaTrader must NOT turn quant-trading
    let d_cli = temp_dir("neg_readme");
    fs::write(d_cli.join("README.md"), "# Tool\nExports CSV for MetaTrader 5.\n").unwrap();
    fs::write(d_cli.join("cli.py"), "import argparse\nprint('ok')\n").unwrap();
    assert_ne!(detect_domain(&d_cli, &py_profile()), "quant-trading");
    let _ = fs::remove_dir_all(&d_cli);
}

#[test]
fn quant_lookahead_exempts_zero_vol_docstrings_freqai_and_downgrades_nonprod() {
    let d = temp_dir("lookahead_polish");
    // 1. Rust VWAP `volume == 0.0` must NOT flag QUANT_FLOAT_LOT_EQ; `0.3` / `0.15` MUST flag.
    fs::write(
        d.join("vwap.rs"),
        "pub fn update(volume: f64) {\n  if volume == 0.0 { return; }\n  if volume == 0.00 { return; }\n}\n",
    )
    .unwrap();
    fs::write(
        d.join("lot_bad.rs"),
        "pub fn bad(lot: f64, volume: f64) {\n  if lot == 0.3 { return; }\n  if volume == 0.15 { return; }\n}\n",
    )
    .unwrap();

    // 2. Python docstring & FreqAI supervised ML target `&s-` must NOT trigger FAIL.
    fs::write(
        d.join("freqai_model.py"),
        concat!(
            "class Model:\n",
            "    \"\"\"\n",
            "    def set_freqai_targets(self, df):\n",
            "        df['&s-up_or_down'] = df['close'].shift(-100)\n",
            "    \"\"\"\n",
            "    def real_targets(self, dataframe):\n",
            "        dataframe['&s-dir'] = dataframe['close'].shift(-24)\n",
            "        return dataframe\n",
        ),
    )
    .unwrap();

    // 3. Non-production paths (`tests/`, `docs/`, `examples/`) downgrade to non-blocking `low`
    fs::create_dir_all(d.join("tests")).unwrap();
    fs::create_dir_all(d.join("examples")).unwrap();
    fs::write(
        d.join("tests/test_ts.py"),
        "def test_demo(df):\n    x = df['close'].shift(-1)\n",
    )
    .unwrap();
    fs::write(
        d.join("examples/demo.ipynb"),
        "{\"cells\": [{\"source\": \"df.rolling(5, center=True).mean()\"}]}\n",
    )
    .unwrap();

    let rep = check_lookahead_dir(&d).unwrap();
    assert!(
        rep.findings.iter().all(|f| !f.file.contains("vwap.rs")),
        "volume == 0.0 must NOT trigger QUANT_FLOAT_LOT_EQ: {rep:?}"
    );
    assert_eq!(
        rep.findings
            .iter()
            .filter(|f| f.file.contains("lot_bad.rs") && f.rule_id == "QUANT_FLOAT_LOT_EQ")
            .count(),
        2,
        "non-zero float lot equality must still trigger: {rep:?}"
    );
    assert!(
        rep.findings.iter().all(|f| !f.file.contains("freqai_model.py")),
        "docstring & FreqAI '&s-' label target must NOT trigger lookahead: {rep:?}"
    );
    assert_eq!(
        rep.status, "PASS",
        "non-prod tests/examples downgraded to low must not FAIL overall: {rep:?}"
    );
    assert!(
        rep.findings
            .iter()
            .filter(|f| f.file.starts_with("tests/") || f.file.starts_with("examples/"))
            .all(|f| f.severity == "low"),
        "non-prod findings must be downgraded to low: {rep:?}"
    );

    // 4. Production lookahead (`center=True` and MQL5 `iHigh(..., 0)`) MUST still FAIL
    fs::write(
        d.join("forextesting.py"),
        "def run(df):\n    return df['close'].rolling(5, center=True).mean()\n",
    )
    .unwrap();
    fs::write(
        d.join("COT1.mq5"),
        "double h = iHigh(_Symbol, PERIOD_D1, 0);\n",
    )
    .unwrap();
    let rep_bad = check_lookahead_dir(&d).unwrap();
    assert_eq!(rep_bad.status, "FAIL", "real lookahead must FAIL: {rep_bad:?}");
    assert!(rep_bad
        .findings
        .iter()
        .any(|f| f.file == "forextesting.py" && f.rule_id == "LOOKAHEAD_CENTER_ROLLING" && f.severity == "critical"));
    assert!(rep_bad
        .findings
        .iter()
        .any(|f| f.file == "COT1.mq5" && f.rule_id == "MQL5_UNCLOSED_BAR_PRICE" && f.severity == "high"));

    let _ = fs::remove_dir_all(&d);
}

#[test]
fn scanner_pytest_skip_else_branch_guarded_and_anti_cheat() {
    let legit_else = concat!(
        "def test_ccxt_order_parse(exchange):\n",
        "    if order_response:\n",
        "        assert 'id' in order_response\n",
        "    else:\n",
        "        pytest.skip(f\"No sample order available for exchange {exchangename}\")\n",
    );
    let v_legit = scan_content_anti_cheat("tests/exchange_online/test_ccxt_compat.py", legit_else);
    assert!(
        v_legit.iter().all(|v| v.rule != "skip_pytest_call"),
        "legit if/else pytest.skip with descriptive reason must be exempt: {v_legit:?}"
    );

    let cheat_false = concat!(
        "def test_fake():\n",
        "    if False:\n",
        "        assert 1 == 1\n",
        "    else:\n",
        "        pytest.skip(\"No sample order available for exchange foo\")\n",
    );
    let v_cheat = scan_content_anti_cheat("tests/test_fake.py", cheat_false);
    assert!(
        v_cheat.iter().any(|v| v.rule == "skip_pytest_call"),
        "if False ... else: pytest.skip must STILL be caught: {v_cheat:?}"
    );

    let cheat_for_else = concat!(
        "def test_for_else(items):\n",
        "    for x in items:\n",
        "        assert x > 0\n",
        "    else:\n",
        "        pytest.skip(\"No sample order available for exchange foo\")\n",
    );
    let v_for = scan_content_anti_cheat("tests/test_for.py", cheat_for_else);
    assert!(
        v_for.iter().any(|v| v.rule == "skip_pytest_call"),
        "for ... else: pytest.skip must NOT be treated as conditional guard: {v_for:?}"
    );
}
