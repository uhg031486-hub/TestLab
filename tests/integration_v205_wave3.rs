use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use testlab::models::ProjectProfile;
use testlab::quant::check_lookahead_dir;
use testlab::scanner::detect_domain;
use testlab::security::scan_output_internal;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "testlab_wave3_{tag}_{}_{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn quant_catches_single_line_unchecked_ordersend_and_keeps_checked_clean() {
    let d = temp_dir("mq5_ordersend");
    fs::write(
        d.join("GridBreakout.mq5"),
        "void OnTick() { double lot = 0.30000000000000004; if(lot == 0.30) { MqlTradeRequest req={}; MqlTradeResult res={}; OrderSend(req,res); } }\n",
    )
    .unwrap();
    fs::write(
        d.join("SafeEA.mq5"),
        "void OnTick() { MqlTradeRequest req={}; MqlTradeResult res={}; bool ok = OrderSend(req,res); if(!OrderSend(req,res)) Print(\"err\"); }\n",
    )
    .unwrap();
    let rep = check_lookahead_dir(&d).unwrap();
    assert!(
        rep.findings.iter().any(|f| f.file == "GridBreakout.mq5" && f.rule_id == "MQL5_UNCHECKED_ORDERSEND"),
        "single-line unchecked OrderSend must be caught: {rep:?}"
    );
    assert!(
        rep.findings.iter().all(|f| !(f.file == "SafeEA.mq5" && f.rule_id == "MQL5_UNCHECKED_ORDERSEND")),
        "checked OrderSend assignments/if must NOT be flagged: {rep:?}"
    );
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn security_scans_dist_env_bak_and_prefixed_pass_vars() {
    let d = temp_dir("env_bak");
    fs::create_dir_all(d.join("dist")).unwrap();
    fs::write(
        d.join("dist/dashboard.env.bak"),
        "WEBHOOK_SIGNING_SECRET=whsec_Demo00112233445566778899aabbcc\nMT5_BRIDGE_PASS=Zp4$Tn8@Qw2!Vr6#Km9\n",
    )
    .unwrap();
    fs::write(
        d.join("dist/benign.js"),
        "const bypass = 'NotASecretValue12345'; const compass = 'NorthEastWestSouth1';\n",
    )
    .unwrap();

    let rep = scan_output_internal(&d, &["dist".to_string()], false, true, false).unwrap();
    assert!(
        rep.blocking.iter().any(|f| f.rule_id == "SECRET_STRIPE_WEBHOOK" && f.file.contains("dashboard.env.bak")),
        "dist/dashboard.env.bak webhook secret must be caught: blocking={:?} raw={:?}",
        rep.blocking, rep.raw_findings
    );
    assert!(
        rep.blocking.iter().any(|f| f.rule_id == "SECRET_HIGH_ENTROPY" && f.file.contains("dashboard.env.bak")),
        "MT5_BRIDGE_PASS must be caught: blocking={:?} raw={:?}",
        rep.blocking, rep.raw_findings
    );
    assert!(
        rep.raw_findings.iter().all(|f| !f.file.contains("benign.js")),
        "bypass/compass must NOT trigger _PASS rule: {:?}",
        rep.raw_findings
    );
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn scanner_classifies_pybroker_setup_cfg_and_src_dir_as_quant_trading() {
    let d = temp_dir("pybroker");
    fs::create_dir_all(d.join("src/pybroker")).unwrap();
    fs::write(
        d.join("setup.cfg"),
        "[metadata]\nname = lib-pybroker\ndescription = Algorithmic trading with machine learning\n",
    )
    .unwrap();
    fs::write(d.join("src/pybroker/__init__.py"), "VERSION = '1.2'\n").unwrap();
    let prof = ProjectProfile {
        languages: vec!["python".to_string()],
        test_frameworks: vec!["pytest".to_string()],
        source_files: 1,
        source_loc: 1,
        test_files: 0,
    };
    assert_eq!(detect_domain(&d, &prof), "quant-trading");
    let _ = fs::remove_dir_all(&d);
}
