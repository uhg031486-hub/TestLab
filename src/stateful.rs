use crate::contracts::{eval_expr, parse_expr, Expr, Val};
use crate::models::{ContractInputType, ContractParam, STATE_MACHINES_FILE};
use crate::storage::{
    append_audit, atomic_write_json, ensure_lab_dirs, lab_root, open_corpus_writer, read_json,
};
use crate::stress::SplitMix64;
use anyhow::{bail, Result};
use chrono::{DateTime, Utc};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

fn default_wildcard() -> String {
    "*".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateAction {
    pub name: String,
    #[serde(default)]
    pub guard: Option<String>,
    #[serde(default)]
    pub params: Vec<ContractParam>,
    #[serde(default)]
    pub updates: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateMachineSpec {
    pub id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_wildcard")]
    pub module_scope: String,
    pub initial_state: BTreeMap<String, Value>,
    pub actions: Vec<StateAction>,
    pub invariants: Vec<String>,
    #[serde(default)]
    pub last_status: Option<String>,
    #[serde(default)]
    pub last_sequences_run: u64,
    #[serde(default = "Utc::now")]
    pub created_at: DateTime<Utc>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StateMachinesStore {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub machines: Vec<StateMachineSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordedStep {
    pub action: String,
    pub action_index: usize,
    pub params: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatefulVerifyResult {
    pub id: String,
    pub status: String,
    pub sequences_run: u64,
    pub steps_executed: u64,
    pub duration_ms: u64,
    pub steps_per_sec: u64,
    pub action_coverage: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_invariant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_state: Option<BTreeMap<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_len: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shrunk_len: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub minimal_sequence: Vec<RecordedStep>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repro_file: Option<String>,
}

struct CompiledAction {
    name: String,
    guard: Option<Expr>,
    params: Vec<ContractParam>,
    updates: Vec<(String, Expr)>,
}

struct CompiledMachine {
    actions: Vec<CompiledAction>,
    invariants: Vec<(String, Expr)>,
}

pub fn load_state_machines(project_root: &Path) -> StateMachinesStore {
    let p = lab_root(project_root).join(STATE_MACHINES_FILE);
    if !p.is_file() {
        return StateMachinesStore {
            schema_version: 1,
            machines: Vec::new(),
        };
    }
    read_json(&p).unwrap_or_else(|_| StateMachinesStore {
        schema_version: 1,
        machines: Vec::new(),
    })
}

pub fn save_state_machines(project_root: &Path, store: &StateMachinesStore) -> Result<()> {
    ensure_lab_dirs(project_root)?;
    atomic_write_json(&lab_root(project_root).join(STATE_MACHINES_FILE), store)
}

fn safe_id_slug(id: &str) -> String {
    id.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .collect()
}

fn compile_machine(spec: &StateMachineSpec) -> Result<CompiledMachine> {
    if spec.id.trim().is_empty() {
        bail!("state machine 'id' cannot be empty");
    }
    if spec.initial_state.is_empty() {
        bail!("state machine 'initial_state' cannot be empty");
    }
    if spec.actions.is_empty() {
        bail!("state machine 'actions' cannot be empty");
    }
    if spec.invariants.is_empty() {
        bail!("state machine 'invariants' cannot be empty");
    }

    let mut actions = Vec::with_capacity(spec.actions.len());
    for act in &spec.actions {
        if act.name.trim().is_empty() {
            bail!("state machine action 'name' cannot be empty");
        }
        let guard = match &act.guard {
            Some(g) if !g.trim().is_empty() => Some(parse_expr(g)?),
            _ => None,
        };
        let mut updates = Vec::with_capacity(act.updates.len());
        for (k, expr_str) in &act.updates {
            updates.push((k.clone(), parse_expr(expr_str)?));
        }
        actions.push(CompiledAction {
            name: act.name.clone(),
            guard,
            params: act.params.clone(),
            updates,
        });
    }

    let mut invariants = Vec::with_capacity(spec.invariants.len());
    for inv in &spec.invariants {
        if inv.trim().is_empty() {
            bail!("invariant expression cannot be empty");
        }
        invariants.push((inv.clone(), parse_expr(inv)?));
    }

    Ok(CompiledMachine { actions, invariants })
}

fn eval_bool_expr(expr: &Expr, env: &BTreeMap<String, Value>) -> Result<bool> {
    match eval_expr(expr, env)? {
        Val::Bool(b) => Ok(b),
        other => bail!("expected boolean expression result, got {other:?}"),
    }
}

fn sample_param(rng: &mut SplitMix64, pt: &ContractInputType) -> Value {
    match pt {
        ContractInputType::Int { min, max } => {
            if max <= min {
                return json!(*min);
            }
            let span = (*max as i128 - *min as i128 + 1).max(1) as u64;
            let pick = (*min as i128 + (rng.next_u64() % span) as i128) as i64;
            json!(pick)
        }
        ContractInputType::Float { min, max } => {
            if !min.is_finite() || !max.is_finite() || max <= min {
                return json!(if min.is_finite() { *min } else { 0.0 });
            }
            let u = (rng.next_u64() as f64) / (u64::MAX as f64);
            let v = min + u * (max - min);
            json!((v * 1000.0).round() / 1000.0)
        }
        ContractInputType::Bool => json!((rng.next_u64() & 1) == 1),
        ContractInputType::String { min_len, max_len } => {
            let lo = (*min_len).min(*max_len).min(32);
            let hi = (*max_len).max(lo).min(32);
            let len = if hi == lo {
                lo
            } else {
                lo + (rng.next_u64() as usize % (hi - lo + 1))
            };
            let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789";
            let mut s = String::with_capacity(len);
            for _ in 0..len {
                let idx = rng.next_u64() as usize % alphabet.len();
                s.push(alphabet[idx] as char);
            }
            json!(s)
        }
    }
}

fn check_invariants(
    compiled: &CompiledMachine,
    state: &BTreeMap<String, Value>,
) -> Option<String> {
    for (label, expr) in &compiled.invariants {
        match eval_bool_expr(expr, state) {
            Ok(true) => {}
            Ok(false) => return Some(label.clone()),
            Err(e) => return Some(format!("{label} [eval_error: {e}]")),
        }
    }
    None
}

fn replay_trace(
    compiled: &CompiledMachine,
    initial_state: &BTreeMap<String, Value>,
    trace: &[RecordedStep],
) -> Option<(String, BTreeMap<String, Value>)> {
    let mut state = initial_state.clone();
    if let Some(inv) = check_invariants(compiled, &state) {
        return Some((inv, state));
    }
    for step in trace {
        let Some(act) = compiled.actions.get(step.action_index) else {
            return None;
        };
        if let Some(guard) = &act.guard {
            if !eval_bool_expr(guard, &state).unwrap_or(false) {
                return None;
            }
        }
        let mut env = state.clone();
        for (pk, pv) in &step.params {
            env.insert(pk.clone(), pv.clone());
        }
        let mut next = state.clone();
        for (sk, expr) in &act.updates {
            let Ok(v) = eval_expr(expr, &env) else {
                return Some((format!("update_error:{sk}"), state));
            };
            next.insert(sk.clone(), v.to_json());
        }
        state = next;
        if let Some(inv) = check_invariants(compiled, &state) {
            return Some((inv, state));
        }
    }
    None
}

fn shrink_trace(
    compiled: &CompiledMachine,
    initial_state: &BTreeMap<String, Value>,
    failing: &[RecordedStep],
) -> (Vec<RecordedStep>, String, BTreeMap<String, Value>) {
    let mut best = failing.to_vec();
    let (mut best_inv, mut best_state) =
        replay_trace(compiled, initial_state, &best).unwrap_or_else(|| ("unknown".into(), initial_state.clone()));

    // First trim any trailing steps after the first failure
    for cut in 1..=best.len() {
        if let Some((inv, st)) = replay_trace(compiled, initial_state, &best[..cut]) {
            best.truncate(cut);
            best_inv = inv;
            best_state = st;
            break;
        }
    }

    // Greedy single-step deletion until fixed point
    let mut improved = true;
    while improved && best.len() > 1 {
        improved = false;
        for i in 0..best.len() {
            let mut candidate = Vec::with_capacity(best.len() - 1);
            candidate.extend_from_slice(&best[..i]);
            candidate.extend_from_slice(&best[i + 1..]);
            if let Some((inv, st)) = replay_trace(compiled, initial_state, &candidate) {
                best = candidate;
                best_inv = inv;
                best_state = st;
                improved = true;
                break;
            }
        }
    }
    (best, best_inv, best_state)
}

pub fn register_machine(project_root: &Path, mut spec: StateMachineSpec) -> Result<StateMachineSpec> {
    let _ = compile_machine(&spec)?;
    let mut store = load_state_machines(project_root);
    if store.schema_version == 0 {
        store.schema_version = 1;
    }
    spec.updated_at = Utc::now();
    store.machines.retain(|m| m.id != spec.id);
    store.machines.push(spec.clone());
    save_state_machines(project_root, &store)?;
    let _ = append_audit(
        project_root,
        "STATEFUL_REGISTERED",
        Some(&spec.id),
        &format!("actions={} invariants={}", spec.actions.len(), spec.invariants.len()),
        "stateful-engine",
    );
    Ok(spec)
}

pub fn preset_machine(name: &str) -> Result<StateMachineSpec> {
    let m = |id: &str, desc: &str, init: Value, actions: Vec<StateAction>, invs: Vec<&str>| {
        let initial_state: BTreeMap<String, Value> =
            serde_json::from_value(init).unwrap_or_default();
        StateMachineSpec {
            id: id.into(),
            description: desc.into(),
            module_scope: "*".into(),
            initial_state,
            actions,
            invariants: invs.into_iter().map(|s| s.into()).collect(),
            last_status: None,
            last_sequences_run: 0,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    };
    let act = |name: &str, guard: Option<&str>, params: Vec<ContractParam>, updates: &[(&str, &str)]| StateAction {
        name: name.into(),
        guard: guard.map(|s| s.into()),
        params,
        updates: updates.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
    };
    match name.trim() {
        "trading_order" => Ok(m(
            "trading_order",
            "Order lifecycle: open -> edit SL -> partial close -> disconnect/reconnect -> close all",
            json!({ "connected": true, "position_qty": 0, "sl_set": false, "open_orders": 0, "balance": 10000 }),
            vec![
                act(
                    "open_order",
                    Some("connected && open_orders == 0 && balance >= 500"),
                    vec![ContractParam { name: "qty".into(), param_type: ContractInputType::Int { min: 1, max: 5 } }],
                    &[("position_qty", "position_qty + qty"), ("open_orders", "1"), ("balance", "balance - qty * 100")],
                ),
                act("edit_sl", Some("connected && position_qty > 0"), vec![], &[("sl_set", "true")]),
                act(
                    "partial_close",
                    Some("connected && position_qty > 1"),
                    vec![],
                    &[("position_qty", "position_qty - 1"), ("balance", "balance + 100")],
                ),
                act("disconnect", Some("connected"), vec![], &[("connected", "false")]),
                act("reconnect", Some("!connected"), vec![], &[("connected", "true")]),
                act(
                    "close_all",
                    Some("connected && position_qty > 0"),
                    vec![],
                    &[("balance", "balance + position_qty * 100"), ("position_qty", "0"), ("open_orders", "0"), ("sl_set", "false")],
                ),
            ],
            vec![
                "balance >= 0",
                "position_qty >= 0",
                "!sl_set || position_qty > 0",
                "open_orders >= 0 && open_orders <= 1",
            ],
        )),
        "ecommerce_cart" => Ok(m(
            "ecommerce_cart",
            "Safe cart lifecycle: add -> coupon -> checkout -> single refund -> reset",
            json!({ "items": 0, "coupon_applied": false, "paid": false, "refunds": 0 }),
            vec![
                act(
                    "add_item",
                    Some("!paid"),
                    vec![ContractParam { name: "n".into(), param_type: ContractInputType::Int { min: 1, max: 5 } }],
                    &[("items", "items + n")],
                ),
                act("apply_coupon", Some("items > 0 && !paid && !coupon_applied"), vec![], &[("coupon_applied", "true")]),
                act("checkout", Some("items > 0 && !paid"), vec![], &[("paid", "true")]),
                act("refund", Some("paid && refunds == 0"), vec![], &[("refunds", "refunds + 1"), ("paid", "false")]),
                act("reset_cart", Some("!paid"), vec![], &[("items", "0"), ("coupon_applied", "false"), ("refunds", "0")]),
            ],
            vec!["items >= 0", "refunds >= 0 && refunds <= 1", "!paid || items > 0"],
        )),
        "wallet_ledger" => Ok(m(
            "wallet_ledger",
            "Double-entry wallet hold/settle/release conservation invariants",
            json!({ "available": 1000, "held": 0, "settled": 0 }),
            vec![
                act(
                    "deposit",
                    None,
                    vec![ContractParam { name: "amt".into(), param_type: ContractInputType::Int { min: 1, max: 500 } }],
                    &[("available", "available + amt")],
                ),
                act(
                    "transfer_hold",
                    Some("available >= 100"),
                    vec![],
                    &[("available", "available - 100"), ("held", "held + 100")],
                ),
                act(
                    "release_hold",
                    Some("held >= 100"),
                    vec![],
                    &[("held", "held - 100"), ("available", "available + 100")],
                ),
                act(
                    "settle_hold",
                    Some("held >= 100"),
                    vec![],
                    &[("held", "held - 100"), ("settled", "settled + 100")],
                ),
            ],
            vec!["available >= 0", "held >= 0", "settled >= 0", "available + held + settled >= 1000"],
        )),
        other => bail!("unknown stateful preset '{other}' (available: trading_order, ecommerce_cart, wallet_ledger)"),
    }
}

pub fn verify_machine(
    project_root: &Path,
    id: &str,
    sequences: u64,
    max_steps: usize,
    seed: u64,
) -> Result<StatefulVerifyResult> {
    let start = Instant::now();
    let mut store = load_state_machines(project_root);
    let Some(spec) = store.machines.iter().find(|m| m.id == id).cloned() else {
        bail!("state machine '{id}' not found in .testlab/state_machines.json");
    };
    let compiled = compile_machine(&spec)?;
    let seq_count = sequences.clamp(1, 500_000);
    let step_cap = max_steps.clamp(1, 200);

    let failed = AtomicBool::new(false);
    let seqs_done = AtomicU64::new(0);
    let steps_done = AtomicU64::new(0);
    let action_hits: Vec<AtomicU64> = compiled.actions.iter().map(|_| AtomicU64::new(0)).collect();
    let first_failure: Mutex<Option<(Vec<RecordedStep>, String, BTreeMap<String, Value>)>> = Mutex::new(None);

    // Check initial state upfront
    if let Some(inv) = check_invariants(&compiled, &spec.initial_state) {
        let res = StatefulVerifyResult {
            id: spec.id.clone(),
            status: "FAIL".into(),
            sequences_run: 1,
            steps_executed: 0,
            duration_ms: start.elapsed().as_millis() as u64,
            steps_per_sec: 0,
            action_coverage: BTreeMap::new(),
            warnings: vec![],
            failed_invariant: Some(inv),
            failed_state: Some(spec.initial_state),
            original_len: Some(0),
            shrunk_len: Some(0),
            minimal_sequence: vec![],
            repro_file: None,
        };
        return Ok(res);
    }

    (0..seq_count).into_par_iter().for_each(|seq_idx| {
        if failed.load(Ordering::Relaxed) {
            return;
        }
        let mut rng = SplitMix64::new(seed.wrapping_add(seq_idx.wrapping_mul(0x9e3779b97f4a7c15)));
        let mut state = spec.initial_state.clone();
        let mut trace = Vec::with_capacity(step_cap);
        let mut enabled_buf = Vec::with_capacity(compiled.actions.len());
        let mut local_steps = 0u64;

        for _ in 0..step_cap {
            enabled_buf.clear();
            for (idx, act) in compiled.actions.iter().enumerate() {
                let ok = match &act.guard {
                    Some(g) => eval_bool_expr(g, &state).unwrap_or(false),
                    None => true,
                };
                if ok {
                    enabled_buf.push(idx);
                }
            }
            if enabled_buf.is_empty() {
                break;
            }
            let pick_pos = rng.next_u64() as usize % enabled_buf.len();
            let act_idx = enabled_buf[pick_pos];
            let act = &compiled.actions[act_idx];

            let mut params = BTreeMap::new();
            let mut env = state.clone();
            for p in &act.params {
                let val = sample_param(&mut rng, &p.param_type);
                env.insert(p.name.clone(), val.clone());
                params.insert(p.name.clone(), val);
            }
            let mut next = state.clone();
            let mut update_err = None;
            for (sk, expr) in &act.updates {
                match eval_expr(expr, &env) {
                    Ok(v) => {
                        next.insert(sk.clone(), v.to_json());
                    }
                    Err(e) => {
                        update_err = Some(format!("update_error:{sk}: {e}"));
                        break;
                    }
                }
            }
            state = next;
            trace.push(RecordedStep {
                action: act.name.clone(),
                action_index: act_idx,
                params,
            });
            action_hits[act_idx].fetch_add(1, Ordering::Relaxed);
            local_steps += 1;

            if let Some(err_inv) = update_err.or_else(|| check_invariants(&compiled, &state)) {
                if !failed.swap(true, Ordering::SeqCst) {
                    let mut guard = first_failure.lock().unwrap();
                    *guard = Some((trace, err_inv, state));
                }
                break;
            }
        }
        seqs_done.fetch_add(1, Ordering::Relaxed);
        steps_done.fetch_add(local_steps, Ordering::Relaxed);
    });

    let elapsed_ms = start.elapsed().as_millis() as u64;
    let total_seqs = seqs_done.load(Ordering::Relaxed);
    let total_steps = steps_done.load(Ordering::Relaxed);
    let steps_per_sec = if elapsed_ms == 0 {
        total_steps
    } else {
        total_steps.saturating_mul(1000) / elapsed_ms.max(1)
    };

    let mut coverage = BTreeMap::new();
    let mut warnings = Vec::new();
    for (idx, act) in compiled.actions.iter().enumerate() {
        let count = action_hits[idx].load(Ordering::Relaxed);
        coverage.insert(act.name.clone(), count);
        if count == 0 && !failed.load(Ordering::Relaxed) {
            warnings.push(format!(
                "DEAD_ACTION: '{}' never fired across {} sequences (guard may be unsatisfiable).",
                act.name, total_seqs
            ));
        }
    }

    let failure_opt = first_failure.into_inner().unwrap();
    let result = if let Some((orig_trace, _inv, _st)) = failure_opt {
        let orig_len = orig_trace.len();
        let (shrunk, shrunk_inv, shrunk_state) =
            shrink_trace(&compiled, &spec.initial_state, &orig_trace);
        let shrunk_len = shrunk.len();
        let repro_rel = format!(".testlab/corpus/stateful_{}_repro.jsonl", safe_id_slug(&spec.id));
        let repro_abs = project_root.join(&repro_rel);
        if !crate::storage::is_path_inside_root(project_root, &repro_abs) {
            bail!(
                "PATH_OUTSIDE_ROOT: stateful repro path '{}' escapes project root",
                repro_abs.display()
            );
        }
        let mut writer = open_corpus_writer(&repro_abs)?;
        let line = json!({
            "machine_id": spec.id,
            "failed_invariant": shrunk_inv,
            "failed_state": shrunk_state,
            "minimal_sequence": shrunk,
            "original_len": orig_len,
            "shrunk_len": shrunk_len,
            "seed": seed,
            "recorded_at": Utc::now().to_rfc3339()
        });
        writeln!(writer, "{line}")?;
        writer.flush()?;

        if let Some(m) = store.machines.iter_mut().find(|m| m.id == spec.id) {
            m.last_status = Some("FAIL".into());
            m.last_sequences_run = total_seqs;
            m.updated_at = Utc::now();
        }
        let _ = save_state_machines(project_root, &store);
        let _ = append_audit(
            project_root,
            "STATEFUL_FAIL",
            Some(&spec.id),
            &format!("inv={shrunk_inv} shrunk={shrunk_len}/{orig_len} steps={total_steps}"),
            "stateful-engine",
        );

        StatefulVerifyResult {
            id: spec.id,
            status: "FAIL".into(),
            sequences_run: total_seqs,
            steps_executed: total_steps,
            duration_ms: elapsed_ms,
            steps_per_sec,
            action_coverage: coverage,
            warnings,
            failed_invariant: Some(shrunk_inv),
            failed_state: Some(shrunk_state),
            original_len: Some(orig_len),
            shrunk_len: Some(shrunk_len),
            minimal_sequence: shrunk,
            repro_file: Some(repro_rel),
        }
    } else {
        if let Some(m) = store.machines.iter_mut().find(|m| m.id == spec.id) {
            m.last_status = Some("PASS".into());
            m.last_sequences_run = total_seqs;
            m.updated_at = Utc::now();
        }
        let _ = save_state_machines(project_root, &store);
        let _ = append_audit(
            project_root,
            "STATEFUL_PASS",
            Some(&spec.id),
            &format!("seqs={total_seqs} steps={total_steps} sps={steps_per_sec}"),
            "stateful-engine",
        );

        StatefulVerifyResult {
            id: spec.id,
            status: "PASS".into(),
            sequences_run: total_seqs,
            steps_executed: total_steps,
            duration_ms: elapsed_ms,
            steps_per_sec,
            action_coverage: coverage,
            warnings,
            failed_invariant: None,
            failed_state: None,
            original_len: None,
            shrunk_len: None,
            minimal_sequence: vec![],
            repro_file: None,
        }
    };

    Ok(result)
}
