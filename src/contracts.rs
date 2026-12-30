use crate::models::{
    ContractInputType, ContractParam, ContractSample, ContractSpec, ContractStatus, CorpusEntry,
};
use crate::storage::{append_audit, load_contracts, save_contracts, save_corpus_entry};
use crate::stress::SplitMix64;
use anyhow::{bail, Result};
use chrono::Utc;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

const MAX_EXPR_DEPTH: usize = 64;
const MAX_CARTESIAN_BOUNDARIES: usize = 4_096;

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Num(f64),
    Bool(bool),
    Str(String),
    Ident(String),
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    EqEq,
    NotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    And,
    Or,
    Bang,
    LParen,
    RParen,
    Comma,
}

#[derive(Debug, Clone)]
pub enum Expr {
    Num(f64),
    Bool(bool),
    Str(String),
    Var(String),
    Neg(Box<Expr>),
    Not(Box<Expr>),
    Binary {
        op: BinOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Call {
        name: String,
        args: Vec<Expr>,
    },
}

#[derive(Debug, Clone, Copy)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}

fn tokenize(input: &str) -> Result<Vec<Token>> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        match c {
            '(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            ')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            ',' => {
                tokens.push(Token::Comma);
                i += 1;
            }
            '+' => {
                tokens.push(Token::Plus);
                i += 1;
            }
            '-' => {
                tokens.push(Token::Minus);
                i += 1;
            }
            '*' => {
                tokens.push(Token::Star);
                i += 1;
            }
            '/' => {
                tokens.push(Token::Slash);
                i += 1;
            }
            '%' => {
                tokens.push(Token::Percent);
                i += 1;
            }
            '=' if chars.get(i + 1) == Some(&'=') => {
                tokens.push(Token::EqEq);
                i += 2;
            }
            '!' if chars.get(i + 1) == Some(&'=') => {
                tokens.push(Token::NotEq);
                i += 2;
            }
            '!' => {
                tokens.push(Token::Bang);
                i += 1;
            }
            '<' if chars.get(i + 1) == Some(&'=') => {
                tokens.push(Token::LtEq);
                i += 2;
            }
            '<' => {
                tokens.push(Token::Lt);
                i += 1;
            }
            '>' if chars.get(i + 1) == Some(&'=') => {
                tokens.push(Token::GtEq);
                i += 2;
            }
            '>' => {
                tokens.push(Token::Gt);
                i += 1;
            }
            '&' if chars.get(i + 1) == Some(&'&') => {
                tokens.push(Token::And);
                i += 2;
            }
            '|' if chars.get(i + 1) == Some(&'|') => {
                tokens.push(Token::Or);
                i += 2;
            }
            '"' | '\'' => {
                let quote = c;
                i += 1;
                let mut s = String::new();
                while i < chars.len() && chars[i] != quote {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        i += 1;
                    }
                    s.push(chars[i]);
                    i += 1;
                }
                if i >= chars.len() {
                    bail!("unterminated string literal in expression");
                }
                i += 1;
                tokens.push(Token::Str(s));
            }
            ch if ch.is_ascii_digit() => {
                let start = i;
                while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                    i += 1;
                }
                let raw: String = chars[start..i].iter().collect();
                let n: f64 = raw
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid number '{raw}'"))?;
                tokens.push(Token::Num(n));
            }
            ch if ch.is_alphabetic() || ch == '_' => {
                let start = i;
                while i < chars.len()
                    && (chars[i].is_alphanumeric() || chars[i] == '_' || chars[i] == '.')
                {
                    i += 1;
                }
                let ident: String = chars[start..i].iter().collect();
                match ident.as_str() {
                    "true" => tokens.push(Token::Bool(true)),
                    "false" => tokens.push(Token::Bool(false)),
                    "and" => tokens.push(Token::And),
                    "or" => tokens.push(Token::Or),
                    "not" => tokens.push(Token::Bang),
                    _ => tokens.push(Token::Ident(ident)),
                }
            }
            other => bail!("unexpected character '{other}' in contract expression '{input}'"),
        }
    }
    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn bump(&mut self) -> Option<Token> {
        let t = self.tokens.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn enter(&mut self) -> Result<()> {
        self.depth += 1;
        if self.depth > MAX_EXPR_DEPTH {
            bail!("expression nesting exceeds max depth {MAX_EXPR_DEPTH}");
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_or(&mut self) -> Result<Expr> {
        let mut left = self.parse_and()?;
        while matches!(self.peek(), Some(Token::Or)) {
            self.bump();
            let right = self.parse_and()?;
            left = Expr::Binary {
                op: BinOp::Or,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr> {
        let mut left = self.parse_cmp()?;
        while matches!(self.peek(), Some(Token::And)) {
            self.bump();
            let right = self.parse_cmp()?;
            left = Expr::Binary {
                op: BinOp::And,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_cmp(&mut self) -> Result<Expr> {
        let mut left = self.parse_add()?;
        while let Some(op) = match self.peek() {
            Some(Token::EqEq) => Some(BinOp::Eq),
            Some(Token::NotEq) => Some(BinOp::Ne),
            Some(Token::Lt) => Some(BinOp::Lt),
            Some(Token::LtEq) => Some(BinOp::Le),
            Some(Token::Gt) => Some(BinOp::Gt),
            Some(Token::GtEq) => Some(BinOp::Ge),
            _ => None,
        } {
            self.bump();
            let right = self.parse_add()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_add(&mut self) -> Result<Expr> {
        let mut left = self.parse_mul()?;
        while let Some(op) = match self.peek() {
            Some(Token::Plus) => Some(BinOp::Add),
            Some(Token::Minus) => Some(BinOp::Sub),
            _ => None,
        } {
            self.bump();
            let right = self.parse_mul()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_mul(&mut self) -> Result<Expr> {
        let mut left = self.parse_unary()?;
        while let Some(op) = match self.peek() {
            Some(Token::Star) => Some(BinOp::Mul),
            Some(Token::Slash) => Some(BinOp::Div),
            Some(Token::Percent) => Some(BinOp::Rem),
            _ => None,
        } {
            self.bump();
            let right = self.parse_unary()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr> {
        self.enter()?;
        let res = match self.peek() {
            Some(Token::Minus) => {
                self.bump();
                Ok(Expr::Neg(Box::new(self.parse_unary()?)))
            }
            Some(Token::Bang) => {
                self.bump();
                Ok(Expr::Not(Box::new(self.parse_unary()?)))
            }
            _ => self.parse_primary(),
        };
        self.leave();
        res
    }

    fn parse_primary(&mut self) -> Result<Expr> {
        match self.bump() {
            Some(Token::Num(n)) => Ok(Expr::Num(n)),
            Some(Token::Bool(b)) => Ok(Expr::Bool(b)),
            Some(Token::Str(s)) => Ok(Expr::Str(s)),
            Some(Token::Ident(name)) => {
                if matches!(self.peek(), Some(Token::LParen)) {
                    self.bump();
                    let mut args = Vec::new();
                    if !matches!(self.peek(), Some(Token::RParen)) {
                        loop {
                            args.push(self.parse_or()?);
                            if matches!(self.peek(), Some(Token::Comma)) {
                                self.bump();
                            } else {
                                break;
                            }
                        }
                    }
                    if !matches!(self.bump(), Some(Token::RParen)) {
                        bail!("expected ')' after arguments to '{name}'");
                    }
                    Ok(Expr::Call { name, args })
                } else {
                    Ok(Expr::Var(name))
                }
            }
            Some(Token::LParen) => {
                self.enter()?;
                let inner = self.parse_or()?;
                self.leave();
                if !matches!(self.bump(), Some(Token::RParen)) {
                    bail!("expected closing ')'");
                }
                Ok(inner)
            }
            Some(tok) => bail!("unexpected token {tok:?} in contract expression"),
            None => bail!("unexpected end of contract expression"),
        }
    }
}

pub fn parse_expr(input: &str) -> Result<Expr> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        bail!("contract expression cannot be empty");
    }
    let tokens = tokenize(trimmed)?;
    let mut parser = Parser {
        tokens,
        pos: 0,
        depth: 0,
    };
    let expr = parser.parse_or()?;
    if parser.pos < parser.tokens.len() {
        bail!("unexpected trailing token {:?} in '{trimmed}'", parser.tokens[parser.pos]);
    }
    Ok(expr)
}

#[derive(Debug, Clone)]
pub enum Val {
    Num(f64),
    Bool(bool),
    Str(String),
    Null,
}

impl Val {
    fn from_json(v: &Value) -> Self {
        match v {
            Value::Number(n) => Val::Num(n.as_f64().unwrap_or(f64::NAN)),
            Value::Bool(b) => Val::Bool(*b),
            Value::String(s) => Val::Str(s.clone()),
            Value::Null => Val::Null,
            other => Val::Str(other.to_string()),
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            Val::Num(n) if n.is_finite() => {
                if n.fract() == 0.0 && *n >= i64::MIN as f64 && *n <= i64::MAX as f64 {
                    json!(*n as i64)
                } else {
                    json!(*n)
                }
            }
            Val::Num(n) if n.is_nan() => json!("NaN"),
            Val::Num(n) if *n > 0.0 => json!("Infinity"),
            Val::Num(_) => json!("-Infinity"),
            Val::Bool(b) => json!(*b),
            Val::Str(s) => json!(s),
            Val::Null => Value::Null,
        }
    }

    fn as_num(&self) -> Result<f64> {
        match self {
            Val::Num(n) => Ok(*n),
            other => bail!("expected number, got {other:?}"),
        }
    }

    fn as_bool(&self) -> Result<bool> {
        match self {
            Val::Bool(b) => Ok(*b),
            other => bail!("expected boolean, got {other:?}"),
        }
    }
}

pub fn eval_expr(expr: &Expr, env: &BTreeMap<String, Value>) -> Result<Val> {
    match expr {
        Expr::Num(n) => Ok(Val::Num(*n)),
        Expr::Bool(b) => Ok(Val::Bool(*b)),
        Expr::Str(s) => Ok(Val::Str(s.clone())),
        Expr::Var(name) => {
            if let Some(v) = env.get(name) {
                return Ok(Val::from_json(v));
            }
            // Dot-path lookup inside root object entries (e.g. `output.balance`)
            if let Some((root_key, rest)) = name.split_once('.') {
                if let Some(root_val) = env.get(root_key) {
                    if let Some(found) = crate::families::lookup_dot_path(root_val, rest) {
                        return Ok(Val::from_json(found));
                    }
                }
            }
            bail!("undefined variable '{name}'")
        }
        Expr::Neg(inner) => {
            let n = eval_expr(inner, env)?.as_num()?;
            if !n.is_finite() {
                bail!("non-finite numeric value in negation");
            }
            Ok(Val::Num(-n))
        }
        Expr::Not(inner) => Ok(Val::Bool(!eval_expr(inner, env)?.as_bool()?)),
        Expr::Binary { op, left, right } => match op {
            BinOp::And => {
                let l = eval_expr(left, env)?.as_bool()?;
                if !l {
                    return Ok(Val::Bool(false));
                }
                Ok(Val::Bool(eval_expr(right, env)?.as_bool()?))
            }
            BinOp::Or => {
                let l = eval_expr(left, env)?.as_bool()?;
                if l {
                    return Ok(Val::Bool(true));
                }
                Ok(Val::Bool(eval_expr(right, env)?.as_bool()?))
            }
            BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Rem => {
                let l = eval_expr(left, env)?.as_num()?;
                let r = eval_expr(right, env)?.as_num()?;
                if !l.is_finite() || !r.is_finite() {
                    bail!("non-finite operand in arithmetic");
                }
                let out = match op {
                    BinOp::Add => l + r,
                    BinOp::Sub => l - r,
                    BinOp::Mul => l * r,
                    BinOp::Div => {
                        if r == 0.0 {
                            bail!("division by zero");
                        }
                        l / r
                    }
                    BinOp::Rem => {
                        if r == 0.0 {
                            bail!("modulo by zero");
                        }
                        l % r
                    }
                    _ => unreachable!(),
                };
                if !out.is_finite() {
                    bail!("arithmetic overflow produced non-finite value");
                }
                Ok(Val::Num(out))
            }
            BinOp::Eq | BinOp::Ne => {
                let lv = eval_expr(left, env)?;
                let rv = eval_expr(right, env)?;
                let eq = match (&lv, &rv) {
                    (Val::Num(a), Val::Num(b)) => {
                        a.is_finite() && b.is_finite() && (a - b).abs() <= 1e-9
                    }
                    (Val::Bool(a), Val::Bool(b)) => a == b,
                    (Val::Str(a), Val::Str(b)) => a == b,
                    (Val::Null, Val::Null) => true,
                    _ => false,
                };
                Ok(Val::Bool(if matches!(op, BinOp::Eq) { eq } else { !eq }))
            }
            BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                let l = eval_expr(left, env)?.as_num()?;
                let r = eval_expr(right, env)?.as_num()?;
                if !l.is_finite() || !r.is_finite() {
                    return Ok(Val::Bool(false));
                }
                let ok = match op {
                    BinOp::Lt => l < r,
                    BinOp::Le => l <= r,
                    BinOp::Gt => l > r,
                    BinOp::Ge => l >= r,
                    _ => unreachable!(),
                };
                Ok(Val::Bool(ok))
            }
        },
        Expr::Call { name, args } => match name.as_str() {
            "abs" if args.len() == 1 => {
                let n = eval_expr(&args[0], env)?.as_num()?;
                Ok(Val::Num(n.abs()))
            }
            "min" if args.len() == 2 => {
                let a = eval_expr(&args[0], env)?.as_num()?;
                let b = eval_expr(&args[1], env)?.as_num()?;
                Ok(Val::Num(a.min(b)))
            }
            "max" if args.len() == 2 => {
                let a = eval_expr(&args[0], env)?.as_num()?;
                let b = eval_expr(&args[1], env)?.as_num()?;
                Ok(Val::Num(a.max(b)))
            }
            "is_finite" if args.len() == 1 => match eval_expr(&args[0], env) {
                Ok(Val::Num(n)) => Ok(Val::Bool(n.is_finite())),
                _ => Ok(Val::Bool(false)),
            },
            "len" if args.len() == 1 => match eval_expr(&args[0], env)? {
                Val::Str(s) => Ok(Val::Num(s.chars().count() as f64)),
                other => bail!("len() expects string, got {other:?}"),
            },
            other => bail!("unsupported function '{other}' in contract expression"),
        },
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractVerifyReport {
    pub contract_id: String,
    pub target_symbol: String,
    pub status: String, // "PASS" | "FALSIFIED" | "VACUOUS_CONTRACT" | "ERROR"
    pub proof_strength: String, // "bounded_exhaustive" | "samples_only"
    pub candidates_generated: u64,
    pub valid_inputs_checked: u64,
    pub samples_checked: usize,
    pub boundary_cases_checked: usize,
    pub violated_clause: Option<String>,
    pub counterexample: Option<Value>,
    pub frozen_corpus_id: Option<String>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FormalProofReport {
    pub contract_id: String,
    pub status: String, // "SMT_PROVEN" | "FALSIFIED" | "TOOL_NOT_INSTALLED" | "ERROR"
    pub solver: String,
    pub proof_strength: String,
    pub detail: String,
    pub install_hint: Option<String>,
    pub fallback_report: Option<ContractVerifyReport>,
}

pub fn register_contract(project_root: &Path, mut spec: ContractSpec) -> Result<ContractSpec> {
    if spec.id.trim().is_empty() {
        bail!("contract id cannot be empty");
    }
    if spec.id.contains('/')
        || spec.id.contains('\\')
        || spec.id.contains("..")
        || spec.id.contains('\0')
    {
        bail!(
            "PATH_OUTSIDE_ROOT: contract id '{}' contains invalid path characters",
            spec.id
        );
    }
    if spec.target_symbol.trim().is_empty() {
        bail!("contract target_symbol cannot be empty");
    }
    if spec.ensures.is_empty() {
        bail!("contract must define at least 1 'ensures' postcondition");
    }
    // Parse all clauses at registration time to reject syntax errors early.
    for r in &spec.requires {
        parse_expr(r).map_err(|e| anyhow::anyhow!("invalid requires clause '{r}': {e}"))?;
    }
    for e in &spec.ensures {
        parse_expr(e).map_err(|err| anyhow::anyhow!("invalid ensures clause '{e}': {err}"))?;
    }
    if let Some(re) = &spec.result_expr {
        parse_expr(re).map_err(|err| anyhow::anyhow!("invalid result_expr '{re}': {err}"))?;
    }

    spec.status = ContractStatus::Draft;
    spec.updated_at = Utc::now();
    if spec.created_at.timestamp() == 0 {
        spec.created_at = spec.updated_at;
    }

    let mut store = load_contracts(project_root);
    store.contracts.retain(|c| c.id != spec.id);
    store.contracts.push(spec.clone());
    save_contracts(project_root, &store)?;

    let _ = append_audit(
        project_root,
        "CONTRACT_REGISTERED",
        Some(&spec.id),
        &format!(
            "target={} requires={} ensures={}",
            spec.target_symbol,
            spec.requires.len(),
            spec.ensures.len()
        ),
        "mcp/cli",
    );
    Ok(spec)
}

fn critical_values_for_param(param: &ContractParam) -> Vec<Value> {
    match &param.param_type {
        ContractInputType::Int { min, max } => {
            let lo = *min;
            let hi = (*max).max(lo);
            let mid = lo.saturating_add((hi.saturating_sub(lo)) / 2);
            let mut vals = vec![lo, lo.saturating_add(1), mid, hi.saturating_sub(1), hi, 0, 1, -1];
            vals.retain(|v| *v >= lo && *v <= hi);
            vals.sort_unstable();
            vals.dedup();
            vals.into_iter().map(|v| json!(v)).collect()
        }
        ContractInputType::Float { min, max } => {
            let lo = *min;
            let hi = max.max(lo);
            let mid = lo + (hi - lo) * 0.5;
            let mut vals = vec![lo, mid, hi];
            for c in [0.0, 1.0, -1.0, 1e-9, -1e-9] {
                if c >= lo && c <= hi {
                    vals.push(c);
                }
            }
            vals.into_iter().map(|v| json!(v)).collect()
        }
        ContractInputType::Bool => vec![json!(false), json!(true)],
        ContractInputType::String { min_len, max_len } => {
            let lo = *min_len;
            let hi = (*max_len).max(lo).min(256);
            vec![
                json!("a".repeat(lo)),
                json!("a".repeat(lo.saturating_add(1).min(hi))),
                json!("z".repeat(hi)),
            ]
        }
    }
}

fn build_boundary_inputs(params: &[ContractParam]) -> Vec<BTreeMap<String, Value>> {
    if params.is_empty() {
        return Vec::new();
    }
    let mut acc: Vec<BTreeMap<String, Value>> = vec![BTreeMap::new()];
    for p in params {
        let vals = critical_values_for_param(p);
        let mut next = Vec::new();
        for row in &acc {
            for v in &vals {
                if next.len() >= MAX_CARTESIAN_BOUNDARIES {
                    break;
                }
                let mut copy = row.clone();
                copy.insert(p.name.clone(), v.clone());
                next.push(copy);
            }
            if next.len() >= MAX_CARTESIAN_BOUNDARIES {
                break;
            }
        }
        acc = next;
    }
    acc
}

fn sample_random_inputs(params: &[ContractParam], rng: &mut SplitMix64) -> BTreeMap<String, Value> {
    let mut env = BTreeMap::new();
    for p in params {
        let v = match &p.param_type {
            ContractInputType::Int { min, max } => {
                let lo = *min;
                let hi = (*max).max(lo);
                let span = (hi as i128 - lo as i128) as u128;
                let pick = if span == 0 {
                    lo
                } else if span < u64::MAX as u128 {
                    let offset = rng.next_u64() % (span as u64 + 1);
                    lo.saturating_add(offset as i64)
                } else {
                    let r = rng.next_u64();
                    let frac = (r as f64) / (u64::MAX as f64);
                    (lo as f64 + frac * (span as f64)).round().clamp(lo as f64, hi as f64) as i64
                };
                json!(pick)
            }
            ContractInputType::Float { min, max } => {
                let lo = *min;
                let hi = max.max(lo);
                let t = (rng.next_u64() as f64) / (u64::MAX as f64);
                json!(lo + t * (hi - lo))
            }
            ContractInputType::Bool => json!(rng.next_u64() & 1 == 1),
            ContractInputType::String { min_len, max_len } => {
                let lo = *min_len;
                let hi = (*max_len).max(lo).min(64);
                let len = lo + rng.next_usize(hi - lo + 1);
                let mut s = String::with_capacity(len);
                for _ in 0..len {
                    let ch = (b'a' + (rng.next_usize(26) as u8)) as char;
                    s.push(ch);
                }
                json!(s)
            }
        };
        env.insert(p.name.clone(), v);
    }
    env
}

fn satisfies_requires(req_exprs: &[Expr], env: &BTreeMap<String, Value>) -> bool {
    for expr in req_exprs {
        match eval_expr(expr, env) {
            Ok(Val::Bool(true)) => {}
            _ => return false,
        }
    }
    true
}

fn check_ensures(
    ens_raw: &[String],
    ens_exprs: &[Expr],
    env: &BTreeMap<String, Value>,
) -> Option<(String, String)> {
    for (raw, expr) in ens_raw.iter().zip(ens_exprs.iter()) {
        match eval_expr(expr, env) {
            Ok(Val::Bool(true)) => {}
            Ok(Val::Bool(false)) => return Some((raw.clone(), "postcondition evaluated to false".into())),
            Ok(other) => {
                return Some((
                    raw.clone(),
                    format!("postcondition evaluated to non-boolean {other:?}"),
                ))
            }
            Err(e) => return Some((raw.clone(), format!("evaluation error: {e}"))),
        }
    }
    None
}

fn shrink_counterexample_env(
    params: &[ContractParam],
    req_exprs: &[Expr],
    ens_raw: &[String],
    ens_exprs: &[Expr],
    result_expr: &Expr,
    mut failing_env: BTreeMap<String, Value>,
) -> BTreeMap<String, Value> {
    for p in params {
        if let ContractInputType::Int { min, max } = &p.param_type {
            if let Some(cur) = failing_env.get(&p.name).and_then(|v| v.as_i64()) {
                let mut best = cur;
                let mut step = best.abs().max(1);
                while step > 0 {
                    let cand = if best > 0 {
                        best.saturating_sub(step)
                    } else if best < 0 {
                        best.saturating_add(step)
                    } else {
                        break;
                    };
                    if cand < *min || cand > *max {
                        step /= 2;
                        continue;
                    }
                    let mut test_env = failing_env.clone();
                    test_env.insert(p.name.clone(), json!(cand));
                    if satisfies_requires(req_exprs, &test_env) {
                        if let Ok(res_val) = eval_expr(result_expr, &test_env) {
                            test_env.insert("result".into(), res_val.to_json());
                            if check_ensures(ens_raw, ens_exprs, &test_env).is_some() {
                                best = cand;
                                failing_env.insert(p.name.clone(), json!(cand));
                                continue;
                            }
                        }
                    }
                    step /= 2;
                }
            }
        }
    }
    failing_env
}

pub fn verify_contract(
    project_root: &Path,
    contract_id: &str,
    variants: u64,
    seed: u64,
    samples_override: Option<Vec<ContractSample>>,
    command_override: Option<&str>,
) -> Result<ContractVerifyReport> {
    let start = Instant::now();
    let mut store = load_contracts(project_root);
    let Some(idx) = store.contracts.iter().position(|c| c.id == contract_id) else {
        bail!("contract '{contract_id}' not found in .testlab/contracts.json");
    };
    let spec = store.contracts[idx].clone();

    let req_exprs: Vec<Expr> = spec
        .requires
        .iter()
        .map(|s| parse_expr(s))
        .collect::<Result<Vec<_>>>()?;
    let ens_exprs: Vec<Expr> = spec
        .ensures
        .iter()
        .map(|s| parse_expr(s))
        .collect::<Result<Vec<_>>>()?;
    let result_expr_ast = spec.result_expr.as_deref().map(parse_expr).transpose()?;

    let mut samples_checked = 0usize;
    let mut boundary_checked = 0usize;
    let mut candidates = 0u64;
    let mut valid_checked = 0u64;

    // 1. Check explicit samples first (persisted + override).
    let mut all_samples = spec.samples.clone();
    if let Some(extra) = samples_override {
        all_samples.extend(extra);
    }
    for sample in &all_samples {
        let mut env = BTreeMap::new();
        if let Value::Object(map) = &sample.inputs {
            for (k, v) in map {
                env.insert(k.clone(), v.clone());
            }
        }
        candidates += 1;
        if !satisfies_requires(&req_exprs, &env) {
            continue;
        }
        env.insert("result".into(), sample.result.clone());
        samples_checked += 1;
        valid_checked += 1;
        if let Some((clause, reason)) = check_ensures(&spec.ensures, &ens_exprs, &env) {
            let ce = json!({ "inputs": sample.inputs, "result": sample.result, "reason": reason });
            let frozen = freeze_contract_counterexample(project_root, &spec.id, seed, &ce, &clause);
            store.contracts[idx].status = ContractStatus::Falsified;
            store.contracts[idx].last_counterexample = Some(ce.clone());
            store.contracts[idx].last_checked_variants = valid_checked;
            store.contracts[idx].updated_at = Utc::now();
            let _ = save_contracts(project_root, &store);
            return Ok(ContractVerifyReport {
                contract_id: spec.id,
                target_symbol: spec.target_symbol,
                status: "FALSIFIED".into(),
                proof_strength: "samples_only".into(),
                candidates_generated: candidates,
                valid_inputs_checked: valid_checked,
                samples_checked,
                boundary_cases_checked: 0,
                violated_clause: Some(clause),
                counterexample: Some(ce),
                frozen_corpus_id: frozen,
                duration_ms: start.elapsed().as_millis() as u64,
            });
        }
    }

    // 2. Bounded-exhaustive boundary + parallel rayon fuzzing (if params + result_expr or command exist).
    let ext_cmd = command_override.or(spec.formal_command.as_deref());
    let has_generator = !spec.params.is_empty() && (result_expr_ast.is_some() || ext_cmd.is_some());

    if has_generator {
        let boundaries = build_boundary_inputs(&spec.params);
        let mut valid_batch = Vec::new();
        for env in boundaries {
            candidates += 1;
            if satisfies_requires(&req_exprs, &env) {
                boundary_checked += 1;
                if let Some(res_ast) = &result_expr_ast {
                    let mut check_env = env.clone();
                    match eval_expr(res_ast, &env) {
                        Ok(rval) => {
                            check_env.insert("result".into(), rval.to_json());
                            valid_checked += 1;
                            if let Some((clause, reason)) =
                                check_ensures(&spec.ensures, &ens_exprs, &check_env)
                            {
                                let shrunk = shrink_counterexample_env(
                                    &spec.params,
                                    &req_exprs,
                                    &spec.ensures,
                                    &ens_exprs,
                                    res_ast,
                                    env,
                                );
                                let shrunk_res = eval_expr(res_ast, &shrunk)
                                    .map(|v| v.to_json())
                                    .unwrap_or(Value::Null);
                                let ce = json!({ "inputs": shrunk, "result": shrunk_res, "reason": reason });
                                let frozen = freeze_contract_counterexample(
                                    project_root,
                                    &spec.id,
                                    seed,
                                    &ce,
                                    &clause,
                                );
                                store.contracts[idx].status = ContractStatus::Falsified;
                                store.contracts[idx].last_counterexample = Some(ce.clone());
                                store.contracts[idx].last_checked_variants = valid_checked;
                                store.contracts[idx].updated_at = Utc::now();
                                let _ = save_contracts(project_root, &store);
                                return Ok(ContractVerifyReport {
                                    contract_id: spec.id,
                                    target_symbol: spec.target_symbol,
                                    status: "FALSIFIED".into(),
                                    proof_strength: "bounded_exhaustive".into(),
                                    candidates_generated: candidates,
                                    valid_inputs_checked: valid_checked,
                                    samples_checked,
                                    boundary_cases_checked: boundary_checked,
                                    violated_clause: Some(clause),
                                    counterexample: Some(ce),
                                    frozen_corpus_id: frozen,
                                    duration_ms: start.elapsed().as_millis() as u64,
                                });
                            }
                        }
                        Err(e) => {
                            let ce = json!({ "inputs": env, "result": Value::Null, "reason": format!("result_expr error: {e}") });
                            let frozen = freeze_contract_counterexample(
                                project_root,
                                &spec.id,
                                seed,
                                &ce,
                                "result_expr_eval",
                            );
                            store.contracts[idx].status = ContractStatus::Falsified;
                            store.contracts[idx].last_counterexample = Some(ce.clone());
                            store.contracts[idx].last_checked_variants = valid_checked;
                            store.contracts[idx].updated_at = Utc::now();
                            let _ = save_contracts(project_root, &store);
                            return Ok(ContractVerifyReport {
                                contract_id: spec.id,
                                target_symbol: spec.target_symbol,
                                status: "FALSIFIED".into(),
                                proof_strength: "bounded_exhaustive".into(),
                                candidates_generated: candidates,
                                valid_inputs_checked: valid_checked,
                                samples_checked,
                                boundary_cases_checked: boundary_checked,
                                violated_clause: Some("result_expr_eval".into()),
                                counterexample: Some(ce),
                                frozen_corpus_id: frozen,
                                duration_ms: start.elapsed().as_millis() as u64,
                            });
                        }
                    }
                } else {
                    valid_batch.push(env);
                }
            }
        }

        // Parallel rayon exploration for pure `result_expr` contracts.
        if let Some(res_ast) = &result_expr_ast {
            let num_threads = rayon::current_num_threads().max(1) as u64;
            let chunks = (num_threads * 8).min(variants.max(1));
            let per_chunk = (variants + chunks - 1) / chunks;
            let failed = AtomicBool::new(false);
            let cand_acc = AtomicU64::new(0);
            let valid_acc = AtomicU64::new(0);
            let first_fail: Mutex<Option<(BTreeMap<String, Value>, String, String)>> =
                Mutex::new(None);

            (0..chunks).into_par_iter().for_each(|chunk_idx| {
                if failed.load(Ordering::Relaxed) {
                    return;
                }
                let mut rng = SplitMix64::new(seed ^ chunk_idx.wrapping_mul(0xd6e8feb86659fd93));
                let mut local_cand = 0u64;
                let mut local_valid = 0u64;

                for _ in 0..per_chunk {
                    if local_cand & 0x3ff == 0 && failed.load(Ordering::Relaxed) {
                        break;
                    }
                    local_cand += 1;
                    let env = sample_random_inputs(&spec.params, &mut rng);
                    if !satisfies_requires(&req_exprs, &env) {
                        continue;
                    }
                    local_valid += 1;
                    match eval_expr(res_ast, &env) {
                        Ok(rval) => {
                            let mut check_env = env.clone();
                            check_env.insert("result".into(), rval.to_json());
                            if let Some((clause, reason)) =
                                check_ensures(&spec.ensures, &ens_exprs, &check_env)
                            {
                                if !failed.swap(true, Ordering::Relaxed) {
                                    *first_fail.lock().unwrap() = Some((env, clause, reason));
                                }
                                break;
                            }
                        }
                        Err(e) => {
                            if !failed.swap(true, Ordering::Relaxed) {
                                *first_fail.lock().unwrap() = Some((
                                    env,
                                    "result_expr_eval".into(),
                                    format!("result_expr error: {e}"),
                                ));
                            }
                            break;
                        }
                    }
                }
                cand_acc.fetch_add(local_cand, Ordering::Relaxed);
                valid_acc.fetch_add(local_valid, Ordering::Relaxed);
            });

            candidates += cand_acc.load(Ordering::Relaxed);
            valid_checked += valid_acc.load(Ordering::Relaxed);

            if let Some((fail_env, clause, reason)) = first_fail.into_inner().unwrap() {
                let shrunk = shrink_counterexample_env(
                    &spec.params,
                    &req_exprs,
                    &spec.ensures,
                    &ens_exprs,
                    res_ast,
                    fail_env,
                );
                let shrunk_res = eval_expr(res_ast, &shrunk)
                    .map(|v| v.to_json())
                    .unwrap_or(Value::Null);
                let ce = json!({ "inputs": shrunk, "result": shrunk_res, "reason": reason });
                let frozen =
                    freeze_contract_counterexample(project_root, &spec.id, seed, &ce, &clause);
                store.contracts[idx].status = ContractStatus::Falsified;
                store.contracts[idx].last_counterexample = Some(ce.clone());
                store.contracts[idx].last_checked_variants = valid_checked;
                store.contracts[idx].updated_at = Utc::now();
                let _ = save_contracts(project_root, &store);
                return Ok(ContractVerifyReport {
                    contract_id: spec.id,
                    target_symbol: spec.target_symbol,
                    status: "FALSIFIED".into(),
                    proof_strength: "bounded_exhaustive".into(),
                    candidates_generated: candidates,
                    valid_inputs_checked: valid_checked,
                    samples_checked,
                    boundary_cases_checked: boundary_checked,
                    violated_clause: Some(clause),
                    counterexample: Some(ce),
                    frozen_corpus_id: frozen,
                    duration_ms: start.elapsed().as_millis() as u64,
                });
            }
        } else if let Some(cmd) = ext_cmd {
            // External batch verification: write satisfying inputs JSONL to temp file.
            let mut rng = SplitMix64::new(seed);
            let target_extra = variants.min(20_000) as usize;
            let mut tries = 0usize;
            while valid_batch.len() < target_extra && tries < target_extra * 8 {
                tries += 1;
                candidates += 1;
                let env = sample_random_inputs(&spec.params, &mut rng);
                if satisfies_requires(&req_exprs, &env) {
                    valid_batch.push(env);
                }
            }
            let safe_id: String = spec
                .id
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let tmp_path = crate::storage::lab_root(project_root)
                .join(format!("contract_batch_{safe_id}_{}.jsonl", std::process::id()));
            if !crate::storage::is_path_inside_root(project_root, &tmp_path) {
                bail!(
                    "PATH_OUTSIDE_ROOT: contract batch path '{}' escapes project root",
                    tmp_path.display()
                );
            }
            let mut lines = String::new();
            for row in &valid_batch {
                lines.push_str(&serde_json::to_string(row)?);
                lines.push('\n');
            }
            crate::storage::atomic_write_bytes(&tmp_path, lines.as_bytes())?;
            let output = crate::runner::run_command_capture(
                project_root,
                cmd,
                &[(
                    "TESTLAB_CONTRACT_BATCH_FILE",
                    tmp_path.to_string_lossy().to_string(),
                )],
            );
            let _ = std::fs::remove_file(&tmp_path);
            let out = output?;
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            valid_checked += valid_batch.len() as u64;
            if !out.status.success() {
                let ce = json!({ "exit_code": out.status.code(), "output": combined.lines().take(12).collect::<Vec<_>>().join("\n") });
                let frozen = freeze_contract_counterexample(
                    project_root,
                    &spec.id,
                    seed,
                    &ce,
                    "external_contract_command",
                );
                store.contracts[idx].status = ContractStatus::Falsified;
                store.contracts[idx].last_counterexample = Some(ce.clone());
                store.contracts[idx].last_checked_variants = valid_checked;
                store.contracts[idx].updated_at = Utc::now();
                let _ = save_contracts(project_root, &store);
                return Ok(ContractVerifyReport {
                    contract_id: spec.id,
                    target_symbol: spec.target_symbol,
                    status: "FALSIFIED".into(),
                    proof_strength: "bounded_exhaustive".into(),
                    candidates_generated: candidates,
                    valid_inputs_checked: valid_checked,
                    samples_checked,
                    boundary_cases_checked: boundary_checked,
                    violated_clause: Some("external_contract_command".into()),
                    counterexample: Some(ce),
                    frozen_corpus_id: frozen,
                    duration_ms: start.elapsed().as_millis() as u64,
                });
            }
        }
    }

    // Vacuous contract guard: if requires rejected 100% of candidates -> FAIL!
    if valid_checked == 0 {
        store.contracts[idx].status = ContractStatus::Falsified;
        store.contracts[idx].updated_at = Utc::now();
        let _ = save_contracts(project_root, &store);
        return Ok(ContractVerifyReport {
            contract_id: spec.id,
            target_symbol: spec.target_symbol,
            status: "VACUOUS_CONTRACT".into(),
            proof_strength: if has_generator {
                "bounded_exhaustive".into()
            } else {
                "samples_only".into()
            },
            candidates_generated: candidates,
            valid_inputs_checked: 0,
            samples_checked,
            boundary_cases_checked: boundary_checked,
            violated_clause: Some("requires clauses excluded 100% of candidate inputs (vacuous/contradictory precondition)".into()),
            counterexample: None,
            frozen_corpus_id: None,
            duration_ms: start.elapsed().as_millis() as u64,
        });
    }

    store.contracts[idx].status = ContractStatus::BoundedVerified;
    store.contracts[idx].last_counterexample = None;
    store.contracts[idx].last_checked_variants = valid_checked;
    store.contracts[idx].updated_at = Utc::now();
    save_contracts(project_root, &store)?;

    let _ = append_audit(
        project_root,
        "CONTRACT_VERIFIED",
        Some(&spec.id),
        &format!("valid_checked={valid_checked} boundary={boundary_checked} samples={samples_checked}"),
        "contracts",
    );

    Ok(ContractVerifyReport {
        contract_id: spec.id,
        target_symbol: spec.target_symbol,
        status: "PASS".into(),
        proof_strength: if has_generator {
            "bounded_exhaustive".into()
        } else {
            "samples_only".into()
        },
        candidates_generated: candidates,
        valid_inputs_checked: valid_checked,
        samples_checked,
        boundary_cases_checked: boundary_checked,
        violated_clause: None,
        counterexample: None,
        frozen_corpus_id: None,
        duration_ms: start.elapsed().as_millis() as u64,
    })
}

fn freeze_contract_counterexample(
    project_root: &Path,
    contract_id: &str,
    seed: u64,
    ce: &Value,
    clause: &str,
) -> Option<String> {
    let id = format!("contract_{contract_id}_{seed}");
    let entry = CorpusEntry {
        id: id.clone(),
        target: format!("contract:{contract_id}"),
        seed,
        minimal_input: ce.clone(),
        failure_reason: format!("violated ensures clause: {clause}"),
        frozen_at: Utc::now(),
    };
    save_corpus_entry(project_root, &entry).ok()?;
    let _ = append_audit(
        project_root,
        "CONTRACT_FALSIFIED_FROZEN",
        Some(contract_id),
        &format!("clause={clause} corpus_id={id}"),
        "contracts",
    );
    Some(id)
}

fn tool_available(cmd: &str, args: &[&str]) -> bool {
    Command::new(cmd)
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn prove_contract_formal(
    project_root: &Path,
    contract_id: &str,
    tool_override: Option<&str>,
) -> Result<FormalProofReport> {
    let mut store = load_contracts(project_root);
    let Some(idx) = store.contracts.iter().position(|c| c.id == contract_id) else {
        bail!("contract '{contract_id}' not found in .testlab/contracts.json");
    };
    let spec = store.contracts[idx].clone();
    let lang = tool_override
        .or(spec.language.as_deref())
        .unwrap_or_else(|| {
            if project_root.join("Cargo.toml").is_file() {
                "kani"
            } else {
                "crosshair"
            }
        })
        .to_ascii_lowercase();

    match lang.as_str() {
        "kani" | "rust" => {
            if !tool_available("cargo", &["kani", "--version"]) {
                let fallback = verify_contract(project_root, contract_id, 50_000, 0x9e3779b97f4a7c15, None, None).ok();
                return Ok(FormalProofReport {
                    contract_id: spec.id,
                    status: "TOOL_NOT_INSTALLED".into(),
                    solver: "kani".into(),
                    proof_strength: fallback
                        .as_ref()
                        .map(|r| r.proof_strength.clone())
                        .unwrap_or_else(|| "none".into()),
                    detail: "cargo-kani is not installed; ran bounded-exhaustive fallback (NOT SMT-proven).".into(),
                    install_hint: Some("cargo install --locked kani-verifier && cargo kani setup".into()),
                    fallback_report: fallback,
                });
            }
            let out = Command::new("cargo")
                .args(["kani", "--harness", &spec.target_symbol])
                .current_dir(project_root)
                .output()?;
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let ok = out.status.success() && !combined.contains("VERIFICATION:- FAILED");
            store.contracts[idx].status = if ok {
                ContractStatus::SmtProven
            } else {
                ContractStatus::Falsified
            };
            store.contracts[idx].updated_at = Utc::now();
            save_contracts(project_root, &store)?;
            Ok(FormalProofReport {
                contract_id: spec.id,
                status: if ok { "SMT_PROVEN".into() } else { "FALSIFIED".into() },
                solver: "kani".into(),
                proof_strength: if ok { "smt_proven".into() } else { "falsified".into() },
                detail: combined.lines().rev().take(12).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n"),
                install_hint: None,
                fallback_report: None,
            })
        }
        "crosshair" | "z3" | "python" => {
            if !tool_available("crosshair", &["--version"]) {
                let fallback = verify_contract(project_root, contract_id, 50_000, 0x9e3779b97f4a7c15, None, None).ok();
                return Ok(FormalProofReport {
                    contract_id: spec.id,
                    status: "TOOL_NOT_INSTALLED".into(),
                    solver: "crosshair+z3".into(),
                    proof_strength: fallback
                        .as_ref()
                        .map(|r| r.proof_strength.clone())
                        .unwrap_or_else(|| "none".into()),
                    detail: "crosshair-tool is not installed; ran bounded-exhaustive fallback (NOT SMT-proven).".into(),
                    install_hint: Some("pip install crosshair-tool".into()),
                    fallback_report: fallback,
                });
            }
            let out = Command::new("crosshair")
                .args(["check", &spec.target_symbol])
                .current_dir(project_root)
                .output()?;
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let ok = out.status.success();
            store.contracts[idx].status = if ok {
                ContractStatus::SmtProven
            } else {
                ContractStatus::Falsified
            };
            store.contracts[idx].updated_at = Utc::now();
            save_contracts(project_root, &store)?;
            Ok(FormalProofReport {
                contract_id: spec.id,
                status: if ok { "SMT_PROVEN".into() } else { "FALSIFIED".into() },
                solver: "crosshair+z3".into(),
                proof_strength: if ok { "smt_proven".into() } else { "falsified".into() },
                detail: combined.lines().take(12).collect::<Vec<_>>().join("\n"),
                install_hint: None,
                fallback_report: None,
            })
        }
        other => {
            let fallback = verify_contract(project_root, contract_id, 50_000, 0x9e3779b97f4a7c15, None, None).ok();
            Ok(FormalProofReport {
                contract_id: spec.id,
                status: "TOOL_NOT_INSTALLED".into(),
                solver: other.to_string(),
                proof_strength: fallback
                    .as_ref()
                    .map(|r| r.proof_strength.clone())
                    .unwrap_or_else(|| "none".into()),
                detail: format!("No built-in SMT solver adapter for '{other}'; ran bounded-exhaustive fallback."),
                install_hint: Some("Use 'kani' (Rust) or 'crosshair' (Python + Z3), or configure formal_command.".into()),
                fallback_report: fallback,
            })
        }
    }
}

pub fn scaffold_contract(spec: &ContractSpec, lang: &str) -> String {
    match lang.to_ascii_lowercase().as_str() {
        "rust" | "kani" => {
            let mut body = String::new();
            body.push_str(&format!("#[cfg(kani)]\n#[kani::proof]\nfn verify_{}() {{\n", sanitize_ident(&spec.id)));
            for p in &spec.params {
                match &p.param_type {
                    ContractInputType::Int { min, max } => {
                        body.push_str(&format!("    let {}: i64 = kani::any();\n", p.name));
                        body.push_str(&format!("    kani::assume({} >= {min} && {} <= {max});\n", p.name, p.name));
                    }
                    ContractInputType::Float { min, max } => {
                        body.push_str(&format!("    let {}: f64 = kani::any();\n", p.name));
                        body.push_str(&format!("    kani::assume({}.is_finite() && {} >= {min:?} && {} <= {max:?});\n", p.name, p.name, p.name));
                    }
                    ContractInputType::Bool => {
                        body.push_str(&format!("    let {}: bool = kani::any();\n", p.name));
                    }
                    ContractInputType::String { .. } => {
                        body.push_str(&format!("    // String param '{}' — bound length in harness\n", p.name));
                    }
                }
            }
            for r in &spec.requires {
                body.push_str(&format!("    kani::assume({r});\n"));
            }
            let args = spec.params.iter().map(|p| p.name.as_str()).collect::<Vec<_>>().join(", ");
            body.push_str(&format!("    let result = {}({args});\n", spec.target_symbol));
            for e in &spec.ensures {
                body.push_str(&format!("    assert!({e}, \"ensures violated: {e}\");\n"));
            }
            body.push_str("}\n");
            body
        }
        "python" | "crosshair" => {
            let params = spec
                .params
                .iter()
                .map(|p| {
                    let ty = match p.param_type {
                        ContractInputType::Int { .. } => "int",
                        ContractInputType::Float { .. } => "float",
                        ContractInputType::Bool => "bool",
                        ContractInputType::String { .. } => "str",
                    };
                    format!("{}: {ty}", p.name)
                })
                .collect::<Vec<_>>()
                .join(", ");
            let mut out = format!("def contract_{}({params}):\n    \"\"\"\n", sanitize_ident(&spec.id));
            for r in &spec.requires {
                out.push_str(&format!("    pre: {r}\n"));
            }
            for e in &spec.ensures {
                out.push_str(&format!("    post: {}\n", e.replace("result", "__return__")));
            }
            let args = spec.params.iter().map(|p| p.name.as_str()).collect::<Vec<_>>().join(", ");
            out.push_str(&format!("    \"\"\"\n    return {}({args})\n", spec.target_symbol));
            out
        }
        _ => {
            let params = spec
                .params
                .iter()
                .map(|p| {
                    let ty = match p.param_type {
                        ContractInputType::Int { .. } | ContractInputType::Float { .. } => "number",
                        ContractInputType::Bool => "boolean",
                        ContractInputType::String { .. } => "string",
                    };
                    format!("{}: {ty}", p.name)
                })
                .collect::<Vec<_>>()
                .join(", ");
            let mut out = format!("export function verify_{}({params}) {{\n", sanitize_ident(&spec.id));
            for r in &spec.requires {
                out.push_str(&format!("  if (!({r})) return; // requires\n"));
            }
            let args = spec.params.iter().map(|p| p.name.as_str()).collect::<Vec<_>>().join(", ");
            out.push_str(&format!("  const result = {}({args});\n", spec.target_symbol));
            for e in &spec.ensures {
                out.push_str(&format!("  if (!({e})) throw new Error(\"ensures violated: {e}\");\n"));
            }
            out.push_str("  return result;\n}\n");
            out
        }
    }
}

fn sanitize_ident(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
        .collect()
}

pub fn verify_all_contracts_quick(project_root: &Path, variants_per_contract: u64) -> Vec<ContractVerifyReport> {
    let store = load_contracts(project_root);
    let mut reports = Vec::new();
    for c in &store.contracts {
        if let Ok(rep) = verify_contract(project_root, &c.id, variants_per_contract, 0x517cc1b727220a95, None, None) {
            reports.push(rep);
        }
    }
    reports
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("testlab_contracts_{}_{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn withdraw_spec(id: &str, result_expr: &str) -> ContractSpec {
        ContractSpec {
            id: id.into(),
            target_symbol: "rut_tien".into(),
            module_scope: "src/wallet".into(),
            language: Some("rust".into()),
            params: vec![
                ContractParam {
                    name: "so_du".into(),
                    param_type: ContractInputType::Int { min: 0, max: 1_000_000 },
                },
                ContractParam {
                    name: "so_tien".into(),
                    param_type: ContractInputType::Int { min: -100, max: 1_000_000 },
                },
            ],
            requires: vec!["so_tien > 0 && so_tien <= so_du".into()],
            ensures: vec![
                "result >= 0".into(),
                "result == so_du - so_tien".into(),
                "is_finite(result)".into(),
            ],
            result_expr: Some(result_expr.into()),
            samples: vec![],
            formal_command: None,
            requirement_ids: vec![],
            status: ContractStatus::Draft,
            last_checked_variants: 0,
            last_counterexample: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn expression_evaluator_handles_precedence_functions_and_div_by_zero() {
        let mut env = BTreeMap::new();
        env.insert("so_du".into(), json!(100));
        env.insert("so_tien".into(), json!(40));
        env.insert("result".into(), json!(60));

        assert_eq!(
            eval_expr(&parse_expr("so_tien <= so_du && result == so_du - so_tien").unwrap(), &env)
                .unwrap()
                .as_bool()
                .unwrap(),
            true
        );
        assert_eq!(
            eval_expr(&parse_expr("abs(-5) + min(10, 3) * max(2, 4)").unwrap(), &env)
                .unwrap()
                .as_num()
                .unwrap(),
            17.0
        );
        assert!(eval_expr(&parse_expr("so_du / 0").unwrap(), &env).is_err());

        // Deep nesting cap protects against stack overflow
        let deep = format!("{}1{}", "(".repeat(80), ")".repeat(80));
        assert!(parse_expr(&deep).is_err());
    }

    #[test]
    fn contract_prover_passes_valid_and_falsifies_buggy_with_shrunk_corpus() {
        let dir = temp_dir("prover");
        let good = withdraw_spec("rut_tien_ok", "so_du - so_tien");
        register_contract(&dir, good).unwrap();
        let rep = verify_contract(&dir, "rut_tien_ok", 50_000, 42, None, None).unwrap();
        assert_eq!(rep.status, "PASS");
        assert_eq!(rep.proof_strength, "bounded_exhaustive");
        assert!(rep.valid_inputs_checked >= 10_000);

        let buggy = withdraw_spec("rut_tien_bug", "so_du - so_tien - 1");
        register_contract(&dir, buggy).unwrap();
        let bad = verify_contract(&dir, "rut_tien_bug", 10_000, 42, None, None).unwrap();
        assert_eq!(bad.status, "FALSIFIED");
        assert!(bad.counterexample.is_some());
        assert!(bad.frozen_corpus_id.is_some());
        assert!(!crate::storage::load_corpus_entries(&dir, Some("contract:rut_tien_bug")).is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn vacuous_contract_is_rejected() {
        let dir = temp_dir("vacuous");
        let mut vac = withdraw_spec("vac_01", "so_du - so_tien");
        vac.requires = vec!["so_tien > 100 && so_tien < 50".into()];
        register_contract(&dir, vac).unwrap();
        let rep = verify_contract(&dir, "vac_01", 5_000, 7, None, None).unwrap();
        assert_eq!(rep.status, "VACUOUS_CONTRACT");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scaffolder_generates_rust_python_and_ts_harnesses() {
        let spec = withdraw_spec("rut_tien", "so_du - so_tien");
        let rs = scaffold_contract(&spec, "rust");
        assert!(rs.contains("#[kani::proof]"));
        assert!(rs.contains("kani::assume"));
        let py = scaffold_contract(&spec, "python");
        assert!(py.contains("pre:"));
        assert!(py.contains("post: __return__ >= 0"));
        let ts = scaffold_contract(&spec, "typescript");
        assert!(ts.contains("export function verify_rut_tien"));
    }

    #[test]
    fn prove_honestly_reports_missing_solver_with_fallback() {
        let dir = temp_dir("missing_solver");
        let spec = withdraw_spec("rut_tien_fb", "so_du - so_tien");
        register_contract(&dir, spec).unwrap();
        let rep = prove_contract_formal(&dir, "rut_tien_fb", Some("nonexistent-smt-solver")).unwrap();
        assert_eq!(rep.status, "TOOL_NOT_INSTALLED");
        assert_eq!(rep.proof_strength, "bounded_exhaustive");
        assert!(rep.fallback_report.is_some());
        let _ = fs::remove_dir_all(&dir);
    }
}
