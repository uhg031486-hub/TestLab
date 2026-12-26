use crate::storage::{append_audit, open_corpus_writer};
use crate::stress::SplitMix64;
use crate::variants::NAUGHTY_STRINGS;
use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenApiParam {
    pub name: String,
    pub location: String,
    pub required: bool,
    pub schema_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenApiEndpoint {
    pub method: String,
    pub path: String,
    pub parameters: Vec<OpenApiParam>,
    pub has_body: bool,
    pub body_required_keys: Vec<String>,
    pub body_properties: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenApiCase {
    pub id: String,
    pub method: String,
    pub path: String,
    pub kind: String,
    pub query: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenApiInspectResult {
    pub spec: String,
    pub endpoint_count: usize,
    pub endpoints: Vec<OpenApiEndpoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenApiGenResult {
    pub status: String,
    pub file: String,
    pub endpoint_count: usize,
    pub generated_count: usize,
    pub seed: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenApiFailure {
    pub id: String,
    pub method: String,
    pub url: String,
    pub kind: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenApiFuzzResult {
    pub status: String,
    pub base_url: String,
    pub requests_sent: usize,
    pub passed: usize,
    pub unexpected_5xx: usize,
    pub invalid_json_body: usize,
    pub rate_limited_429: usize,
    pub timeouts_or_conn_errors: usize,
    pub failures: Vec<OpenApiFailure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repro_file: Option<String>,
}

fn safe_slug(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .collect()
}

fn url_encode_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn parse_openapi_json(raw: &str) -> Result<Vec<OpenApiEndpoint>> {
    let doc: Value = serde_json::from_str(raw).context("invalid OpenAPI JSON")?;
    let Some(paths) = doc.get("paths").and_then(|v| v.as_object()) else {
        bail!("OpenAPI JSON missing 'paths' object");
    };
    let mut out = Vec::new();
    for (route, ops_val) in paths {
        let Some(ops) = ops_val.as_object() else { continue };
        for (method, op) in ops {
            let m_low = method.to_lowercase();
            if !matches!(m_low.as_str(), "get" | "post" | "put" | "patch" | "delete") {
                continue;
            }
            let mut parameters = Vec::new();
            if let Some(arr) = op.get("parameters").and_then(|v| v.as_array()) {
                for p in arr {
                    let Some(name) = p.get("name").and_then(|v| v.as_str()) else { continue };
                    let loc = p.get("in").and_then(|v| v.as_str()).unwrap_or("query").to_string();
                    let req = p.get("required").and_then(|v| v.as_bool()).unwrap_or(false);
                    let stype = p
                        .get("schema")
                        .and_then(|s| s.get("type"))
                        .and_then(|v| v.as_str())
                        .or_else(|| p.get("type").and_then(|v| v.as_str()))
                        .unwrap_or("string")
                        .to_string();
                    parameters.push(OpenApiParam {
                        name: name.to_string(),
                        location: loc,
                        required: req,
                        schema_type: stype,
                    });
                }
            }
            let mut has_body = false;
            let mut body_required_keys = Vec::new();
            let mut body_properties = BTreeMap::new();
            if let Some(schema) = op
                .get("requestBody")
                .and_then(|rb| rb.get("content"))
                .and_then(|c| c.get("application/json"))
                .and_then(|j| j.get("schema"))
            {
                has_body = true;
                if let Some(req_arr) = schema.get("required").and_then(|v| v.as_array()) {
                    for rk in req_arr.iter().filter_map(|v| v.as_str()) {
                        body_required_keys.push(rk.to_string());
                    }
                }
                if let Some(props) = schema.get("properties").and_then(|v| v.as_object()) {
                    for (pk, pv) in props {
                        let pt = pv
                            .get("type")
                            .and_then(|v| v.as_str())
                            .unwrap_or("string")
                            .to_string();
                        body_properties.insert(pk.clone(), pt);
                    }
                }
            }
            out.push(OpenApiEndpoint {
                method: m_low.to_uppercase(),
                path: route.clone(),
                parameters,
                has_body,
                body_required_keys,
                body_properties,
            });
        }
    }
    Ok(out)
}

/// Minimal pure-Rust YAML subset parser for common OpenAPI specs (`paths:` / methods / `parameters:`).
fn parse_openapi_yaml(raw: &str) -> Result<Vec<OpenApiEndpoint>> {
    let mut endpoints = Vec::new();
    let mut in_paths = false;
    let mut paths_indent = 0usize;
    let mut cur_path: Option<String> = None;
    let mut path_indent = 0usize;
    let mut cur_ep: Option<OpenApiEndpoint> = None;
    let mut method_indent = 0usize;
    let mut in_params = false;
    let mut cur_param: Option<OpenApiParam> = None;

    let flush_param = |ep: &mut Option<OpenApiEndpoint>, param: &mut Option<OpenApiParam>| {
        if let (Some(e), Some(p)) = (ep.as_mut(), param.take()) {
            e.parameters.push(p);
        }
    };
    let flush_ep = |eps: &mut Vec<OpenApiEndpoint>,
                    ep: &mut Option<OpenApiEndpoint>,
                    param: &mut Option<OpenApiParam>| {
        flush_param(ep, param);
        if let Some(e) = ep.take() {
            eps.push(e);
        }
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.chars().take_while(|c| *c == ' ').count();

        if !in_paths {
            if trimmed == "paths:" {
                in_paths = true;
                paths_indent = indent;
            }
            continue;
        }
        if indent <= paths_indent && !trimmed.starts_with('-') {
            flush_ep(&mut endpoints, &mut cur_ep, &mut cur_param);
            break;
        }

        if trimmed.starts_with('/') && trimmed.ends_with(':') {
            flush_ep(&mut endpoints, &mut cur_ep, &mut cur_param);
            cur_path = Some(trimmed.trim_end_matches(':').trim().trim_matches(|c| c == '"' || c == '\'').to_string());
            path_indent = indent;
            in_params = false;
            continue;
        }

        if let Some(route) = &cur_path {
            if indent > path_indent && trimmed.ends_with(':') {
                let key = trimmed.trim_end_matches(':').trim().to_lowercase();
                if matches!(key.as_str(), "get" | "post" | "put" | "patch" | "delete") {
                    flush_ep(&mut endpoints, &mut cur_ep, &mut cur_param);
                    method_indent = indent;
                    in_params = false;
                    cur_ep = Some(OpenApiEndpoint {
                        method: key.to_uppercase(),
                        path: route.clone(),
                        parameters: vec![],
                        has_body: false,
                        body_required_keys: vec![],
                        body_properties: BTreeMap::new(),
                    });
                    continue;
                }
            }
        }

        if cur_ep.is_some() && indent > method_indent {
            if trimmed == "parameters:" {
                in_params = true;
                continue;
            }
            if trimmed == "requestBody:" {
                in_params = false;
                if let Some(e) = cur_ep.as_mut() {
                    e.has_body = true;
                }
                continue;
            }
            if in_params {
                if let Some(after_dash) = trimmed.strip_prefix("- ") {
                    flush_param(&mut cur_ep, &mut cur_param);
                    let mut p = OpenApiParam {
                        name: String::new(),
                        location: "query".into(),
                        required: false,
                        schema_type: "string".into(),
                    };
                    if let Some(v) = after_dash.strip_prefix("name:") {
                        p.name = v.trim().trim_matches(|c| c == '"' || c == '\'').to_string();
                    }
                    cur_param = Some(p);
                } else if let Some(p) = cur_param.as_mut() {
                    if let Some((k, v)) = trimmed.split_once(':') {
                        let clean_v = v.trim().trim_matches(|c| c == '"' || c == '\'');
                        match k.trim() {
                            "name" => p.name = clean_v.to_string(),
                            "in" => p.location = clean_v.to_string(),
                            "required" => p.required = clean_v == "true",
                            "type" => p.schema_type = clean_v.to_string(),
                            _ => {}
                        }
                    }
                }
            }
        }
    }
    flush_ep(&mut endpoints, &mut cur_ep, &mut cur_param);
    if endpoints.is_empty() {
        bail!("OpenAPI YAML yielded 0 endpoints");
    }
    Ok(endpoints)
}

pub fn load_openapi_endpoints(project_root: &Path, spec_rel: &str) -> Result<Vec<OpenApiEndpoint>> {
    let abs = project_root.join(spec_rel);
    let raw = fs::read_to_string(&abs)
        .with_context(|| format!("failed to read OpenAPI spec {}", abs.display()))?;
    let trimmed = raw.trim_start();
    if spec_rel.ends_with(".json") || trimmed.starts_with('{') {
        parse_openapi_json(&raw)
    } else {
        parse_openapi_yaml(&raw)
    }
}

pub fn inspect_openapi(project_root: &Path, spec_rel: &str) -> Result<OpenApiInspectResult> {
    let endpoints = load_openapi_endpoints(project_root, spec_rel)?;
    Ok(OpenApiInspectResult {
        spec: spec_rel.to_string(),
        endpoint_count: endpoints.len(),
        endpoints,
    })
}

fn valid_sample_for_type(t: &str) -> Value {
    match t {
        "integer" | "int" => json!(10),
        "number" => json!(1.5),
        "boolean" => json!(true),
        "array" => json!([]),
        "object" => json!({}),
        _ => json!("sample"),
    }
}

fn build_cases(endpoints: &[OpenApiEndpoint], max_cases: usize, seed: u64) -> Vec<OpenApiCase> {
    let mut rng = SplitMix64::new(seed);
    let cap = max_cases.clamp(1, 500);
    let mut out = Vec::new();
    let mut idx = 0usize;

    'outer: for ep in endpoints {
        // 1. Happy case
        let mut q_happy = BTreeMap::new();
        for p in &ep.parameters {
            if p.location == "query" {
                let v = match p.schema_type.as_str() {
                    "integer" => "10",
                    "number" => "1.5",
                    "boolean" => "true",
                    _ => "ok",
                };
                q_happy.insert(p.name.clone(), v.to_string());
            }
        }
        let body_happy = if ep.has_body {
            let mut m = serde_json::Map::new();
            for (k, t) in &ep.body_properties {
                m.insert(k.clone(), valid_sample_for_type(t));
            }
            for rk in &ep.body_required_keys {
                m.entry(rk.clone()).or_insert_with(|| json!("ok"));
            }
            Some(Value::Object(m))
        } else {
            None
        };
        out.push(OpenApiCase {
            id: format!("oa_{idx:03}_happy"),
            method: ep.method.clone(),
            path: ep.path.clone(),
            kind: "happy".into(),
            query: q_happy.clone(),
            body: body_happy.clone(),
        });
        idx += 1;
        if out.len() >= cap { break 'outer; }

        // 2. Missing required params / body
        if ep.parameters.iter().any(|p| p.required && p.location == "query") || !ep.body_required_keys.is_empty() {
            out.push(OpenApiCase {
                id: format!("oa_{idx:03}_missing"),
                method: ep.method.clone(),
                path: ep.path.clone(),
                kind: "missing_required".into(),
                query: BTreeMap::new(),
                body: if ep.has_body { Some(json!({})) } else { None },
            });
            idx += 1;
            if out.len() >= cap { break 'outer; }
        }

        // 3. Negative / wrong-type boundary
        let mut q_bad = q_happy.clone();
        for p in &ep.parameters {
            if p.location == "query" {
                let bad = if p.schema_type == "integer" { "abc" } else { "-1" };
                q_bad.insert(p.name.clone(), bad.to_string());
            }
        }
        let body_bad = if ep.has_body {
            let mut m = serde_json::Map::new();
            for (k, t) in &ep.body_properties {
                let v = if t == "integer" || t == "number" { json!(-1) } else { json!("") };
                m.insert(k.clone(), v);
            }
            Some(Value::Object(m))
        } else {
            None
        };
        out.push(OpenApiCase {
            id: format!("oa_{idx:03}_neg"),
            method: ep.method.clone(),
            path: ep.path.clone(),
            kind: "boundary_negative".into(),
            query: q_bad,
            body: body_bad,
        });
        idx += 1;
        if out.len() >= cap { break 'outer; }

        // 4. Industrial Naughty String injection
        let naughty = NAUGHTY_STRINGS[rng.next_u64() as usize % NAUGHTY_STRINGS.len()].1;
        let mut q_naughty = q_happy;
        if let Some(p) = ep.parameters.iter().find(|p| p.location == "query") {
            q_naughty.insert(p.name.clone(), naughty.to_string());
        }
        let body_naughty = if ep.has_body {
            let mut m = serde_json::Map::new();
            for k in ep.body_properties.keys() {
                m.insert(k.clone(), json!(naughty));
            }
            if m.is_empty() {
                m.insert("payload".into(), json!(naughty));
            }
            Some(Value::Object(m))
        } else {
            None
        };
        out.push(OpenApiCase {
            id: format!("oa_{idx:03}_naughty"),
            method: ep.method.clone(),
            path: ep.path.clone(),
            kind: "naughty_string".into(),
            query: q_naughty,
            body: body_naughty,
        });
        idx += 1;
        if out.len() >= cap { break 'outer; }
    }
    out
}

pub fn generate_openapi_corpus(
    project_root: &Path,
    spec_rel: &str,
    name: &str,
    max_cases: usize,
    seed: u64,
) -> Result<OpenApiGenResult> {
    let endpoints = load_openapi_endpoints(project_root, spec_rel)?;
    let cases = build_cases(&endpoints, max_cases, seed);
    let rel = format!(".testlab/corpus/openapi_{}.jsonl", safe_slug(name));
    let mut writer = open_corpus_writer(&project_root.join(&rel))?;
    for c in &cases {
        writeln!(writer, "{}", serde_json::to_string(c)?)?;
    }
    writer.flush()?;
    Ok(OpenApiGenResult {
        status: "GENERATED".into(),
        file: rel,
        endpoint_count: endpoints.len(),
        generated_count: cases.len(),
        seed,
    })
}

pub fn fuzz_openapi_live(
    project_root: &Path,
    spec_rel: &str,
    base_url: &str,
    max_cases: usize,
    timeout_ms: u64,
    seed: u64,
) -> Result<OpenApiFuzzResult> {
    let clean_base = base_url.trim().trim_end_matches('/');
    if !clean_base.starts_with("http://") && !clean_base.starts_with("https://") {
        bail!("base_url must start with http:// or https://");
    }
    let endpoints = load_openapi_endpoints(project_root, spec_rel)?;
    let cases = build_cases(&endpoints, max_cases, seed);
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_millis(timeout_ms.clamp(200, 30_000)))
        .build();

    let mut passed = 0usize;
    let mut unexpected_5xx = 0usize;
    let mut invalid_json_body = 0usize;
    let mut rate_limited_429 = 0usize;
    let mut timeouts_or_conn_errors = 0usize;
    let mut failures = Vec::new();
    let mut repro_rows = Vec::new();

    for c in &cases {
        let mut url = format!("{clean_base}{}", c.path);
        if !c.query.is_empty() {
            let qs: Vec<String> = c
                .query
                .iter()
                .map(|(k, v)| format!("{}={}", url_encode_value(k), url_encode_value(v)))
                .collect();
            url.push('?');
            url.push_str(&qs.join("&"));
        }

        let req = agent.request(&c.method, &url);
        let resp_res = if let Some(b) = &c.body {
            req.set("Content-Type", "application/json").send_json(b.clone())
        } else {
            req.call()
        };

        let check_response = |status: u16, ct: &str, body_str: &str| -> Option<(&'static str, String)> {
            if status >= 500 {
                return Some(("5XX", format!("server returned HTTP {status}")));
            }
            if ct.to_lowercase().contains("application/json") && !body_str.trim().is_empty() {
                if serde_json::from_str::<Value>(body_str).is_err() {
                    return Some(("BAD_JSON", format!("HTTP {status} promised JSON but body is invalid")));
                }
            }
            None
        };

        match resp_res {
            Ok(resp) => {
                let st = resp.status();
                let ct = resp.content_type().to_string();
                let body_str = resp.into_string().unwrap_or_default();
                if st == 429 {
                    rate_limited_429 += 1;
                }
                if let Some((tag, reason)) = check_response(st, &ct, &body_str) {
                    if tag == "5XX" { unexpected_5xx += 1; } else { invalid_json_body += 1; }
                    repro_rows.push(json!({ "case": c, "url": url, "status": st, "reason": reason, "at": Utc::now().to_rfc3339() }));
                    if failures.len() < 15 {
                        failures.push(OpenApiFailure { id: c.id.clone(), method: c.method.clone(), url, kind: c.kind.clone(), reason, http_status: Some(st) });
                    }
                } else {
                    passed += 1;
                }
            }
            Err(ureq::Error::Status(st, resp)) => {
                let ct = resp.content_type().to_string();
                let body_str = resp.into_string().unwrap_or_default();
                if st == 429 {
                    rate_limited_429 += 1;
                }
                if let Some((tag, reason)) = check_response(st, &ct, &body_str) {
                    if tag == "5XX" { unexpected_5xx += 1; } else { invalid_json_body += 1; }
                    repro_rows.push(json!({ "case": c, "url": url, "status": st, "reason": reason, "at": Utc::now().to_rfc3339() }));
                    if failures.len() < 15 {
                        failures.push(OpenApiFailure { id: c.id.clone(), method: c.method.clone(), url, kind: c.kind.clone(), reason, http_status: Some(st) });
                    }
                } else {
                    passed += 1;
                }
            }
            Err(ureq::Error::Transport(t)) => {
                timeouts_or_conn_errors += 1;
                let reason = format!("transport error: {t}");
                repro_rows.push(json!({ "case": c, "url": url, "reason": reason, "at": Utc::now().to_rfc3339() }));
                if failures.len() < 15 {
                    failures.push(OpenApiFailure { id: c.id.clone(), method: c.method.clone(), url, kind: c.kind.clone(), reason, http_status: None });
                }
            }
        }
    }

    let repro_file = if !repro_rows.is_empty() {
        let rel = ".testlab/corpus/openapi_failures.jsonl".to_string();
        let mut w = open_corpus_writer(&project_root.join(&rel))?;
        for r in &repro_rows {
            writeln!(w, "{r}")?;
        }
        w.flush()?;
        Some(rel)
    } else {
        None
    };

    let status = if unexpected_5xx == 0 && invalid_json_body == 0 && timeouts_or_conn_errors == 0 {
        "PASS"
    } else {
        "FAIL"
    }
    .to_string();
    let _ = append_audit(
        project_root,
        if status == "PASS" { "OPENAPI_FUZZ_PASS" } else { "OPENAPI_FUZZ_FAIL" },
        None,
        &format!("sent={} 5xx={unexpected_5xx} bad_json={invalid_json_body} err={timeouts_or_conn_errors}", cases.len()),
        "openapi-fuzzer",
    );

    Ok(OpenApiFuzzResult {
        status,
        base_url: clean_base.to_string(),
        requests_sent: cases.len(),
        passed,
        unexpected_5xx,
        invalid_json_body,
        rate_limited_429,
        timeouts_or_conn_errors,
        failures,
        repro_file,
    })
}
