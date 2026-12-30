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
    #[serde(default)]
    pub requires_auth: bool,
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
    #[serde(default)]
    pub requires_auth: bool,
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
    #[serde(default)]
    pub security_findings: usize,
    #[serde(default)]
    pub security_warnings: Vec<String>,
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

fn resolve_json_ref<'a>(doc: &'a Value, val: &'a Value) -> &'a Value {
    let mut cur = val;
    for _ in 0..4 {
        let Some(ptr) = cur.get("$ref").and_then(|v| v.as_str()) else {
            break;
        };
        if let Some(rest) = ptr.strip_prefix("#/") {
            if let Some(target) = doc.pointer(&format!("/{rest}")) {
                cur = target;
                continue;
            }
        }
        break;
    }
    cur
}

fn parse_openapi_json(raw: &str) -> Result<Vec<OpenApiEndpoint>> {
    let doc: Value = serde_json::from_str(raw).context("invalid OpenAPI JSON")?;
    let Some(paths) = doc.get("paths").and_then(|v| v.as_object()) else {
        bail!("OpenAPI JSON missing 'paths' object");
    };
    let root_has_security = doc
        .get("security")
        .and_then(|v| v.as_array())
        .map(|a| !a.is_empty())
        .unwrap_or(false);
    let mut out = Vec::new();
    for (route, ops_val) in paths {
        let Some(ops) = ops_val.as_object() else { continue };
        for (method, op) in ops {
            let m_low = method.to_lowercase();
            if !matches!(m_low.as_str(), "get" | "post" | "put" | "patch" | "delete") {
                continue;
            }
            let requires_auth = match op.get("security").and_then(|v| v.as_array()) {
                Some(arr) => !arr.is_empty(),
                None => root_has_security,
            };
            let mut parameters = Vec::new();
            if let Some(arr) = op.get("parameters").and_then(|v| v.as_array()) {
                for raw_p in arr {
                    let p = resolve_json_ref(&doc, raw_p);
                    let Some(name) = p.get("name").and_then(|v| v.as_str()) else { continue };
                    let loc = p.get("in").and_then(|v| v.as_str()).unwrap_or("query").to_string();
                    let req = p.get("required").and_then(|v| v.as_bool()).unwrap_or(false);
                    let stype = p
                        .get("schema")
                        .map(|s| resolve_json_ref(&doc, s))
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
                .map(|rb| resolve_json_ref(&doc, rb))
                .and_then(|rb| rb.get("content"))
                .and_then(|c| c.get("application/json"))
                .and_then(|j| j.get("schema"))
                .map(|s| resolve_json_ref(&doc, s))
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
                requires_auth,
            });
        }
    }
    Ok(out)
}

/// Minimal pure-Rust YAML subset parser for common OpenAPI specs (`components:`, `paths:`, `$ref`, `parameters:`, `security:`, `requestBody:`).
fn parse_openapi_yaml(raw: &str) -> Result<Vec<OpenApiEndpoint>> {
    // Pre-pass: extract local `#/components/parameters/<Name>` and `#/components/schemas/<Name>`.
    let mut comp_params: BTreeMap<String, OpenApiParam> = BTreeMap::new();
    let mut comp_schemas: BTreeMap<String, (Vec<String>, BTreeMap<String, String>)> = BTreeMap::new();
    {
        let mut in_comp = false;
        let mut comp_indent = 0usize;
        let mut section: &str = "";
        let mut sec_indent = 0usize;
        let mut cur_name: Option<String> = None;
        let mut item_indent = 0usize;
        let mut in_req = false;
        let mut in_props = false;
        let mut props_indent = 0usize;
        let mut cur_prop: Option<String> = None;
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let indent = line.chars().take_while(|c| *c == ' ').count();
            if !in_comp {
                if trimmed == "components:" {
                    in_comp = true;
                    comp_indent = indent;
                }
                continue;
            }
            if indent <= comp_indent {
                break;
            }
            if indent == comp_indent + 2 && trimmed.ends_with(':') {
                section = match trimmed {
                    "parameters:" => "parameters",
                    "schemas:" => "schemas",
                    _ => "",
                };
                sec_indent = indent;
                cur_name = None;
                in_req = false;
                in_props = false;
                cur_prop = None;
                continue;
            }
            if section.is_empty() {
                continue;
            }
            if indent == sec_indent + 2 && trimmed.ends_with(':') {
                let nm = trimmed.trim_end_matches(':').trim().trim_matches(|c| c == '"' || c == '\'').to_string();
                item_indent = indent;
                in_req = false;
                in_props = false;
                cur_prop = None;
                if section == "parameters" {
                    comp_params.insert(
                        nm.clone(),
                        OpenApiParam {
                            name: nm.clone(),
                            location: "query".into(),
                            required: false,
                            schema_type: "string".into(),
                        },
                    );
                } else {
                    comp_schemas.insert(nm.clone(), (vec![], BTreeMap::new()));
                }
                cur_name = Some(nm);
                continue;
            }
            if indent <= item_indent {
                continue;
            }
            let Some(ref nm) = cur_name else { continue };
            if section == "parameters" {
                if let Some(p) = comp_params.get_mut(nm) {
                    if let Some((k, v)) = trimmed.split_once(':') {
                        let cv = v.trim().trim_matches(|c| c == '"' || c == '\'');
                        match k.trim() {
                            "name" => p.name = cv.to_string(),
                            "in" => p.location = cv.to_string(),
                            "required" => p.required = cv == "true",
                            "type" => p.schema_type = cv.to_string(),
                            _ => {}
                        }
                    }
                }
            } else if section == "schemas" {
                if let Some((reqs, props)) = comp_schemas.get_mut(nm) {
                    if let Some(rr) = trimmed.strip_prefix("required:") {
                        in_props = false;
                        cur_prop = None;
                        let r = rr.trim();
                        if r.starts_with('[') && r.ends_with(']') {
                            for item in r[1..r.len() - 1].split(',') {
                                let clean = item.trim().trim_matches(|c| c == '"' || c == '\'');
                                if !clean.is_empty() {
                                    reqs.push(clean.to_string());
                                }
                            }
                            in_req = false;
                        } else {
                            in_req = true;
                        }
                        continue;
                    }
                    if trimmed == "properties:" {
                        in_req = false;
                        in_props = true;
                        props_indent = indent;
                        cur_prop = None;
                        continue;
                    }
                    if in_req {
                        if let Some(item) = trimmed.strip_prefix("- ") {
                            let clean = item.trim().trim_matches(|c| c == '"' || c == '\'');
                            if !clean.is_empty() {
                                reqs.push(clean.to_string());
                            }
                            continue;
                        } else {
                            in_req = false;
                        }
                    }
                    if in_props {
                        if indent <= props_indent {
                            in_props = false;
                            cur_prop = None;
                        } else if indent == props_indent + 2 && trimmed.ends_with(':') {
                            let pn = trimmed.trim_end_matches(':').trim().trim_matches(|c| c == '"' || c == '\'').to_string();
                            props.entry(pn.clone()).or_insert_with(|| "string".to_string());
                            cur_prop = Some(pn);
                        } else if let Some(ref pn) = cur_prop {
                            if let Some(tv) = trimmed.strip_prefix("type:") {
                                let clean = tv.trim().trim_matches(|c| c == '"' || c == '\'');
                                props.insert(pn.clone(), clean.to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    let mut endpoints = Vec::new();
    let mut root_has_security = false;
    let mut in_root_security = false;
    let mut in_paths = false;
    let mut paths_indent = 0usize;
    let mut cur_path: Option<String> = None;
    let mut path_indent = 0usize;
    let mut cur_ep: Option<OpenApiEndpoint> = None;
    let mut method_indent = 0usize;
    let mut in_params = false;
    let mut in_op_security = false;
    let mut in_req_body = false;
    let mut in_body_required = false;
    let mut in_body_props = false;
    let mut props_indent = 0usize;
    let mut cur_prop_name: Option<String> = None;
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
            if indent == 0 {
                in_root_security = false;
            }
            if indent == 0 && trimmed.starts_with("security:") {
                let rest = trimmed["security:".len()..].trim();
                if rest == "[]" {
                    root_has_security = false;
                } else if !rest.is_empty() {
                    root_has_security = true;
                } else {
                    in_root_security = true;
                }
                continue;
            }
            if in_root_security && indent > 0 && trimmed.starts_with("- ") {
                root_has_security = true;
                continue;
            }
            if trimmed == "paths:" {
                in_paths = true;
                paths_indent = indent;
                in_root_security = false;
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
            in_op_security = false;
            in_req_body = false;
            in_body_required = false;
            in_body_props = false;
            cur_prop_name = None;
            continue;
        }

        if let Some(route) = &cur_path {
            if indent > path_indent && trimmed.ends_with(':') {
                let key = trimmed.trim_end_matches(':').trim().to_lowercase();
                if matches!(key.as_str(), "get" | "post" | "put" | "patch" | "delete") {
                    flush_ep(&mut endpoints, &mut cur_ep, &mut cur_param);
                    method_indent = indent;
                    in_params = false;
                    in_op_security = false;
                    in_req_body = false;
                    in_body_required = false;
                    in_body_props = false;
                    cur_prop_name = None;
                    cur_ep = Some(OpenApiEndpoint {
                        method: key.to_uppercase(),
                        path: route.clone(),
                        parameters: vec![],
                        has_body: false,
                        body_required_keys: vec![],
                        body_properties: BTreeMap::new(),
                        requires_auth: root_has_security,
                    });
                    continue;
                }
            }
        }

        if cur_ep.is_some() && indent > method_indent {
            if let Some(sec_rest) = trimmed.strip_prefix("security:") {
                in_params = false;
                in_req_body = false;
                in_body_required = false;
                in_body_props = false;
                let rest = sec_rest.trim();
                if let Some(e) = cur_ep.as_mut() {
                    if rest == "[]" {
                        e.requires_auth = false;
                        in_op_security = false;
                    } else if !rest.is_empty() {
                        e.requires_auth = true;
                        in_op_security = false;
                    } else {
                        in_op_security = true;
                    }
                }
                continue;
            }
            if in_op_security && trimmed.starts_with("- ") {
                if let Some(e) = cur_ep.as_mut() {
                    e.requires_auth = true;
                }
                continue;
            }
            if trimmed == "parameters:" {
                in_params = true;
                in_op_security = false;
                in_req_body = false;
                in_body_required = false;
                in_body_props = false;
                continue;
            }
            if trimmed == "requestBody:" {
                in_params = false;
                in_op_security = false;
                in_req_body = true;
                in_body_required = false;
                in_body_props = false;
                if let Some(e) = cur_ep.as_mut() {
                    e.has_body = true;
                }
                continue;
            }
            if in_req_body {
                if let Some(ref_rest) = trimmed.strip_prefix("$ref:") {
                    let rf = ref_rest.trim().trim_matches(|c| c == '"' || c == '\'');
                    if let Some(sname) = rf.strip_prefix("#/components/schemas/") {
                        if let (Some(e), Some((reqs, props))) = (cur_ep.as_mut(), comp_schemas.get(sname)) {
                            for rk in reqs {
                                if !e.body_required_keys.contains(rk) {
                                    e.body_required_keys.push(rk.clone());
                                }
                            }
                            for (pk, pt) in props {
                                e.body_properties.entry(pk.clone()).or_insert_with(|| pt.clone());
                            }
                        }
                    }
                    continue;
                }
                if let Some(req_rest) = trimmed.strip_prefix("required:") {
                    let r = req_rest.trim();
                    in_body_props = false;
                    cur_prop_name = None;
                    if r.starts_with('[') && r.ends_with(']') {
                        if let Some(e) = cur_ep.as_mut() {
                            for item in r[1..r.len() - 1].split(',') {
                                let clean = item.trim().trim_matches(|c| c == '"' || c == '\'');
                                if !clean.is_empty() {
                                    e.body_required_keys.push(clean.to_string());
                                }
                            }
                        }
                        in_body_required = false;
                    } else {
                        in_body_required = true;
                    }
                    continue;
                }
                if trimmed == "properties:" {
                    in_body_required = false;
                    in_body_props = true;
                    props_indent = indent;
                    cur_prop_name = None;
                    continue;
                }
                if in_body_required {
                    if let Some(item) = trimmed.strip_prefix("- ") {
                        let clean = item.trim().trim_matches(|c| c == '"' || c == '\'');
                        if let Some(e) = cur_ep.as_mut() {
                            if !clean.is_empty() {
                                e.body_required_keys.push(clean.to_string());
                            }
                        }
                        continue;
                    } else {
                        in_body_required = false;
                    }
                }
                if in_body_props {
                    if indent <= props_indent {
                        in_body_props = false;
                        cur_prop_name = None;
                    } else if indent == props_indent + 2 && trimmed.ends_with(':') {
                        let pname = trimmed.trim_end_matches(':').trim().trim_matches(|c| c == '"' || c == '\'').to_string();
                        if let Some(e) = cur_ep.as_mut() {
                            e.body_properties.entry(pname.clone()).or_insert_with(|| "string".to_string());
                        }
                        cur_prop_name = Some(pname);
                        continue;
                    } else if let Some(ref pn) = cur_prop_name {
                        if let Some(tv) = trimmed.strip_prefix("type:") {
                            let clean = tv.trim().trim_matches(|c| c == '"' || c == '\'');
                            if let Some(e) = cur_ep.as_mut() {
                                e.body_properties.insert(pn.clone(), clean.to_string());
                            }
                        }
                        continue;
                    }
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
                    } else if let Some(rf) = after_dash.strip_prefix("$ref:") {
                        let key = rf.trim().trim_matches(|c| c == '"' || c == '\'');
                        if let Some(pname) = key.strip_prefix("#/components/parameters/") {
                            if let Some(cp) = comp_params.get(pname) {
                                p = cp.clone();
                            }
                        }
                    }
                    cur_param = Some(p);
                } else if let Some(p) = cur_param.as_mut() {
                    if let Some((k, v)) = trimmed.split_once(':') {
                        let clean_v = v.trim().trim_matches(|c| c == '"' || c == '\'');
                        match k.trim() {
                            "$ref" => {
                                if let Some(pname) = clean_v.strip_prefix("#/components/parameters/") {
                                    if let Some(cp) = comp_params.get(pname) {
                                        *p = cp.clone();
                                    }
                                }
                            }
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
    if !crate::storage::is_path_inside_root(project_root, &abs) {
        bail!("PATH_OUTSIDE_ROOT: spec '{}' escapes project root", spec_rel);
    }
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
            requires_auth: ep.requires_auth,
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
                requires_auth: ep.requires_auth,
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
            requires_auth: ep.requires_auth,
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
            requires_auth: ep.requires_auth,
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
    if !clean_base.to_ascii_lowercase().starts_with("http://")
        && !clean_base.to_ascii_lowercase().starts_with("https://")
    {
        bail!("base_url must start with http:// or https://");
    }
    // Block cloud metadata SSRF targets while still allowing local dev servers (127.0.0.1 / localhost).
    {
        let rest = clean_base.split_once("://").map(|(_, r)| r).unwrap_or(clean_base);
        let auth = rest.split(&['/', '\\', '?', '#'][..]).next().unwrap_or(rest);
        let hostport = auth.rsplit('@').next().unwrap_or(auth);
        let raw_host = if let Some(b) = hostport.strip_prefix('[') {
            b.split(']').next().unwrap_or(b)
        } else {
            hostport.split(':').next().unwrap_or(hostport)
        };
        let host = raw_host
            .replace(['\u{3002}', '\u{FF0E}', '\u{FF61}'], ".")
            .trim_end_matches('.')
            .to_lowercase();
        let is_meta_host = matches!(
            host.as_str(),
            "169.254.169.254"
                | "169.254.170.2"
                | "metadata.google.internal"
                | "metadata.goog"
                | "metadata.azure.com"
                | "100.100.100.200"
                | "fd00:ec2::254"
        ) || host.ends_with(".169.254.169.254.nip.io")
            || host.ends_with(".169.254.169.254.xip.io")
            || host.ends_with(".169.254.169.254.sslip.io")
            || matches!(
                crate::redteam::parse_flexible_ipv4(&host).map(|ip| ip.octets()),
                Some([169, 254, 169, 254]) | Some([169, 254, 170, 2]) | Some([100, 100, 100, 200])
            );
        if is_meta_host {
            bail!("OPENAPI_METADATA_SSRF_BLOCKED: base_url targets a cloud metadata endpoint ({host})");
        }
    }
    let endpoints = load_openapi_endpoints(project_root, spec_rel)?;
    let mut cases = build_cases(&endpoints, max_cases, seed);
    // Append XSS marker probe and forged JWT alg:none auth fail-closed probe per endpoint
    let xss_marker = "<tl-xss-probe-7f3a>";
    let mut probe_idx = 0usize;
    for ep in endpoints.iter().take(4) {
        let mut qx = BTreeMap::new();
        if let Some(p) = ep.parameters.iter().find(|p| p.location == "query") {
            qx.insert(p.name.clone(), xss_marker.to_string());
        } else {
            qx.insert("q".to_string(), xss_marker.to_string());
        }
        cases.push(OpenApiCase {
            id: format!("oa_sec_{probe_idx:02}_xss"),
            method: ep.method.clone(),
            path: ep.path.clone(),
            kind: "xss_probe".into(),
            query: qx,
            body: if ep.has_body { Some(json!({ "input": xss_marker })) } else { None },
            requires_auth: ep.requires_auth,
        });
        cases.push(OpenApiCase {
            id: format!("oa_sec_{probe_idx:02}_alg_none"),
            method: ep.method.clone(),
            path: ep.path.clone(),
            kind: "auth_alg_none".into(),
            query: BTreeMap::new(),
            body: None,
            requires_auth: ep.requires_auth,
        });
        probe_idx += 1;
    }
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_millis(timeout_ms.clamp(200, 30_000)))
        .build();

    let mut passed = 0usize;
    let mut unexpected_5xx = 0usize;
    let mut invalid_json_body = 0usize;
    let mut rate_limited_429 = 0usize;
    let mut timeouts_or_conn_errors = 0usize;
    let mut security_findings = 0usize;
    let mut security_warnings: Vec<String> = Vec::new();
    let mut failures = Vec::new();
    let mut repro_rows = Vec::new();

    let has_sensitive_json_field = |val: &Value| -> Option<String> {
        fn walk(v: &Value, depth: usize) -> Option<String> {
            if depth > 6 {
                return None;
            }
            match v {
                Value::Object(m) => {
                    for (k, cv) in m {
                        let kl = k.to_lowercase();
                        if matches!(
                            kl.as_str(),
                            "password"
                                | "password_hash"
                                | "private_key"
                                | "client_secret"
                                | "api_secret"
                                | "refresh_token"
                                | "ssn"
                        ) {
                            let non_empty = match cv {
                                Value::String(s) => !s.trim().is_empty(),
                                Value::Null => false,
                                _ => true,
                            };
                            if non_empty {
                                return Some(k.clone());
                            }
                        }
                        if let Some(hit) = walk(cv, depth + 1) {
                            return Some(hit);
                        }
                    }
                }
                Value::Array(arr) => {
                    for item in arr.iter().take(16) {
                        if let Some(hit) = walk(item, depth + 1) {
                            return Some(hit);
                        }
                    }
                }
                _ => {}
            }
            None
        }
        walk(val, 0)
    };

    let check_info_disclosure = |body: &str| -> bool {
        use std::sync::OnceLock;
        static UNIX_HOME_RE: OnceLock<regex::Regex> = OnceLock::new();
        let low = body.to_lowercase();
        let home_re = UNIX_HOME_RE.get_or_init(|| {
            regex::Regex::new(r#"(?i)(?:^|[\s"'(:=])(?:/users/|/home/)[a-z0-9._-]+/"#).unwrap()
        });
        low.contains("traceback (most recent call last)")
            || low.contains("exception in thread")
            || low.contains("system.nullreferenceexception")
            || low.contains("at object.<anonymous>")
            || low.contains("sqlite_error")
            || low.contains("sql syntax")
            || low.contains("psycopg2.errors")
            || low.contains("c:\\users\\")
            || home_re.is_match(body)
    };

    let is_auth_sensitive_path = |p: &str| -> bool {
        let pl = p.to_lowercase();
        [
            "/admin", "/me", "/profile", "/account", "/orders", "/users", "/settings", "/billing",
            "/tokens", "/keys", "/secrets", "/payments", "/invoices", "/private", "/dashboard",
            "/internal",
        ]
        .iter()
        .any(|seg| pl.contains(seg))
    };

    let path_param_re = regex::Regex::new(r"\{[^}/]+\}").unwrap();
    let probe_origin = "https://evil.testlab.invalid";

    for c in &cases {
        let resolved_path = path_param_re.replace_all(&c.path, "1");
        let mut url = format!("{clean_base}{resolved_path}");
        if !c.query.is_empty() {
            let qs: Vec<String> = c
                .query
                .iter()
                .map(|(k, v)| format!("{}={}", url_encode_value(k), url_encode_value(v)))
                .collect();
            url.push('?');
            url.push_str(&qs.join("&"));
        }

        let mut req = agent.request(&c.method, &url);
        if c.kind == "xss_probe" {
            req = req.set("Origin", probe_origin);
        }
        if c.kind == "auth_alg_none" {
            // Standard unsigned JWT with {"alg":"none","typ":"JWT"}.{"sub":"admin"}.
            req = req.set(
                "Authorization",
                "Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9.",
            );
        }
        let resp_res = if let Some(b) = &c.body {
            req.set("Content-Type", "application/json").send_json(b.clone())
        } else {
            req.call()
        };

        let mut inspect_resp = |st: u16, ct: &str, acao: Option<&str>, acac: Option<&str>, xcto: Option<&str>, csp: Option<&str>, location: Option<&str>, set_cookies: &[String], body_str: &str| {
            if st == 429 {
                rate_limited_429 += 1;
            }
            let mut found_reasons: Vec<(&'static str, String)> = Vec::new();
            if st >= 500 {
                unexpected_5xx += 1;
                found_reasons.push(("5XX", format!("server returned HTTP {st}")));
            }
            if (300..400).contains(&st) {
                if let Some(loc) = location.map(str::trim).filter(|s| !s.is_empty()) {
                    let loc_low = loc.to_lowercase();
                    let extract_origin = |u: &str| -> String {
                        if let Some((sch, rest)) = u.split_once("://") {
                            let auth = rest.split(&['/', '?', '#'][..]).next().unwrap_or(rest);
                            format!("{sch}://{auth}")
                        } else {
                            String::new()
                        }
                    };
                    let dangerous_scheme = loc_low.starts_with("//")
                        || loc_low.starts_with("javascript:")
                        || loc_low.starts_with("vbscript:")
                        || loc_low.starts_with("data:");
                    if dangerous_scheme {
                        security_findings += 1;
                        found_reasons.push((
                            "SEC",
                            format!("OPEN_REDIRECT_OR_SSRF: HTTP {st} unsafe redirect to '{loc}'"),
                        ));
                    } else if loc_low.starts_with("http://") || loc_low.starts_with("https://") {
                        let loc_origin = extract_origin(&loc_low);
                        let base_origin = extract_origin(&clean_base.to_lowercase());
                        let internal_admin_hop = crate::redteam::is_internal_or_metadata_url(loc)
                            && (loc_low.contains("/internal/")
                                || loc_low.contains("/meta-data")
                                || loc_low.contains("169.254.169.254"));
                        if (!loc_origin.is_empty() && loc_origin != base_origin) || internal_admin_hop {
                            security_findings += 1;
                            found_reasons.push((
                                "SEC",
                                format!("OPEN_REDIRECT_OR_SSRF: HTTP {st} redirected to '{loc}'"),
                            ));
                        }
                    }
                }
            }
            let ct_low = ct.to_lowercase();
            let parsed_json = if ct_low.contains("application/json") && !body_str.trim().is_empty() {
                match serde_json::from_str::<Value>(body_str) {
                    Ok(v) => Some(v),
                    Err(_) => {
                        invalid_json_body += 1;
                        found_reasons.push(("BAD_JSON", format!("HTTP {st} promised JSON but body is invalid")));
                        None
                    }
                }
            } else {
                None
            };
            if c.kind == "xss_probe"
                && !ct_low.contains("application/json")
                && body_str.contains(xss_marker)
            {
                security_findings += 1;
                found_reasons.push(("SEC", "REFLECTED_XSS: raw XSS probe reflected unescaped".to_string()));
            }
            if c.kind == "happy" && c.requires_auth && (200..300).contains(&st) {
                security_findings += 1;
                found_reasons.push((
                    "SEC",
                    format!("AUTH_MISSING_BYPASS: protected route returned HTTP {st} without Authorization header"),
                ));
            }
            if c.kind == "auth_alg_none"
                && (200..300).contains(&st)
                && (c.requires_auth || is_auth_sensitive_path(&c.path))
            {
                security_findings += 1;
                found_reasons.push(("SEC", format!("AUTH_ALG_NONE_BYPASS: forged unsigned JWT accepted with HTTP {st}")));
            }
            if check_info_disclosure(body_str) {
                security_findings += 1;
                found_reasons.push(("SEC", "INFO_DISCLOSURE: stack trace, SQL error, or local path leaked in response".to_string()));
            }
            for (rule_id, _sev, _line, masked) in crate::security::find_secret_matches_in_text(body_str) {
                if c.kind == "auth_alg_none" && rule_id == "SECRET_JWT_TOKEN" {
                    continue;
                }
                security_findings += 1;
                found_reasons.push((
                    "SEC",
                    format!("SECRET_LEAK_IN_RESPONSE: {rule_id} (redacted: {masked})"),
                ));
                break;
            }
            if let Some(ref jv) = parsed_json {
                if let Some(field) = has_sensitive_json_field(jv) {
                    security_findings += 1;
                    found_reasons.push(("SEC", format!("SENSITIVE_FIELD_EXPOSED: JSON leaked non-empty '{field}'")));
                }
            }
            if acao.map(|s| s.trim() == "*").unwrap_or(false)
                && acac.map(|s| s.eq_ignore_ascii_case("true")).unwrap_or(false)
            {
                security_findings += 1;
                found_reasons.push(("SEC", "CORS_WILDCARD_WITH_CREDENTIALS: ACAO=* combined with Allow-Credentials=true".to_string()));
            }
            if c.kind == "xss_probe"
                && acao
                    .map(|s| s.trim().eq_ignore_ascii_case(probe_origin))
                    .unwrap_or(false)
                && acac.map(|s| s.eq_ignore_ascii_case("true")).unwrap_or(false)
            {
                security_findings += 1;
                found_reasons.push((
                    "SEC",
                    "CORS_ORIGIN_REFLECTION_WITH_CREDENTIALS: untrusted Origin reflected with Allow-Credentials=true"
                        .to_string(),
                ));
            }
            if ct_low.contains("text/html") && (200..300).contains(&st) {
                if xcto.is_none() && security_warnings.len() < 10 {
                    let w = "MISSING_HEADER: X-Content-Type-Options: nosniff".to_string();
                    if !security_warnings.contains(&w) { security_warnings.push(w); }
                }
                if csp.is_none() && security_warnings.len() < 10 {
                    let w = "MISSING_HEADER: Content-Security-Policy".to_string();
                    if !security_warnings.contains(&w) { security_warnings.push(w); }
                }
            }
            for sc in set_cookies {
                let mut parts = sc.split(';');
                let kv = parts.next().unwrap_or("").trim();
                let cname = kv.split('=').next().unwrap_or("").trim().to_lowercase();
                let attrs: Vec<String> = parts
                    .map(|p| p.trim().to_lowercase())
                    .filter(|p| !p.is_empty())
                    .collect();
                let has_httponly = attrs.iter().any(|a| a == "httponly");
                let has_secure = attrs.iter().any(|a| a == "secure");
                let samesite = attrs.iter().find_map(|a| a.strip_prefix("samesite="));
                let mut missing = Vec::new();
                if !has_httponly {
                    missing.push("HttpOnly");
                }
                if samesite.is_none() {
                    missing.push("SameSite");
                }
                let sensitive_cookie = ["session", "sid", "token", "auth", "jwt"]
                    .iter()
                    .any(|k| cname.contains(k));
                if (clean_base.starts_with("https://")
                    || sensitive_cookie
                    || samesite == Some("none"))
                    && !has_secure
                {
                    missing.push("Secure");
                }
                if !missing.is_empty() && security_warnings.len() < 10 {
                    let w = format!("COOKIE_MISSING_FLAG: '{cname}' missing {}", missing.join(","));
                    if !security_warnings.contains(&w) {
                        security_warnings.push(w);
                    }
                }
            }

            if found_reasons.is_empty() {
                passed += 1;
            } else {
                for (_tag, reason) in found_reasons {
                    repro_rows.push(json!({ "case": c, "url": url, "status": st, "reason": reason, "at": Utc::now().to_rfc3339() }));
                    if failures.len() < 25 {
                        failures.push(OpenApiFailure {
                            id: c.id.clone(),
                            method: c.method.clone(),
                            url: url.clone(),
                            kind: c.kind.clone(),
                            reason,
                            http_status: Some(st),
                        });
                    }
                }
            }
        };

        match resp_res {
            Ok(resp) => {
                let st = resp.status();
                let ct = resp.content_type().to_string();
                let acao = resp.header("Access-Control-Allow-Origin").map(|s| s.to_string());
                let acac = resp.header("Access-Control-Allow-Credentials").map(|s| s.to_string());
                let xcto = resp.header("X-Content-Type-Options").map(|s| s.to_string());
                let csp = resp.header("Content-Security-Policy").map(|s| s.to_string());
                let loc = resp.header("Location").map(|s| s.to_string());
                let cookies: Vec<String> = resp.all("Set-Cookie").iter().map(|s| s.to_string()).collect();
                let body_str = resp.into_string().unwrap_or_default();
                inspect_resp(st, &ct, acao.as_deref(), acac.as_deref(), xcto.as_deref(), csp.as_deref(), loc.as_deref(), &cookies, &body_str);
            }
            Err(ureq::Error::Status(st, resp)) => {
                let ct = resp.content_type().to_string();
                let acao = resp.header("Access-Control-Allow-Origin").map(|s| s.to_string());
                let acac = resp.header("Access-Control-Allow-Credentials").map(|s| s.to_string());
                let xcto = resp.header("X-Content-Type-Options").map(|s| s.to_string());
                let csp = resp.header("Content-Security-Policy").map(|s| s.to_string());
                let loc = resp.header("Location").map(|s| s.to_string());
                let cookies: Vec<String> = resp.all("Set-Cookie").iter().map(|s| s.to_string()).collect();
                let body_str = resp.into_string().unwrap_or_default();
                inspect_resp(st, &ct, acao.as_deref(), acac.as_deref(), xcto.as_deref(), csp.as_deref(), loc.as_deref(), &cookies, &body_str);
            }
            Err(ureq::Error::Transport(t)) => {
                timeouts_or_conn_errors += 1;
                let reason = format!("transport error: {t}");
                repro_rows.push(json!({ "case": c, "url": url, "reason": reason, "at": Utc::now().to_rfc3339() }));
                if failures.len() < 25 {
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

    let status = if unexpected_5xx == 0
        && invalid_json_body == 0
        && timeouts_or_conn_errors == 0
        && security_findings == 0
    {
        "PASS"
    } else {
        "FAIL"
    }
    .to_string();
    let _ = append_audit(
        project_root,
        if status == "PASS" { "OPENAPI_FUZZ_PASS" } else { "OPENAPI_FUZZ_FAIL" },
        None,
        &format!("sent={} 5xx={unexpected_5xx} bad_json={invalid_json_body} sec={security_findings} err={timeouts_or_conn_errors}", cases.len()),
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
        security_findings,
        security_warnings,
        failures,
        repro_file,
    })
}
