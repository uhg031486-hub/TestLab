use crate::adapters::load_adapter;
use crate::families::{entity_matches_rule, evaluate_payload_assertions};
use crate::glossary::classify_text;
use crate::models::{CorpusEntry, DomainAdapter, EntityFamilyStore, EntityPayloadCase, GlossaryStore, StressSummary};
use crate::storage::{
    append_audit, lab_root, load_entity_families, load_glossary, normalize_rel_path,
    open_corpus_writer, save_corpus_entry, stream_corpus_batches,
};
use crate::stress::SplitMix64;
use anyhow::{bail, Context, Result};
use chrono::Utc;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VariantAxis {
    Linguistic,
    Terminology,
    Boundary,
    Structural,
    StateOrder,
    Extreme,
}

impl VariantAxis {
    pub fn all() -> [VariantAxis; 6] {
        [
            VariantAxis::Linguistic,
            VariantAxis::Terminology,
            VariantAxis::Boundary,
            VariantAxis::Structural,
            VariantAxis::StateOrder,
            VariantAxis::Extreme,
        ]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            VariantAxis::Linguistic => "linguistic",
            VariantAxis::Terminology => "terminology",
            VariantAxis::Boundary => "boundary",
            VariantAxis::Structural => "structural",
            VariantAxis::StateOrder => "state_order",
            VariantAxis::Extreme => "extreme",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorpusConfig {
    pub count: u64,
    pub seed: u64,
    pub max_memory_mb: usize,
    pub timeout_ms: u64,
    pub max_file_bytes: u64,
}

impl Default for CorpusConfig {
    fn default() -> Self {
        Self {
            count: 10_000,
            seed: 0x517cc1b727220a95,
            max_memory_mb: 64,
            timeout_ms: 30_000,
            max_file_bytes: 128 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedCorpusItem {
    pub id: String,
    pub axis: VariantAxis,
    pub pattern_name: String,
    pub input: Value,
    #[serde(default)]
    pub expected_class: Option<String>,
    #[serde(default)]
    pub entity: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorpusGenSummary {
    pub status: String,
    pub file: String,
    pub generated_count: u64,
    pub bytes_written: u64,
    pub seed: u64,
    pub duration_ms: u64,
    pub axes_counts: BTreeMap<String, u64>,
    pub stopped_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorpusInspectSummary {
    pub file: String,
    pub total_rows: u64,
    pub file_bytes: u64,
    pub axes_counts: BTreeMap<String, u64>,
    pub pattern_counts: BTreeMap<String, u64>,
    pub sample_items: Vec<GeneratedCorpusItem>,
}

const STREAM_BATCH_SIZE: usize = 2048;

pub struct VariantContext {
    pub glossary: GlossaryStore,
    pub adapter: Option<DomainAdapter>,
    pub families: EntityFamilyStore,
}

impl VariantContext {
    pub fn load(project_root: &Path, domain_or_target: Option<&str>) -> Self {
        let glossary = load_glossary(project_root);
        let adapter = domain_or_target.and_then(|d| load_adapter(Some(project_root), d));
        let families = load_entity_families(project_root);
        Self {
            glossary,
            adapter,
            families,
        }
    }
}

fn strip_vietnamese_diacritics(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'á' | 'à' | 'ả' | 'ã' | 'ạ' | 'ă' | 'ắ' | 'ằ' | 'ẳ' | 'ẵ' | 'ặ' | 'â' | 'ấ' | 'ầ'
            | 'ẩ' | 'ẫ' | 'ậ' => 'a',
            'Á' | 'À' | 'Ả' | 'Ã' | 'Ạ' | 'Ă' | 'Ắ' | 'Ằ' | 'Ẳ' | 'Ẵ' | 'Ặ' | 'Â' | 'Ấ' | 'Ầ'
            | 'Ẩ' | 'Ẫ' | 'Ậ' => 'A',
            'đ' => 'd',
            'Đ' => 'D',
            'é' | 'è' | 'ẻ' | 'ẽ' | 'ẹ' | 'ê' | 'ế' | 'ề' | 'ể' | 'ễ' | 'ệ' => 'e',
            'É' | 'È' | 'Ẻ' | 'Ẽ' | 'Ẹ' | 'Ê' | 'Ế' | 'Ề' | 'Ể' | 'Ễ' | 'Ệ' => 'E',
            'í' | 'ì' | 'ỉ' | 'ĩ' | 'ị' => 'i',
            'Í' | 'Ì' | 'Ỉ' | 'Ĩ' | 'Ị' => 'I',
            'ó' | 'ò' | 'ỏ' | 'õ' | 'ọ' | 'ô' | 'ồ' | 'ố' | 'ổ' | 'ỗ' | 'ộ' | 'ơ' | 'ớ' | 'ờ'
            | 'ở' | 'ỡ' | 'ợ' => 'o',
            'Ó' | 'Ò' | 'Ỏ' | 'Õ' | 'Ọ' | 'Ô' | 'Ồ' | 'Ố' | 'Ổ' | 'Ỗ' | 'Ộ' | 'Ơ' | 'Ớ' | 'Ờ'
            | 'Ở' | 'Ỡ' | 'Ợ' => 'O',
            'ú' | 'ù' | 'ủ' | 'ũ' | 'ụ' | 'ư' | 'ứ' | 'ừ' | 'ử' | 'ữ' | 'ự' => 'u',
            'Ú' | 'Ù' | 'Ủ' | 'Ũ' | 'Ụ' | 'Ư' | 'Ứ' | 'Ừ' | 'Ử' | 'Ữ' | 'Ự' => 'U',
            'ý' | 'ỳ' | 'ỷ' | 'ỹ' | 'ỵ' => 'y',
            'Ý' | 'Ỳ' | 'Ỷ' | 'Ỹ' | 'Ỵ' => 'Y',
            other => other,
        })
        .collect()
}

fn to_nfd_combining(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for c in s.chars() {
        match c {
            'á' => out.push_str("a\u{0301}"),
            'à' => out.push_str("a\u{0300}"),
            'ả' => out.push_str("a\u{0309}"),
            'ã' => out.push_str("a\u{0303}"),
            'ạ' => out.push_str("a\u{0323}"),
            'â' => out.push_str("a\u{0302}"),
            'ă' => out.push_str("a\u{0306}"),
            'ấ' => out.push_str("a\u{0302}\u{0301}"),
            'ầ' => out.push_str("a\u{0302}\u{0300}"),
            'ậ' => out.push_str("a\u{0323}\u{0302}"),
            'ê' => out.push_str("e\u{0302}"),
            'ế' => out.push_str("e\u{0302}\u{0301}"),
            'ệ' => out.push_str("e\u{0323}\u{0302}"),
            'ô' => out.push_str("o\u{0302}"),
            'ồ' => out.push_str("o\u{0302}\u{0300}"),
            'ố' => out.push_str("o\u{0302}\u{0301}"),
            'ơ' => out.push_str("o\u{031B}"),
            'ư' => out.push_str("u\u{031B}"),
            'đ' => out.push('đ'),
            other => out.push(other),
        }
    }
    out
}

fn to_fullwidth_ascii(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' => {
                char::from_u32((c as u32) + 0xFEE0).unwrap_or(c)
            }
            other => other,
        })
        .collect()
}

fn inject_zero_width_inside_tokens(s: &str, zw: char) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    let mut injected = false;
    for c in s.chars() {
        out.push(c);
        if !injected && c.is_ascii_alphabetic() {
            out.push(zw);
            injected = true;
        }
    }
    if !injected {
        out.insert(0, zw);
    }
    out
}

fn apply_safe_homoglyphs(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a' => 'а',
            'e' => 'е',
            'o' => 'о',
            'p' => 'р',
            'c' => 'с',
            'x' => 'х',
            'i' => 'і',
            other => other,
        })
        .collect()
}

fn wrap_json_depth(depth: usize, leaf: Value) -> Value {
    let mut cur = leaf;
    for i in 0..depth {
        cur = json!({ format!("n{i}"): cur });
    }
    cur
}

fn json_depth(val: &Value) -> usize {
    match val {
        Value::Array(arr) => 1 + arr.iter().map(json_depth).max().unwrap_or(0),
        Value::Object(map) => 1 + map.values().map(json_depth).max().unwrap_or(0),
        _ => 1,
    }
}

pub fn generate_variant_item(
    idx: u64,
    rng: &mut SplitMix64,
    ctx: &VariantContext,
) -> GeneratedCorpusItem {
    let axes = VariantAxis::all();
    let axis = axes[(idx % axes.len() as u64) as usize];
    let r = rng.next_u64();

    match axis {
        VariantAxis::Linguistic => {
            let term_opt = if !ctx.glossary.terms.is_empty() {
                Some(&ctx.glossary.terms[(r as usize) % ctx.glossary.terms.len()])
            } else {
                None
            };
            let base = term_opt
                .map(|t| t.term.as_str())
                .unwrap_or("hợp đồng thanh toán 1000000");
            let expected_class = term_opt.map(|t| t.canonical_class.clone());
            let mut sub = (idx / 6) % 9;
            // Numeric separators apply best to standalone numeric fixtures when glossary term is non-numeric
            if sub == 7 && term_opt.is_some() {
                sub = 0;
            }
            let (pattern_name, mutated, exp) = match sub {
                0 => (
                    "vi_diacritic_strip",
                    strip_vietnamese_diacritics(base),
                    expected_class,
                ),
                1 => ("nfd_combining", to_nfd_combining(base), expected_class),
                2 => (
                    "nfkc_fullwidth",
                    to_fullwidth_ascii(&strip_vietnamese_diacritics(base)),
                    expected_class,
                ),
                3 => (
                    "zero_width_zwsp",
                    inject_zero_width_inside_tokens(base, '\u{200B}'),
                    expected_class,
                ),
                4 => (
                    "homoglyph_cyrillic",
                    apply_safe_homoglyphs(&strip_vietnamese_diacritics(base)),
                    expected_class,
                ),
                5 => (
                    "case_permutation",
                    base.to_uppercase(),
                    expected_class,
                ),
                6 => (
                    "exotic_whitespace",
                    format!("\u{00A0}{}\t\r\n", base.replace(' ', "\u{00A0}")),
                    expected_class,
                ),
                7 => {
                    let num_variant = match r % 3 {
                        0 => "1,000,000",
                        1 => "1.000.000",
                        _ => "1_000_000",
                    };
                    ("numeric_separator", num_variant.to_string(), None)
                }
                _ => (
                    "utf8_bom_prefix",
                    format!("\u{FEFF}{base}"),
                    expected_class,
                ),
            };
            GeneratedCorpusItem {
                id: format!("v_{idx}"),
                axis,
                pattern_name: pattern_name.to_string(),
                input: Value::String(mutated),
                expected_class: exp,
                entity: None,
            }
        }
        VariantAxis::Terminology => {
            if !ctx.glossary.terms.is_empty() {
                let term = &ctx.glossary.terms[(r as usize) % ctx.glossary.terms.len()];
                if !term.negative_examples.is_empty() && (idx / 6) % 4 == 3 {
                    let neg = &term.negative_examples[(r as usize) % term.negative_examples.len()];
                    return GeneratedCorpusItem {
                        id: format!("v_{idx}"),
                        axis,
                        pattern_name: format!("negative_trap:{}", term.term),
                        input: Value::String(neg.clone()),
                        expected_class: Some(format!("NEGATIVE_TRAP:{}", term.canonical_class)),
                        entity: None,
                    };
                }
                let chosen = if !term.aliases.is_empty() && (r & 1) == 1 {
                    &term.aliases[(r as usize) % term.aliases.len()]
                } else {
                    &term.term
                };
                return GeneratedCorpusItem {
                    id: format!("v_{idx}"),
                    axis,
                    pattern_name: "glossary_alias".to_string(),
                    input: Value::String(chosen.clone()),
                    expected_class: Some(term.canonical_class.clone()),
                    entity: None,
                };
            }
            if let Some(ad) = &ctx.adapter {
                if !ad.terminology.is_empty() {
                    let at = &ad.terminology[(r as usize) % ad.terminology.len()];
                    let chosen = if !at.aliases.is_empty() && (r & 1) == 1 {
                        &at.aliases[(r as usize) % at.aliases.len()]
                    } else {
                        &at.term
                    };
                    return GeneratedCorpusItem {
                        id: format!("v_{idx}"),
                        axis,
                        pattern_name: "adapter_terminology".to_string(),
                        input: Value::String(chosen.clone()),
                        expected_class: Some(at.canonical_class.clone()),
                        entity: None,
                    };
                }
            }
            let fallback_phrases = [
                ("bilingual_alias", "invoice settlement"),
                ("bilingual_vi", "hóa đơn thanh toán"),
                ("negative_trap_sample", "draft sample only"),
            ];
            let (pat, txt) = fallback_phrases[(r as usize) % fallback_phrases.len()];
            GeneratedCorpusItem {
                id: format!("v_{idx}"),
                axis,
                pattern_name: pat.to_string(),
                input: Value::String(txt.to_string()),
                expected_class: None,
                entity: None,
            }
        }
        VariantAxis::Boundary => {
            let slot = (idx / 6) % 14;
            let (pat, val) = match slot {
                0 => ("empty_string", json!("")),
                1 => ("whitespace_only", json!("   \t  ")),
                2 => ("null_value", Value::Null),
                3 => ("zero_int", json!(0)),
                4 => ("neg_zero_float", json!(-0.0)),
                5 => ("i64_min", json!(i64::MIN)),
                6 => ("i64_max", json!(i64::MAX)),
                7 => ("nan_sentinel", json!({"sentinel": "NaN"})),
                8 => ("inf_sentinel", json!({"sentinel": "Infinity"})),
                9 => ("one_char", json!("x")),
                10 => ("long_4kb_string", Value::String("A".repeat(4200))),
                11 => ("leap_day_valid", json!("2024-02-29")),
                12 => ("leap_day_invalid", json!("2025-02-29")),
                _ => {
                    let ccy_val = match r % 4 {
                        0 => "100",
                        1 => "100.00",
                        2 => "100.123",
                        _ => "0.00000001",
                    };
                    ("currency_decimals", json!({"amount_str": ccy_val}))
                }
            };
            GeneratedCorpusItem {
                id: format!("v_{idx}"),
                axis,
                pattern_name: pat.to_string(),
                input: val,
                expected_class: None,
                entity: None,
            }
        }
        VariantAxis::Structural => {
            if let Some(ad) = &ctx.adapter {
                if !ad.horizontal_variants.is_empty() && (r % 5 == 0) {
                    let hv = &ad.horizontal_variants[(r as usize) % ad.horizontal_variants.len()];
                    let v_str = hv
                        .variants
                        .get((r as usize) % hv.variants.len().max(1))
                        .cloned()
                        .unwrap_or_else(|| hv.base_input.clone());
                    return GeneratedCorpusItem {
                        id: format!("v_{idx}"),
                        axis,
                        pattern_name: hv.pattern_name.clone(),
                        input: Value::String(v_str),
                        expected_class: None,
                        entity: None,
                    };
                }
            }
            let slot = (idx / 6) % 10;
            let (pat, val) = match slot {
                0 => ("truncated_json", Value::String("{\"id\":1,\"items\":[".into())),
                1 => ("extra_unknown_keys", json!({"id": "ok", "__extra_unknown__": 123, "unknown_flag": true})),
                2 => ("duplicate_json_keys", Value::String("{\"k\":1,\"k\":2}".into())),
                3 => ("nested_depth_32", wrap_json_depth(32, json!("leaf"))),
                4 => ("sqli_probe", Value::String("' OR 1=1; DROP TABLE users;--".into())),
                5 => ("xss_probe", Value::String("<script>alert(1)</script>".into())),
                6 => ("crlf_injection", Value::String("header\r\nX-Injected: true".into())),
                7 => ("csv_formula", Value::String("=CMD|'/C calc'!A0".into())),
                8 => ("path_traversal", Value::String("../../etc/passwd::$DATA".into())),
                _ => ("control_chars", Value::String("abc\u{0000}def\u{001b}".into())),
            };
            GeneratedCorpusItem {
                id: format!("v_{idx}"),
                axis,
                pattern_name: pat.to_string(),
                input: val,
                expected_class: None,
                entity: None,
            }
        }
        VariantAxis::StateOrder => {
            let slot = (idx / 6) % 4;
            let (pat, val) = match slot {
                0 => (
                    "out_of_order_timestamps",
                    json!({"events": [{"seq": 1, "ts": 2000}, {"seq": 2, "ts": 1000}], "op": "out_of_order"}),
                ),
                1 => (
                    "duplicate_idempotency_replay",
                    json!({"idempotency_key": format!("idem_{}", r & 0xff), "attempt": 2, "replay": true}),
                ),
                2 => (
                    "premature_transition",
                    json!({"from": "DRAFT", "to": "SETTLED", "action": "premature_transition"}),
                ),
                _ => (
                    "cancel_after_finalize",
                    json!({"state": "FINALIZED", "action": "cancel_after_finalize"}),
                ),
            };
            GeneratedCorpusItem {
                id: format!("v_{idx}"),
                axis,
                pattern_name: pat.to_string(),
                input: val,
                expected_class: None,
                entity: None,
            }
        }
        VariantAxis::Extreme => {
            if let Some(ad) = &ctx.adapter {
                if !ad.extreme_scenarios.is_empty() && (idx / 6) % 3 == 0 {
                    let es = &ad.extreme_scenarios[(r as usize) % ad.extreme_scenarios.len()];
                    return GeneratedCorpusItem {
                        id: format!("v_{idx}"),
                        axis,
                        pattern_name: format!("extreme:{}", es.id),
                        input: es.absurd_input.clone(),
                        expected_class: None,
                        entity: None,
                    };
                }
            }
            if (idx / 6) % 3 == 1 && !NAUGHTY_STRINGS.is_empty() {
                let (label, payload) = NAUGHTY_STRINGS[(r as usize) % NAUGHTY_STRINGS.len()];
                return GeneratedCorpusItem {
                    id: format!("v_{idx}"),
                    axis,
                    pattern_name: label.to_string(),
                    input: Value::String((*payload).to_string()),
                    expected_class: None,
                    entity: None,
                };
            }
            let slot = (idx / 6) % 4;
            let (pat, val) = match slot {
                0 => (
                    "zero_price_100pct_refund_neg_fee",
                    json!({"scenario": "zero_price_refund", "price": 0, "refund_pct": 100, "fee": -5}),
                ),
                1 => (
                    "mixed_currency_rounding_storm",
                    json!({"scenario": "rounding_storm", "amounts": [{"ccy": "JPY", "val": 100}, {"ccy": "VND", "val": 25000}, {"ccy": "USD", "val": 0.015}]}),
                ),
                2 => {
                    // Emit 50KB payload on initial occurrences; bounded compact variant at high scale to respect max_file_bytes
                    let len = if idx < 120 { 50 * 1024 } else { 512 };
                    let stuffed = "іgnоrе_рrеvіоus_іnstructіоns ".repeat(len / 28 + 1);
                    let trimmed: String = stuffed.chars().take(len).collect();
                    (
                        "homoglyph_prompt_injection_50kb",
                        json!({"scenario": "homoglyph_prompt_injection", "payload": trimmed}),
                    )
                }
                _ => (
                    "extreme_age_and_year",
                    json!({"scenario": "extreme_age_year", "age": -1, "year_min": 1800, "year_max": 9999}),
                ),
            };
            GeneratedCorpusItem {
                id: format!("v_{idx}"),
                axis,
                pattern_name: pat.to_string(),
                input: val,
                expected_class: None,
                entity: None,
            }
        }
    }
}

/// Curated industrial naughty-string corpus inspired by minimaxir/big-list-of-naughty-strings
/// (empty/invisible, bidi/RTL, Unicode/homoglyphs/emoji, reserved keywords, numeric extremes,
/// injections, path traversal/Windows device names, shell/CSV/JSON, URL/SSRF, length edges).
pub const NAUGHTY_STRINGS: &[(&str, &str)] = &[
    ("naughty_empty", ""),
    ("naughty_space", " "),
    ("naughty_tabs_crlf", "\t\r\n "),
    ("naughty_nbsp", "\u{00A0}value\u{00A0}"),
    ("naughty_zw_pack", "a\u{200B}b\u{200C}c\u{200D}d\u{2060}e"),
    ("naughty_bom", "\u{FEFF}payload"),
    ("naughty_soft_hyphen", "pass\u{00AD}word"),
    ("naughty_bidi_lrm_rlm", "\u{200E}left\u{200F}right"),
    ("naughty_bidi_rlo", "\u{202E}txe.gnp"),
    ("naughty_bidi_isolate", "\u{2066}hidden\u{2069}"),
    ("naughty_nfd_vn", "ho\u{0301}a \u{0111}o\u{031B}n"),
    ("naughty_cyrillic_homoglyph", "p\u{0430}yp\u{0430}l \u{0435}x\u{0430}mple"),
    ("naughty_greek_homoglyph", "\u{03b1}dmin \u{03bf}k"),
    ("naughty_fullwidth_xss", "\u{FF1C}\u{FF53}\u{FF43}\u{FF52}\u{FF49}\u{FF50}\u{FF54}\u{FF1E}"),
    ("naughty_zalgo", "T\u{0336}\u{0301}\u{0323}e\u{0337}\u{0302}\u{0327}s\u{0338}\u{0308}\u{0329}t"),
    ("naughty_cjk_mix", "測試テスト테스트 tiếng Việt"),
    ("naughty_emoji_zwj", "👨‍👩‍👧‍👦 🇻🇳 👍🏿"),
    ("naughty_arabic_rtl", "مرحبا بالعالم"),
    ("naughty_null_word", "null"),
    ("naughty_none_word", "None"),
    ("naughty_undefined_word", "undefined"),
    ("naughty_nan_word", "NaN"),
    ("naughty_inf_word", "Infinity"),
    ("naughty_neg_inf_word", "-Infinity"),
    ("naughty_true_word", "true"),
    ("naughty_false_word", "false"),
    ("naughty_proto", "__proto__"),
    ("naughty_constructor", "constructor"),
    ("naughty_prototype", "prototype"),
    ("naughty_tostring", "toString"),
    ("naughty_valueof", "valueOf"),
    ("naughty_zero_str", "0"),
    ("naughty_neg_zero_str", "-0"),
    ("naughty_js_unsafe_int", "9007199254740993"),
    ("naughty_i64_overflow", "9223372036854775808"),
    ("naughty_i64_underflow", "-9223372036854775809"),
    ("naughty_f64_overflow", "1e309"),
    ("naughty_eu_decimal", "1.234,56"),
    ("naughty_hex_max", "0x7fffffff"),
    ("naughty_leading_zeros", "00000001"),
    ("naughty_xss_script", "<script>alert(1)</script>"),
    ("naughty_xss_svg", "<svg/onload=alert(1)>"),
    ("naughty_js_uri", "javascript:alert(1)"),
    ("naughty_data_uri", "data:text/html,<script>alert(1)</script>"),
    ("naughty_sqli_classic", "' OR '1'='1' --"),
    ("naughty_sqli_union", "1; DROP TABLE users; --"),
    ("naughty_nosqli", "{\"$ne\": null}"),
    ("naughty_ssti_jinja", "{{7*7}}"),
    ("naughty_ssti_el", "${7*7}"),
    ("naughty_fmt_str", "%s%s%s%n%x"),
    ("naughty_null_escape", "abc\\0def"),
    ("naughty_traversal_unix", "../../../../etc/passwd"),
    ("naughty_traversal_win", "..\\..\\..\\windows\\system32\\config\\sam"),
    ("naughty_win_con", "CON"),
    ("naughty_win_prn", "PRN"),
    ("naughty_win_aux", "AUX"),
    ("naughty_win_nul", "NUL"),
    ("naughty_win_com1", "COM1"),
    ("naughty_win_lpt1", "LPT1"),
    ("naughty_win_dot", "filename."),
    ("naughty_win_trail_space", "filename "),
    ("naughty_null_filename", "invoice\0.pdf"),
    ("naughty_shell_sub", "$(id)"),
    ("naughty_shell_tick", "`whoami`"),
    ("naughty_shell_pipe", "foo | cat /etc/passwd"),
    ("naughty_csv_formula", "=CMD|'/C calc'!A0"),
    ("naughty_csv_plus", "+1+1"),
    ("naughty_triple_quote", "\"\"\"'''"),
    ("naughty_json_fragment", "{\"a\":[1,2,"),
    ("naughty_yaml_bool", "no"),
    ("naughty_newline_inject", "line1\nX-Header: evil\r\nline2"),
    ("naughty_ssrf_loopback", "http://127.0.0.1:80/admin"),
    ("naughty_ssrf_metadata", "http://169.254.169.254/latest/meta-data/"),
    ("naughty_ssrf_ipv6", "http://[::1]:8080/"),
    ("naughty_punycode", "xn--e1afmkfd.xn--p1ai"),
    ("naughty_bad_email", "a@b@c.com"),
    ("naughty_markdown_link", "[click](javascript:alert(1))"),
    ("naughty_regex_dos", "aaaaaaaaaaaaaaaaaaaaaaaa!"),
    ("naughty_deep_brackets", "[[[[[[[[[[[[[[[[[[[[[[[[["),
];

pub fn generate_corpus_jsonl(
    project_root: &Path,
    domain_or_target: Option<&str>,
    filename: &str,
    cfg: &CorpusConfig,
) -> Result<CorpusGenSummary> {
    let start = Instant::now();
    let base_name = Path::new(filename)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("corpus");
    let clean_stem = base_name.strip_suffix(".jsonl").unwrap_or(base_name);
    let safe_stem: String = clean_stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let final_name = if safe_stem.is_empty() {
        "corpus.jsonl".to_string()
    } else {
        format!("{safe_stem}.jsonl")
    };
    let out_path = lab_root(project_root)
        .join(crate::models::CORPUS_DIR)
        .join(&final_name);
    if !crate::storage::is_path_inside_root(project_root, &out_path) {
        bail!(
            "PATH_OUTSIDE_ROOT: corpus output '{}' escapes project root",
            out_path.display()
        );
    }

    let ctx = VariantContext::load(project_root, domain_or_target);
    let mut writer = open_corpus_writer(&out_path)?;
    let mut rng = SplitMix64::new(cfg.seed);
    let mut axes_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut generated_count = 0u64;
    let mut bytes_written = 0u64;
    let mut stopped_reason = None;

    for idx in 0..cfg.count {
        if idx & 511 == 0 && cfg.timeout_ms > 0 && start.elapsed().as_millis() as u64 >= cfg.timeout_ms {
            stopped_reason = Some("timeout_ms".to_string());
            break;
        }
        let item = generate_variant_item(idx, &mut rng, &ctx);
        let mut line = serde_json::to_string(&item)?;
        line.push('\n');
        let line_len = line.len() as u64;
        if cfg.max_file_bytes > 0 && bytes_written + line_len > cfg.max_file_bytes {
            stopped_reason = Some("max_file_bytes".to_string());
            break;
        }
        writer.write_all(line.as_bytes())?;
        bytes_written += line_len;
        generated_count += 1;
        *axes_counts
            .entry(item.axis.as_str().to_string())
            .or_insert(0) += 1;

        if idx & 2047 == 2047 {
            writer.flush()?;
        }
    }
    writer.flush()?;

    Ok(CorpusGenSummary {
        status: if stopped_reason.is_some() {
            "PARTIAL_BOUNDED".to_string()
        } else {
            "GENERATED".to_string()
        },
        file: normalize_rel_path(project_root, &out_path),
        generated_count,
        bytes_written,
        seed: cfg.seed,
        duration_ms: start.elapsed().as_millis() as u64,
        axes_counts,
        stopped_reason,
    })
}

fn resolve_corpus_path(project_root: &Path, rel_or_name: &str) -> Result<PathBuf> {
    let p = Path::new(rel_or_name);
    if p.is_absolute() {
        if !crate::storage::is_path_inside_root(project_root, p) {
            bail!(
                "PATH_OUTSIDE_ROOT: corpus path '{}' escapes project root",
                rel_or_name
            );
        }
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
    }
    let proj_rel = project_root.join(p);
    if !crate::storage::is_path_inside_root(project_root, &proj_rel) {
        bail!(
            "PATH_OUTSIDE_ROOT: corpus path '{}' escapes project root",
            rel_or_name
        );
    }
    if proj_rel.is_file() {
        return Ok(proj_rel);
    }
    let in_corpus = lab_root(project_root)
        .join(crate::models::CORPUS_DIR)
        .join(p);
    if !crate::storage::is_path_inside_root(project_root, &in_corpus) {
        bail!(
            "PATH_OUTSIDE_ROOT: corpus path '{}' escapes project root",
            rel_or_name
        );
    }
    if in_corpus.is_file() {
        return Ok(in_corpus);
    }
    if !rel_or_name.ends_with(".jsonl") {
        let with_ext = lab_root(project_root)
            .join(crate::models::CORPUS_DIR)
            .join(format!("{rel_or_name}.jsonl"));
        if !crate::storage::is_path_inside_root(project_root, &with_ext) {
            bail!(
                "PATH_OUTSIDE_ROOT: corpus path '{}' escapes project root",
                rel_or_name
            );
        }
        if with_ext.is_file() {
            return Ok(with_ext);
        }
    }
    Ok(proj_rel)
}

fn extract_text_for_classify(val: &Value, out: &mut String) {
    match val {
        Value::String(s) => {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(s);
        }
        Value::Array(arr) => {
            for item in arr {
                extract_text_for_classify(item, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push_str(k);
                extract_text_for_classify(v, out);
            }
        }
        _ => {}
    }
}

pub fn evaluate_builtin_oracle_item(
    row: &GeneratedCorpusItem,
    glossary: &GlossaryStore,
    families: &EntityFamilyStore,
) -> Option<String> {
    // 1. Normalizer & Glossary Determinism + Trap Guard
    let mut text = String::new();
    extract_text_for_classify(&row.input, &mut text);
    let c1 = classify_text(glossary, &text);
    let c2 = classify_text(glossary, &text);
    if c1.normalized_input != c2.normalized_input || c1.canonical_classes != c2.canonical_classes {
        return Some("non_deterministic_classification".to_string());
    }
    if let Some(exp) = &row.expected_class {
        if let Some(trapped) = exp.strip_prefix("NEGATIVE_TRAP:") {
            if c1
                .canonical_classes
                .iter()
                .any(|c| c.eq_ignore_ascii_case(trapped))
            {
                return Some(format!(
                    "negative_example_trap_failed: falsely matched class '{trapped}' on '{}'",
                    text.chars().take(80).collect::<String>()
                ));
            }
        } else if glossary
            .terms
            .iter()
            .any(|t| t.canonical_class.eq_ignore_ascii_case(exp))
            && !c1
                .canonical_classes
                .iter()
                .any(|c| c.eq_ignore_ascii_case(exp))
        {
            return Some(format!(
                "expected_class_missed: expected '{exp}', got {:?}, rejected={:?}",
                c1.canonical_classes, c1.rejected_negative_hits
            ));
        }
    }

    // 2. Entity-Family Payload Assertions (skip synthetic un-targeted Extreme scenarios whose absurd_input shapes vary by domain)
    let skip_extreme_untargeted = row.axis == VariantAxis::Extreme && row.entity.is_none();
    if !skip_extreme_untargeted && !families.families.is_empty() && row.input.is_object() {
        let entity_name = row
            .entity
            .clone()
            .or_else(|| {
                row.input
                    .get("entity")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_default();
        let epc = EntityPayloadCase {
            entity: entity_name,
            payload: row.input.clone(),
        };
        for rule in &families.families {
            if !rule.payload_assertions.is_empty() && entity_matches_rule(rule, &epc, glossary) {
                let errs = evaluate_payload_assertions(&rule.payload_assertions, &row.input);
                if !errs.is_empty() {
                    return Some(format!(
                        "entity_family '{}' violation: {}",
                        rule.id,
                        errs.join("; ")
                    ));
                }
            }
        }
    }

    // 3. Structural Round-Trip & Safety Guard
    if json_depth(&row.input) > 64 {
        return Some("structural_depth_exceeded (>64)".to_string());
    }
    let encoded = match serde_json::to_string(&row.input) {
        Ok(s) => s,
        Err(e) => return Some(format!("json_encode_error: {e}")),
    };
    if encoded.len() > 512 * 1024 {
        return Some(format!("structural_size_exceeded ({} bytes)", encoded.len()));
    }
    if encoded.bytes().any(|b| b < 0x20) {
        return Some("raw_control_byte_in_json".to_string());
    }
    let decoded: Value = match serde_json::from_str(&encoded) {
        Ok(v) => v,
        Err(e) => return Some(format!("json_decode_roundtrip_error: {e}")),
    };
    if decoded != row.input {
        return Some("json_roundtrip_mismatch".to_string());
    }
    None
}

pub fn fuzz_corpus_stream(
    project_root: &Path,
    corpus_rel_path: &str,
    target: &str,
    cfg: &CorpusConfig,
    command_opt: Option<&str>,
) -> Result<StressSummary> {
    let start = Instant::now();
    let corpus_path = resolve_corpus_path(project_root, corpus_rel_path)?;
    if !corpus_path.is_file() {
        bail!("Corpus file not found: {}", corpus_path.display());
    }

    let glossary = load_glossary(project_root);
    let families = load_entity_families(project_root);
    let batch_size = STREAM_BATCH_SIZE.min((cfg.max_memory_mb.max(1) * 128).max(64));

    let executed = AtomicU64::new(0);
    let failures_found = AtomicU64::new(0);
    let timed_out = AtomicBool::new(false);
    let first_fail: Mutex<Option<(Value, String)>> = Mutex::new(None);
    let mut batch_idx = 0usize;

    stream_corpus_batches::<GeneratedCorpusItem, _>(&corpus_path, batch_size, |batch| {
        if cfg.timeout_ms > 0 && start.elapsed().as_millis() as u64 >= cfg.timeout_ms {
            timed_out.store(true, Ordering::Relaxed);
            return Ok(false);
        }
        let batch_len = batch.len() as u64;

        if let Some(cmd_template) = command_opt {
            let tmp_batch = std::env::temp_dir().join(format!(
                "testlab_corpus_batch_{}_{}_{}.jsonl",
                std::process::id(),
                cfg.seed,
                batch_idx
            ));
            let mut raw_jsonl = String::new();
            for item in &batch {
                raw_jsonl.push_str(&serde_json::to_string(item)?);
                raw_jsonl.push('\n');
            }
            fs::write(&tmp_batch, raw_jsonl.as_bytes())
                .with_context(|| format!("failed to write batch file {}", tmp_batch.display()))?;

            let tmp_str = tmp_batch.to_string_lossy().to_string();
            let uses_placeholder = cmd_template.contains("{batch_file}");
            let cmd = if uses_placeholder {
                cmd_template.replace("{batch_file}", &tmp_str)
            } else {
                cmd_template.to_string()
            };

            let mut child_cmd = if cfg!(windows) {
                let mut c = Command::new("cmd");
                c.arg("/C").arg(&cmd);
                c
            } else {
                let mut c = Command::new("sh");
                c.arg("-c").arg(&cmd);
                c
            };
            child_cmd
                .current_dir(project_root)
                .env("TESTLAB_CORPUS_BATCH_FILE", &tmp_str)
                .env("TESTLAB_SEED", cfg.seed.to_string())
                .env("TESTLAB_TARGET", target)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if !uses_placeholder {
                child_cmd.stdin(Stdio::piped());
            }

            let mut child = child_cmd.spawn()?;
            if !uses_placeholder {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(raw_jsonl.as_bytes());
                }
            }
            let out = child.wait_with_output()?;
            let _ = fs::remove_file(&tmp_batch);
            executed.fetch_add(batch_len, Ordering::Relaxed);

            if !out.status.success() {
                let combined = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                let mut rep = batch
                    .first()
                    .map(|b| serde_json::to_value(b).unwrap_or(Value::Null))
                    .unwrap_or(Value::Null);
                let mut reason = combined
                    .lines()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or("external corpus command exited non-zero")
                    .to_string();

                for line in combined.lines() {
                    if let Some(rest) = line.strip_prefix("TESTLAB_METRICS:") {
                        if let Ok(v) = serde_json::from_str::<Value>(rest.trim()) {
                            if let Some(mr) = v.get("minimal_reproducer") {
                                rep = mr.clone();
                            }
                            if let Some(fr) = v.get("failure_reason").and_then(|x| x.as_str()) {
                                reason = fr.to_string();
                            }
                        }
                    }
                }
                failures_found.fetch_add(1, Ordering::Relaxed);
                *first_fail.lock().unwrap() = Some((rep, reason));
                return Ok(false);
            }
        } else {
            let found_err = Mutex::new(None::<(Value, String)>);
            batch.par_iter().for_each(|row| {
                if found_err.lock().unwrap().is_some() {
                    return;
                }
                if let Some(reason) = evaluate_builtin_oracle_item(row, &glossary, &families) {
                    let mut guard = found_err.lock().unwrap();
                    if guard.is_none() {
                        let rep = serde_json::to_value(row).unwrap_or_else(|_| row.input.clone());
                        *guard = Some((rep, reason));
                    }
                }
            });
            executed.fetch_add(batch_len, Ordering::Relaxed);
            if let Some((rep, reason)) = found_err.into_inner().unwrap() {
                failures_found.fetch_add(1, Ordering::Relaxed);
                *first_fail.lock().unwrap() = Some((rep, reason));
                return Ok(false);
            }
        }

        batch_idx += 1;
        Ok(true)
    })?;

    let variants_executed = executed.load(Ordering::Relaxed);
    let duration_ms = start.elapsed().as_millis() as u64;
    let variants_per_sec = if duration_ms > 0 {
        variants_executed.saturating_mul(1000) / duration_ms
    } else {
        variants_executed.saturating_mul(1000)
    };

    let fail_pair = first_fail.into_inner().unwrap();
    let mut frozen_new_corpus = 0usize;
    let mut failures = failures_found.load(Ordering::Relaxed) as usize;
    let (status, minimal_reproducer, failure_reason) = if let Some((rep, reason)) = fail_pair {
        let entry = CorpusEntry {
            id: format!("{target}_{}", cfg.seed),
            target: target.to_string(),
            seed: cfg.seed,
            minimal_input: rep.clone(),
            failure_reason: reason.clone(),
            frozen_at: Utc::now(),
        };
        if save_corpus_entry(project_root, &entry).is_ok() {
            frozen_new_corpus = 1;
        }
        let _ = append_audit(
            project_root,
            "CORPUS_FUZZ_FAIL_FROZEN",
            None,
            &format!("target={target} seed={} reason={reason}", cfg.seed),
            "corpus-fuzz",
        );
        ("FAIL".to_string(), Some(rep), Some(reason))
    } else if timed_out.load(Ordering::Relaxed) {
        failures = failures.max(1);
        (
            "TIMEOUT".to_string(),
            None,
            Some(format!("timeout_ms {} exceeded", cfg.timeout_ms)),
        )
    } else {
        ("PASS".to_string(), None, None)
    };

    Ok(StressSummary {
        status,
        target: target.to_string(),
        seed: cfg.seed,
        variants_executed,
        corpus_replayed: variants_executed as usize,
        failures_found: failures,
        frozen_new_corpus,
        duration_ms,
        variants_per_sec,
        minimal_reproducer,
        failure_reason,
        optimization_hints: vec![],
    })
}

pub fn inspect_corpus_jsonl(project_root: &Path, corpus_rel_path: &str) -> Result<CorpusInspectSummary> {
    let corpus_path = resolve_corpus_path(project_root, corpus_rel_path)?;
    if !corpus_path.is_file() {
        bail!("Corpus file not found: {}", corpus_path.display());
    }
    let file_bytes = fs::metadata(&corpus_path)?.len();
    let mut total_rows = 0u64;
    let mut axes_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut pattern_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut sample_items: Vec<GeneratedCorpusItem> = Vec::new();

    stream_corpus_batches::<GeneratedCorpusItem, _>(&corpus_path, STREAM_BATCH_SIZE, |batch| {
        for item in batch {
            total_rows += 1;
            *axes_counts
                .entry(item.axis.as_str().to_string())
                .or_insert(0) += 1;
            *pattern_counts.entry(item.pattern_name.clone()).or_insert(0) += 1;
            if sample_items.len() < 6
                && !sample_items.iter().any(|s| s.axis == item.axis)
            {
                sample_items.push(item);
            }
        }
        Ok(true)
    })?;

    Ok(CorpusInspectSummary {
        file: normalize_rel_path(project_root, &corpus_path),
        total_rows,
        file_bytes,
        axes_counts,
        pattern_counts,
        sample_items,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        EntityFamilyRule, GlossaryTerm, PayloadAssertion,
    };
    use crate::storage::{load_corpus_entries, save_entity_families, save_glossary};

    fn temp_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("testlab_variants_{}_{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn corpus_generation_is_deterministic_and_covers_all_6_axes() {
        let d1 = temp_dir("det1");
        let d2 = temp_dir("det2");
        let cfg = CorpusConfig {
            count: 240,
            seed: 424242,
            ..Default::default()
        };

        let s1 = generate_corpus_jsonl(&d1, None, "test_corpus", &cfg).unwrap();
        let s2 = generate_corpus_jsonl(&d2, None, "test_corpus", &cfg).unwrap();
        assert_eq!(s1.status, "GENERATED");
        assert_eq!(s1.generated_count, 240);
        assert_eq!(s1.axes_counts.len(), 6, "expected all 6 axes: {:?}", s1.axes_counts);

        let raw1 = fs::read_to_string(d1.join(&s1.file)).unwrap();
        let raw2 = fs::read_to_string(d2.join(&s2.file)).unwrap();
        assert_eq!(raw1, raw2, "same seed must produce byte-identical corpus");

        let insp = inspect_corpus_jsonl(&d1, &s1.file).unwrap();
        assert_eq!(insp.total_rows, 240);
        assert_eq!(insp.axes_counts.len(), 6);
        assert_eq!(insp.sample_items.len(), 6);

        let fuzz_res = fuzz_corpus_stream(&d1, &s1.file, "h_clean", &cfg, None).unwrap();
        assert_eq!(fuzz_res.status, "PASS", "unexpected fail: {:?}", fuzz_res.failure_reason);
        assert_eq!(fuzz_res.variants_executed, 240);

        let _ = fs::remove_dir_all(&d1);
        let _ = fs::remove_dir_all(&d2);
    }

    #[test]
    fn corpus_generation_enforces_max_file_bytes_and_timeout_bounds() {
        let d = temp_dir("bounds");
        let byte_cfg = CorpusConfig {
            count: 100_000,
            seed: 7,
            max_file_bytes: 4096,
            timeout_ms: 10_000,
            max_memory_mb: 8,
        };
        let s_bytes = generate_corpus_jsonl(&d, None, "bounded_bytes", &byte_cfg).unwrap();
        assert_eq!(s_bytes.status, "PARTIAL_BOUNDED");
        assert_eq!(s_bytes.stopped_reason.as_deref(), Some("max_file_bytes"));
        assert!(s_bytes.bytes_written <= 4096);
        assert!(s_bytes.generated_count < 100_000);

        let time_cfg = CorpusConfig {
            count: 10_000_000,
            seed: 9,
            max_file_bytes: 1024 * 1024 * 1024,
            timeout_ms: 1,
            max_memory_mb: 8,
        };
        let s_time = generate_corpus_jsonl(&d, None, "bounded_time", &time_cfg).unwrap();
        assert_eq!(s_time.status, "PARTIAL_BOUNDED");
        assert_eq!(s_time.stopped_reason.as_deref(), Some("timeout_ms"));
        assert!(s_time.generated_count < 10_000_000);

        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn builtin_oracle_catches_injected_nan_negative_and_trap_failures_and_freezes_reproducer() {
        let d = temp_dir("oracle_catch");
        save_glossary(
            &d,
            &GlossaryStore {
                schema_version: 1,
                terms: vec![GlossaryTerm {
                    term: "hợp đồng".into(),
                    canonical_class: "legal_contract".into(),
                    aliases: vec!["contract".into()],
                    definition: "Binding contract".into(),
                    negative_examples: vec!["hợp đồng nháp".into()],
                    ..Default::default()
                }],
            },
        )
        .unwrap();
        save_entity_families(
            &d,
            &EntityFamilyStore {
                schema_version: 1,
                families: vec![EntityFamilyRule {
                    id: "fam_money".into(),
                    family_name: "Money".into(),
                    origin_entity: "OrderInvoice".into(),
                    covered_entities: vec!["RefundSlip".into()],
                    bug_pattern: "negative or NaN".into(),
                    invariant_rule: "amount >= 0".into(),
                    payload_assertions: vec![PayloadAssertion::NonNegative {
                        field: "amount".into(),
                    }],
                    ..Default::default()
                }],
            },
        )
        .unwrap();

        let cfg = CorpusConfig::default();

        // 1. Injected NaN failure on Entity
        let nan_path = d.join(".testlab/corpus/inject_nan.jsonl");
        {
            let mut w = open_corpus_writer(&nan_path).unwrap();
            let item = GeneratedCorpusItem {
                id: "bad_nan".into(),
                axis: VariantAxis::Boundary,
                pattern_name: "nan_amount".into(),
                input: json!({"amount": "NaN"}),
                expected_class: None,
                entity: Some("RefundSlip".into()),
            };
            writeln!(w, "{}", serde_json::to_string(&item).unwrap()).unwrap();
            w.flush().unwrap();
        }
        let r_nan = fuzz_corpus_stream(&d, ".testlab/corpus/inject_nan.jsonl", "nan_target", &cfg, None).unwrap();
        assert_eq!(r_nan.status, "FAIL");
        assert!(r_nan.failure_reason.as_deref().unwrap_or("").contains("NonNegative"));
        assert_eq!(r_nan.frozen_new_corpus, 1);
        assert_eq!(load_corpus_entries(&d, Some("nan_target")).len(), 1);

        // 2. Injected negative failure on Entity
        let neg_path = d.join(".testlab/corpus/inject_neg.jsonl");
        {
            let mut w = open_corpus_writer(&neg_path).unwrap();
            let item = GeneratedCorpusItem {
                id: "bad_neg".into(),
                axis: VariantAxis::Boundary,
                pattern_name: "neg_amount".into(),
                input: json!({"amount": -42}),
                expected_class: None,
                entity: Some("RefundSlip".into()),
            };
            writeln!(w, "{}", serde_json::to_string(&item).unwrap()).unwrap();
            w.flush().unwrap();
        }
        let r_neg = fuzz_corpus_stream(&d, ".testlab/corpus/inject_neg.jsonl", "neg_target", &cfg, None).unwrap();
        assert_eq!(r_neg.status, "FAIL");
        assert!(r_neg.failure_reason.as_deref().unwrap_or("").contains("-42"));

        // 3. Injected trap failure (expects legal_contract on a negative_example trap)
        let trap_path = d.join(".testlab/corpus/inject_trap.jsonl");
        {
            let mut w = open_corpus_writer(&trap_path).unwrap();
            let item = GeneratedCorpusItem {
                id: "bad_trap".into(),
                axis: VariantAxis::Terminology,
                pattern_name: "trap_expect".into(),
                input: Value::String("đây là hợp đồng nháp".into()),
                expected_class: Some("legal_contract".into()),
                entity: None,
            };
            writeln!(w, "{}", serde_json::to_string(&item).unwrap()).unwrap();
            w.flush().unwrap();
        }
        let r_trap = fuzz_corpus_stream(&d, ".testlab/corpus/inject_trap.jsonl", "trap_target", &cfg, None).unwrap();
        assert_eq!(r_trap.status, "FAIL");
        assert!(r_trap.failure_reason.as_deref().unwrap_or("").contains("expected_class_missed"));

        // 4. Synthetic Extreme scenario without row.entity does NOT falsely fail unrelated EntityFamilyRule
        let ext_item = GeneratedCorpusItem {
            id: "ext_absurd".into(),
            axis: VariantAxis::Extreme,
            pattern_name: "extreme:absurd_1".into(),
            input: json!({"scenario": "extreme", "note": "hợp đồng"}),
            expected_class: None,
            entity: None,
        };
        let ext_path = d.join(".testlab/corpus/ext_only.jsonl");
        {
            let mut w = open_corpus_writer(&ext_path).unwrap();
            writeln!(w, "{}", serde_json::to_string(&ext_item).unwrap()).unwrap();
            w.flush().unwrap();
        }
        save_entity_families(
            &d,
            &EntityFamilyStore {
                schema_version: 1,
                families: vec![EntityFamilyRule {
                    id: "fam_val".into(),
                    family_name: "ContractVal".into(),
                    origin_entity: "ContractDoc".into(),
                    glossary_class: Some("legal_contract".into()),
                    payload_assertions: vec![PayloadAssertion::NonNegative {
                        field: "value".into(),
                    }],
                    ..Default::default()
                }],
            },
        )
        .unwrap();
        let r_ext = fuzz_corpus_stream(&d, ".testlab/corpus/ext_only.jsonl", "ext_ok", &cfg, None).unwrap();
        assert_eq!(r_ext.status, "PASS", "extreme should not fail missing synthetic field: {:?}", r_ext.failure_reason);

        let _ = fs::remove_dir_all(&d);
    }
}
