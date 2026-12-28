use crate::families::FamilyVerifyReport;
use crate::models::{
    CaseStatus, DomainAdapter, EntityFamilyStore, GlossaryStore, GlossaryTerm, Registry,
    RequirementStatus, RequirementsStore,
};
use crate::storage::{load_glossary, save_glossary};
use anyhow::Result;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedText {
    pub original: String,
    pub normalized: String,
    pub folded_case: String,
    pub ascii_folded: String,
    pub anomalies_detected: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TermMatch {
    pub term: String,
    pub matched_as: String,
    pub canonical_class: String,
    pub score: f64,
    pub validation_rules: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassificationResult {
    pub normalized_input: String,
    pub diacritic_folded: String,
    pub anomalies_detected: Vec<String>,
    pub matches: Vec<TermMatch>,
    pub canonical_classes: Vec<String>,
    pub validation_rules: Vec<String>,
    pub rejected_negative_hits: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlossarySeedResult {
    pub added: usize,
    pub updated: usize,
    pub preserved_user: usize,
    pub total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequirementCoverageItem {
    pub id: String,
    pub title: String,
    pub priority: String,
    pub status: RequirementStatus,
    pub covered: bool,
    pub locked_cases: Vec<String>,
    pub linked_families: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequirementCoverageReport {
    pub total: usize,
    pub active: usize,
    pub verified: usize,
    pub deprecated: usize,
    pub uncovered_must: Vec<String>,
    #[serde(default)]
    pub unverified_must: Vec<String>,
    pub coverage_ratio: f64,
    pub requirements: Vec<RequirementCoverageItem>,
}

#[inline]
fn is_zero_width(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'
            | '\u{200C}'
            | '\u{200D}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{0640}' // Arabic Tatweel / Kashida
            | '\u{180E}'
            | '\u{3164}'
            | '\u{FFA0}'
            | '\u{00AD}'
            | '\u{2060}'
    )
}

#[inline]
fn is_nfd_combining(c: char) -> bool {
    matches!(
        c,
        '\u{0300}'..='\u{036F}'
            | '\u{064B}'..='\u{065F}' // Arabic Harakat / Tashkeel
            | '\u{0670}' // Arabic Superscript Alef
            | '\u{06D6}'..='\u{06ED}' // Arabic Quranic annotation combining marks
            | '\u{1AB0}'..='\u{1AFF}'
            | '\u{1DC0}'..='\u{1DFF}'
            | '\u{20D0}'..='\u{20FF}'
            | '\u{302A}'..='\u{302F}'
            | '\u{FE20}'..='\u{FE2F}'
    )
}

#[inline]
fn is_exotic_whitespace(c: char) -> bool {
    matches!(
        c,
        '\u{00A0}'
            | '\t'
            | '\r'
            | '\n'
            | '\u{000B}'
            | '\u{000C}'
            | '\u{2000}'..='\u{200A}'
            | '\u{202F}'
            | '\u{205F}'
            | '\u{3000}'
    )
}

#[inline]
fn map_homoglyph(c: char) -> Option<char> {
    match c {
        // Cyrillic lookalikes
        'а' => Some('a'),
        'А' => Some('A'),
        'в' | 'В' => Some('B'),
        'е' | 'ё' => Some('e'),
        'Е' | 'Ё' => Some('E'),
        'і' => Some('i'),
        'І' => Some('I'),
        'ј' => Some('j'),
        'Ј' => Some('J'),
        'к' => Some('k'),
        'К' => Some('K'),
        'м' => Some('m'),
        'М' => Some('M'),
        'н' | 'Н' => Some('H'),
        'о' => Some('o'),
        'О' => Some('O'),
        'р' => Some('p'),
        'Р' => Some('P'),
        'с' => Some('c'),
        'С' => Some('C'),
        'ѕ' => Some('s'),
        'Ѕ' => Some('S'),
        'т' => Some('t'),
        'Т' => Some('T'),
        'у' => Some('y'),
        'У' => Some('Y'),
        'х' => Some('x'),
        'Х' => Some('X'),
        // Greek lookalikes
        'α' => Some('a'),
        'Α' => Some('A'),
        'Β' => Some('B'),
        'ε' => Some('e'),
        'Ε' => Some('E'),
        'Ζ' => Some('Z'),
        'Η' => Some('H'),
        'ι' => Some('i'),
        'Ι' => Some('I'),
        'Κ' => Some('K'),
        'Μ' => Some('M'),
        'Ν' => Some('N'),
        'ο' => Some('o'),
        'Ο' => Some('O'),
        'ρ' => Some('p'),
        'Ρ' => Some('P'),
        'ς' => Some('c'),
        'τ' => Some('t'),
        'Τ' => Some('T'),
        'υ' => Some('u'),
        'Υ' => Some('Y'),
        'χ' => Some('x'),
        'Χ' => Some('X'),
        // Latin/Armenian/Roman/Cyrillic extended lookalikes
        'ı' => Some('i'),
        'ⅼ' => Some('l'),
        'լ' => Some('l'),
        'ꚋ' => Some('t'),
        // Fullwidth ASCII (Ａ-Ｚ, ａ-ｚ, ０-９, punctuation)
        '\u{FF01}'..='\u{FF5E}' => char::from_u32((c as u32) - 0xFEE0),
        // Regional Indicator Symbols (🇱🇮🇳🇭 -> linh)
        '\u{1F1E6}'..='\u{1F1FF}' => char::from_u32((b'a' as u32) + ((c as u32) - 0x1F1E6)),
        // Mathematical Alphanumeric Symbols (Bold/Italic/Script/Fraktur/Double-struck/Sans/Mono)
        '\u{1D400}'..='\u{1D6A3}' => {
            let off = ((c as u32) - 0x1D400) % 52;
            if off < 26 {
                char::from_u32((b'A' as u32) + off)
            } else {
                char::from_u32((b'a' as u32) + (off - 26))
            }
        }
        '\u{1D7CE}'..='\u{1D7FF}' => char::from_u32((b'0' as u32) + (((c as u32) - 0x1D7CE) % 10)),
        _ => None,
    }
}

#[inline]
pub fn is_unspaced_script_char(c: char) -> bool {
    matches!(
        c,
        '\u{0E00}'..='\u{0E7F}' // Thai
            | '\u{0E80}'..='\u{0EFF}' // Lao
            | '\u{1000}'..='\u{109F}' // Myanmar
            | '\u{1780}'..='\u{17FF}' // Khmer
            | '\u{3040}'..='\u{309F}' // Hiragana
            | '\u{30A0}'..='\u{30FF}' // Katakana
            | '\u{3400}'..='\u{4DBF}' // CJK Ext A
            | '\u{4E00}'..='\u{9FFF}' // CJK Unified Ideographs
            | '\u{AC00}'..='\u{D7AF}' // Hangul Syllables
            | '\u{F900}'..='\u{FAFF}' // CJK Compatibility Ideographs
            | '\u{FF65}'..='\u{FF9F}' // Halfwidth Katakana
    )
}

#[inline]
fn push_folded_latin(c: char, out: &mut String) {
    match c {
        'ß' | 'ẞ' => { out.push_str("ss"); return; }
        'œ' | 'Œ' => { out.push_str("oe"); return; }
        'æ' | 'Æ' => { out.push_str("ae"); return; }
        'þ' | 'Þ' => { out.push_str("th"); return; }
        'İ' => { out.push('i'); return; }
        _ => {}
    }
    let single = match c {
        'á' | 'à' | 'ả' | 'ã' | 'ạ' | 'ă' | 'ắ' | 'ằ' | 'ẳ' | 'ẵ' | 'ặ' | 'â' | 'ấ' | 'ầ'
        | 'ẩ' | 'ẫ' | 'ậ' | 'ä' | 'å' | 'ā' | 'ą' | 'Á' | 'À' | 'Ả' | 'Ã' | 'Ạ' | 'Ă' | 'Ắ'
        | 'Ằ' | 'Ẳ' | 'Ẵ' | 'Ặ' | 'Â' | 'Ấ' | 'Ầ' | 'Ẩ' | 'Ẫ' | 'Ậ' | 'Ä' | 'Å' | 'Ā' | 'Ą' => 'a',
        'đ' | 'Đ' | 'ð' | 'Ð' | 'ď' | 'Ď' => 'd',
        'é' | 'è' | 'ẻ' | 'ẽ' | 'ẹ' | 'ê' | 'ế' | 'ề' | 'ể' | 'ễ' | 'ệ' | 'ë' | 'ē' | 'ę'
        | 'ě' | 'É' | 'È' | 'Ẻ' | 'Ẽ' | 'Ẹ' | 'Ê' | 'Ế' | 'Ề' | 'Ể' | 'Ễ' | 'Ệ' | 'Ë' | 'Ē'
        | 'Ę' | 'Ě' => 'e',
        'ğ' | 'Ğ' => 'g',
        'í' | 'ì' | 'ỉ' | 'ĩ' | 'ị' | 'î' | 'ï' | 'ī' | 'Í' | 'Ì' | 'Ỉ' | 'Ĩ' | 'Ị' | 'Î'
        | 'Ï' | 'Ī' => 'i',
        'ł' | 'Ł' | 'ľ' | 'Ľ' | 'ĺ' | 'Ĺ' => 'l',
        'ó' | 'ò' | 'ỏ' | 'õ' | 'ọ' | 'ô' | 'ồ' | 'ố' | 'ổ' | 'ỗ' | 'ộ' | 'ơ' | 'ớ' | 'ờ'
        | 'ở' | 'ỡ' | 'ợ' | 'ö' | 'ø' | 'ō' | 'ő' | 'Ó' | 'Ò' | 'Ỏ' | 'Õ' | 'Ọ' | 'Ô' | 'Ồ'
        | 'Ố' | 'Ổ' | 'Ỗ' | 'Ộ' | 'Ơ' | 'Ớ' | 'Ờ' | 'Ở' | 'Ỡ' | 'Ợ' | 'Ö' | 'Ø' | 'Ō' | 'Ő' => 'o',
        'ř' | 'Ř' | 'ŕ' | 'Ŕ' => 'r',
        'ú' | 'ù' | 'ủ' | 'ũ' | 'ụ' | 'ư' | 'ứ' | 'ừ' | 'ử' | 'ữ' | 'ự' | 'û' | 'ü' | 'ū'
        | 'ů' | 'ű' | 'Ú' | 'Ù' | 'Ủ' | 'Ũ' | 'Ụ' | 'Ư' | 'Ứ' | 'Ừ' | 'Ử' | 'Ữ' | 'Ự' | 'Û'
        | 'Ü' | 'Ū' | 'Ů' | 'Ű' => 'u',
        'ý' | 'ỳ' | 'ỷ' | 'ỹ' | 'ỵ' | 'ÿ' | 'Ý' | 'Ỳ' | 'Ỷ' | 'Ỹ' | 'Ỵ' | 'Ÿ' => 'y',
        'ç' | 'Ç' | 'ć' | 'Ć' | 'č' | 'Č' => 'c',
        'ñ' | 'Ñ' | 'ń' | 'Ń' | 'ň' | 'Ň' => 'n',
        'š' | 'Š' | 'ş' | 'Ş' | 'ș' | 'Ș' | 'ś' | 'Ś' => 's',
        'ț' | 'Ț' | 'ť' | 'Ť' => 't',
        'ž' | 'Ž' | 'ź' | 'Ź' | 'ż' | 'Ż' => 'z',
        other => other,
    };
    for lc in single.to_lowercase() {
        out.push(lc);
    }
}

#[inline]
fn is_natural_non_latin_script_homoglyph(c: char) -> bool {
    matches!(
        c,
        '\u{0370}'..='\u{03FF}' // Greek
            | '\u{0400}'..='\u{04FF}' // Cyrillic
            | '\u{0530}'..='\u{058F}' // Armenian
            | '\u{A640}'..='\u{A69F}' // Cyrillic Extended-B
    )
}

#[inline]
fn is_latin_letter(c: char) -> bool {
    c.is_ascii_alphabetic()
        || ('\u{00C0}'..='\u{024F}').contains(&c)
        || ('\u{1EA0}'..='\u{1EFF}').contains(&c)
}

pub fn normalize_for_match(input: &str) -> NormalizedText {
    let mut anomalies = BTreeSet::new();
    let mut normalized = String::with_capacity(input.len());
    let mut ascii_folded = String::with_capacity(input.len());

    // Precompute per-token whether a whitespace-delimited token contains any Latin letter,
    // so pure Russian/Greek/Armenian words are never corrupted into Latin while mixed-script
    // spoofs (e.g. "rеfund", "рауоut", "thа̣ch") still fold & flag "homoglyph".
    let chars: Vec<char> = input.chars().collect();
    let mut token_has_latin = vec![false; chars.len()];
    let mut t_start = 0usize;
    while t_start < chars.len() {
        while t_start < chars.len() && (chars[t_start] == ' ' || is_exotic_whitespace(chars[t_start])) {
            t_start += 1;
        }
        let mut t_end = t_start;
        let mut has_lat = false;
        while t_end < chars.len() && chars[t_end] != ' ' && !is_exotic_whitespace(chars[t_end]) {
            if is_latin_letter(chars[t_end]) {
                has_lat = true;
            }
            t_end += 1;
        }
        for flag in &mut token_has_latin[t_start..t_end] {
            *flag = has_lat;
        }
        t_start = t_end;
    }

    let mut last_was_space = true; // trims leading spaces

    for (idx, &ch) in chars.iter().enumerate() {
        if is_zero_width(ch) {
            anomalies.insert("zero_width".to_string());
            continue;
        }
        if is_exotic_whitespace(ch) {
            anomalies.insert("exotic_whitespace".to_string());
            if !last_was_space {
                normalized.push(' ');
                ascii_folded.push(' ');
                last_was_space = true;
            }
            continue;
        }
        if ch == ' ' {
            if !last_was_space {
                normalized.push(' ');
                ascii_folded.push(' ');
                last_was_space = true;
            }
            continue;
        }

        last_was_space = false;
        let allow_fold = !is_natural_non_latin_script_homoglyph(ch) || token_has_latin[idx];
        let mapped = if allow_fold {
            if let Some(h) = map_homoglyph(ch) {
                anomalies.insert("homoglyph".to_string());
                h
            } else {
                ch
            }
        } else {
            ch
        };

        normalized.push(mapped);

        if is_nfd_combining(mapped) {
            anomalies.insert("nfd_combining".to_string());
            continue;
        }
        if matches!(mapped, '\u{00B7}' | '\u{30FB}') {
            anomalies.insert("zero_width".to_string());
            continue;
        }

        push_folded_latin(mapped, &mut ascii_folded);
    }

    if normalized.ends_with(' ') {
        normalized.pop();
    }
    if ascii_folded.ends_with(' ') {
        ascii_folded.pop();
    }

    let folded_case = normalized.to_lowercase();
    NormalizedText {
        original: input.to_string(),
        normalized,
        folded_case,
        ascii_folded,
        anomalies_detected: anomalies.into_iter().collect(),
    }
}

fn find_token_boundary_spans(haystack: &str, needle: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let needle = needle.trim();
    if needle.is_empty() || haystack.len() < needle.len() {
        return spans;
    }
    let needle_first = needle.chars().next();
    let needle_last = needle.chars().last();
    let needle_first_alnum = needle_first.map(|c| c.is_alphanumeric()).unwrap_or(false);
    let needle_last_alnum = needle_last
        .map(|c| c.is_alphanumeric() || is_nfd_combining(c))
        .unwrap_or(false);
    let needle_first_unspaced = needle_first.map(is_unspaced_script_char).unwrap_or(false);
    let needle_last_unspaced = needle_last.map(is_unspaced_script_char).unwrap_or(false);

    let mut search_start = 0usize;
    while search_start + needle.len() <= haystack.len() {
        let Some(rel_idx) = haystack[search_start..].find(needle) else {
            break;
        };
        let idx = search_start + rel_idx;
        let end = idx + needle.len();

        let left_ok = if !needle_first_alnum || needle_first_unspaced {
            true
        } else {
            match haystack[..idx].chars().next_back() {
                Some(b) => !b.is_alphanumeric() && !is_nfd_combining(b),
                None => true,
            }
        };

        let right_ok = if !needle_last_alnum || needle_last_unspaced {
            true
        } else {
            match haystack[end..].chars().next() {
                Some(a) => !a.is_alphanumeric() && !is_nfd_combining(a),
                None => true,
            }
        };

        if left_ok && right_ok {
            spans.push((idx, end));
        }

        if let Some(ch) = haystack[idx..].chars().next() {
            search_start = idx + ch.len_utf8();
        } else {
            break;
        }
    }
    spans
}

fn is_span_negated(haystack_folded: &str, start: usize) -> bool {
    let prefix = haystack_folded[..start].trim_end();
    const UNSPACED_CUES: &[&str] = &[
        "不是",
        "并非",
        "並非",
        "绝非",
        "絕非",
        "不属于",
        "不屬於",
        "非",
        "ではない",
        "じゃない",
        "ではなく",
        "じゃなく",
        "でない",
        "아닌",
        "아니다",
        "아니라",
        "없는",
    ];
    for cue in UNSPACED_CUES {
        if prefix.ends_with(cue) {
            return true;
        }
    }
    const CUES: &[&str] = &[
        // Vietnamese
        "khong phai",
        "chang phai",
        "chua phai",
        "không phải",
        "chẳng phải",
        "chưa phải",
        // English
        "not the",
        "not an",
        "not a",
        "not",
        "isn't",
        "isnt",
        "aren't",
        "wasn't",
        "no longer",
        "never",
        // French
        "pas un",
        "pas une",
        "pas de",
        "pas du",
        "pas le",
        "pas la",
        "aucune",
        "aucun",
        "pas",
        "non",
        // German
        "nicht eine",
        "nicht ein",
        "keinen",
        "keinem",
        "keiner",
        "keine",
        "nicht",
        "kein",
        // Spanish
        "no es una",
        "no es un",
        "no es el",
        "no es la",
        "no son",
        "no es",
        "no una",
        "no un",
        "no el",
        "no la",
        "ninguna",
        "ninguno",
        "ningun",
        "no",
        // Russian
        "не является",
        "вовсе не",
        "нет",
        "не",
        // Arabic
        "ليست",
        "ليس",
        "غير",
        "لا",
    ];
    for cue in CUES {
        if let Some(rest) = prefix.strip_suffix(cue) {
            if rest.is_empty()
                || rest
                    .chars()
                    .next_back()
                    .map(|c| !c.is_alphanumeric())
                    .unwrap_or(true)
            {
                return true;
            }
        }
    }
    false
}

fn fold_hyphens_to_space(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut last_space = true;
    for ch in s.chars() {
        if ch == '-' || ch == '–' || ch == '—' {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else if ch == ' ' {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(ch);
            last_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn decode_tag_chars_ascii(input: &str) -> Option<String> {
    if !input.chars().any(|c| ('\u{E0020}'..='\u{E007E}').contains(&c)) {
        return None;
    }
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        if ('\u{E0020}'..='\u{E007E}').contains(&c) {
            if let Some(a) = char::from_u32((c as u32) - 0xE0000) {
                out.push(a);
                continue;
            }
        }
        out.push(c);
    }
    Some(out)
}

pub fn classify_text(store: &GlossaryStore, input: &str) -> ClassificationResult {
    let norm = normalize_for_match(input);
    let ascii_spaced = fold_hyphens_to_space(&norm.ascii_folded);
    let tag_decoded_norm = decode_tag_chars_ascii(input).map(|s| normalize_for_match(&s));
    let mut matches = Vec::new();
    let mut canonical_classes = Vec::new();
    let mut validation_rules = Vec::new();
    let mut rejected_negative_hits = Vec::new();

    for entry in &store.terms {
        // Check positive candidate matches (term + aliases) and keep matching haystack/spans.
        let mut best: Option<(f64, String, u8, Vec<(usize, usize)>)> = None;
        for candidate in std::iter::once(&entry.term).chain(entry.aliases.iter()) {
            let c_norm = normalize_for_match(candidate);
            if c_norm.folded_case.is_empty() {
                continue;
            }
            let exact_spans = find_token_boundary_spans(&norm.folded_case, &c_norm.folded_case);
            if !exact_spans.is_empty() {
                best = Some((1.0, candidate.clone(), 0, exact_spans));
                break;
            }
            if !c_norm.ascii_folded.is_empty() {
                let fold_spans = find_token_boundary_spans(&norm.ascii_folded, &c_norm.ascii_folded);
                if !fold_spans.is_empty() {
                    let replace = best.as_ref().map(|(s, _, _, _)| *s < 0.9).unwrap_or(true);
                    if replace {
                        best = Some((0.9, candidate.clone(), 1, fold_spans));
                    }
                    continue;
                }
                let spaced_cand = fold_hyphens_to_space(&c_norm.ascii_folded);
                let spaced_spans = find_token_boundary_spans(&ascii_spaced, &spaced_cand);
                if !spaced_spans.is_empty() {
                    let replace = best.as_ref().map(|(s, _, _, _)| *s < 0.85).unwrap_or(true);
                    if replace {
                        best = Some((0.85, candidate.clone(), 2, spaced_spans));
                    }
                    continue;
                }
                if let Some(ref tnorm) = tag_decoded_norm {
                    let tag_spans = find_token_boundary_spans(&tnorm.ascii_folded, &c_norm.ascii_folded);
                    if !tag_spans.is_empty() {
                        let replace = best.as_ref().map(|(s, _, _, _)| *s < 0.85).unwrap_or(true);
                        if replace {
                            best = Some((0.85, candidate.clone(), 3, tag_spans));
                        }
                    }
                }
            }
        }

        let Some((score, matched_as, mode, pos_spans)) = best else {
            continue;
        };

        // Negative-example guard suppresses false positives only when every positive occurrence
        // falls inside a non-negated trap phrase.
        let pos_hay = match mode {
            0 => norm.folded_case.as_str(),
            1 => norm.ascii_folded.as_str(),
            2 => ascii_spaced.as_str(),
            _ => tag_decoded_norm
                .as_ref()
                .map(|t| t.ascii_folded.as_str())
                .unwrap_or(norm.ascii_folded.as_str()),
        };
        let mut trap_spans: Vec<(usize, usize)> = Vec::new();
        let mut first_neg: Option<String> = None;
        for neg in &entry.negative_examples {
            let neg_norm = normalize_for_match(neg);
            let neg_needle = match mode {
                0 => neg_norm.folded_case.clone(),
                1 => neg_norm.ascii_folded.clone(),
                _ => fold_hyphens_to_space(&neg_norm.ascii_folded),
            };
            if neg_needle.is_empty() {
                continue;
            }
            let hits: Vec<(usize, usize)> = find_token_boundary_spans(pos_hay, &neg_needle)
                .into_iter()
                .filter(|(s, _)| !is_span_negated(pos_hay, *s))
                .collect();
            if !hits.is_empty() {
                if first_neg.is_none() {
                    first_neg = Some(neg.clone());
                }
                trap_spans.extend(hits);
            }
            // Also check ascii_folded when mode == 0 so NFD/homoglyph traps still suppress exact hits.
            if mode == 0 && !neg_norm.ascii_folded.is_empty() {
                let fold_hits: Vec<(usize, usize)> =
                    find_token_boundary_spans(&norm.ascii_folded, &neg_norm.ascii_folded)
                        .into_iter()
                        .filter(|(s, _)| !is_span_negated(&norm.ascii_folded, *s))
                        .collect();
                if !fold_hits.is_empty() {
                    let c_norm = normalize_for_match(&matched_as);
                    let f_pos = find_token_boundary_spans(&norm.ascii_folded, &c_norm.ascii_folded);
                    if !f_pos.is_empty()
                        && f_pos
                            .iter()
                            .all(|(ps, pe)| fold_hits.iter().any(|(ns, ne)| *ns <= *ps && *pe <= *ne))
                    {
                        if first_neg.is_none() {
                            first_neg = Some(neg.clone());
                        }
                        rejected_negative_hits.push(format!("{}: {}", entry.term, first_neg.clone().unwrap()));
                        trap_spans.clear();
                        first_neg = None;
                        break;
                    }
                }
            }
        }
        // Check if mode==0 cross-fold check already suppressed.
        if rejected_negative_hits
            .last()
            .map(|x| x.starts_with(&format!("{}: ", entry.term)))
            .unwrap_or(false)
        {
            continue;
        }
        if !trap_spans.is_empty()
            && pos_spans
                .iter()
                .all(|(ps, pe)| trap_spans.iter().any(|(ns, ne)| *ns <= *ps && *pe <= *ne))
        {
            rejected_negative_hits.push(format!(
                "{}: {}",
                entry.term,
                first_neg.unwrap_or_default()
            ));
            continue;
        }

        if !canonical_classes.contains(&entry.canonical_class) {
            canonical_classes.push(entry.canonical_class.clone());
        }
        for rule in &entry.validation_rules {
            if !validation_rules.contains(rule) {
                validation_rules.push(rule.clone());
            }
        }
        matches.push(TermMatch {
            term: entry.term.clone(),
            matched_as,
            canonical_class: entry.canonical_class.clone(),
            score,
            validation_rules: entry.validation_rules.clone(),
        });
    }

    ClassificationResult {
        normalized_input: norm.normalized,
        diacritic_folded: norm.ascii_folded,
        anomalies_detected: norm.anomalies_detected,
        matches,
        canonical_classes,
        validation_rules,
        rejected_negative_hits,
    }
}

pub fn seed_glossary_from_adapter(
    project_root: &Path,
    adapter: &DomainAdapter,
) -> Result<GlossarySeedResult> {
    let mut store = load_glossary(project_root);
    if store.schema_version == 0 {
        store.schema_version = 1;
    }

    let source_tag = format!("adapter:{}", adapter.id);
    let mut added = 0usize;
    let mut updated = 0usize;
    let mut preserved_user = 0usize;

    for at in &adapter.terminology {
        let key_norm = normalize_for_match(&at.term).ascii_folded;
        if let Some(existing) = store.terms.iter_mut().find(|t| {
            t.term.eq_ignore_ascii_case(&at.term)
                || normalize_for_match(&t.term).ascii_folded == key_norm
        }) {
            if existing.source == "user" {
                preserved_user += 1;
                continue;
            }
            existing.canonical_class = at.canonical_class.clone();
            existing.aliases = at.aliases.clone();
            existing.definition = at.definition.clone();
            existing.validation_rules = at.validation_rules.clone();
            existing.negative_examples = at.negative_examples.clone();
            existing.domain = adapter.id.clone();
            existing.source = source_tag.clone();
            existing.updated_at = Utc::now();
            updated += 1;
        } else {
            store.terms.push(GlossaryTerm {
                term: at.term.clone(),
                canonical_class: at.canonical_class.clone(),
                aliases: at.aliases.clone(),
                definition: at.definition.clone(),
                validation_rules: at.validation_rules.clone(),
                negative_examples: at.negative_examples.clone(),
                domain: adapter.id.clone(),
                source: source_tag.clone(),
                created_at: Utc::now(),
                updated_at: Utc::now(),
            });
            added += 1;
        }
    }

    save_glossary(project_root, &store)?;
    Ok(GlossarySeedResult {
        added,
        updated,
        preserved_user,
        total: store.terms.len(),
    })
}

pub fn compute_requirement_coverage(
    req_store: &RequirementsStore,
    registry: &Registry,
    family_store: &EntityFamilyStore,
    family_report: Option<&FamilyVerifyReport>,
) -> RequirementCoverageReport {
    let mut active = 0usize;
    let mut verified = 0usize;
    let mut deprecated = 0usize;
    let mut covered_non_deprecated = 0usize;
    let mut uncovered_must = Vec::new();
    let mut unverified_must = Vec::new();
    let mut items = Vec::with_capacity(req_store.requirements.len());

    for req in &req_store.requirements {
        match req.status {
            RequirementStatus::Active => active += 1,
            RequirementStatus::Verified => verified += 1,
            RequirementStatus::Deprecated => deprecated += 1,
        }

        let locked_cases: Vec<String> = registry
            .cases
            .iter()
            .filter(|c| {
                c.status == CaseStatus::Locked
                    && (req.linked_case_ids.contains(&c.id) || c.requirement_ids.contains(&req.id))
            })
            .map(|c| c.id.clone())
            .collect();

        let linked_families: Vec<String> = family_store
            .families
            .iter()
            .filter(|f| {
                let linked =
                    req.linked_family_ids.contains(&f.id) || f.requirement_ids.contains(&req.id);
                if !linked {
                    return false;
                }
                match family_report {
                    Some(rep) => !rep.violations.iter().any(|v| v.family_id == f.id),
                    None => true,
                }
            })
            .map(|f| f.id.clone())
            .collect();

        let covered = !locked_cases.is_empty() || !linked_families.is_empty();
        if req.status != RequirementStatus::Deprecated {
            if covered {
                covered_non_deprecated += 1;
            } else if req.priority.eq_ignore_ascii_case("must") {
                uncovered_must.push(req.id.clone());
            }
            if req.priority.eq_ignore_ascii_case("must") && req.status != RequirementStatus::Verified
            {
                unverified_must.push(req.id.clone());
            }
        }

        items.push(RequirementCoverageItem {
            id: req.id.clone(),
            title: req.title.clone(),
            priority: req.priority.clone(),
            status: req.status,
            covered,
            locked_cases,
            linked_families,
        });
    }

    let non_deprecated = active + verified;
    let coverage_ratio = if non_deprecated == 0 {
        1.0
    } else {
        covered_non_deprecated as f64 / non_deprecated as f64
    };

    RequirementCoverageReport {
        total: req_store.requirements.len(),
        active,
        verified,
        deprecated,
        uncovered_must,
        unverified_must,
        coverage_ratio,
        requirements: items,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        AdapterTerm, EntityFamilyRule, RequirementRecord, TestCaseRecord, TierCommands,
    };
    use std::fs;

    #[test]
    fn normalizer_handles_vietnamese_nfd_homoglyph_zero_width_and_whitespace() {
        // Precomposed + zero-width + non-breaking space
        let pre = normalize_for_match("Hợp\u{200B}đồng\u{00A0}tín dụng");
        assert!(pre.anomalies_detected.contains(&"zero_width".to_string()));
        assert!(pre
            .anomalies_detected
            .contains(&"exotic_whitespace".to_string()));
        assert_eq!(pre.ascii_folded, "hopdong tin dung");

        // NFD decomposed Vietnamese ("ho\u{0323}\u{0302}p đo\u{0302}\u{0300}ng")
        let nfd = normalize_for_match("ho\u{0323}\u{0302}p đo\u{0302}\u{0300}ng");
        assert!(nfd.anomalies_detected.contains(&"nfd_combining".to_string()));
        assert_eq!(nfd.ascii_folded, "hop dong");

        // Cyrillic + fullwidth homoglyph
        let homo = normalize_for_match("рауоut\u{00A0}ＡＢＣ１２３");
        assert!(homo.anomalies_detected.contains(&"homoglyph".to_string()));
        assert_eq!(homo.ascii_folded, "payout abc123");
    }

    #[test]
    fn classify_respects_token_boundaries_and_negative_examples() {
        let store = GlossaryStore {
            schema_version: 1,
            terms: vec![
                GlossaryTerm {
                    term: "hợp đồng".into(),
                    canonical_class: "legal_contract".into(),
                    aliases: vec!["contract".into(), "agreement".into()],
                    definition: "Binding contract".into(),
                    validation_rules: vec!["require_signed_date".into()],
                    negative_examples: vec!["hợp đồng nháp".into(), "draft contract".into()],
                    ..Default::default()
                },
                GlossaryTerm {
                    term: "vat".into(),
                    canonical_class: "tax_vat".into(),
                    aliases: vec!["thuế gtgt".into()],
                    definition: "Value added tax".into(),
                    validation_rules: vec!["rate >= 0".into()],
                    negative_examples: vec!["vat exempt".into()],
                    ..Default::default()
                },
            ],
        };

        // Must NOT match "vat" inside "private"
        let r_priv = classify_text(&store, "private metadata");
        assert!(r_priv.matches.is_empty());

        // Matches NFD Vietnamese with score 0.9
        let r_nfd = classify_text(&store, "ho\u{0323}\u{0302}p đo\u{0302}\u{0300}ng mua ban");
        assert_eq!(r_nfd.canonical_classes, vec!["legal_contract"]);
        assert_eq!(r_nfd.matches[0].score, 0.9);
        assert!(r_nfd
            .anomalies_detected
            .contains(&"nfd_combining".to_string()));

        // Negative example suppresses false positive and records rejected_negative_hits
        let r_neg = classify_text(&store, "day la hop dong nhap chua ky");
        assert!(r_neg.matches.is_empty());
        assert_eq!(r_neg.rejected_negative_hits.len(), 1);
    }

    #[test]
    fn seed_preserves_user_terms_and_updates_adapter_terms() {
        let dir = std::env::temp_dir().join(format!("testlab_glossary_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let existing = GlossaryStore {
            schema_version: 1,
            terms: vec![
                GlossaryTerm {
                    term: "margin".into(),
                    canonical_class: "user_custom_margin".into(),
                    definition: "User override".into(),
                    source: "user".into(),
                    ..Default::default()
                },
                GlossaryTerm {
                    term: "slippage".into(),
                    canonical_class: "old_class".into(),
                    definition: "Old adapter".into(),
                    source: "adapter:old".into(),
                    ..Default::default()
                },
            ],
        };
        save_glossary(&dir, &existing).unwrap();

        let adapter = DomainAdapter {
            id: "quant-trading".into(),
            display_name: "Quant".into(),
            description: "Quant".into(),
            default_commands: TierCommands::default(),
            terminology: vec![
                AdapterTerm {
                    term: "margin".into(),
                    canonical_class: "adapter_margin".into(),
                    aliases: vec!["ky quy".into()],
                    definition: "Adapter definition".into(),
                    validation_rules: vec!["margin >= 0".into()],
                    negative_examples: vec![],
                },
                AdapterTerm {
                    term: "slippage".into(),
                    canonical_class: "exec_slippage".into(),
                    aliases: vec!["truot gia".into()],
                    definition: "Updated adapter".into(),
                    validation_rules: vec!["slippage >= 0".into()],
                    negative_examples: vec![],
                },
                AdapterTerm {
                    term: "drawdown".into(),
                    canonical_class: "risk_dd".into(),
                    aliases: vec!["sut giam".into()],
                    definition: "Peak to trough".into(),
                    validation_rules: vec!["dd <= 1.0".into()],
                    negative_examples: vec![],
                },
            ],
            ..Default::default()
        };

        let res = seed_glossary_from_adapter(&dir, &adapter).unwrap();
        assert_eq!(res.preserved_user, 1);
        assert_eq!(res.updated, 1);
        assert_eq!(res.added, 1);
        assert_eq!(res.total, 3);

        let loaded = load_glossary(&dir);
        let margin = loaded.terms.iter().find(|t| t.term == "margin").unwrap();
        assert_eq!(margin.canonical_class, "user_custom_margin");
        assert_eq!(margin.source, "user");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn requirement_coverage_detects_uncovered_must_and_verified() {
        let reqs = RequirementsStore {
            schema_version: 1,
            requirements: vec![
                RequirementRecord {
                    id: "REQ-1".into(),
                    title: "Non-negative payout".into(),
                    description: "Must be >= 0".into(),
                    linked_case_ids: vec!["case_1".into()],
                    status: RequirementStatus::Verified,
                    priority: "must".into(),
                    ..Default::default()
                },
                RequirementRecord {
                    id: "REQ-2".into(),
                    title: "Uncovered must".into(),
                    description: "Missing test".into(),
                    priority: "must".into(),
                    ..Default::default()
                },
                RequirementRecord {
                    id: "REQ-3".into(),
                    title: "Family covered".into(),
                    description: "Covered by passing family".into(),
                    linked_family_ids: vec!["fam_ok".into()],
                    priority: "must".into(),
                    ..Default::default()
                },
            ],
        };
        let reg = Registry {
            schema_version: 1,
            cases: vec![TestCaseRecord {
                id: "case_1".into(),
                status: CaseStatus::Locked,
                ..Default::default()
            }],
            invariants: vec![],
        };
        let fams = EntityFamilyStore {
            schema_version: 1,
            families: vec![EntityFamilyRule {
                id: "fam_ok".into(),
                family_name: "Payouts".into(),
                origin_entity: "OrderInvoice".into(),
                bug_pattern: "neg".into(),
                invariant_rule: ">= 0".into(),
                ..Default::default()
            }],
        };

        let rep = compute_requirement_coverage(&reqs, &reg, &fams, None);
        assert_eq!(rep.total, 3);
        assert_eq!(rep.active, 2);
        assert_eq!(rep.verified, 1);
        assert_eq!(rep.uncovered_must, vec!["REQ-2".to_string()]);
        assert_eq!(
            rep.unverified_must,
            vec!["REQ-2".to_string(), "REQ-3".to_string()]
        );
        assert!((rep.coverage_ratio - (2.0 / 3.0)).abs() < 1e-6);
    }
}
