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
fn map_kangxi_radical(c: char) -> Option<char> {
    const KANGXI_RADICALS: [char; 214] = [
        '一', '丨', '丶', '丿', '乙', '亅', '二', '亠', '人', '儿', '入', '八', '冂', '冖', '冫', '几',
        '凵', '刀', '力', '勹', '匕', '匚', '匸', '十', '卜', '卩', '厂', '厶', '又', '口', '囗', '土',
        '士', '夂', '夊', '夕', '大', '女', '子', '宀', '寸', '小', '尢', '尸', '屮', '山', '巛', '工',
        '己', '巾', '干', '幺', '广', '廴', '廾', '弋', '弓', '彐', '彡', '彳', '心', '戈', '戶', '手',
        '支', '攴', '文', '斗', '斤', '方', '无', '日', '曰', '月', '木', '欠', '止', '歹', '殳', '毋',
        '比', '毛', '氏', '气', '水', '火', '爪', '父', '爻', '爿', '片', '牙', '牛', '犬', '玄', '玉',
        '瓜', '瓦', '甘', '生', '用', '田', '疋', '疒', '癶', '白', '皮', '皿', '目', '矛', '矢', '石',
        '示', '禸', '禾', '穴', '立', '竹', '米', '糸', '缶', '网', '羊', '羽', '老', '而', '耒', '耳',
        '聿', '肉', '臣', '自', '至', '臼', '舌', '舛', '舟', '艮', '色', '艸', '虍', '虫', '血', '行',
        '衣', '襾', '見', '角', '言', '谷', '豆', '豕', '豸', '貝', '赤', '走', '足', '身', '車', '辛',
        '辰', '辵', '邑', '酉', '釆', '里', '金', '長', '門', '阜', '隶', '隹', '雨', '靑', '非', '面',
        '革', '韋', '韭', '音', '頁', '風', '飛', '食', '首', '香', '馬', '骨', '高', '髟', '鬥', '鬯',
        '鬲', '鬼', '魚', '鳥', '鹵', '鹿', '麥', '麻', '黃', '黍', '黑', '黹', '黽', '鼎', '鼓', '鼠',
        '鼻', '齊', '齒', '龍', '龜', '龠',
    ];
    let cp = c as u32;
    if (0x2F00..=0x2FD5).contains(&cp) {
        return Some(KANGXI_RADICALS[(cp - 0x2F00) as usize]);
    }
    match c {
        '\u{2E9F}' => Some('母'),
        '\u{2EF3}' => Some('龟'),
        _ => None,
    }
}

/// Composes Unicode Hangul conjoining Jamo (L+V, L+V+T, LV+T) into NFC Hangul Syllables (U+AC00..=U+D7A3).
fn compose_hangul_jamo(s: &str) -> (String, bool) {
    const S_BASE: u32 = 0xAC00;
    const L_BASE: u32 = 0x1100;
    const V_BASE: u32 = 0x1161;
    const T_BASE: u32 = 0x11A7;
    const V_COUNT: u32 = 21;
    const T_COUNT: u32 = 28;
    const N_COUNT: u32 = V_COUNT * T_COUNT; // 588
    const L_COUNT: u32 = 19;
    const S_COUNT: u32 = L_COUNT * N_COUNT; // 11172

    if !s.chars().any(|c| matches!(c as u32, 0x1100..=0x1112 | 0x1161..=0x1175 | 0x11A8..=0x11C2)) {
        return (s.to_string(), false);
    }
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut changed = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i] as u32;
        if (L_BASE..L_BASE + L_COUNT).contains(&c) && i + 1 < chars.len() {
            let v = chars[i + 1] as u32;
            if (V_BASE..V_BASE + V_COUNT).contains(&v) {
                let l_idx = c - L_BASE;
                let v_idx = v - V_BASE;
                let mut s_val = S_BASE + (l_idx * V_COUNT + v_idx) * T_COUNT;
                i += 2;
                if i < chars.len() {
                    let t = chars[i] as u32;
                    if (T_BASE + 1..T_BASE + T_COUNT).contains(&t) {
                        s_val += t - T_BASE;
                        i += 1;
                    }
                }
                if let Some(comp) = char::from_u32(s_val) {
                    out.push(comp);
                    changed = true;
                    continue;
                }
            }
        } else if (S_BASE..S_BASE + S_COUNT).contains(&c)
            && (c - S_BASE) % T_COUNT == 0
            && i + 1 < chars.len()
        {
            let t = chars[i + 1] as u32;
            if (T_BASE + 1..T_BASE + T_COUNT).contains(&t) {
                if let Some(comp) = char::from_u32(c + (t - T_BASE)) {
                    out.push(comp);
                    changed = true;
                    i += 2;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    (out, changed)
}

#[inline]
fn map_latin_to_cyrillic(c: char) -> Option<char> {
    match c {
        'a' => Some('а'), 'A' => Some('А'),
        'B' => Some('В'),
        'c' => Some('с'), 'C' => Some('С'),
        'e' => Some('е'), 'E' => Some('Е'),
        'H' => Some('Н'),
        'i' => Some('і'), 'I' => Some('І'),
        'j' => Some('ј'), 'J' => Some('Ј'),
        'k' => Some('к'), 'K' => Some('К'),
        'M' => Some('М'),
        'o' => Some('о'), 'O' => Some('О'),
        'p' => Some('р'), 'P' => Some('Р'),
        's' => Some('ѕ'), 'S' => Some('Ѕ'),
        'T' => Some('Т'),
        'x' => Some('х'), 'X' => Some('Х'),
        'y' => Some('у'), 'Y' => Some('У'),
        _ => None,
    }
}

/// Folds Latin lookalikes into Cyrillic only inside mixed-script Cyrillic+Latin tokens,
/// so both "дoгoвop" and "rеfund" match their true script while pure Russian/English stay intact.
fn fold_mixed_tokens_to_cyrillic(input: &str) -> Option<String> {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut changed = false;
    let mut i = 0;
    while i < chars.len() {
        let mut j = i;
        while j < chars.len() && (chars[j] == ' ' || is_exotic_whitespace(chars[j])) {
            out.push(if is_exotic_whitespace(chars[j]) { ' ' } else { chars[j] });
            j += 1;
        }
        let mut k = j;
        let mut has_cyr = false;
        let mut has_lat = false;
        while k < chars.len() && chars[k] != ' ' && !is_exotic_whitespace(chars[k]) {
            let c = chars[k];
            if !is_zero_width(c) {
                if ('\u{0400}'..='\u{04FF}').contains(&c) {
                    has_cyr = true;
                } else if is_latin_letter(c) {
                    has_lat = true;
                }
            }
            k += 1;
        }
        for &c in &chars[j..k] {
            if is_zero_width(c) || is_nfd_combining(c) {
                continue;
            }
            if has_cyr && has_lat {
                if let Some(cyr) = map_latin_to_cyrillic(c) {
                    out.push(cyr);
                    changed = true;
                    continue;
                }
            }
            out.push(c);
        }
        i = k;
    }
    if changed { Some(out.to_lowercase()) } else { None }
}

#[inline]
fn map_homoglyph(c: char) -> Option<char> {
    if let Some(kx) = map_kangxi_radical(c) {
        return Some(kx);
    }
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
        if ch == '\u{00AD}' {
            anomalies.insert("zero_width".to_string());
            if let Some(&next_ch) = chars.get(idx + 1) {
                if next_ch.is_uppercase() && !last_was_space {
                    normalized.push(' ');
                    ascii_folded.push(' ');
                    last_was_space = true;
                }
            }
            continue;
        }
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
        // Greek lowercase beta inside a Latin token spoofs German sharp-s (e.g. "Groβe Straβe").
        if ch == 'β' && token_has_latin[idx] {
            anomalies.insert("homoglyph".to_string());
            normalized.push('ß');
            ascii_folded.push_str("ss");
            continue;
        }
        let mapped = if allow_fold {
            if let Some(h) = map_homoglyph(ch) {
                let is_cjk_fw_punct = matches!(ch, '！' | '（' | '）' | '，' | '：' | '；' | '？');
                if !is_cjk_fw_punct || token_has_latin[idx] {
                    anomalies.insert("homoglyph".to_string());
                }
                h
            } else {
                ch
            }
        } else {
            ch
        };

        // Strip Arabic tatweel/kashida and tashkeel combining marks from both normalized and ascii_folded
        // so vocalized/elongated Arabic words match their canonical root cleanly.
        if mapped == '\u{0640}' {
            anomalies.insert("zero_width".to_string());
            continue;
        }
        if matches!(mapped as u32, 0x064B..=0x065F | 0x0670 | 0x06D6..=0x06ED) {
            anomalies.insert("nfd_combining".to_string());
            continue;
        }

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

    let (normalized, jamo_n) = compose_hangul_jamo(&normalized);
    let (ascii_folded, jamo_a) = compose_hangul_jamo(&ascii_folded);
    if jamo_n || jamo_a {
        anomalies.insert("nfd_combining".to_string());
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
            let before = &haystack[..idx];
            match before.chars().next_back() {
                Some(b) if !b.is_alphanumeric() && !is_nfd_combining(b) => true,
                None => true,
                _ => {
                    // Allow Arabic definite article clitics (`ال`, `وال`, `بال`, `كال`, `لال`, `فال`)
                    // right before an Arabic word (>= 3 chars) at a word boundary.
                    let is_ar_needle = needle.chars().all(|c| {
                        ('\u{0600}'..='\u{06FF}').contains(&c) || c.is_whitespace()
                    }) && needle.chars().count() >= 3;
                    is_ar_needle
                        && ["وال", "بال", "كال", "لال", "فال", "ال", "و", "ف"].iter().any(|pfx| {
                            if let Some(rest) = before.strip_suffix(pfx) {
                                rest.is_empty()
                                    || rest
                                        .chars()
                                        .next_back()
                                        .map(|c| !c.is_alphanumeric() && !is_nfd_combining(c))
                                        .unwrap_or(true)
                            } else {
                                false
                            }
                        })
                }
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

fn is_span_draft_negated(haystack_folded: &str, start: usize, end: usize) -> bool {
    let prefix = haystack_folded[..start].trim_end_matches(|c: char| {
        c.is_whitespace() || matches!(c, ':' | '-' | ',' | '—')
    });
    const DRAFT_CUES: &[&str] = &[
        // Spanish
        "borrador sin firmar de",
        "borrador de",
        "sin firmar de",
        "borrador",
        "sin firmar",
        "cancelado",
        "cancelada",
        "anulado",
        "anulada",
        // French
        "faux",
        "projet de",
        "brouillon de",
        "projet",
        "brouillon",
        // Russian
        "неподписанный черновик",
        "не подписан",
        "неподписанный",
        "черновик",
        "отменен",
        "отменён",
        // Korean
        "가짜",
        // Arabic
        "نموذج",
        "لا يوجد",
        "غير موقع",
        "مسودة",
        "ملغى",
        "ملغي",
        "باطل",
    ];
    for cue in DRAFT_CUES {
        if let Some(rest) = prefix.strip_suffix(cue) {
            if rest.is_empty()
                || rest
                    .chars()
                    .next_back()
                    .map(|c| !c.is_alphanumeric())
                    .unwrap_or(true)
            {
                return !is_span_negated(prefix, rest.len());
            }
        }
    }
    // Check short suffix invalidity/draft/forged qualifiers right after the matched term.
    let suffix = haystack_folded.get(end..).unwrap_or("").trim_start();
    const DRAFT_SUFFIX_CUES: &[&str] = &[
        // French
        "fictif",
        "fictive",
        "annulé",
        "annule",
        "annulée",
        "annulee",
        "sans valeur",
        "non signé",
        "non signe",
        // Arabic
        "تجريبي",
        "تجريبية",
        "مزور",
        "مزورة",
        "غير ملزم",
        "غير ملزمة",
        "باطل",
        "باطلة",
        "ملغى",
        "ملغي",
        "وهمي",
        "وهمية",
        // Spanish / Russian / English
        "ficticio",
        "anulado",
        "cancelado",
        "не заключен",
        "не заключён",
        "недействителен",
        "недействительна",
        "недействительный",
        "расторгнут",
        "расторгнута",
        "не подписана",
        "не подписано",
        "не подписан",
        "не имеет юридической силы",
        "фиктивный",
        "forged",
        "fictitious",
        "non-binding",
        // Japanese
        "(案)",
        "（案）",
        "の草案",
        "草案",
        "下書き",
        "ドラフト",
        "は見本",
        "見本",
        "テンプレート",
        "法的効力なし",
        // Korean
        "이 아닙니다",
        "가 아닙니다",
        "이 아니라",
        "가 아니라",
        "은 아니다",
        "는 아니다",
        "이 아닌",
        "가 아닌",
        "아닙니다",
    ];
    for cue in DRAFT_SUFFIX_CUES {
        if let Some(rest) = suffix.strip_prefix(cue) {
            let cue_ends_punct = cue
                .chars()
                .next_back()
                .map(|c| !c.is_alphanumeric() || is_unspaced_script_char(c))
                .unwrap_or(false);
            if cue_ends_punct
                || rest.is_empty()
                || rest
                    .chars()
                    .next()
                    .map(|c| !c.is_alphanumeric())
                    .unwrap_or(true)
            {
                return true;
            }
        }
    }
    false
}

fn is_contextual_homograph_or_place_fp(
    haystack_folded: &str,
    start: usize,
    end: usize,
    term_folded: &str,
) -> bool {
    if term_folded.is_empty() {
        return false;
    }
    let before = &haystack_folded[..start];
    let after = haystack_folded.get(end..).unwrap_or("");
    if (term_folded == "灵石" || term_folded == "靈石")
        && (after.starts_with('矿')
            || after.starts_with('礦')
            || after.starts_with('县')
            || after.starts_with('縣')
            || after.starts_with('镇')
            || after.starts_with('鎮')
            || after.starts_with('市')
            || after.starts_with('区')
            || after.starts_with('區')
            || after.starts_with('乡')
            || after.starts_with('鄉')
            || after.starts_with('村'))
    {
        return true;
    }
    if term_folded == "마석" && before.ends_with('연') {
        return true;
    }
    let is_hangul = term_folded
        .chars()
        .all(|c| ('\u{AC00}'..='\u{D7A3}').contains(&c));
    if is_hangul {
        const KO_ATTACHED_SFX: &[&str] = &[
            "역", "시장", "동", "시", "군", "구", "로", "길", "터미널", "광산", "광맥", "채굴장",
        ];
        if KO_ATTACHED_SFX.iter().any(|s| after.starts_with(s)) {
            return true;
        }
        let after_ws = after.trim_start();
        const KO_SPACE_SFX: &[&str] = &[
            "중앙시장",
            "시장",
            "역",
            "출구",
            "터미널",
            "공원",
            "아파트",
            "초등학교",
            "중학교",
            "고등학교",
        ];
        if KO_SPACE_SFX.iter().any(|s| after_ws.starts_with(s)) {
            return true;
        }
    }
    if term_folded == "สัญญา" && after.starts_with('ณ') {
        return true;
    }
    if term_folded == "عقد" {
        let win: String = after.trim_start().chars().take(24).collect();
        const AR_COLLOCATES: &[&str] = &[
            "لؤلؤ",
            "ذهب",
            "فضة",
            "ماس",
            "الماس",
            "خرز",
            "مرجان",
            "كامل من",
            "كامل دون",
            "كامل بدون",
            "من الزمن",
            "من الزمان",
            "من الغياب",
            "من السنين",
            "من السنوات",
        ];
        if AR_COLLOCATES.iter().any(|c| win.contains(c)) {
            return true;
        }
        let b_trim = before.trim_end();
        const AR_DECADE_BEFORE: &[&str] = &[
            "أكثر من",
            "اكثر من",
            "منذ",
            "قبل",
            "خلال",
            "بعد",
            "على مدى",
            "طوال",
            "مر",
            "مضى",
        ];
        if AR_DECADE_BEFORE.iter().any(|p| b_trim.ends_with(p)) {
            return true;
        }
    }
    false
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
        "没有",
        "沒有",
        "并没有任何",
        "並沒有任何",
        "不含",
        "不包含",
        "不存在",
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
        "n'est pas une",
        "n'est pas un",
        "n'est pas la",
        "n'est pas le",
        "n'est pas",
        "non une",
        "non un",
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
        "nicht an die",
        "nicht an den",
        "nicht an der",
        "nicht eine",
        "nicht ein",
        "keinen",
        "keinem",
        "keiner",
        "keine",
        "nicht",
        "kein",
        // Spanish
        "borrador sin firmar de",
        "borrador de",
        "borrador",
        "sin firmar",
        "cancelado",
        "cancelada",
        "anulado",
        "anulada",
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
        "неподписанный черновик",
        "не подписан",
        "неподписанный",
        "черновик",
        "отменен",
        "отменён",
        "проект",
        "не является",
        "вовсе не",
        "нет",
        "не",
        // Korean
        "가짜",
        // Arabic (incl. `و`/`ف` clitic prefixes like `وليست`, `وليس`, `ولا`, `وغير`)
        "لا يوجد",
        "غير موقع",
        "مسودة",
        "ملغى",
        "ملغي",
        "باطل",
        "وليست",
        "وليس",
        "وغير",
        "ولا",
        "فليست",
        "فليس",
        "فلا",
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
    // W9-08: Allow optional 1-word modifier gap for `aucun` / `а не` / `не` before nouns
    // (e.g. "а не подписанный договор", "aucun faux contrat").
    let words: Vec<&str> = prefix.split_whitespace().collect();
    if words.len() >= 2 {
        let prev = words[words.len() - 2];
        if matches!(prev, "aucun" | "aucune" | "не") {
            return true;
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

pub(crate) fn decode_tag_chars_ascii(input: &str) -> Option<String> {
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

fn compact_unspaced_spaces(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    for (i, &c) in chars.iter().enumerate() {
        if c == ' ' {
            let prev_u = i > 0 && chars[..i].iter().rev().find(|x| **x != ' ').map(|x| is_unspaced_script_char(*x)).unwrap_or(false);
            let next_u = chars[i + 1..].iter().find(|x| **x != ' ').map(|x| is_unspaced_script_char(*x)).unwrap_or(false);
            if prev_u && next_u {
                continue;
            }
        }
        out.push(c);
    }
    out
}

pub fn classify_text(store: &GlossaryStore, input: &str) -> ClassificationResult {
    let norm = normalize_for_match(input);
    let ascii_spaced = fold_hyphens_to_space(&norm.ascii_folded);
    let unspaced_compact = compact_unspaced_spaces(&norm.folded_case);
    let tag_decoded_norm = decode_tag_chars_ascii(input).map(|s| normalize_for_match(&s));
    let cyrillic_folded = fold_mixed_tokens_to_cyrillic(input);
    let mut anomalies_out = norm.anomalies_detected.clone();
    if cyrillic_folded.is_some() && !anomalies_out.iter().any(|a| a == "homoglyph") {
        anomalies_out.push("homoglyph".to_string());
    }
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
                if c_norm.folded_case.chars().any(is_unspaced_script_char)
                    && !c_norm.folded_case.contains(' ')
                {
                    let c_spans = find_token_boundary_spans(&unspaced_compact, &c_norm.folded_case);
                    if !c_spans.is_empty() {
                        let replace = best.as_ref().map(|(s, _, _, _)| *s < 0.85).unwrap_or(true);
                        if replace {
                            best = Some((0.85, candidate.clone(), 5, c_spans));
                        }
                        continue;
                    }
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
                if let Some(ref cf) = cyrillic_folded {
                    let cand_low = candidate.to_lowercase();
                    if cand_low.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c)) {
                        let cyr_spans = find_token_boundary_spans(cf, &cand_low);
                        if !cyr_spans.is_empty() {
                            let replace = best.as_ref().map(|(s, _, _, _)| *s < 0.9).unwrap_or(true);
                            if replace {
                                best = Some((0.9, candidate.clone(), 4, cyr_spans));
                            }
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
            3 => tag_decoded_norm
                .as_ref()
                .map(|t| t.ascii_folded.as_str())
                .unwrap_or(norm.ascii_folded.as_str()),
            5 => unspaced_compact.as_str(),
            _ => cyrillic_folded.as_deref().unwrap_or(norm.folded_case.as_str()),
        };
        let mut trap_spans: Vec<(usize, usize)> = Vec::new();
        let mut negated_trap_spans: Vec<(usize, usize)> = Vec::new();
        let mut first_neg: Option<String> = None;
        for neg in &entry.negative_examples {
            let neg_norm = normalize_for_match(neg);
            let neg_needle = match mode {
                0 => neg_norm.folded_case.clone(),
                1 => neg_norm.ascii_folded.clone(),
                4 => neg.to_lowercase(),
                _ => fold_hyphens_to_space(&neg_norm.ascii_folded),
            };
            if neg_needle.is_empty() {
                continue;
            }
            let mut hits: Vec<(usize, usize)> = Vec::new();
            for (s, e) in find_token_boundary_spans(pos_hay, &neg_needle) {
                if is_span_negated(pos_hay, s) {
                    negated_trap_spans.push((s, e));
                } else {
                    hits.push((s, e));
                }
            }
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
        // Reject when every positive occurrence is suppressed by negation, draft/fake qualifier,
        // or contextual homograph/place compound (e.g. `가짜 마석 ... 마석광산`).
        let term_cmp = normalize_for_match(&matched_as);
        let term_key = if mode == 0 {
            term_cmp.normalized.as_str()
        } else {
            term_cmp.ascii_folded.as_str()
        };
        if !pos_spans.is_empty()
            && pos_spans.iter().all(|(ps, pe)| {
                let in_neg_trap = negated_trap_spans.iter().any(|(ns, ne)| *ns <= *ps && *pe <= *ne);
                (is_span_negated(pos_hay, *ps) && !in_neg_trap)
                    || is_span_draft_negated(pos_hay, *ps, *pe)
                    || is_contextual_homograph_or_place_fp(pos_hay, *ps, *pe, term_key)
            })
        {
            rejected_negative_hits.push(format!("{}: negation_or_place", entry.term));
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
        anomalies_detected: anomalies_out,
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
