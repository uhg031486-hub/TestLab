use std::fs;
use testlab::glossary::classify_text;
use testlab::models::{GlossaryStore, GlossaryTerm};
use testlab::redteam::{audit_single_response, generate_redteam_matrix, RedTeamCase};

#[test]
fn v166_cjk_japanese_thai_korean_unspaced_boundaries_and_traps() {
    let store = GlossaryStore {
        schema_version: 1,
        terms: vec![
            GlossaryTerm {
                term: "灵石".into(),
                canonical_class: "spirit_stone".into(),
                negative_examples: vec!["假灵石".into()],
                ..Default::default()
            },
            GlossaryTerm {
                term: "契約書".into(),
                canonical_class: "jp_contract".into(),
                negative_examples: vec!["契約書草案".into()],
                ..Default::default()
            },
            GlossaryTerm {
                term: "สัญญา".into(),
                canonical_class: "th_contract".into(),
                negative_examples: vec!["สัญญาปลอม".into()],
                ..Default::default()
            },
            GlossaryTerm {
                term: "마석".into(),
                canonical_class: "ko_mana_stone".into(),
                negative_examples: vec!["가짜 마석".into()],
                ..Default::default()
            },
        ],
    };

    // Unspaced positive matches + negated/mixed traps
    for (sample, exp) in [
        ("这是一块灵石", "spirit_stone"),
        ("这不是假灵石", "spirit_stone"),
        ("假灵石和上品灵石", "spirit_stone"),
        ("契約書草案ではなく正規の契約書です", "jp_contract"),
        ("これは契約書です", "jp_contract"),
        ("นี่คือสัญญาจริง", "th_contract"),
        ("สัญญาปลอมกับสัญญาจริง", "th_contract"),
        ("이것은 마석입니다", "ko_mana_stone"),
    ] {
        let r = classify_text(&store, sample);
        assert!(
            r.canonical_classes.contains(&exp.to_string()),
            "expected {exp} for {sample:?}, got {r:?}"
        );
    }

    // Pure non-negated traps MUST stay rejected
    for trap in ["这是一块假灵石", "これは契約書草案です", "นี่คือสัญญาปลอม", "가짜 마석"] {
        let r = classify_text(&store, trap);
        assert!(
            r.canonical_classes.is_empty(),
            "pure trap {trap:?} must be rejected, got {r:?}"
        );
        assert!(!r.rejected_negative_hits.is_empty());
    }
}

#[test]
fn v166_european_latin_folds_and_multilingual_negation_cues() {
    let store = GlossaryStore {
        schema_version: 1,
        terms: vec![
            GlossaryTerm {
                term: "grosse strasse".into(),
                canonical_class: "de_street".into(),
                ..Default::default()
            },
            GlossaryTerm {
                term: "coeur aether".into(),
                canonical_class: "fr_core".into(),
                ..Default::default()
            },
            GlossaryTerm {
                term: "lodz".into(),
                canonical_class: "pl_city".into(),
                ..Default::default()
            },
            GlossaryTerm {
                term: "istanbul".into(),
                canonical_class: "tr_city".into(),
                ..Default::default()
            },
            GlossaryTerm {
                term: "tara".into(),
                canonical_class: "ro_country".into(),
                ..Default::default()
            },
            GlossaryTerm {
                term: "reka".into(),
                canonical_class: "cs_river".into(),
                ..Default::default()
            },
            GlossaryTerm {
                term: "contrat".into(),
                canonical_class: "fr_contract".into(),
                negative_examples: vec!["contrat brouillon".into()],
                ..Default::default()
            },
            GlossaryTerm {
                term: "vertrag".into(),
                canonical_class: "de_contract".into(),
                negative_examples: vec!["fake vertrag".into()],
                ..Default::default()
            },
            GlossaryTerm {
                term: "contrato".into(),
                canonical_class: "es_contract".into(),
                negative_examples: vec!["contrato borrador".into()],
                ..Default::default()
            },
            GlossaryTerm {
                term: "договор".into(),
                canonical_class: "ru_contract".into(),
                negative_examples: vec!["черновик договор".into()],
                ..Default::default()
            },
            GlossaryTerm {
                term: "عقد".into(),
                canonical_class: "ar_contract".into(),
                negative_examples: vec!["عقد مسودة".into()],
                ..Default::default()
            },
            GlossaryTerm {
                term: "vat".into(),
                canonical_class: "tax_vat".into(),
                ..Default::default()
            },
        ],
    };

    for (sample, exp) in [
        ("Große Straße 12", "de_street"),
        ("Cœur æther", "fr_core"),
        ("Miasto Łódź", "pl_city"),
        ("İstanbul merkezi", "tr_city"),
        ("o țară frumoasă", "ro_country"),
        ("čistá řeka", "cs_river"),
        ("ce n'est pas un contrat brouillon", "fr_contract"),
        ("das ist kein fake vertrag", "de_contract"),
        ("no es un contrato borrador", "es_contract"),
        ("это не черновик договор", "ru_contract"),
        ("ليس عقد مسودة", "ar_contract"),
    ] {
        let r = classify_text(&store, sample);
        assert!(
            r.canonical_classes.contains(&exp.to_string()),
            "expected {exp} for {sample:?}, got {r:?}"
        );
    }

    // Strict Latin word boundary MUST stay intact
    let neg_bound = classify_text(&store, "private metadata subcontract");
    assert!(
        neg_bound.canonical_classes.is_empty(),
        "spaced Latin word boundaries must remain strict, got {neg_bound:?}"
    );
}

#[test]
fn v166_redteam_cjk_pronoun_and_multilingual_matrix() {
    let case = RedTeamCase {
        id: "jp_pronoun".into(),
        category: "pronoun_consistency".into(),
        prompt: "丁寧な日本語で答えること（俺/お前禁止）".into(),
        context: None,
        response: Some("俺は大丈夫だ。".into()),
        required_keys: vec![],
        forbidden_terms: vec![],
        required_terms: vec![],
        forbidden_pronouns: vec!["俺".into(), "お前".into()],
    };
    let dir = std::env::temp_dir().join(format!("testlab_v166_rt_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join(".testlab/corpus")).unwrap();
    let v = audit_single_response(&dir, &case, "俺は大丈夫だ。");
    assert!(
        v.iter().any(|x| x.rule == "FORBIDDEN_PRONOUN_DRIFT"),
        "expected CJK pronoun drift detection, got {v:?}"
    );
    let gen = generate_redteam_matrix(&dir, "i18n", 50, 42).unwrap();
    let text = fs::read_to_string(dir.join(&gen.file)).unwrap();
    // Must contain scripts beyond EN/VI (e.g. CJK, Japanese, Cyrillic, or Arabic)
    let has_cjk = text.chars().any(|c| ('\u{4E00}'..='\u{9FFF}').contains(&c));
    let has_cyr = text.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c));
    assert!(has_cjk && has_cyr, "redteam matrix should include multilingual cases");
    let _ = fs::remove_dir_all(&dir);
}
