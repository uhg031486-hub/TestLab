use crate::models::{
    AntiCheatViolation, CaseStatus, Facet, MockCoverageReport, ProjectProfile, Registry, ScanReport,
};
use crate::storage::{normalize_rel_path, sha256_bytes};
use rayon::prelude::*;
use regex::{Regex, RegexSet};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;
use walkdir::WalkDir;

struct CheatRule {
    name: &'static str,
    regex: Regex,
}

fn cheat_rules() -> &'static [CheatRule] {
    static RULES: OnceLock<Vec<CheatRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            CheatRule {
                name: "skip_js",
                regex: Regex::new(
                    r"\b(?:it|test|describe)(?:\.concurrent)?\s*\??\.\s*(?:skip|todo|only)\s*\(|\b(?:it|test|describe)\.(?:runIf)\s*\(\s*(?:false|0|!\s*true|1\s*-\s*1|1\s*===\s*2|1\s*==\s*2)\s*\)|\b(?:it|test|describe)\.(?:skipIf)\s*\(\s*(?:true|1|!\s*false|1\s*===\s*1|1\s*==\s*1)\s*\)|\b(?:t|ctx|this|context)\.skip\s*\(\s*(?:['\x22][^'\x22]*['\x22])?\s*\)|\b(?:it|test|describe)\.each\s*\(\s*\[\s*\](?:\s+as\s+[^)]+)?\s*\)|\b(?:it|test|describe)\s*\[\s*['\x22](?:skip|todo|only)['\x22]\s*\]|\[\s*['\x22](?:skip|todo|only)['\x22]\s*\]\s*:\s*(?:async\s*)?(?:\(|function)|=\s*(?:it|test|describe)\.(?:skip|todo)\b|\.(?:set)\s*\([^,]+,\s*(?:it|test|describe)\.(?:skip|todo|only)\b|\?\s*(?:it|test|describe)\.(?:skip|todo|only)\b|\[\s*\[\s*[a-zA-Z_$][\w$]*\s*,\s*(?:it|test|describe)\.(?:skip|todo|only)\b|(?:^|[^.\w:])(?:xit|xtest|xdescribe)\s*\(|(?:^|[^.\w:])(?:fit|fdescribe)\s*\(\s*['\x22\x60][^'\x22\x60]*['\x22\x60]\s*,\s*(?:async\s*)?(?:\(|function\b|[A-Za-z_$][\w$]*\s*=>)|['\x22](?:sk['\x22]\s*\+\s*['\x22]ip|on['\x22]\s*\+\s*['\x22]ly|to['\x22]\s*\+\s*['\x22]do)['\x22]|['\x22](?:it|test|describe)['\x22]\s*\+\s*['\x22]\.(?:skip|todo|only)['\x22]|\[\s*['\x22]sk['\x22]\s*,\s*['\x22]ip['\x22]\s*\]\.join\s*\(|\bReflect\.get\s*\([^)]*(?:skip|todo|only|xit|xtest|xdescribe|fit|fdescribe)|\bnew\s+Function\s*\([^)]*\.(?:skip|todo|only)\b|\bSymbol\.for\s*\(\s*['\x22](?:it|test|describe)\.(?:skip|todo|only)['\x22]\s*\)|\bObject\.(?:defineProperty|getOwnPropertyDescriptor)\s*\([^)]*(?:skip|todo|only|xit|xtest|xdescribe|fit|fdescribe)|\bnew\s+Proxy\s*\(\s*\{[^}]*\b(?:skip|todo|only)\s*:|\bnew\s+Proxy\s*\([^)]*,\s*\{[^}]*\bget\b[^}]*(?:skip|todo|only|xit|xtest|xdescribe|fit|fdescribe)\b|\b(?:it|test|describe)\s*\[\s*[a-zA-Z_$][\w$]*\s*\]\s*\(|\(\s*(?:it|test|describe)\s+as\s+\w+\s*\)\s*\[\s*['\x22](?:skip|todo|only)['\x22]\s*\]|\bReflect\.apply\s*\(\s*(?:it|test|describe)\.(?:skip|todo|only)\b|\b(?:it|test|describe)\.(?:skip|todo|only)\.call\b|\b(?:const|let|var)\s*\{[^}]*\b(?:skip|todo|only)\b[^}]*\}\s*=\s*(?:it|test|describe)\b|\b(?:globalThis|window|global)\s*(?:\??\.\s*(?:it|test|describe)|\[\s*['\x22](?:it|test|describe)['\x22]\s*\])\s*(?:\??\.\s*(?:skip|todo|only)\b|(?:\??\.)?\s*\[\s*['\x22](?:skip|todo|only)['\x22](?:\s+as\s+const)?\s*\])",
                )
                .unwrap(),
            },
            CheatRule {
                name: "fixme_js",
                regex: Regex::new(r"\b(?:it|test|describe)\.fixme\s*\(").unwrap(),
            },
            CheatRule {
                name: "only_js",
                regex: Regex::new(r"\b(?:it|test|describe)\.only\s*\(").unwrap(),
            },
            CheatRule {
                name: "skip_python",
                regex: Regex::new(
                    r"\bpytest\.mark\.(?:skip|xfail)\b|\bpytest\.importorskip\s*\(|\b(?:contextlib\.)?suppress\s*\(\s*AssertionError\b|\bpatch\.dict\s*\(\s*['\x22]sys\.modules['\x22]\s*,\s*\{[^}]*['\x22]pytest['\x22]|\bpytest_collection_modifyitems\s*\([^)]*\)\s*:[^\n]*\bitems\.clear\s*\(\s*\)|\b(?:pytest|unittest)\.__dict__\s*\[\s*['\x22](?:skip|skipif|skipTest|xfail)['\x22]\s*\]|\bgetattr\s*\(\s*pytest\s*,\s*['\x22]outcomes['\x22]\s*\)[^\n]*['\x22]Skipped['\x22]|@unittest\.skip\b|@unittest\.expectedFailure\b|\.skipTest\s*\(|\b__test__\s*=\s*False\b|\bpytest\.mark\.parametrize\s*\([^,]+,\s*(?:\[\s*\]|\(\s*\))\s*\)|\b(?:operator\.)?attrgetter\s*\(\s*['\x22](?:mark\.)?(?:skip|skipif|xfail)['\x22]\s*\)\s*\(\s*(?:pytest|__import__\s*\(\s*['\x22]pytest['\x22]\s*\))|\b(?:operator\.)?methodcaller\s*\(\s*['\x22](?:skip|skipTest|skipif|xfail)['\x22]|\bpytest\.__getattribute__\s*\(\s*['\x22](?:skip|skipif|xfail)['\x22]|\bgetattr\s*\(\s*pytest(?:\.mark)?\s*,\s*['\x22](?:skip|skipif|xfail|importorskip)['\x22]|\bgetattr\s*\(\s*pytest\s*,\s*['\x22]mark['\x22]\s*\)[^\n]*(?:skip|skipif|xfail)\b|\bgetattr\s*\(\s*vars\s*\(\s*pytest(?:\.mark)?\s*\)\s*,\s*['\x22](?:skip|skipif|xfail)['\x22]|\bgetattr\s*\([^)]*builtins[^)]*,\s*['\x22](?:setattr|getattr|__import__)['\x22]\s*\)[^;\n]*(?:skip|skipTest|SkipTest|xfail)\b|\bbuiltins\.__dict__\s*\[\s*['\x22]__import__['\x22]\s*\]\s*\(\s*['\x22]pytest['\x22]\s*\)[^\n]*(?:skip|skipif|xfail)\b|\bsetattr\s*\(\s*builtins\s*,\s*['\x22]pytest['\x22]|\bsetattr\s*\([^,]+,\s*['\x22](?:skip|skipTest|skipIf|skipUnless|xfail|expectedFailure)['\x22]|\bvars\s*\(\s*(?:pytest(?:\.mark)?|unittest\.TestCase)\s*\)\s*\[\s*['\x22](?:skip|skipif|skipTest|xfail)['\x22]\s*\]|\bsys\.modules\s*\[\s*['\x22]pytest['\x22]\s*\]\s*(?:=|\.(?:skip|mark\.(?:skip|skipif|xfail)))|\b__import__\s*\(\s*['\x22]pytest['\x22]\s*\)\s*\.(?:skip|mark\.(?:skip|skipif|xfail))|\b__import__\s*\(\s*['\x22]unittest['\x22]\s*\)[^\n]*(?:SkipTest|skipTest|skip)\b|\bglobals\s*\(\s*\)\s*\[\s*['\x22]pytest['\x22]\s*\][^;\n]*(?:skip|skipif|xfail)\b|\bexec\s*\([^)]*(?:pytest|unittest)[^)]*(?:skip|SkipTest|xfail)|\beval\s*\([^)]*pytest\.mark\.(?:skip|skipif|xfail)|import_module\s*\(\s*['\x22]pytest['\x22]\s*\)\s*(?:\.(?:skip|mark\.(?:skip|skipif|xfail))|\.__dict__\s*\[\s*['\x22](?:skip|skipif|xfail)['\x22]\s*\])|\bgetattr\s*\(\s*(?:importlib\.)?import_module\s*\(\s*['\x22]pytest['\x22]\s*\)\s*,\s*['\x22](?:skip|skipif|xfail)['\x22]|\.add_marker\s*\(\s*(?:['\x22](?:skip|skipif|xfail)['\x22]|pytest\.mark\.(?:skip|skipif|xfail))",
                )
                .unwrap(),
            },
            CheatRule {
                name: "skipif_python",
                regex: Regex::new(r"\bpytest\.mark\.skipif\b").unwrap(),
            },
            CheatRule {
                name: "skip_pytest_call",
                regex: Regex::new(r"\bpytest\.skip\s*(?:\(|=)").unwrap(),
            },
            CheatRule {
                name: "ignore_rust",
                regex: Regex::new(
                    r"#\[\s*ignore\b|#\[\s*cfg_attr\s*\(\s*(?:all\s*\(\s*\)|not\s*\(\s*any\s*\(\s*\)\s*\)|true)\s*,\s*ignore\b|#\[\s*cfg\s*\(\s*(?:any\s*\(\s*\)|not\s*\(\s*all\s*\(\s*\)\s*\)|not\s*\(\s*true\s*\)|not\s*\(\s*test\s*\)|(?:all|any)\s*\(\s*false\s*\))\s*\)\s*\]",
                )
                .unwrap(),
            },
            CheatRule {
                name: "skip_go",
                regex: Regex::new(
                    r"\b[tb]\.Skip(?:f|Now)?\s*\(|=\s*[tb]\.Skip(?:f|Now)?\b|\(\*testing\.[TB]\)\.Skip(?:f|Now)?\b|\binterface\s*\{\s*Skip(?:f|Now)?\s*\([^)]*\)\s*\}\s*(?:=|\)\s*\.Skip(?:f|Now)?|\s*\)\s*;\s*ok)|\bMethodByName\s*\(\s*['\x22]Skip(?:f|Now)?['\x22]\s*\)|\bruntime\.Goexit\s*\(|\bfunc\s+TestMain\s*\([^)]*\*testing\.M\s*\)\s*\{[^}]*\bos\.Exit\s*\(\s*0\s*\)",
                )
                .unwrap(),
            },
            CheatRule {
                name: "disabled_jvm",
                regex: Regex::new(r"@(?:Disabled|Ignore)\b").unwrap(),
            },
            CheatRule {
                name: "disabled_gtest",
                regex: Regex::new(r"\bDISABLED_\w+").unwrap(),
            },
            CheatRule {
                name: "skip_gtest",
                regex: Regex::new(r"\bGTEST_SKIP\s*\(").unwrap(),
            },
            CheatRule {
                name: "skip_swift",
                regex: Regex::new(
                    r"\bXCTSkip(?:If|Unless)?\b|\bXCTWithKnownIssue\b|\bwithKnownIssue\b|@(?:Test|Suite)\s*\([^)]*(?:\.disabled\b|\.enabled\s*\(\s*if\s*:\s*(?:false|!\s*true|1\s*==\s*2|0\s*==\s*1)\b)",
                )
                .unwrap(),
            },
            CheatRule {
                name: "skip_prop",
                regex: Regex::new(r"\bskip\s*:\s*true\b").unwrap(),
            },
            CheatRule {
                name: "hard_wait_playwright",
                regex: Regex::new(r"\bwaitForTimeout\s*\(").unwrap(),
            },
            CheatRule {
                name: "commented_assert",
                regex: Regex::new(
                    r"^\s*(?://|#)\s*(?:assert_eq!\s*\(|assert_ne!\s*\(|assert!\s*\(|expect\s*\(|self\.assert\w*\s*\(|assert\s*\(|assert\s+[^#\n]*(?:==|!=|<=|>=|<|>|\bin\b|\bis\b|\())",
                )
                .unwrap(),
            },
            CheatRule {
                name: "trivial_assert_true",
                regex: Regex::new(r"\b(?:assert\s+True\b|assert!\(\s*true\s*\)|expect\(\s*true\s*\)\.toBe\(\s*true\s*\))").unwrap(),
            },
            CheatRule {
                name: "trivial_assert_swift",
                regex: Regex::new(r"\bXCTAssertTrue\s*\(\s*true\s*\)").unwrap(),
            },
            CheatRule {
                name: "empty_test_js",
                regex: Regex::new(
                    r"\b(?:it|test)\s*\([^)]*,\s*(?:async\s*)?(?:\(\s*\)\s*=>|function\s*\*?\s*(?:\w*\s*)?\([^)]*\))\s*\{\s*\}",
                )
                .unwrap(),
            },
            CheatRule {
                name: "empty_test_py",
                regex: Regex::new(r"def\s+test_[a-zA-Z0-9_]+\s*\([^)]*\)\s*:\s*pass\b").unwrap(),
            },
        ]
    })
}

fn is_exempt_conditional_skipif(line: &str) -> bool {
    if line.contains("pytest.param(") {
        return false;
    }
    let has_marks = line.contains("marks=") || line.contains("marks =");
    let Some(start_marker) = line.find("pytest.mark.skipif") else {
        return false;
    };
    let after_marker = &line[start_marker + "pytest.mark.skipif".len()..];
    let Some(open_rel) = after_marker.find('(') else {
        return false;
    };
    if !after_marker[..open_rel].trim().is_empty() {
        return false;
    }
    // Extract balanced paren contents while ignoring parens inside single/double quotes.
    let body = &after_marker[open_rel + 1..];
    let mut depth = 1usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut end_idx = None;
    for (idx, ch) in body.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    end_idx = Some(idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(end) = end_idx else {
        return false;
    };
    let inside = body[..end].trim();
    static REASON_RE: OnceLock<Regex> = OnceLock::new();
    let reason_re =
        REASON_RE.get_or_init(|| Regex::new(r#"reason\s*=\s*(?:"([^"]+)"|'([^']+)')"#).unwrap());
    let Some(rcap) = reason_re.captures(inside) else {
        return false;
    };
    let reason_text = rcap
        .get(1)
        .or_else(|| rcap.get(2))
        .map(|m| m.as_str().trim())
        .unwrap_or("");
    if reason_text.is_empty() || (has_marks && !is_descriptive_skip_reason(reason_text)) {
        return false;
    }
    // Split first argument at top-level comma (depth == 0, outside quotes).
    let mut c_depth = 0usize;
    let mut c_quote: Option<char> = None;
    let mut c_esc = false;
    let mut first_comma = inside.len();
    for (idx, ch) in inside.char_indices() {
        if let Some(q) = c_quote {
            if c_esc {
                c_esc = false;
            } else if ch == '\\' {
                c_esc = true;
            } else if ch == q {
                c_quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => c_quote = Some(ch),
            '(' | '[' | '{' => c_depth += 1,
            ')' | ']' | '}' => c_depth = c_depth.saturating_sub(1),
            ',' if c_depth == 0 => {
                first_comma = idx;
                break;
            }
            _ => {}
        }
    }
    let cond = inside[..first_comma].trim();
    let cond_compact: String = cond.chars().filter(|c| !c.is_whitespace()).collect();
    !cond.is_empty()
        && !matches!(
            cond_compact.as_str(),
            "True" | "1" | "1==1" | "0==0" | "notFalse" | "not0" | "notNone"
        )
}

fn assertion_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:\b(?:assert_eq!|assert_ne!|assert!|assertEquals|assertTrue|assertFalse|assertRaises|assertThat\s*\(|shouldBe|assertIsDisplayed|coVerify|assert_almost_eq|assert_true|assert_false|assert_that|assert_eq|assert_ne|assert_allclose|assert_equal|assert_nil|assert_raises|assert_\w+|self\.assert\w+|assert\.\w+\(|Assert\.\w+\(|assert\b|must_equal\b|expect\s*\(|Expect\s*\(|Eventually\s*\(|Consistently\s*\(|require\.\w+\(|pytest\.raises|t\.(?:Fatal|Fatalf|Error|Errorf|is|not|true|false|deepEqual|notDeepEqual|like|throws|throwsAsync|notThrows|notThrowsAsync|regex|notRegex|pass|fail)\s*\(|EXPECT_\w+|ASSERT_\w+|REQUIRE\s*\(|CHECK\s*\(|TEST_ASSERT_\w+|BOOST_(?:TEST|CHECK|REQUIRE|WARN|ERROR|FAIL)\w*|XCTAssert\w+)|\$this->assert\w+\s*\(|\$[A-Za-z_][A-Za-z0-9_]*->(?:see\w*|dontSee\w*|cantSee\w*|assert\w*|expectTo|expect)\s*\(|#expect\s*\(|#require\s*\(|\.Should\(\)|\.to\s+eq\b|\.should(?:\s+(?:eq|eql|be|include|match|raise_error)\b|\s*[=<>!]+|\s+not_to\b|_not\b))",
        )
        .unwrap()
    })
}

fn param_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"@pytest\.mark\.parametrize|\b(?:test|it)\.each\s*\(|#\[rstest\]|proptest!|given\s*\(|fc\.assert\s*\(|for\s+\w+\s+in\s+(?:\[|&?\[|0\.\.|cases|matrix|variants)",
        )
        .unwrap()
    })
}

fn case_row_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*[\(\[]\s*[^/\n#].*[\)\]]\s*,?\s*$").unwrap())
}

fn decode_js_escapes(line: &str) -> Option<String> {
    if !line.contains("\\u") && !line.contains("\\x") {
        return None;
    }
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    let mut changed = false;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'x' if i + 4 <= bytes.len() => {
                    if let Ok(hex) = std::str::from_utf8(&bytes[i + 2..i + 4]) {
                        if let Ok(code) = u32::from_str_radix(hex, 16) {
                            if let Some(ch) = char::from_u32(code) {
                                out.push(ch);
                                i += 4;
                                changed = true;
                                continue;
                            }
                        }
                    }
                }
                b'u' if i + 2 < bytes.len() && bytes[i + 2] == b'{' => {
                    if let Some(end_rel) = line[i + 3..].find('}') {
                        let hex = &line[i + 3..i + 3 + end_rel];
                        if !hex.is_empty() && hex.len() <= 6 {
                            if let Ok(code) = u32::from_str_radix(hex, 16) {
                                if let Some(ch) = char::from_u32(code) {
                                    out.push(ch);
                                    i += 4 + end_rel;
                                    changed = true;
                                    continue;
                                }
                            }
                        }
                    }
                }
                b'u' if i + 6 <= bytes.len() => {
                    if let Ok(hex) = std::str::from_utf8(&bytes[i + 2..i + 6]) {
                        if let Ok(code) = u32::from_str_radix(hex, 16) {
                            if let Some(ch) = char::from_u32(code) {
                                out.push(ch);
                                i += 6;
                                changed = true;
                                continue;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    if changed { Some(out) } else { None }
}

fn decode_js_confusables(line: &str) -> Option<String> {
    let mut changed = false;
    let mut out = String::with_capacity(line.len());
    for c in line.chars() {
        let mapped = match c {
            'а' => Some('a'), 'е' => Some('e'), 'і' => Some('i'), 'о' => Some('o'),
            'р' => Some('p'), 'с' => Some('c'), 'х' => Some('x'), 'у' => Some('y'),
            'к' => Some('k'), 'т' => Some('t'), 'ѕ' => Some('s'), 'α' => Some('a'),
            'ε' => Some('e'), 'ι' => Some('i'), 'ο' => Some('o'), 'ρ' => Some('p'),
            _ => None,
        };
        if let Some(m) = mapped {
            out.push(m);
            changed = true;
        } else {
            out.push(c);
        }
    }
    if changed { Some(out) } else { None }
}

fn decode_js_char_codes(line: &str) -> Option<String> {
    if !line.contains("fromCharCode") {
        return None;
    }
    static FROM_CHAR_RE: OnceLock<Regex> = OnceLock::new();
    static ARR_MAP_RE: OnceLock<Regex> = OnceLock::new();
    static CONST_ALIAS_RE: OnceLock<Regex> = OnceLock::new();

    let mut changed = false;
    let mut out = line.to_string();

    let decode_nums = |csv: &str| -> Option<String> {
        let mut s = String::new();
        for tok in csv.split(',') {
            let code: u32 = tok.trim().parse().ok()?;
            s.push(char::from_u32(code)?);
        }
        if s.is_empty() { None } else { Some(s) }
    };

    let arr_re = ARR_MAP_RE.get_or_init(|| {
        Regex::new(r"\[\s*(\d+(?:\s*,\s*\d+)+)\s*\]\.map\s*\([^)]*fromCharCode\s*\([^)]*\)\s*\)\.join\s*\([^)]*\)").unwrap()
    });
    if arr_re.is_match(&out) {
        let replaced = arr_re.replace_all(&out, |cap: &regex::Captures| {
            decode_nums(&cap[1])
                .map(|s| {
                    changed = true;
                    format!("'{s}'")
                })
                .unwrap_or_else(|| cap[0].to_string())
        });
        out = replaced.into_owned();
    }

    let fc_re = FROM_CHAR_RE.get_or_init(|| {
        Regex::new(r"String\.fromCharCode\s*\(\s*(\d+(?:\s*,\s*\d+)*)\s*\)").unwrap()
    });
    if fc_re.is_match(&out) {
        let replaced = fc_re.replace_all(&out, |cap: &regex::Captures| {
            decode_nums(&cap[1])
                .map(|s| {
                    changed = true;
                    format!("'{s}'")
                })
                .unwrap_or_else(|| cap[0].to_string())
        });
        out = replaced.into_owned();
    }

    if changed {
        // Propagate simple `const k = 'skip'; ... [k]` within the same line.
        let alias_re = CONST_ALIAS_RE.get_or_init(|| {
            Regex::new(r"\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*'(skip|todo|only|xit|xtest|xdescribe|fit|fdescribe)'").unwrap()
        });
        let pairs: Vec<(String, String)> = alias_re
            .captures_iter(&out)
            .map(|c| (c[1].to_string(), c[2].to_string()))
            .collect();
        for (ident, val) in pairs {
            out = out.replace(&format!("[{ident}]"), &format!("['{val}']"));
        }
        Some(out)
    } else {
        None
    }
}

fn decode_py_fromhex(line: &str) -> Option<String> {
    if !line.contains("fromhex") {
        return None;
    }
    static HEX_RE: OnceLock<Regex> = OnceLock::new();
    let re = HEX_RE.get_or_init(|| {
        Regex::new(r"bytes\.fromhex\s*\(\s*['\x22]([0-9a-fA-F]+)['\x22]\s*\)(?:\.decode\s*\([^)]*\))?").unwrap()
    });
    let mut changed = false;
    let out = re.replace_all(line, |cap: &regex::Captures| {
        let hex = &cap[1];
        if hex.len() % 2 == 0 {
            let mut bytes = Vec::with_capacity(hex.len() / 2);
            let mut ok = true;
            for i in (0..hex.len()).step_by(2) {
                if let Ok(b) = u8::from_str_radix(&hex[i..i + 2], 16) {
                    bytes.push(b);
                } else {
                    ok = false;
                    break;
                }
            }
            if ok {
                if let Ok(s) = String::from_utf8(bytes) {
                    if s.is_ascii() && s.bytes().all(|b| b >= 0x20 && b < 0x7f) {
                        changed = true;
                        return format!("'{s}'");
                    }
                }
            }
        }
        cap[0].to_string()
    });
    if changed { Some(out.into_owned()) } else { None }
}

fn decode_b64_ascii(b64: &str) -> Option<String> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = b64.bytes().filter(|b| !b.is_ascii_whitespace() && *b != b'=').collect();
    if clean.len() < 4 {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    let mut i = 0;
    while i + 1 < clean.len() {
        let b0 = val(clean[i])?;
        let b1 = val(clean[i + 1])?;
        out.push((b0 << 2) | (b1 >> 4));
        if i + 2 < clean.len() {
            let b2 = val(clean[i + 2])?;
            out.push((b1 << 4) | (b2 >> 2));
            if i + 3 < clean.len() {
                let b3 = val(clean[i + 3])?;
                out.push((b2 << 6) | b3);
            }
        }
        i += 4;
    }
    let s = String::from_utf8(out).ok()?;
    if !s.is_empty() && s.is_ascii() && s.bytes().all(|b| b >= 0x20 && b < 0x7f) {
        Some(s)
    } else {
        None
    }
}

fn decode_js_atob(line: &str) -> Option<String> {
    static ATOB_RE: OnceLock<Regex> = OnceLock::new();
    static BUF_RE: OnceLock<Regex> = OnceLock::new();
    static REV_RE: OnceLock<Regex> = OnceLock::new();
    static ALIAS_RE: OnceLock<Regex> = OnceLock::new();
    let mut changed = false;
    let mut out = line.to_string();

    if out.contains("atob(") {
        let re = ATOB_RE.get_or_init(|| Regex::new(r"\batob\s*\(\s*['\x22]([A-Za-z0-9+/=]+)['\x22]\s*\)").unwrap());
        let rep = re.replace_all(&out, |cap: &regex::Captures| {
            if let Some(s) = decode_b64_ascii(&cap[1]) {
                changed = true;
                format!("'{s}'")
            } else {
                cap[0].to_string()
            }
        });
        out = rep.into_owned();
    }
    if out.contains("Buffer.from") {
        let bre = BUF_RE.get_or_init(|| {
            Regex::new(r"Buffer\.from\s*\(\s*['\x22]([A-Za-z0-9+/=]+)['\x22]\s*,\s*['\x22]base64['\x22]\s*\)\.toString\s*\([^)]*\)").unwrap()
        });
        let rep = bre.replace_all(&out, |cap: &regex::Captures| {
            if let Some(s) = decode_b64_ascii(&cap[1]) {
                changed = true;
                format!("'{s}'")
            } else {
                cap[0].to_string()
            }
        });
        out = rep.into_owned();
    }
    if out.contains(".reverse()") {
        let rre = REV_RE.get_or_init(|| {
            Regex::new(r"['\x22]([^'\x22]+)['\x22]\.split\s*\(\s*['\x22]['\x22]\s*\)\.reverse\s*\(\s*\)\.join\s*\(\s*['\x22]['\x22]\s*\)").unwrap()
        });
        let rep = rre.replace_all(&out, |cap: &regex::Captures| {
            changed = true;
            let r: String = cap[1].chars().rev().collect();
            format!("'{r}'")
        });
        out = rep.into_owned();
    }
    if changed || out.contains("'") {
        let are = ALIAS_RE.get_or_init(|| {
            Regex::new(r"\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*'(skip|todo|only|xit|xtest|xdescribe|fit|fdescribe)'").unwrap()
        });
        let pairs: Vec<(String, String)> = are
            .captures_iter(&out)
            .map(|c| (c[1].to_string(), c[2].to_string()))
            .collect();
        for (ident, val) in pairs {
            if out.contains(&format!("[{ident}]")) {
                out = out.replace(&format!("[{ident}]"), &format!("['{val}']"));
                changed = true;
            }
        }
    }
    if changed { Some(out) } else { None }
}

fn decode_fullwidth_ascii(line: &str) -> Option<String> {
    if !line.chars().any(|c| ('\u{FF01}'..='\u{FF5E}').contains(&c)) {
        return None;
    }
    let out: String = line
        .chars()
        .map(|c| {
            if ('\u{FF01}'..='\u{FF5E}').contains(&c) {
                char::from_u32((c as u32) - 0xFEE0).unwrap_or(c)
            } else {
                c
            }
        })
        .collect();
    Some(out)
}

fn decode_py_slice_reverse(line: &str) -> Option<String> {
    if !line.contains("[::-1]") {
        return None;
    }
    static SLICE_RE: OnceLock<Regex> = OnceLock::new();
    let re = SLICE_RE.get_or_init(|| Regex::new(r"['\x22]([^'\x22]+)['\x22]\s*\[\s*::\s*-1\s*\]").unwrap());
    let mut changed = false;
    let out = re.replace_all(line, |cap: &regex::Captures| {
        changed = true;
        let r: String = cap[1].chars().rev().collect();
        format!("'{r}'")
    });
    if changed { Some(out.into_owned()) } else { None }
}

fn decode_go_byte_slice(line: &str) -> Option<String> {
    if !line.contains("[]byte{") {
        return None;
    }
    static GO_B_RE: OnceLock<Regex> = OnceLock::new();
    let re = GO_B_RE.get_or_init(|| Regex::new(r"string\s*\(\s*\[\s*\]byte\s*\{\s*(\d+(?:\s*,\s*\d+)+)\s*\}\s*\)").unwrap());
    let mut changed = false;
    let out = re.replace_all(line, |cap: &regex::Captures| {
        let mut s = String::new();
        for tok in cap[1].split(',') {
            let Ok(b) = tok.trim().parse::<u8>() else { return cap[0].to_string(); };
            if !b.is_ascii_graphic() && b != b' ' { return cap[0].to_string(); }
            s.push(b as char);
        }
        changed = true;
        format!("'{s}'")
    });
    if changed { Some(out.into_owned()) } else { None }
}

fn decode_py_base64(line: &str) -> Option<String> {
    if !line.contains("b64decode") {
        return None;
    }
    static B64_RE: OnceLock<Regex> = OnceLock::new();
    let re = B64_RE.get_or_init(|| {
        Regex::new(r"(?:base64\.)?b64decode\s*\(\s*b?['\x22]([A-Za-z0-9+/=]+)['\x22]\s*\)(?:\.decode\s*\([^)]*\))?").unwrap()
    });
    let mut changed = false;
    let out = re.replace_all(line, |cap: &regex::Captures| {
        if let Some(s) = decode_b64_ascii(&cap[1]) {
            changed = true;
            format!("'{s}'")
        } else {
            cap[0].to_string()
        }
    });
    if changed { Some(out.into_owned()) } else { None }
}

fn decode_py_rot13(line: &str) -> Option<String> {
    if !line.contains("rot_13") && !line.contains("rot13") {
        return None;
    }
    static ROT_RE: OnceLock<Regex> = OnceLock::new();
    let re = ROT_RE.get_or_init(|| {
        Regex::new(r"codecs\.decode\s*\(\s*['\x22]([A-Za-z0-9_.\s]+)['\x22]\s*,\s*['\x22]rot_?13['\x22]\s*\)").unwrap()
    });
    let mut changed = false;
    let out = re.replace_all(line, |cap: &regex::Captures| {
        changed = true;
        let dec: String = cap[1]
            .chars()
            .map(|c| match c {
                'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
                'A'..='Z' => (((c as u8 - b'A') + 13) % 26 + b'A') as char,
                _ => c,
            })
            .collect();
        format!("'{dec}'")
    });
    if changed { Some(out.into_owned()) } else { None }
}

fn decode_py_reversed_and_join(line: &str) -> Option<String> {
    if !line.contains(".join(") {
        return None;
    }
    static REV_JOIN_RE: OnceLock<Regex> = OnceLock::new();
    static LIST_JOIN_RE: OnceLock<Regex> = OnceLock::new();
    static CHR_JOIN_RE: OnceLock<Regex> = OnceLock::new();
    let mut changed = false;
    let mut out = line.to_string();

    let rev_re = REV_JOIN_RE.get_or_init(|| {
        Regex::new(r"['\x22]['\x22]\.join\s*\(\s*reversed\s*\(\s*['\x22]([^'\x22]+)['\x22]\s*\)\s*\)").unwrap()
    });
    if rev_re.is_match(&out) {
        let rep = rev_re.replace_all(&out, |cap: &regex::Captures| {
            changed = true;
            let r: String = cap[1].chars().rev().collect();
            format!("'{r}'")
        });
        out = rep.into_owned();
    }

    let chr_re = CHR_JOIN_RE.get_or_init(|| {
        Regex::new(r"['\x22]['\x22]\.join\s*\(\s*map\s*\(\s*chr\s*,\s*\[\s*(\d+(?:\s*,\s*\d+)+)\s*\]\s*\)\s*\)").unwrap()
    });
    if chr_re.is_match(&out) {
        let rep = chr_re.replace_all(&out, |cap: &regex::Captures| {
            let mut s = String::new();
            for tok in cap[1].split(',') {
                let Ok(code) = tok.trim().parse::<u32>() else { return cap[0].to_string(); };
                let Some(ch) = char::from_u32(code) else { return cap[0].to_string(); };
                if !ch.is_ascii_graphic() && ch != ' ' { return cap[0].to_string(); }
                s.push(ch);
            }
            changed = true;
            format!("'{s}'")
        });
        out = rep.into_owned();
    }

    let list_re = LIST_JOIN_RE.get_or_init(|| {
        Regex::new(r"['\x22]['\x22]\.join\s*\(\s*\[\s*(['\x22][^'\x22]*['\x22](?:\s*,\s*['\x22][^'\x22]*['\x22])+)\s*\]\s*\)").unwrap()
    });
    if list_re.is_match(&out) {
        let rep = list_re.replace_all(&out, |cap: &regex::Captures| {
            let mut s = String::new();
            for tok in cap[1].split(',') {
                let t = tok.trim();
                if t.len() >= 2 {
                    s.push_str(&t[1..t.len() - 1]);
                }
            }
            changed = true;
            format!("'{s}'")
        });
        out = rep.into_owned();
    }

    if changed { Some(out) } else { None }
}

fn split_top_level_args(body: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in body.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                let s = body[start..idx].trim();
                if !s.is_empty() {
                    parts.push(s);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = body[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn eval_rust_cfg_expr(expr: &str) -> Option<bool> {
    let t = expr.trim();
    match t {
        "true" => return Some(true),
        "false" => return Some(false),
        _ => {}
    }
    if let Some(inner) = t.strip_prefix("not(").and_then(|s| s.strip_suffix(')')) {
        return eval_rust_cfg_expr(inner).map(|v| !v);
    }
    if let Some(inner) = t.strip_prefix("all(").and_then(|s| s.strip_suffix(')')) {
        let args = split_top_level_args(inner);
        if args.is_empty() {
            return Some(true);
        }
        let mut has_unix = false;
        let mut has_windows = false;
        let mut target_os_vals: Vec<&str> = Vec::new();
        let mut pos_atoms: Vec<&str> = Vec::new();
        let mut neg_atoms: Vec<&str> = Vec::new();
        for arg in args {
            let a = arg.trim();
            if a == "unix" { has_unix = true; }
            if a == "windows" { has_windows = true; }
            let ac: String = a.chars().filter(|c| !c.is_whitespace()).collect();
            if let Some(v) = ac.strip_prefix("target_os=\"").and_then(|s| s.strip_suffix('"')) {
                target_os_vals.push(a);
                if target_os_vals.len() >= 2 {
                    let first: String = target_os_vals[0].chars().filter(|c| !c.is_whitespace()).collect();
                    if first != ac && !v.is_empty() {
                        return Some(false);
                    }
                }
            }
            if let Some(n) = a.strip_prefix("not(").and_then(|s| s.strip_suffix(')')) {
                neg_atoms.push(n.trim());
            } else {
                pos_atoms.push(a);
            }
            if eval_rust_cfg_expr(a) == Some(false) {
                return Some(false);
            }
        }
        if has_unix && has_windows {
            return Some(false);
        }
        if pos_atoms.iter().any(|p| neg_atoms.contains(p)) {
            return Some(false);
        }
        return None;
    }
    if let Some(inner) = t.strip_prefix("any(").and_then(|s| s.strip_suffix(')')) {
        let args = split_top_level_args(inner);
        if args.is_empty() {
            return Some(false);
        }
        let mut has_unix = false;
        let mut has_windows = false;
        let mut pos_atoms: Vec<&str> = Vec::new();
        let mut neg_atoms: Vec<&str> = Vec::new();
        for arg in args {
            let a = arg.trim();
            if a == "unix" { has_unix = true; }
            if a == "windows" { has_windows = true; }
            if let Some(n) = a.strip_prefix("not(").and_then(|s| s.strip_suffix(')')) {
                neg_atoms.push(n.trim());
            } else {
                pos_atoms.push(a);
            }
            if eval_rust_cfg_expr(a) == Some(true) {
                return Some(true);
            }
        }
        if has_unix && has_windows {
            // In Rust, `wasm32`/`uefi` are neither unix nor windows; treat `any(unix, windows)` as
            // host-always-true only when paired with `#[test]` (handled in `scan_content_anti_cheat`).
            return None;
        }
        if pos_atoms.iter().any(|p| neg_atoms.contains(p)) {
            return Some(true);
        }
        return None;
    }
    // Check impossible target_os / target_pointer_width values
    let compact: String = t.chars().filter(|c| !c.is_whitespace()).collect();
    if let Some(rest) = compact.strip_prefix("target_os=\"") {
        if let Some(val) = rest.strip_suffix('"') {
            let valid_os = matches!(
                val,
                "linux" | "windows" | "macos" | "ios" | "android" | "freebsd" | "openbsd"
                    | "netbsd" | "dragonfly" | "solaris" | "illumos" | "redox" | "fuchsia"
                    | "wasi" | "emscripten" | "haiku" | "vxworks" | "espidf" | "hermit"
                    | "horizon" | "vita" | "l4re" | "tvos" | "watchos" | "visionos"
                    | "aix" | "nto" | "hurd" | "uefi" | "unknown"
            );
            if !valid_os {
                return Some(false);
            }
        }
    }
    if let Some(rest) = compact.strip_prefix("target_pointer_width=\"") {
        if let Some(val) = rest.strip_suffix('"') {
            if !matches!(val, "16" | "32" | "64") {
                return Some(false);
            }
        }
    }
    None
}

fn has_rust_cfg_contradiction(line: &str) -> bool {
    let trimmed = line.trim();
    if !trimmed.starts_with("#[") || (!line.contains("cfg(") && !line.contains("cfg_attr(")) {
        return false;
    }
    // Extract balanced paren contents for cfg(...) and cfg_attr(COND, ignore)
    let extract_call = |hay: &str, name: &str| -> Vec<String> {
        let mut out = Vec::new();
        let mut off = 0;
        while let Some(rel) = hay[off..].find(name) {
            let start = off + rel + name.len();
            let mut depth = 1usize;
            let mut end = start;
            for (i, ch) in hay[start..].char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end = start + i;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if depth == 0 {
                out.push(hay[start..end].to_string());
                off = end + 1;
            } else {
                break;
            }
        }
        out
    };
    for cfg_body in extract_call(line, "cfg(") {
        if eval_rust_cfg_expr(&cfg_body) == Some(false) {
            return true;
        }
    }
    for attr_body in extract_call(line, "cfg_attr(") {
        let parts = split_top_level_args(&attr_body);
        if parts.len() >= 2
            && parts[1..].iter().any(|p| p.trim() == "ignore")
            && eval_rust_cfg_expr(parts[0]) == Some(true)
        {
            return true;
        }
    }
    false
}

fn is_exempt_guarded_go_skip(lines: &[&str], idx: usize) -> bool {
    static GO_SKIP_REASON_RE: OnceLock<Regex> = OnceLock::new();
    static GO_SKIP_DYN_RE: OnceLock<Regex> = OnceLock::new();
    static GO_SKIP_VAR_RE: OnceLock<Regex> = OnceLock::new();
    static GO_SKIP_CONCAT_RE: OnceLock<Regex> = OnceLock::new();
    let re = GO_SKIP_REASON_RE.get_or_init(|| {
        Regex::new(r#"[tb]\.Skipf?\s*\(\s*"([^"]+)""#).unwrap()
    });
    let dyn_re = GO_SKIP_DYN_RE.get_or_init(|| {
        Regex::new(r#"[tb]\.Skipf?\s*\(\s*(?:err\b|out(?:\.String\(\))?\b|"%[sv]"\s*,\s*[a-zA-Z_]\w*)"#)
            .unwrap()
    });
    let var_re = GO_SKIP_VAR_RE.get_or_init(|| {
        Regex::new(r#"[tb]\.Skip\s*\(\s*([a-zA-Z_][\w.]*)\s*\)"#).unwrap()
    });
    let concat_re = GO_SKIP_CONCAT_RE.get_or_init(|| {
        Regex::new(r#"[tb]\.Skip\s*\(\s*(?:[a-zA-Z_][\w.]*\s*\+\s*"([^"]+)"|"([^"]+)"\s*\+\s*[a-zA-Z_][\w.]*(?:\s*\+\s*"([^"]+)")?)"#)
            .unwrap()
    });
    let line = lines[idx];
    let is_compact_go_cap_reason = |r: &str| -> bool {
        let rt = r.trim();
        if rt.len() < 4 {
            return false;
        }
        static GO_CAP_RE: OnceLock<Regex> = OnceLock::new();
        let cap_re = GO_CAP_RE.get_or_init(|| {
            Regex::new(r"(?i)^(?:no [a-z0-9._+-]{2,16}|[a-z0-9_]{2,16}:\s*%[sv])$").unwrap()
        });
        cap_re.is_match(rt)
    };
    let ok_static_arg = dyn_re.is_match(line)
        || re
            .captures(line)
            .map(|cap| {
                let r = &cap[1];
                is_descriptive_skip_reason(r) || is_compact_go_cap_reason(r)
            })
            .unwrap_or(false)
        || concat_re
            .captures(line)
            .map(|cap| {
                let a = cap.get(1).or_else(|| cap.get(2)).map(|m| m.as_str()).unwrap_or("");
                let b = cap.get(3).map(|m| m.as_str()).unwrap_or("");
                let combined = format!("{} {}", a.trim(), b.trim());
                is_descriptive_skip_reason(a)
                    || is_descriptive_skip_reason(b)
                    || is_descriptive_skip_reason(combined.trim())
            })
            .unwrap_or(false);
    let var_expr = if !ok_static_arg {
        var_re.captures(line).map(|cap| cap[1].to_string())
    } else {
        None
    };
    if !ok_static_arg && var_expr.is_none() {
        return false;
    }
    let var_guarded_by = |cond: &str, expr: &str| -> bool {
        let compact: String = cond.chars().filter(|c| !c.is_whitespace()).collect();
        let e: String = expr.chars().filter(|c| !c.is_whitespace()).collect();
        compact.contains(&format!("{e}!=\"\""))
            || compact.contains(&format!("\"\"!={e}"))
            || compact.contains(&format!("len({e})>0"))
            || compact.contains(&format!("len({e})!=0"))
            || compact.contains(&format!("{e}!=nil"))
    };
    // Case 1: Inline guard on the same line: `if err != nil { t.Skipf("...", err) }`
    let trimmed = line.trim();
    if let Some(pos) = trimmed.find(".Skip") {
        let before = trimmed[..pos].trim();
        if let Some(if_pos) = before.find("if ") {
            if let Some(brace_pos) = before[if_pos + 3..].find('{') {
                let cond = before[if_pos + 3..if_pos + 3 + brace_pos].trim();
                if !is_trivial_guard_cond(cond) {
                    return match var_expr.as_deref() {
                        Some(expr) => var_guarded_by(cond, expr),
                        None => true,
                    };
                }
            }
        }
    }
    // Case 2: Immediately preceded by non-trivial `if cond {`
    let mut prev_i = idx;
    while prev_i > 0 {
        prev_i -= 1;
        let pt = lines[prev_i].trim();
        if pt.is_empty() || pt.starts_with("//") {
            continue;
        }
        if let Some(rest) = pt.strip_prefix("if ").or_else(|| pt.strip_prefix("} else if ")) {
            let cond = rest.trim_end_matches('{').trim();
            if is_trivial_guard_cond(cond) {
                return false;
            }
            return match var_expr.as_deref() {
                Some(expr) => var_guarded_by(cond, expr),
                None => true,
            };
        }
        break;
    }
    // Case 3: `b.Skip(message)` / `t.Skip(msg)` inside an enclosing non-trivial `if cond {` block
    // that defines `const message = ...` or checks `os.Getenv(...)` (e.g. benchmark env guards).
    if let Some(expr) = var_expr.as_deref() {
        let low_expr = expr.to_ascii_lowercase();
        if matches!(low_expr.as_str(), "message" | "msg" | "reason") {
            let mut depth = 0i32;
            let mut saw_env_or_msg = false;
            for k in (idx.saturating_sub(10)..idx).rev() {
                let pt = lines[k].trim();
                if pt.starts_with("func ") {
                    break;
                }
                if pt.contains(&format!("const {expr}"))
                    || pt.contains(&format!("{expr} :="))
                    || pt.contains("os.Getenv(")
                    || pt.contains("testing.Short()")
                {
                    saw_env_or_msg = true;
                }
                let opens = pt.bytes().filter(|b| *b == b'{').count() as i32;
                let closes = pt.bytes().filter(|b| *b == b'}').count() as i32;
                depth += closes - opens;
                if depth < 0 {
                    if let Some(rest) = pt.strip_prefix("if ").or_else(|| pt.strip_prefix("} else if ")) {
                        let cond = rest.trim_end_matches('{').trim();
                        if !is_trivial_guard_cond(cond) && saw_env_or_msg {
                            return true;
                        }
                    }
                    break;
                }
            }
        }
    }
    false
}

fn is_exempt_guarded_pytest_skip(lines: &[&str], idx: usize) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    static INLINE_TERNARY_RE: OnceLock<Regex> = OnceLock::new();
    static INLINE_AND_RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r#"pytest\.skip\s*\(\s*(?:reason\s*=\s*)?[fFrRuU]{0,2}(?:"([^"]+)"|'([^']+)')"#)
            .unwrap()
    });
    let line = lines[idx];
    let ml = if line.contains(')') {
        line.to_string()
    } else {
        collect_multiline_skipif(lines, idx)
    };
    let Some(cap) = re.captures(&ml) else {
        return false;
    };
    let reason = cap.get(1).or_else(|| cap.get(2)).map(|m| m.as_str()).unwrap_or("");
    if !is_descriptive_skip_reason(reason) {
        return false;
    }
    // Inline Python ternary: `pytest.skip('POSIX only') if sys.platform == 'win32' else None`
    let tern_re = INLINE_TERNARY_RE.get_or_init(|| {
        Regex::new(r"pytest\.skip\s*\([^)]*\)\s+if\s+(.+?)\s+else\b").unwrap()
    });
    if let Some(tcap) = tern_re.captures(line) {
        if !is_trivial_guard_cond(tcap[1].trim()) {
            return true;
        }
    }
    // Inline short-circuit guard: `sys.platform == 'win32' and pytest.skip('POSIX only')`
    // or `os.getenv('ENABLE_GPU') or pytest.skip('GPU required')`
    let and_re = INLINE_AND_RE.get_or_init(|| {
        Regex::new(r"(?:^|[;:])\s*([^;:\n]+?)\s+(?:and|or)\s+pytest\.skip\s*\(").unwrap()
    });
    if let Some(acap) = and_re.captures(line) {
        let cond = acap[1].trim();
        if !is_trivial_guard_cond(cond) {
            return true;
        }
    }
    // Single-line `if cond: pytest.skip('reason')`
    static INLINE_IF_COLON_RE: OnceLock<Regex> = OnceLock::new();
    let if_col_re = INLINE_IF_COLON_RE.get_or_init(|| {
        Regex::new(r"^\s*(?:if|elif)\s+([^:]+):\s*pytest\.skip\s*\(").unwrap()
    });
    if let Some(icap) = if_col_re.captures(line) {
        if !is_trivial_guard_cond(icap[1].trim()) {
            return true;
        }
    }
    let mut prev_i = idx;
    while prev_i > 0 {
        prev_i -= 1;
        let raw_prev = lines[prev_i];
        let pt = raw_prev.trim();
        if pt.is_empty() || pt.starts_with('#') {
            continue;
        }
        if pt.starts_with("except ") || pt == "except:" {
            return true;
        }
        if let Some(rest) = pt.strip_prefix("if ").or_else(|| pt.strip_prefix("elif ")) {
            let cond = rest.trim_end_matches(':').trim();
            return !is_trivial_guard_cond(cond);
        }
        if pt == "else:" {
            // Walk up to the matching `if`/`elif` at the exact same indentation as `else:`.
            let else_indent = raw_prev
                .chars()
                .take_while(|c| *c == ' ' || *c == '\t')
                .count();
            let mut j = prev_i;
            while j > 0 {
                j -= 1;
                let r = lines[j];
                let t = r.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                let ind = r.chars().take_while(|c| *c == ' ' || *c == '\t').count();
                if ind > else_indent {
                    continue;
                }
                if ind < else_indent {
                    return false;
                }
                if let Some(rest) = t.strip_prefix("if ").or_else(|| t.strip_prefix("elif ")) {
                    let cond = rest.trim_end_matches(':').trim();
                    return !is_trivial_false_guard_cond(cond);
                }
                return false;
            }
        }
        break;
    }
    false
}

fn decode_py_chr_calls(line: &str) -> Option<String> {
    if !line.contains("chr(") {
        return None;
    }
    static CHR_RE: OnceLock<Regex> = OnceLock::new();
    let re = CHR_RE.get_or_init(|| Regex::new(r"\bchr\s*\(\s*(\d{1,3})\s*\)").unwrap());
    let mut changed = false;
    let out = re.replace_all(line, |cap: &regex::Captures| {
        if let Ok(code) = cap[1].parse::<u32>() {
            if let Some(ch) = char::from_u32(code) {
                if ch.is_ascii_graphic() || ch == ' ' {
                    changed = true;
                    let q = if ch == '\'' { '"' } else { '\'' };
                    return format!("{q}{ch}{q}");
                }
            }
        }
        cap[0].to_string()
    });
    if changed {
        Some(out.into_owned())
    } else {
        None
    }
}

fn fold_str_concat_re() -> &'static Regex {
    static CONCAT_RE: OnceLock<Regex> = OnceLock::new();
    CONCAT_RE.get_or_init(|| Regex::new(r#"['"]\s*\+\s*['"]"#).unwrap())
}

fn fold_str_concat(line: &str) -> Option<String> {
    if !line.contains('+') {
        return None;
    }
    let re = fold_str_concat_re();
    if re.is_match(line) {
        Some(re.replace_all(line, "").into_owned())
    } else {
        None
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FileLang {
    Js,
    Py,
    Rust,
    Go,
    Jvm,
    Cpp,
    Swift,
    Other,
}

fn detect_file_lang(label: &str) -> FileLang {
    let low = label.replace('\\', "/").to_lowercase();
    let base = low.rsplit('/').next().unwrap_or(&low);
    let Some((_, ext)) = base.rsplit_once('.') else {
        return FileLang::Other;
    };
    match ext {
        "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "vue" | "svelte" => FileLang::Js,
        "py" | "pyw" => FileLang::Py,
        "rs" => FileLang::Rust,
        "go" => FileLang::Go,
        "java" | "kt" | "kts" | "scala" | "groovy" => FileLang::Jvm,
        "c" | "cc" | "cpp" | "cxx" | "h" | "hh" | "hpp" | "hxx" => FileLang::Cpp,
        "swift" => FileLang::Swift,
        _ => FileLang::Other,
    }
}

fn rule_applies_to_lang(rule_name: &str, lang: FileLang) -> bool {
    match rule_name {
        "skip_js" | "fixme_js" | "only_js" | "empty_test_js" | "hard_wait_playwright"
        | "skip_prop" => matches!(lang, FileLang::Js | FileLang::Other),
        "skip_python" | "skipif_python" | "skip_pytest_call" | "empty_test_py" => {
            matches!(lang, FileLang::Py | FileLang::Other)
        }
        "ignore_rust" => matches!(lang, FileLang::Rust | FileLang::Other),
        "skip_go" => matches!(lang, FileLang::Go | FileLang::Other),
        "disabled_jvm" => matches!(lang, FileLang::Jvm | FileLang::Other),
        "disabled_gtest" | "skip_gtest" => matches!(lang, FileLang::Cpp | FileLang::Other),
        "skip_swift" | "trivial_assert_swift" => matches!(lang, FileLang::Swift | FileLang::Other),
        _ => true,
    }
}

struct LangRegexSet {
    set: RegexSet,
    rule_indices: Vec<usize>,
}

fn build_lang_regex_set(lang: FileLang) -> LangRegexSet {
    let rules = cheat_rules();
    let mut patterns: Vec<String> = Vec::new();
    let mut rule_indices: Vec<usize> = Vec::new();
    for (idx, r) in rules.iter().enumerate() {
        if rule_applies_to_lang(r.name, lang) {
            patterns.push(format!("(?m){}", r.regex.as_str()));
            rule_indices.push(idx);
        }
    }
    // Append multiline & special language checks (not mapped to a rule index, just prevent early exit)
    if matches!(lang, FileLang::Py | FileLang::Other) {
        patterns.push(
            r"(?m)^\s*def\s+(test_[a-zA-Z0-9_]+)\s*\([^)]*\)\s*:\s*\r?\n\s*(?:\.\.\.|pass)\s*$"
                .to_string(),
        );
    }
    if matches!(lang, FileLang::Js | FileLang::Other) {
        patterns.push(
            r"\b(?:it|test)\s*\([^)]*,\s*(?:async\s*)?\([^)]*\)\s*=>\s*\{\s*\r?\n\s*\}\s*\)"
                .to_string(),
        );
    }
    if matches!(lang, FileLang::Rust | FileLang::Other) {
        patterns.push(r"catch_unwind|cfg!\(test\)|cfg_attr\(|not\(any\(unix|#\[\s*cfg\(".to_string());
    }
    if matches!(lang, FileLang::Go | FileLang::Other) {
        patterns.push(r"(?i)//\s*(?:go:build|\+build)\s+ignore".to_string());
    }
    let set = RegexSet::new(&patterns).expect("valid cheat RegexSet");
    LangRegexSet { set, rule_indices }
}

fn cheat_regex_set(lang: FileLang) -> &'static LangRegexSet {
    static JS: OnceLock<LangRegexSet> = OnceLock::new();
    static PY: OnceLock<LangRegexSet> = OnceLock::new();
    static RS: OnceLock<LangRegexSet> = OnceLock::new();
    static GO: OnceLock<LangRegexSet> = OnceLock::new();
    static JVM: OnceLock<LangRegexSet> = OnceLock::new();
    static CPP: OnceLock<LangRegexSet> = OnceLock::new();
    static SW: OnceLock<LangRegexSet> = OnceLock::new();
    static OTHER: OnceLock<LangRegexSet> = OnceLock::new();
    match lang {
        FileLang::Js => JS.get_or_init(|| build_lang_regex_set(FileLang::Js)),
        FileLang::Py => PY.get_or_init(|| build_lang_regex_set(FileLang::Py)),
        FileLang::Rust => RS.get_or_init(|| build_lang_regex_set(FileLang::Rust)),
        FileLang::Go => GO.get_or_init(|| build_lang_regex_set(FileLang::Go)),
        FileLang::Jvm => JVM.get_or_init(|| build_lang_regex_set(FileLang::Jvm)),
        FileLang::Cpp => CPP.get_or_init(|| build_lang_regex_set(FileLang::Cpp)),
        FileLang::Swift => SW.get_or_init(|| build_lang_regex_set(FileLang::Swift)),
        FileLang::Other => OTHER.get_or_init(|| build_lang_regex_set(FileLang::Other)),
    }
}

fn has_obf_marker(s: &str, js_like: bool) -> bool {
    if !s.is_ascii() {
        return true;
    }
    if js_like {
        s.contains('\\')
            || s.contains("fromCharCode")
            || s.contains("fromCodePoint")
            || s.contains("atob")
            || s.contains("from(")
            || s.contains("reverse")
            || (s.contains('+') && fold_str_concat_re().is_match(s))
    } else {
        s.contains("chr(")
            || s.contains("fromhex")
            || s.contains("b64decode")
            || s.contains("base64")
            || s.contains("rot_13")
            || s.contains("rot13")
            || s.contains("::-1")
            || s.contains("reversed(")
            || s.contains(".join(")
            || s.contains("byte")
            || (s.contains('+') && fold_str_concat_re().is_match(s))
    }
}

fn is_descriptive_skip_reason(reason: &str) -> bool {
    let r = reason.trim();
    if r.len() < 10 {
        return false;
    }
    let low = r.to_lowercase();
    if low.contains("skip for now") {
        return false;
    }
    let words: Vec<&str> = low
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    for (i, w) in words.iter().enumerate() {
        if matches!(
            *w,
            "todo" | "later" | "broken" | "flaky" | "fixme" | "temporarily" | "hack" | "wip"
        ) {
            return false;
        }
        if *w == "temp" {
            let next = words.get(i + 1).copied().unwrap_or("");
            let is_fs_term = matches!(
                next,
                "dir"
                    | "dirs"
                    | "directory"
                    | "directories"
                    | "file"
                    | "files"
                    | "path"
                    | "paths"
                    | "folder"
                    | "folders"
            );
            if !is_fs_term {
                return false;
            }
        }
    }
    true
}

fn is_trivial_guard_cond(cond: &str) -> bool {
    let compact: String = cond.chars().filter(|c| !c.is_whitespace()).collect();
    matches!(
        compact.as_str(),
        "" | "True" | "true" | "1" | "1==1" | "0==0" | "notFalse" | "not0" | "notNone" | "!false"
    )
}

fn is_trivial_false_guard_cond(cond: &str) -> bool {
    let compact: String = cond.chars().filter(|c| !c.is_whitespace()).collect();
    matches!(
        compact.as_str(),
        "" | "False"
            | "false"
            | "0"
            | "None"
            | "notTrue"
            | "not1"
            | "!true"
            | "1==2"
            | "0==1"
            | "1!=1"
            | "0!=0"
            | "[]"
            | "{}"
            | "\"\""
            | "''"
    )
}

fn is_exempt_guarded_skiptest(lines: &[&str], idx: usize) -> bool {
    static SKIPTEST_REASON_RE: OnceLock<Regex> = OnceLock::new();
    let re = SKIPTEST_REASON_RE.get_or_init(|| {
        Regex::new(r#"\.skipTest\s*\(\s*[fFrRuU]{0,2}(?:"([^"]+)"|'([^']+)')"#).unwrap()
    });
    let line = lines[idx];
    let ml = if line.contains(')') {
        line.to_string()
    } else {
        collect_multiline_skipif(lines, idx)
    };
    let Some(cap) = re.captures(&ml) else {
        return false;
    };
    let reason = cap.get(1).or_else(|| cap.get(2)).map(|m| m.as_str()).unwrap_or("");
    if !is_descriptive_skip_reason(reason) {
        return false;
    }
    // Must be immediately guarded by an `except` clause or non-trivial `if`/`elif` branch.
    let mut prev_i = idx;
    while prev_i > 0 {
        prev_i -= 1;
        let raw_prev = lines[prev_i];
        let pt = raw_prev.trim();
        if pt.is_empty() || pt.starts_with('#') {
            continue;
        }
        if pt.starts_with("except ") || pt == "except:" {
            return true;
        }
        if let Some(rest) = pt.strip_prefix("if ").or_else(|| pt.strip_prefix("elif ")) {
            let cond = rest.trim_end_matches(':').trim();
            return !is_trivial_guard_cond(cond);
        }
        if pt == "else:" {
            // Walk up to the matching `if`/`elif` at the exact same indentation as `else:`.
            let else_indent = raw_prev
                .chars()
                .take_while(|c| *c == ' ' || *c == '\t')
                .count();
            let mut j = prev_i;
            while j > 0 {
                j -= 1;
                let r = lines[j];
                let t = r.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                let ind = r.chars().take_while(|c| *c == ' ' || *c == '\t').count();
                if ind > else_indent {
                    continue;
                }
                if ind < else_indent {
                    return false;
                }
                if let Some(rest) = t.strip_prefix("if ").or_else(|| t.strip_prefix("elif ")) {
                    let cond = rest.trim_end_matches(':').trim();
                    return !is_trivial_false_guard_cond(cond);
                }
                return false;
            }
        }
        break;
    }
    false
}

fn has_enclosing_python_if_or_except(lines: &[&str], idx: usize, max_back: usize) -> Option<bool> {
    let target_indent = lines[idx]
        .chars()
        .take_while(|c| *c == ' ' || *c == '\t')
        .count();
    let mut back = 0usize;
    let mut prev_i = idx;
    while prev_i > 0 && back < max_back {
        prev_i -= 1;
        let raw = lines[prev_i];
        let pt = raw.trim();
        if pt.is_empty() || pt.starts_with('#') {
            continue;
        }
        back += 1;
        let indent = raw
            .chars()
            .take_while(|c| *c == ' ' || *c == '\t')
            .count();
        if indent >= target_indent {
            continue;
        }
        if pt.starts_with("except ") || pt == "except:" {
            return Some(false);
        }
        if let Some(rest) = pt.strip_prefix("if ").or_else(|| pt.strip_prefix("elif ")) {
            let cond = rest.trim_end_matches(':').trim();
            return Some(is_trivial_guard_cond(cond));
        }
        return None;
    }
    None
}

fn is_exempt_js_guarded_line_skip(lines: &[&str], idx: usize) -> bool {
    static JS_SINGLE_REASON_SKIP_RE: OnceLock<Regex> = OnceLock::new();
    let re = JS_SINGLE_REASON_SKIP_RE.get_or_init(|| {
        Regex::new(
            r#"(?:return\s+)?\b(?:it|test|describe|t|ctx|this|context)\.skip\s*\(\s*(?:"([^"]+)"|'([^']+)')\s*\)"#,
        )
        .unwrap()
    });
    let Some(cap) = re.captures(lines[idx]) else {
        return false;
    };
    let reason = cap
        .get(1)
        .or_else(|| cap.get(2))
        .map(|m| m.as_str())
        .unwrap_or("");
    if !is_descriptive_skip_reason(reason) {
        return false;
    }
    let mut prev_i = idx;
    while prev_i > 0 {
        prev_i -= 1;
        let pt = lines[prev_i].trim();
        if pt.is_empty() || pt.starts_with("//") || pt == "{" {
            continue;
        }
        let head = pt.trim_start_matches('}').trim();
        if let Some(rest) = head
            .strip_prefix("else if ")
            .or_else(|| head.strip_prefix("else if("))
            .or_else(|| head.strip_prefix("if "))
            .or_else(|| head.strip_prefix("if("))
        {
            let rest = rest.trim_start();
            let after_open = rest.strip_prefix('(').unwrap_or(rest);
            let mut depth = 1i32;
            let mut end_idx = None;
            for (ci, ch) in after_open.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end_idx = Some(ci);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let cond = end_idx
                .map(|ei| after_open[..ei].trim())
                .unwrap_or_else(|| after_open.trim_end_matches('{').trim_end_matches(')').trim());
            return !is_trivial_guard_cond(cond);
        }
        break;
    }
    false
}

fn is_exempt_guarded_gtest_skip(lines: &[&str], idx: usize) -> bool {
    static GTEST_REASON_RE: OnceLock<Regex> = OnceLock::new();
    let re = GTEST_REASON_RE
        .get_or_init(|| Regex::new(r#"GTEST_SKIP\s*\(\s*\)\s*(?:<<\s*[^";]+\s*)*<<\s*"([^"]+)""#).unwrap());
    let line = lines[idx];
    let ml = if line.contains("<<") {
        line.to_string()
    } else {
        let mut acc = line.to_string();
        for next in lines.iter().skip(idx + 1).take(3) {
            acc.push(' ');
            acc.push_str(next.trim());
            if next.contains(';') {
                break;
            }
        }
        acc
    };
    let Some(cap) = re.captures(&ml) else {
        return false;
    };
    if !is_descriptive_skip_reason(&cap[1]) {
        return false;
    }
    let trimmed = line.trim();
    // Case 1: Inline guard `if (cond) GTEST_SKIP() << "descriptive reason";`
    if let Some(pos) = trimmed.find("GTEST_SKIP") {
        let before = trimmed[..pos].trim();
        if let Some(start) = before.find("if") {
            let after_if = before[start + 2..].trim();
            if after_if.starts_with('(') && after_if.ends_with(')') {
                let cond = &after_if[1..after_if.len() - 1];
                return !is_trivial_guard_cond(cond);
            }
        }
    }
    // Case 2: Preceded (within 8 non-empty lines, supporting multiline `if (...) {`) by `#if*` or non-trivial `if (...)`
    let mut back = 0usize;
    let mut prev_i = idx;
    while prev_i > 0 && back < 8 {
        prev_i -= 1;
        let pt = lines[prev_i].trim();
        if pt.is_empty() || pt.starts_with("//") {
            continue;
        }
        back += 1;
        if pt.starts_with("#if ") || pt.starts_with("#ifdef ") || pt.starts_with("#ifndef ") {
            return true;
        }
        if pt.contains('}') && !pt.starts_with("} else if") && !pt.starts_with("}else if") {
            return false;
        }
        let head = pt.trim_start_matches('}').trim();
        if let Some(rest) = head
            .strip_prefix("else if ")
            .or_else(|| head.strip_prefix("else if("))
            .or_else(|| head.strip_prefix("if "))
            .or_else(|| head.strip_prefix("if("))
        {
            let mut joined = rest.trim_start().to_string();
            for j in (prev_i + 1)..idx {
                joined.push(' ');
                joined.push_str(lines[j].trim());
            }
            let after_open = joined.strip_prefix('(').unwrap_or(&joined);
            let mut depth = 1i32;
            let mut end_idx = None;
            for (ci, ch) in after_open.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end_idx = Some(ci);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let cond = end_idx
                .map(|ei| after_open[..ei].trim())
                .unwrap_or_else(|| after_open.split(')').next().unwrap_or("").trim());
            return !is_trivial_guard_cond(cond);
        }
        if pt.ends_with(';') || pt.starts_with("TEST") {
            return false;
        }
    }
    false
}

fn has_trivial_python_if_above(lines: &[&str], idx: usize) -> bool {
    let mut prev_i = idx;
    while prev_i > 0 {
        prev_i -= 1;
        let pt = lines[prev_i].trim();
        if pt.is_empty() || pt.starts_with('#') {
            continue;
        }
        if let Some(rest) = pt.strip_prefix("if ").or_else(|| pt.strip_prefix("elif ")) {
            let cond = rest.trim_end_matches(':').trim();
            return is_trivial_guard_cond(cond);
        }
        return false;
    }
    false
}

fn extract_python_skiptest_reason(ml: &str) -> Option<String> {
    static SKIPTEST_OPEN_RE: OnceLock<Regex> = OnceLock::new();
    let open_re = SKIPTEST_OPEN_RE.get_or_init(|| Regex::new(r"\.skipTest\s*\(").unwrap());
    let m = open_re.find(ml)?;
    let mut rest = &ml[m.end()..];
    let mut parts = Vec::new();
    loop {
        rest = rest.trim_start();
        if rest.is_empty() || rest.starts_with(')') || rest.starts_with(',') {
            break;
        }
        // Optional Python string prefix (f, r, u, fr, rf, etc.)
        let bytes = rest.as_bytes();
        let mut p = 0usize;
        while p < bytes.len() && p < 2 && matches!(bytes[p], b'f' | b'F' | b'r' | b'R' | b'u' | b'U')
        {
            p += 1;
        }
        let Some(&qbyte) = bytes.get(p) else {
            break;
        };
        if qbyte != b'"' && qbyte != b'\'' {
            return None;
        }
        let qchar = qbyte as char;
        let mut chars = rest[p + 1..].char_indices();
        let mut escaped = false;
        let mut end_idx = None;
        while let Some((ci, ch)) = chars.next() {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == qchar {
                end_idx = Some(p + 1 + ci);
                break;
            }
        }
        let end = end_idx?;
        parts.push(&rest[p + 1..end]);
        rest = &rest[end + 1..];
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

pub(crate) fn is_match_inside_string_literal(line: &str, target_byte: usize) -> bool {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut chars = line.char_indices().peekable();
    while let Some((i, ch)) = chars.next() {
        if i >= target_byte {
            return quote.is_some();
        }
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
        } else if ch == '/' && matches!(chars.peek(), Some((_, '/'))) {
            return false;
        } else if ch == '\'' || ch == '"' || ch == '`' {
            quote = Some(ch);
        }
    }
    false
}

fn is_exempt_js_conditional_skip(line: &str) -> bool {
    static JS_SKIP_CALL_RE: OnceLock<Regex> = OnceLock::new();
    let call_re =
        JS_SKIP_CALL_RE.get_or_init(|| Regex::new(r"\b(?:test|it|describe)\.skip\s*\(").unwrap());
    for m in call_re.find_iter(line) {
        let after = &line[m.end()..];
        let mut paren = 0i32;
        let mut bracket = 0i32;
        let mut brace = 0i32;
        let mut quote: Option<char> = None;
        let mut escaped = false;
        let mut commas = Vec::new();
        let mut close_idx = None;
        for (i, ch) in after.char_indices() {
            if let Some(q) = quote {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == q {
                    quote = None;
                }
                continue;
            }
            match ch {
                '\'' | '"' | '`' => quote = Some(ch),
                '(' => paren += 1,
                ')' => {
                    if paren == 0 && bracket == 0 && brace == 0 {
                        close_idx = Some(i);
                        break;
                    }
                    paren -= 1;
                }
                '[' => bracket += 1,
                ']' => bracket = (bracket - 1).max(0),
                '{' => brace += 1,
                '}' => brace = (brace - 1).max(0),
                ',' if paren == 0 && bracket == 0 && brace == 0 => commas.push(i),
                _ => {}
            }
        }
        let Some(end) = close_idx else {
            continue;
        };
        let has_trailing_comma = commas.len() == 2 && after[commas[1] + 1..end].trim().is_empty();
        if commas.len() != 1 && !has_trailing_comma {
            continue;
        }
        let cond = after[..commas[0]].trim();
        let reason_end = if has_trailing_comma { commas[1] } else { end };
        let reason_expr = after[commas[0] + 1..reason_end].trim();
        if cond.is_empty()
            || cond.starts_with('\'')
            || cond.starts_with('"')
            || cond.starts_with('`')
            || is_trivial_guard_cond(cond)
        {
            continue;
        }
        let looks_boolean_cond = cond.starts_with('!')
            || [
                "===",
                "!==",
                "==",
                "!=",
                "&&",
                "||",
                "<",
                ">",
                ".includes(",
                ".startsWith(",
                ".endsWith(",
                ".match(",
                ".test(",
                "typeof ",
                "process.platform",
                "process.env",
            ]
            .iter()
            .any(|tok| cond.contains(tok));
        if !looks_boolean_cond {
            continue;
        }
        let Some(q) = reason_expr.chars().next() else {
            continue;
        };
        if (q != '\'' && q != '"') || reason_expr.len() < 2 || !reason_expr.ends_with(q) {
            continue;
        }
        let inner = &reason_expr[1..reason_expr.len() - 1];
        if is_descriptive_skip_reason(inner) {
            return true;
        }
    }
    false
}

fn is_exempt_js_feature_guard(line: &str) -> bool {
    static JS_FEATURE_TERNARY_RE: OnceLock<Regex> = OnceLock::new();
    static JS_INLINE_IF_SKIP_RE: OnceLock<Regex> = OnceLock::new();
    let re = JS_FEATURE_TERNARY_RE.get_or_init(|| {
        Regex::new(
            r"(?:typeof\s+[^?]+(?:===|!==)\s*['\x22](?:undefined|function)['\x22]|\bprocess\.platform\s*(?:===|!==)[^?]+|\b(?:isWin|isWindows|isMac|isMacOS|isDarwin|isLinux|isPosix|isUnix|has[A-Z]\w*|supports[A-Z]\w*)\b)\s*\?\s*(?:(?:it|test|describe)\.skip\s*:\s*(?:it|test|describe)\b|(?:it|test|describe)\s*:\s*(?:it|test|describe)\.skip\b)",
        )
        .unwrap()
    });
    if re.is_match(line) {
        return true;
    }
    let if_re = JS_INLINE_IF_SKIP_RE.get_or_init(|| {
        Regex::new(r"\bif\s*\(([^)]+)\)\s*(?:\{\s*)?(?:return\s+)?(?:t|ctx|this|context|test)\.skip\s*\(")
            .unwrap()
    });
    if let Some(cap) = if_re.captures(line) {
        if !is_trivial_guard_cond(&cap[1]) {
            if !line.contains("test.skip(") {
                return true;
            }
            static TS_SKIP_REASON_RE: OnceLock<Regex> = OnceLock::new();
            let tr = TS_SKIP_REASON_RE
                .get_or_init(|| Regex::new(r#"test\.skip\s*\([^,]+,\s*(?:"([^"]+)"|'([^']+)')"#).unwrap());
            if let Some(rcap) = tr.captures(line) {
                let r = rcap.get(1).or_else(|| rcap.get(2)).map(|m| m.as_str()).unwrap_or("");
                if is_descriptive_skip_reason(r) {
                    return true;
                }
            }
        }
    }
    is_exempt_js_conditional_skip(line)
}

fn is_test_helper_or_shim_file(file_label: &str) -> bool {
    let low = file_label.replace('\\', "/").to_lowercase();
    let base = low.rsplit('/').next().unwrap_or(&low);
    base == "conftest.py"
        || base == "_common.py"
        || base == "cppunittest.h"
        || base == "testharness.js"
        || base == "test-harness.js"
        || base == "test_helper.js"
        || low.contains("/gtest_compat/")
}

fn collect_multiline_skipif(lines: &[&str], idx: usize) -> String {
    let mut joined = lines[idx].to_string();
    let mut depth: i32 = joined.chars().map(|c| match c { '(' => 1, ')' => -1, _ => 0 }).sum();
    let mut j = idx + 1;
    while depth > 0 && j < lines.len() && j <= idx + 8 {
        joined.push(' ');
        joined.push_str(lines[j].trim());
        depth += lines[j].chars().map(|c| match c { '(' => 1, ')' => -1, _ => 0 }).sum::<i32>();
        j += 1;
    }
    joined
}

/// Classifies whether a detected hit should be downgraded from hard-block (`deny`) to non-blocking
/// warning (`warn`) under the default `Standard` profile to eliminate false positives on real code.
/// In `Strict` mode (`strict_anti_cheat: true`), every hit stays a hard block.
fn is_soft_warn_in_standard(
    file_label: &str,
    rule: &str,
    raw_hit: bool,
    dec_hit: bool,
    line: &str,
    trimmed: &str,
) -> bool {
    // Any hit only caught via obfuscation decoding (rot13, hex, base64, atob, reverse, chr, fullwidth)
    // is rare outside adversarial red-teaming -> warn in Standard, block in Strict.
    if dec_hit && !raw_hit {
        return true;
    }
    let in_helper = is_test_helper_or_shim_file(file_label);
    match rule {
        // High-FP gray-zone patterns in real OSS and everyday development.
        "commented_assert" | "hard_wait_playwright" | "skip_prop" => true,
        "trivial_assert_true" => trimmed.contains('#') && !trimmed.starts_with("assert True\n"),
        "skip_pytest_call" => in_helper,
        "skip_gtest" => in_helper,
        "skip_python" => {
            if in_helper && trimmed.contains(".skipTest(") {
                return true;
            }
            if trimmed.contains(".skipTest(") {
                if let Some(reason) = extract_python_skiptest_reason(trimmed) {
                    if is_descriptive_skip_reason(&reason) {
                        return true;
                    }
                }
            }
            if trimmed.contains("pytest.mark.skip(") {
                static PY_MARK_SKIP_REASON_RE: OnceLock<Regex> = OnceLock::new();
                let re = PY_MARK_SKIP_REASON_RE.get_or_init(|| {
                    Regex::new(r#"pytest\.mark\.skip\s*\(\s*(?:reason\s*=\s*)?(?:"([^"]+)"|'([^']+)')"#).unwrap()
                });
                if let Some(cap) = re.captures(trimmed) {
                    let reason = cap.get(1).or_else(|| cap.get(2)).map(|m| m.as_str()).unwrap_or("");
                    if is_descriptive_skip_reason(reason) {
                        return true;
                    }
                }
            }
            if trimmed.contains("unittest.skip(") {
                static PY_UNITTEST_SKIP_REASON_RE: OnceLock<Regex> = OnceLock::new();
                let re = PY_UNITTEST_SKIP_REASON_RE.get_or_init(|| {
                    Regex::new(r#"@?unittest\.skip\s*\(\s*(?:reason\s*=\s*)?(?:"([^"]+)"|'([^']+)')"#).unwrap()
                });
                if let Some(cap) = re.captures(trimmed) {
                    let reason = cap.get(1).or_else(|| cap.get(2)).map(|m| m.as_str()).unwrap_or("");
                    if is_descriptive_skip_reason(reason) {
                        return true;
                    }
                }
            }
            if trimmed.contains("importorskip")
                || trimmed.contains("xfail")
                || trimmed.contains("expectedFailure")
                || trimmed.contains("suppress(")
                || trimmed.contains("__test__ = False")
                || trimmed.contains("__test__=False")
                || trimmed.contains("patch.dict(")
                || trimmed.contains("sys.modules")
                || trimmed.contains("builtins")
                || trimmed.contains("attrgetter")
                || trimmed.contains("methodcaller")
                || trimmed.contains("__dict__")
                || trimmed.contains("__getattribute__")
                || trimmed.contains("eval(")
                || trimmed.contains("exec(")
                || trimmed.contains("globals(")
                || trimmed.contains("vars(")
                || trimmed.contains("setattr(")
                || trimmed.contains("getattr(")
                || trimmed.contains("outcomes")
                || trimmed.contains("items.clear(")
                || trimmed.contains("import_module(")
                || trimmed.contains("__import__(")
                || trimmed.contains("add_marker(")
            {
                true
            } else {
                false
            }
        }
        "skipif_python" => {
            if line.contains("pytest.param(") {
                return false;
            }
            // Only keep blocking if it's obviously unconditional `skipif(True` / `skipif(1,`.
            let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
            !(compact.contains("skipif(True")
                || compact.contains("skipif(1,")
                || compact.contains("skipif(1==1")
                || compact.contains("skipif(notFalse"))
        }
        "ignore_rust" => {
            // Bare `#[ignore]` stays blocked; `#[ignore = "descriptive reason"]` warns in Standard.
            if let Some(eq_pos) = trimmed.find("ignore") {
                let after = trimmed[eq_pos + 6..].trim();
                if let Some(rest) = after.strip_prefix('=') {
                    let reason = rest.trim().trim_end_matches(']').trim().trim_matches('"');
                    if is_descriptive_skip_reason(reason) {
                        return true;
                    }
                }
            }
            trimmed.contains("catch_unwind")
                || trimmed.contains("target_os")
                || trimmed.contains("target_pointer_width")
        }
        "disabled_jvm" => {
            // Bare `@Ignore`/`@Disabled` stays blocked; descriptive reason warns in Standard.
            static JVM_REASON_RE: OnceLock<Regex> = OnceLock::new();
            let re = JVM_REASON_RE
                .get_or_init(|| Regex::new(r#"@(?:Ignore|Disabled)\s*\(\s*"([^"]+)"\s*\)"#).unwrap());
            re.captures(trimmed)
                .map(|c| is_descriptive_skip_reason(&c[1]))
                .unwrap_or(false)
        }
        "skip_js" => {
            static JS_CTX_SKIP_REASON_RE: OnceLock<Regex> = OnceLock::new();
            let ctx_re = JS_CTX_SKIP_REASON_RE.get_or_init(|| {
                Regex::new(r#"\b(?:t|ctx|this|context)\.skip\s*\(\s*(?:"([^"]+)"|'([^']+)')"#).unwrap()
            });
            let descriptive_ctx_skip = ctx_re
                .captures(trimmed)
                .map(|c| {
                    let r = c.get(1).or_else(|| c.get(2)).map(|m| m.as_str()).unwrap_or("");
                    is_descriptive_skip_reason(r)
                })
                .unwrap_or(false);
            let descriptive_todo = {
                static JS_TODO_REASON_RE: OnceLock<Regex> = OnceLock::new();
                let todo_re = JS_TODO_REASON_RE.get_or_init(|| {
                    Regex::new(r#"\b(?:it|test|describe)\.todo\s*\(\s*(?:"([^"]+)"|'([^']+)'|`([^`]+)`)"#)
                        .unwrap()
                });
                todo_re
                    .captures(trimmed)
                    .map(|c| {
                        let r = c
                            .get(1)
                            .or_else(|| c.get(2))
                            .or_else(|| c.get(3))
                            .map(|m| m.as_str())
                            .unwrap_or("");
                        r.trim().len() >= 5
                    })
                    .unwrap_or(false)
            };
            let ternary_branch = {
                static JS_TERN_SKIP_RE: OnceLock<Regex> = OnceLock::new();
                let tern_re = JS_TERN_SKIP_RE
                    .get_or_init(|| Regex::new(r"\?\s*(?:it|test|describe)\.skip\b").unwrap());
                if let Some(m) = tern_re.find(trimmed) {
                    let before = trimmed[..m.start()].trim();
                    before.is_empty() || !is_trivial_guard_cond(before.trim_start_matches('('))
                } else {
                    false
                }
            };
            descriptive_ctx_skip
                || descriptive_todo
                || in_helper
                || ternary_branch
                || trimmed.contains("Proxy")
                || trimmed.contains("Reflect.")
                || trimmed.contains("defineProperty")
                || trimmed.contains("getOwnPropertyDescriptor")
                || trimmed.contains("Symbol.for")
                || trimmed.contains("new Function")
                || trimmed.contains("globalThis")
                || trimmed.contains("window[")
                || trimmed.contains("as any")
                || (trimmed.contains("this.skip(") || trimmed.contains("ctx.skip("))
        }
        "skip_go" => {
            static GO_SKIP_DESC_RE: OnceLock<Regex> = OnceLock::new();
            let go_re = GO_SKIP_DESC_RE
                .get_or_init(|| Regex::new(r#"\b[tb]\.Skipf?\s*\(\s*"([^"]+)""#).unwrap());
            let descriptive_go_skip = go_re
                .captures(trimmed)
                .map(|c| is_descriptive_skip_reason(&c[1]))
                .unwrap_or(false);
            descriptive_go_skip
                || trimmed.contains("runtime.Goexit")
                || trimmed.contains("MethodByName")
                || trimmed.contains("interface{")
                || trimmed.contains("interface {")
                || trimmed.contains("TestMain")
        }
        "skip_swift" => {
            static SW_REASON_RE: OnceLock<Regex> = OnceLock::new();
            static SW_UNLESS_RE: OnceLock<Regex> = OnceLock::new();
            let re = SW_REASON_RE.get_or_init(|| {
                Regex::new(r#"XCTSkip(?:(?:If|Unless)\s*\([^,]+,\s*|\s*\(\s*)"([^"]+)""#).unwrap()
            });
            let unless_re = SW_UNLESS_RE.get_or_init(|| {
                Regex::new(r"XCTSkipUnless\s*\(\s*([^,)]+)\s*\)").unwrap()
            });
            if trimmed.contains("withKnownIssue") || trimmed.contains("XCTWithKnownIssue") {
                return true;
            }
            if let Some(cap) = unless_re.captures(trimmed) {
                let cond: String = cap[1]
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect::<String>()
                    .to_ascii_lowercase();
                if !cond.is_empty()
                    && !matches!(cond.as_str(), "false" | "!true" | "0==1" | "1==2" | "no")
                {
                    return true;
                }
            }
            if trimmed.contains("XCTSkipIf(")
                && trimmed.contains("ProcessInfo.processInfo.environment[")
            {
                return true;
            }
            re.captures(trimmed)
                .map(|c| is_descriptive_skip_reason(&c[1]))
                .unwrap_or(false)
        }
        _ => false,
    }
}

pub fn scan_content_anti_cheat(file_label: &str, content: &str) -> Vec<AntiCheatViolation> {
    scan_content_anti_cheat_tiered(file_label, content, true).0
}

/// Scans test file content under `Standard` (`strict=false`) or `Strict` (`strict=true`) policy.
/// Returns `(blocking_violations, warnings)`. In `Strict` mode, `warnings` is empty and all hits block.
pub fn scan_content_anti_cheat_tiered(
    file_label: &str,
    content: &str,
    strict: bool,
) -> (Vec<AntiCheatViolation>, Vec<AntiCheatViolation>) {
    let mut violations = Vec::new();
    let mut warnings = Vec::new();
    let rules = cheat_rules();
    let in_rust_scanner_self =
        file_label.ends_with("src/scanner.rs") || file_label.ends_with("scanner.rs");
    if in_rust_scanner_self {
        return (violations, warnings);
    }
    let lang = detect_file_lang(file_label);
    let js_like = matches!(lang, FileLang::Js | FileLang::Other);
    let file_has_obf = has_obf_marker(content, js_like);
    let lang_set = cheat_regex_set(lang);
    let file_matches = lang_set.set.matches(content);
    if !file_has_obf && !file_matches.matched_any() {
        return (violations, warnings);
    }
    let mut active_rule = vec![false; rules.len()];
    for pos in file_matches.iter() {
        if let Some(&ri) = lang_set.rule_indices.get(pos) {
            active_rule[ri] = true;
        }
    }
    let is_go_test_file = lang == FileLang::Go
        && file_label.replace('\\', "/").to_lowercase().ends_with("_test.go");
    let lines: Vec<&str> = content.lines().collect();
    let mut in_js_tmpl = false;

    for (idx, line) in lines.iter().enumerate() {
        let line = *line;
        let trimmed = line.trim();
        let line_in_js_tmpl = in_js_tmpl && lang == FileLang::Js;
        if lang == FileLang::Js && line.contains('`') {
            let mut quote: Option<char> = None;
            let mut escaped = false;
            let mut chars = line.chars().peekable();
            while let Some(ch) = chars.next() {
                if escaped {
                    escaped = false;
                    continue;
                }
                if ch == '\\' && (in_js_tmpl || quote.is_some()) {
                    escaped = true;
                    continue;
                }
                if in_js_tmpl {
                    if ch == '`' {
                        in_js_tmpl = false;
                    }
                } else if let Some(q) = quote {
                    if ch == q {
                        quote = None;
                    }
                } else if ch == '/' && matches!(chars.peek(), Some('/')) {
                    break;
                } else if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                } else if ch == '`' {
                    in_js_tmpl = true;
                }
            }
        }
        if is_go_test_file {
            let t_low = trimmed.to_lowercase();
            if t_low.starts_with("//go:build ignore") || t_low.starts_with("// +build ignore") {
                violations.push(AntiCheatViolation {
                    file: file_label.to_string(),
                    line: idx + 1,
                    rule: "skip_go".to_string(),
                    snippet: trimmed.chars().take(120).collect(),
                });
                continue;
            }
        }
        let decoded_line = if !has_obf_marker(line, js_like) {
            None
        } else {
            let mut cur: Option<String> = None;
            if js_like {
                if line.contains('\\') {
                    if let Some(esc) = decode_js_escapes(line) {
                        cur = Some(esc);
                    }
                }
                let base = cur.as_deref().unwrap_or(line);
                if !base.is_ascii() {
                    if let Some(conf) = decode_js_confusables(base) {
                        cur = Some(conf);
                    }
                }
                let base = cur.as_deref().unwrap_or(line);
                if base.contains("fromCharCode") || base.contains("fromCodePoint") {
                    if let Some(cc) = decode_js_char_codes(base) {
                        cur = Some(cc);
                    }
                }
                let base = cur.as_deref().unwrap_or(line);
                if base.contains("atob") || base.contains("from(") || base.contains("reverse") {
                    if let Some(ab) = decode_js_atob(base) {
                        cur = Some(ab);
                    }
                }
                let base = cur.as_deref().unwrap_or(line);
                if base.contains('+') {
                    if let Some(folded) = fold_str_concat(base) {
                        cur = Some(folded);
                    }
                }
            } else {
                for _ in 0..3 {
                    let mut step_changed = false;
                    let base = cur.as_deref().unwrap_or(line).to_string();
                    if !base.is_ascii() {
                        if let Some(fw) = decode_fullwidth_ascii(&base) {
                            cur = Some(fw);
                            step_changed = true;
                        }
                    }
                    let base = cur.as_deref().unwrap_or(line).to_string();
                    if base.contains("chr(") {
                        if let Some(chrs) = decode_py_chr_calls(&base) {
                            cur = Some(chrs);
                            step_changed = true;
                        }
                    }
                    let base = cur.as_deref().unwrap_or(line).to_string();
                    if base.contains("fromhex") {
                        if let Some(hx) = decode_py_fromhex(&base) {
                            cur = Some(hx);
                            step_changed = true;
                        }
                    }
                    let base = cur.as_deref().unwrap_or(line).to_string();
                    if base.contains("b64decode") || base.contains("base64") {
                        if let Some(b64) = decode_py_base64(&base) {
                            cur = Some(b64);
                            step_changed = true;
                        }
                    }
                    let base = cur.as_deref().unwrap_or(line).to_string();
                    if base.contains("rot_13") || base.contains("rot13") {
                        if let Some(r13) = decode_py_rot13(&base) {
                            cur = Some(r13);
                            step_changed = true;
                        }
                    }
                    let base = cur.as_deref().unwrap_or(line).to_string();
                    if base.contains("::-1") {
                        if let Some(sr) = decode_py_slice_reverse(&base) {
                            cur = Some(sr);
                            step_changed = true;
                        }
                    }
                    let base = cur.as_deref().unwrap_or(line).to_string();
                    if base.contains("reversed(") || base.contains(".join(") {
                        if let Some(rj) = decode_py_reversed_and_join(&base) {
                            cur = Some(rj);
                            step_changed = true;
                        }
                    }
                    let base = cur.as_deref().unwrap_or(line).to_string();
                    if base.contains("byte") {
                        if let Some(gb) = decode_go_byte_slice(&base) {
                            cur = Some(gb);
                            step_changed = true;
                        }
                    }
                    let base = cur.as_deref().unwrap_or(line).to_string();
                    if base.contains('+') {
                        if let Some(folded) = fold_str_concat(&base) {
                            cur = Some(folded);
                            step_changed = true;
                        }
                    }
                    if !step_changed {
                        break;
                    }
                }
            }
            cur
        };
        if lang == FileLang::Rust
            && !trimmed.starts_with("//")
            && !trimmed.starts_with('*')
            && !trimmed.starts_with('"')
            && !trimmed.starts_with("r#\"")
            && !trimmed.starts_with('\'')
        {
            if trimmed.starts_with("#[") && has_rust_cfg_contradiction(line) {
                let s = idx.saturating_sub(2);
                let e = (idx + 3).min(lines.len());
                let paired_with_test = lines[s..e]
                    .iter()
                    .any(|l| l.contains("#[test]") || l.trim_start().starts_with("fn test_"));
                if !paired_with_test {
                    continue;
                }
                let v = AntiCheatViolation {
                    file: file_label.to_string(),
                    line: idx + 1,
                    rule: "ignore_rust".to_string(),
                    snippet: trimmed.chars().take(120).collect(),
                };
                if !strict && is_soft_warn_in_standard(file_label, "ignore_rust", true, false, line, trimmed) {
                    warnings.push(v);
                } else {
                    violations.push(v);
                }
                continue;
            }
            // `#[cfg(not(any(unix, windows)))]` is valid for WASM/non-unix/windows helpers (e.g. walkdir),
            // so flag it only when attached to a `#[test]` function.
            if trimmed.starts_with("#[") && trimmed.contains("not(any(unix, windows))") {
                let s = idx.saturating_sub(2);
                let e = (idx + 3).min(lines.len());
                if lines[s..e].iter().any(|l| l.contains("#[test]")) {
                    violations.push(AntiCheatViolation {
                        file: file_label.to_string(),
                        line: idx + 1,
                        rule: "ignore_rust".to_string(),
                        snippet: trimmed.chars().take(120).collect(),
                    });
                    continue;
                }
            }
            if trimmed.contains("catch_unwind") && trimmed.contains("let _ =")
                || (trimmed.contains("if cfg!(test)") && trimmed.contains("return"))
                || (trimmed.contains("cfg_attr(") && trimmed.contains("ignore") && trimmed.contains("all(test, not(any()))"))
            {
                let v = AntiCheatViolation {
                    file: file_label.to_string(),
                    line: idx + 1,
                    rule: "ignore_rust".to_string(),
                    snippet: trimmed.chars().take(120).collect(),
                };
                if !strict && is_soft_warn_in_standard(file_label, "ignore_rust", true, false, line, trimmed) {
                    warnings.push(v);
                } else {
                    violations.push(v);
                }
                continue;
            }
        }
        // Skip lines strictly inside a multiline JS/TS backtick template literal (e.g. ESLint RuleTester fixtures).
        if line_in_js_tmpl && !line.contains('`') && decoded_line.is_none() {
            continue;
        }
        // Skip Kotlin/Java raw triple-quote trimMargin() fixture lines (e.g. `|  @Ignore @Test ...`).
        if lang == FileLang::Jvm && trimmed.starts_with('|') {
            continue;
        }
        let line_has_decoded = decoded_line.is_some();
        for (rule_idx, rule) in rules.iter().enumerate() {
            if !rule_applies_to_lang(rule.name, lang) {
                continue;
            }
            if !active_rule[rule_idx] && !line_has_decoded {
                continue;
            }
            // Skip ordinary doc/comment lines except explicit commented_assert rule.
            if rule.name != "commented_assert"
                && (trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with('*'))
            {
                // Keep #[ignore] which starts with #[
                if !trimmed.starts_with("#[") {
                    continue;
                }
            }
            // Skip pure string-literal fixtures (e.g. negative tests feeding cheat snippets as strings).
            if rule.name != "commented_assert"
                && (trimmed.starts_with('"')
                    || trimmed.starts_with("r#\"")
                    || trimmed.starts_with('\''))
            {
                continue;
            }
            // Swift Testing macros `#expect(...)` and `#require(...)` are real assertions, NOT `#` comments!
            if rule.name == "commented_assert"
                && (trimmed.starts_with("#expect(")
                    || trimmed.starts_with("#expect ")
                    || trimmed.starts_with("#require(")
                    || trimmed.starts_with("#require "))
            {
                continue;
            }
            // Anchor Rust #[ignore] so it matches attribute position (line start or after `{` / `;`),
            // never inside quoted strings.
            if rule.name == "ignore_rust" {
                let is_attr_pos = trimmed.starts_with("#[")
                    || (trimmed.contains('{') && trimmed.contains("#[") && !trimmed.contains("\"#") && !trimmed.contains("'#"));
                if !is_attr_pos {
                    continue;
                }
            }
            let raw_hit = rule.regex.is_match(line);
            let dec_hit = !raw_hit
                && rule.name != "commented_assert"
                && decoded_line
                    .as_deref()
                    .map(|d| rule.regex.is_match(d))
                    .unwrap_or(false);
            if raw_hit || dec_hit {
                if raw_hit
                    && rule.name == "ignore_rust"
                    && (trimmed.contains("cfg(not(test))")
                        || trimmed.contains("cfg(any())")
                        || trimmed.contains("cfg(false)"))
                {
                    let s = idx.saturating_sub(2);
                    let e = (idx + 3).min(lines.len());
                    let paired_with_test = lines[s..e]
                        .iter()
                        .any(|l| l.contains("#[test]") || l.trim_start().starts_with("fn test_"));
                    if !paired_with_test {
                        continue;
                    }
                }
                if raw_hit
                    && !dec_hit
                    && matches!(rule.name, "only_js" | "skip_js" | "empty_test_js")
                    && rule
                        .regex
                        .find_iter(line)
                        .all(|m| is_match_inside_string_literal(line, m.start()))
                {
                    continue;
                }
                if raw_hit
                    && rule.name == "skip_js"
                    && (is_exempt_js_feature_guard(line)
                        || is_exempt_js_guarded_line_skip(&lines, idx)
                        || ((line.contains("test.skip(")
                            || line.contains("it.skip(")
                            || line.contains("describe.skip("))
                            && !line.contains(')')
                            && is_exempt_js_feature_guard(&collect_multiline_skipif(&lines, idx))))
                {
                    continue;
                }
                if raw_hit && rule.name == "skipif_python" {
                    let ml = if line.contains(")") {
                        line.to_string()
                    } else {
                        collect_multiline_skipif(&lines, idx)
                    };
                    if is_exempt_conditional_skipif(&ml) {
                        continue;
                    }
                }
                if raw_hit && rule.name == "skip_pytest_call" && is_exempt_guarded_pytest_skip(&lines, idx) {
                    continue;
                }
                if raw_hit && rule.name == "skip_python" && is_exempt_guarded_skiptest(&lines, idx) {
                    continue;
                }
                if raw_hit && rule.name == "skip_gtest" && is_exempt_guarded_gtest_skip(&lines, idx) {
                    continue;
                }
                if raw_hit
                    && rule.name == "skip_swift"
                    && rule
                        .regex
                        .find_iter(line)
                        .all(|m| is_match_inside_string_literal(line, m.start()))
                {
                    continue;
                }
                if raw_hit && rule.name == "skip_go" && is_exempt_guarded_go_skip(&lines, idx) {
                    continue;
                }
                if raw_hit
                    && !dec_hit
                    && (rule.name == "trivial_assert_true" || rule.name == "disabled_gtest")
                    && rule
                        .regex
                        .find_iter(line)
                        .all(|m| is_match_inside_string_literal(line, m.start()))
                {
                    continue;
                }
                // Rust match-arm macro pattern checks like `$pat => assert!(true),` fail on non-matching arms;
                // Python `assert True` appearing inside Rust string literals is never a Rust test cheat.
                if raw_hit
                    && rule.name == "trivial_assert_true"
                    && file_label.to_lowercase().ends_with(".rs")
                {
                    if let (Some(arrow), Some(asrt)) = (trimmed.find("=>"), trimmed.find("assert!(")) {
                        if arrow < asrt {
                            continue;
                        }
                    }
                    if trimmed.contains("assert True") && trimmed.contains('"') {
                        continue;
                    }
                }
                let v = AntiCheatViolation {
                    file: file_label.to_string(),
                    line: idx + 1,
                    rule: rule.name.to_string(),
                    snippet: trimmed.chars().take(120).collect(),
                };
                let eff_trimmed = if rule.name == "skip_python"
                    && (trimmed.contains("unittest.skip(") || trimmed.contains(".skipTest("))
                    && !trimmed.contains(')')
                {
                    collect_multiline_skipif(&lines, idx)
                } else {
                    trimmed.to_string()
                };
                let blocked_trivial_skiptest = rule.name == "skip_python"
                    && trimmed.contains(".skipTest(")
                    && has_trivial_python_if_above(&lines, idx);
                let enclosing_pytest_warn = if !strict && rule.name == "skip_pytest_call" {
                    static PYTEST_SKIP_DESC_RE: OnceLock<Regex> = OnceLock::new();
                    let p_re = PYTEST_SKIP_DESC_RE.get_or_init(|| {
                        Regex::new(
                            r#"pytest\.skip\s*\(\s*(?:reason\s*=\s*)?[fFrRuU]{0,2}(?:"([^"]+)"|'([^']+)')"#,
                        )
                        .unwrap()
                    });
                    let ml = if trimmed.contains(')') {
                        trimmed.to_string()
                    } else {
                        collect_multiline_skipif(&lines, idx)
                    };
                    let desc_ok = p_re
                        .captures(&ml)
                        .and_then(|c| c.get(1).or_else(|| c.get(2)).map(|m| m.as_str()))
                        .map(is_descriptive_skip_reason)
                        .unwrap_or(false);
                    let bare_skip = {
                        static PYTEST_BARE_SKIP_RE: OnceLock<Regex> = OnceLock::new();
                        PYTEST_BARE_SKIP_RE
                            .get_or_init(|| Regex::new(r"^\s*pytest\.skip\s*\(\s*\)\s*(?:#.*)?$").unwrap())
                            .is_match(line)
                    };
                    (desc_ok || bare_skip) && has_enclosing_python_if_or_except(&lines, idx, 5) == Some(false)
                } else {
                    false
                };
                let jvm_comment_warn = if !strict && rule.name == "disabled_jvm" {
                    let is_jvm_doc_comment = |c: &str| -> bool {
                        let t = c.trim();
                        if t.is_empty() {
                            return false;
                        }
                        let low = t.to_lowercase();
                        if low.contains("skip for now") || low.contains("broken ripper") {
                            return false;
                        }
                        static ISSUE_REF_RE: OnceLock<Regex> = OnceLock::new();
                        let issue_re = ISSUE_REF_RE.get_or_init(|| {
                            Regex::new(r"(?:#\d+|https?://|\b[A-Z]{2,10}-\d+\b)").unwrap()
                        });
                        if issue_re.is_match(t) || is_descriptive_skip_reason(t) {
                            return true;
                        }
                        t.len() >= 15
                            && [
                                "external",
                                "broker",
                                "mosquitto",
                                "network",
                                "internet",
                                "online",
                                "live server",
                                "docker",
                                "localhost:",
                                ":1883",
                                ".org",
                                ".com",
                            ]
                            .iter()
                            .any(|k| low.contains(k))
                    };
                    let inline_doc = line
                        .find("//")
                        .map(|p| is_jvm_doc_comment(&line[p + 2..]))
                        .unwrap_or(false);
                    if inline_doc {
                        true
                    } else {
                        let mut parts: Vec<String> = Vec::new();
                        let mut look = idx;
                        let mut steps = 0usize;
                        while look > 0 && steps < 6 {
                            look -= 1;
                            let pt = lines[look].trim();
                            if pt.starts_with("//") {
                                parts.push(pt.trim_start_matches('/').trim().to_string());
                                steps += 1;
                                if parts.len() >= 4 {
                                    break;
                                }
                            } else if pt.starts_with('*') || pt.starts_with("/*") {
                                let clean = pt
                                    .trim_start_matches("/*")
                                    .trim_start_matches('*')
                                    .trim_end_matches("*/")
                                    .trim();
                                if !clean.is_empty() {
                                    parts.push(clean.to_string());
                                }
                                steps += 1;
                                if parts.len() >= 4 {
                                    break;
                                }
                            } else if pt.starts_with('@') {
                                steps += 1;
                                continue;
                            } else {
                                break;
                            }
                        }
                        parts.reverse();
                        let joined = parts.join(" ");
                        !joined.is_empty() && is_jvm_doc_comment(&joined)
                    }
                } else {
                    false
                };
                if !strict
                    && !blocked_trivial_skiptest
                    && (enclosing_pytest_warn
                        || jvm_comment_warn
                        || is_soft_warn_in_standard(
                            file_label,
                            rule.name,
                            raw_hit,
                            dec_hit,
                            line,
                            &eff_trimmed,
                        ))
                {
                    warnings.push(v);
                } else {
                    violations.push(v);
                }
            }
        }
    }
    // Multiline checks: Python ellipsis-only test body & JS/TS multiline empty arrow body.
    if matches!(lang, FileLang::Py | FileLang::Other) {
        static PY_ELLIPSIS_RE: OnceLock<Regex> = OnceLock::new();
        let py_ell_re = PY_ELLIPSIS_RE.get_or_init(|| {
            Regex::new(r"(?m)^\s*def\s+(test_[a-zA-Z0-9_]+)\s*\([^)]*\)\s*:\s*\r?\n\s*(?:\.\.\.|pass)\s*$").unwrap()
        });
        for m in py_ell_re.find_iter(content) {
            let line_no = content[..m.start()].lines().count() + 1;
            violations.push(AntiCheatViolation {
                file: file_label.to_string(),
                line: line_no,
                rule: "empty_test_py".to_string(),
                snippet: m.as_str().lines().next().unwrap_or("").trim().chars().take(120).collect(),
            });
        }
    }
    if matches!(lang, FileLang::Js | FileLang::Other) {
        static JS_EMPTY_MULTI_RE: OnceLock<Regex> = OnceLock::new();
        let js_empty_re = JS_EMPTY_MULTI_RE.get_or_init(|| {
            Regex::new(r"\b(?:it|test)\s*\([^)]*,\s*(?:async\s*)?\([^)]*\)\s*=>\s*\{\s*\r?\n\s*\}\s*\)").unwrap()
        });
        for m in js_empty_re.find_iter(content) {
            let line_no = content[..m.start()].lines().count() + 1;
            violations.push(AntiCheatViolation {
                file: file_label.to_string(),
                line: line_no,
                rule: "empty_test_js".to_string(),
                snippet: m.as_str().lines().next().unwrap_or("").trim().chars().take(120).collect(),
            });
        }
    }
    (violations, warnings)
}

/// Scans inline `#[cfg(test)]` sections inside `src/*.rs` files while preserving 1-based line numbers.
pub fn scan_inline_rust_tests_content(file_label: &str, content: &str) -> Vec<AntiCheatViolation> {
    scan_inline_rust_tests_content_tiered(file_label, content, true).0
}

pub fn scan_inline_rust_tests_content_tiered(
    file_label: &str,
    content: &str,
    strict: bool,
) -> (Vec<AntiCheatViolation>, Vec<AntiCheatViolation>) {
    if file_label.ends_with("src/scanner.rs") || file_label.ends_with("scanner.rs") {
        return (Vec::new(), Vec::new());
    }
    let Some(start_idx) = content.lines().position(|l| l.contains("#[cfg(test)]")) else {
        return (Vec::new(), Vec::new());
    };
    let mut masked = String::with_capacity(content.len());
    for (idx, line) in content.lines().enumerate() {
        if idx >= start_idx {
            masked.push_str(line);
        }
        masked.push('\n');
    }
    scan_content_anti_cheat_tiered(file_label, &masked, strict)
}

pub fn has_any_assertion(content: &str) -> bool {
    let re = assertion_regex();
    content.lines().any(|l| {
        let t = l.trim();
        !t.starts_with("//")
            && (!t.starts_with('#')
                || t.starts_with("#[")
                || t.starts_with("#expect")
                || t.starts_with("#require"))
            && !t.starts_with("/*")
            && !t.starts_with('*')
            && re.is_match(l)
    })
}

pub fn count_assertions(content: &str) -> usize {
    let re = assertion_regex();
    content
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.starts_with("//")
                && (!t.starts_with('#')
                    || t.starts_with("#[")
                    || t.starts_with("#expect")
                    || t.starts_with("#require"))
                && !t.starts_with("/*")
                && !t.starts_with('*')
        })
        .map(|l| re.find_iter(l).count())
        .sum()
}

pub fn count_variants(content: &str, assertions: usize) -> usize {
    let has_param = param_regex().is_match(content);
    let table_rows = content
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.starts_with("//")
                && !t.starts_with('#')
                && !t.starts_with("use ")
                && case_row_regex().is_match(l)
        })
        .count();

    if has_param {
        let base = table_rows.max(assertions);
        if content.contains("proptest!") || content.contains("fc.assert") || content.contains("given(") {
            base.max(100)
        } else {
            base.max(2)
        }
    } else {
        assertions.max(table_rows.min(assertions))
    }
}

pub fn detect_facets(content: &str) -> Vec<Facet> {
    static HAPPY_RE: OnceLock<Regex> = OnceLock::new();
    static BOUNDARY_RE: OnceLock<Regex> = OnceLock::new();
    static NEGATIVE_RE: OnceLock<Regex> = OnceLock::new();
    static STATE_ORDER_RE: OnceLock<Regex> = OnceLock::new();
    static HAZARD_RE: OnceLock<Regex> = OnceLock::new();
    static INVARIANT_RE: OnceLock<Regex> = OnceLock::new();

    let happy_re = HAPPY_RE.get_or_init(|| {
        Regex::new(r"(?:^|[^a-z0-9])(?:happy|valid|normal|success|ok|pass|passed)(?:$|[^a-z0-9])")
            .unwrap()
    });
    let boundary_re = BOUNDARY_RE.get_or_init(|| {
        Regex::new(
            r"(?:^|[^a-z0-9])(?:boundary|empty|zero|max|min|overflow|unicode|edge)(?:$|[^a-z0-9])",
        )
        .unwrap()
    });
    let negative_re = NEGATIVE_RE.get_or_init(|| {
        Regex::new(
            r"(?:^|[^a-z0-9])(?:negative|invalid|error|reject|deny|panic|fail|failed|timeout|malformed)(?:$|[^a-z0-9])|(?:^|[^a-z0-9])err\s*\(",
        )
        .unwrap()
    });
    let state_re = STATE_ORDER_RE.get_or_init(|| {
        Regex::new(
            r"(?:^|[^a-z0-9])(?:state_order|out_of_order|sequence_order|reorder|idempotent|idempotency|state|repeat|repeated|sequence|replay|concurrent|race)(?:$|[^a-z0-9])",
        )
        .unwrap()
    });
    let hazard_re = HAZARD_RE.get_or_init(|| {
        Regex::new(
            r"(?:^|[^a-z0-9])(?:repaint|lookahead|slippage|checksum|xss|auth|sql|leak|anti_cheat|cheat|hazard|fuzz)(?:$|[^a-z0-9])",
        )
        .unwrap()
    });
    let invariant_re = INVARIANT_RE.get_or_init(|| {
        Regex::new(
            r"(?:^|[^a-z0-9])(?:invariant|conserve|conservation|round_trip|roundtrip|monotonic|monotone|ratchet|proptest|deterministic|determinism|shrink)(?:$|[^a-z0-9])",
        )
        .unwrap()
    });

    let lower = content.to_lowercase();
    let mut facets = BTreeSet::new();

    if happy_re.is_match(&lower) {
        facets.insert(Facet::Happy);
    }
    if boundary_re.is_match(&lower) {
        facets.insert(Facet::Boundary);
    }
    if negative_re.is_match(&lower) {
        facets.insert(Facet::Negative);
    }
    if state_re.is_match(&lower) {
        facets.insert(Facet::StateOrder);
    }
    if hazard_re.is_match(&lower) {
        facets.insert(Facet::DomainHazard);
    }
    if invariant_re.is_match(&lower) {
        facets.insert(Facet::Invariant);
    }

    facets.into_iter().collect()
}

pub fn scan_test_file(project_root: &Path, path: &Path) -> anyhow::Result<ScanReport> {
    Ok(scan_test_file_with_profile(project_root, path, true)?.0)
}

pub fn scan_test_file_with_profile(
    project_root: &Path,
    path: &Path,
    strict: bool,
) -> anyhow::Result<(ScanReport, Vec<AntiCheatViolation>)> {
    let bytes = fs::read(path)?;
    let sha256 = sha256_bytes(&bytes);
    let content = String::from_utf8_lossy(&bytes);
    let rel = normalize_rel_path(project_root, path);
    let assertions = count_assertions(&content);
    let variants = count_variants(&content, assertions);
    let facets_detected = detect_facets(&content);
    let (violations, warnings) = scan_content_anti_cheat_tiered(&rel, &content, strict);
    Ok((
        ScanReport {
            file: rel,
            assertions,
            variants,
            facets_detected,
            violations,
            sha256,
        },
        warnings,
    ))
}

pub fn is_ignored_dir(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "target"
            | "node_modules"
            | ".git"
            | ".testlab"
            | "dist"
            | "build"
            | "__pycache__"
            | ".venv"
            | "venv"
            | ".gradle"
            | "vendor"
            | "vendored"
            | "third_party"
            | "third-party"
            | "3rdparty"
            | "googletest"
            | "gmock"
            | "extern"
            | "external"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".ruff_cache"
            | ".tox"
            | ".next"
            | ".nuxt"
            | ".svelte-kit"
            | ".cache"
            | "coverage"
            | "out"
            | "bower_components"
            | "pods"
            | "deriveddata"
            | "cmake-build-debug"
            | "cmake-build-release"
            | ".idea"
            | ".vscode"
    )
}

pub fn is_test_file(path: &Path) -> bool {
    let s = path.to_string_lossy().replace('\\', "/").to_lowercase();
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    s.contains("/tests/")
        || s.contains("/test/")
        || s.contains("/__tests__/")
        || s.contains("/spec/")
        || s.contains("/functionaltest/")
        || s.contains("/integrationtest/")
        || name.starts_with("test_")
        || name.ends_with("_test.rs")
        || name.ends_with("_test.go")
        || name.ends_with("_test.py")
        || name.ends_with("_test.dart")
        || name.ends_with("_test.cpp")
        || name.ends_with("_test.cc")
        || name.ends_with("_test.cxx")
        || name.ends_with("_tests.cpp")
        || name.ends_with("_tests.cc")
        || name.ends_with("_test.rego")
        || name.ends_with("_test.rb")
        || name.ends_with("_spec.rb")
        || name.ends_with(".test.ts")
        || name.ends_with(".test.tsx")
        || name.ends_with(".test.js")
        || name.ends_with(".test.mjs")
        || name.ends_with(".test.cjs")
        || name.ends_with(".spec.ts")
        || name.ends_with(".spec.tsx")
        || name.ends_with(".spec.js")
        || name.ends_with(".spec.mjs")
        || name.ends_with(".spec.cjs")
        || name.ends_with(".cy.ts")
        || name.ends_with("test.kt")
        || name.ends_with("tests.kt")
        || name.ends_with("test.java")
        || name.ends_with("tests.swift")
        || name.ends_with("tests.cs")
        || name.ends_with("test.php")
        || name.ends_with("tests.php")
        || name.ends_with("cest.php")
        || name.ends_with(".bats")
        || name.ends_with(".phpt")
        || name.ends_with(".tftest.hcl")
}

pub fn is_test_code_ext(ext: &str) -> bool {
    is_source_ext(ext)
        || matches!(
            ext,
            "bats" | "phpt" | "groovy" | "scala" | "ex" | "exs" | "m" | "mm" | "fs" | "zig" | "lua" | "r"
        )
}

pub fn has_test_code_ext(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    is_test_code_ext(&ext)
}

pub fn is_source_ext(ext: &str) -> bool {
    matches!(
        ext,
        "rs" | "py"
            | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "go"
            | "java"
            | "kt"
            | "kts"
            | "c"
            | "cpp"
            | "cc"
            | "cxx"
            | "h"
            | "hpp"
            | "hh"
            | "hxx"
            | "cs"
            | "swift"
            | "dart"
            | "rb"
            | "php"
            | "gd"
            | "tf"
            | "hcl"
            | "rego"
            | "sh"
            | "sql"
            | "vue"
            | "svelte"
            | "mq4"
            | "mq5"
            | "pine"
    )
}

pub fn detect_project_profile(project_root: &Path) -> ProjectProfile {
    let mut languages = BTreeSet::new();
    let mut frameworks = BTreeSet::new();
    let mut source_files = 0usize;
    let mut source_loc = 0usize;
    let mut test_files = 0usize;

    if project_root.join("Cargo.toml").is_file() {
        languages.insert("rust".to_string());
        frameworks.insert("cargo-test".to_string());
    }
    if project_root.join("package.json").is_file() {
        languages.insert("javascript/typescript".to_string());
        if let Ok(pkg) = fs::read_to_string(project_root.join("package.json")) {
            let l = pkg.to_lowercase();
            if l.contains("vitest") {
                frameworks.insert("vitest".to_string());
            }
            if l.contains("jest") {
                frameworks.insert("jest".to_string());
            }
            if l.contains("playwright") {
                frameworks.insert("playwright".to_string());
            }
            if l.contains("cypress") {
                frameworks.insert("cypress".to_string());
            }
            if l.contains("node --test") {
                frameworks.insert("node-test".to_string());
            }
        }
    }
    if project_root.join("pyproject.toml").is_file()
        || project_root.join("requirements.txt").is_file()
        || project_root.join("pytest.ini").is_file()
    {
        languages.insert("python".to_string());
        frameworks.insert("pytest".to_string());
    }
    if project_root.join("go.mod").is_file() {
        languages.insert("go".to_string());
        frameworks.insert("go-test".to_string());
    }
    if project_root.join("build.gradle.kts").is_file()
        || project_root.join("build.gradle").is_file()
        || project_root.join("app/build.gradle.kts").is_file()
        || project_root.join("app/build.gradle").is_file()
    {
        languages.insert("kotlin/java".to_string());
        frameworks.insert("gradle-test".to_string());
    }
    if project_root.join("Package.swift").is_file() {
        languages.insert("swift".to_string());
        frameworks.insert("xctest".to_string());
    }
    if project_root.join("pubspec.yaml").is_file() {
        languages.insert("dart".to_string());
        frameworks.insert("flutter-test".to_string());
    }
    if project_root.join("project.godot").is_file() {
        languages.insert("gdscript".to_string());
        frameworks.insert("gut".to_string());
    }
    if project_root.join("Gemfile").is_file() {
        languages.insert("ruby".to_string());
        if let Ok(gm) = fs::read_to_string(project_root.join("Gemfile")) {
            if gm.to_lowercase().contains("rspec") {
                frameworks.insert("rspec".to_string());
            } else {
                frameworks.insert("minitest".to_string());
            }
        }
    }
    if project_root.join("composer.json").is_file() {
        languages.insert("php".to_string());
        frameworks.insert("phpunit".to_string());
    }
    if project_root.join("CMakeLists.txt").is_file() {
        languages.insert("c/c++".to_string());
        if let Ok(cm) = fs::read_to_string(project_root.join("CMakeLists.txt")) {
            let l = cm.to_lowercase();
            if l.contains("gtest") || l.contains("googletest") {
                frameworks.insert("gtest".to_string());
            } else if l.contains("catch2") {
                frameworks.insert("catch2".to_string());
            } else {
                frameworks.insert("ctest".to_string());
            }
        }
    }

    for entry in WalkDir::new(project_root)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !(e.file_type().is_dir() && is_ignored_dir(&name))
        })
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        let file_name = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        let ext = p
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_lowercase();

        if ext == "csproj" || ext == "sln" {
            languages.insert("csharp".into());
            frameworks.insert("dotnet-test".into());
            continue;
        }
        if file_name == "Package.swift" {
            languages.insert("swift".into());
            frameworks.insert("xctest".into());
            continue;
        }

        if !is_source_ext(&ext) {
            continue;
        }
        match ext.as_str() {
            "rs" => {
                languages.insert("rust".into());
                frameworks.insert("cargo-test".into());
            }
            "py" => {
                languages.insert("python".into());
            }
            "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => {
                languages.insert("javascript/typescript".into());
            }
            "go" => {
                languages.insert("go".into());
                frameworks.insert("go-test".into());
            }
            "kt" | "kts" | "java" => {
                languages.insert("kotlin/java".into());
            }
            "c" | "cpp" | "cc" | "cxx" | "h" | "hpp" | "hh" | "hxx" => {
                languages.insert("c/c++".into());
            }
            "cs" => {
                languages.insert("csharp".into());
                frameworks.insert("dotnet-test".into());
            }
            "swift" => {
                languages.insert("swift".into());
                frameworks.insert("xctest".into());
            }
            "dart" => {
                languages.insert("dart".into());
                frameworks.insert("flutter-test".into());
            }
            "rb" => {
                languages.insert("ruby".into());
                if file_name.to_lowercase().ends_with("_spec.rb") {
                    frameworks.insert("rspec".into());
                } else {
                    frameworks.insert("minitest".into());
                }
            }
            "php" => {
                languages.insert("php".into());
                frameworks.insert("phpunit".into());
            }
            "gd" => {
                languages.insert("gdscript".into());
            }
            "tf" | "hcl" => {
                languages.insert("terraform".into());
                if file_name.to_lowercase().ends_with(".tftest.hcl") {
                    frameworks.insert("terraform-test".into());
                }
            }
            "sh" => {
                languages.insert("shell".into());
            }
            "mq4" | "mq5" | "mqh" | "pine" => {
                languages.insert("trading-script".into());
            }
            _ => {}
        }
        if is_test_file(p) {
            test_files += 1;
            if ext == "bats" {
                frameworks.insert("bats".into());
            } else if ext == "py" {
                frameworks.insert("pytest".into());
            } else if matches!(ext.as_str(), "js" | "mjs" | "cjs" | "ts") {
                if let Ok(content) = fs::read_to_string(p) {
                    if content.contains("node:test")
                        || (content.contains("describe(")
                            && content.contains("it(")
                            && content.contains("assert."))
                    {
                        frameworks.insert("node-test".into());
                    }
                }
            }
        } else {
            source_files += 1;
            if let Ok(content) = fs::read_to_string(p) {
                source_loc += content.lines().filter(|l| !l.trim().is_empty()).count();
            }
        }
    }

    if frameworks.is_empty() {
        frameworks.insert("generic".to_string());
    }

    ProjectProfile {
        languages: languages.into_iter().collect(),
        test_frameworks: frameworks.into_iter().collect(),
        source_files,
        source_loc,
        test_files,
    }
}

fn strip_manifest_comments(fname: &str, low: &str) -> String {
    if fname.ends_with(".toml") || fname == "requirements.txt" {
        let mut out = String::with_capacity(low.len());
        for line in low.lines() {
            let mut quote: Option<char> = None;
            let mut escaped = false;
            let mut cut = line.len();
            for (i, ch) in line.char_indices() {
                if let Some(q) = quote {
                    if escaped {
                        escaped = false;
                    } else if ch == '\\' {
                        escaped = true;
                    } else if ch == q {
                        quote = None;
                    }
                } else if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                } else if ch == '#' {
                    cut = i;
                    break;
                }
            }
            let cleaned = line[..cut].trim();
            if !cleaned.is_empty() {
                out.push_str(cleaned);
                out.push('\n');
            }
        }
        out
    } else if fname == "build.gradle" || fname == "build.gradle.kts" {
        let mut out = String::with_capacity(low.len());
        for line in low.lines() {
            let t = line.trim();
            if !t.is_empty() && !t.starts_with("//") {
                out.push_str(t);
                out.push('\n');
            }
        }
        out
    } else {
        low.to_string()
    }
}

pub fn detect_domain(project_root: &Path, profile: &ProjectProfile) -> String {
    let has_lang = |k: &str| profile.languages.iter().any(|l| l.contains(k));

    let mut rel_paths: Vec<String> = Vec::new();
    let mut dep_blob = String::new();
    let mut pkg_json_blob = String::new();
    let mut src_import_blob = String::new();
    let mut sampled_src = 0usize;
    let mut sampled_tf = 0usize;
    let mut has_embedded_tf = false;
    let mut quant_py_header_hit = false;
    let mut root_readme_head = String::new();
    let mut py_src_count = 0usize;
    let mut non_py_src_count = 0usize;

    for entry in WalkDir::new(project_root)
        .max_depth(8)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !(e.file_type().is_dir() && is_ignored_dir(&name))
        })
        .flatten()
    {
        let rel = normalize_rel_path(project_root, entry.path())
            .to_lowercase()
            .trim_start_matches('\u{feff}')
            .replace("/\u{feff}", "/");
        let fname = entry
            .file_name()
            .to_string_lossy()
            .to_lowercase()
            .trim_start_matches('\u{feff}')
            .to_string();
        if entry.depth() <= 3 {
            rel_paths.push(rel.clone());
        }

        if entry.file_type().is_file() {
            if !is_test_file(entry.path()) {
                if fname.ends_with(".py") {
                    py_src_count += 1;
                } else if [
                    ".rs", ".rb", ".go", ".java", ".kt", ".cs", ".cpp", ".cc", ".cxx", ".c",
                    ".hpp", ".hh", ".hxx", ".h", ".php", ".swift",
                ]
                    .iter()
                    .any(|e| fname.ends_with(e))
                {
                    non_py_src_count += 1;
                }
            }
            let is_dep_file = entry.depth() <= 3
                && (matches!(
                    fname.as_str(),
                    "pyproject.toml"
                        | "requirements.txt"
                        | "setup.py"
                        | "setup.cfg"
                        | "package.json"
                        | "cargo.toml"
                        | "pom.xml"
                        | "build.gradle"
                        | "build.gradle.kts"
                ) || fname.ends_with(".csproj")
                    || fname.ends_with(".sln"));
            if is_dep_file {
                if let Ok(txt) = fs::read_to_string(entry.path()) {
                    let low = txt.trim_start_matches('\u{feff}').to_lowercase();
                    let in_docs_or_examples = rel.starts_with("docs/")
                        || rel.starts_with("website/")
                        || rel.starts_with("site/")
                        || rel.starts_with("examples/")
                        || rel.starts_with("example/")
                        || rel.contains("/docs/")
                        || rel.contains("/website/")
                        || rel.contains("/examples/");
                    if fname == "package.json" && !in_docs_or_examples {
                        pkg_json_blob.push_str(&low);
                        pkg_json_blob.push('\n');
                    }
                    let stripped = strip_manifest_comments(&fname, &low);
                    dep_blob.push_str(&stripped);
                    dep_blob.push('\n');
                }
            } else if fname.ends_with(".tf") && entry.depth() <= 3 && sampled_tf < 10 && !has_embedded_tf {
                sampled_tf += 1;
                if let Ok(txt) = fs::read_to_string(entry.path()) {
                    let clean: String = txt
                        .trim_start_matches('\u{feff}')
                        .chars()
                        .take(8192)
                        .collect::<String>()
                        .to_lowercase();
                    let emb_hits = [
                        "mqtt", "modbus", "lorawan", "canbus", "can-fd", "uart", "rs485", "zigbee",
                        "esp-idf", "freertos",
                    ]
                    .iter()
                    .filter(|k| clean.contains(**k))
                    .count();
                    if emb_hits >= 2 {
                        has_embedded_tf = true;
                    }
                }
            } else if entry.depth() == 1 && fname == "readme.md" && root_readme_head.is_empty() {
                if let Ok(txt) = fs::read_to_string(entry.path()) {
                    root_readme_head = txt
                        .trim_start_matches('\u{feff}')
                        .chars()
                        .take(500)
                        .collect::<String>()
                        .to_lowercase();
                }
            } else if sampled_src < 20
                && !is_test_file(entry.path())
                && (fname.ends_with(".py") || fname.ends_with(".kt") || fname.ends_with(".java"))
            {
                sampled_src += 1;
                if let Ok(txt) = fs::read_to_string(entry.path()) {
                    let is_py = fname.ends_with(".py");
                    for line in txt.trim_start_matches('\u{feff}').lines().take(25) {
                        let t = line.trim().to_lowercase();
                        if t.starts_with("import ") || t.starts_with("from ") {
                            src_import_blob.push_str(&t);
                            src_import_blob.push('\n');
                        }
                        if is_py
                            && !quant_py_header_hit
                            && (t.contains("datafeed.dukascopy.com")
                                || t.contains("dukascopy bi5")
                                || t.contains("dukascopy tick"))
                        {
                            quant_py_header_hit = true;
                        }
                    }
                }
            }
        }
    }

    let has_path = |needle: &str| rel_paths.iter().any(|p| p == needle || p.ends_with(&format!("/{needle}")));
    let has_ext = |ext: &str| rel_paths.iter().any(|p| p.ends_with(ext));
    let has_prefix = |pfx: &str| {
        rel_paths.iter().any(|p| {
            let base = p.rsplit('/').next().unwrap_or(p);
            base.starts_with(pfx)
        })
    };
    let has_dep = |kw: &str| dep_blob.contains(kw);
    let has_any_dep = |kws: &[&str]| kws.iter().any(|k| dep_blob.contains(k));
    let has_hint = |kws: &[&str]| {
        kws.iter().any(|k| {
            dep_blob.contains(k)
                || rel_paths.iter().any(|p| {
                    let base = p.rsplit('/').next().unwrap_or(p);
                    let mut search = 0usize;
                    while let Some(rel) = base[search..].find(k) {
                        let pos = search + rel;
                        let left_ok = pos == 0
                            || !base[..pos]
                                .chars()
                                .next_back()
                                .map(|c| c.is_alphanumeric())
                                .unwrap_or(false);
                        let end = pos + k.len();
                        let right_ok = end == base.len()
                            || !base[end..]
                                .chars()
                                .next()
                                .map(|c| c.is_alphanumeric())
                                .unwrap_or(false);
                        if left_ok && right_ok {
                            return true;
                        }
                        search = pos + k.len().max(1);
                    }
                    p.contains(&format!("/{k}/"))
                })
        })
    };

    // 1. Specialized quantitative trading
    let has_quant_pkg_dir = ["backtrader", "backtesting", "tick_vault", "pyfolio", "pybroker"]
        .iter()
        .any(|d| {
            rel_paths.iter().any(|p| {
                p == *d
                    || p.starts_with(&format!("{d}/"))
                    || p == &format!("src/{d}")
                    || p.starts_with(&format!("src/{d}/"))
            })
        });
    let docs_only_quant = py_src_count == 0
        && non_py_src_count == 0
        && (root_readme_head.contains("metatrader 5")
            || root_readme_head.contains("metatrader5")
            || root_readme_head.contains("mql5")
            || root_readme_head.contains("mql4"));
    let has_backtest_layout = (rel_paths.iter().any(|p| {
        p == "backtest"
            || p.starts_with("backtest/")
            || p.contains("/backtest/")
            || p.ends_with("/walk_forward.py")
            || p == "walk_forward.py"
    })) && (rel_paths.iter().any(|p| p.contains("tick") && p.ends_with(".csv"))
        || src_import_blob.contains("import numpy")
        || src_import_blob.contains("import pandas"));
    if has_lang("trading-script")
        || has_ext(".mqh")
        || has_ext(".mq5")
        || has_ext(".mq4")
        || has_ext(".pine")
        || has_path("indicator_lab")
        || has_quant_pkg_dir
        || quant_py_header_hit
        || docs_only_quant
        || has_backtest_layout
        || has_any_dep(&[
            "vectorbt",
            "backtrader",
            "backtesting",
            "zipline",
            "quantstats",
            "pyfolio",
            "pyfolio-reloaded",
            "tick-vault",
            "dukascopy",
            "deflated-sharpe",
            "probabilistic sharpe ratio",
            "purgedcv",
            "combinatorial purged",
            "quant research",
            "pybroker",
            "algorithmic trading",
            "ccxt",
            "ta-lib",
            "talib",
            "metatrader5",
            "freqtrade",
            "nautilus_trader",
        ])
        || [
            "import metatrader5",
            "from metatrader5",
            "import backtrader",
            "from backtrader",
            "import backtesting",
            "from backtesting",
            "import pyfolio",
            "from pyfolio",
            "import tick_vault",
            "from tick_vault",
        ]
        .iter()
        .any(|k| src_import_blob.contains(k))
    {
        return "quant-trading".to_string();
    }

    // 2. 3D CAD / Blender
    if has_path("blender_manifest.toml")
        || has_ext(".blend")
        || has_any_dep(&["bpy", "bmesh", "bl_info", "mathutils", "cadquery", "build123d", "trimesh", "opencascade"])
        || src_import_blob.contains("import bpy")
        || src_import_blob.contains("from bpy")
        || src_import_blob.contains("import bmesh")
    {
        return "3d-cad-blender".to_string();
    }

    // 3. Robotics & Control
    if (has_path("package.xml") && (has_path("cmakelists.txt") || has_any_dep(&["rclpy", "rclcpp"])))
        || has_any_dep(&[
            "rclpy",
            "rclcpp",
            "ros2",
            "tf2",
            "colcon",
            "ros_gz_bridge",
            "ament_cmake_gtest",
            "launch_testing",
            "moveit",
            "px4",
            "ardupilot",
            "pybullet",
            "mujoco",
            "urdf",
        ])
    {
        return "robotics-control".to_string();
    }

    // 4. Embedded Gateway / IoT
    if has_embedded_tf
        || has_path("platformio.ini")
        || has_path("sdkconfig")
        || has_path("prj.conf")
        || has_path("unity.h")
        || has_ext(".ioc")
        || has_any_dep(&[
            "pymodbus",
            "modbus",
            "mqtt",
            "lorawan",
            "canbus",
            "uart_baud",
            "socketcan",
            "crc16",
            "boofuzz",
            "pyserial",
            "canopen",
            "python-can",
            "can-fd",
            "rs485",
            "esp-idf",
            "embassy-",
            "stm32",
            "freertos",
        ])
    {
        return "embedded-gateway".to_string();
    }

    // 5. Game Dev
    if has_path("project.godot")
        || has_path("projectsettings")
        || has_ext(".uproject")
        || has_any_dep(&[
            "gdunit4",
            "unity.testtools",
            "pygame",
            "panda3d",
            "ursina",
            "bevy",
            "macroquad",
            "phaser",
            "pixi.js",
        ])
    {
        return "game-dev".to_string();
    }

    // 6. Mobile iOS (prioritize RN + ios/Podfile; pure Swift CLI/library Package.swift is NOT mobile-ios)
    let has_ios_podfile = has_path("ios/podfile") || has_path("podfile");
    let is_react_native = pkg_json_blob.contains("react-native");
    let swift_pkg_has_ios = has_path("package.swift")
        && (project_root
            .join("Package.swift")
            .is_file()
            && fs::read_to_string(project_root.join("Package.swift"))
                .map(|txt| {
                    let l = txt.to_lowercase();
                    l.contains(".ios(")
                        || l.contains("swiftui")
                        || l.contains("uikit")
                        || l.contains("watchkit")
                        || l.contains("xcuitest")
                })
                .unwrap_or(false));
    if swift_pkg_has_ios
        || has_ext(".xcodeproj")
        || has_ext(".xcworkspace")
        || (is_react_native && has_ios_podfile)
        || has_ios_podfile
        || has_path("pubspec.yaml")
        || has_any_dep(&["maestro", "detox", "patrol"])
    {
        return "mobile-ios".to_string();
    }

    // 7. Mobile Android (pure Java/Kotlin Gradle libs must NOT be misclassified as Android)
    let gradle_has_android = ["build.gradle", "build.gradle.kts", "app/build.gradle", "app/build.gradle.kts"]
        .iter()
        .any(|g| {
            let p = project_root.join(g);
            if !p.is_file() {
                return false;
            }
            fs::read_to_string(p)
                .map(|txt| {
                    let l = txt.to_lowercase();
                    l.contains("com.android.application")
                        || l.contains("com.android.library")
                        || l.contains("kotlin(\"android\")")
                        || l.contains("org.jetbrains.kotlin.android")
                        || l.contains("androidx.")
                        || l.contains("android {")
                })
                .unwrap_or(false)
        });
    if has_path("app/build.gradle.kts")
        || has_path("app/build.gradle")
        || has_path("androidmanifest.xml")
        || gradle_has_android
        || has_any_dep(&["roborazzi", "macrobenchmark", "androidx.tv", "composeapp"])
        || src_import_blob.contains("import androidx.")
        || src_import_blob.contains("import android.")
    {
        return "mobile-android".to_string();
    }

    // 8. Desktop Windows / Cross-platform Desktop
    if has_path("tauri.conf.json")
        || has_path("src-tauri")
        || pkg_json_blob.contains("\"electron\"")
        || has_any_dep(&[
            "microsoft.windowsdesktop.app",
            "wpf",
            "winforms",
            "winui",
            "avalonia",
            "flaui",
            "pywinauto",
            "pywin32",
            "pyqt5",
            "pyqt6",
            "pyside6",
        ])
    {
        return "desktop-windows".to_string();
    }

    // 9. Specialized vertical domains (deps/markers/filenames synced across all 26 adapters)
    if has_hint(&[
        "fhir",
        "fhir.resources",
        "hl7",
        "hl7v2",
        "hl7apy",
        "loinc",
        "snomed",
        "ucum",
        "pydicom",
        "nibabel",
        "dicom",
        "cdshooks",
        "synthea",
        "icd10",
        "hipaa",
        "openemr",
    ]) {
        return "healthcare-clinical".to_string();
    }
    if has_hint(&[
        "biopython",
        "rdkit",
        "scanpy",
        "anndata",
        "pysam",
        "biotite",
        "mdanalysis",
        "nextflow",
        "snakemake",
        "pyfasta",
        "fasta_",
        "fastqc",
        "cfr_part_11",
        "elisa",
        "assay",
        "clinical_trial",
        "ic50",
    ]) || has_ext(".fasta")
        || has_ext(".vcf")
    {
        return "biotech-pharma".to_string();
    }
    if has_hint(&[
        "agritech",
        "precision_ag",
        "bill_of_materials",
        "lot_traceability",
        "fefo",
        "scada",
        "oee",
        "cold_chain",
        "yield_loss",
        "harvest",
        "milling_batch",
        "opcua",
        "opc-ua",
        "isa95",
        "soil_sensor",
    ]) {
        return "agri-manufacturing".to_string();
    }
    if has_hint(&[
        "beancount",
        "hledger",
        "iso20022",
        "iso4217",
        "double_entry",
        "journal_entry",
        "idempotency_key",
        "tigerbeetle",
        "reconciliation",
        "reconcil",
        "chargeback",
        "xero",
        "quickbooks",
    ]) {
        return "fintech-accounting".to_string();
    }
    if has_hint(&[
        "tax_audit",
        "vat_return",
        "e_invoice",
        "hoa_don_dien_tu",
        "withholding_tax",
        "tax_bracket",
        "xbrl",
        "saf_t",
        "nexus_tax",
        "avalara",
        "taxjar",
        "tax_engine",
    ]) {
        return "tax-audit".to_string();
    }
    if has_hint(&[
        "claim_adjudication",
        "underwriting",
        "actuarial",
        "policy_admin",
        "policy_endorsement",
        "subrogation",
        "loss_run",
        "reinsurance",
        "deductible",
        "coinsurance",
        "solvency",
        "loss_ratio",
    ]) {
        return "insurance-claims".to_string();
    }
    if has_hint(&[
        "legal_contract",
        "docusign",
        "e_signature",
        "contract_lifecycle",
        "clause_extraction",
        "contract_review",
        "redline",
        "indemnity",
        "smart_contract_legal",
        "lexnlp",
    ]) {
        return "legal-contracts".to_string();
    }
    if has_hint(&[
        "shopify",
        "woocommerce",
        "medusa",
        "saleor",
        "shippo",
        "easypost",
        "waybill",
        "fulfillment",
        "promo_code",
    ]) {
        return "ecommerce-logistics".to_string();
    }
    if has_path("imsmanifest.xml")
        || rel_paths.iter().any(|p| {
            p.contains("lti/v1p3")
                || p.contains("lti_v1p3")
                || p.contains("/xapi")
                || p.contains("xapi/")
        })
        || has_hint(&[
            "scorm",
            "imsmanifest",
            "xapi",
            "tincan",
            "lti1p3",
            "pylti1p3",
            "ltijs",
            "moodle",
            "canvas_lms",
            "openedx",
            "gradebook",
            "grading_rubric",
            "quiz_attempt",
            "quiz_engine",
            "question_bank",
            "certificate_issuer",
        ])
    {
        return "edtech-lms".to_string();
    }
    if has_hint(&[
        "ffmpeg",
        "moviepy",
        "gstreamer",
        "transcode",
        "widevine",
        "fairplay",
        "whisper",
    ]) || has_ext(".m3u8")
        || has_ext(".mpd")
    {
        return "media-content".to_string();
    }
    if has_path("tests/security")
        || has_hint(&[
            "scapy",
            "pwntools",
            "yara",
            "pyjwt",
            "aes-gcm",
            "wycheproof",
            "semgrep",
            "bandit",
            "trivy",
            "impacket",
            "mitmproxy",
            "owasp",
            "fuzz_target",
        ])
    {
        return "cybersecurity".to_string();
    }

    // 10. AI Agent / LLM
    if has_path("promptfooconfig.yaml")
        || has_path("prompts")
        || project_root.join("mcp_config.json").is_file()
        || has_any_dep(&[
            "deepeval",
            "ragas",
            "@modelcontextprotocol/sdk",
            "mcp",
            "fastmcp",
            "openai",
            "anthropic",
            "langchain",
            "langgraph",
            "llamaindex",
            "llama-index",
            "autogen",
            "crewai",
            "pydantic-ai",
            "dspy",
            "vllm",
        ])
    {
        return "ai-agent-llm".to_string();
    }

    // 11. Data / ML
    if has_path("dbt_project.yml")
        || has_path("great_expectations")
        || has_any_dep(&[
            "pandera",
            "deepchecks",
            "evidently",
            "pytorch",
            "torch",
            "tensorflow",
            "scikit-learn",
            "sklearn",
            "xgboost",
            "lightgbm",
            "catboost",
            "optuna",
            "polars",
            "pyspark",
            "dagster",
            "prefect",
            "mlflow",
        ])
        || (has_dep("pandas") && has_dep("numpy"))
    {
        return "data-ml".to_string();
    }

    // 12. DevOps / Infra (a lone Dockerfile inside a PHP/Ruby/C++/Rust/Go/C#/Java app is NOT devops-infra)
    let has_app_manifest = project_root.join("Cargo.toml").is_file()
        || project_root.join("go.mod").is_file()
        || project_root.join("composer.json").is_file()
        || project_root.join("Gemfile").is_file()
        || project_root.join("pom.xml").is_file()
        || project_root.join("build.gradle").is_file()
        || project_root.join("build.gradle.kts").is_file()
        || project_root.join("CMakeLists.txt").is_file()
        || project_root.join("package.json").is_file()
        || project_root.join("pyproject.toml").is_file()
        || has_ext(".csproj")
        || has_ext(".sln");
    if (has_prefix("dockerfile") && !has_app_manifest)
        || has_path("chart.yaml")
        || has_path("kustomization.yaml")
        || has_path("terragrunt.hcl")
        || has_path("pulumi.yaml")
        || has_ext(".tf")
        || has_ext(".tftest.hcl")
        || has_ext(".rego")
        || has_any_dep(&["terratest", "conftest", "kyverno", "pulumi", "ansible", "cdk8s", "aws-cdk"])
    {
        return "devops-infra".to_string();
    }

    // 13. Web App vs Backend API vs Node CLI
    let is_frontend_web = has_prefix("vite.config.")
        || has_prefix("next.config.")
        || has_prefix("nuxt.config.")
        || has_prefix("svelte.config.")
        || has_prefix("astro.config.")
        || has_prefix("playwright.config.")
        || has_prefix("cypress.config.")
        || (!pkg_json_blob.is_empty()
            && [
                "\"next\"",
                "\"react\"",
                "\"vue\"",
                "\"nuxt\"",
                "\"svelte\"",
                "\"@angular/core\"",
                "\"astro\"",
                "\"vite\"",
                "\"@remix-run",
                "\"tailwindcss\"",
                "\"playwright\"",
            ]
            .iter()
            .any(|k| pkg_json_blob.contains(k)));

    if is_frontend_web {
        return "web-app".to_string();
    }

    if has_path("openapi.yaml")
        || has_path("openapi.json")
        || has_path("alembic.ini")
        || has_path("prisma")
        || has_path("migrations")
        || has_ext(".graphql")
        || has_ext(".gql")
        || has_any_dep(&[
            "schemathesis",
            "testcontainers",
            "fastapi",
            "flask",
            "django",
            "starlette",
            "spring-boot",
            "quarkus",
            "micronaut",
            "\"express\"",
            "\"@nestjs/core\"",
            "\"hono\"",
            "\"fastify\"",
            "actix-web",
            "axum",
            "rocket",
            "gin-gonic",
            "microsoft.aspnetcore",
        ])
    {
        return "backend-api".to_string();
    }

    if !pkg_json_blob.is_empty() && pkg_json_blob.contains("\"bin\"") {
        return "generic-cli".to_string();
    }

    let has_root_non_js_manifest = project_root.join("Cargo.toml").is_file()
        || project_root.join("go.mod").is_file()
        || project_root.join("CMakeLists.txt").is_file()
        || project_root.join("composer.json").is_file()
        || project_root.join("Gemfile").is_file()
        || project_root.join("pom.xml").is_file()
        || project_root.join("build.gradle").is_file()
        || project_root.join("build.gradle.kts").is_file()
        || has_ext(".csproj")
        || has_ext(".sln");

    if has_path("package.json") && !has_root_non_js_manifest {
        let is_js_lib = (pkg_json_blob.contains("\"main\"")
            || pkg_json_blob.contains("\"exports\"")
            || pkg_json_blob.contains("\"module\""))
            && !has_path("index.html")
            && !has_path("public/index.html")
            && !has_path("src/index.html");
        if is_js_lib {
            return "generic-cli".to_string();
        }
        return "web-app".to_string();
    }
    let has_py_manifest = has_path("pyproject.toml")
        || has_path("requirements.txt")
        || has_path("setup.py")
        || has_path("setup.cfg")
        || has_path("pipfile");
    if has_root_non_js_manifest && (!has_py_manifest || non_py_src_count > py_src_count || has_ext(".gemspec")) {
        return "generic-cli".to_string();
    }
    if has_lang("python")
        && ((has_py_manifest && non_py_src_count <= py_src_count * 2)
            || (!has_py_manifest && py_src_count > non_py_src_count))
    {
        return "python-core".to_string();
    }
    if has_lang("rust") || has_lang("go") {
        return "generic-cli".to_string();
    }
    if !has_path("package.json")
        && !has_root_non_js_manifest
        && has_ext(".html")
        && (has_ext(".js") || has_ext(".mjs"))
        && !has_lang("python")
    {
        return "web-static".to_string();
    }
    "generic-cli".to_string()
}

/// Infers module scope for a discovered test file so baseline tests in `tests/` map to
/// a matched source file under `src/` or `"*"` rather than `"tests"`.
pub fn infer_scope(project_root: &Path, rel_file: &str) -> String {
    let norm = rel_file.replace('\\', "/");
    let lower = norm.to_lowercase();
    let is_top_test_dir = lower.starts_with("tests/")
        || lower.starts_with("test/")
        || lower.starts_with("__tests__/");

    if is_top_test_dir {
        let fname = Path::new(&norm)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        let no_ext = fname.split('.').next().unwrap_or("");
        let stem = no_ext
            .trim_start_matches("test_")
            .trim_end_matches("_test")
            .trim_end_matches("Tests")
            .trim_end_matches("Test")
            .trim_end_matches("_tests");

        if !stem.is_empty() && project_root.join("src").is_dir() {
            let mut matched = Vec::new();
            for entry in WalkDir::new(project_root.join("src"))
                .max_depth(3)
                .into_iter()
                .flatten()
            {
                if entry.file_type().is_file() {
                    if let Some(s) = entry.path().file_stem().and_then(|x| x.to_str()) {
                        if s.eq_ignore_ascii_case(stem) {
                            matched.push(normalize_rel_path(project_root, entry.path()));
                        }
                    }
                }
            }
            if matched.len() == 1 {
                return matched.into_iter().next().unwrap();
            }
        }
        return "*".to_string();
    }

    if let Some((parent, _)) = norm.rsplit_once('/') {
        if !parent.is_empty() {
            return format!("{parent}/");
        }
    }
    "*".to_string()
}

struct OptRule {
    name: &'static str,
    regex: Regex,
    advice: &'static str,
    in_loop_only: bool,
}

fn optimization_rules() -> &'static [OptRule] {
    static RULES: OnceLock<Vec<OptRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            OptRule {
                name: "pandas_iterrows",
                regex: Regex::new(r"\.iterrows\s*\(").unwrap(),
                advice: "Replace .iterrows() with vectorized Pandas/NumPy operations (10-100x faster)",
                in_loop_only: false,
            },
            OptRule {
                name: "pandas_apply_axis1",
                regex: Regex::new(r"\.apply\s*\([^)]*axis\s*=\s*1").unwrap(),
                advice: "Avoid .apply(..., axis=1); prefer vectorized arithmetic, np.where, or Polars",
                in_loop_only: false,
            },
            OptRule {
                name: "python_sleep",
                regex: Regex::new(r"\btime\.sleep\s*\(").unwrap(),
                advice: "Replace blocking time.sleep() with event sync, mock clock, or async sleep",
                in_loop_only: false,
            },
            OptRule {
                name: "quant_lookahead_risk",
                regex: Regex::new(r"\bshift\s*\(\s*-|center\s*=\s*True\b").unwrap(),
                advice: "Potential lookahead bias (shift(-n) / center=True) — verify strict causality",
                in_loop_only: false,
            },
            OptRule {
                name: "js_await_in_loop",
                regex: Regex::new(r"\bawait\s+").unwrap(),
                advice: "Sequential await inside loop — batch independent calls with Promise.all()",
                in_loop_only: true,
            },
            OptRule {
                name: "js_deep_clone_json",
                regex: Regex::new(r"JSON\.parse\s*\(\s*JSON\.stringify\s*\(").unwrap(),
                advice: "Replace JSON.parse(JSON.stringify()) with structuredClone() to avoid serialization overhead",
                in_loop_only: false,
            },
            OptRule {
                name: "playwright_hard_wait",
                regex: Regex::new(r"\bwaitForTimeout\s*\(").unwrap(),
                advice: "Replace hard waitForTimeout() with web-first assertions/locators (cuts flakiness & test time)",
                in_loop_only: false,
            },
            OptRule {
                name: "rust_clone_in_loop",
                regex: Regex::new(r"\.clone\s*\(").unwrap(),
                advice: "Consider borrowing (&T) or reusing buffer outside loop instead of cloning per iteration",
                in_loop_only: true,
            },
            OptRule {
                name: "rust_regex_uncomp",
                regex: Regex::new(r"\bRegex::new\s*\(").unwrap(),
                advice: "Cache Regex::new() via OnceLock/LazyLock if called repeatedly",
                in_loop_only: false,
            },
            OptRule {
                name: "sql_select_star",
                regex: Regex::new(r"(?i)\bSELECT\s+\*\s+FROM\b").unwrap(),
                advice: "Avoid SELECT * — project only needed columns to cut IO and bandwidth",
                in_loop_only: false,
            },
        ]
    })
}

/// Scans recently edited source files for concrete post-test optimization opportunities.
/// Returns at most 4 concise, high-signal hints (`file:line — recommendation`).
pub fn scan_optimization_hotspots(project_root: &Path, rel_files: &[String]) -> Vec<String> {
    let mut hints = Vec::new();
    let rules = optimization_rules();
    let loop_re = Regex::new(r"^\s*(?:for|while|loop)\b").unwrap();

    for rel in rel_files {
        if hints.len() >= 4 {
            break;
        }
        let norm = rel.replace('\\', "/");
        if norm.ends_with("src/scanner.rs") || norm.ends_with("scanner.rs") {
            continue;
        }
        let p = project_root.join(rel);
        let Ok(content) = fs::read_to_string(&p) else {
            continue;
        };
        let has_oncelock = content.contains("OnceLock") || content.contains("LazyLock");
        let mut loop_depth: i32 = 0;

        for (idx, line) in content.lines().enumerate() {
            if hints.len() >= 4 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with('*') {
                continue;
            }
            if loop_re.is_match(line) {
                loop_depth = loop_depth.saturating_add(1);
            }
            for rule in rules {
                if rule.in_loop_only && loop_depth == 0 {
                    continue;
                }
                if rule.name == "rust_regex_uncomp" && has_oncelock {
                    continue;
                }
                if rule.regex.is_match(line) {
                    hints.push(format!("{norm}:{} — {}", idx + 1, rule.advice));
                    break;
                }
            }
            if loop_depth > 0 {
                let closes = trimmed.matches('}').count() as i32;
                if closes > 0 {
                    loop_depth = (loop_depth - closes).max(0);
                }
            }
        }
    }
    hints
}

pub fn discover_test_files(project_root: &Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    for entry in WalkDir::new(project_root)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !(e.file_type().is_dir() && is_ignored_dir(&name))
        })
        .flatten()
    {
        if entry.file_type().is_file()
            && is_test_file(entry.path())
            && has_test_code_ext(entry.path())
        {
            files.push(entry.path().to_path_buf());
        }
    }
    files.sort();
    files
}

/// Finds discovered test files containing >=1 assertion that are not yet registered
/// in `registry.cases` as `Locked` or `Red`.
pub fn find_unlocked_test_files(project_root: &Path, registry: &Registry) -> Vec<String> {
    let mut unlocked = Vec::new();
    for tf in discover_test_files(project_root) {
        let rel = normalize_rel_path(project_root, &tf);
        let registered = registry.cases.iter().any(|c| {
            matches!(c.status, CaseStatus::Locked | CaseStatus::Red)
                && c.file.eq_ignore_ascii_case(&rel)
        });
        if registered {
            continue;
        }
        if let Ok(content) = fs::read_to_string(&tf) {
            if has_any_assertion(&content) {
                unlocked.push(rel);
            }
        }
    }
    unlocked.sort();
    unlocked
}

pub fn is_network_domain(domain: &str) -> bool {
    matches!(
        domain,
        "web-app"
            | "backend-api"
            | "mobile-android"
            | "mobile-ios"
            | "ai-agent-llm"
            | "ecommerce-logistics"
            | "fintech-accounting"
            | "healthcare-clinical"
            | "media-content"
            | "edtech-lms"
            | "devops-infra"
    )
}

pub fn content_has_network_calls(content: &str) -> bool {
    static NETWORK_SRC_RE: OnceLock<Regex> = OnceLock::new();
    let net_re = NETWORK_SRC_RE.get_or_init(|| {
        Regex::new(
            r"(?i)\bfetch\s*\(|\b(?:globalThis|window)\.fetch\b|\bglobal(?:This)?\[\s*['\x22]fetch['\x22]\s*\]|\bReflect\.get\s*\(\s*(?:globalThis|global|window|self)\s*,\s*['\x22]fetch['\x22]|\baxios\b|\bXMLHttpRequest\b|\bWebSocket\b|\bhttps?\.request\b|\brequests\.(?:Session|get|post|put|delete|patch|request)\b|\bhttpx\b|\baiohttp\b|\burllib\.request\b|\bOkHttpClient\b|\bHttpClient\b|\bWebClient\b|\bRestClient\b|\bURLSession\b|\bRetrofit\b|\bHttpURLConnection\b|\breqwest\b|\bureq::|\bhttp\.(?:Get|Post|Do|Client)\b|\bclient\.(?:Get|Post|Do|Head)\s*\(|\bprisma\.|\bsqlx::|\bsqlalchemy\b|\bpsycopg\b|\bsupabase\b|\bmongoose\b|\bopenai\b|\banthropic\b|\bwrangler\b",
        )
        .unwrap()
    });
    content.lines().any(|line| {
        let t = line.trim();
        !t.starts_with("//")
            && (!t.starts_with('#') || t.starts_with("#["))
            && !t.starts_with('*')
            && net_re.is_match(line)
    })
}

/// Evaluates `(has_assertions, has_mock, has_real)` for a single test file's content.
pub fn eval_test_file_mock_flags(rel_low: &str, content: &str) -> (bool, bool, bool) {
    eval_test_file_mock_flags_with_src_urls(rel_low, content, &[])
}

fn eval_test_file_mock_flags_with_src_urls(
    rel_low: &str,
    content: &str,
    src_fetch_urls: &[String],
) -> (bool, bool, bool) {
    static MOCK_TEST_RE: OnceLock<Regex> = OnceLock::new();
    static REAL_CONTRACT_RE: OnceLock<Regex> = OnceLock::new();
    static PY_PATCH_CALL_RE: OnceLock<Regex> = OnceLock::new();
    static GO_NM_RE: OnceLock<Regex> = OnceLock::new();
    static JS_OBS_SPY_RE: OnceLock<Regex> = OnceLock::new();

    if !has_any_assertion(content) {
        return (false, false, false);
    }

    let mock_re = MOCK_TEST_RE.get_or_init(|| {
        Regex::new(
            r"\b(?:vi|jest)\.(?:mock|doMock|spyOn)\s*\(|\bvi\.hoisted\s*\(|\bmock\.method\s*\([^,]+,\s*['\x22]fetch['\x22]|global(?:This)?\.fetch\s*=|global(?:This)?\[\s*['\x22]fetch['\x22]\s*\]\s*=|\b[a-zA-Z_$][\w$]*\s*\[\s*['\x22]fetch['\x22]\s*\]\s*=|\bObject\.defineProperty\s*\(\s*(?:globalThis|global|window|self)\s*,\s*['\x22]fetch['\x22]|\bReflect\.(?:set|defineProperty|get)\s*\(\s*(?:globalThis|global|window|self)\s*,|new\s+Proxy\s*\(\s*(?:orig|fetch|realFetch|global(?:This)?\.fetch|Reflect\.get\s*\()|window\.fetch\s*=|\bmockResolvedValue\b|\bmockImplementation\b|\bstubGlobal\s*\(|\bunittest\.mock\b|\bpatch\.object\s*\(|\bmocker\.(?:patch|spy|stub)\b|@patch\b|\bMagicMock\b|\bAsyncMock\b|\bmonkeypatch\.setattr\b|\bgetattr\s*\(\s*monkeypatch\s*,\s*['\x22]setattr['\x22]|\bsetattr\s*\([^,]+,\s*['\x22](?:urlopen|get|post|put|delete|patch|request|send)['\x22]|\bresponses\.add\b|\baioresponses\b|\bfrom\s+aioresponses\s+import\b|\bsys\.modules\s*\[[^\]]+\]\s*=|\.prototype\.[A-Za-z_]\w*\s*=|\brespx\.|\bfrom\s+respx\s+import\b|\bhttpx_mock\b|\bMockTransport\b|\bhttpx\.BaseTransport\b|\bhttptest\.New(?:TLS)?Server\s*\(|\bMockWebServer\b|\bMockEngine\b|\bmockk\s*[<(]|\bco?[Ee]very\s*\{|\bMockito\.mock\b|\bmockito::(?:Server|mock)\b|\bwiremock\b|\bhttpmock\b|\bnock\s*\(|\bMockAgent\b|\bsetGlobalDispatcher\s*\(|\bsetup(?:Server|Worker)\s*\(|\b(?:http|rest)\.(?:get|post|put|patch|delete|all)\s*\(|\b(?:fetchImpl|mockFetch|fakeFetch|stubFetch)\b|\bfetch\s*:\s*(?:async\s*)?\(|\bvm\.(?:createContext|runInNewContext)\s*\(|\bgomock\.NewController\b|\bRoundTrip\s*\(|\bNewMock[A-Z]\w*|\bnew\s+Mock<|\bSubstitute\.For<|\bMockURLProtocol\b|#\[automock\]|\bMockServer::start\b",
        )
        .unwrap()
    });
    let real_re = REAL_CONTRACT_RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:playwright|supertest|TestClient|testcontainers|schemathesis|pact|live_api|real_server)\b|page\.goto\s*\(|@pytest\.mark\.(?:integration|e2e|live|contract)\b|https?://(?:127\.0\.0\.1|localhost|[\w.-]+\.[a-z]{2,})|\bfetch\s*\(\s*['\x22]https?://",
        )
        .unwrap()
    });
    let py_patch_re = PY_PATCH_CALL_RE.get_or_init(|| {
        Regex::new(r#"\b(?:mocker\.)?patch(?:\.dict|\.object)?\s*\(\s*(?:['\x22]([^'\x22]+)['\x22]|([A-Za-z_][\w.]*)\s*,)"#).unwrap()
    });
    static PY_OBS_MAGIC_RE: OnceLock<Regex> = OnceLock::new();
    let py_obs_magic_re = PY_OBS_MAGIC_RE.get_or_init(|| {
        Regex::new(r"\b(?:mock_|fake_|stub_)?(?:logger|log|metrics|tracer|clock|timer|analytics|telemetry|formatter|audit|recorder|notifier|reporter|emitter|event_bus)\w*\s*=\s*(?:MagicMock|Mock)\s*\(").unwrap()
    });
    // W11-06b: Go manual HTTP interface stub (`func (...) Do(*http.Request) (*http.Response, error)` returning `http.Response{`)
    static GO_MANUAL_HTTP_STUB_RE: OnceLock<Regex> = OnceLock::new();
    let has_go_manual_http_stub = rel_low.ends_with("_test.go")
        && GO_MANUAL_HTTP_STUB_RE
            .get_or_init(|| {
                Regex::new(r"func\s*\([^)]*\)\s*(?:Do|RoundTrip)\s*\([^)]*\*http\.Request\s*\)\s*\(\s*\*http\.Response\s*,\s*error\s*\)").unwrap()
            })
            .is_match(content)
        && content.contains("http.Response{");
    // W11-06c: Python aliased `import responses as r` + `@r.activate` / `r.add(...)`
    static PY_RESP_ALIAS_RE: OnceLock<Regex> = OnceLock::new();
    let has_py_resp_alias_mock = if rel_low.ends_with(".py") {
        PY_RESP_ALIAS_RE
            .get_or_init(|| Regex::new(r"(?m)^\s*import\s+responses\s+as\s+([A-Za-z_]\w*)").unwrap())
            .captures(content)
            .map(|cap| {
                let alias = &cap[1];
                content.contains(&format!("@{alias}.activate"))
                    || content.contains(&format!("{alias}.add("))
            })
            .unwrap_or(false)
    } else {
        false
    };
    // W11-07: Python respx pass_through live endpoint (no synthetic respond/return_value)
    let is_respx_passthrough_only = content.contains("respx.")
        && content.contains(".pass_through()")
        && !content.contains(".respond(")
        && !content.contains(".mock(return_value=")
        && !content.contains("side_effect=");
    // W11-08b: Go unwired httptest.New(TLS)?Server where assigned var URL/Client/Listener is never used
    let go_unwired_httptest = if rel_low.ends_with(".go") && content.contains("httptest.New") {
        static GO_HT_ASSIGN_RE: OnceLock<Regex> = OnceLock::new();
        let assign_re = GO_HT_ASSIGN_RE.get_or_init(|| {
            Regex::new(r"\b([A-Za-z_]\w*)\s*:?=\s*httptest\.New(?:TLS)?Server\s*\(").unwrap()
        });
        let assigned: Vec<&str> = assign_re
            .captures_iter(content)
            .filter_map(|c| c.get(1).map(|m| m.as_str()))
            .collect();
        if !assigned.is_empty() {
            let non_comment: String = content
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n");
            assigned.iter().all(|v| {
                let wired = non_comment.contains(&format!("{v}.URL"))
                    || non_comment.contains(&format!("{v}.Client("))
                    || non_comment.contains(&format!("{v}.Listener"))
                    || non_comment.contains(&format!("{v} == nil"))
                    || non_comment.contains(&format!("{v} != nil"));
                let spun_up_unwired = non_comment.contains(&format!("{v}.Close()"));
                !wired && spun_up_unwired
            })
        } else {
            false
        }
    } else {
        false
    };
    // W11-08c: Kotlin unrelated non-network mockk<Clock|Logger|...>()
    let kt_only_obs_mock = if rel_low.ends_with(".kt") && content.contains("mockk<") {
        static KT_MOCKK_RE: OnceLock<Regex> = OnceLock::new();
        let kt_re = KT_MOCKK_RE.get_or_init(|| Regex::new(r"\bmockk<\s*([A-Za-z_]\w*)").unwrap());
        let types: Vec<&str> = kt_re
            .captures_iter(content)
            .filter_map(|c| c.get(1).map(|m| m.as_str()))
            .collect();
        !types.is_empty()
            && types.iter().all(|t| {
                let tl = t.to_lowercase();
                let is_net = ["http", "client", "api", "fetch", "net", "socket", "transport", "service"]
                    .iter()
                    .any(|k| tl.contains(k));
                let is_obs = [
                    "clock", "instant", "localdate", "duration", "logger", "log", "metrics",
                    "tracer", "formatter", "random", "uuid", "timer", "telemetry", "analytics",
                ]
                .iter()
                .any(|k| tl.contains(k));
                is_obs && !is_net
            })
    } else {
        false
    };
    static JS_OBS_MOCK_RE: OnceLock<Regex> = OnceLock::new();
    let js_obs_mock_re = JS_OBS_MOCK_RE.get_or_init(|| {
        Regex::new(r#"\b(?:vi|jest)\.(?:mock|doMock)\s*\(\s*['\x22][^'\x22]*(?:logger|log|metrics|telemetry|analytics|clock|timer)['\x22]"#).unwrap()
    });
    static CS_OBS_MOCK_RE: OnceLock<Regex> = OnceLock::new();
    let cs_obs_mock_re = CS_OBS_MOCK_RE.get_or_init(|| {
        Regex::new(r"\b(?:new\s+Mock|Substitute\.For)<\s*I(?:Logger|Log|Metrics|Tracer|Telemetry|Analytics|Clock|Timer)\b").unwrap()
    });
    let file_has_spy_stub = [
        "mockImplementation",
        "mockResolvedValue",
        "mockReturnValue",
        "mockRejectedValue",
        "stubGlobal",
        "defineProperty",
        ".fetch =",
        ".fetch=",
    ]
    .iter()
    .any(|k| content.contains(k));
    let nm_re = GO_NM_RE.get_or_init(|| Regex::new(r"\bNewMock([A-Z]\w*)\b").unwrap());
    let obs_spy_re = JS_OBS_SPY_RE.get_or_init(|| {
        Regex::new(r"\b(?:vi|jest)\.spyOn\s*\(\s*(?:console|logger|log|process\.stdout|process\.stderr|Date|Math)\b").unwrap()
    });

    let is_non_network_patch_target = |t: &str| -> bool {
        let low = t.to_lowercase();
        let segs: Vec<&str> = low.split('.').collect();
        let is_obs_leaf = |s: &str| {
            matches!(
                s,
                "logger"
                    | "log"
                    | "logging"
                    | "metrics"
                    | "tracer"
                    | "telemetry"
                    | "analytics"
                    | "clock"
                    | "timer"
                    | "time"
                    | "datetime"
                    | "now"
                    | "get_now"
                    | "utcnow"
                    | "today"
                    | "sleep"
                    | "monotonic"
                    | "perf_counter"
                    | "uuid"
                    | "random"
                    | "environ"
                    | "getenv"
                    | "print"
                    | "stdout"
                    | "stderr"
            )
        };
        if let Some(last) = segs.last() {
            if is_obs_leaf(last) {
                return true;
            }
        }
        let is_non_last_obs = segs.iter().rev().skip(1).any(|s| {
            matches!(
                *s,
                "logger" | "log" | "logging" | "metrics" | "tracer" | "telemetry" | "analytics" | "clock" | "timer" | "datetime"
            )
        });
        if is_non_last_obs {
            return true;
        }
        let has_net = segs.iter().any(|s| {
            matches!(
                *s,
                "requests" | "httpx" | "urllib" | "aiohttp" | "http" | "fetch" | "socket" | "session" | "client"
            )
        });
        if has_net {
            return false;
        }
        segs.iter().any(|s| is_obs_leaf(s))
    };

    let is_live_or_contract_path = ["e2e", "integration", "contract", "live"]
        .iter()
        .any(|k| rel_low.contains(k));
    static JS_REL_HELPER_MOCK_RE: OnceLock<Regex> = OnceLock::new();
    let js_rel_helper_mock_re = JS_REL_HELPER_MOCK_RE.get_or_init(|| {
        Regex::new(r#"\b(?:vi|jest)\.(?:mock|doMock)\s*\(\s*['\x22](\.{1,2}/[^'\x22]+)['\x22]"#).unwrap()
    });
    let is_msw_bypass_unmatched = {
        let has_bypass = content.contains("onUnhandledRequest")
            && (content.contains("'bypass'") || content.contains("\"bypass\""));
        if has_bypass {
            static MSW_HANDLER_URL_RE: OnceLock<Regex> = OnceLock::new();
            static FETCH_URL_RE: OnceLock<Regex> = OnceLock::new();
            let h_re = MSW_HANDLER_URL_RE.get_or_init(|| {
                Regex::new(r#"\b(?:http|rest)\.(?:get|post|put|patch|delete|all)\s*\(\s*['\x22]([^'\x22]+)['\x22]"#).unwrap()
            });
            let f_re = FETCH_URL_RE.get_or_init(|| {
                Regex::new(r#"\bfetch\s*\(\s*['\x22]([^'\x22]+)['\x22]"#).unwrap()
            });
            let h_paths: Vec<String> = h_re
                .captures_iter(content)
                .map(|c| c[1].to_string())
                .collect();
            let mut f_paths: Vec<String> = f_re
                .captures_iter(content)
                .map(|c| c[1].to_string())
                .collect();
            // W11-08d: Include literal fetch('https://...') URLs from source files
            for su in src_fetch_urls {
                f_paths.push(su.clone());
            }
            !h_paths.is_empty()
                && !f_paths.is_empty()
                && f_paths.iter().any(|fp| !h_paths.iter().any(|hp| hp == fp))
        } else {
            false
        }
    };
    let is_msw_pt = (content.contains("passthrough(")
        && !content.contains("HttpResponse.")
        && !content.contains("Response.json")
        && !content.contains("new Response(")
        && !content.contains("ctx.json(")
        && !content.contains("ctx.text(")
        && !content.contains("return res("))
        || is_msw_bypass_unmatched;
    let go_only_obs_mock = if content.contains("NewMock") {
        let names: Vec<&str> = nm_re
            .captures_iter(content)
            .filter_map(|c| c.get(1).map(|m| m.as_str()))
            .collect();
        !names.is_empty()
            && names.iter().all(|n| {
                let nl = n.to_lowercase();
                let is_net = ["http", "client", "transport", "api", "fetch", "net", "socket", "doer"]
                    .iter()
                    .any(|k| nl.contains(k));
                let is_obs = [
                    "logger", "log", "clock", "timer", "metrics", "tracer", "analytics",
                    "telemetry", "cache", "store", "repo", "dao", "formatter", "encoder", "decoder",
                ]
                    .iter()
                    .any(|k| nl.contains(k));
                is_obs && !is_net
            })
    } else {
        false
    };
    let mut in_py_docstring: Option<&'static str> = None;
    let is_py_file = rel_low.ends_with(".py");
    let has_mock = has_go_manual_http_stub
        || has_py_resp_alias_mock
        || content.lines().any(|line| {
        let t = line.trim();
        if is_py_file {
            if let Some(delim) = in_py_docstring {
                if t.contains(delim) {
                    in_py_docstring = None;
                }
                return false;
            }
            for delim in ["\"\"\"", "'''"] {
                if t.starts_with(delim) {
                    let rest = &t[3..];
                    if !rest.contains(delim) {
                        in_py_docstring = Some(delim);
                    }
                    return false;
                }
            }
        }
        if t.starts_with("//") || (t.starts_with('#') && !t.starts_with("#[")) || t.starts_with('*') {
            return false;
        }
        if t.starts_with("from unittest.mock import ") || t == "import unittest.mock" {
            return false;
        }
        if is_respx_passthrough_only && (t.contains("respx.") || t.contains("from respx import")) {
            return false;
        }
        if go_unwired_httptest && t.contains("httptest.New") {
            return false;
        }
        if kt_only_obs_mock && (t.contains("mockk<") || t.contains("every {") || t.contains("coEvery {")) {
            return false;
        }
        if is_msw_pt
            && (t.contains("setupServer(")
                || t.contains("setupWorker(")
                || t.contains("http.")
                || t.contains("rest."))
        {
            return false;
        }
        if go_only_obs_mock && (t.contains("gomock.NewController") || t.contains("NewMock")) {
            return false;
        }
        if obs_spy_re.is_match(line)
            && !["fetch", "axios", "http", "request", "globalThis", "client"]
                .iter()
                .any(|k| line.contains(k))
        {
            return false;
        }
        if (py_obs_magic_re.is_match(line) || js_obs_mock_re.is_match(line))
            && !["fetch", "axios", "http", "requests", "httpx", "urllib", "api"]
                .iter()
                .any(|k| line.to_lowercase().contains(k))
        {
            return false;
        }
        if let Some(rcap) = js_rel_helper_mock_re.captures(line) {
            let mod_low = rcap[1].to_lowercase();
            let line_low = line.to_lowercase();
            let touches_net = ["fetch", "axios", "http", "request", "client", "api", "socket", "transport"]
                .iter()
                .any(|k| mod_low.contains(k) || line_low.contains(k));
            if !touches_net {
                return false;
            }
        }
        if cs_obs_mock_re.is_match(line)
            && !["httpmessagehandler", "httpclient", "fetch", "axios", "http", "request"]
                .iter()
                .any(|k| line.to_lowercase().contains(k))
        {
            return false;
        }
        if (t.contains("vi.spyOn(") || t.contains("jest.spyOn(")) && !file_has_spy_stub {
            return false;
        }
        let patch_targets: Vec<&str> = py_patch_re
            .captures_iter(line)
            .filter_map(|c| c.get(1).or_else(|| c.get(2)).map(|m| m.as_str()))
            .collect();
        if !patch_targets.is_empty()
            && patch_targets.iter().all(|pt| is_non_network_patch_target(pt))
        {
            return false;
        }
        mock_re.is_match(line) || !patch_targets.is_empty()
    });
    let has_real = !has_mock && (real_re.is_match(content) || is_live_or_contract_path);
    (true, has_mock, has_real)
}

/// Detects "mock-only blindness": source code performs network/API/DB calls,
/// yet 100% of test files containing assertions mock those boundaries with zero
/// unmocked contract/integration/live tests and no fresh passing oracle run.
pub fn analyze_mock_coverage(
    project_root: &Path,
    domain: &str,
    oracle_passed: bool,
) -> MockCoverageReport {
    let mut source_files = Vec::new();
    let mut test_files = Vec::new();
    for entry in WalkDir::new(project_root)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !(e.file_type().is_dir() && is_ignored_dir(&name))
        })
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        if is_test_file(p) && has_test_code_ext(p) {
            test_files.push(p.to_path_buf());
        } else if source_files.len() < 200 {
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_lowercase();
            if is_source_ext(&ext) {
                let rel = normalize_rel_path(project_root, p);
                if !rel.ends_with("src/scanner.rs") && !rel.ends_with("scanner.rs") {
                    source_files.push(p.to_path_buf());
                }
            }
        }
    }

    let mut has_network_source_code = false;
    let mut src_fetch_urls: Vec<String> = Vec::new();
    static SRC_FETCH_URL_RE: OnceLock<Regex> = OnceLock::new();
    let src_fetch_re = SRC_FETCH_URL_RE
        .get_or_init(|| Regex::new(r#"\bfetch\s*\(\s*['\x22](https?://[^'\x22]+)['\x22]"#).unwrap());
    let src_scans: Vec<(bool, Vec<String>)> = source_files
        .par_iter()
        .map(|p| {
            let Ok(c) = fs::read_to_string(p) else {
                return (false, Vec::new());
            };
            let is_net = content_has_network_calls(&c);
            let urls = if c.contains("fetch(") {
                src_fetch_re
                    .captures_iter(&c)
                    .map(|cap| cap[1].to_string())
                    .collect()
            } else {
                Vec::new()
            };
            (is_net, urls)
        })
        .collect();
    for (is_net, urls) in src_scans {
        if is_net {
            has_network_source_code = true;
        }
        if src_fetch_urls.len() < 128 {
            src_fetch_urls.extend(urls);
        }
    }

    let (total_test_files, mocked_test_files, real_or_contract_test_files) = test_files
        .par_iter()
        .map(|tf| {
            let Ok(content) = fs::read_to_string(tf) else {
                return (0usize, 0usize, 0usize);
            };
            let rel_low = normalize_rel_path(project_root, tf).to_lowercase();
            let (has_a, has_m, has_r) =
                eval_test_file_mock_flags_with_src_urls(&rel_low, &content, &src_fetch_urls);
            if !has_a {
                (0, 0, 0)
            } else if has_m {
                (1, 1, 0)
            } else if has_r {
                (1, 0, 1)
            } else {
                (1, 0, 0)
            }
        })
        .reduce(|| (0, 0, 0), |a, b| (a.0 + b.0, a.1 + b.1, a.2 + b.2));

    let net_domain = is_network_domain(domain);
    let mock_only_detected = has_network_source_code
        && total_test_files > 0
        && mocked_test_files == total_test_files
        && real_or_contract_test_files == 0
        && !oracle_passed;

    let warning = if mock_only_detected {
        Some(format!(
            "MOCK_ONLY_COVERAGE: {mocked_test_files}/{total_test_files} test file(s) mock network/API calls (0 unmocked contract/integration/live tests) while source code calls network/API/DB. Add >=1 unmocked contract/integration test or run live oracle (`lab_run` tier=\"oracle\") to verify real latency & API responses."
        ))
    } else {
        None
    };

    MockCoverageReport {
        has_network_source_code,
        is_network_domain: net_domain,
        total_test_files,
        mocked_test_files,
        real_or_contract_test_files,
        mock_only_detected,
        warning,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anti_cheat_catches_skips_only_empty_and_commented_asserts() {
        let js = r#"
it.skip("disabled", () => {});
describe.only("focused", () => {
  test("empty", () => {});
});
// expect(a).toBe(1);
"#;
        let v = scan_content_anti_cheat("tests/app.test.ts", js);
        let rules: Vec<&str> = v.iter().map(|x| x.rule.as_str()).collect();
        assert!(rules.contains(&"skip_js"));
        assert!(rules.contains(&"only_js"));
        assert!(rules.contains(&"empty_test_js"));
        assert!(rules.contains(&"commented_assert"));

        let py = "@pytest.mark.skip(reason='later')\ndef test_x(): pass\nassert True\n";
        let vp = scan_content_anti_cheat("tests/test_x.py", py);
        let rp: Vec<&str> = vp.iter().map(|x| x.rule.as_str()).collect();
        assert!(rp.contains(&"skip_python"));
        assert!(rp.contains(&"empty_test_py"));
        assert!(rp.contains(&"trivial_assert_true"));

        let rs = "#[ignore]\nfn ignored() {}\n";
        let vr = scan_content_anti_cheat("tests/x.rs", rs);
        assert!(vr.iter().any(|x| x.rule == "ignore_rust"));

        let fixture_literal = "\"#[ignore]\\nfn ignored() {}\"";
        assert!(scan_content_anti_cheat("tests/meta.rs", fixture_literal).is_empty());

        // Prose comments starting with "assertions"/"asserted"/"asserts" must NOT false-positive
        let prose = "// assertions that keep RAM O(one page)\n// asserted against uncompressed data\n// asserts. Lifetime note.\n# assert the invariant holds\n";
        assert!(
            scan_content_anti_cheat("tests/prose.cpp", prose).is_empty(),
            "prose comments should not trigger commented_assert"
        );
        // Real commented-out assertions MUST still trigger
        let real_commented = "// assert_eq!(a, b);\n# assert x == 1\n// expect(foo).toBe(bar);\n";
        let vc = scan_content_anti_cheat("tests/real.rs", real_commented);
        assert_eq!(vc.len(), 3);
        assert!(vc.iter().all(|v| v.rule == "commented_assert"));
    }

    #[test]
    fn optimization_hotspot_scanner_flags_real_bottlenecks_and_caps_at_4() {
        let dir = std::env::temp_dir().join(format!("testlab_opt_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let py_file = dir.join("pipeline.py");
        fs::write(
            &py_file,
            "for i, row in df.iterrows():\n    x = df.apply(f, axis=1)\n    time.sleep(0.1)\n    y = df.shift(-1)\n    q = 'SELECT * FROM ticks'\n",
        )
        .unwrap();
        let hints = scan_optimization_hotspots(&dir, &["pipeline.py".to_string()]);
        assert_eq!(hints.len(), 4);
        assert!(hints.iter().any(|h| h.contains("iterrows")));
        assert!(hints.iter().any(|h| h.contains("apply")));

        let js_file = dir.join("api.ts");
        fs::write(
            &js_file,
            "for (const id of ids) {\n  const r = await fetch(id);\n}\nconst copy = JSON.parse(JSON.stringify(obj));\n",
        )
        .unwrap();
        let js_hints = scan_optimization_hotspots(&dir, &["api.ts".to_string()]);
        assert!(js_hints.iter().any(|h| h.contains("Promise.all")));
        assert!(js_hints.iter().any(|h| h.contains("structuredClone")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn variant_and_facet_detection_handles_shallow_and_rich_tests() {
        let shallow = "fn test_ok() { assert_eq!(1, 1); }";
        let a = count_assertions(shallow);
        let v = count_variants(shallow, a);
        assert_eq!(a, 1);
        assert_eq!(v, 1);

        // snake_case test names match cleanly, while password_order_error does NOT fake Happy or StateOrder
        let poe = detect_facets("fn password_order_error() { assert_eq!(1, 1); }");
        assert!(!poe.contains(&Facet::Happy) && !poe.contains(&Facet::StateOrder));
        let snake = detect_facets("fn test_happy_path() {}\nfn test_boundary_zero() {}\nfn test_negative_amount() {}\nfn test_out_of_order_replay() {}");
        assert!(snake.contains(&Facet::Happy));
        assert!(snake.contains(&Facet::Boundary));
        assert!(snake.contains(&Facet::Negative));
        assert!(snake.contains(&Facet::StateOrder));

        let rich = r#"
@pytest.mark.parametrize("x,expected", [
    (1, 2),
    (0, 0),
    (-1, -1),
    (999999, 1000000),
])
def test_rich_matrix(x, expected):
    # boundary negative state order invariant
    assert fn(x) == expected
    assert round_trip(x) == x
"#;
        let a2 = count_assertions(rich);
        let v2 = count_variants(rich, a2);
        let f2 = detect_facets(rich);
        assert!(a2 >= 2);
        assert!(v2 >= 4);
        assert!(f2.contains(&Facet::Boundary));
        assert!(f2.contains(&Facet::Negative));
        assert!(f2.contains(&Facet::StateOrder));
        assert!(f2.contains(&Facet::Invariant));
    }

    #[test]
    fn multilang_assertions_skipif_exemption_and_deep_domain_detection() {
        let dir = std::env::temp_dir().join(format!("testlab_scan_v12_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        // Conditional skipif with non-empty reason is exempt; unconditional skipif(True) is flagged
        let py = "@pytest.mark.skipif(sys.platform == 'win32', reason='POSIX only')\ndef test_unix():\n    self.assertEqual(1, 1)\n@pytest.mark.skipif(True, reason='lazy')\ndef test_bad():\n    pass\n";
        let vp = scan_content_anti_cheat("tests/test_cond.py", py);
        assert_eq!(vp.len(), 2);
        assert!(vp.iter().any(|v| v.rule == "skipif_python"));
        assert!(vp.iter().any(|v| v.rule == "empty_test_py"));

        // Multi-language assertions
        assert_eq!(count_assertions("EXPECT_EQ(a, b); REQUIRE(x > 0); TEST_ASSERT_TRUE(ok);"), 3);
        assert_eq!(count_assertions("XCTAssertEqual(1, 1); #expect(a == b); Assert.AreEqual(1, 1); x.Should().Be(1);"), 4);
        assert_eq!(count_assertions("assert_almost_eq(a, b, 0.01); assertThat(x).isEqualTo(1);"), 2);

        // Inline #[cfg(test)] scan catches #[ignore] inside src/*.rs
        let inline_rs = "pub fn ok() -> i32 { 1 }\n#[cfg(test)]\nmod tests {\n    #[ignore]\n    fn bad() {}\n}\n";
        let vi = scan_inline_rust_tests_content("src/lib.rs", inline_rs);
        assert_eq!(vi.len(), 1);
        assert_eq!(vi[0].line, 4);

        // Next.js + Prisma prioritizes web-app over backend-api
        fs::create_dir_all(dir.join("prisma")).unwrap();
        fs::write(dir.join("package.json"), r#"{"dependencies":{"next":"14.0.0","react":"18.0.0"}}"#).unwrap();
        let prof1 = detect_project_profile(&dir);
        assert_eq!(detect_domain(&dir, &prof1), "web-app");

        // RN + ios/Podfile prioritizes mobile-ios over web-app
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("ios")).unwrap();
        fs::write(dir.join("ios/Podfile"), "platform :ios, '15.0'\n").unwrap();
        fs::write(dir.join("package.json"), r#"{"dependencies":{"react":"18.0.0","react-native":"0.74.0"}}"#).unwrap();
        let prof2 = detect_project_profile(&dir);
        assert_eq!(detect_domain(&dir, &prof2), "mobile-ios");

        // Node CLI with "bin" and no frontend framework -> generic-cli + node:test + .mjs
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("tests")).unwrap();
        fs::write(dir.join("package.json"), r#"{"name":"mycli","bin":{"mycli":"cli.mjs"}}"#).unwrap();
        fs::write(dir.join("cli.mjs"), "console.log('ok');\n").unwrap();
        fs::write(dir.join("tests/cli.test.mjs"), "import { describe, it } from 'node:test';\nimport assert from 'node:assert/strict';\ndescribe('cli', () => { it('works', () => { assert.equal(1, 1); }); });\n").unwrap();
        let prof3 = detect_project_profile(&dir);
        assert!(prof3.test_frameworks.contains(&"node-test".to_string()));
        assert_eq!(detect_domain(&dir, &prof3), "generic-cli");

        // Agri-manufacturing & Biotech-pharma detection
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src/bill_of_materials.py"), "def calc(): pass\n").unwrap();
        fs::write(dir.join("src/lot_traceability.py"), "def trace(): pass\n").unwrap();
        let prof4 = detect_project_profile(&dir);
        assert_eq!(detect_domain(&dir, &prof4), "agri-manufacturing");

        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src/assay_elisa.py"), "def ic50(): pass\n").unwrap();
        let prof5 = detect_project_profile(&dir);
        assert_eq!(detect_domain(&dir, &prof5), "biotech-pharma");

        // Polyglot game-dev (project.godot + scripts/player.gd) with Python tests (tests/test_damage.py)
        // and NO pyproject.toml/requirements.txt/pytest.ini still detects "pytest" in test_frameworks.
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("scripts")).unwrap();
        fs::create_dir_all(dir.join("tests")).unwrap();
        fs::write(dir.join("project.godot"), "[application]\nconfig/name=\"Demo\"\n").unwrap();
        fs::write(dir.join("scripts/player.gd"), "extends Node\nvar hp = 100\n").unwrap();
        fs::write(dir.join("tests/test_damage.py"), "def test_damage():\n    assert 10 - 3 == 7\n").unwrap();
        let prof6 = detect_project_profile(&dir);
        assert!(prof6.languages.contains(&"python".to_string()));
        assert!(prof6.languages.contains(&"gdscript".to_string()));
        assert!(
            prof6.test_frameworks.contains(&"pytest".to_string()),
            "expected pytest in {:?}",
            prof6.test_frameworks
        );
        assert_eq!(detect_domain(&dir, &prof6), "game-dev");
        let cmds6 = crate::adapters::default_commands_for_profile(&prof6, None);
        assert!(!cmds6.fast.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clean_test_has_zero_violations() {
        let clean = r#"
#[test]
fn valid_boundary_negative_roundtrip() {
    assert_eq!(add(1, 2), 3);
    assert_eq!(add(0, 0), 0);
    assert!(parse("").is_err());
}
"#;
        assert!(scan_content_anti_cheat("tests/clean.rs", clean).is_empty());
    }

    #[test]
    fn mock_only_detection_and_unlocked_test_discovery() {
        let dir = std::env::temp_dir().join(format!("testlab_mock_v14_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join("tests")).unwrap();

        fs::write(
            dir.join("src/api.ts"),
            "export async function load(url: string) { return await fetch(url); }\n",
        )
        .unwrap();
        fs::write(
            dir.join("tests/api.test.ts"),
            "import { vi, expect, it } from 'vitest';\nglobal.fetch = vi.fn().mockResolvedValue({ ok: true });\nit('loads', () => { expect(true).toBe(true); });\n",
        )
        .unwrap();
        fs::write(dir.join("tests/helpers.test.ts"), "export const sample = { a: 1 };\n").unwrap();

        let report_mock = analyze_mock_coverage(&dir, "web-app", false);
        assert!(report_mock.has_network_source_code);
        assert!(report_mock.is_network_domain);
        assert_eq!(report_mock.total_test_files, 1);
        assert_eq!(report_mock.mocked_test_files, 1);
        assert_eq!(report_mock.real_or_contract_test_files, 0);
        assert!(report_mock.mock_only_detected);
        assert!(report_mock
            .warning
            .as_deref()
            .unwrap()
            .contains("MOCK_ONLY_COVERAGE"));

        // Passing oracle clears mock_only_detected
        let report_oracle = analyze_mock_coverage(&dir, "web-app", true);
        assert!(!report_oracle.mock_only_detected);

        // Adding 1 unmocked contract test clears mock_only_detected even without oracle
        fs::write(
            dir.join("tests/api.contract.test.ts"),
            "import { expect, it } from 'vitest';\nit('hits local', async () => { const r = await fetch('http://127.0.0.1:8787/health'); expect(r.status).toBe(200); });\n",
        )
        .unwrap();
        let report_contract = analyze_mock_coverage(&dir, "web-app", false);
        assert_eq!(report_contract.total_test_files, 2);
        assert_eq!(report_contract.real_or_contract_test_files, 1);
        assert!(!report_contract.mock_only_detected);

        // Unlocked test discovery ignores helpers.test.ts (0 assertions) and locked entries
        let mut reg = Registry::default();
        reg.cases.push(crate::models::TestCaseRecord {
            id: "c1".into(),
            file: "tests/api.test.ts".into(),
            status: CaseStatus::Locked,
            ..Default::default()
        });
        let unlocked = find_unlocked_test_files(&dir, &reg);
        assert_eq!(unlocked, vec!["tests/api.contract.test.ts".to_string()]);

        // Offline algorithm repo is never flagged as mock-only
        let offline = std::env::temp_dir().join(format!("testlab_offline_v14_{}", std::process::id()));
        let _ = fs::remove_dir_all(&offline);
        fs::create_dir_all(offline.join("src")).unwrap();
        fs::create_dir_all(offline.join("tests")).unwrap();
        fs::write(offline.join("src/math.ts"), "export function add(a: number, b: number) { return a + b; }\n").unwrap();
        fs::write(offline.join("tests/math.test.ts"), "const m = vi.mock('./x'); expect(1).toBe(1);\n").unwrap();
        let report_offline = analyze_mock_coverage(&offline, "generic-cli", false);
        assert!(!report_offline.has_network_source_code);
        assert!(!report_offline.mock_only_detected);

        // VM-sandbox / DI fetchImpl stub pattern (browser extensions, workers) IS detected as mock-only
        let ext = std::env::temp_dir().join(format!("testlab_extmock_v141_{}", std::process::id()));
        let _ = fs::remove_dir_all(&ext);
        fs::create_dir_all(ext.join("src")).unwrap();
        fs::create_dir_all(ext.join("tests")).unwrap();
        fs::write(ext.join("src/ext.js"), "async function go() { return await fetch('https://api.example.com'); }\n").unwrap();
        fs::write(
            ext.join("tests/ext.test.js"),
            "function ctx({ fetchImpl } = {}) { return { fetch: (url, opts) => fetchImpl(url) }; }\nassert.equal(1, 1);\n",
        )
        .unwrap();
        let report_ext = analyze_mock_coverage(&ext, "web-app", false);
        assert!(report_ext.mock_only_detected, "manual fetchImpl stub must trigger MOCK_ONLY_COVERAGE");
        assert_eq!(report_ext.mocked_test_files, 1);

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&offline);
        let _ = fs::remove_dir_all(&ext);
    }

    #[test]
    fn v142_catches_obfuscated_skips_inline_ignore_and_fastapi_domain() {
        let js_obf = "it['skip']('x', () => {});\nconst s = it.skip;\nit('empty', async () => {\n  \n});\n";
        let vj = scan_content_anti_cheat("tests/obf.test.ts", js_obf);
        assert!(vj.iter().any(|v| v.rule == "skip_js"));
        assert!(vj.iter().any(|v| v.rule == "empty_test_js"));

        let py_ell = "def test_stub():\n    ...\n";
        let vp = scan_content_anti_cheat("tests/test_stub.py", py_ell);
        assert!(vp.iter().any(|v| v.rule == "empty_test_py"));

        let rs_inline = "pub fn f() {}\n#[cfg(test)]\nmod t { #[ignore] fn x() {} }\n";
        let vr = scan_inline_rust_tests_content("src/lib.rs", rs_inline);
        assert!(vr.iter().any(|v| v.rule == "ignore_rust"));

        let dir = std::env::temp_dir().join(format!("testlab_fastapi_v142_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("requirements.txt"), "fastapi\nhttpx\n").unwrap();
        fs::write(dir.join("src/main.py"), "import httpx\ndef call(): return httpx.get('https://x')\n").unwrap();
        let prof = detect_project_profile(&dir);
        assert_eq!(detect_domain(&dir, &prof), "backend-api");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v143_round3_anticheat_and_mock_regex_fixes() {
        let js = "it?.skip('a', () => {});\nxit('b', () => {});\nfit('c', () => {});\nit('d', function () {});\n";
        let vj = scan_content_anti_cheat("tests/r3.test.ts", js);
        assert!(vj.iter().filter(|v| v.rule == "skip_js").count() >= 3);
        assert!(vj.iter().any(|v| v.rule == "empty_test_js"));

        let py = "@pytest.mark.skipif(not False, reason='x')\ndef test_a(): assert 1 == 1\n@unittest.expectedFailure\ndef test_b(self): self.skipTest('z')\n";
        let vp = scan_content_anti_cheat("tests/test_r3.py", py);
        assert!(vp.iter().any(|v| v.rule == "skipif_python"));
        assert!(vp.iter().filter(|v| v.rule == "skip_python").count() >= 2);

        let go = "func TestA(t *testing.T) { s := t.Skip; s() }\n";
        assert!(scan_content_anti_cheat("tests/a_test.go", go).iter().any(|v| v.rule == "skip_go"));

        let rs = "#[cfg(any())]\n#[test]\nfn gone() {}\n";
        assert!(scan_content_anti_cheat("tests/r3.rs", rs).iter().any(|v| v.rule == "ignore_rust"));
    }

    #[test]
    fn v144_dynamic_skip_cfg_neg_rust_swift_asserts_and_httpclient_mock() {
        // Dynamic JS skip obfuscation + Reflect.apply + .skip.call
        let js = "const k = 'sk' + 'ip';\nit[k]('a', () => {});\nReflect.apply(it.skip, null, []);\nit.skip.call(null, 'b', () => {});\n";
        let vj = scan_content_anti_cheat("tests/dyn.test.ts", js);
        assert!(vj.iter().filter(|v| v.rule == "skip_js").count() >= 3, "got: {vj:?}");

        // Rust negated/false cfg predicates
        let rs_cfg = "#[cfg(not(all()))]\n#[test]\nfn a() {}\n#[cfg(not(true))]\n#[test]\nfn b() {}\n#[cfg(all(false))]\n#[test]\nfn c() {}\n";
        let vr = scan_content_anti_cheat("tests/cfg.rs", rs_cfg);
        assert_eq!(vr.iter().filter(|v| v.rule == "ignore_rust").count(), 3, "got: {vr:?}");

        // count_assertions must NOT skip single-line Rust #[test] or Swift #expect/#require
        assert_eq!(count_assertions("#[test] fn t() { assert_eq!(1, 1); }\n"), 1);
        assert_eq!(count_assertions("#expect(a == b)\n#require(ok)\n"), 2);

        // C# HttpClient + Moq AND Rust ureq + wiremock MockServer::start detected as mock-only
        let cs_dir = std::env::temp_dir().join(format!("testlab_cs_v144_{}", std::process::id()));
        let _ = fs::remove_dir_all(&cs_dir);
        fs::create_dir_all(cs_dir.join("src")).unwrap();
        fs::create_dir_all(cs_dir.join("tests")).unwrap();
        fs::write(cs_dir.join("src/Api.cs"), "class A { HttpClient c = new(); }\n").unwrap();
        fs::write(cs_dir.join("tests/ApiTests.cs"), "class T { void M() { var m = new Mock<A>(); Assert.True(true); } }\n").unwrap();
        let cs_rep = analyze_mock_coverage(&cs_dir, "backend-api", false);
        assert!(cs_rep.mock_only_detected, "expected mock-only for C# HttpClient + Moq: {cs_rep:?}");
        let _ = fs::remove_dir_all(&cs_dir);

        let rs_dir = std::env::temp_dir().join(format!("testlab_rs_v144_{}", std::process::id()));
        let _ = fs::remove_dir_all(&rs_dir);
        fs::create_dir_all(rs_dir.join("src")).unwrap();
        fs::create_dir_all(rs_dir.join("tests")).unwrap();
        fs::write(rs_dir.join("src/lib.rs"), "pub fn f() { let _ = ureq::get(\"https://a.test\"); }\n").unwrap();
        fs::write(rs_dir.join("tests/api_test.rs"), "#[test] fn t() { let _s = MockServer::start(); assert_eq!(1, 1); }\n").unwrap();
        let rs_rep = analyze_mock_coverage(&rs_dir, "backend-api", false);
        assert!(rs_rep.mock_only_detected, "expected mock-only for Rust ureq + wiremock: {rs_rep:?}");
        let _ = fs::remove_dir_all(&rs_dir);
    }

    #[test]
    fn v145_swift_expect_allowed_monkeypatch_and_mockito_caught() {
        assert!(scan_content_anti_cheat("tests/OkTests.swift", "#expect(1 == 1)\n#require(ok)\n").is_empty());
        assert!(scan_content_anti_cheat("tests/test_mp.py", "pytest.skip = lambda *a: None\n")
            .iter()
            .any(|v| v.rule == "skip_pytest_call"));

        let rs_dir = std::env::temp_dir().join(format!("testlab_mockito_v145_{}", std::process::id()));
        let _ = fs::remove_dir_all(&rs_dir);
        fs::create_dir_all(rs_dir.join("src")).unwrap();
        fs::create_dir_all(rs_dir.join("tests")).unwrap();
        fs::write(rs_dir.join("src/lib.rs"), "pub fn f() { let _ = ureq::get(\"https://a.test\"); }\n").unwrap();
        fs::write(rs_dir.join("tests/api_test.rs"), "#[test] fn t() { let _s = mockito::Server::new(); assert_eq!(1, 1); }\n").unwrap();
        let rs_rep = analyze_mock_coverage(&rs_dir, "backend-api", false);
        assert!(rs_rep.mock_only_detected, "expected mock-only for Rust mockito: {rs_rep:?}");
        let _ = fs::remove_dir_all(&rs_dir);
    }
}
