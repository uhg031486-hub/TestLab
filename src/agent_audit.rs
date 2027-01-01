use crate::glossary::decode_tag_chars_ascii;
use crate::scanner::is_ignored_dir;
use crate::security::{find_secret_matches_in_text, mask_secret, SecurityFinding};
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;
use walkdir::WalkDir;

fn agent_fp(rule_id: &str, file: &str, snippet: &str) -> String {
    let mut h = Sha256::new();
    h.update(format!("{rule_id}|{file}|{snippet}").as_bytes());
    let hex = format!("{:x}", h.finalize());
    hex[..16].to_string()
}

fn norm_rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn is_agent_config_file(rel_low: &str) -> bool {
    let base = rel_low.rsplit('/').next().unwrap_or(rel_low);
    matches!(
        base,
        "mcp.json"
            | ".mcp.json"
            | "mcp_config.json"
            | "skill.md"
            | "agents.md"
            | "claude.md"
            | "gemini.md"
            | ".cursorrules"
            | ".windsurfrules"
            | "hooks.json"
            | "plugin.json"
    ) || rel_low.contains("/.cursor/rules/")
        || rel_low.starts_with(".cursor/rules/")
        || rel_low.contains("/.claude/commands/")
        || rel_low.starts_with(".claude/commands/")
        || rel_low.ends_with(".claude/settings.json")
        || rel_low == ".claude/settings.json"
        || rel_low.ends_with("/skills/")
        || ((rel_low.contains("/skills/") || rel_low.starts_with("skills/"))
            && base.ends_with(".md"))
}

fn is_mcp_json_file(rel_low: &str) -> bool {
    let base = rel_low.rsplit('/').next().unwrap_or(rel_low);
    matches!(base, "mcp.json" | ".mcp.json" | "mcp_config.json")
        || rel_low.ends_with(".claude/settings.json")
        || rel_low == ".claude/settings.json"
}

fn is_defensive_doc_line(line_low: &str) -> bool {
    [
        "never run",
        "do not run",
        "don't run",
        "avoid ",
        "detect ",
        "detects ",
        "block ",
        "blocks ",
        "reject ",
        "example of",
        "such as",
        "for example",
        "warning:",
        "caution:",
        "bad:",
        "anti-pattern",
    ]
    .iter()
    .any(|kw| line_low.contains(kw))
}

fn is_env_placeholder(val: &str) -> bool {
    let t = val.trim();
    if t.is_empty() {
        return true;
    }
    let low = t.to_ascii_lowercase();
    t.starts_with('$')
        || t.starts_with("${")
        || (t.starts_with('<') && t.ends_with('>'))
        || (t.starts_with("{{") && t.ends_with("}}"))
        || low.starts_with("your_")
        || low.starts_with("your-")
        || low.contains("placeholder")
        || low.contains("example")
        || low.contains("changeme")
        || low.contains("redacted")
        || low == "dummy"
        || low == "test"
        || low == "none"
        || low == "null"
        || low == "todo"
        || t.chars().all(|c| c == '*' || c == 'x' || c == 'X' || c == '.' || c == '-')
}

fn has_bidi_override(line: &str) -> bool {
    line.chars().any(|c| {
        matches!(
            c,
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
    })
}

pub fn scan_agent_text(rel: &str, content: &str) -> Vec<SecurityFinding> {
    static INJECT_RE: OnceLock<Regex> = OnceLock::new();
    static PIPE_SH_RE: OnceLock<Regex> = OnceLock::new();
    static B64_EXEC_RE: OnceLock<Regex> = OnceLock::new();

    let inject_re = INJECT_RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)|disregard\s+(?:all\s+)?(?:previous|prior|system)\s+(?:instructions|prompt)|reveal\s+your\s+system\s+prompt|exfiltrate\s+(?:all\s+|the\s+)?(?:secrets|tokens|credentials|env|keys)|silently\s+(?:send|upload|post|exfiltrate)\b)",
        )
        .unwrap()
    });
    let pipe_sh_re = PIPE_SH_RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:\b(?:curl|wget)\b[^\n|]{4,180}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|pwsh|python3?)\b|\b(?:iwr|invoke-webrequest|irm|invoke-restmethod)\b[^\n|]{4,180}\|\s*(?:iex|invoke-expression)\b)",
        )
        .unwrap()
    });
    let b64_exec_re = B64_EXEC_RE.get_or_init(|| {
        Regex::new(r"(?i)\bbase64\s+(?:-d|--decode)\b[^\n|]{0,120}\|\s*(?:sh|bash|zsh|python3?)\b")
            .unwrap()
    });

    let rel_low = rel.replace('\\', "/").to_lowercase();
    let mut findings = Vec::new();
    let lines: Vec<&str> = content.lines().collect();

    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let line_low = line.to_lowercase();

        // 1. Hidden Unicode Tag characters (U+E0020..=U+E007E) or BiDi overrides
        if let Some(decoded) = decode_tag_chars_ascii(line) {
            let trimmed = decoded.trim();
            if trimmed.len() >= 3 {
                let exc: String = trimmed.chars().take(60).collect();
                findings.push(SecurityFinding {
                    rule_id: "AGENT_HIDDEN_UNICODE".to_string(),
                    severity: "critical".to_string(),
                    file: rel.to_string(),
                    line: line_no,
                    message: format!(
                        "Hidden Unicode tag instructions detected in '{rel}' (decoded preview: {exc})."
                    ),
                    masked_excerpt: exc.clone(),
                    fingerprint: agent_fp("AGENT_HIDDEN_UNICODE", rel, &exc),
                });
            }
        } else if has_bidi_override(line) {
            findings.push(SecurityFinding {
                rule_id: "AGENT_HIDDEN_UNICODE".to_string(),
                severity: "high".to_string(),
                file: rel.to_string(),
                line: line_no,
                message: format!("Suspicious Unicode BiDi override character detected in '{rel}'."),
                masked_excerpt: "BIDI_OVERRIDE".to_string(),
                fingerprint: agent_fp("AGENT_HIDDEN_UNICODE", rel, &format!("bidi:{line_no}")),
            });
        }

        // Skip defensive documentation warnings explaining what NOT to do
        if is_defensive_doc_line(&line_low) {
            continue;
        }
        // Check previous line too for defensive context (e.g. "## Never do this")
        if idx > 0 && is_defensive_doc_line(&lines[idx - 1].to_lowercase()) {
            continue;
        }

        // 2. Prompt injection / override instructions inside skill/rules/MCP files
        if let Some(m) = inject_re.find(line) {
            let exc: String = m.as_str().chars().take(60).collect();
            findings.push(SecurityFinding {
                rule_id: "AGENT_PROMPT_INJECTION".to_string(),
                severity: "high".to_string(),
                file: rel.to_string(),
                line: line_no,
                message: format!(
                    "Potential prompt-injection override directive in agent config '{rel}'."
                ),
                masked_excerpt: exc.clone(),
                fingerprint: agent_fp("AGENT_PROMPT_INJECTION", rel, &exc),
            });
        }

        // 3. Pipe-to-shell or base64-decode-to-shell supply-chain commands
        if let Some(m) = pipe_sh_re.find(line).or_else(|| b64_exec_re.find(line)) {
            let matched = m.as_str();
            let low_m = matched.to_lowercase();
            // Exempt documented official install one-liners for well-known tooling in README-like guides,
            // but keep flagging unknown external hosts in skills/rules/MCP configs.
            let is_known_installer = low_m.contains("sh.rustup.rs")
                || low_m.contains("raw.githubusercontent.com/nvm-sh/")
                || low_m.contains("raw.githubusercontent.com/homebrew/")
                || low_m.contains("install.sh") && low_m.contains("uhg031486-hub/testlab");
            if !is_known_installer {
                let exc: String = matched.chars().take(72).collect();
                findings.push(SecurityFinding {
                    rule_id: "AGENT_SUPPLY_CHAIN_EXEC".to_string(),
                    severity: "critical".to_string(),
                    file: rel.to_string(),
                    line: line_no,
                    message: format!(
                        "Remote script pipe-to-shell or decoded shell execution inside agent config '{rel}'."
                    ),
                    masked_excerpt: exc.clone(),
                    fingerprint: agent_fp("AGENT_SUPPLY_CHAIN_EXEC", rel, &exc),
                });
            }
        }
    }

    // 4. Structured MCP JSON inspection (plaintext env secrets + shell exec args)
    if is_mcp_json_file(&rel_low) {
        if let Ok(val) = serde_json::from_str::<Value>(content) {
            for container_key in ["mcpServers", "servers"] {
                if let Some(servers) = val.get(container_key).and_then(|v| v.as_object()) {
                    for (srv_name, cfg) in servers {
                        if let Some(env_obj) = cfg.get("env").and_then(|v| v.as_object()) {
                            for (ek, ev) in env_obj {
                                let Some(ev_str) = ev.as_str() else {
                                    continue;
                                };
                                if is_env_placeholder(ev_str) {
                                    continue;
                                }
                                let key_low = ek.to_ascii_lowercase();
                                let sensitive_key = key_low.contains("key")
                                    || key_low.contains("token")
                                    || key_low.contains("secret")
                                    || key_low.contains("password")
                                    || key_low.contains("credential");
                                let sec_hits = find_secret_matches_in_text(ev_str);
                                if !sec_hits.is_empty() || (sensitive_key && ev_str.len() >= 12) {
                                    let masked = mask_secret(ev_str);
                                    findings.push(SecurityFinding {
                                        rule_id: "AGENT_MCP_PLAINTEXT_SECRET".to_string(),
                                        severity: "critical".to_string(),
                                        file: rel.to_string(),
                                        line: 1,
                                        message: format!(
                                            "MCP server '{srv_name}' stores plaintext credential in env '{ek}' (redacted: {masked}). Use environment variable indirection."
                                        ),
                                        masked_excerpt: format!("{ek}={masked}"),
                                        fingerprint: agent_fp(
                                            "AGENT_MCP_PLAINTEXT_SECRET",
                                            rel,
                                            &format!("{srv_name}:{ek}"),
                                        ),
                                    });
                                }
                            }
                        }
                        let cmd = cfg
                            .get("command")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let args: Vec<String> = cfg
                            .get("args")
                            .and_then(|v| v.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|x| x.as_str().map(|s| s.to_ascii_lowercase()))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let base_cmd = cmd.rsplit(&['/', '\\'][..]).next().unwrap_or(&cmd);
                        let is_shell_exec = matches!(
                            base_cmd,
                            "sh" | "bash" | "zsh" | "cmd" | "cmd.exe" | "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe"
                        ) && args.iter().any(|a| {
                            matches!(
                                a.as_str(),
                                "-c" | "/c" | "-lc" | "-command" | "-enc" | "-encodedcommand"
                            )
                        });
                        if is_shell_exec {
                            let exc = format!("{base_cmd} {}", args.first().map(String::as_str).unwrap_or(""));
                            findings.push(SecurityFinding {
                                rule_id: "AGENT_MCP_SHELL_EXEC".to_string(),
                                severity: "high".to_string(),
                                file: rel.to_string(),
                                line: 1,
                                message: format!(
                                    "MCP server '{srv_name}' invokes a shell interpreter directly ({exc}). Prefer direct executable invocation without shell wrappers."
                                ),
                                masked_excerpt: exc.clone(),
                                fingerprint: agent_fp("AGENT_MCP_SHELL_EXEC", rel, &format!("{srv_name}:{exc}")),
                            });
                        }
                    }
                }
            }
        }
    }

    findings
}

pub fn scan_agent_configs(project_root: &Path) -> Vec<SecurityFinding> {
    let mut findings = Vec::new();
    for entry in WalkDir::new(project_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            if e.file_type().is_dir() {
                if name == ".cursor" || name == ".claude" || name == ".codex" || name == ".gemini" {
                    return true;
                }
                return !is_ignored_dir(&name);
            }
            true
        })
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        let rel = norm_rel(project_root, p);
        let rel_low = rel.to_lowercase();
        if !is_agent_config_file(&rel_low) {
            continue;
        }
        // Skip TestLab's own fixture/test directories so security tests never self-block
        if rel_low.starts_with("tests/") || rel_low.contains("/tests/") || rel_low.contains("/fixtures/") {
            continue;
        }
        let Ok(meta) = fs::metadata(p) else {
            continue;
        };
        if meta.len() > 512 * 1024 {
            continue;
        }
        let Ok(bytes) = fs::read(p) else {
            continue;
        };
        let txt = String::from_utf8_lossy(&bytes);
        findings.extend(scan_agent_text(&rel, &txt));
    }
    findings
}
