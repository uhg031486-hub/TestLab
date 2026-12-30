use crate::runner::{resolve_python_pytest_cmd, split_command_args};
use crate::scanner::{is_ignored_dir, is_source_ext, is_test_file};
use crate::storage::{
    append_audit, is_path_inside_root, load_manifest, normalize_rel_path, sha256_bytes,
};
use crate::stress::SplitMix64;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutantCandidate {
    pub id: String,
    pub file: String,
    pub line: usize,
    pub operator: String,
    pub original: String,
    pub mutated: String,
    #[serde(skip)]
    pub byte_start: usize,
    #[serde(skip)]
    pub byte_end: usize,
    #[serde(skip)]
    pub replacement: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutationOptions {
    pub target_files: Vec<String>,
    pub module_scope: Option<String>,
    pub command: Option<String>,
    pub max_mutants: usize,
    pub timeout_ms: u64,
    pub min_score: f64,
    pub seed: u64,
    pub dry_run: bool,
}

impl Default for MutationOptions {
    fn default() -> Self {
        Self {
            target_files: Vec::new(),
            module_scope: None,
            command: None,
            max_mutants: 20,
            timeout_ms: 15_000,
            min_score: 0.0,
            seed: 0x517cc1b727220a95,
            dry_run: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutationSummary {
    pub status: String, // PASS | WEAK_TESTS | DRY_RUN
    pub command_used: String,
    pub total_candidates: usize,
    pub mutants_run: usize,
    pub killed: usize,
    pub survived: usize,
    pub timed_out: usize,
    pub mutation_score_pct: f64,
    pub duration_ms: u64,
    pub restored_clean: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub survivors: Vec<MutantCandidate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preview: Vec<MutantCandidate>,
}

/// RAII guard guaranteeing original file contents are restored even on error or panic.
struct RestoreFileGuard {
    path: PathBuf,
    original: Vec<u8>,
    original_sha: String,
    armed: bool,
}

impl RestoreFileGuard {
    fn new(path: PathBuf, original: Vec<u8>) -> Self {
        let original_sha = sha256_bytes(&original);
        Self {
            path,
            original,
            original_sha,
            armed: true,
        }
    }

    fn restore_and_verify(&mut self) -> bool {
        if !self.armed {
            return true;
        }
        let ok_write = fs::write(&self.path, &self.original).is_ok();
        let ok_sha = fs::read(&self.path)
            .map(|b| sha256_bytes(&b) == self.original_sha)
            .unwrap_or(false);
        if ok_write && ok_sha {
            self.armed = false;
            true
        } else {
            false
        }
    }
}

impl Drop for RestoreFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::write(&self.path, &self.original);
            self.armed = false;
        }
    }
}

fn is_inside_quotes(line: &str, target_idx: usize) -> bool {
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if idx >= target_idx {
            break;
        }
        match in_quote {
            Some(q) => {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == q {
                    in_quote = None;
                }
            }
            None => {
                if ch == '"' || ch == '\'' {
                    in_quote = Some(ch);
                }
            }
        }
    }
    in_quote.is_some()
}

fn is_boilerplate_or_comment(trimmed: &str) -> bool {
    trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with("--")
        || trimmed.starts_with("use ")
        || trimmed.starts_with("import ")
        || trimmed.starts_with("from ")
        || trimmed.starts_with("package ")
        || trimmed.starts_with("namespace ")
        || trimmed.starts_with("using ")
        || trimmed.starts_with("export type ")
        || trimmed.starts_with("type ")
        || trimmed.starts_with("interface ")
        || trimmed.starts_with("const ") && trimmed.contains("require(")
        || trimmed.contains("Regex::new(")
}

fn find_word_boundary_match(line: &str, needle: &str, start_from: usize) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut offset = start_from;
    while let Some(rel) = line[offset..].find(needle) {
        let idx = offset + rel;
        let end = idx + needle.len();
        let left_ok = idx == 0
            || !matches!(
                bytes[idx - 1],
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_'
            );
        let right_ok = end >= bytes.len()
            || !matches!(
                bytes[end],
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_'
            );
        if left_ok && right_ok && !is_inside_quotes(line, idx) {
            return Some(idx);
        }
        offset = idx + 1;
    }
    None
}

fn line_comment_cutoff(line: &str) -> usize {
    if let Some(i) = line.find("//") {
        if !is_inside_quotes(line, i) {
            return i;
        }
    }
    if let Some(i) = line.find('#') {
        if !is_inside_quotes(line, i) && !line.trim_start().starts_with("#[") {
            return i;
        }
    }
    line.len()
}

pub fn discover_mutants_in_content(rel_file: &str, content: &str) -> Vec<MutantCandidate> {
    let mut out = Vec::new();
    if rel_file.ends_with("src/scanner.rs") || rel_file.ends_with("src/mutate.rs") {
        return out;
    }
    let is_rs = rel_file.ends_with(".rs");
    let mut line_offset = 0usize;
    let mut id_seq = 1usize;

    let sym_rules: &[(&str, &str, &str)] = &[
        ("rel_op", ">=", ">"),
        ("rel_op", "<=", "<"),
        ("rel_op", "==", "!="),
        ("rel_op", "!=", "=="),
        ("bool_op", "&&", "||"),
        ("bool_op", "||", "&&"),
        ("arith_op", " + ", " - "),
        ("arith_op", " - ", " + "),
        ("arith_op", " * ", " / "),
        ("arith_op", " / ", " * "),
    ];
    let word_rules: &[(&str, &str, &str)] = &[
        ("bool_lit", "true", "false"),
        ("bool_lit", "false", "true"),
        ("bool_lit", "True", "False"),
        ("bool_lit", "False", "True"),
    ];

    for (line_idx, raw_line) in content.split_inclusive('\n').enumerate() {
        let line = raw_line.trim_end_matches(&['\r', '\n'][..]);
        let trimmed = line.trim();
        if is_rs && trimmed.contains("#[cfg(test)]") {
            break;
        }
        if !is_boilerplate_or_comment(trimmed) {
            let code_end = line_comment_cutoff(line);
            let code = &line[..code_end];
            // Avoid mutating JS/TS strict equality `===`/`!==`, arrows `=>`/`->`, or shift ops.
            let mut found_on_line = false;

            for &(op, from, to) in sym_rules {
                if let Some(pos) = code.find(from) {
                    if is_inside_quotes(code, pos) {
                        continue;
                    }
                    let after = pos + from.len();
                    let before_ch = if pos > 0 { code.as_bytes()[pos - 1] } else { b' ' };
                    let after_ch = if after < code.len() { code.as_bytes()[after] } else { b' ' };
                    if (from == "==" || from == "!=") && (before_ch == b'=' || after_ch == b'=' || before_ch == b'!') {
                        continue;
                    }
                    if from == ">=" && after_ch == b'>' {
                        continue;
                    }
                    if from == "<=" && before_ch == b'<' {
                        continue;
                    }
                    if from == " + " && (code.contains('"') || code.contains('\'')) {
                        // Skip likely string concatenation to keep mutants high-signal.
                        continue;
                    }
                    let mut mutated_line = String::with_capacity(code.len() + 4);
                    mutated_line.push_str(&line[..pos]);
                    mutated_line.push_str(to);
                    mutated_line.push_str(&line[after..]);
                    out.push(MutantCandidate {
                        id: format!("m_{id_seq}"),
                        file: rel_file.to_string(),
                        line: line_idx + 1,
                        operator: op.to_string(),
                        original: trimmed.chars().take(100).collect(),
                        mutated: mutated_line.trim().chars().take(100).collect(),
                        byte_start: line_offset + pos,
                        byte_end: line_offset + after,
                        replacement: to.to_string(),
                    });
                    id_seq += 1;
                    found_on_line = true;
                    break;
                }
            }

            if !found_on_line {
                // Single `<` or `>` relational operators (excluding generics, shifts, arrows)
                for (from, to) in [(" > ", " >= "), (" < ", " <= ")] {
                    if let Some(pos) = code.find(from) {
                        if !is_inside_quotes(code, pos) {
                            let after = pos + from.len();
                            let mut mutated_line = String::with_capacity(code.len() + 4);
                            mutated_line.push_str(&line[..pos]);
                            mutated_line.push_str(to);
                            mutated_line.push_str(&line[after..]);
                            out.push(MutantCandidate {
                                id: format!("m_{id_seq}"),
                                file: rel_file.to_string(),
                                line: line_idx + 1,
                                operator: "rel_op".to_string(),
                                original: trimmed.chars().take(100).collect(),
                                mutated: mutated_line.trim().chars().take(100).collect(),
                                byte_start: line_offset + pos,
                                byte_end: line_offset + after,
                                replacement: to.to_string(),
                            });
                            id_seq += 1;
                            found_on_line = true;
                            break;
                        }
                    }
                }
            }

            if !found_on_line {
                for &(op, from, to) in word_rules {
                    if let Some(pos) = find_word_boundary_match(code, from, 0) {
                        let after = pos + from.len();
                        let mut mutated_line = String::with_capacity(code.len() + 4);
                        mutated_line.push_str(&line[..pos]);
                        mutated_line.push_str(to);
                        mutated_line.push_str(&line[after..]);
                        out.push(MutantCandidate {
                            id: format!("m_{id_seq}"),
                            file: rel_file.to_string(),
                            line: line_idx + 1,
                            operator: op.to_string(),
                            original: trimmed.chars().take(100).collect(),
                            mutated: mutated_line.trim().chars().take(100).collect(),
                            byte_start: line_offset + pos,
                            byte_end: line_offset + after,
                            replacement: to.to_string(),
                        });
                        id_seq += 1;
                        break;
                    }
                }
            }
        }
        line_offset += raw_line.len();
    }
    out
}

fn collect_target_files(project_root: &Path, opts: &MutationOptions) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if !opts.target_files.is_empty() {
        for raw in &opts.target_files {
            let p = if Path::new(raw).is_absolute() {
                PathBuf::from(raw)
            } else {
                project_root.join(raw)
            };
            if p.is_file() && is_path_inside_root(project_root, &p) && !is_test_file(&p) {
                files.push(p);
            }
        }
        files.sort();
        return files;
    }

    let scope = opts
        .module_scope
        .as_deref()
        .map(|s| s.trim_end_matches('*').trim_end_matches('/'))
        .unwrap_or("");
    let walk_root = if scope.is_empty() {
        project_root.to_path_buf()
    } else {
        project_root.join(scope)
    };
    if !walk_root.exists() || !is_path_inside_root(project_root, &walk_root) {
        return files;
    }

    for entry in WalkDir::new(&walk_root)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !(e.file_type().is_dir() && is_ignored_dir(&name))
        })
        .flatten()
    {
        if files.len() >= 100 {
            break;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        if is_test_file(p) {
            continue;
        }
        let ext = p
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_lowercase();
        if is_source_ext(&ext) {
            files.push(p.to_path_buf());
        }
    }
    files.sort();
    files
}

/// Runs a command with a hard timeout.
/// Returns `Ok(Some(true))` on exit 0, `Ok(Some(false))` on non-zero exit, `Ok(None)` on timeout.
fn run_cmd_with_timeout(cwd: &Path, cmd: &str, timeout_ms: u64) -> Result<Option<bool>> {
    let has_shell_meta = ["&&", "||", "|", ">", "<", ";", "\n", "%", "$"]
        .iter()
        .any(|op| cmd.contains(op));
    let args = split_command_args(cmd);
    let mut command = if has_shell_meta || args.is_empty() {
        if cfg!(windows) {
            let mut c = Command::new("cmd");
            c.args(["/C", cmd]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", cmd]);
            c
        }
    } else {
        let mut c = Command::new(&args[0]);
        c.args(&args[1..]);
        c
    };
    command
        .current_dir(cwd)
        .env("TESTLAB_TIER", "mutate")
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }

    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) if cfg!(windows) && e.kind() == std::io::ErrorKind::NotFound => {
            let mut fallback = Command::new("cmd");
            fallback
                .args(["/C", cmd])
                .current_dir(cwd)
                .env("TESTLAB_TIER", "mutate")
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            fallback.spawn()?
        }
        Err(e) => return Err(e.into()),
    };

    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(200));
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status.success()));
        }
        if Instant::now() >= deadline {
            kill_process_tree(&mut child);
            let _ = child.wait();
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn kill_process_tree(child: &mut std::process::Child) {
    let pid = child.id();
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/T", "/F", "/PID", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-9", &format!("-{pid}")])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
}

pub fn run_mutation_testing(project_root: &Path, opts: &MutationOptions) -> Result<MutationSummary> {
    let start = Instant::now();
    let max_mutants = opts.max_mutants.clamp(1, 200);
    let cmd_raw = match &opts.command {
        Some(c) if !c.trim().is_empty() => c.clone(),
        _ => load_manifest(project_root)?.commands.fast,
    };
    let command_used = resolve_python_pytest_cmd(project_root, &cmd_raw);

    let files = collect_target_files(project_root, opts);
    let mut all_candidates = Vec::new();
    let mut original_cache: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for abs in files {
        let Ok(bytes) = fs::read(&abs) else {
            continue;
        };
        let Ok(content) = String::from_utf8(bytes.clone()) else {
            continue;
        };
        let rel = normalize_rel_path(project_root, &abs);
        let found = discover_mutants_in_content(&rel, &content);
        if !found.is_empty() {
            original_cache.insert(rel, bytes);
            all_candidates.extend(found);
        }
    }

    let total_candidates = all_candidates.len();
    // Deterministic shuffle using SplitMix64 before capping to max_mutants.
    let mut prng = SplitMix64::new(opts.seed);
    if all_candidates.len() > 1 {
        for i in (1..all_candidates.len()).rev() {
            let j = prng.next_usize(i + 1);
            all_candidates.swap(i, j);
        }
    }
    let selected: Vec<MutantCandidate> = all_candidates.into_iter().take(max_mutants).collect();

    if opts.dry_run || selected.is_empty() {
        return Ok(MutationSummary {
            status: if opts.dry_run { "DRY_RUN".into() } else { "PASS".into() },
            command_used,
            total_candidates,
            mutants_run: 0,
            killed: 0,
            survived: 0,
            timed_out: 0,
            mutation_score_pct: 0.0,
            duration_ms: start.elapsed().as_millis() as u64,
            restored_clean: true,
            survivors: vec![],
            preview: selected.into_iter().take(10).collect(),
        });
    }

    // Baseline check: must be green before mutating, otherwise kill rate is meaningless.
    match run_cmd_with_timeout(project_root, &command_used, opts.timeout_ms.max(10_000))? {
        Some(true) => {}
        Some(false) => bail!("BASELINE_RED: test command '{command_used}' failed before any mutation was injected."),
        None => bail!("BASELINE_TIMEOUT: test command '{command_used}' timed out before mutation."),
    }

    let mut killed = 0usize;
    let mut survived = 0usize;
    let mut timed_out = 0usize;
    let mut survivors = Vec::new();

    for cand in &selected {
        let abs = project_root.join(&cand.file);
        if !is_path_inside_root(project_root, &abs) {
            continue;
        }
        let Some(orig_bytes) = original_cache.get(&cand.file) else {
            continue;
        };
        let mut mutated = Vec::with_capacity(orig_bytes.len() + cand.replacement.len());
        mutated.extend_from_slice(&orig_bytes[..cand.byte_start]);
        mutated.extend_from_slice(cand.replacement.as_bytes());
        mutated.extend_from_slice(&orig_bytes[cand.byte_end..]);

        let mut guard = RestoreFileGuard::new(abs.clone(), orig_bytes.clone());
        let outcome = match fs::write(&abs, &mutated) {
            Ok(()) => run_cmd_with_timeout(project_root, &command_used, opts.timeout_ms),
            Err(e) => {
                let _ = guard.restore_and_verify();
                return Err(e.into());
            }
        };
        if !guard.restore_and_verify() {
            bail!("RESTORE_FAILED: could not restore original bytes for {}", cand.file);
        }

        match outcome? {
            Some(false) => killed += 1,
            None => {
                timed_out += 1;
                killed += 1;
            }
            Some(true) => {
                survived += 1;
                if survivors.len() < 10 {
                    survivors.push(cand.clone());
                }
            }
        }
    }

    let mutants_run = killed + survived;
    let score = if mutants_run == 0 {
        100.0
    } else {
        ((killed as f64) * 100.0 / (mutants_run as f64) * 10.0).round() / 10.0
    };
    let status = if opts.min_score > 0.0 {
        if score >= opts.min_score { "PASS" } else { "WEAK_TESTS" }
    } else if survived == 0 {
        "PASS"
    } else {
        "WEAK_TESTS"
    };

    let _ = append_audit(
        project_root,
        if status == "PASS" { "MUTATE_PASS" } else { "MUTATE_WEAK" },
        None,
        &format!("run={mutants_run} killed={killed} survived={survived} timeout={timed_out} score={score}%"),
        "mutate-engine",
    );

    Ok(MutationSummary {
        status: status.to_string(),
        command_used,
        total_candidates,
        mutants_run,
        killed,
        survived,
        timed_out,
        mutation_score_pct: score,
        duration_ms: start.elapsed().as_millis() as u64,
        restored_clean: true,
        survivors,
        preview: vec![],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_mutants_skipping_comments_strings_imports_and_cfg_test() {
        let src = r#"
use std::io;
// if x >= 10 { return true; }
let msg = "a + b >= c && true";
pub fn check(x: i32, y: i32) -> bool {
    if x >= y && y > 0 {
        return true;
    }
    x + y == 0
}
#[cfg(test)]
mod tests {
    #[test]
    fn ok() { assert!(check(1, 1) == false); }
}
"#;
        let ms = discover_mutants_in_content("src/math.rs", src);
        assert!(ms.len() >= 3, "expected >=3 mutants, got: {ms:?}");
        assert!(ms.iter().all(|m| m.line >= 6 && m.line <= 9), "unexpected line in {ms:?}");
        assert!(ms.iter().any(|m| m.operator == "rel_op"));
        assert!(ms.iter().any(|m| m.operator == "bool_lit"));
    }

    #[test]
    fn weak_tests_let_mutants_survive_and_strong_tests_kill_all_with_clean_restore() {
        let dir = std::env::temp_dir().join(format!("testlab_mutate_v15_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        let src_path = dir.join("src/calc.py");
        let original = "def is_adult(age):\n    return age >= 18\n";
        fs::write(&src_path, original).unwrap();

        // Weak test: only checks age=25 (never tests boundary 18!) -> `>=` mutated to `>` SURVIVES
        fs::write(
            dir.join("test_weak.py"),
            "from src.calc import is_adult\nassert is_adult(25) is True\n",
        )
        .unwrap();
        let weak_res = run_mutation_testing(
            &dir,
            &MutationOptions {
                target_files: vec!["src/calc.py".into()],
                command: Some("python test_weak.py".into()),
                max_mutants: 10,
                timeout_ms: 5_000,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(weak_res.status, "WEAK_TESTS");
        assert!(weak_res.survived >= 1);
        assert!(weak_res.restored_clean);
        assert_eq!(fs::read_to_string(&src_path).unwrap(), original);

        // Strong test: tests exact boundary age=18 and age=17 -> `>=` mutated to `>` KILLED
        fs::write(
            dir.join("test_strong.py"),
            "from src.calc import is_adult\nassert is_adult(18) is True\nassert is_adult(17) is False\n",
        )
        .unwrap();
        let strong_res = run_mutation_testing(
            &dir,
            &MutationOptions {
                target_files: vec!["src/calc.py".into()],
                command: Some("python test_strong.py".into()),
                max_mutants: 10,
                timeout_ms: 5_000,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(strong_res.status, "PASS");
        assert_eq!(strong_res.survived, 0);
        assert_eq!(strong_res.killed, strong_res.mutants_run);
        assert_eq!(strong_res.mutation_score_pct, 100.0);
        assert_eq!(fs::read_to_string(&src_path).unwrap(), original);

        let _ = fs::remove_dir_all(&dir);
    }
}
