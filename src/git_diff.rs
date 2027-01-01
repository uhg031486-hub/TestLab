use anyhow::{bail, Result};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

fn normalize_git_path(s: &str) -> String {
    s.trim().trim_matches('"').replace('\\', "/")
}

fn run_git_diff_args(base_ref: Option<&str>) -> Vec<String> {
    match base_ref.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("worktree") | Some("HEAD") => vec!["diff".into(), "--diff-filter=ACMR".into(), "HEAD".into()],
        Some("staged") | Some("cached") | Some("--cached") => {
            vec!["diff".into(), "--cached".into(), "--diff-filter=ACMR".into()]
        }
        Some(r) => vec!["diff".into(), "--diff-filter=ACMR".into(), r.to_string()],
    }
}

pub fn changed_files_from_git(project_root: &Path, base_ref: Option<&str>) -> Result<Vec<String>> {
    let mut args = run_git_diff_args(base_ref);
    args.push("--name-only".into());
    let out = Command::new("git")
        .args(&args)
        .current_dir(project_root)
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("git diff failed: {}", stderr.trim());
    }
    let mut set = BTreeSet::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let p = normalize_git_path(line);
        if !p.is_empty() {
            set.insert(p);
        }
    }
    // Include untracked files only in default worktree mode
    if matches!(base_ref.map(str::trim), None | Some("") | Some("worktree")) {
        if let Ok(untracked) = Command::new("git")
            .args(["ls-files", "--others", "--exclude-standard"])
            .current_dir(project_root)
            .output()
        {
            if untracked.status.success() {
                for line in String::from_utf8_lossy(&untracked.stdout).lines() {
                    let p = normalize_git_path(line);
                    if !p.is_empty() {
                        set.insert(p);
                    }
                }
            }
        }
    }
    Ok(set.into_iter().collect())
}

pub fn changed_lines_from_git(
    project_root: &Path,
    base_ref: Option<&str>,
) -> Result<BTreeMap<String, BTreeSet<usize>>> {
    static HUNK_RE: OnceLock<Regex> = OnceLock::new();
    let hunk_re = HUNK_RE.get_or_init(|| Regex::new(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@").unwrap());

    let mut args = run_git_diff_args(base_ref);
    args.push("-U0".into());
    let out = Command::new("git")
        .args(&args)
        .current_dir(project_root)
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("git diff -U0 failed: {}", stderr.trim());
    }

    let mut map: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    let mut cur_file: Option<String> = None;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(rest) = line.strip_prefix("+++ b/") {
            cur_file = Some(normalize_git_path(rest));
            continue;
        }
        if line.starts_with("+++ /dev/null") {
            cur_file = None;
            continue;
        }
        if line.starts_with("@@ ") {
            if let (Some(ref file), Some(cap)) = (&cur_file, hunk_re.captures(line)) {
                let start: usize = cap[1].parse().unwrap_or(0);
                let count: usize = cap
                    .get(2)
                    .and_then(|m| m.as_str().parse().ok())
                    .unwrap_or(1);
                if count > 0 && start > 0 {
                    let entry = map.entry(file.clone()).or_default();
                    for ln in start..start.saturating_add(count) {
                        entry.insert(ln);
                    }
                }
            }
        }
    }
    Ok(map)
}

pub fn install_git_hook(project_root: &Path, kind: &str, force: bool) -> Result<Value> {
    let k = kind.trim().to_ascii_lowercase();
    if !matches!(k.as_str(), "pre-commit" | "pre-push") {
        bail!("invalid git hook kind '{kind}' (use pre-commit|pre-push)");
    }
    let git_dir = project_root.join(".git");
    if !git_dir.exists() {
        bail!("not a git repository: '{}' missing", git_dir.display());
    }
    let hooks_dir = if git_dir.is_dir() {
        git_dir.join("hooks")
    } else {
        // worktree `.git` file pointing to `gitdir: ...`
        let txt = fs::read_to_string(&git_dir)?;
        let raw = txt
            .lines()
            .find_map(|l| l.trim().strip_prefix("gitdir:"))
            .map(str::trim)
            .ok_or_else(|| anyhow::anyhow!("malformed .git file"))?;
        let p = Path::new(raw);
        let abs = if p.is_absolute() {
            p.to_path_buf()
        } else {
            project_root.join(p)
        };
        abs.join("hooks")
    };
    fs::create_dir_all(&hooks_dir)?;
    let hook_path = hooks_dir.join(&k);
    if hook_path.exists() && !force {
        bail!(
            "HOOK_EXISTS: '{}' already exists. Pass --force to overwrite.",
            hook_path.display()
        );
    }

    let diff_arg = if k == "pre-commit" {
        "staged"
    } else {
        "origin/main...HEAD"
    };
    let script = format!(
        "#!/bin/sh\n# Installed by TestLab ({k})\nset -e\nBIN=\"$(command -v testlab || true)\"\nif [ -z \"$BIN\" ]; then\n  echo \"[TestLab] testlab binary not found on PATH; skipping {k} check.\" >&2\n  exit 0\nfi\n\"$BIN\" cli security scan-output --path . --diff {diff_arg}\n\"$BIN\" cli audit --path . --diff {diff_arg}\n"
    );
    fs::write(&hook_path, script)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&hook_path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&hook_path, perms)?;
    }

    Ok(json!({
        "status": "INSTALLED",
        "kind": k,
        "hook_path": hook_path.to_string_lossy().replace('\\', "/"),
        "diff_mode": diff_arg
    }))
}
