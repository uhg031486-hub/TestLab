use crate::models::{DomainAdapter, DomainRubric, ProjectProfile, TierCommands, WorkspaceModule};
use crate::scanner::{detect_domain, detect_project_profile, is_ignored_dir};
use crate::storage::{
    append_audit, is_path_inside_root, load_manifest, normalize_rel_path, read_json, save_rubric,
};
use anyhow::{bail, Result};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub fn adapter_search_dirs(project_root: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(env_dir) = std::env::var("TESTLAB_ADAPTERS_DIR") {
        dirs.push(PathBuf::from(env_dir));
    }
    if let Some(root) = project_root {
        dirs.push(root.join(".testlab").join("adapters"));
        dirs.push(root.join("adapters"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(bin_dir) = exe.parent() {
            dirs.push(bin_dir.join("adapters"));
            if let Some(parent) = bin_dir.parent() {
                dirs.push(parent.join("adapters"));
                if let Some(grand) = parent.parent() {
                    dirs.push(grand.join("adapters"));
                }
            }
        }
    }
    dirs
}

pub fn load_adapter(project_root: Option<&Path>, domain: &str) -> Option<DomainAdapter> {
    let filename = format!("{domain}.json");
    for dir in adapter_search_dirs(project_root) {
        let p = dir.join(&filename);
        if p.is_file() {
            if let Ok(a) = read_json::<DomainAdapter>(&p) {
                return Some(a);
            }
        }
    }
    builtin_adapter_fallback(domain)
}

pub fn list_adapters(project_root: Option<&Path>) -> Vec<String> {
    let mut names = std::collections::BTreeSet::new();
    for dir in adapter_search_dirs(project_root) {
        if let Ok(rd) = fs::read_dir(&dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().and_then(|s| s.to_str()) == Some("json") {
                    if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                        names.insert(stem.to_string());
                    }
                }
            }
        }
    }
    for d in [
        "3d-cad-blender",
        "agri-manufacturing",
        "ai-agent-llm",
        "backend-api",
        "biotech-pharma",
        "cybersecurity",
        "data-ml",
        "desktop-windows",
        "devops-infra",
        "ecommerce-logistics",
        "edtech-lms",
        "embedded-gateway",
        "fintech-accounting",
        "game-dev",
        "generic-cli",
        "healthcare-clinical",
        "insurance-claims",
        "legal-contracts",
        "media-content",
        "mobile-android",
        "mobile-ios",
        "python-core",
        "quant-trading",
        "robotics-control",
        "tax-audit",
        "web-app",
        "web-static",
    ] {
        names.insert(d.to_string());
    }
    names.into_iter().collect()
}

fn has_framework(profile: &ProjectProfile, fw: &str) -> bool {
    profile.test_frameworks.iter().any(|f| f == fw)
}

fn has_language(profile: &ProjectProfile, lang: &str) -> bool {
    profile.languages.iter().any(|l| l == lang)
}

fn tool_on_path(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        if dir.join(bin).is_file() {
            return true;
        }
        if cfg!(windows) {
            for ext in ["exe", "cmd", "bat"] {
                if dir.join(format!("{bin}.{ext}")).is_file() {
                    return true;
                }
            }
        }
    }
    false
}

fn has_cargo_lib(root: &Path) -> bool {
    if root.join("src/lib.rs").is_file() {
        return true;
    }
    if let Ok(cargo_toml) = fs::read_to_string(root.join("Cargo.toml")) {
        return cargo_toml.lines().any(|l| l.trim() == "[lib]");
    }
    false
}

fn has_dotnet_project(root: &Path) -> bool {
    for entry in WalkDir::new(root)
        .max_depth(3)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !(e.file_type().is_dir() && is_ignored_dir(&name))
        })
        .flatten()
    {
        if entry.file_type().is_file() {
            if let Some(ext) = entry.path().extension().and_then(|s| s.to_str()) {
                if ext.eq_ignore_ascii_case("csproj") || ext.eq_ignore_ascii_case("sln") {
                    return true;
                }
            }
        }
    }
    false
}

fn detect_node_cli_commands(root: &Path) -> Option<TierCommands> {
    let pkg_path = root.join("package.json");
    if !pkg_path.is_file() {
        return None;
    }
    let txt = fs::read_to_string(&pkg_path).ok()?;
    let low = txt.to_lowercase();
    if low.contains("node --test") {
        return Some(TierCommands {
            fast: "node --test".into(),
            regression: "node --test".into(),
            stress: Some("builtin".into()),
            lint: None,
            formal: None,
        });
    }
    let has_bin = low.contains("\"bin\"");
    let has_real_test_script = low.contains("\"scripts\"")
        && low.contains("\"test\"")
        && !low.contains("no test specified");
    if has_real_test_script {
        return Some(TierCommands {
            fast: "npm test".into(),
            regression: "npm test".into(),
            stress: Some("builtin".into()),
            lint: None,
            formal: None,
        });
    }
    if has_bin {
        return Some(TierCommands {
            fast: "node --test".into(),
            regression: "node --test".into(),
            stress: Some("builtin".into()),
            lint: None,
            formal: None,
        });
    }
    None
}

fn command_ecosystem(cmd: &str) -> &'static str {
    let low = cmd.trim().to_lowercase();
    if low.is_empty() {
        return "other";
    }
    if low.starts_with("colcon ") || low.contains(" colcon ") || low == "colcon" {
        "ros"
    } else if low.starts_with("cargo ") || low.contains(" cargo ") {
        "cargo"
    } else if low.starts_with("dotnet ") || low.contains(" dotnet ") {
        "dotnet"
    } else if low.starts_with("flutter ") || low.contains(" flutter ") {
        "flutter"
    } else if low.starts_with("swift ")
        || low.contains(" swift ")
        || low.contains("swiftlint")
        || low.contains("xcodebuild")
    {
        "swift"
    } else if low.contains("godot") {
        "godot"
    } else if low.contains("gradlew") || low.contains("gradle ") {
        "gradle"
    } else if low.starts_with("go ") || low.contains(" go test") || low.contains(" go vet") {
        "go"
    } else if low.contains("pytest")
        || low.starts_with("python ")
        || low.starts_with("python3 ")
        || low.contains("ruff ")
        || low.contains("mypy ")
    {
        "python"
    } else if low.contains("vitest")
        || low.contains("jest")
        || low.contains("playwright")
        || low.contains("cypress")
        || low.contains("node --test")
        || low.starts_with("npx ")
        || low.starts_with("npm ")
        || low.starts_with("pnpm ")
        || low.starts_with("yarn ")
        || low.starts_with("bun ")
        || low.contains("eslint")
        || low.contains("tsc ")
    {
        "js"
    } else if low.contains("ctest")
        || low.contains("cmake")
        || low.starts_with("pio ")
        || low.contains("platformio")
        || low.contains("cppcheck")
        || low.contains("clang-tidy")
    {
        "cpp"
    } else if low.contains("terraform") || low.contains("tflint") {
        "terraform"
    } else if low.contains("kubeconform") || low.contains("hadolint") {
        "k8s"
    } else if low.starts_with("bats ") || low.contains(" bats ") || low.contains("shellcheck") {
        "bats"
    } else {
        "other"
    }
}

fn stack_commands_for_profile(
    project_root: Option<&Path>,
    profile: &ProjectProfile,
    adapter_id: Option<&str>,
    path_checker: &dyn Fn(&str) -> bool,
) -> Option<TierCommands> {
    let prefer_mobile_js = adapter_id == Some("mobile-ios")
        && (has_framework(profile, "vitest") || has_framework(profile, "jest"))
        && !has_framework(profile, "flutter-test");

    if adapter_id == Some("robotics-control") {
        let has_pkg_xml = project_root
            .map(|r| r.join("package.xml").is_file())
            .unwrap_or(false);
        if has_pkg_xml && path_checker("colcon") {
            return Some(TierCommands {
                fast: "colcon test && colcon test-result --verbose".into(),
                regression: "colcon test && colcon test-result --verbose".into(),
                stress: Some("builtin".into()),
                lint: Some("clang-tidy".into()),
                formal: None,
            });
        }
    }

    let cargo_manifest_ok = project_root
        .map(|root| root.join("Cargo.toml").is_file())
        .unwrap_or(true);
    if !prefer_mobile_js && cargo_manifest_ok && has_framework(profile, "cargo-test") {
        let cargo_has_lib = match project_root {
            Some(root) => has_cargo_lib(root),
            None => true,
        };
        let fast = if cargo_has_lib {
            "cargo test --lib"
        } else {
            "cargo test"
        };
        return Some(TierCommands {
            fast: fast.into(),
            regression: "cargo test".into(),
            stress: Some("builtin".into()),
            lint: Some("cargo check --all-targets".into()),
            formal: None,
        });
    }

    let dotnet_project_ok = project_root.map(has_dotnet_project).unwrap_or(true);
    if !prefer_mobile_js
        && dotnet_project_ok
        && (has_framework(profile, "dotnet-test") || has_language(profile, "csharp"))
    {
        return Some(TierCommands {
            fast: "dotnet test --filter Category=Unit".into(),
            regression: "dotnet test".into(),
            stress: Some("builtin".into()),
            lint: Some("dotnet build -warnaserror".into()),
            formal: None,
        });
    }
    if has_framework(profile, "flutter-test") || has_language(profile, "dart") {
        return Some(TierCommands {
            fast: "flutter test".into(),
            regression: "flutter test".into(),
            stress: Some("builtin".into()),
            lint: Some("flutter analyze".into()),
            formal: None,
        });
    }

    let godot_ok = path_checker("godot")
        || path_checker("godot4")
        || !has_framework(profile, "pytest");
    if !prefer_mobile_js
        && godot_ok
        && (has_framework(profile, "gut") || has_language(profile, "gdscript"))
    {
        return Some(TierCommands {
            fast: "godot --headless -s addons/gut/gut_cmdln.gd -gexit".into(),
            regression: "godot --headless -s addons/gut/gut_cmdln.gd -gexit".into(),
            stress: Some("builtin".into()),
            lint: None,
            formal: None,
        });
    }
    if !prefer_mobile_js && (has_framework(profile, "xctest") || has_language(profile, "swift")) {
        return Some(TierCommands {
            fast: "swift test".into(),
            regression: "swift test".into(),
            stress: Some("builtin".into()),
            lint: Some("swiftlint --strict".into()),
            formal: None,
        });
    }
    if has_framework(profile, "vitest") {
        let pkg_low = project_root
            .and_then(|r| fs::read_to_string(r.join("package.json")).ok())
            .map(|s| s.to_lowercase())
            .unwrap_or_default();
        let has_pw = has_framework(profile, "playwright")
            && (project_root.is_none() || pkg_low.contains("playwright"));
        let has_cy = has_framework(profile, "cypress")
            && (project_root.is_none() || pkg_low.contains("cypress"));
        let regression = if has_pw {
            "npx playwright test"
        } else if has_cy {
            "npx cypress run"
        } else {
            "npx vitest run"
        };
        let has_ts = project_root
            .map(|r| r.join("tsconfig.json").is_file() || pkg_low.contains("\"typescript\""))
            .unwrap_or(true);
        return Some(TierCommands {
            fast: "npx vitest run --bail 1".into(),
            regression: regression.into(),
            stress: Some("builtin".into()),
            lint: if has_ts {
                Some("npx tsc --noEmit".into())
            } else {
                None
            },
            formal: None,
        });
    }
    if has_framework(profile, "jest") {
        let regression = if has_framework(profile, "playwright") {
            "npx playwright test"
        } else if has_framework(profile, "cypress") {
            "npx cypress run"
        } else {
            "npx jest"
        };
        return Some(TierCommands {
            fast: "npx jest --bail".into(),
            regression: regression.into(),
            stress: Some("builtin".into()),
            lint: None,
            formal: None,
        });
    }
    if has_framework(profile, "node-test") {
        let regression = if has_framework(profile, "playwright") {
            "npx playwright test"
        } else if has_framework(profile, "cypress") {
            "npx cypress run"
        } else {
            "node --test"
        };
        return Some(TierCommands {
            fast: "node --test".into(),
            regression: regression.into(),
            stress: Some("builtin".into()),
            lint: None,
            formal: None,
        });
    }
    if has_framework(profile, "playwright") {
        return Some(TierCommands {
            fast: "npx playwright test --max-failures=1".into(),
            regression: "npx playwright test".into(),
            stress: Some("builtin".into()),
            lint: None,
            formal: None,
        });
    }
    if has_framework(profile, "cypress") {
        return Some(TierCommands {
            fast: "npx cypress run".into(),
            regression: "npx cypress run".into(),
            stress: Some("builtin".into()),
            lint: None,
            formal: None,
        });
    }
    if adapter_id == Some("generic-cli") {
        if let Some(root) = project_root {
            if let Some(node_cmds) = detect_node_cli_commands(root) {
                return Some(node_cmds);
            }
        } else if has_language(profile, "javascript/typescript") && !has_language(profile, "python") {
            return Some(TierCommands {
                fast: "npm test".into(),
                regression: "npm test".into(),
                stress: Some("builtin".into()),
                lint: None,
                formal: None,
            });
        }
    }

    let tf_ok = path_checker("terraform") || !has_framework(profile, "pytest");
    if tf_ok && (has_framework(profile, "terraform-test") || has_language(profile, "terraform")) {
        return Some(TierCommands {
            fast: "terraform test".into(),
            regression: "terraform test -verbose".into(),
            stress: Some("builtin".into()),
            lint: Some("terraform validate".into()),
            formal: None,
        });
    }
    if has_framework(profile, "bats") {
        return Some(TierCommands {
            fast: "bats tests/".into(),
            regression: "bats -r tests/".into(),
            stress: Some("builtin".into()),
            lint: Some("shellcheck *.sh".into()),
            formal: None,
        });
    }
    if has_framework(profile, "pytest") {
        let use_module_pytest = matches!(
            adapter_id,
            Some("generic-cli" | "game-dev" | "robotics-control" | "devops-infra")
        );
        let (fast, regression) = if use_module_pytest {
            ("python -m pytest -q", "python -m pytest -q")
        } else {
            ("pytest -x -q", "pytest -q")
        };
        return Some(TierCommands {
            fast: fast.into(),
            regression: regression.into(),
            stress: Some("builtin".into()),
            lint: None,
            formal: None,
        });
    }
    if adapter_id == Some("generic-cli") && has_language(profile, "python") {
        return Some(TierCommands {
            fast: "python -m pytest -q".into(),
            regression: "python -m pytest -q".into(),
            stress: Some("builtin".into()),
            lint: None,
            formal: None,
        });
    }
    if has_framework(profile, "go-test") {
        return Some(TierCommands {
            fast: "go test ./...".into(),
            regression: "go test -race ./...".into(),
            stress: Some("builtin".into()),
            lint: Some("go vet ./...".into()),
            formal: None,
        });
    }
    if has_framework(profile, "gradle-test") {
        return Some(TierCommands {
            fast: "gradlew test".into(),
            regression: "gradlew check".into(),
            stress: Some("builtin".into()),
            lint: Some("gradlew lint".into()),
            formal: None,
        });
    }
    if has_framework(profile, "platformio") || has_framework(profile, "pio") {
        return Some(TierCommands {
            fast: "pio test".into(),
            regression: "pio test -v".into(),
            stress: Some("builtin".into()),
            lint: Some("cppcheck --enable=all .".into()),
            formal: None,
        });
    }
    if has_framework(profile, "gtest")
        || has_framework(profile, "catch2")
        || has_framework(profile, "ctest")
        || has_language(profile, "c/c++")
    {
        return Some(TierCommands {
            fast: "ctest --test-dir build --output-on-failure".into(),
            regression: "ctest --test-dir build --output-on-failure --verbose".into(),
            stress: Some("builtin".into()),
            lint: Some("cppcheck --enable=all .".into()),
            formal: None,
        });
    }
    None
}

fn is_compatible_command(
    project_root: Option<&Path>,
    adapter_cmd: &str,
    stack_fast: &str,
    stack_eco: &str,
    profile: &ProjectProfile,
) -> bool {
    let cmd_eco = command_ecosystem(adapter_cmd);
    if cmd_eco != stack_eco {
        return false;
    }
    if stack_eco == "cargo" && adapter_cmd.contains("--lib") && !stack_fast.contains("--lib") {
        return false;
    }
    if stack_eco == "js" {
        let low = adapter_cmd.to_lowercase();
        if low.contains("vitest") && !has_framework(profile, "vitest") {
            return false;
        }
        if low.contains("jest") && !has_framework(profile, "jest") {
            return false;
        }
        if low.contains("playwright") {
            if let Some(r) = project_root {
                let pkg_has_pw = fs::read_to_string(r.join("package.json"))
                    .map(|s| s.to_lowercase().contains("playwright"))
                    .unwrap_or(false);
                if !has_framework(profile, "playwright") || !pkg_has_pw {
                    return false;
                }
            } else if !has_framework(profile, "playwright")
                && (has_framework(profile, "cypress") || has_framework(profile, "node-test"))
            {
                return false;
            }
        }
    }
    true
}

fn is_compatible_lint(
    project_root: Option<&Path>,
    adapter_lint: &str,
    stack_eco: &str,
    profile: &ProjectProfile,
) -> bool {
    let lint_eco = command_ecosystem(adapter_lint);
    if lint_eco == "js" {
        if let Some(root) = project_root {
            let pkg_low = fs::read_to_string(root.join("package.json"))
                .map(|s| s.to_lowercase())
                .unwrap_or_default();
            let low = adapter_lint.to_lowercase();
            if low.contains("tsc")
                && !root.join("tsconfig.json").is_file()
                && !pkg_low.contains("\"typescript\"")
            {
                return false;
            }
            if low.contains("eslint") && !pkg_low.contains("\"eslint\"") {
                return false;
            }
            if low.contains("oxlint") && !pkg_low.contains("\"oxlint\"") {
                return false;
            }
        }
        return stack_eco == "js";
    }
    if lint_eco == stack_eco || lint_eco == "other" {
        return true;
    }
    if lint_eco == "cpp" && has_language(profile, "c/c++") {
        return true;
    }
    if lint_eco == "terraform" && has_language(profile, "terraform") {
        return true;
    }
    false
}

fn fallback_js_or_static_commands(root: &Path, stress: Option<String>) -> Option<TierCommands> {
    let pkg_path = root.join("package.json");
    if pkg_path.is_file() {
        if let Ok(txt) = fs::read_to_string(&pkg_path) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) {
                let scripts = v.get("scripts").and_then(|s| s.as_object());
                let has_build = scripts.map(|s| s.contains_key("build")).unwrap_or(false);
                let has_lint = scripts.map(|s| s.contains_key("lint")).unwrap_or(false);
                if has_build || has_lint {
                    let main_cmd = if has_build {
                        "npm run build"
                    } else {
                        "npm run lint"
                    };
                    return Some(TierCommands {
                        fast: main_cmd.into(),
                        regression: main_cmd.into(),
                        stress: stress.or_else(|| Some("builtin".into())),
                        lint: if has_lint {
                            Some("npm run lint".into())
                        } else {
                            None
                        },
                        formal: None,
                    });
                }
            }
        }
    }
    if root.join("index.html").is_file() && root.join("js/app.js").is_file() {
        return Some(TierCommands {
            fast: "node --check js/app.js".into(),
            regression: "node --check js/app.js".into(),
            stress: stress.or_else(|| Some("builtin".into())),
            lint: Some("node --check js/app.js".into()),
            formal: None,
        });
    }
    None
}

fn resolve_commands_with_path(
    project_root: Option<&Path>,
    profile: &ProjectProfile,
    adapter: Option<&DomainAdapter>,
    path_checker: &dyn Fn(&str) -> bool,
) -> TierCommands {
    let stack = stack_commands_for_profile(
        project_root,
        profile,
        adapter.map(|a| a.id.as_str()),
        path_checker,
    );
    let mut resolved = match (stack, adapter) {
        (None, Some(a)) => {
            if let Some(root) = project_root {
                let low = a.default_commands.fast.to_lowercase();
                let missing_js_runner = (low.contains("vitest") && !has_framework(profile, "vitest"))
                    || (low.contains("jest") && !has_framework(profile, "jest"))
                    || (low.contains("playwright") && !has_framework(profile, "playwright"))
                    || (low.contains("cypress") && !has_framework(profile, "cypress"));
                let missing_pkg_json =
                    command_ecosystem(&a.default_commands.fast) == "js" && !root.join("package.json").is_file();
                let missing_cargo_toml =
                    command_ecosystem(&a.default_commands.fast) == "cargo" && !root.join("Cargo.toml").is_file();
                let missing_app_js = low.contains("node --check js/app.js")
                    && !root.join("js/app.js").is_file();
                let is_placeholder = low.starts_with("echo configure");
                if is_placeholder || missing_js_runner || missing_pkg_json || missing_cargo_toml || missing_app_js {
                    fallback_js_or_static_commands(root, a.default_commands.stress.clone())
                        .unwrap_or_else(|| TierCommands {
                            fast: "echo configure .testlab/lab.manifest.json fast command".into(),
                            regression: "echo configure .testlab/lab.manifest.json regression command".into(),
                            stress: a.default_commands.stress.clone().or_else(|| Some("builtin".into())),
                            lint: None,
                            formal: None,
                        })
                } else {
                    a.default_commands.clone()
                }
            } else {
                a.default_commands.clone()
            }
        }
        (Some(s), None) => s,
        (None, None) => project_root
            .and_then(|r| fallback_js_or_static_commands(r, Some("builtin".into())))
            .unwrap_or_else(|| TierCommands {
                fast: "echo configure .testlab/lab.manifest.json fast command".into(),
                regression: "echo configure .testlab/lab.manifest.json regression command".into(),
                stress: Some("builtin".into()),
                lint: None,
                formal: None,
            }),
        (Some(s), Some(a)) => {
            let stack_eco = command_ecosystem(&s.fast);
            let fast = if is_compatible_command(project_root, &a.default_commands.fast, &s.fast, stack_eco, profile)
            {
                a.default_commands.fast.clone()
            } else {
                s.fast
            };
            let regression = if is_compatible_command(
                project_root,
                &a.default_commands.regression,
                &s.regression,
                stack_eco,
                profile,
            ) {
                a.default_commands.regression.clone()
            } else {
                s.regression
            };
            let stress = a.default_commands.stress.clone().or(s.stress);
            let lint = match &a.default_commands.lint {
                Some(al) if is_compatible_lint(project_root, al, stack_eco, profile) => {
                    Some(al.clone())
                }
                _ => s.lint,
            };
            TierCommands {
                fast,
                regression,
                stress,
                lint,
                formal: None,
            }
        }
    };

    if let Some(root) = project_root {
        if resolved.fast.contains("tests/unit") && !root.join("tests/unit").is_dir() {
            resolved.fast = "python -m pytest -q".into();
        }
        if resolved.regression.contains("tests/integration")
            && !root.join("tests/integration").is_dir()
        {
            resolved.regression = "python -m pytest -q".into();
        }
    }

    resolved
}

pub fn default_commands_for_profile(
    profile: &ProjectProfile,
    adapter: Option<&DomainAdapter>,
) -> TierCommands {
    resolve_commands_with_path(None, profile, adapter, &tool_on_path)
}

pub fn default_commands_for_project(
    project_root: &Path,
    profile: &ProjectProfile,
    adapter: Option<&DomainAdapter>,
) -> TierCommands {
    resolve_commands_with_path(Some(project_root), profile, adapter, &tool_on_path)
}

fn has_root_build_manifest(root: &Path) -> bool {
    let direct = [
        "Cargo.toml",
        "pyproject.toml",
        "go.mod",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "pubspec.yaml",
        "Package.swift",
    ];
    if direct.iter().any(|f| root.join(f).is_file()) {
        return true;
    }
    if root.join("pnpm-workspace.yaml").is_file() {
        return false;
    }
    if root.join("package.json").is_file() {
        let txt = fs::read_to_string(root.join("package.json")).unwrap_or_default();
        if !txt.contains("\"workspaces\"") {
            return true;
        }
    }
    if let Ok(rd) = fs::read_dir(root) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_lowercase();
            if name.ends_with(".csproj") || name.ends_with(".sln") {
                return true;
            }
        }
    }
    false
}

fn looks_like_subproject_dir(dir: &Path) -> bool {
    let markers = [
        "Cargo.toml",
        "pyproject.toml",
        "requirements.txt",
        "package.json",
        "go.mod",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "pubspec.yaml",
        "Package.swift",
        "index.html",
        "appinfo.json",
        "config.xml",
    ];
    if markers.iter().any(|m| dir.join(m).is_file()) {
        return true;
    }
    if dir.join("js/app.js").is_file() {
        return true;
    }
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_lowercase();
            if n.ends_with(".csproj") || n.ends_with(".sln") {
                return true;
            }
        }
    }
    let has_tests_py = dir.join("tests").is_dir()
        && fs::read_dir(dir.join("tests"))
            .map(|rd| {
                rd.flatten().any(|e| {
                    let n = e.file_name().to_string_lossy().to_lowercase();
                    n.starts_with("test_") && n.ends_with(".py")
                })
            })
            .unwrap_or(false);
    has_tests_py
}

fn build_workspace_module(workspace_root: &Path, sub: &Path) -> WorkspaceModule {
    let rel = normalize_rel_path(workspace_root, sub);
    let name = sub
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&rel)
        .to_string();
    if let Ok(existing) = load_manifest(sub) {
        return WorkspaceModule {
            name,
            path: rel,
            domain: existing.domain,
            commands: existing.commands,
        };
    }
    let prof = detect_project_profile(sub);
    let dom = detect_domain(sub, &prof);
    let adapter = load_adapter(Some(sub), &dom);
    let commands = default_commands_for_project(sub, &prof, adapter.as_ref());
    WorkspaceModule {
        name,
        path: rel,
        domain: dom,
        commands,
    }
}

/// Discovers workspace modules either from explicit `--module` / `modules` paths
/// or by auto-detecting polyglot sub-projects when the root has no standalone build manifest.
pub fn discover_workspace_modules(
    workspace_root: &Path,
    explicit_dirs: &[String],
) -> Vec<WorkspaceModule> {
    let mut modules = Vec::new();
    let mut seen = std::collections::HashSet::new();

    if !explicit_dirs.is_empty() {
        for raw in explicit_dirs {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let cand = workspace_root.join(trimmed);
            if !cand.is_dir() || !is_path_inside_root(workspace_root, &cand) {
                continue;
            }
            let rel = normalize_rel_path(workspace_root, &cand);
            if rel.is_empty() || rel == "." || !seen.insert(rel.to_lowercase()) {
                continue;
            }
            modules.push(build_workspace_module(workspace_root, &cand));
        }
        return modules;
    }

    if has_root_build_manifest(workspace_root) {
        return modules;
    }

    let mut candidates = Vec::new();
    if let Ok(rd) = fs::read_dir(workspace_root) {
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') || is_ignored_dir(&name) {
                continue;
            }
            if matches!(name.as_str(), "packages" | "apps") {
                if let Ok(sub_rd) = fs::read_dir(&p) {
                    for sub in sub_rd.flatten() {
                        let sp = sub.path();
                        let sn = sub.file_name().to_string_lossy().to_string();
                        if sp.is_dir() && !sn.starts_with('.') && !is_ignored_dir(&sn) && looks_like_subproject_dir(&sp) {
                            candidates.push(sp);
                        }
                    }
                }
            } else if looks_like_subproject_dir(&p) {
                candidates.push(p);
            }
        }
    }

    candidates.sort();
    if candidates.len() >= 2 {
        for cand in candidates {
            let rel = normalize_rel_path(workspace_root, &cand);
            if seen.insert(rel.to_lowercase()) {
                modules.push(build_workspace_module(workspace_root, &cand));
            }
        }
    }
    modules
}

/// Evidence-Gated domain rubric validation & save.
/// Rejects shallow rubrics or unverified new domains lacking research sources.
pub fn validate_and_save_rubric(project_root: &Path, rubric: &DomainRubric) -> Result<()> {
    let mut errs = Vec::new();
    if rubric.domain.trim().is_empty() {
        errs.push("domain id cannot be empty".to_string());
    }
    if rubric.invariants.len() < 3 {
        errs.push(format!(
            "invariants requires >= 3 concrete rules (found {})",
            rubric.invariants.len()
        ));
    }
    if rubric.domain_hazards.len() < 3 {
        errs.push(format!(
            "domain_hazards requires >= 3 failure modes/edge cases (found {})",
            rubric.domain_hazards.len()
        ));
    }
    if rubric.oracle_command.trim().is_empty() {
        errs.push("oracle_command cannot be empty".to_string());
    }
    if rubric.min_variants < 1_000 {
        errs.push(format!(
            "min_variants must be >= 1000 for TestLab rigor (found {})",
            rubric.min_variants
        ));
    }
    if !rubric.proprietary_offline && rubric.research_sources.len() < 2 {
        errs.push(format!(
            "EVIDENCE_GATE: new domain rubric requires >= 2 research_sources (or set proprietary_offline=true). Found {}. Use lab_research or host web search first.",
            rubric.research_sources.len()
        ));
    }
    if !errs.is_empty() {
        bail!("RUBRIC_REJECTED: {}", errs.join("; "));
    }
    save_rubric(project_root, rubric)?;
    append_audit(
        project_root,
        "RUBRIC_SAVED",
        None,
        &format!(
            "domain={} invariants={} hazards={} sources={} min_variants={}",
            rubric.domain,
            rubric.invariants.len(),
            rubric.domain_hazards.len(),
            rubric.research_sources.len(),
            rubric.min_variants
        ),
        "mcp",
    )?;
    Ok(())
}

fn builtin_adapter_fallback(domain: &str) -> Option<DomainAdapter> {
    Some(DomainAdapter {
        id: domain.to_string(),
        display_name: format!("Generic ({domain})"),
        description: "Universal 5-principle verification adapter (metamorphic, conservation/round-trip, differential oracle, chaos fuzzing, golden master).".into(),
        detection_hints: vec![],
        default_commands: TierCommands {
            fast: "echo configure fast command".into(),
            regression: "echo configure regression command".into(),
            stress: Some("builtin".into()),
            lint: None,
            formal: None,
        },
        required_invariants: vec![
            "Deterministic output for identical seed/input".into(),
            "Zero crashes/panics/NaN on boundary and malformed inputs".into(),
            "Round-trip or conservation invariant holds across randomized inputs".into(),
        ],
        domain_hazards: vec![
            "Empty/null/zero/negative extreme inputs".into(),
            "Out-of-order or repeated state transitions".into(),
            "Silent truncation or precision drift under scale".into(),
        ],
        optimization_signals: vec![
            "Profile hot loops and eliminate redundant allocations or blocking waits".into(),
            "Cache repeated compilation/parsing/queries outside per-item loops".into(),
            "Batch independent IO operations and verify throughput against baseline".into(),
        ],
        universal_checks: vec![
            "metamorphic".into(),
            "conservation_round_trip".into(),
            "differential_oracle".into(),
            "chaos_fuzz".into(),
            "golden_master".into(),
        ],
        default_min_variants: 100_000,
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ResearchSource;
    use chrono::Utc;

    #[test]
    fn rubric_evidence_gate_rejects_unverified_and_accepts_evidenced() {
        let dir = std::env::temp_dir().join(format!("testlab_rubric_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let weak = DomainRubric {
            domain: "robotics".into(),
            display_name: "Robotics".into(),
            invariants: vec!["no crash".into()],
            domain_hazards: vec!["sensor noise".into()],
            oracle_command: "pytest".into(),
            min_variants: 100,
            proprietary_offline: false,
            research_sources: vec![],
            updated_at: Utc::now(),
        };
        assert!(validate_and_save_rubric(&dir, &weak).is_err());

        let strong = DomainRubric {
            domain: "robotics".into(),
            display_name: "Robotics".into(),
            invariants: vec!["joint limits".into(), "energy bounded".into(), "deterministic step".into()],
            domain_hazards: vec!["sensor drop".into(), "latency spike".into(), "actuator saturation".into()],
            oracle_command: "pytest -q".into(),
            min_variants: 100_000,
            proprietary_offline: false,
            research_sources: vec![
                ResearchSource { title: "ROS2 Testing".into(), url: "https://docs.ros.org".into(), finding: "launch_testing".into() },
                ResearchSource { title: "IEEE Std".into(), url: "https://ieeexplore.ieee.org".into(), finding: "safety bounds".into() },
            ],
            updated_at: Utc::now(),
        };
        assert!(validate_and_save_rubric(&dir, &strong).is_ok());

        let offline = DomainRubric {
            proprietary_offline: true,
            research_sources: vec![],
            ..strong
        };
        assert!(validate_and_save_rubric(&dir, &offline).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn all_shipped_adapters_parse_and_meet_rigor_bar() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("adapters");
        let listed = list_adapters(None);
        let mut count = 0usize;
        for entry in fs::read_dir(&dir).expect("read adapters dir").flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let stem = p.file_stem().and_then(|s| s.to_str()).unwrap().to_string();
            let adapter: DomainAdapter = read_json(&p)
                .unwrap_or_else(|e| panic!("failed to parse {}: {e}", p.display()));
            assert_eq!(adapter.id, stem, "id mismatch in {}", p.display());
            assert!(
                listed.contains(&stem),
                "list_adapters(None) missing shipped domain {stem}"
            );
            assert!(
                adapter.required_invariants.len() >= 4,
                "{stem} needs >= 4 required_invariants"
            );
            assert!(
                adapter.domain_hazards.len() >= 4,
                "{stem} needs >= 4 domain_hazards"
            );
            assert!(
                adapter.optimization_signals.len() >= 3,
                "{stem} needs >= 3 optimization_signals"
            );
            assert!(
                adapter.default_min_variants >= 10_000,
                "{stem} needs default_min_variants >= 10000"
            );
            assert!(
                adapter.terminology.len() >= 5,
                "{stem} needs >= 5 terminology entries (found {})",
                adapter.terminology.len()
            );
            for t in &adapter.terminology {
                assert!(!t.term.trim().is_empty(), "{stem}: empty term");
                assert!(
                    !t.canonical_class.trim().is_empty(),
                    "{stem}/{}: empty canonical_class",
                    t.term
                );
                assert!(
                    !t.definition.trim().is_empty(),
                    "{stem}/{}: empty definition",
                    t.term
                );
                assert!(
                    t.aliases.len() >= 2,
                    "{stem}/{}: needs >= 2 aliases",
                    t.term
                );
                assert!(
                    !t.validation_rules.is_empty(),
                    "{stem}/{}: needs >= 1 validation_rule",
                    t.term
                );
            }
            assert!(
                adapter.horizontal_variants.len() >= 4,
                "{stem} needs >= 4 horizontal_variants (found {})",
                adapter.horizontal_variants.len()
            );
            for hv in &adapter.horizontal_variants {
                assert!(
                    !hv.pattern_name.trim().is_empty(),
                    "{stem}: empty horizontal_variant pattern_name"
                );
                assert!(
                    !hv.base_input.trim().is_empty(),
                    "{stem}/{}: empty base_input",
                    hv.pattern_name
                );
                assert!(
                    !hv.expected_behavior.trim().is_empty(),
                    "{stem}/{}: empty expected_behavior",
                    hv.pattern_name
                );
                assert!(
                    hv.variants.len() >= 3,
                    "{stem}/{}: needs >= 3 variants",
                    hv.pattern_name
                );
            }
            assert!(
                adapter.extreme_scenarios.len() >= 4,
                "{stem} needs >= 4 extreme_scenarios (found {})",
                adapter.extreme_scenarios.len()
            );
            for ex in &adapter.extreme_scenarios {
                assert!(!ex.id.trim().is_empty(), "{stem}: empty extreme_scenario id");
                assert!(!ex.title.trim().is_empty(), "{stem}/{}: empty title", ex.id);
                assert!(!ex.trigger.trim().is_empty(), "{stem}/{}: empty trigger", ex.id);
                assert!(
                    !ex.absurd_input.is_null(),
                    "{stem}/{}: absurd_input cannot be null",
                    ex.id
                );
                assert!(
                    !ex.expected_invariant.trim().is_empty(),
                    "{stem}/{}: empty expected_invariant",
                    ex.id
                );
            }
            assert!(
                adapter.entity_families.len() >= 2,
                "{stem} needs >= 2 entity_families (found {})",
                adapter.entity_families.len()
            );
            for ef in &adapter.entity_families {
                assert!(!ef.id.trim().is_empty(), "{stem}: empty entity_family id");
                assert!(
                    !ef.family_name.trim().is_empty(),
                    "{stem}/{}: empty family_name",
                    ef.id
                );
                assert!(
                    ef.example_entities.len() >= 2,
                    "{stem}/{}: needs >= 2 example_entities",
                    ef.id
                );
                assert!(
                    !ef.shared_invariant.trim().is_empty(),
                    "{stem}/{}: empty shared_invariant",
                    ef.id
                );
                if let Some(pat) = &ef.anti_pattern_regex {
                    regex::Regex::new(pat).unwrap_or_else(|e| {
                        panic!("{stem}/{}: invalid anti_pattern_regex `{pat}`: {e}", ef.id)
                    });
                }
            }
            count += 1;
        }
        assert_eq!(count, 27, "expected exactly 27 shipped domain adapters");
        assert_eq!(listed.len(), 27, "expected list_adapters(None) to list 27 adapters");
    }

    #[test]
    fn default_commands_preserves_adapter_overrides_and_handles_polyglot_stacks() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));

        // 1. Specialized pytest overrides preserved (ai-agent-llm, backend-api)
        let py_prof = ProjectProfile {
            languages: vec!["python".into()],
            test_frameworks: vec!["pytest".into()],
            source_files: 4,
            source_loc: 200,
            test_files: 2,
        };
        let ai_adapter = load_adapter(Some(root), "ai-agent-llm").unwrap();
        let ai_cmds = default_commands_for_profile(&py_prof, Some(&ai_adapter));
        assert!(ai_cmds.fast.contains("not llm_live"));
        assert_eq!(ai_cmds.lint.as_deref(), Some("ruff check ."));

        let api_adapter = load_adapter(Some(root), "backend-api").unwrap();
        let api_cmds = default_commands_for_profile(&py_prof, Some(&api_adapter));
        assert!(api_cmds.fast.contains("tests/unit"));
        assert!(api_cmds.regression.contains("tests/integration"));
        assert_eq!(api_cmds.lint.as_deref(), Some("ruff check ."));

        // 2. Web-app preserves vitest fast, playwright regression, and eslint+tsc lint
        let web_adapter = load_adapter(Some(root), "web-app").unwrap();
        let vitest_prof = ProjectProfile {
            languages: vec!["javascript/typescript".into()],
            test_frameworks: vec!["vitest".into()],
            source_files: 5,
            source_loc: 300,
            test_files: 2,
        };
        let web_cmds = default_commands_for_profile(&vitest_prof, Some(&web_adapter));
        assert!(web_cmds.fast.contains("vitest"));
        assert_eq!(web_cmds.regression, "npx playwright test");
        assert_eq!(web_cmds.lint.as_deref(), Some("npx tsc --noEmit && npx eslint ."));

        // 3. Polyglot desktop-windows: .csproj vs Tauri vs Electron
        let win_adapter = load_adapter(Some(root), "desktop-windows").unwrap();
        let dotnet_prof = ProjectProfile {
            languages: vec!["csharp".into()],
            test_frameworks: vec!["dotnet-test".into()],
            source_files: 3,
            source_loc: 150,
            test_files: 1,
        };
        let win_dotnet = default_commands_for_profile(&dotnet_prof, Some(&win_adapter));
        assert_eq!(win_dotnet.fast, "dotnet test --filter Category=Unit");
        assert_eq!(win_dotnet.lint.as_deref(), Some("dotnet build -warnaserror"));

        let tauri_prof = ProjectProfile {
            languages: vec!["rust".into(), "javascript/typescript".into()],
            test_frameworks: vec!["cargo-test".into(), "vitest".into()],
            source_files: 4,
            source_loc: 200,
            test_files: 1,
        };
        let win_tauri = default_commands_for_profile(&tauri_prof, Some(&win_adapter));
        assert_eq!(win_tauri.fast, "cargo test --lib");
        assert_eq!(win_tauri.regression, "cargo test");

        let electron_prof = ProjectProfile {
            languages: vec!["javascript/typescript".into()],
            test_frameworks: vec!["jest".into()],
            source_files: 4,
            source_loc: 200,
            test_files: 1,
        };
        let win_electron = default_commands_for_profile(&electron_prof, Some(&win_adapter));
        assert_eq!(win_electron.fast, "npx jest --bail");
        assert_eq!(win_electron.regression, "npx jest");

        // 4. Polyglot mobile-ios: Flutter vs React Native vs Swift
        let ios_adapter = load_adapter(Some(root), "mobile-ios").unwrap();
        let flutter_prof = ProjectProfile {
            languages: vec!["dart".into(), "swift".into()],
            test_frameworks: vec!["flutter-test".into(), "xctest".into()],
            source_files: 5,
            source_loc: 300,
            test_files: 2,
        };
        let ios_flutter = default_commands_for_profile(&flutter_prof, Some(&ios_adapter));
        assert_eq!(ios_flutter.fast, "flutter test");
        assert_eq!(ios_flutter.regression, "flutter test");
        assert_eq!(ios_flutter.lint.as_deref(), Some("flutter analyze"));

        let rn_prof = ProjectProfile {
            languages: vec!["javascript/typescript".into(), "swift".into()],
            test_frameworks: vec!["jest".into(), "xctest".into()],
            source_files: 5,
            source_loc: 300,
            test_files: 2,
        };
        let ios_rn = default_commands_for_profile(&rn_prof, Some(&ios_adapter));
        assert_eq!(ios_rn.fast, "npx jest --bail");
        assert_eq!(ios_rn.regression, "npx jest");

        let swift_prof = ProjectProfile {
            languages: vec!["swift".into()],
            test_frameworks: vec!["xctest".into()],
            source_files: 5,
            source_loc: 300,
            test_files: 2,
        };
        let ios_swift = default_commands_for_profile(&swift_prof, Some(&ios_adapter));
        assert_eq!(ios_swift.fast, "swift test");
        assert_eq!(ios_swift.regression, "swift test");
        assert_eq!(ios_swift.lint.as_deref(), Some("swiftlint --strict"));

        // 5. Polyglot game-dev: Godot vs Unity vs Unreal
        let game_adapter = load_adapter(Some(root), "game-dev").unwrap();
        let godot_prof = ProjectProfile {
            languages: vec!["gdscript".into()],
            test_frameworks: vec!["gut".into()],
            source_files: 3,
            source_loc: 150,
            test_files: 1,
        };
        let g_godot = default_commands_for_profile(&godot_prof, Some(&game_adapter));
        assert!(g_godot.fast.contains("godot"));

        let g_unity = default_commands_for_profile(&dotnet_prof, Some(&game_adapter));
        assert!(g_unity.fast.contains("dotnet test"));

        let cpp_prof = ProjectProfile {
            languages: vec!["c/c++".into()],
            test_frameworks: vec!["gtest".into()],
            source_files: 5,
            source_loc: 250,
            test_files: 2,
        };
        let g_unreal = default_commands_for_profile(&cpp_prof, Some(&game_adapter));
        assert!(g_unreal.fast.contains("ctest"));

        // 6. Polyglot embedded-gateway: C/C++/CMake/PlatformIO vs Python
        let emb_adapter = load_adapter(Some(root), "embedded-gateway").unwrap();
        let emb_cpp = default_commands_for_profile(&cpp_prof, Some(&emb_adapter));
        assert!(emb_cpp.fast.contains("ctest"));
        assert_eq!(emb_cpp.lint.as_deref(), Some("cppcheck --enable=all ."));

        let pio_prof = ProjectProfile {
            languages: vec!["c/c++".into()],
            test_frameworks: vec!["platformio".into()],
            source_files: 3,
            source_loc: 120,
            test_files: 1,
        };
        let emb_pio = default_commands_for_profile(&pio_prof, Some(&emb_adapter));
        assert_eq!(emb_pio.fast, "pio test");

        let emb_py = default_commands_for_profile(&py_prof, Some(&emb_adapter));
        assert_eq!(emb_py.fast, "python -m pytest -x -q tests/");

        // 7. Polyglot devops-infra: Terraform vs BATS vs pytest
        let ops_adapter = load_adapter(Some(root), "devops-infra").unwrap();
        let tf_prof = ProjectProfile {
            languages: vec!["terraform".into()],
            test_frameworks: vec!["terraform-test".into()],
            source_files: 4,
            source_loc: 180,
            test_files: 1,
        };
        let ops_tf = default_commands_for_profile(&tf_prof, Some(&ops_adapter));
        assert_eq!(ops_tf.fast, "terraform test");
        assert!(ops_tf.lint.as_deref().unwrap_or("").contains("tflint"));

        let bats_prof = ProjectProfile {
            languages: vec!["shell".into()],
            test_frameworks: vec!["bats".into()],
            source_files: 2,
            source_loc: 80,
            test_files: 1,
        };
        let ops_bats = default_commands_for_profile(&bats_prof, Some(&ops_adapter));
        assert_eq!(ops_bats.fast, "bats tests/");
        assert_eq!(ops_bats.lint.as_deref(), Some("shellcheck *.sh"));

        let ops_py = default_commands_for_profile(&py_prof, Some(&ops_adapter));
        assert_eq!(ops_py.fast, "python -m pytest -q");
    }

    #[test]
    fn post_m5_stack_and_directory_guards_handle_missing_dirs_and_tools() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let tmp = std::env::temp_dir().join(format!("testlab_post_m5_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let py_prof = ProjectProfile {
            languages: vec!["python".into()],
            test_frameworks: vec!["pytest".into()],
            source_files: 2,
            source_loc: 80,
            test_files: 1,
        };

        // 1. backend-api & data-ml without tests/unit fall back to python -m pytest -q
        let no_unit_dir = tmp.join("no_unit");
        fs::create_dir_all(no_unit_dir.join("tests")).unwrap();
        let api_adapter = load_adapter(Some(root), "backend-api").unwrap();
        let ml_adapter = load_adapter(Some(root), "data-ml").unwrap();
        let api_no_unit = default_commands_for_project(&no_unit_dir, &py_prof, Some(&api_adapter));
        assert_eq!(api_no_unit.fast, "python -m pytest -q");
        assert_eq!(api_no_unit.regression, "python -m pytest -q");
        let ml_no_unit = default_commands_for_project(&no_unit_dir, &py_prof, Some(&ml_adapter));
        assert_eq!(ml_no_unit.fast, "python -m pytest -q");

        let with_unit_dir = tmp.join("with_unit");
        fs::create_dir_all(with_unit_dir.join("tests/unit")).unwrap();
        fs::create_dir_all(with_unit_dir.join("tests/integration")).unwrap();
        let api_with_unit =
            default_commands_for_project(&with_unit_dir, &py_prof, Some(&api_adapter));
        assert_eq!(api_with_unit.fast, "python -m pytest tests/unit -q");
        assert_eq!(api_with_unit.regression, "python -m pytest tests/integration -q");

        // 2. generic-cli: binary-only Rust vs lib+bin Rust vs Node CLI vs Python CLI
        let cli_adapter = load_adapter(Some(root), "generic-cli").unwrap();
        let rust_prof = ProjectProfile {
            languages: vec!["rust".into()],
            test_frameworks: vec!["cargo-test".into()],
            source_files: 1,
            source_loc: 60,
            test_files: 1,
        };
        let rust_bin_dir = tmp.join("rust_bin_cli");
        fs::create_dir_all(rust_bin_dir.join("src")).unwrap();
        fs::write(rust_bin_dir.join("Cargo.toml"), "[package]\nname = \"mycli\"\n").unwrap();
        fs::write(rust_bin_dir.join("src/main.rs"), "fn main() {}\n").unwrap();
        let cli_bin = default_commands_for_project(&rust_bin_dir, &rust_prof, Some(&cli_adapter));
        assert_eq!(cli_bin.fast, "cargo test");

        let rust_lib_dir = tmp.join("rust_lib_cli");
        fs::create_dir_all(rust_lib_dir.join("src")).unwrap();
        fs::write(rust_lib_dir.join("Cargo.toml"), "[package]\nname = \"mylib\"\n").unwrap();
        fs::write(rust_lib_dir.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        let cli_lib = default_commands_for_project(&rust_lib_dir, &rust_prof, Some(&cli_adapter));
        assert_eq!(cli_lib.fast, "cargo test --lib");

        let node_cli_dir = tmp.join("node_cli");
        fs::create_dir_all(&node_cli_dir).unwrap();
        fs::write(
            node_cli_dir.join("package.json"),
            r#"{"name":"mycli","bin":{"mycli":"./bin/cli.mjs"}}"#,
        )
        .unwrap();
        let node_generic_prof = ProjectProfile {
            languages: vec!["javascript/typescript".into()],
            test_frameworks: vec!["generic".into()],
            source_files: 1,
            source_loc: 40,
            test_files: 1,
        };
        let cli_node =
            default_commands_for_project(&node_cli_dir, &node_generic_prof, Some(&cli_adapter));
        assert_eq!(cli_node.fast, "node --test");

        let cli_py = default_commands_for_project(&no_unit_dir, &py_prof, Some(&cli_adapter));
        assert_eq!(cli_py.fast, "python -m pytest -q");

        // 3. game-dev: bare .cs without .csproj/sln + pytest falls back cleanly when godot missing
        let game_adapter = load_adapter(Some(root), "game-dev").unwrap();
        let game_mixed_dir = tmp.join("game_mixed");
        fs::create_dir_all(game_mixed_dir.join("Assets")).unwrap();
        fs::write(game_mixed_dir.join("project.godot"), "[application]\n").unwrap();
        fs::write(game_mixed_dir.join("Assets/Player.cs"), "class Player {}\n").unwrap();
        let game_mixed_prof = ProjectProfile {
            languages: vec!["csharp".into(), "gdscript".into(), "python".into()],
            test_frameworks: vec!["dotnet-test".into(), "gut".into(), "pytest".into()],
            source_files: 2,
            source_loc: 100,
            test_files: 1,
        };
        let game_no_sdk = resolve_commands_with_path(
            Some(&game_mixed_dir),
            &game_mixed_prof,
            Some(&game_adapter),
            &|_| false,
        );
        assert_eq!(game_no_sdk.fast, "python -m pytest -q");

        // 4. robotics-control: colcon classified as "ros", falls back to pytest when colcon not on PATH
        assert_eq!(command_ecosystem("colcon test && colcon test-result --verbose"), "ros");
        let rob_adapter = load_adapter(Some(root), "robotics-control").unwrap();
        let rob_dir = tmp.join("rob_py");
        fs::create_dir_all(&rob_dir).unwrap();
        fs::write(rob_dir.join("package.xml"), "<package/>\n").unwrap();
        let rob_no_colcon = resolve_commands_with_path(
            Some(&rob_dir),
            &py_prof,
            Some(&rob_adapter),
            &|_| false,
        );
        assert_eq!(rob_no_colcon.fast, "python -m pytest -q");
        let rob_with_colcon = resolve_commands_with_path(
            Some(&rob_dir),
            &py_prof,
            Some(&rob_adapter),
            &|bin| bin == "colcon",
        );
        assert_eq!(rob_with_colcon.fast, "colcon test && colcon test-result --verbose");

        // 5. devops-infra: terraform + pytest falls back to pytest when terraform missing
        let ops_adapter = load_adapter(Some(root), "devops-infra").unwrap();
        let ops_tf_py_prof = ProjectProfile {
            languages: vec!["terraform".into(), "python".into()],
            test_frameworks: vec!["pytest".into()],
            source_files: 2,
            source_loc: 80,
            test_files: 1,
        };
        let ops_no_tf = resolve_commands_with_path(
            Some(&no_unit_dir),
            &ops_tf_py_prof,
            Some(&ops_adapter),
            &|_| false,
        );
        assert_eq!(ops_no_tf.fast, "python -m pytest -q");

        // 6. web-app: node-test picks node --test instead of vitest/playwright
        let web_adapter = load_adapter(Some(root), "web-app").unwrap();
        let node_test_prof = ProjectProfile {
            languages: vec!["javascript/typescript".into()],
            test_frameworks: vec!["node-test".into()],
            source_files: 2,
            source_loc: 60,
            test_files: 1,
        };
        let web_node = default_commands_for_profile(&node_test_prof, Some(&web_adapter));
        assert_eq!(web_node.fast, "node --test");
        assert_eq!(web_node.regression, "node --test");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn all_multi_agent_manifests_are_valid_json() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let manifests = [
            ".claude-plugin/plugin.json",
            ".claude-plugin/marketplace.json",
            ".cursor-plugin/plugin.json",
            ".codex-plugin/plugin.json",
            ".antigravity-plugin/plugin.json",
            "plugin/plugin.json",
            "gemini-extension.json",
            ".mcp.json",
            "hooks/hooks.json",
            "hooks/hooks-cursor.json",
        ];
        let pkg_version = env!("CARGO_PKG_VERSION");
        for rel in manifests {
            let p = root.join(rel);
            assert!(p.is_file(), "missing manifest: {}", p.display());
            let raw = fs::read_to_string(&p)
                .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
            let val: serde_json::Value = serde_json::from_str(&raw)
                .unwrap_or_else(|e| panic!("invalid JSON in {rel}: {e}"));
            if let Some(v) = val.get("version").and_then(|x| x.as_str()) {
                assert_eq!(v, pkg_version, "version mismatch in {rel}");
            }
            if let Some(arr) = val.get("plugins").and_then(|x| x.as_array()) {
                for entry in arr {
                    if let Some(v) = entry.get("version").and_then(|x| x.as_str()) {
                        assert_eq!(v, pkg_version, "marketplace plugin version mismatch in {rel}");
                    }
                }
            }
        }
    }
}
