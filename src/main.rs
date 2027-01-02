use anyhow::Result;
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::io::Read;
use std::path::PathBuf;
use testlab::hook::{handle_hook, HostFormat};
use testlab::mcp::{audit_integrity, dispatch_tool, init_lab_with_options, run_mcp_stdio};
use testlab::models::{EnforcementMode, RunTier};
use testlab::research::search_web_hybrid;
use testlab::runner::{auto_lock_new_test_files, execute_run, format_delta_json};
use testlab::storage::{load_manifest, load_registry};
use testlab::stress::{run_builtin_stress, run_external_stress};

#[derive(Parser)]
#[command(name = "testlab", version, about = "Agent-agnostic Rust testing laboratory & MCP guardrails")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run MCP JSON-RPC 2.0 server over stdio
    Mcp,
    /// Handle agent lifecycle hooks (session-start, pre-tool, post-invoke)
    Hook {
        /// Hook event name: session-start | pre-tool | post-invoke
        event: String,
        /// Host format: auto | antigravity | claude-code
        #[arg(long, default_value = "auto")]
        host: String,
    },
    /// Direct CLI commands for humans & automation
    Cli {
        #[command(subcommand)]
        sub: CliSub,
    },
}

#[derive(Subcommand)]
enum CliSub {
    Init {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        domain: Option<String>,
        #[arg(long, default_value_t = false)]
        brownfield: bool,
        #[arg(long, default_value = "enforce")]
        mode: String,
        #[arg(long, default_value_t = false)]
        strict: bool,
        #[arg(long = "module")]
        modules: Vec<String>,
    },
    Status {
        #[arg(long, default_value = ".")]
        path: PathBuf,
    },
    Run {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long, default_value = "fast")]
        tier: String,
        #[arg(long)]
        variants: Option<u64>,
        #[arg(long, default_value_t = false)]
        auto_lock_new: bool,
        #[arg(long)]
        module: Option<String>,
        #[arg(long, default_value_t = false)]
        changed: bool,
        #[arg(long = "diff")]
        diff: Option<String>,
    },
    Audit {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long = "diff")]
        diff: Option<String>,
    },
    /// Generate a self-contained repository health scorecard (json | md | html)
    Report {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long, default_value = "md")]
        format: String,
        #[arg(long = "out")]
        out: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        osv: bool,
    },
    /// Install a lightweight TestLab git hook (pre-commit | pre-push)
    InstallGitHook {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long, default_value = "pre-commit")]
        kind: String,
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    Stress {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long, default_value = "core_invariants")]
        target: String,
        #[arg(long, default_value_t = 1_000_000)]
        variants: u64,
        #[arg(long, default_value_t = 0x517cc1b727220a95)]
        seed: u64,
        #[arg(long)]
        command: Option<String>,
    },
    Research {
        query: String,
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long, default_value_t = 5)]
        max_results: usize,
    },
    /// Manage domain glossary terminology
    Glossary {
        #[command(subcommand)]
        sub: GlossaryCmd,
    },
    /// Manage requirement traceability
    Req {
        #[command(subcommand)]
        sub: ReqCmd,
    },
    /// Manage cross-entity invariant families
    Family {
        #[command(subcommand)]
        sub: FamilyCmd,
    },
    /// Generate, fuzz, and inspect 6-axis horizontal variant corpora
    Corpus {
        #[command(subcommand)]
        sub: CorpusCmd,
    },
    /// Design-by-Contract (requires/ensures) and formal verification tier
    Contract {
        #[command(subcommand)]
        sub: ContractCmd,
    },
    /// Safe pure-Rust Mutation Testing ("who tests the tests?")
    Mutate {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long = "file")]
        target_files: Vec<String>,
        #[arg(long = "scope")]
        module_scope: Option<String>,
        #[arg(long = "cmd")]
        command: Option<String>,
        #[arg(long, default_value_t = 20)]
        max_mutants: usize,
        #[arg(long, default_value_t = 15_000)]
        timeout_ms: u64,
        #[arg(long, default_value_t = 0.0)]
        min_score: f64,
        #[arg(long, default_value_t = 0x517cc1b727220a95)]
        seed: u64,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Stateful Model-Based Fuzzing (ordered action traces + shrinking)
    Stateful {
        #[command(subcommand)]
        sub: StatefulCmd,
    },
    /// AI/RAG Red-Team & Regression Matrix
    Redteam {
        #[command(subcommand)]
        sub: RedteamCmd,
    },
    /// OpenAPI JSON/YAML Auto-Fuzzer
    Openapi {
        #[command(subcommand)]
        sub: OpenapiCmd,
    },
    /// Monotonic Performance/Size Champion Ratchet
    Optimize {
        #[command(subcommand)]
        sub: OptimizeCmd,
    },
    /// Global Cross-Session Findings & Lessons Hub
    Hub {
        #[command(subcommand)]
        sub: HubCmd,
    },
    /// Output Security Gate (secrets, archives, SARIF, canary leak, deps, permission ratchet)
    Security {
        #[command(subcommand)]
        sub: SecurityCmd,
    },
    /// Quant & Real-Tick Forex validation (tick hygiene, lookahead, cost stress/MC, PSR/DSR/PBO, fixed-point lot guard)
    Quant {
        #[command(subcommand)]
        sub: QuantCmd,
    },
}

#[derive(Subcommand)]
enum QuantCmd {
    AuditTicks {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value = "auto")]
        format: String,
        #[arg(long, default_value_t = 0.005)]
        max_jump_pct: f64,
        #[arg(long, default_value_t = 900)]
        max_gap_secs: i64,
    },
    ParseMt5Htm {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value_t = 99.0)]
        min_hq: f64,
        #[arg(long, default_value_t = 50)]
        min_trades: u64,
        #[arg(long, default_value_t = 45)]
        max_warmup_days: i64,
        #[arg(long, default_value_t = false)]
        with_deals: bool,
    },
    CheckSymbolSpec {
        #[arg(long)]
        custom_json: String,
        #[arg(long)]
        broker_json: String,
    },
    DiffParity {
        #[arg(long)]
        rust_pnl: f64,
        #[arg(long)]
        rust_dd: f64,
        #[arg(long)]
        mt5_pnl: Option<f64>,
        #[arg(long)]
        mt5_dd: Option<f64>,
        #[arg(long)]
        mt5_htm: Option<PathBuf>,
        #[arg(long, default_value_t = 15.0)]
        max_pnl_diff_pct: f64,
        #[arg(long, default_value_t = 2.0)]
        max_dd_diff_pct: f64,
    },
    StressPortfolio {
        #[arg(long = "file")]
        files: Vec<PathBuf>,
        #[arg(long, default_value_t = 10_000.0)]
        equity: f64,
        #[arg(long, default_value_t = 0.0)]
        swap_long_per_lot_night: f64,
        #[arg(long, default_value_t = 0.0)]
        swap_short_per_lot_night: f64,
        #[arg(long, default_value_t = 2)]
        triple_swap_day: u32,
        #[arg(long, default_value_t = false)]
        basket_mode: bool,
        #[arg(long, default_value_t = 50_000)]
        mc_iterations: usize,
        #[arg(long, default_value_t = 42)]
        seed: u64,
    },
    CheckLookahead {
        #[arg(long, default_value = ".")]
        path: PathBuf,
    },
    StressTrades {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value_t = 10_000.0)]
        equity: f64,
        #[arg(long, default_value_t = 1.5)]
        spread_mult: f64,
        #[arg(long, default_value_t = 0.5)]
        extra_slippage_pips: f64,
        #[arg(long, default_value_t = 10.0)]
        pip_value_per_lot: f64,
        #[arg(long, default_value_t = 100_000)]
        mc_iterations: usize,
        #[arg(long, default_value_t = 42)]
        seed: u64,
    },
    Stats {
        #[arg(long)]
        returns_json: Option<String>,
        #[arg(long)]
        returns_file: Option<PathBuf>,
        #[arg(long, default_value_t = 252.0)]
        periods_per_year: f64,
        #[arg(long, default_value_t = 1)]
        n_trials: usize,
        #[arg(long, default_value_t = 0.0)]
        benchmark_sr: f64,
    },
    Pbo {
        #[arg(long)]
        matrix_json: Option<String>,
        #[arg(long)]
        matrix_file: Option<PathBuf>,
        #[arg(long, default_value_t = 8)]
        blocks: usize,
    },
    CheckLot {
        #[arg(long)]
        symbol: String,
        #[arg(long)]
        lot: f64,
        #[arg(long)]
        price: f64,
        #[arg(long, default_value_t = 10_000.0)]
        equity: f64,
        #[arg(long, default_value_t = 0.01)]
        min_lot: f64,
        #[arg(long, default_value_t = 100.0)]
        max_lot: f64,
        #[arg(long, default_value_t = 0.01)]
        step: f64,
        #[arg(long)]
        contract_size: Option<f64>,
        #[arg(long)]
        tick_size: Option<f64>,
        #[arg(long, default_value_t = 100.0)]
        leverage: f64,
        #[arg(long, default_value_t = 50.0)]
        stop_out_pct: f64,
    },
}

#[derive(Subcommand)]
enum OptimizeCmd {
    Baseline {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        target: String,
        #[arg(long = "cmd")]
        command: String,
        #[arg(long)]
        artifact: Option<String>,
        #[arg(long, default_value_t = 5)]
        runs: usize,
        #[arg(long, default_value_t = 5.0)]
        min_gain_pct: f64,
        #[arg(long, default_value_t = 8.0)]
        noise_pct: f64,
    },
    Challenge {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        target: String,
    },
    Submit {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        target: String,
        #[arg(long = "cmd")]
        command: Option<String>,
        #[arg(long)]
        artifact: Option<String>,
        #[arg(long)]
        runs: Option<usize>,
        #[arg(long, default_value = "")]
        technique: String,
        #[arg(long = "attempts-json")]
        attempts_json: Option<String>,
    },
    List {
        #[arg(long, default_value = ".")]
        path: PathBuf,
    },
}

#[derive(Subcommand)]
enum HubCmd {
    Report {
        #[arg(long = "from", default_value = "cli")]
        from_project: String,
        #[arg(long = "target")]
        target_project: String,
        #[arg(long, default_value = "med")]
        severity: String,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        evidence: String,
        #[arg(long = "hub-dir")]
        hub_dir: Option<String>,
    },
    Inbox {
        #[arg(long = "target")]
        target_project: Option<String>,
        #[arg(long, default_value_t = false)]
        all: bool,
        #[arg(long = "hub-dir")]
        hub_dir: Option<String>,
    },
    Resolve {
        #[arg(long)]
        id: String,
        #[arg(long, default_value = "resolved")]
        resolution: String,
        #[arg(long = "hub-dir")]
        hub_dir: Option<String>,
    },
    Lesson {
        #[arg(long, default_value = "*")]
        domain: String,
        #[arg(long, default_value = "*")]
        stack: String,
        #[arg(long, default_value = "optimization")]
        kind: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        technique: String,
        #[arg(long = "gain", default_value = "")]
        measured_gain: String,
        #[arg(long = "source", default_value = "")]
        source_project: String,
        #[arg(long = "hub-dir")]
        hub_dir: Option<String>,
    },
    Lessons {
        #[arg(long)]
        domain: Option<String>,
        #[arg(long)]
        stack: Option<String>,
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long = "hub-dir")]
        hub_dir: Option<String>,
    },
    Sync {
        #[arg(long = "remote-dir")]
        remote_dir: Option<String>,
        #[arg(long = "url")]
        sync_url: Option<String>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long = "hub-dir")]
        hub_dir: Option<String>,
    },
}

#[derive(Subcommand)]
enum SecurityCmd {
    ScanOutput {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long = "target")]
        targets: Vec<String>,
        #[arg(long, default_value_t = false)]
        no_source: bool,
        #[arg(long, default_value_t = false)]
        strict: bool,
        #[arg(long = "sarif")]
        sarif: Option<String>,
        #[arg(long, default_value_t = false)]
        no_baseline: bool,
        #[arg(long = "diff")]
        diff: Option<String>,
    },
    /// Audit AI agent & MCP configs (SKILL.md, AGENTS.md, mcp.json, .cursor/rules/*)
    ScanAgent {
        #[arg(long, default_value = ".")]
        path: PathBuf,
    },
    /// Native OSV dependency vulnerability & copyleft license check (no external tools required)
    Osv {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long, default_value_t = false)]
        offline: bool,
    },
    CanaryCheck {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long = "target")]
        targets: Vec<String>,
        #[arg(long = "canary")]
        canaries: Vec<String>,
        #[arg(long)]
        command: Option<String>,
    },
    AuditDeps {
        #[arg(long, default_value = ".")]
        path: PathBuf,
    },
    Baseline {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long = "target")]
        targets: Vec<String>,
        #[arg(long, default_value_t = false)]
        no_source: bool,
    },
    Status {
        #[arg(long, default_value = ".")]
        path: PathBuf,
    },
}

#[derive(Subcommand)]
enum StatefulCmd {
    Preset {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        name: String,
    },
    List {
        #[arg(long, default_value = ".")]
        path: PathBuf,
    },
    Verify {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long, default_value_t = 500)]
        sequences: u64,
        #[arg(long, default_value_t = 20)]
        max_steps: usize,
        #[arg(long, default_value_t = 0x517cc1b727220a95)]
        seed: u64,
    },
}

#[derive(Subcommand)]
enum RedteamCmd {
    Generate {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long, default_value = "redteam")]
        name: String,
        #[arg(long, default_value_t = 40)]
        count: usize,
        #[arg(long, default_value_t = 0x517cc1b727220a95)]
        seed: u64,
    },
    Evaluate {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long = "cases-file")]
        cases_file: String,
        #[arg(long = "cmd")]
        command: Option<String>,
        #[arg(long, default_value_t = 10_000)]
        timeout_ms: u64,
    },
}

#[derive(Subcommand)]
enum OpenapiCmd {
    Inspect {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        spec: String,
    },
    Generate {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        spec: String,
        #[arg(long, default_value = "api")]
        name: String,
        #[arg(long, default_value_t = 50)]
        max_cases: usize,
        #[arg(long, default_value_t = 0x517cc1b727220a95)]
        seed: u64,
    },
    Fuzz {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        spec: String,
        #[arg(long = "base-url")]
        base_url: String,
        #[arg(long, default_value_t = 30)]
        max_cases: usize,
        #[arg(long, default_value_t = 5_000)]
        timeout_ms: u64,
        #[arg(long, default_value_t = 0x517cc1b727220a95)]
        seed: u64,
    },
}

#[derive(Subcommand)]
enum ContractCmd {
    Register {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long = "symbol")]
        target_symbol: String,
        #[arg(long = "scope", default_value = "*")]
        module_scope: String,
        #[arg(long)]
        lang: Option<String>,
        #[arg(long = "params-json")]
        params_json: Option<String>,
        #[arg(long = "req")]
        requires: Vec<String>,
        #[arg(long = "ens")]
        ensures: Vec<String>,
        #[arg(long = "result-expr")]
        result_expr: Option<String>,
        #[arg(long = "formal-cmd")]
        formal_command: Option<String>,
    },
    List {
        #[arg(long, default_value = ".")]
        path: PathBuf,
    },
    Verify {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        id: Option<String>,
        #[arg(long, default_value_t = 50_000)]
        variants: u64,
        #[arg(long, default_value_t = 0x517cc1b727220a95)]
        seed: u64,
        #[arg(long)]
        command: Option<String>,
    },
    Prove {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long)]
        tool: Option<String>,
    },
    Scaffold {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long)]
        lang: Option<String>,
    },
}

#[derive(Subcommand)]
enum GlossaryCmd {
    Register {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        term: String,
        #[arg(long = "class")]
        canonical_class: String,
        #[arg(long = "def")]
        definition: String,
        #[arg(long = "alias")]
        aliases: Vec<String>,
        #[arg(long = "rule")]
        validation_rules: Vec<String>,
        #[arg(long = "neg")]
        negative_examples: Vec<String>,
        #[arg(long)]
        domain: Option<String>,
    },
    Query {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        query: Option<String>,
        #[arg(long = "class")]
        canonical_class: Option<String>,
        #[arg(long, default_value_t = false)]
        full: bool,
    },
    Classify {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        text: String,
    },
    Seed {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        domain: Option<String>,
    },
    Delete {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        term: String,
    },
}

#[derive(Subcommand)]
enum ReqCmd {
    Register {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long)]
        title: String,
        #[arg(long = "desc")]
        description: String,
        #[arg(long = "scope")]
        module_scopes: Vec<String>,
        #[arg(long = "term")]
        linked_terms: Vec<String>,
        #[arg(long, default_value = "must")]
        priority: String,
    },
    Link {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long = "case")]
        case_id: Option<String>,
        #[arg(long = "family")]
        family_id: Option<String>,
        #[arg(long)]
        term: Option<String>,
    },
    Status {
        #[arg(long, default_value = ".")]
        path: PathBuf,
    },
    Verify {
        #[arg(long, default_value = ".")]
        path: PathBuf,
    },
}

#[derive(Subcommand)]
enum FamilyCmd {
    RecordBug {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long = "name")]
        family_name: String,
        #[arg(long = "origin")]
        origin_entity: String,
        #[arg(long = "bug")]
        bug_pattern: String,
        #[arg(long = "invariant")]
        invariant_rule: String,
        #[arg(long = "sibling")]
        covered_entities: Vec<String>,
        #[arg(long)]
        glossary_class: Option<String>,
        #[arg(long = "scope", default_value = "*")]
        module_scope: String,
        #[arg(long)]
        forbidden_regex: Option<String>,
        #[arg(long, default_value_t = false)]
        require_all_in_tests: bool,
        #[arg(long)]
        assertion_json: Vec<String>,
        #[arg(long)]
        sample_json: Vec<String>,
        #[arg(long = "req")]
        requirement_ids: Vec<String>,
    },
    AddEntity {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long)]
        entity: String,
        #[arg(long)]
        sample_json: Option<String>,
    },
    Verify {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        payload_json: Vec<String>,
    },
    Seed {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        domain: Option<String>,
    },
    List {
        #[arg(long, default_value = ".")]
        path: PathBuf,
    },
}

#[derive(Subcommand)]
enum CorpusCmd {
    Generate {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long)]
        domain: Option<String>,
        #[arg(long, default_value_t = 10_000)]
        count: u64,
        #[arg(long, default_value_t = 0x517cc1b727220a95)]
        seed: u64,
        #[arg(long, default_value_t = 64)]
        max_memory_mb: usize,
        #[arg(long, default_value_t = 30_000)]
        timeout_ms: u64,
        #[arg(long, default_value_t = 134_217_728)]
        max_file_bytes: u64,
    },
    Fuzz {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        file: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = "corpus_fuzz")]
        target: String,
        #[arg(long, default_value_t = 0x517cc1b727220a95)]
        seed: u64,
        #[arg(long, default_value_t = 64)]
        max_memory_mb: usize,
        #[arg(long, default_value_t = 30_000)]
        timeout_ms: u64,
        #[arg(long)]
        command: Option<String>,
    },
    Inspect {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        file: Option<String>,
        #[arg(long)]
        name: Option<String>,
    },
}

fn main() -> Result<()> {
    let builder = std::thread::Builder::new()
        .name("testlab-main".to_string())
        .stack_size(8 * 1024 * 1024);
    let handle = builder.spawn(run_main)?;
    match handle.join() {
        Ok(res) => res,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

fn run_main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Mcp => run_mcp_stdio(),
        Commands::Hook { event, host } => {
            let mut input = String::new();
            let _ = std::io::stdin().read_to_string(&mut input);
            let host_fmt = match host.to_lowercase().as_str() {
                "antigravity" | "agy" => HostFormat::Antigravity,
                "claude-code" | "claude" | "cursor" => HostFormat::ClaudeCode,
                _ => HostFormat::Auto,
            };
            let (output, code) = handle_hook(&event, host_fmt, &input);
            println!("{output}");
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        Commands::Cli { sub } => match sub {
            CliSub::Init { path, domain, brownfield, mode, strict, modules } => {
                let m = match mode.to_lowercase().as_str() {
                    "ask" => EnforcementMode::Ask,
                    "warn" => EnforcementMode::Warn,
                    "shadow" => EnforcementMode::Shadow,
                    _ => EnforcementMode::Enforce,
                };
                let res = init_lab_with_options(&path, domain.as_deref(), brownfield, m, strict, &modules)?;
                println!("{}", serde_json::to_string_pretty(&res)?);
                Ok(())
            }
            CliSub::Status { path } => {
                let m = load_manifest(&path)?;
                let r = load_registry(&path)?;
                let locked = r.cases.iter().filter(|c| c.status == testlab::models::CaseStatus::Locked).count();
                let out = serde_json::json!({
                    "project": m.project_name,
                    "domain": m.domain,
                    "mode": m.mode,
                    "level": m.ratchet.level,
                    "locked_cases": locked,
                    "invariants": r.invariants.len(),
                    "ratchet": m.ratchet,
                    "profile": m.profile
                });
                println!("{}", serde_json::to_string_pretty(&out)?);
                Ok(())
            }
            CliSub::Run { path, tier, variants, auto_lock_new, module, changed, diff } => {
                let t = match tier.to_lowercase().as_str() {
                    "regression" => RunTier::Regression,
                    "stress" => RunTier::Stress,
                    "failed_only" => RunTier::FailedOnly,
                    "formal" => RunTier::Formal,
                    "oracle" => RunTier::Oracle,
                    _ => RunTier::Fast,
                };
                if changed || diff.is_some() {
                    let changed_files = testlab::git_diff::changed_files_from_git(&path, diff.as_deref())?;
                    let plan = testlab::impact::select_impacted_tests(&path, &changed_files);
                    if !plan.fallback_all && plan.impacted_tests.is_empty() {
                        println!("{}", serde_json::to_string_pretty(&json!({
                            "status": "PASS",
                            "tier": tier,
                            "impact_mode": true,
                            "changed_files": plan.changed_files,
                            "impacted_tests": [],
                            "skipped_reason": "No tests impacted by changed files."
                        }))?);
                        return Ok(());
                    }
                    let mut summary = execute_run(&path, t, module.as_deref(), variants)?;
                    let mut v: Value = serde_json::from_str(&format_delta_json(&summary))?;
                    v["impact_plan"] = serde_json::to_value(&plan)?;
                    if auto_lock_new
                        && summary.status == "PASS"
                        && matches!(t, RunTier::Fast | RunTier::Regression | RunTier::FailedOnly)
                    {
                        let (locked, rejected) = auto_lock_new_test_files(&path)?;
                        if !locked.is_empty() {
                            v["auto_locked_files"] = json!(locked);
                        }
                        if !rejected.is_empty() {
                            v["auto_lock_rejected"] = json!(rejected);
                        }
                        summary.unlocked_test_files.clear();
                    }
                    println!("{v}");
                    if summary.status != "PASS" {
                        std::process::exit(1);
                    }
                    return Ok(());
                }
                let mut summary = execute_run(&path, t, module.as_deref(), variants)?;
                if auto_lock_new
                    && summary.status == "PASS"
                    && matches!(t, RunTier::Fast | RunTier::Regression | RunTier::FailedOnly)
                {
                    let (locked, rejected) = auto_lock_new_test_files(&path)?;
                    let reg = load_registry(&path)?;
                    let rem = testlab::scanner::find_unlocked_test_files(&path, &reg);
                    let rem_total = rem.len();
                    summary.unlocked_test_files = rem.into_iter().take(5).collect();
                    summary
                        .optimization_hints
                        .retain(|h| !h.starts_with("AUTO_LOCK_DRIFT:"));
                    if rem_total > 0 {
                        let preview = summary.unlocked_test_files.join(", ");
                        summary.optimization_hints.push(format!(
                            "AUTO_LOCK_DRIFT: {rem_total} passing test file(s) not locked in registry.json ({preview}). Lock via lab_register_case(lock: true) or lab_run(auto_lock_new: true)."
                        ));
                    }
                    let mut v: Value = serde_json::from_str(&format_delta_json(&summary))?;
                    if !locked.is_empty() {
                        v["auto_locked_files"] = json!(locked);
                    }
                    if !rejected.is_empty() {
                        v["auto_lock_rejected"] = json!(rejected);
                    }
                    println!("{v}");
                    return Ok(());
                }
                println!("{}", format_delta_json(&summary));
                if summary.status != "PASS" {
                    std::process::exit(1);
                }
                Ok(())
            }
            CliSub::Audit { path, diff } => {
                let mut res = audit_integrity(&path)?;
                if let Some(base_ref) = diff {
                    let changed = testlab::git_diff::changed_files_from_git(&path, Some(&base_ref))?;
                    let cset: std::collections::BTreeSet<String> = changed.iter().cloned().collect();
                    if let Some(arr) = res.get("anti_cheat_violations").and_then(|v| v.as_array()) {
                        let filt: Vec<Value> = arr
                            .iter()
                            .filter(|v| {
                                v.get("file")
                                    .and_then(|f| f.as_str())
                                    .map(|f| cset.contains(&f.replace('\\', "/")))
                                    .unwrap_or(false)
                            })
                            .cloned()
                            .collect();
                        let clean = filt.is_empty()
                            && res
                                .get("hash_mismatches")
                                .and_then(|h| h.as_array())
                                .map(|a| a.is_empty())
                                .unwrap_or(true);
                        res["anti_cheat_violations"] = Value::Array(filt);
                        res["diff_mode"] = json!(base_ref);
                        res["diff_files"] = json!(changed);
                        res["status"] = json!(if clean { "CLEAN" } else { "VIOLATIONS" });
                    }
                }
                println!("{}", serde_json::to_string_pretty(&res)?);
                if res.get("status").and_then(|v| v.as_str()) != Some("CLEAN") {
                    std::process::exit(1);
                }
                Ok(())
            }
            CliSub::Report { path, format, out, osv } => {
                let rep = testlab::report::generate_repo_report(&path, &format, out.as_deref(), osv)?;
                println!("{}", serde_json::to_string_pretty(&rep)?);
                Ok(())
            }
            CliSub::InstallGitHook { path, kind, force } => {
                let res = testlab::git_diff::install_git_hook(&path, &kind, force)?;
                println!("{}", serde_json::to_string_pretty(&res)?);
                Ok(())
            }
            CliSub::Stress { path, target, variants, seed, command } => {
                let res = if let Some(cmd) = command {
                    run_external_stress(&path, &cmd, &target, variants, seed)?
                } else {
                    run_builtin_stress(&path, &target, variants, seed)
                };
                println!("{}", serde_json::to_string_pretty(&res)?);
                if res.status != "PASS" {
                    std::process::exit(1);
                }
                Ok(())
            }
            CliSub::Research { query, path, max_results } => {
                let res = search_web_hybrid(Some(&path), &query, max_results, true);
                println!("{}", serde_json::to_string_pretty(&res)?);
                Ok(())
            }
            CliSub::Glossary { sub } => {
                let args = match sub {
                    GlossaryCmd::Register {
                        path,
                        term,
                        canonical_class,
                        definition,
                        aliases,
                        validation_rules,
                        negative_examples,
                        domain,
                    } => json!({
                        "path": path.to_string_lossy(),
                        "action": "register",
                        "term": term,
                        "canonical_class": canonical_class,
                        "definition": definition,
                        "aliases": aliases,
                        "validation_rules": validation_rules,
                        "negative_examples": negative_examples,
                        "domain": domain,
                    }),
                    GlossaryCmd::Query {
                        path,
                        query,
                        canonical_class,
                        full,
                    } => json!({
                        "path": path.to_string_lossy(),
                        "action": "query",
                        "query": query,
                        "canonical_class": canonical_class,
                        "brief": !full,
                    }),
                    GlossaryCmd::Classify { path, text } => json!({
                        "path": path.to_string_lossy(),
                        "action": "classify",
                        "text": text,
                    }),
                    GlossaryCmd::Seed { path, domain } => json!({
                        "path": path.to_string_lossy(),
                        "action": "seed_from_adapter",
                        "domain": domain,
                    }),
                    GlossaryCmd::Delete { path, term } => json!({
                        "path": path.to_string_lossy(),
                        "action": "delete",
                        "term": term,
                    }),
                };
                let raw = dispatch_tool("lab_glossary", &args)?;
                let v: Value = serde_json::from_str(&raw)?;
                println!("{}", serde_json::to_string_pretty(&v)?);
                Ok(())
            }
            CliSub::Req { sub } => {
                let (is_verify, args) = match sub {
                    ReqCmd::Register {
                        path,
                        id,
                        title,
                        description,
                        module_scopes,
                        linked_terms,
                        priority,
                    } => (
                        false,
                        json!({
                            "path": path.to_string_lossy(),
                            "action": "register",
                            "id": id,
                            "title": title,
                            "description": description,
                            "module_scopes": module_scopes,
                            "linked_terms": linked_terms,
                            "priority": priority,
                        }),
                    ),
                    ReqCmd::Link {
                        path,
                        id,
                        case_id,
                        family_id,
                        term,
                    } => (
                        false,
                        json!({
                            "path": path.to_string_lossy(),
                            "action": "link",
                            "id": id,
                            "case_id": case_id,
                            "family_id": family_id,
                            "term": term,
                        }),
                    ),
                    ReqCmd::Status { path } => (
                        false,
                        json!({
                            "path": path.to_string_lossy(),
                            "action": "status",
                        }),
                    ),
                    ReqCmd::Verify { path } => (
                        true,
                        json!({
                            "path": path.to_string_lossy(),
                            "action": "verify",
                        }),
                    ),
                };
                let raw = dispatch_tool("lab_requirement", &args)?;
                let v: Value = serde_json::from_str(&raw)?;
                println!("{}", serde_json::to_string_pretty(&v)?);
                if is_verify && v.get("status").and_then(|s| s.as_str()) != Some("PASS") {
                    std::process::exit(1);
                }
                Ok(())
            }
            CliSub::Family { sub } => {
                let (is_verify, args) = match sub {
                    FamilyCmd::RecordBug {
                        path,
                        id,
                        family_name,
                        origin_entity,
                        bug_pattern,
                        invariant_rule,
                        covered_entities,
                        glossary_class,
                        module_scope,
                        forbidden_regex,
                        require_all_in_tests,
                        assertion_json,
                        sample_json,
                        requirement_ids,
                    } => {
                        let assertions: Vec<Value> = assertion_json
                            .iter()
                            .map(|s| serde_json::from_str::<Value>(s))
                            .collect::<std::result::Result<_, _>>()?;
                        let samples: Vec<Value> = sample_json
                            .iter()
                            .map(|s| serde_json::from_str::<Value>(s))
                            .collect::<std::result::Result<_, _>>()?;
                        (
                            false,
                            json!({
                                "path": path.to_string_lossy(),
                                "action": "record_bug",
                                "id": id,
                                "family_name": family_name,
                                "origin_entity": origin_entity,
                                "bug_pattern": bug_pattern,
                                "invariant_rule": invariant_rule,
                                "covered_entities": covered_entities,
                                "glossary_class": glossary_class,
                                "module_scope": module_scope,
                                "forbidden_source_regex": forbidden_regex,
                                "require_all_entities_in_tests": require_all_in_tests,
                                "payload_assertions": assertions,
                                "sample_payloads": samples,
                                "requirement_ids": requirement_ids,
                            }),
                        )
                    }
                    FamilyCmd::AddEntity {
                        path,
                        id,
                        entity,
                        sample_json,
                    } => {
                        let sample: Option<Value> = match sample_json {
                            Some(s) => Some(serde_json::from_str(&s)?),
                            None => None,
                        };
                        (
                            false,
                            json!({
                                "path": path.to_string_lossy(),
                                "action": "add_entity",
                                "id": id,
                                "entity": entity,
                                "sample_payload": sample,
                            }),
                        )
                    }
                    FamilyCmd::Verify {
                        path,
                        id,
                        payload_json,
                    } => {
                        let payloads: Vec<Value> = payload_json
                            .iter()
                            .map(|s| serde_json::from_str::<Value>(s))
                            .collect::<std::result::Result<_, _>>()?;
                        (
                            true,
                            json!({
                                "path": path.to_string_lossy(),
                                "action": "verify",
                                "id": id,
                                "payloads": payloads,
                            }),
                        )
                    }
                    FamilyCmd::Seed { path, domain } => (
                        false,
                        json!({
                            "path": path.to_string_lossy(),
                            "action": "seed_from_adapter",
                            "domain": domain,
                        }),
                    ),
                    FamilyCmd::List { path } => (
                        false,
                        json!({
                            "path": path.to_string_lossy(),
                            "action": "list",
                        }),
                    ),
                };
                let raw = dispatch_tool("lab_entity_family", &args)?;
                let v: Value = serde_json::from_str(&raw)?;
                println!("{}", serde_json::to_string_pretty(&v)?);
                if is_verify && v.get("status").and_then(|s| s.as_str()) != Some("PASS") {
                    std::process::exit(1);
                }
                Ok(())
            }
            CliSub::Corpus { sub } => {
                let (is_fuzz, args) = match sub {
                    CorpusCmd::Generate {
                        path,
                        name,
                        domain,
                        count,
                        seed,
                        max_memory_mb,
                        timeout_ms,
                        max_file_bytes,
                    } => (
                        false,
                        json!({
                            "path": path.to_string_lossy(),
                            "action": "generate",
                            "name": name,
                            "domain": domain,
                            "count": count,
                            "seed": seed,
                            "max_memory_mb": max_memory_mb,
                            "timeout_ms": timeout_ms,
                            "max_file_bytes": max_file_bytes,
                        }),
                    ),
                    CorpusCmd::Fuzz {
                        path,
                        file,
                        name,
                        target,
                        seed,
                        max_memory_mb,
                        timeout_ms,
                        command,
                    } => (
                        true,
                        json!({
                            "path": path.to_string_lossy(),
                            "action": "fuzz",
                            "file": file,
                            "name": name,
                            "target": target,
                            "seed": seed,
                            "max_memory_mb": max_memory_mb,
                            "timeout_ms": timeout_ms,
                            "command": command,
                        }),
                    ),
                    CorpusCmd::Inspect { path, file, name } => (
                        false,
                        json!({
                            "path": path.to_string_lossy(),
                            "action": "inspect",
                            "file": file,
                            "name": name,
                        }),
                    ),
                };
                let raw = dispatch_tool("lab_corpus", &args)?;
                let v: Value = serde_json::from_str(&raw)?;
                println!("{}", serde_json::to_string_pretty(&v)?);
                if is_fuzz && v.get("status").and_then(|s| s.as_str()) != Some("PASS") {
                    std::process::exit(1);
                }
                Ok(())
            }
            CliSub::Contract { sub } => {
                let (check_pass, args) = match sub {
                    ContractCmd::Register {
                        path,
                        id,
                        target_symbol,
                        module_scope,
                        lang,
                        params_json,
                        requires,
                        ensures,
                        result_expr,
                        formal_command,
                    } => {
                        let params: Value = match params_json {
                            Some(s) => serde_json::from_str(&s)?,
                            None => json!([]),
                        };
                        (
                            false,
                            json!({
                                "path": path.to_string_lossy(),
                                "action": "register",
                                "id": id,
                                "target_symbol": target_symbol,
                                "module_scope": module_scope,
                                "language": lang,
                                "params": params,
                                "requires": requires,
                                "ensures": ensures,
                                "result_expr": result_expr,
                                "formal_command": formal_command,
                            }),
                        )
                    }
                    ContractCmd::List { path } => (
                        false,
                        json!({
                            "path": path.to_string_lossy(),
                            "action": "list",
                        }),
                    ),
                    ContractCmd::Verify {
                        path,
                        id,
                        variants,
                        seed,
                        command,
                    } => (
                        true,
                        json!({
                            "path": path.to_string_lossy(),
                            "action": "verify",
                            "id": id,
                            "variants": variants,
                            "seed": seed,
                            "command": command,
                        }),
                    ),
                    ContractCmd::Prove { path, id, tool } => (
                        false,
                        json!({
                            "path": path.to_string_lossy(),
                            "action": "prove",
                            "id": id,
                            "tool": tool,
                        }),
                    ),
                    ContractCmd::Scaffold { path, id, lang } => (
                        false,
                        json!({
                            "path": path.to_string_lossy(),
                            "action": "scaffold",
                            "id": id,
                            "language": lang,
                        }),
                    ),
                };
                let raw = dispatch_tool("lab_contract", &args)?;
                let v: Value = serde_json::from_str(&raw)?;
                println!("{}", serde_json::to_string_pretty(&v)?);
                if check_pass && v.get("status").and_then(|s| s.as_str()) != Some("PASS") {
                    std::process::exit(1);
                }
                Ok(())
            }
            CliSub::Mutate {
                path,
                target_files,
                module_scope,
                command,
                max_mutants,
                timeout_ms,
                min_score,
                seed,
                dry_run,
            } => {
                let raw = dispatch_tool(
                    "lab_mutate",
                    &json!({
                        "path": path.to_string_lossy(),
                        "target_files": target_files,
                        "module_scope": module_scope,
                        "command": command,
                        "max_mutants": max_mutants,
                        "timeout_ms": timeout_ms,
                        "min_score": min_score,
                        "seed": seed,
                        "dry_run": dry_run,
                    }),
                )?;
                let v: Value = serde_json::from_str(&raw)?;
                println!("{}", serde_json::to_string_pretty(&v)?);
                if v.get("status").and_then(|s| s.as_str()) == Some("WEAK_TESTS") {
                    std::process::exit(1);
                }
                Ok(())
            }
            CliSub::Stateful { sub } => {
                let (check_pass, args) = match sub {
                    StatefulCmd::Preset { path, name } => (
                        false,
                        json!({ "path": path.to_string_lossy(), "action": "preset", "preset": name }),
                    ),
                    StatefulCmd::List { path } => (
                        false,
                        json!({ "path": path.to_string_lossy(), "action": "list" }),
                    ),
                    StatefulCmd::Verify { path, id, sequences, max_steps, seed } => (
                        true,
                        json!({ "path": path.to_string_lossy(), "action": "verify", "id": id, "sequences": sequences, "max_steps": max_steps, "seed": seed }),
                    ),
                };
                let raw = dispatch_tool("lab_stateful", &args)?;
                let v: Value = serde_json::from_str(&raw)?;
                println!("{}", serde_json::to_string_pretty(&v)?);
                if check_pass && v.get("status").and_then(|s| s.as_str()) != Some("PASS") {
                    std::process::exit(1);
                }
                Ok(())
            }
            CliSub::Redteam { sub } => {
                let (check_pass, args) = match sub {
                    RedteamCmd::Generate { path, name, count, seed } => (
                        false,
                        json!({ "path": path.to_string_lossy(), "action": "generate", "name": name, "count": count, "seed": seed }),
                    ),
                    RedteamCmd::Evaluate { path, cases_file, command, timeout_ms } => (
                        true,
                        json!({ "path": path.to_string_lossy(), "action": "evaluate", "cases_file": cases_file, "command": command, "timeout_ms": timeout_ms }),
                    ),
                };
                let raw = dispatch_tool("lab_redteam", &args)?;
                let v: Value = serde_json::from_str(&raw)?;
                println!("{}", serde_json::to_string_pretty(&v)?);
                if check_pass && v.get("status").and_then(|s| s.as_str()) != Some("PASS") {
                    std::process::exit(1);
                }
                Ok(())
            }
            CliSub::Openapi { sub } => {
                let (check_pass, args) = match sub {
                    OpenapiCmd::Inspect { path, spec } => (
                        false,
                        json!({ "path": path.to_string_lossy(), "action": "inspect", "spec": spec }),
                    ),
                    OpenapiCmd::Generate { path, spec, name, max_cases, seed } => (
                        false,
                        json!({ "path": path.to_string_lossy(), "action": "generate", "spec": spec, "name": name, "max_cases": max_cases, "seed": seed }),
                    ),
                    OpenapiCmd::Fuzz { path, spec, base_url, max_cases, timeout_ms, seed } => (
                        true,
                        json!({ "path": path.to_string_lossy(), "action": "fuzz", "spec": spec, "base_url": base_url, "max_cases": max_cases, "timeout_ms": timeout_ms, "seed": seed }),
                    ),
                };
                let raw = dispatch_tool("lab_openapi", &args)?;
                let v: Value = serde_json::from_str(&raw)?;
                println!("{}", serde_json::to_string_pretty(&v)?);
                if check_pass && v.get("status").and_then(|s| s.as_str()) != Some("PASS") {
                    std::process::exit(1);
                }
                Ok(())
            }
            CliSub::Optimize { sub } => {
                let (check_fail, args) = match sub {
                    OptimizeCmd::Baseline { path, target, command, artifact, runs, min_gain_pct, noise_pct } => (
                        false,
                        json!({
                            "path": path.to_string_lossy(),
                            "action": "record_baseline",
                            "target": target,
                            "command": command,
                            "artifact_path": artifact,
                            "runs": runs,
                            "min_gain_pct": min_gain_pct,
                            "noise_pct": noise_pct
                        }),
                    ),
                    OptimizeCmd::Challenge { path, target } => (
                        false,
                        json!({ "path": path.to_string_lossy(), "action": "challenge", "target": target }),
                    ),
                    OptimizeCmd::Submit { path, target, command, artifact, runs, technique, attempts_json } => {
                        let attempts: Value = attempts_json
                            .as_deref()
                            .and_then(|s| serde_json::from_str(s).ok())
                            .unwrap_or_else(|| json!([]));
                        (
                            true,
                            json!({
                                "path": path.to_string_lossy(),
                                "action": "submit",
                                "target": target,
                                "command": command,
                                "artifact_path": artifact,
                                "runs": runs,
                                "technique": technique,
                                "attempts": attempts
                            }),
                        )
                    }
                    OptimizeCmd::List { path } => (
                        false,
                        json!({ "path": path.to_string_lossy(), "action": "list" }),
                    ),
                };
                let raw = dispatch_tool("lab_optimize", &args)?;
                let v: Value = serde_json::from_str(&raw)?;
                println!("{}", serde_json::to_string_pretty(&v)?);
                if check_fail
                    && matches!(
                        v.get("status").and_then(|s| s.as_str()),
                        Some("REGRESSION_BLOCKED") | Some("PARITY_UNPROVEN")
                    )
                {
                    std::process::exit(1);
                }
                Ok(())
            }
            CliSub::Hub { sub } => {
                let args = match sub {
                    HubCmd::Report { from_project, target_project, severity, title, evidence, hub_dir } => json!({
                        "action": "report",
                        "hub_dir": hub_dir,
                        "from_project": from_project,
                        "target_project": target_project,
                        "severity": severity,
                        "title": title,
                        "evidence": evidence
                    }),
                    HubCmd::Inbox { target_project, all, hub_dir } => json!({
                        "action": "inbox",
                        "hub_dir": hub_dir,
                        "target_project": target_project,
                        "include_resolved": all
                    }),
                    HubCmd::Resolve { id, resolution, hub_dir } => json!({
                        "action": "resolve",
                        "hub_dir": hub_dir,
                        "id": id,
                        "resolution": resolution
                    }),
                    HubCmd::Lesson { domain, stack, kind, title, technique, measured_gain, source_project, hub_dir } => json!({
                        "action": "publish_lesson",
                        "hub_dir": hub_dir,
                        "domain": domain,
                        "stack": stack,
                        "kind": kind,
                        "title": title,
                        "technique": technique,
                        "measured_gain": measured_gain,
                        "source_project": source_project
                    }),
                    HubCmd::Lessons { domain, stack, limit, hub_dir } => json!({
                        "action": "lessons",
                        "hub_dir": hub_dir,
                        "domain": domain,
                        "stack": stack,
                        "limit": limit
                    }),
                    HubCmd::Sync { remote_dir, sync_url, token, hub_dir } => json!({
                        "action": "sync",
                        "hub_dir": hub_dir,
                        "remote_dir": remote_dir,
                        "sync_url": sync_url,
                        "token": token
                    }),
                };
                let raw = dispatch_tool("lab_hub", &args)?;
                let v: Value = serde_json::from_str(&raw)?;
                println!("{}", serde_json::to_string_pretty(&v)?);
                Ok(())
            }
            CliSub::Quant { sub } => {
                let (failed, out_val) = match sub {
                    QuantCmd::AuditTicks {
                        file,
                        format,
                        max_jump_pct,
                        max_gap_secs,
                    } => {
                        let is_bin = format.eq_ignore_ascii_case("bin-v2")
                            || (format.eq_ignore_ascii_case("auto")
                                && file
                                    .extension()
                                    .and_then(|s| s.to_str())
                                    .map(|s| s.eq_ignore_ascii_case("bin"))
                                    .unwrap_or(false));
                        let r = if is_bin {
                            testlab::quant::audit_ticks_bin_v2(&file, max_jump_pct, max_gap_secs)?
                        } else {
                            testlab::quant::audit_ticks_csv(&file, max_jump_pct, max_gap_secs)?
                        };
                        (r.status == "FAIL", serde_json::to_value(r)?)
                    }
                    QuantCmd::ParseMt5Htm {
                        file,
                        min_hq,
                        min_trades,
                        max_warmup_days,
                        with_deals,
                    } => {
                        let mut r = testlab::quant::parse_mt5_htm(
                            &file,
                            min_hq,
                            min_trades,
                            max_warmup_days,
                        )?;
                        if !with_deals {
                            r.deals.clear();
                        }
                        (r.status == "FAIL", serde_json::to_value(r)?)
                    }
                    QuantCmd::CheckSymbolSpec {
                        custom_json,
                        broker_json,
                    } => {
                        let c: testlab::quant::SymbolSpec = serde_json::from_str(&custom_json)?;
                        let b: testlab::quant::SymbolSpec = serde_json::from_str(&broker_json)?;
                        let r = testlab::quant::check_symbol_spec_parity(&c, &b);
                        (r.status == "FAIL", serde_json::to_value(r)?)
                    }
                    QuantCmd::DiffParity {
                        rust_pnl,
                        rust_dd,
                        mt5_pnl,
                        mt5_dd,
                        mt5_htm,
                        max_pnl_diff_pct,
                        max_dd_diff_pct,
                    } => {
                        let (mp, md) = if let Some(hp) = mt5_htm {
                            let h = testlab::quant::parse_mt5_htm(&hp, 0.0, 0, 9999)?;
                            (h.net_profit, h.equity_dd_max_pct)
                        } else {
                            (
                                mt5_pnl.unwrap_or(0.0),
                                mt5_dd.unwrap_or(0.0),
                            )
                        };
                        let r = testlab::quant::diff_rust_vs_mt5_parity(
                            rust_pnl,
                            rust_dd,
                            mp,
                            md,
                            max_pnl_diff_pct,
                            max_dd_diff_pct,
                        );
                        (r.status == "FAIL", serde_json::to_value(r)?)
                    }
                    QuantCmd::StressPortfolio {
                        files,
                        equity,
                        swap_long_per_lot_night,
                        swap_short_per_lot_night,
                        triple_swap_day,
                        basket_mode,
                        mc_iterations,
                        seed,
                    } => {
                        let r = testlab::quant::stress_portfolio_csvs(
                            &files,
                            equity,
                            swap_long_per_lot_night,
                            swap_short_per_lot_night,
                            triple_swap_day,
                            basket_mode,
                            mc_iterations,
                            seed,
                        )?;
                        (false, serde_json::to_value(r)?)
                    }
                    QuantCmd::CheckLookahead { path } => {
                        let r = testlab::quant::check_lookahead_dir(&path)?;
                        (r.status == "FAIL", serde_json::to_value(r)?)
                    }
                    QuantCmd::StressTrades {
                        file,
                        equity,
                        spread_mult,
                        extra_slippage_pips,
                        pip_value_per_lot,
                        mc_iterations,
                        seed,
                    } => {
                        let r = testlab::quant::stress_trades_csv(
                            &file,
                            equity,
                            spread_mult,
                            extra_slippage_pips,
                            pip_value_per_lot,
                            mc_iterations,
                            seed,
                        )?;
                        (false, serde_json::to_value(r)?)
                    }
                    QuantCmd::Stats {
                        returns_json,
                        returns_file,
                        periods_per_year,
                        n_trials,
                        benchmark_sr,
                    } => {
                        let raw = if let Some(rf) = returns_file {
                            std::fs::read_to_string(rf)?
                        } else {
                            returns_json.unwrap_or_else(|| "[]".to_string())
                        };
                        let rets: Vec<f64> = serde_json::from_str(&raw)?;
                        let r = testlab::quant::compute_quant_stats(
                            &rets,
                            periods_per_year,
                            n_trials,
                            benchmark_sr,
                        )?;
                        (false, serde_json::to_value(r)?)
                    }
                    QuantCmd::Pbo { matrix_json, matrix_file, blocks } => {
                        let raw = if let Some(mf) = matrix_file {
                            std::fs::read_to_string(mf)?
                        } else {
                            matrix_json.unwrap_or_else(|| "[]".to_string())
                        };
                        let mat: Vec<Vec<f64>> = serde_json::from_str(&raw)?;
                        let r = testlab::quant::compute_cpcv_pbo(&mat, blocks)?;
                        (r.pbo >= 0.5, serde_json::to_value(r)?)
                    }
                    QuantCmd::CheckLot {
                        symbol,
                        lot,
                        price,
                        equity,
                        min_lot,
                        max_lot,
                        step,
                        contract_size,
                        tick_size,
                        leverage,
                        stop_out_pct,
                    } => {
                        let (def_cs, def_ts) = testlab::quant::default_contract_and_tick(&symbol);
                        let spec = testlab::quant::LotSpec {
                            symbol,
                            volume_min: min_lot,
                            volume_max: max_lot,
                            volume_step: step,
                            contract_size: contract_size.unwrap_or(def_cs),
                            tick_size: tick_size.unwrap_or(def_ts),
                            leverage,
                        };
                        let r = testlab::quant::check_symbol_lot_and_margin(
                            lot,
                            price,
                            equity,
                            stop_out_pct,
                            &spec,
                        );
                        (!r.valid, serde_json::to_value(r)?)
                    }
                };
                println!("{}", serde_json::to_string_pretty(&out_val)?);
                if failed {
                    std::process::exit(1);
                }
                Ok(())
            }
            CliSub::Security { sub } => {
                let mut diff_ref_opt: Option<String> = None;
                let mut diff_path_opt: Option<PathBuf> = None;
                let args = match sub {
                    SecurityCmd::ScanOutput {
                        path,
                        targets,
                        no_source,
                        strict,
                        sarif,
                        no_baseline,
                        diff,
                    } => {
                        let eff_targets = if let Some(ref dref) = diff {
                            diff_ref_opt = Some(dref.clone());
                            diff_path_opt = Some(path.clone());
                            let changed = testlab::git_diff::changed_files_from_git(&path, Some(dref))?;
                            if changed.is_empty() {
                                println!("{}", serde_json::to_string_pretty(&json!({
                                    "status": "PASS",
                                    "diff_mode": dref,
                                    "changed_files": [],
                                    "blocking_count": 0,
                                    "warning_count": 0,
                                    "findings": [],
                                    "warnings": []
                                }))?);
                                return Ok(());
                            }
                            changed
                        } else {
                            targets
                        };
                        json!({
                            "path": path.to_string_lossy(),
                            "action": "scan_output",
                            "targets": eff_targets,
                            "include_source": !no_source,
                            "strict": if strict { Value::Bool(true) } else { Value::Null },
                            "sarif_path": sarif,
                            "enforce_baseline": !no_baseline
                        })
                    }
                    SecurityCmd::ScanAgent { path } => json!({
                        "path": path.to_string_lossy(),
                        "action": "scan_agent"
                    }),
                    SecurityCmd::Osv { path, offline } => json!({
                        "path": path.to_string_lossy(),
                        "action": "osv",
                        "targets": if offline { vec!["--offline"] } else { vec![] }
                    }),
                    SecurityCmd::CanaryCheck {
                        path,
                        targets,
                        canaries,
                        command,
                    } => json!({
                        "path": path.to_string_lossy(),
                        "action": "canary_check",
                        "targets": targets,
                        "canaries": canaries,
                        "command": command
                    }),
                    SecurityCmd::AuditDeps { path } => json!({
                        "path": path.to_string_lossy(),
                        "action": "audit_deps"
                    }),
                    SecurityCmd::Baseline {
                        path,
                        targets,
                        no_source,
                    } => json!({
                        "path": path.to_string_lossy(),
                        "action": "baseline",
                        "targets": targets,
                        "include_source": !no_source
                    }),
                    SecurityCmd::Status { path } => json!({
                        "path": path.to_string_lossy(),
                        "action": "status"
                    }),
                };
                let raw = dispatch_tool("lab_security", &args)?;
                let mut v: Value = serde_json::from_str(&raw)?;
                if let (Some(dref), Some(dpath)) = (diff_ref_opt.as_deref(), diff_path_opt.as_deref()) {
                    if let Ok(lines_map) = testlab::git_diff::changed_lines_from_git(dpath, Some(dref)) {
                        if !lines_map.is_empty() {
                            if let Some(arr) = v.get("findings").and_then(|x| x.as_array()) {
                                let filt: Vec<Value> = arr
                                    .iter()
                                    .filter(|f| {
                                        let fp = f.get("file").and_then(|s| s.as_str()).unwrap_or("");
                                        let ln = f.get("line").and_then(|n| n.as_u64()).unwrap_or(0) as usize;
                                        match lines_map.get(&fp.replace('\\', "/")) {
                                            Some(set) => ln == 0 || set.contains(&ln),
                                            None => true,
                                        }
                                    })
                                    .cloned()
                                    .collect();
                                let cnt = filt.len();
                                v["findings"] = Value::Array(filt);
                                v["blocking_count"] = json!(cnt);
                                v["status"] = json!(if cnt == 0 { "PASS" } else { "FAIL" });
                            }
                        }
                    }
                    v["diff_mode"] = json!(dref);
                }
                println!("{}", serde_json::to_string_pretty(&v)?);
                if v.get("status").and_then(|s| s.as_str()) == Some("FAIL") {
                    std::process::exit(1);
                }
                Ok(())
            }
        },
    }
}
