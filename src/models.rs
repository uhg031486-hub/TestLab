use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const LAB_DIR: &str = ".testlab";
pub const MANIFEST_FILE: &str = "lab.manifest.json";
pub const REGISTRY_FILE: &str = "registry.json";
pub const INVARIANTS_FILE: &str = "invariants.md";
pub const DOMAIN_RUBRIC_FILE: &str = "domain_rubric.json";
pub const RESEARCH_NOTES_FILE: &str = "research_notes.md";
pub const RESEARCH_CACHE_FILE: &str = "research_cache.json";
pub const STATE_FILE: &str = "state.json";
pub const AUDIT_LOG_FILE: &str = "audit.log";
pub const LAST_RUN_LOG_FILE: &str = "last_run.log";
pub const CHECKPOINT_FILE: &str = "checkpoint.json";
pub const ARCHIVE_FILE: &str = "archive.jsonl";
pub const CORPUS_DIR: &str = "corpus";
pub const GLOSSARY_FILE: &str = "glossary.json";
pub const REQUIREMENTS_FILE: &str = "requirements.json";
pub const FAMILIES_FILE: &str = "entity_families.json";
pub const CONTRACTS_FILE: &str = "contracts.json";
pub const STATE_MACHINES_FILE: &str = "state_machines.json";
pub const CHAMPIONS_FILE: &str = "champions.json";
pub const SECURITY_BASELINE_FILE: &str = "security_baseline.json";

fn default_wildcard() -> String {
    "*".to_string()
}

fn default_user_source() -> String {
    "user".to_string()
}

fn default_priority_must() -> String {
    "must".to_string()
}

fn default_tolerance() -> f64 {
    1e-6
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementMode {
    Enforce,
    Ask,
    Warn,
    Shadow,
}

impl Default for EnforcementMode {
    fn default() -> Self {
        Self::Enforce
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Facet {
    Happy,
    Boundary,
    Negative,
    StateOrder,
    DomainHazard,
    Invariant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestKind {
    Contract,
    Internal,
}

impl Default for TestKind {
    fn default() -> Self {
        Self::Contract
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CaseStatus {
    Red,
    Locked,
    Superseded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunTier {
    Fast,
    Regression,
    Stress,
    FailedOnly,
    Formal,
    Oracle,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TierCommands {
    pub fast: String,
    pub regression: String,
    pub stress: Option<String>,
    pub lint: Option<String>,
    #[serde(default)]
    pub formal: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RatchetFloor {
    pub level: u8,
    pub min_facets: usize,
    pub min_variants_per_case: usize,
    pub min_locked_cases: usize,
    pub min_assertions_total: usize,
    pub min_variants_executed: u64,
    pub peak_passed: usize,
}

impl Default for RatchetFloor {
    fn default() -> Self {
        Self {
            level: 1,
            min_facets: 2,
            min_variants_per_case: 3,
            min_locked_cases: 0,
            min_assertions_total: 0,
            min_variants_executed: 1_000,
            peak_passed: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectProfile {
    pub languages: Vec<String>,
    pub test_frameworks: Vec<String>,
    pub source_files: usize,
    pub source_loc: usize,
    pub test_files: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceModule {
    pub name: String,
    pub path: String,
    pub domain: String,
    pub commands: TierCommands,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LabManifest {
    pub schema_version: u32,
    pub project_name: String,
    pub domain: String,
    pub mode: EnforcementMode,
    pub brownfield: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub profile: ProjectProfile,
    pub commands: TierCommands,
    pub ratchet: RatchetFloor,
    #[serde(default)]
    pub strict_anti_cheat: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workspace_modules: Vec<WorkspaceModule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestCaseRecord {
    pub id: String,
    pub file: String,
    pub module_scope: String,
    pub kind: TestKind,
    pub status: CaseStatus,
    pub sha256: String,
    pub facets: Vec<Facet>,
    pub variant_count: usize,
    pub assertion_count: usize,
    pub summary: String,
    pub registered_at: DateTime<Utc>,
    pub locked_at: Option<DateTime<Utc>>,
    pub superseded_by: Option<String>,
    pub supersede_reason: Option<String>,
    #[serde(default)]
    pub requirement_ids: Vec<String>,
    #[serde(default)]
    pub entity_family: Option<String>,
    #[serde(default)]
    pub glossary_terms: Vec<String>,
}

impl Default for TestCaseRecord {
    fn default() -> Self {
        Self {
            id: String::new(),
            file: String::new(),
            module_scope: String::new(),
            kind: TestKind::Contract,
            status: CaseStatus::Red,
            sha256: String::new(),
            facets: Vec::new(),
            variant_count: 0,
            assertion_count: 0,
            summary: String::new(),
            registered_at: Utc::now(),
            locked_at: None,
            superseded_by: None,
            supersede_reason: None,
            requirement_ids: Vec::new(),
            entity_family: None,
            glossary_terms: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Registry {
    pub schema_version: u32,
    pub cases: Vec<TestCaseRecord>,
    pub invariants: Vec<InvariantEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvariantEntry {
    pub id: String,
    pub module_scope: String,
    pub rule: String,
    pub source: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp: DateTime<Utc>,
    pub action: String,
    pub case_id: Option<String>,
    pub detail: String,
    pub actor: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SessionState {
    pub dirty_code_edits: Vec<String>,
    pub last_edit_at: Option<DateTime<Utc>>,
    pub last_run_at: Option<DateTime<Utc>>,
    pub last_run_passed: Option<bool>,
    pub last_run_tier: Option<RunTier>,
    pub last_failed_ids: Vec<String>,
    pub module_hashes: BTreeMap<String, String>,
    pub last_variants_executed: u64,
    #[serde(default)]
    pub last_duration_ms: Option<u64>,
    #[serde(default)]
    pub peak_variants_per_sec: u64,
    #[serde(default)]
    pub peak_variants_per_sec_by_target: BTreeMap<String, u64>,
    #[serde(default)]
    pub last_enforced_edit_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub post_invoke_nudges_for_edit: u32,
    #[serde(default)]
    pub last_seen_steps: u64,
    #[serde(default)]
    pub last_rehydrated_at_steps: Option<u64>,
    #[serde(default)]
    pub total_runs: u64,
    #[serde(default)]
    pub last_domain_opt_run: u64,
    #[serde(default)]
    pub last_duration_by_tier: BTreeMap<String, u64>,
    #[serde(default)]
    pub last_stress_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_stress_passed: Option<bool>,
    #[serde(default)]
    pub last_oracle_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_oracle_passed: Option<bool>,
    #[serde(default)]
    pub seen_hub_finding_ids: Vec<String>,
    #[serde(default)]
    pub last_security_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_security_passed: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LabCheckpoint {
    pub task: String,
    pub active_modules: Vec<String>,
    pub pending_failures: Vec<String>,
    pub next_step: String,
    #[serde(default)]
    pub notes: Vec<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AdapterTerm {
    pub term: String,
    pub canonical_class: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub definition: String,
    #[serde(default)]
    pub validation_rules: Vec<String>,
    #[serde(default)]
    pub negative_examples: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HorizontalVariantTemplate {
    #[serde(default)]
    pub axis: String, // linguistic | terminology | boundary | structural | state_order | extreme
    pub pattern_name: String,
    pub base_input: String,
    #[serde(default)]
    pub variants: Vec<String>,
    pub expected_behavior: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExtremeScenario {
    pub id: String,
    pub title: String,
    pub trigger: String,
    #[serde(default)]
    pub absurd_input: serde_json::Value,
    pub expected_invariant: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AdapterEntityFamily {
    pub id: String,
    pub family_name: String,
    #[serde(default)]
    pub example_entities: Vec<String>,
    pub shared_invariant: String,
    #[serde(default)]
    pub anti_pattern_regex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DomainAdapter {
    pub id: String,
    pub display_name: String,
    pub description: String,
    pub detection_hints: Vec<String>,
    pub default_commands: TierCommands,
    pub required_invariants: Vec<String>,
    pub domain_hazards: Vec<String>,
    #[serde(default)]
    pub optimization_signals: Vec<String>,
    pub universal_checks: Vec<String>,
    pub default_min_variants: u64,
    #[serde(default)]
    pub terminology: Vec<AdapterTerm>,
    #[serde(default)]
    pub horizontal_variants: Vec<HorizontalVariantTemplate>,
    #[serde(default)]
    pub extreme_scenarios: Vec<ExtremeScenario>,
    #[serde(default)]
    pub entity_families: Vec<AdapterEntityFamily>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GlossaryTerm {
    pub term: String,
    pub canonical_class: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub definition: String,
    #[serde(default)]
    pub validation_rules: Vec<String>,
    #[serde(default)]
    pub negative_examples: Vec<String>,
    #[serde(default = "default_wildcard")]
    pub domain: String,
    #[serde(default = "default_user_source")]
    pub source: String, // "user" | "adapter:<id>"
    #[serde(default = "Utc::now")]
    pub created_at: DateTime<Utc>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GlossaryStore {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub terms: Vec<GlossaryTerm>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RequirementStatus {
    #[default]
    Active,
    Verified,
    Deprecated,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RequirementRecord {
    pub id: String,
    pub title: String,
    pub description: String,
    #[serde(default)]
    pub module_scopes: Vec<String>,
    #[serde(default)]
    pub linked_terms: Vec<String>,
    #[serde(default)]
    pub linked_case_ids: Vec<String>,
    #[serde(default)]
    pub linked_family_ids: Vec<String>,
    #[serde(default)]
    pub status: RequirementStatus,
    #[serde(default = "default_priority_must")]
    pub priority: String, // "must" | "should" | "edge"
    #[serde(default = "Utc::now")]
    pub created_at: DateTime<Utc>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RequirementsStore {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub requirements: Vec<RequirementRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PayloadAssertion {
    NonNegative { field: String },
    Positive { field: String },
    RequiredField { field: String },
    ForbiddenRegex { field: String, pattern: String },
    SumEquals {
        items_field: String,
        item_key: String,
        total_field: String,
        #[serde(default = "default_tolerance")]
        tolerance: f64,
    },
    MaxLength { field: String, max_chars: usize },
    MinLength { field: String, min_chars: usize },
    Range { field: String, min: f64, max: f64 },
    MonotonicNonDecreasing { array_field: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntityPayloadCase {
    pub entity: String,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EntityFamilyRule {
    pub id: String,
    pub family_name: String,
    pub origin_entity: String,
    #[serde(default)]
    pub covered_entities: Vec<String>,
    pub bug_pattern: String,
    pub invariant_rule: String,
    #[serde(default)]
    pub glossary_class: Option<String>,
    #[serde(default = "default_wildcard")]
    pub module_scope: String,
    #[serde(default)]
    pub forbidden_source_regex: Option<String>,
    #[serde(default)]
    pub require_all_entities_in_tests: bool,
    #[serde(default)]
    pub payload_assertions: Vec<PayloadAssertion>,
    #[serde(default)]
    pub sample_payloads: Vec<EntityPayloadCase>,
    #[serde(default)]
    pub requirement_ids: Vec<String>,
    #[serde(default = "Utc::now")]
    pub created_at: DateTime<Utc>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EntityFamilyStore {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub families: Vec<EntityFamilyRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResearchSource {
    pub title: String,
    pub url: String,
    pub finding: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainRubric {
    pub domain: String,
    pub display_name: String,
    pub invariants: Vec<String>,
    pub domain_hazards: Vec<String>,
    pub oracle_command: String,
    pub min_variants: u64,
    pub proprietary_offline: bool,
    pub research_sources: Vec<ResearchSource>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorpusEntry {
    pub id: String,
    pub target: String,
    pub seed: u64,
    pub minimal_input: serde_json::Value,
    pub failure_reason: String,
    pub frozen_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntiCheatViolation {
    pub file: String,
    pub line: usize,
    pub rule: String,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub file: String,
    pub assertions: usize,
    pub variants: usize,
    pub facets_detected: Vec<Facet>,
    pub violations: Vec<AntiCheatViolation>,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunFailure {
    pub test_name: String,
    pub location: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunSummary {
    pub status: String,
    pub tier: RunTier,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub variants_executed: u64,
    pub corpus_replayed: usize,
    pub cache_hits: usize,
    pub duration_ms: u64,
    pub ratchet: String,
    pub failures: Vec<RunFailure>,
    pub log_path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub optimization_hints: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unlocked_test_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MockCoverageReport {
    pub has_network_source_code: bool,
    pub is_network_domain: bool,
    pub total_test_files: usize,
    pub mocked_test_files: usize,
    pub real_or_contract_test_files: usize,
    pub mock_only_detected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StressSummary {
    pub status: String,
    pub target: String,
    pub seed: u64,
    pub variants_executed: u64,
    pub corpus_replayed: usize,
    pub failures_found: usize,
    pub frozen_new_corpus: usize,
    pub duration_ms: u64,
    pub variants_per_sec: u64,
    pub minimal_reproducer: Option<serde_json::Value>,
    pub failure_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub optimization_hints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResearchItem {
    pub title: String,
    pub url: String,
    pub snippet: String,
    pub provider: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResearchResult {
    pub query: String,
    pub cached: bool,
    pub providers_used: Vec<String>,
    pub items: Vec<ResearchItem>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContractInputType {
    Int {
        min: i64,
        max: i64,
    },
    Float {
        min: f64,
        max: f64,
    },
    Bool,
    String {
        #[serde(default)]
        min_len: usize,
        #[serde(default = "default_str_max")]
        max_len: usize,
    },
}

fn default_str_max() -> usize {
    32
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractParam {
    pub name: String,
    #[serde(flatten)]
    pub param_type: ContractInputType,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ContractStatus {
    #[default]
    Draft,
    BoundedVerified,
    SmtProven,
    Falsified,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractSample {
    pub inputs: serde_json::Value,
    pub result: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractSpec {
    pub id: String,
    pub target_symbol: String,
    #[serde(default = "default_wildcard")]
    pub module_scope: String,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub params: Vec<ContractParam>,
    #[serde(default)]
    pub requires: Vec<String>,
    #[serde(default)]
    pub ensures: Vec<String>,
    /// Optional pure reference/model expression computing `result` from `params`
    #[serde(default)]
    pub result_expr: Option<String>,
    /// Optional explicit sample traces (inputs -> result)
    #[serde(default)]
    pub samples: Vec<ContractSample>,
    /// Optional external verification command (receives TESTLAB_CONTRACT_BATCH_FILE)
    #[serde(default)]
    pub formal_command: Option<String>,
    #[serde(default)]
    pub requirement_ids: Vec<String>,
    #[serde(default)]
    pub status: ContractStatus,
    #[serde(default)]
    pub last_checked_variants: u64,
    #[serde(default)]
    pub last_counterexample: Option<serde_json::Value>,
    #[serde(default = "Utc::now")]
    pub created_at: DateTime<Utc>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ContractsStore {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub contracts: Vec<ContractSpec>,
}
