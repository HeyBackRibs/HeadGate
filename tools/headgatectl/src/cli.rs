use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "headgatectl",
    version,
    about = "Deterministic policy, preflight, budget, and gate CLI for HeadGate code reviews"
)]
pub struct Cli {
    #[arg(long, global = true, value_name = "PATH")]
    pub github_output: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Clone, Debug, Subcommand)]
pub enum Command {
    Prepare,
    BudgetPlan {
        #[arg(long, default_value = "gate")]
        mode: String,
        #[arg(long, default_value = "unclassified")]
        risk_tier: String,
        #[arg(long, default_value_t = 0)]
        review_files: usize,
        #[arg(long, default_value_t = 0)]
        skipped_files: usize,
        #[arg(long, default_value_t = 0)]
        security_files: usize,
        #[arg(long, default_value_t = 0)]
        diff_lines: usize,
        #[arg(long, default_value_t = false)]
        has_go: bool,
        #[arg(long, default_value_t = false)]
        has_frontend: bool,
        #[arg(long, default_value = "{}")]
        resolved_features: String,
        #[arg(long, default_value = "")]
        min_complexity: String,
        #[arg(long, default_value = "anthropic")]
        provider: String,
        #[arg(long, default_value = "")]
        model_override: String,
    },
    Gate {
        #[command(subcommand)]
        command: GateCommand,
    },
    Preflight {
        #[arg(long = "path", value_name = "PATH")]
        paths: Vec<PathBuf>,
        #[arg(long, value_name = "PATH")]
        paths_file: Option<PathBuf>,
        #[arg(long, default_value_t = 5000)]
        budget_ms: u64,
    },
    BuildContext,
    EvaluateGate,
    CleanupStaleReviews,
    Reconcile,
    CheckRuntimeDeps {
        #[arg(long, value_name = "PATH", default_value = ".")]
        root: PathBuf,
    },
    Parity {
        #[arg(long, value_name = "DIR")]
        fixtures: PathBuf,
    },
    GhGuard {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    SubmitReview {
        #[arg(long)]
        event: String,
        #[arg(long, value_name = "PATH")]
        body_file: Option<PathBuf>,
        #[arg(long)]
        body_base64: Option<String>,
        #[arg(long, default_value_t = false)]
        body_stdin: bool,
        #[arg(long, default_value_t = false)]
        empty_findings: bool,
        #[arg(long, default_value_t = false)]
        no_inline: bool,
    },
    SubmitPreflight,
    EnsureReview {
        #[arg(long, default_value_t = false)]
        probe: bool,
    },
    Ledger,
    RecoverReview,
    RecordSecurityPass,
    PrepareGitRefs,
    TestWiring,
    Review {
        #[arg(long, default_value_t = false)]
        sample: bool,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
        #[arg(long, default_value = "")]
        provider: String,
        #[arg(long, default_value = "")]
        model: String,
        #[arg(long, default_value = "")]
        risk_tier: String,
        #[arg(long = "file", value_name = "PATH")]
        files: Vec<String>,
    },
}

#[derive(Clone, Debug, Subcommand)]
pub enum GateCommand {
    Apply,
}

impl Command {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Prepare => "prepare",
            Self::BudgetPlan { .. } => "budget-plan",
            Self::Gate { .. } => "gate",
            Self::Preflight { .. } => "preflight",
            Self::BuildContext => "build-context",
            Self::EvaluateGate => "evaluate-gate",
            Self::CleanupStaleReviews => "cleanup-stale-reviews",
            Self::Reconcile => "reconcile",
            Self::CheckRuntimeDeps { .. } => "check-runtime-deps",
            Self::Parity { .. } => "parity",
            Self::GhGuard { .. } => "gh-guard",
            Self::SubmitReview { .. } => "submit-review",
            Self::SubmitPreflight => "submit-preflight",
            Self::EnsureReview { .. } => "ensure-review",
            Self::Ledger => "ledger",
            Self::RecoverReview => "recover-review",
            Self::RecordSecurityPass => "record-security-pass",
            Self::PrepareGitRefs => "prepare-git-refs",
            Self::TestWiring => "test-wiring",
            Self::Review { .. } => "review",
        }
    }
}
