use crate::budget::{plan_budget, BudgetInput};
use crate::cleanup_stale_reviews::{input_from_env as cleanup_env, run_cleanup};
use crate::cli::{Cli, Command, GateCommand};
use crate::evaluate_gate::{evaluate_gate, input_from_env as gate_env};
use crate::github_output::{append_outputs, resolve_output_path};
use crate::parity::run_parity;
use crate::preflight::{run_preflight, PreflightOptions};
use crate::prepare::{build_context_from_env, run_prepare};
use crate::reconcile::{input_from_env as reconcile_env, run_and_print as run_reconcile};
use crate::review_ops::{
    cmd_ensure_review, cmd_gh_guard, cmd_ledger, cmd_prepare_git_refs, cmd_record_security_pass, cmd_recover_review,
    cmd_review, cmd_submit_preflight, cmd_submit_review, cmd_test_wiring,
};
use crate::runtime_deps::check_runtime_dependencies;
use crate::workflow::run_gate_apply;
use clap::Parser;
use std::fmt;
use std::path::PathBuf;

#[derive(Debug, Eq, PartialEq)]
pub struct CommandResult {
    pub command: &'static str,
    pub status: &'static str,
    pub message: &'static str,
}
impl CommandResult {
    pub fn outputs(&self) -> Vec<(String, String)> {
        vec![
            ("command".into(), self.command.into()),
            ("status".into(), self.status.into()),
            ("message".into(), self.message.into()),
        ]
    }
}

#[derive(Debug)]
pub struct HeadgatectlError(pub String);
impl fmt::Display for HeadgatectlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for HeadgatectlError {}
fn err_map<E: fmt::Display>(e: E) -> HeadgatectlError {
    HeadgatectlError(e.to_string())
}

pub fn run() -> Result<(), HeadgatectlError> {
    let cli = Cli::parse();
    let print_done = matches!(cli.command, Command::CheckRuntimeDeps { .. });
    let result = run_command(cli.command, cli.github_output)?;
    if print_done {
        println!("headgatectl {} completed with status {}", result.command, result.status);
    }
    Ok(())
}

pub fn run_command(command: Command, github_output: Option<PathBuf>) -> Result<CommandResult, HeadgatectlError> {
    let ok = |command, status, message| Ok(CommandResult { command, status, message });
    match command {
        Command::Prepare => {
            run_prepare(github_output).map_err(err_map)?;
            ok("prepare", "completed", "review context prepared")
        }
        Command::BudgetPlan {
            mode,
            risk_tier,
            review_files,
            skipped_files,
            security_files,
            diff_lines,
            has_go,
            has_frontend,
            resolved_features,
            min_complexity,
            provider,
            model_override,
        } => {
            let plan = plan_budget(BudgetInput {
                mode,
                risk_tier,
                review_files,
                skipped_files,
                security_files,
                diff_lines,
                has_go,
                has_frontend,
                resolved_features,
                min_complexity,
                provider,
                model_override,
            })
            .map_err(err_map)?;
            println!("{}", plan.to_json().map_err(err_map)?);
            if let Some(p) = resolve_output_path(github_output) {
                append_outputs(p, &plan.outputs()).map_err(err_map)?;
            }
            ok("budget-plan", "completed", "review budget planned")
        }
        Command::Gate { command: GateCommand::Apply } => {
            run_gate_apply(github_output).map_err(err_map)?;
            ok("gate apply", "completed", "gate applied")
        }
        Command::Preflight { paths, paths_file, budget_ms } => {
            let rep = run_preflight(PreflightOptions { paths, paths_file, budget_ms }).map_err(err_map)?;
            println!("{}", rep.to_json().map_err(err_map)?);
            ok("preflight", rep.status, "deterministic preflight completed")
        }
        Command::Parity { fixtures } => {
            let res = run_parity(&fixtures).map_err(err_map)?;
            println!("{}", res.to_json().map_err(err_map)?);
            ok("parity", "passed", "golden fixtures matched headgatectl parity contract")
        }
        Command::EvaluateGate => {
            let d = evaluate_gate(&gate_env().map_err(err_map)?);
            if let Some(w) = &d.warning {
                println!("::warning::HeadGate gate: {w}");
            }
            println!(
                "::notice::HeadGate gate decision: reason={} state={} headgate={} blockers={}",
                d.reason, d.state, d.headgate_state, d.active_blockers
            );
            if let Some(p) = resolve_output_path(github_output) {
                append_outputs(p, &d.outputs()).map_err(err_map)?;
            } else {
                for (k, v) in d.outputs() {
                    println!("{k}={v}");
                }
            }
            ok("evaluate-gate", "completed", "gate evaluated")
        }
        Command::CleanupStaleReviews => {
            let res = run_cleanup(&cleanup_env().map_err(err_map)?).map_err(err_map)?;
            let joined = if res.dismissed.is_empty() {
                "none".into()
            } else {
                res.dismissed.iter().map(u64::to_string).collect::<Vec<_>>().join(", ")
            };
            println!("::notice::Dismissed stale github-actions reviews: {joined}");
            ok("cleanup-stale-reviews", "completed", "stale reviews cleaned")
        }
        Command::BuildContext => {
            build_context_from_env(true, true, false).map_err(err_map)?;
            ok("build-context", "completed", "prior context built")
        }
        Command::Reconcile => {
            run_reconcile(&reconcile_env().map_err(err_map)?).map_err(err_map)?;
            ok("reconcile", "completed", "review threads reconciled")
        }
        Command::CheckRuntimeDeps { root } => {
            let rep = check_runtime_dependencies(&root).map_err(err_map)?;
            for v in &rep.violations {
                eprintln!("{}:{}: {}\n{}", v.file, v.line, v.message, v.matched);
            }
            if let Some(p) = resolve_output_path(github_output) {
                let mut outs = CommandResult {
                    command: "check-runtime-deps",
                    status: rep.status,
                    message: if rep.passed() {
                        "HeadGate runtime dependency guard passed"
                    } else {
                        "Forbidden HeadGate runtime dependency references found"
                    },
                }
                .outputs();
                outs.extend(rep.outputs());
                append_outputs(p, &outs).map_err(err_map)?;
            }
            if !rep.passed() {
                return Err(HeadgatectlError(format!(
                    "HeadGate runtime dependency guard failed with {} violation(s)",
                    rep.violations.len()
                )));
            }
            println!("HeadGate runtime dependency guard passed.");
            ok("check-runtime-deps", "passed", "HeadGate runtime dependency guard passed")
        }
        Command::GhGuard { args } => std::process::exit(cmd_gh_guard(&args)),
        Command::SubmitReview { event, body_file, body_base64, body_stdin, empty_findings, no_inline } => {
            cmd_submit_review(
                &event,
                body_file.as_deref(),
                body_base64.as_deref(),
                body_stdin,
                empty_findings,
                no_inline,
            )
            .map_err(|e| {
                eprintln!("::error::HeadGate review submission failed: {e}");
                std::process::exit(65);
            })?;
            ok("submit-review", "completed", "review submitted")
        }
        Command::SubmitPreflight => {
            cmd_submit_preflight(github_output).map_err(HeadgatectlError)?;
            ok("submit-preflight", "completed", "preflight review handled")
        }
        Command::EnsureReview { probe } => std::process::exit(cmd_ensure_review(probe)),
        Command::Ledger => {
            cmd_ledger().map_err(HeadgatectlError)?;
            ok("ledger", "completed", "findings ledger generated")
        }
        Command::RecoverReview => std::process::exit(cmd_recover_review()),
        Command::RecordSecurityPass => {
            cmd_record_security_pass();
            ok("record-security-pass", "completed", "security pass checked")
        }
        Command::PrepareGitRefs => {
            cmd_prepare_git_refs().map_err(HeadgatectlError)?;
            ok("prepare-git-refs", "completed", "git refs prepared")
        }
        Command::TestWiring => {
            cmd_test_wiring();
            ok("test-wiring", "completed", "test wiring analyzed")
        }
        Command::Review { sample, dry_run, json, provider, model, risk_tier, files } => {
            cmd_review(sample, dry_run, json, &provider, &model, &risk_tier, &files).map_err(HeadgatectlError)?;
            ok("review", "completed", "local review completed")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn command_result_outputs_shape() {
        assert_eq!(CommandResult { command: "prepare", status: "completed", message: "ok" }.outputs().len(), 3);
    }
}
