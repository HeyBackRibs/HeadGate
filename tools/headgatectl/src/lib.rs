pub mod gate;
pub mod ledger;
pub mod policy;
pub mod preflight;
pub mod prepare;
pub mod review_ops;
pub mod util;
pub use {
    gate as evaluate_gate, gate as reconcile, policy as budget, policy as classify, policy as ownership,
    policy as parity,
};

use policy::{cmd_check_runtime_deps, plan_budget, BudgetInput};
use preflight::run_preflight;
use prepare::{build_context_from_env, run_prepare};
use review_ops::*;
use std::{env, path::PathBuf, process};

const HELP: &str = "headgatectl — Deterministic policy, preflight, budget, and gate CLI for HeadGate\nUsage: headgatectl [--github-output <PATH>] <COMMAND> [ARGS...]\n\nCommands:\n  prepare | budget-plan | gate apply | preflight | build-context | evaluate-gate |\n  reconcile | check-runtime-deps | parity | gh-guard | submit-review |\n  submit-preflight | prepare-git-refs | review | finalize\n";
const ZERO_ARGS: &str = "prepare|build-context|evaluate-gate|reconcile|submit-preflight|prepare-git-refs|finalize";

fn parse_flags<'a>(rest: &[&'a str], bools: &str, vals: &str) -> Result<Vec<(&'a str, &'a str)>, String> {
    let has = |spec: &str, f: &str| !spec.is_empty() && spec.split('|').any(|s| s == f);
    let (mut out, mut it) = (Vec::new(), rest.iter().copied());
    while let Some(f) = it.next() {
        if has(bools, f) {
            out.push((f, "1"));
        } else if has(vals, f) {
            out.push((f, it.next().ok_or_else(|| format!("{f} requires a value"))?));
        } else {
            return Err(format!("unknown flag {f}"));
        }
    }
    Ok(out)
}
fn fg<'a>(fl: &[(&'a str, &'a str)], k: &str) -> Option<&'a str> {
    fl.iter().rfind(|&&(f, _)| f == k).map(|&(_, v)| v)
}
pub fn run() -> Result<(), String> {
    run_args(&env::args().skip(1).collect::<Vec<_>>())
}
pub fn run_args(raw: &[String]) -> Result<(), String> {
    if raw.is_empty() || matches!(raw[0].as_str(), "-h" | "--help" | "help") {
        print!("{HELP}");
        return Ok(());
    }
    if matches!(raw[0].as_str(), "-V" | "--version") {
        println!("headgatectl {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let (mut out, mut args, mut it, mut gh_guard) = (None, Vec::with_capacity(raw.len()), raw.iter(), false);
    while let Some(a) = it.next() {
        if !gh_guard && a == "--github-output" {
            out = Some(PathBuf::from(it.next().ok_or("--github-output requires a value")?));
        } else if !gh_guard && a.starts_with("--github-output=") {
            out = Some(PathBuf::from(&a[16..]));
        } else {
            gh_guard |= args.is_empty() && a == "gh-guard";
            args.push(a.as_str());
        }
    }
    let (cmd, rest) = (*args.first().ok_or("subcommand required")?, &args[1..]);
    if cmd != "gh-guard" && rest.iter().any(|&a| matches!(a, "-h" | "--help")) {
        print!("{HELP}");
        return Ok(());
    }
    util::ensure(
        !ZERO_ARGS.split('|').any(|c| c == cmd) || rest.is_empty(),
        format!("unexpected arguments: {}", rest.join(" ")),
    )?;
    match cmd {
        "prepare" => run_prepare(out),
        "budget-plan" => {
            let f = parse_flags(rest, "--has-go|--has-frontend", "--mode|--risk-tier|--review-files|--skipped-files|--security-files|--diff-lines|--resolved-features|--min-complexity|--provider|--model-override")?;
            let (has, s) = (|k| fg(&f, k).is_some(), |k, d: &str| fg(&f, k).unwrap_or(d).into());
            let num =
                |k| fg(&f, k).map(|v| v.parse().map_err(|e| format!("{k}: {e}"))).transpose().map(|v| v.unwrap_or(0));
            let bi = BudgetInput {
                mode: s("--mode", "gate"),
                risk_tier: s("--risk-tier", "unclassified"),
                review_files: num("--review-files")?,
                skipped_files: num("--skipped-files")?,
                security_files: num("--security-files")?,
                diff_lines: num("--diff-lines")?,
                has_go: has("--has-go"),
                has_frontend: has("--has-frontend"),
                resolved_features: s("--resolved-features", "{}"),
                min_complexity: s("--min-complexity", ""),
                provider: s("--provider", "anthropic"),
                model_override: s("--model-override", ""),
            };
            let plan = plan_budget(bi)?;
            println!("{}", plan.to_json()?);
            if let Some(p) = util::resolve_output_path(out) {
                util::append_str(p, &plan.outputs()).map_err(|e| e.to_string())?;
            }
            Ok(())
        }
        "gate" if rest == ["apply"] => gate::run_gate_apply_with_reviews(out, None),
        "gate" => Err("usage: headgatectl gate apply".into()),
        "preflight" => {
            let f = parse_flags(rest, "", "--path|--paths-file|--budget-ms")?;
            let paths = f.iter().filter(|&&(k, _)| k == "--path").map(|&(_, v)| PathBuf::from(v)).collect();
            let ms = fg(&f, "--budget-ms").map(|s| s.parse().map_err(|e| format!("{e}"))).transpose()?.unwrap_or(5000);
            println!("{}", run_preflight(paths, fg(&f, "--paths-file").map(PathBuf::from), ms)?.to_json()?);
            Ok(())
        }
        "build-context" => build_context_from_env(true, true, false).map(|_| ()),
        "evaluate-gate" => gate::cmd_evaluate_gate(out),
        "reconcile" => gate::cmd_reconcile(),
        "check-runtime-deps" => {
            cmd_check_runtime_deps(PathBuf::from(fg(&parse_flags(rest, "", "--root")?, "--root").unwrap_or(".")), out)
        }
        "parity" => {
            let dir =
                PathBuf::from(fg(&parse_flags(rest, "", "--fixtures")?, "--fixtures").ok_or("--fixtures is required")?);
            println!("{}", policy::run_parity(&dir).map_err(|e| e.to_string()).and_then(|v| util::json_pretty(&v))?);
            Ok(())
        }
        "gh-guard" => process::exit(cmd_gh_guard(
            &rest.strip_prefix(&["--"]).unwrap_or(rest).iter().map(|s| (*s).into()).collect::<Vec<_>>(),
        )),
        "submit-review" => {
            let f = parse_flags(rest, "--body-stdin|--empty-findings|--no-inline", "--event|--body-file")?;
            let (has, bf) = (|k| fg(&f, k).is_some(), fg(&f, "--body-file").map(PathBuf::from));
            let res = cmd_submit_review(
                fg(&f, "--event").ok_or("--event is required")?,
                bf.as_deref(),
                has("--body-stdin"),
                has("--empty-findings"),
                has("--no-inline"),
            );
            res.unwrap_or_else(|e| {
                eprintln!("::error::HeadGate review submission failed: {e}");
                process::exit(65);
            });
            Ok(())
        }
        "submit-preflight" => cmd_submit_preflight(out),
        "prepare-git-refs" => cmd_prepare_git_refs(),
        "review" => {
            let f = parse_flags(rest, "--sample|--dry-run|--json", "--provider|--model|--risk-tier|--file")?;
            let files: Vec<String> = f.iter().filter(|&&(k, _)| k == "--file").map(|&(_, v)| v.into()).collect();
            let (has, fl) = (|k| fg(&f, k).is_some(), |k| fg(&f, k).unwrap_or(""));
            cmd_review(
                has("--sample"),
                has("--dry-run"),
                has("--json"),
                fl("--provider"),
                fl("--model"),
                fl("--risk-tier"),
                &files,
            )
        }
        "finalize" => cmd_finalize(out),
        other => Err(format!("unknown subcommand {other} (run --help)")),
    }
}
