use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::{env, fs};

static SEQ: AtomicU64 = AtomicU64::new(0);
fn hg() -> Command {
    Command::new(env!("CARGO_BIN_EXE_headgatectl"))
}
fn run(envs: &[(&str, &str)], args: &[&str], input: Option<&str>) -> Output {
    let mut c = hg();
    for &(k, v) in envs {
        c.env(k, v);
    }
    let Some(data) = input else { return c.args(args).output().unwrap() };
    let mut ch = c.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    ch.stdin.as_mut().unwrap().write_all(data.as_bytes()).unwrap();
    ch.wait_with_output().unwrap()
}
fn tmp(l: &str) -> PathBuf {
    env::temp_dir().join(format!("hg-it-{l}-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)))
}
fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn jp(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

#[test]
fn help_lists_unified_subcommands() {
    let out = run(&[], &["--help"], None);
    let s = String::from_utf8_lossy(&out.stdout);
    let cmds = "prepare|budget-plan|gate|preflight|build-context|evaluate-gate|reconcile|check-runtime-deps|parity|gh-guard|submit-review|submit-preflight|prepare-git-refs|review|finalize";
    assert!(out.status.success() && cmds.split('|').all(|c| s.contains(c)));
}
#[test]
fn budget_plan_supports_providers_modes_and_escalation_floor() {
    let out_file = tmp("budget-out");
    let of = out_file.to_str().unwrap();
    let args: Vec<&str> = ["--github-output", of, "budget-plan"]
        .into_iter()
        .chain("--mode gate --risk-tier R1 --review-files 4 --diff-lines 400 --has-go --provider xai".split(' '))
        .collect();
    let out = run(&[], &args, None);
    let (j, kv) = (jp(&String::from_utf8_lossy(&out.stdout)), fs::read_to_string(&out_file).unwrap());
    let _ = fs::remove_file(&out_file);
    assert!(
        out.status.success()
            && (j["review_route"].as_str(), j["model"].as_str()) == (Some("fast-review"), Some("grok-4.3"))
    );
    assert!(
        kv.contains("provider=xai\n")
            && kv.contains("model=grok-4.3\n")
            && !run(&[], &["budget-plan", "--mode", "invalid"], None).status.success()
    );
}
#[test]
fn preflight_and_review_sample_detect_go_findings() {
    let dir = tmp("go-sample");
    fs::create_dir_all(&dir).unwrap();
    let sample = dir.join("payment_sample.go");
    fs::write(&sample, "package payment\nfunc f(db *sql.DB, id string) {\n\t_ = fmt.Sprintf(\"SELECT * FROM t WHERE id='%s'\", id)\n\t_ = http.Client{}\n\t_ = \"http://payments.internal/v1\"\n}\n").unwrap();
    let out = run(&[], &["preflight", "--path", sample.to_str().unwrap()], None);
    let _ = fs::remove_dir_all(&dir);
    let rep = jp(&String::from_utf8_lossy(&out.stdout));
    let rules: Vec<&str> = rep["findings"].as_array().unwrap().iter().filter_map(|f| f["rule_id"].as_str()).collect();
    assert!(out.status.success() && rep["status"].as_str() == Some("completed_with_findings"));
    assert!(["SEC-SQL-001", "GO-HTTP-001", "GOSEC-HTTP-001"].iter().all(|r| rules.contains(r)));
    let dry = run(&[], &["review", "--sample", "--dry-run", "--json"], None);
    let dj = jp(&String::from_utf8_lossy(&dry.stdout));
    assert!(dry.status.success() && (dj["mode"].as_str(), dj["riskTier"].as_str()) == (Some("dry-run"), Some("R3")));
    assert!(
        !dj["preflight"]["findings"].as_array().unwrap().is_empty()
            && dj["diff"].as_str().is_some_and(|d| d.contains("diff --git"))
    );
}
#[test]
fn gate_apply_evaluate_gate_build_context_and_reconcile_work() {
    let (out_p, ctx) = (tmp("gate-apply"), tmp("ctx.md"));
    let reviews = r#"[{"state":"APPROVED","submitted_at":"2026-04-24T11:00:00Z","commit_id":"abc123","user":{"login":"headgate-code-reviewer[bot]","type":"Bot"},"body":"```json-reconciliation\n{\"pr\":42,\"head_sha\":\"abc123\",\"reconciliation_failed\":false,\"entries\":[]}\n```"}]"#;
    let b = [("GITHUB_REPOSITORY", "o/r"), ("PR_NUMBER", "42"), ("HEAD_SHA", "abc123")];
    let ga = [b[0], b[1], b[2], ("SHOULD_REVIEW", "true"), ("OPT_IN", "false")];
    assert!(run(&ga, &["gate", "apply"], None).status.success());
    let ev_envs = [
        b[0],
        b[1],
        b[2],
        ("RISK_TIER", "R1"),
        ("AUTO_APPROVE_TIERS", r#"["R0","R1","R2"]"#),
        ("HUMAN_REVIEW_TIERS", r#"["R3"]"#),
        ("REVIEWS_JSON", reviews),
    ];
    let ev = run(&ev_envs, &["--github-output", out_p.to_str().unwrap(), "evaluate-gate"], None);
    let kv = fs::read_to_string(&out_p).unwrap();
    let _ = fs::remove_file(&out_p);
    assert!(ev.status.success() && kv.contains("state=success\n") && kv.contains("mirror=approve\n"));
    fs::write(&ctx, "base\n").unwrap();
    let th = r#"{"data":{"repository":{"pullRequest":{"reviewThreads":{"nodes":[]}}}}}"#;
    let bc_envs = [
        b[0],
        b[1],
        b[2],
        ("CONTEXT_FILE", ctx.to_str().unwrap()),
        ("REVIEWS_JSON", reviews),
        ("COMMENTS_JSON", "[]"),
        ("THREADS_JSON", th),
    ];
    assert!(
        run(&bc_envs, &["build-context"], None).status.success()
            && fs::read_to_string(&ctx).unwrap().contains("### Prior HeadGate Context")
    );
    let _ = fs::remove_file(&ctx);
    assert!(run(&[b[0], b[1], b[2], ("REVIEWS_JSON", "[]")], &["reconcile"], None).status.success());
}
#[test]
fn check_runtime_deps_passes_repo_and_flags_violations() {
    assert!(run(&[], &["check-runtime-deps", "--root", root().to_str().unwrap()], None).status.success());
    let bad = tmp("bad-repo");
    fs::create_dir_all(bad.join(".github/workflows")).unwrap();
    fs::write(
        bad.join(".github/workflows/headgate.yml"),
        "jobs:\n  r:\n    uses: example-org/shared/.github/workflows/headgate-review.yml@main\n",
    )
    .unwrap();
    let res = run(&[], &["check-runtime-deps", "--root", bad.to_str().unwrap()], None);
    let _ = fs::remove_dir_all(&bad);
    assert!(!res.status.success());
}
#[test]
fn gh_guard_rejects_unvalid_or_r3_approve_with_exit_65() {
    let payload = json!({"commit_id": "abc123", "event": "APPROVE", "body": "## Verdict: Ship It\n\n<!-- headgate-findings-ledger {\"schema_version\":1,\"repository\":\"o/r\",\"pr_number\":42,\"head_sha\":\"abc123\",\"findings\":[]} -->"}).to_string();
    let envs = [
        ("HEADGATE_REAL_GH", "true"),
        ("GITHUB_REPOSITORY", "o/r"),
        ("PR_NUMBER", "42"),
        ("HEAD_SHA", "abc123"),
        ("RISK_TIER", "R3"),
    ];
    let args = ["gh-guard", "--", "api", "repos/o/r/pulls/42/reviews", "--method", "POST", "--input", "-"];
    assert_eq!(run(&envs, &args, Some(&payload)).status.code(), Some(65));
}
#[cfg(unix)]
#[test]
fn submit_review_posts_inline_comments_and_falls_back_on_422() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tmp("mock-gh-inline");
    fs::create_dir_all(&dir).unwrap();
    let (mock_gh, rec_ok, rec_422) = (dir.join("gh"), dir.join("ok.jsonl"), dir.join("fb.jsonl"));
    fs::write(&mock_gh, "#!/usr/bin/env bash\nset -euo pipefail\n[ \"${1:-}\" = \"api\" ] && [ \"${2:-}\" = \"repos/o/r/pulls/42/files\" ] && { printf '%s\\n' '[{\"filename\":\"a.go\",\"patch\":\"@@ -4,5 +4,3 @@\\n c4\\n+new5\\n+new6\\n-old5\\n-old6\\n-old7\\n-gone8\\n\"}]' | jq -s .; exit 0; }\n[ \"${1:-}\" = \"api\" ] && [ \"${2:-}\" = \"graphql\" ] && { printf '{\"data\":{\"repository\":{\"pullRequest\":{\"reviewThreads\":{\"nodes\":[]}}}}}\\n'; exit 0; }\nif [ \"${1:-}\" = \"api\" ] && [ \"${2:-}\" = \"repos/o/r/pulls/42/reviews\" ]; then\n  cat >> \"$HG_REC_FILE\"\n  if [ \"${HG_FAIL_422:-0}\" = \"1\" ] && [ ! -f \"$HG_FAIL_FLAG\" ]; then touch \"$HG_FAIL_FLAG\"; echo \"HTTP 422 Unprocessable Entity: Line could not be resolved\" >&2; exit 1; fi\n  printf '{\"id\":99}\\n'; exit 0\nfi\nexit 1\n").unwrap();
    fs::set_permissions(&mock_gh, fs::Permissions::from_mode(0o755)).unwrap();
    let path_env = format!("{}:{}", dir.display(), env::var("PATH").unwrap_or_default());
    let mk_f = |id: &str, cat: &str, sev: &str, s: u64, e: u64, ev: &str, fix: &str| json!({"id": id, "category": cat, "severity": sev, "confidence": "high", "source_detector": "fast-structured-markdown", "location": {"path": "a.go", "start_line": s, "end_line": e}, "evidence": ev, "suggested_fix": fix, "suggestion": {"applicability": "non_committable_guidance", "state": "withheld", "accepted": null}, "duplicate_group": null, "publish_decision": "summary"});
    let ledger = json!({"schema_version": 1, "repository": "o/r", "pr_number": 42, "head_sha": "abc123", "findings": [mk_f("F-RIGHT", "correctness", "high", 5, 6, "Missing err check. Consequence: Silent failure.", "Return err."), mk_f("F-LEFT", "security", "critical", 8, 8, "Removed guard on old line 8.", "Keep check.")]});
    let body =
        format!("## Verdict: Needs Work | Risk: R2\n\n## Findings\n\n<!-- headgate-findings-ledger {ledger} -->");
    let sub = |rec: &Path, fail: bool, flag: &Path| {
        let envs = [
            ("PATH", &*path_env),
            ("GITHUB_REPOSITORY", "o/r"),
            ("PR_NUMBER", "42"),
            ("HEAD_SHA", "abc123"),
            ("RISK_TIER", "R2"),
            ("HG_REC_FILE", rec.to_str().unwrap()),
            ("HG_FAIL_422", if fail { "1" } else { "0" }),
            ("HG_FAIL_FLAG", flag.to_str().unwrap()),
        ];
        run(&envs, &["submit-review", "--event", "REQUEST_CHANGES", "--body-stdin"], Some(&body))
    };
    let out_ok = sub(&rec_ok, false, &dir.join("u.flag"));
    assert!(out_ok.status.success(), "stderr: {}", String::from_utf8_lossy(&out_ok.stderr));
    let cmts = jp(fs::read_to_string(&rec_ok).unwrap().lines().next().unwrap())["comments"].as_array().unwrap().clone();
    assert_eq!(
        (cmts.len(), cmts[0]["path"].as_str(), cmts[0]["line"].as_u64(), cmts[0]["side"].as_str()),
        (2, Some("a.go"), Some(8), Some("LEFT"))
    );
    assert_eq!(
        (cmts[1]["start_line"].as_u64(), cmts[1]["line"].as_u64(), cmts[1]["side"].as_str()),
        (Some(5), Some(6), Some("RIGHT"))
    );
    let out_422 = sub(&rec_422, true, &dir.join("422.flag"));
    let posts: Vec<Value> = fs::read_to_string(&rec_422).unwrap().lines().map(jp).collect();
    let _ = fs::remove_dir_all(&dir);
    assert!(
        out_422.status.success()
            && posts.len() == 2
            && posts[0]["comments"].is_array()
            && posts[1].get("comments").is_none()
    );
    let b1 = posts[1]["body"].as_str().unwrap();
    assert!(b1.contains("### Findings") && b1.contains("F-RIGHT"));
}
