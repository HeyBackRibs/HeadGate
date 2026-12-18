use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);
fn headgatectl() -> Command {
    Command::new(env!("CARGO_BIN_EXE_headgatectl"))
}
fn tmp_path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "headgatectl-it-{label}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ))
}
fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn help_lists_unified_subcommands() {
    let out = headgatectl().arg("--help").output().unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    for cmd in [
        "prepare",
        "budget-plan",
        "gate",
        "preflight",
        "build-context",
        "evaluate-gate",
        "cleanup-stale-reviews",
        "reconcile",
        "check-runtime-deps",
        "parity",
        "gh-guard",
        "submit-review",
        "submit-preflight",
        "ensure-review",
        "ledger",
        "recover-review",
        "record-security-pass",
        "prepare-git-refs",
        "test-wiring",
        "review",
    ] {
        assert!(s.contains(cmd), "missing subcommand {cmd}");
    }
}

#[test]
fn budget_plan_supports_providers_modes_and_escalation_floor() {
    let out_file = tmp_path("budget-out");
    let out = headgatectl()
        .args([
            "--github-output",
            out_file.to_str().unwrap(),
            "budget-plan",
            "--mode",
            "gate",
            "--risk-tier",
            "R1",
            "--review-files",
            "4",
            "--diff-lines",
            "400",
            "--has-go",
            "--provider",
            "xai",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!((json["review_route"].as_str(), json["model"].as_str()), (Some("fast-review"), Some("grok-4.3")));
    let kv = fs::read_to_string(&out_file).unwrap();
    let _ = fs::remove_file(&out_file);
    assert!(kv.contains("provider=xai\n") && kv.contains("model=grok-4.3\n"));
    assert!(!headgatectl().args(["budget-plan", "--mode", "invalid"]).output().unwrap().status.success());
}

#[test]
fn preflight_and_review_sample_detect_go_findings() {
    let dir = tmp_path("go-sample");
    fs::create_dir_all(&dir).unwrap();
    let sample = dir.join("payment_sample.go");
    fs::write(&sample, "package payment\nfunc f(db *sql.DB, id string) {\n\t_ = fmt.Sprintf(\"SELECT * FROM t WHERE id='%s'\", id)\n\t_ = http.Client{}\n\t_ = \"http://payments.internal/v1\"\n}\n").unwrap();
    let out = headgatectl().args(["preflight", "--path", sample.to_str().unwrap()]).output().unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert!(out.status.success());
    let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(rep["status"].as_str(), Some("completed_with_findings"));
    let rules: Vec<&str> = rep["findings"].as_array().unwrap().iter().filter_map(|f| f["rule_id"].as_str()).collect();
    assert!(rules.contains(&"SEC-SQL-001") && rules.contains(&"GO-HTTP-001") && rules.contains(&"GOSEC-HTTP-001"));

    let dry = headgatectl().args(["review", "--sample", "--dry-run", "--json"]).output().unwrap();
    assert!(dry.status.success());
    let dj: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!((dj["mode"].as_str(), dj["riskTier"].as_str()), (Some("dry-run"), Some("R3")));
    assert!(
        !dj["preflight"]["findings"].as_array().unwrap().is_empty()
            && dj["diff"].as_str().is_some_and(|d| d.contains("diff --git"))
    );
}

#[test]
fn gate_apply_evaluate_gate_build_context_and_reconcile_work() {
    let out_p = tmp_path("gate-apply");
    let reviews = r#"[{"state":"APPROVED","submitted_at":"2026-04-24T11:00:00Z","commit_id":"abc123","user":{"login":"headgate-code-reviewer[bot]","type":"Bot"},"body":"```json-reconciliation\n{\"pr\":42,\"head_sha\":\"abc123\",\"reconciliation_failed\":false,\"entries\":[]}\n```"}]"#;
    assert!(headgatectl()
        .env("GITHUB_REPOSITORY", "o/r")
        .env("PR_NUMBER", "42")
        .env("HEAD_SHA", "abc123")
        .env("SHOULD_REVIEW", "true")
        .env("OPT_IN", "false")
        .args(["gate", "apply"])
        .output()
        .unwrap()
        .status
        .success());
    let ev = headgatectl()
        .env("GITHUB_REPOSITORY", "o/r")
        .env("PR_NUMBER", "42")
        .env("HEAD_SHA", "abc123")
        .env("RISK_TIER", "R1")
        .env("AUTO_APPROVE_TIERS", r#"["R0","R1","R2"]"#)
        .env("HUMAN_REVIEW_TIERS", r#"["R3"]"#)
        .env("REVIEWS_JSON", reviews)
        .args(["--github-output", out_p.to_str().unwrap(), "evaluate-gate"])
        .output()
        .unwrap();
    assert!(ev.status.success());
    let kv = fs::read_to_string(&out_p).unwrap();
    let _ = fs::remove_file(&out_p);
    assert!(kv.contains("state=success\n") && kv.contains("mirror=approve\n"));

    let ctx = tmp_path("ctx.md");
    fs::write(&ctx, "base\n").unwrap();
    let bc = headgatectl()
        .env("CONTEXT_FILE", &ctx)
        .env("GITHUB_REPOSITORY", "o/r")
        .env("PR_NUMBER", "42")
        .env("HEAD_SHA", "abc123")
        .env("REVIEWS_JSON", reviews)
        .env("COMMENTS_JSON", "[]")
        .env("THREADS_JSON", r#"{"data":{"repository":{"pullRequest":{"reviewThreads":{"nodes":[]}}}}}"#)
        .arg("build-context")
        .output()
        .unwrap();
    assert!(bc.status.success());
    let ctx_s = fs::read_to_string(&ctx).unwrap();
    let _ = fs::remove_file(&ctx);
    assert!(ctx_s.contains("### Prior HeadGate Context"));
    assert!(headgatectl()
        .env("GITHUB_REPOSITORY", "o/r")
        .env("PR_NUMBER", "42")
        .env("HEAD_SHA", "abc123")
        .env("REVIEWS_JSON", "[]")
        .arg("reconcile")
        .output()
        .unwrap()
        .status
        .success());
}

#[test]
fn check_runtime_deps_passes_repo_and_flags_violations() {
    assert!(headgatectl()
        .args(["check-runtime-deps", "--root", repo_root().to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let bad = tmp_path("bad-repo");
    fs::create_dir_all(bad.join(".github/workflows")).unwrap();
    fs::write(
        bad.join(".github/workflows/headgate.yml"),
        "jobs:\n  r:\n    uses: example-org/shared/.github/workflows/headgate-review.yml@main\n",
    )
    .unwrap();
    let res = headgatectl().args(["check-runtime-deps", "--root", bad.to_str().unwrap()]).output().unwrap();
    let _ = fs::remove_dir_all(&bad);
    assert!(!res.status.success());
}

#[test]
fn gh_guard_rejects_unvalid_or_r3_approve_with_exit_65() {
    let payload = serde_json::json!({
        "commit_id": "abc123", "event": "APPROVE",
        "body": "## Verdict: Ship It\n\n<!-- headgate-findings-ledger {\"schema_version\":1,\"repository\":\"o/r\",\"pr_number\":42,\"head_sha\":\"abc123\",\"findings\":[]} -->"
    }).to_string();
    let out = headgatectl()
        .env("HEADGATE_REAL_GH", "true")
        .env("GITHUB_REPOSITORY", "o/r")
        .env("PR_NUMBER", "42")
        .env("HEAD_SHA", "abc123")
        .env("RISK_TIER", "R3")
        .args(["gh-guard", "--", "api", "repos/o/r/pulls/42/reviews", "--method", "POST", "--input", "-"])
        .stdin(Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            use std::io::Write;
            c.stdin.as_mut().unwrap().write_all(payload.as_bytes()).unwrap();
            c.wait_with_output()
        })
        .unwrap();
    assert_eq!(out.status.code(), Some(65));
}

#[cfg(unix)]
#[test]
fn submit_review_posts_inline_comments_and_falls_back_on_422() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let dir = tmp_path("mock-gh-inline");
    fs::create_dir_all(&dir).unwrap();
    let mock_gh = dir.join("gh");
    let rec_ok = dir.join("ok.jsonl");
    let rec_422 = dir.join("fb.jsonl");
    fs::write(
        &mock_gh,
        r#"#!/usr/bin/env bash
set -euo pipefail
if [ "${1:-}" = "api" ] && [ "${2:-}" = "repos/o/r/pulls/42/files" ]; then
  printf '%s\n' '[[{"filename":"a.go","patch":"@@ -4,5 +4,3 @@\n c4\n+new5\n+new6\n-old5\n-old6\n-old7\n-gone8\n"}]]'
  exit 0
fi
if [ "${1:-}" = "api" ] && [ "${2:-}" = "graphql" ]; then
  printf '{"data":{"repository":{"pullRequest":{"reviewThreads":{"nodes":[]}}}}}\n'
  exit 0
fi
if [ "${1:-}" = "api" ] && [ "${2:-}" = "repos/o/r/pulls/42/reviews" ]; then
  body=$(cat)
  printf '%s\n' "$body" >> "$HG_REC_FILE"
  if [ "${HG_FAIL_422:-0}" = "1" ] && [ ! -f "$HG_FAIL_FLAG" ]; then
    touch "$HG_FAIL_FLAG"
    echo "HTTP 422 Unprocessable Entity: Line could not be resolved" >&2
    exit 1
  fi
  printf '{"id":99}\n'
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
    )
    .unwrap();
    fs::set_permissions(&mock_gh, fs::Permissions::from_mode(0o755)).unwrap();

    let path_env = format!("{}:{}", dir.display(), std::env::var("PATH").unwrap_or_default());
    let b64_ledger = serde_json::json!({
        "schema_version": 1, "repository": "o/r", "pr_number": 42, "head_sha": "abc123",
        "findings": [
            {
                "id": "F-RIGHT", "category": "correctness", "severity": "high", "confidence": "high",
                "source_detector": "fast-structured-markdown",
                "location": { "path": "a.go", "start_line": 5, "end_line": 6 },
                "evidence": "Missing err check. Consequence: Silent failure.", "suggested_fix": "Return err.",
                "suggestion": { "applicability": "non_committable_guidance", "state": "withheld", "accepted": null },
                "duplicate_group": null, "publish_decision": "summary"
            },
            {
                "id": "F-LEFT", "category": "security", "severity": "critical", "confidence": "high",
                "source_detector": "fast-structured-markdown",
                "location": { "path": "a.go", "start_line": 8, "end_line": 8 },
                "evidence": "Removed guard on old line 8.", "suggested_fix": "Keep check.",
                "suggestion": { "applicability": "non_committable_guidance", "state": "withheld", "accepted": null },
                "duplicate_group": null, "publish_decision": "summary"
            }
        ]
    })
    .to_string();
    let stdin_body =
        format!("## Verdict: Needs Work | Risk: R2\n\n## Findings\n\n<!-- headgate-findings-ledger {b64_ledger} -->");

    let run_submit = |rec: &PathBuf, fail_422: bool, flag: &PathBuf| {
        let mut child = headgatectl()
            .env("PATH", &path_env)
            .env("GITHUB_REPOSITORY", "o/r")
            .env("PR_NUMBER", "42")
            .env("HEAD_SHA", "abc123")
            .env("RISK_TIER", "R2")
            .env("HG_REC_FILE", rec)
            .env("HG_FAIL_422", if fail_422 { "1" } else { "0" })
            .env("HG_FAIL_FLAG", flag)
            .args(["submit-review", "--event", "REQUEST_CHANGES", "--body-stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.as_mut().unwrap().write_all(stdin_body.as_bytes()).unwrap();
        child.wait_with_output().unwrap()
    };

    let out_ok = run_submit(&rec_ok, false, &dir.join("unused.flag"));
    assert!(out_ok.status.success(), "stderr: {}", String::from_utf8_lossy(&out_ok.stderr));
    let posted: Value = serde_json::from_str(fs::read_to_string(&rec_ok).unwrap().lines().next().unwrap()).unwrap();
    let comments = posted["comments"].as_array().unwrap();
    assert_eq!(comments.len(), 2);
    assert_eq!(
        (comments[0]["path"].as_str(), comments[0]["line"].as_u64(), comments[0]["side"].as_str()),
        (Some("a.go"), Some(8), Some("LEFT"))
    );
    assert_eq!(
        (comments[1]["start_line"].as_u64(), comments[1]["line"].as_u64(), comments[1]["side"].as_str()),
        (Some(5), Some(6), Some("RIGHT"))
    );

    let out_422 = run_submit(&rec_422, true, &dir.join("422.flag"));
    assert!(out_422.status.success(), "stderr: {}", String::from_utf8_lossy(&out_422.stderr));
    let rec_txt = fs::read_to_string(&rec_422).unwrap();
    let posts: Vec<Value> = rec_txt.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(posts.len(), 2);
    assert!(posts[0]["comments"].is_array() && posts[1].get("comments").is_none());
    assert!(
        posts[1]["body"].as_str().unwrap().contains("### Findings")
            && posts[1]["body"].as_str().unwrap().contains("F-RIGHT")
    );
}
