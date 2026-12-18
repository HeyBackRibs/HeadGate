use crate::gate::{run_gate_apply_with_reviews, run_reconcile};
use crate::ledger::*;
use crate::policy::{classify_risk, plan_budget, BudgetInput, ClassifyInput};
use crate::preflight::{analyze_file, is_analyzable_source, PreflightReport};
use crate::util::*;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;
use std::io::{self, Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::{env, fs};

const PREFLIGHT_MARKER: &str = "<!-- headgate-preflight-review -->";
const OPEN_THREADS_QUERY: &str = "query($owner: String!, $repo: String!, $pr: Int!) { repository(owner: $owner, name: $repo) { pullRequest(number: $pr) { reviewThreads(first: 100) { nodes { isResolved path line originalLine comments(first: 20) { nodes { author { login } } } } } } } }";
const FEEDBACK_NUDGE: &str = "> Reply to any inline comment to give feedback: replies get a reaction, questions get an answer, and fixes trigger a re-review.";
const SAMPLE_GO: &str = "package payment\n\nimport (\n\t\"database/sql\"\n\t\"fmt\"\n\t\"net/http\"\n)\n\nconst gatewayEndpoint = \"http://payments.internal/v1/capture\"\n\nfunc NewGatewayClient() *http.Client {\n\treturn &http.Client{}\n}\n\nfunc FindInvoice(db *sql.DB, invoiceID string) (*sql.Rows, error) {\n\tquery := fmt.Sprintf(\"SELECT id, amount_cents FROM invoices WHERE id = '%s'\", invoiceID)\n\treturn db.Query(query)\n}\n";
const SAMPLE_TSX: &str = "import React from 'react';\n\nexport function CheckoutBadge({ labelHtml }: { labelHtml: string }) {\n  return <span dangerouslySetInnerHTML={{ __html: labelHtml }} />;\n}\n";
type DiffHunks = Vec<(BTreeSet<u64>, BTreeSet<u64>)>;

pub fn expected_from_env() -> Result<ExpectedRepo, String> {
    let pr_number = req_env("PR_NUMBER")?.parse().map_err(|_| "PR_NUMBER must be positive integer".to_string())?;
    Ok(ExpectedRepo { repository: req_env("GITHUB_REPOSITORY")?, pr_number, head_sha: req_env("HEAD_SHA")? })
}
fn post_review(e: &ExpectedRepo, payload: &Value, silent: bool) -> Result<(), String> {
    let ep = format!("repos/{}/pulls/{}/reviews", e.repository, e.pr_number);
    let args: &[&str] =
        if silent { &["--method", "POST", "--input", "-", "--silent"] } else { &["--method", "POST", "--input", "-"] };
    gh_api_bytes(&[&[ep.as_str()], args].concat(), Some(&format!("{payload}\n"))).map(|_| ())
}
fn validate_and_post(
    e: &ExpectedRepo,
    risk: &str,
    reg: Option<&Path>,
    pri: &Value,
    fb: Option<&Value>,
    silent: bool,
) -> Result<(), String> {
    validate_review_submission(pri, e, risk, reg)?;
    match post_review(e, pri, silent) {
        Err(err)
            if fb.is_some()
                && (err.contains("422") || err.contains("Unprocessable") || err.contains("could not be resolved")) =>
        {
            eprintln!("::warning::HeadGate inline comments rejected (HTTP 422); retrying as summary-only.");
            let fallback = fb.expect("checked");
            validate_review_submission(fallback, e, risk, reg)?;
            post_review(e, fallback, silent)
        }
        other => other,
    }
}
fn is_review_post(args: &[String]) -> bool {
    if args.first().map(String::as_str) != Some("api") {
        return false;
    }
    let (mut i, mut post, mut ep) = (1, false, None::<&str>);
    while i < args.len() {
        match args[i].as_str() {
            "--method" | "-X" => {
                post = args.get(i + 1).is_some_and(|s| s.eq_ignore_ascii_case("POST"));
                i += 2;
            }
            "--input" | "--jq" => i += 2,
            a if !a.starts_with('-') && ep.is_none() => {
                ep = Some(a);
                i += 1;
            }
            _ => i += 1,
        }
    }
    post && ep.is_some_and(|e| matches!(e.split('/').collect::<Vec<_>>().as_slice(), ["repos", o, r, "pulls", p, "reviews"] if !o.is_empty() && !r.is_empty() && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())))
}
pub fn cmd_gh_guard(args: &[String]) -> i32 {
    let Ok(real_gh) = req_env("HEADGATE_REAL_GH") else {
        eprintln!("::error::HEADGATE_REAL_GH is required");
        return 65;
    };
    let reads_stdin = args.windows(2).any(|w| w[0] == "--input" && w[1] == "-");
    let mut stdin_buf = String::new();
    if reads_stdin && io::stdin().read_to_string(&mut stdin_buf).is_err() {
        return 65;
    }
    if is_review_post(args) {
        let chk = (|| -> Result<(), String> {
            ensure(reads_stdin, "review submissions must use `gh api ... --input -`")?;
            let val: Value = serde_json::from_str(&stdin_buf).map_err(|e| format!("invalid review JSON: {e}"))?;
            let reg = env_opt("HEADGATE_FINDING_REGISTRY").map(PathBuf::from);
            validate_review_submission(&val, &expected_from_env()?, &env_s("RISK_TIER"), reg.as_deref())
        })();
        if let Err(e) = chk {
            eprintln!("::error::HeadGate review submission rejected: {e}");
            return 65;
        }
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let si = if reads_stdin { Stdio::piped() } else { Stdio::inherit() };
    let Ok(mut ch) = Command::new(&real_gh).args(&refs).stdin(si).spawn() else {
        return 1;
    };
    if let Some(mut s) = reads_stdin.then(|| ch.stdin.take()).flatten() {
        let _ = s.write_all(stdin_buf.as_bytes());
    }
    ch.wait().map(|s| s.code().unwrap_or(1)).unwrap_or(1)
}
fn resolve_anchor(hunks: &DiffHunks, start: u64, end: u64) -> Option<(&'static str, Option<u64>, u64)> {
    if start == 0 {
        return None;
    }
    for (is_r, side) in [(true, "RIGHT"), (false, "LEFT")] {
        for (r, l) in hunks {
            let h = if is_r { r } else { l };
            if h.contains(&start) {
                return Some(if end > start && h.contains(&end) {
                    (side, Some(start), end)
                } else {
                    (side, None, start)
                });
            }
        }
    }
    None
}
fn norm_diff_path(mut p: &str) -> &str {
    while let Some(r) = p.strip_prefix("./").or_else(|| p.strip_prefix("b/")).or_else(|| p.strip_prefix("a/")) {
        p = r;
    }
    p
}
fn parse_diff_visible_lines(patch: &str) -> DiffHunks {
    let (mut hunks, mut ol, mut nl) = (DiffHunks::new(), None::<u64>, None::<u64>);
    let push = |l: &mut Option<u64>, set: &mut BTreeSet<u64>| {
        if let Some(c) = *l {
            set.insert(c);
            *l = Some(c + 1);
        }
    };
    for raw in patch.lines() {
        if raw.starts_with("@@ ") {
            (ol, nl) = parse_hunk_header(raw);
            hunks.push((BTreeSet::new(), BTreeSet::new()));
        } else if let Some((rs, ls)) =
            hunks.last_mut().filter(|_| (ol.is_some() || nl.is_some()) && !raw.starts_with('\\'))
        {
            if raw.starts_with('+') && !raw.starts_with("+++") {
                push(&mut nl, rs);
            } else if raw.starts_with('-') && !raw.starts_with("---") {
                push(&mut ol, ls);
            } else if raw.starts_with(' ') || raw.is_empty() {
                push(&mut nl, rs);
                push(&mut ol, ls);
            }
        }
    }
    hunks
}
fn fetch_diff_and_threads(exp: &ExpectedRepo) -> (BTreeMap<String, DiffHunks>, HashSet<(String, u64)>) {
    let ep = format!("repos/{}/pulls/{}/files", exp.repository, exp.pr_number);
    std::thread::scope(|s| {
        let vh = s.spawn(|| {
            let mut m = BTreeMap::new();
            for f in fetch_paginated(&ep).unwrap_or_default() {
                let (n, p) = (norm_diff_path(f.s("filename")), f.s("patch"));
                if !n.is_empty() && !p.is_empty() {
                    m.insert(n.into(), parse_diff_visible_lines(p));
                }
            }
            m
        });
        let oh = s.spawn(|| {
            let mut out = HashSet::new();
            let Some((o, n)) = exp.repository.split_once('/') else { return out };
            let Ok(resp) = fetch_graphql(OPEN_THREADS_QUERY, o, n, &exp.pr_number.to_string()) else { return out };
            let short = BOT_LOGIN.trim_end_matches("[bot]");
            for t in resp.pa("/data/repository/pullRequest/reviewThreads/nodes") {
                if t.get("isResolved").and_then(Value::as_bool) != Some(false) {
                    continue;
                }
                let (path, l) = (
                    norm_diff_path(t.s("path")),
                    match t.u("line") {
                        0 => t.u("originalLine"),
                        k => k,
                    },
                );
                let bot = t
                    .pa("/comments/nodes")
                    .iter()
                    .any(|c| matches!(c.p("/author/login"), x if x == BOT_LOGIN || x == short));
                if !path.is_empty() && l > 0 && bot {
                    out.insert((path.into(), l));
                }
            }
            out
        });
        (vh.join().unwrap_or_default(), oh.join().unwrap_or_default())
    })
}
fn format_inline_comment(f: &Value) -> String {
    let sev = f.s("severity").to_ascii_lowercase();
    let lbl = match sev.as_str() {
        "critical" | "high" => "issue (blocking):",
        "medium" => "issue:",
        "low" => "suggestion:",
        _ => "nit:",
    };
    let mut parts = vec![format!("**{lbl}** `[{} · {}]` (`{}`)", sev.to_ascii_uppercase(), f.s("category"), f.s("id"))];
    if let Some((ev, cons)) = f.s("evidence").split_once(" Consequence: ") {
        parts.push(ev.trim().into());
        if !cons.trim().is_empty() {
            parts.push(format!("**Why it matters:** {}", cons.trim()));
        }
    } else if !f.s("evidence").trim().is_empty() {
        parts.push(f.s("evidence").trim().into());
    }
    if !f.s("suggested_fix").trim().is_empty() {
        parts.push(format!("**Fix:** {}", f.s("suggested_fix").trim()));
    }
    if f.s("source_detector").starts_with("deterministic-preflight:") {
        parts.push(format!("_Detector: `{}`_", f.s("source_detector")));
    }
    parts.join("\n\n")
}
#[allow(clippy::too_many_arguments)]
fn build_inline_review_payload(
    raw_body: &str,
    event: &str,
    exp: &ExpectedRepo,
    visible: &BTreeMap<String, DiffHunks>,
    open_threads: &HashSet<(String, u64)>,
    max_inline: usize,
    extra_marker: Option<&str>,
) -> Result<(Value, Option<Value>), String> {
    let body_only = || json!({"commit_id": exp.head_sha, "event": event, "body": raw_body});
    let (LedgerJsonResult::Ok(raw_val), Some((_, _, _, ls, le))) =
        (extract_json_findings_ledger(raw_body), parse_verdict_line(raw_body))
    else {
        return Ok((body_only(), None));
    };
    if visible.is_empty() {
        return Ok((body_only(), None));
    }
    let mut fb_led = validate_findings_ledger(&raw_val, exp)?;
    let drop_pd = |i: usize| {
        matches!(
            fb_led["findings"][i].s("publish_decision"),
            "duplicate_suppressed" | "artifact_only" | "not_published"
        )
    };
    let mut eligible: Vec<usize> = (0..fb_led.a("findings").len()).filter(|&i| !drop_pd(i)).collect();
    if eligible.is_empty() {
        return Ok((body_only(), None));
    }
    let rank = |s: &str| ["critical", "high", "medium", "low", "info"].iter().position(|&x| x == s).unwrap_or(5);
    eligible.sort_by_key(|&i| (rank(fb_led["findings"][i].s("severity")), i));
    let (mut comments, mut seen, mut in_idxs, mut sum_only) = (Vec::new(), HashSet::new(), Vec::new(), Vec::new());
    for &i in &eligible {
        let f = &fb_led["findings"][i];
        let (np, st, en) =
            (norm_diff_path(f.p("/location/path")), f.pu("/location/start_line"), f.pu("/location/end_line"));
        let placed = visible.get(np).and_then(|v| resolve_anchor(v, st, en.max(st))).is_some_and(|(side, rs, line)| {
            let dg = match f.s("duplicate_group") {
                "" => f.s("id"),
                g => g,
            };
            let key = format!("{np}:{line}:{dg}");
            if comments.len() >= max_inline || open_threads.contains(&(np.into(), line)) || !seen.insert(key) {
                return false;
            }
            let mut c = json!({"path": np, "line": line, "side": side, "body": format_inline_comment(f)});
            if let Some(r) = rs {
                (c["start_line"], c["start_side"]) = (json!(r), json!(side));
            }
            comments.push(c);
            true
        });
        if placed {
            in_idxs.push(i);
        } else {
            sum_only.push(i);
        }
    }
    if comments.is_empty() {
        return Ok((body_only(), None));
    }
    for &i in &eligible {
        fb_led["findings"][i]["publish_decision"] = json!("summary");
    }
    let mut in_led = fb_led.clone();
    for &i in &in_idxs {
        in_led["findings"][i]["publish_decision"] = json!("inline");
    }
    (in_led["summary"], fb_led["summary"]) =
        (summarize_ledger(in_led.a("findings")), summarize_ledger(fb_led.a("findings")));
    let in_arr = in_led.a("findings");
    let sv = |s: &&str| {
        let c = in_idxs.iter().filter(|&&i| in_arr[i].s("severity") == *s).count();
        (c > 0).then(|| format!("{c} {s}"))
    };
    let sev = ["critical", "high", "medium", "low", "info"].iter().filter_map(sv).collect::<Vec<_>>().join(", ");
    let r_pos = raw_body
        .starts_with("## Reconciliation\n")
        .then_some(0)
        .or_else(|| raw_body.find("\n## Reconciliation\n").map(|i| i + 1));
    let recon_sec = r_pos.and_then(|st| {
        let after = &raw_body[st + 17..];
        let end = ["\n```json-reconciliation", "\n<!-- headgate-findings-ledger", "\n## "]
            .iter()
            .filter_map(|m| after.find(m))
            .min()
            .unwrap_or(after.len());
        (!after[..end].trim().is_empty()).then(|| raw_body[st..st + 17 + end].trim_end().to_string())
    });
    let rblks = extract_fence_blocks(raw_body, "```json-reconciliation", "```");
    let recon_blks: Vec<_> =
        rblks.into_iter().filter(|b| !b.is_empty()).map(|b| format!("```json-reconciliation\n{b}\n```")).collect();
    let tail =
        if sum_only.is_empty() { String::new() } else { format!(" {} additional finding(s) below.", sum_only.len()) };
    let lead = format!("Posted {} inline comment(s) ({sev}).{tail}", comments.len());
    let mk_body = |ld: Option<&str>, h: &str, idxs: &[usize], led: &Value| {
        let mut secs = vec![raw_body[ls..le].to_string()];
        if let Some(l) = ld {
            secs.push(l.into());
        }
        if !idxs.is_empty() {
            let mut b = h.to_string();
            for &i in idxs {
                let f = &led.a("findings")[i];
                let (p, st, en) = (f.p("/location/path"), f.pu("/location/start_line"), f.pu("/location/end_line"));
                let rng = if en > st {
                    format!(":{st}-{en}")
                } else if st > 0 {
                    format!(":{st}")
                } else {
                    String::new()
                };
                let (s, id, ev, fx) =
                    (f.s("severity").to_ascii_uppercase(), f.s("id"), f.s("evidence"), f.s("suggested_fix"));
                let _ = write!(b, "\n- **{s}** `{p}{rng}` (`{id}`): {ev} Fix: {fx}");
            }
            secs.push(b);
        }
        if event == "REQUEST_CHANGES" {
            secs.push(FEEDBACK_NUDGE.into());
        }
        if let Some(ref rs) = recon_sec {
            secs.push(rs.clone());
        }
        secs.extend(recon_blks.iter().cloned());
        secs.push(render_findings_ledger_comment(led));
        if let Some(m) = extra_marker {
            secs.push(m.into());
        }
        secs.join("\n\n")
    };
    let (pri_b, fb_b) = (
        mk_body(Some(&lead), "### Additional Findings", &sum_only, &in_led),
        mk_body(None, "### Findings", &eligible, &fb_led),
    );
    Ok((
        json!({"commit_id": exp.head_sha, "event": event, "body": pri_b, "comments": comments}),
        Some(json!({"commit_id": exp.head_sha, "event": event, "body": fb_b})),
    ))
}
pub fn cmd_submit_review(
    event: &str,
    body_file: Option<&Path>,
    body_stdin: bool,
    empty_findings: bool,
    no_inline: bool,
) -> Result<(), String> {
    let exp = expected_from_env()?;
    let n_src = usize::from(body_file.is_some()) + usize::from(body_stdin) + usize::from(empty_findings);
    ensure(n_src == 1, "provide exactly one of --body-file, --body-stdin, or --empty-findings")?;
    let mut ev = event.trim().to_ascii_uppercase();
    ensure(
        matches!(ev.as_str(), "APPROVE" | "REQUEST_CHANGES" | "COMMENT"),
        "--event must be APPROVE, REQUEST_CHANGES, or COMMENT",
    )?;
    if empty_findings && ev == "APPROVE" {
        let reg_ok = env_opt("HEADGATE_FINDING_REGISTRY").is_none_or(|rp| {
            fs::read_to_string(rp)
                .ok()
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .is_some_and(|v| v.s("status") == "ok")
        });
        let is_bad = |r: &Value| {
            has_blocking_review(r)
                || (r.s("state") == "APPROVED"
                    && matches!(extract_json_findings_ledger(r.s("body")), LedgerJsonResult::Missing(_)))
        };
        let bad = fetch_paginated(&format!("repos/{}/pulls/{}/reviews", exp.repository, exp.pr_number))
            .map_or(true, |revs| {
                revs.iter().filter(|r| bot_head(r, &exp.head_sha) && r.s("state") != "DISMISSED").any(is_bad)
            });
        if !reg_ok || bad {
            ev = "COMMENT".into();
        }
    }
    let risk = env_d("RISK_TIER", "unclassified");
    let body = if empty_findings {
        ensure(ev != "REQUEST_CHANGES", "--empty-findings cannot be used with REQUEST_CHANGES")?;
        let led = json!({"schema_version": 1, "repository": exp.repository, "pr_number": exp.pr_number, "head_sha": exp.head_sha, "findings": []});
        let lbl = if ev == "COMMENT" { "Human Review Required" } else { "Ship It" };
        format!(
            "## Verdict: {lbl} | Confidence: HIGH | Risk: {risk}\n\nNo findings identified in this pass.\n\n{}",
            render_findings_ledger_comment(&led)
        )
    } else if let Some(p) = body_file {
        fs::read_to_string(p).map_err(|e| format!("failed reading {}: {e}", p.display()))?
    } else {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf).map_err(|e| e.to_string())?;
        buf
    };
    let (body, reg) = (reframe_raw_ledger_to_base64(&body), env_opt("HEADGATE_FINDING_REGISTRY").map(PathBuf::from));
    let has_f = !empty_findings
        && !no_inline
        && matches!(extract_json_findings_ledger(&body), LedgerJsonResult::Ok(v) if !v.a("findings").is_empty());
    if has_f {
        let (vis, open) = fetch_diff_and_threads(&exp);
        let (pri, fb) = build_inline_review_payload(&body, &ev, &exp, &vis, &open, 10, None)?;
        return validate_and_post(&exp, &risk, reg.as_deref(), &pri, fb.as_ref(), false);
    }
    validate_and_post(
        &exp,
        &risk,
        reg.as_deref(),
        &json!({"commit_id": exp.head_sha, "event": ev, "body": body}),
        None,
        false,
    )
}
pub fn cmd_submit_preflight(github_output: Option<PathBuf>) -> Result<(), String> {
    let (exp, risk, pf_path) =
        (expected_from_env()?, env_d("RISK_TIER", "unclassified"), env_d("PREFLIGHT_FILE", "headgate_preflight.json"));
    let pf: Value =
        serde_json::from_str(&fs::read_to_string(pf_path).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let out_path = resolve_output_path(github_output);
    let emit = |b: usize, sub: bool, reused: bool| -> Result<(), String> {
        let line =
            format!("has_blocking={}\nblocking_count={b}\nsubmitted_review={sub}\nreview_reused={reused}\n", b > 0);
        match out_path {
            Some(ref p) => append_str(p, &line).map_err(|e| e.to_string()),
            None => Ok(()),
        }
    };
    let blocking: Vec<&Value> = pf.a("findings").iter().filter(|f| is_blocking_sev(f)).collect();
    if blocking.is_empty() {
        return emit(0, false, false);
    }
    let (vis, open) = fetch_diff_and_threads(&exp);
    let lf: Vec<Value> = blocking.iter().enumerate().filter_map(|(idx, f)| {
        let (rid, fp, line) = (f.s("rule_id"), norm_diff_path(f.s("path")), f.u("line"));
        let or = |k, d| match f.s(k) { "" => d, v => v };
        vis.get(fp).is_some_and(|s| resolve_anchor(s, line, line).is_some()).then(|| {
            let cat = if is_sec_rule(rid) { "security" } else if ["GO-RACE-", "GO-GLOBAL-", "GO-GOROUTINE-"].iter().any(|p| rid.starts_with(p)) { "concurrency" } else if ["GO-FUNC-", "GO-TYPED-", "GO-DEPRECATED-"].iter().any(|p| rid.starts_with(p)) { "quality" } else { "correctness" };
            let title = or("title", rid);
            json!({"id": format!("PF-{:03}-{rid}-{line}", idx + 1), "category": cat, "severity": or("severity", "high").to_ascii_lowercase(), "confidence": or("confidence", "medium").to_ascii_lowercase(), "source_detector": format!("deterministic-preflight:{rid}"), "location": {"path": fp, "start_line": line, "end_line": line}, "evidence": format!("{title}: {}", or("message", title)), "suggested_fix": or("remediation", "Review and fix."), "suggestion": {"applicability": "non_committable_guidance", "state": "withheld", "accepted": null}, "duplicate_group": rid, "publish_decision": "summary"})
        })
    }).collect();
    if lf.is_empty() {
        return emit(0, false, false);
    }
    let ms = ["<!-- headgate-findings-ledger", "```json-findings-ledger", PREFLIGHT_MARKER];
    let has_rev = fetch_paginated(&format!("repos/{}/pulls/{}/reviews", exp.repository, exp.pr_number))?
        .iter()
        .any(|r| bot_head(r, &exp.head_sha) && ms.iter().any(|m| r.s("body").contains(m)));
    if has_rev {
        return emit(lf.len(), false, true);
    }
    let led = json!({"schema_version": 1, "repository": exp.repository, "pr_number": exp.pr_number, "head_sha": exp.head_sha, "findings": lf});
    let body = format!("## Verdict: Needs Work | Confidence: HIGH | Risk: {risk}\n\nDeterministic HeadGate preflight found {} blocking finding(s).\n\n{}\n\n{PREFLIGHT_MARKER}", lf.len(), render_findings_ledger_comment(&led));
    let (pri, fb) =
        build_inline_review_payload(&body, "REQUEST_CHANGES", &exp, &vis, &open, 12, Some(PREFLIGHT_MARKER))?;
    validate_and_post(&exp, &risk, None, &pri, fb.as_ref(), true)?;
    emit(lf.len(), true, false)
}
fn ignore_pf(explicit: Option<bool>) -> bool {
    explicit.map(|b| !b).unwrap_or_else(|| {
        env::var("PREFLIGHT_HAS_BLOCKING")
            .is_ok_and(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "false" | "0"))
    })
}
fn current_head_bot_reviews<'a>(reviews: &'a [Value], sha: &str, ignore: bool) -> Vec<&'a Value> {
    let mut out: Vec<&Value> =
        reviews.iter().filter(|r| bot_head(r, sha) && (!ignore || !r.s("body").contains(PREFLIGHT_MARKER))).collect();
    out.sort_by(|a, b| a.s("submitted_at").cmp(b.s("submitted_at")));
    out
}
type ValidatedLedgers = (Vec<(Option<u64>, Value)>, Vec<String>);
fn collect_validated_ledgers(reviews: &[&Value], exp: &ExpectedRepo) -> Result<ValidatedLedgers, String> {
    ensure(!reviews.is_empty(), "No current-head HeadGate review was found.")?;
    let term_id =
        reviews.iter().rfind(|r| matches!(r.s("state"), "APPROVED" | "CHANGES_REQUESTED")).and_then(|r| r.ou("id"));
    let (mut ok, mut warnings, mut first_bad) = (Vec::new(), Vec::new(), None);
    for r in reviews {
        let (rid, st) = (r.ou("id"), r.s("state"));
        let res = match extract_json_findings_ledger(r.s("body")) {
            LedgerJsonResult::Missing(w) => Err((st == "COMMENTED", w)),
            LedgerJsonResult::Invalid(w) => Err((false, w)),
            LedgerJsonResult::Ok(v) => validate_findings_ledger(&v, exp).map_err(|w| (false, w)),
        };
        match res {
            Ok(v) => ok.push((rid, v)),
            Err((harmless, warn)) => {
                if term_id.is_some_and(|tid| Some(tid) == rid) {
                    return Err(format!("Latest terminal review {rid:?} invalid: {warn}"));
                }
                if harmless {
                    warnings.push(format!("review {rid:?}: skipped COMMENTED without ledger"));
                } else {
                    if first_bad.is_none() {
                        first_bad = Some(warn.clone());
                    }
                    warnings.push(format!("review {rid:?}: skipped superseded ({warn})"));
                }
            }
        }
    }
    if let Some(w) = first_bad.filter(|_| term_id.is_none()) {
        return Err(format!("Malformed non-terminal ledger: {w}"));
    }
    ensure(!ok.is_empty(), "No current-head HeadGate review with a valid findings ledger was found.")?;
    Ok((ok, warnings))
}
pub fn probe_reviews_valid(repo: &str, pr_number: &str, head_sha: &str, pf: Option<bool>, raw: &[Value]) -> bool {
    let Ok(pr) = pr_number.parse() else { return false };
    let exp = ExpectedRepo { repository: repo.into(), pr_number: pr, head_sha: head_sha.into() };
    collect_validated_ledgers(&current_head_bot_reviews(raw, head_sha, ignore_pf(pf)), &exp).is_ok()
}
fn post_incomplete_status(exp: &ExpectedRepo, reason: &str) {
    let full = format!("HeadGate review incomplete: {}", reason.split_whitespace().collect::<Vec<_>>().join(" "));
    let desc =
        if full.chars().count() <= 140 { full } else { format!("{}...", full.chars().take(137).collect::<String>()) };
    let _ = gh_post_status(&exp.repository, &exp.head_sha, "failure", &desc);
    eprintln!("::error::HeadGate review incomplete: {reason}");
}
fn write_ledger_outputs(
    exp: &ExpectedRepo,
    rids: &[u64],
    validated: Vec<(Option<u64>, Value)>,
    mut warnings: Vec<String>,
) -> Result<(), String> {
    let (mut findings, mut used) = (Vec::new(), HashSet::new());
    for (rid, v) in validated {
        for mut f in v.a("findings").to_vec() {
            let fid = f.s("id").to_string();
            if !used.insert(fid.clone()) {
                let (base, mut n) = (format!("review-{}-{fid}", rid.map_or("unknown".into(), |x| x.to_string())), 2);
                let mut cand = base.clone();
                while !used.insert(cand.clone()) {
                    cand = format!("{base}-{n}");
                    n += 1;
                }
                warnings.push(format!("review {rid:?}: renamed duplicate finding id {fid} to {cand}"));
                if let Some(m) = f.as_object_mut() {
                    m.insert("id".into(), json!(cand));
                }
            }
            findings.push(f);
        }
    }
    let norm = json!({"schema_version": 1, "repository": exp.repository, "pr_number": exp.pr_number, "head_sha": exp.head_sha, "review_id": rids.last().copied().map(Value::from).unwrap_or(Value::Null), "review_ids": rids, "generated_at": "", "warnings": warnings, "findings": findings, "summary": summarize_ledger(&findings)});
    write_str(env_d("LEDGER_OUTPUT", "headgate-findings-ledger.json"), &format!("{}\n", json_pretty(&norm)?))?;
    let summary = render_summary_markdown(&norm);
    write_str(env_d("SUMMARY_OUTPUT", "headgate-findings-ledger.md"), &summary)?;
    if let Some(sp) = env_opt("GITHUB_STEP_SUMMARY") {
        let _ = append_str(sp, &summary);
    }
    Ok(())
}
pub fn cmd_finalize(github_output: Option<PathBuf>) -> Result<(), String> {
    let (sr, rec, orig_gh, app_tok) =
        (env_s("SHOULD_REVIEW") == "true", env_s("RUN_RECONCILE") == "true", env_opt("GH_TOKEN"), env_opt("APP_TOKEN"));
    let reviews = if sr {
        let exp = expected_from_env()?;
        if let Some(ref t) = app_tok {
            set_env_opt("GH_TOKEN", Some(t));
        }
        let out_p = resolve_output_path(github_output.clone());
        let raw = fetch_paginated(&format!("repos/{}/pulls/{}/reviews", exp.repository, exp.pr_number))?;
        let revs = current_head_bot_reviews(&raw, &exp.head_sha, ignore_pf(None));
        let rids: Vec<u64> = revs.iter().filter_map(|r| r.ou("id")).collect();
        let (val, warn) = match collect_validated_ledgers(&revs, &exp) {
            Ok(v) => v,
            Err(r) => {
                post_incomplete_status(&exp, &r);
                if let Some(p) = out_p {
                    let _ = append_str(p, "ledger_ok=false\n");
                }
                set_env_opt("GH_TOKEN", orig_gh.as_deref());
                return Err(r);
            }
        };
        println!("::notice::HeadGate review validation passed");
        write_ledger_outputs(&exp, &rids, val, warn)?;
        if let Some(p) = out_p {
            let _ = append_str(p, "ledger_ok=true\n");
        }
        if rec {
            if let Err(e) = run_reconcile(
                &exp.repository,
                &exp.pr_number.to_string(),
                &exp.head_sha,
                &raw,
                env_json("THREADS_JSON")?.as_ref(),
            ) {
                println!("::warning::HeadGate reconciliation skipped: {e}");
            }
        }
        Some(raw)
    } else {
        None
    };
    set_env_opt("GH_TOKEN", orig_gh.as_deref());
    run_gate_apply_with_reviews(github_output, reviews)
}
pub fn cmd_prepare_git_refs() -> Result<(), String> {
    let (exp, pr) = (expected_from_env()?, req_env("PR_NUMBER")?);
    let base_ref = env_opt("BASE_REF")
        .or_else(|| {
            cmd_ok("gh", &["pr", "view", &pr, "--repo", &exp.repository, "--json", "baseRefName", "-q", ".baseRefName"])
        })
        .ok_or("failed resolving baseRefName")?;
    ensure(!base_ref.is_empty() && !base_ref.starts_with('-'), format!("invalid base ref {base_ref:?}"))?;
    let git = |args: &[&str]| cmd_ok("git", args).ok_or_else(|| format!("git {} failed", args.join(" ")));
    git(&["check-ref-format", "--branch", &base_ref])?;
    let head = git(&["rev-parse", "--verify", "HEAD^{commit}"])?;
    ensure(head.trim() == exp.head_sha, format!("HEAD mismatch: expected {}, got {}", exp.head_sha, head.trim()))?;
    git(&["fetch", "--no-tags", "origin", &format!("+refs/heads/{base_ref}:refs/remotes/origin/{base_ref}")])?;
    git(&["update-ref", &format!("refs/heads/{base_ref}"), &format!("refs/remotes/origin/{base_ref}")]).map(|_| ())
}
pub fn cmd_review(
    sample: bool,
    dry_run: bool,
    json_out: bool,
    provider_arg: &str,
    model_arg: &str,
    risk_arg: &str,
    files: &[String],
) -> Result<(), String> {
    ensure(
        dry_run || sample,
        "use `node scripts/headgate-local-review.js` for live LLM review or pass --sample --dry-run",
    )?;
    let provider: String = if !provider_arg.trim().is_empty() {
        provider_arg.trim().to_ascii_lowercase()
    } else {
        [("XAI_API_KEY", "xai"), ("ANTHROPIC_API_KEY", "anthropic"), ("OPENAI_API_KEY", "openai-compatible")]
            .into_iter()
            .find(|(k, _)| env_opt(k).is_some())
            .map_or("xai", |(_, p)| p)
            .into()
    };
    let items: Vec<(String, String)> = if sample || files.is_empty() {
        vec![
            ("internal/payment/client.go".into(), SAMPLE_GO.into()),
            ("web/CheckoutBadge.tsx".into(), SAMPLE_TSX.into()),
        ]
    } else {
        files.iter().filter_map(|f| fs::read_to_string(f).ok().map(|c| (f.clone(), c))).collect()
    };
    let (mut file_list, mut diff_lines, mut findings, mut covered, mut diff) =
        (Vec::new(), 0usize, Vec::new(), Vec::new(), String::new());
    for (p, body) in items {
        let ls: Vec<&str> = body.lines().collect();
        diff_lines += ls.len();
        let _ = write!(
            diff,
            "diff --git a/{p} b/{p}\nnew file mode 100644\n--- /dev/null\n+++ b/{p}\n@@ -0,0 +1,{} @@\n",
            ls.len()
        );
        for l in ls {
            let _ = writeln!(diff, "+{l}");
        }
        if is_analyzable_source(Path::new(&p), &body) {
            covered.push(p.clone());
        }
        findings.extend(analyze_file(Path::new(&p), &body));
        file_list.push(p);
    }
    let pf_sec =
        findings.iter().filter(|f| matches!(f.severity, "critical" | "high") && is_sec_rule(f.rule_id)).count();
    let risk_ovr =
        (!risk_arg.trim().is_empty()).then(|| format!("risk-override:{}", risk_arg.trim().to_ascii_uppercase()));
    let cls = classify_risk(&ClassifyInput {
        changed_files: file_list.clone(),
        diff_lines,
        risk_override: risk_ovr.clone(),
    })?;
    let sec_files = cls.security_count.max(pf_sec);
    let risk_tier = if risk_ovr.is_none() && sec_files > 0 { "R3".into() } else { cls.risk_tier };
    let (has_go, has_frontend) =
        (file_list.iter().any(|f| f.ends_with(".go")), file_list.iter().any(|f| is_fe_file(f)));
    let (rt, rf, pr, mo) = (risk_tier.clone(), file_list.len(), provider.clone(), model_arg.into());
    let bi = BudgetInput {
        mode: "gate".into(),
        risk_tier: rt,
        review_files: rf,
        security_files: sec_files,
        diff_lines,
        has_go,
        has_frontend,
        resolved_features: "{}".into(),
        provider: pr,
        model_override: mo,
        ..Default::default()
    };
    let plan = plan_budget(bi)?;
    let status = if findings.is_empty() { "passed" } else { "completed_with_findings" };
    let rep = PreflightReport { status, duration_ms: 0, findings, covered_paths: covered, message: None };
    let (model, route, nf) = (plan.data.s("model"), &plan.review_route, rep.findings.len());
    if json_out {
        println!("{{\"mode\":\"dry-run\",\"provider\":{},\"model\":{},\"riskTier\":{},\"files\":{},\"diff\":{},\"preflight\":{},\"budgetPlan\":{}}}", json!(provider), json!(model), json!(risk_tier), json!(file_list), json!(diff), rep.to_json()?, plan.to_json()?);
    } else {
        println!("HeadGate Dry Run | provider={provider} model={model} risk={risk_tier} route={route} findings={nf}");
        for f in &rep.findings {
            println!("  - [{}] {} {}:{} — {}", f.rule_id, f.severity.to_ascii_uppercase(), f.path, f.line, f.title);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inline_payload_and_diff_visibility_work() {
        let vis = parse_diff_visible_lines(
            "@@ -5,3 +5,4 @@\n ctx5\n-deleted6\n+added6\n+added7\n ctx8\n@@ -40,2 +41,2 @@\n ctx41\n+added42\n",
        );
        let lvis = parse_diff_visible_lines("@@ -10,3 +10,1 @@\n keep10\n-gone11\n-gone12\n");
        assert_eq!(
            (resolve_anchor(&vis, 6, 7), resolve_anchor(&vis, 6, 42), resolve_anchor(&vis, 99, 99)),
            (Some(("RIGHT", Some(6), 7)), Some(("RIGHT", None, 6)), None)
        );
        assert_eq!(resolve_anchor(&lvis, 11, 12), Some(("LEFT", Some(11), 12)));
        let exp = ExpectedRepo { repository: "o/r".into(), pr_number: 42, head_sha: "abc123".into() };
        let vmap: BTreeMap<_, _> =
            [("a.go".into(), parse_diff_visible_lines("@@ -10,2 +10,5 @@\n c10\n+l11\n+l12\n+l13\n+l14\n"))]
                .into_iter()
                .collect();
        let open: HashSet<_> = [("a.go".into(), 14)].into_iter().collect();
        let f = |id: &str, cat: &str, sev: &str, path: &str, s: u64, e: u64, pd: &str| json!({"id":id,"category":cat,"severity":sev,"confidence":"high","source_detector":"fast-structured-markdown","location":{"path":path,"start_line":s,"end_line":e},"evidence":"Issue. Consequence: Risk.","suggested_fix":"Fix.","suggestion":{"applicability":"non_committable_guidance","state":"withheld","accepted":null},"duplicate_group":null,"publish_decision":pd});
        let led = json!({"schema_version": 1, "repository": "o/r", "pr_number": 42, "head_sha": "abc123", "findings": [f("F-LOW","quality","low","a.go",11,11,"summary"), f("F-CRIT","security","critical","./b/a.go",12,13,"summary"), f("F-OPEN","correctness","high","a.go",14,14,"summary"), f("F-OUT","missing_tests","medium","outside.go",99,99,"summary"), f("F-DUP","quality","info","a.go",11,11,"duplicate_suppressed")]});
        let raw_b = format!("## Verdict: Needs Work | Risk: R2\n\n## Reconciliation\n\n- `PRIOR-1`: fixed\n\n```json-reconciliation\n{{\"pr\":42,\"head_sha\":\"abc123\",\"reconciliation_failed\":false,\"entries\":[]}}\n```\n\n{}", render_findings_ledger_comment(&led));
        let (pri, fb) = build_inline_review_payload(&raw_b, "REQUEST_CHANGES", &exp, &vmap, &open, 1, None).unwrap();
        let (c0, pb) = (&pri["comments"][0], pri.s("body"));
        assert_eq!(
            (pri["comments"].as_array().unwrap().len(), c0["start_line"].as_u64(), c0["line"].as_u64()),
            (1, Some(12), Some(13))
        );
        assert!(
            pb.contains("Posted 1 inline comment(s) (1 critical).")
                && pb.contains("## Reconciliation")
                && validate_review_submission(&pri, &exp, "R2", None).is_ok()
        );
        let args: Vec<String> =
            "api repos/o/r/pulls/42/reviews --method POST --input -".split(' ').map(Into::into).collect();
        assert!(
            fb.unwrap().s("body").contains("json-reconciliation")
                && is_review_post(&args)
                && cmd_review(true, true, true, "xai", "", "", &[]).is_ok()
        );
    }
}
