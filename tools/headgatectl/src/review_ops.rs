use crate::budget::{plan_budget, BudgetInput};
use crate::classify::{is_governance_path, is_security_path};
use crate::github_output::{append_outputs, resolve_output_path};
use crate::ledger::{
    canonical_label, canonicalize_verdict_line, coerce_legacy_findings_ledger, decode_base64,
    extract_json_findings_ledger, parse_verdict_line, reframe_raw_ledger_to_base64, render_findings_ledger_comment,
    render_summary_markdown, summarize_ledger, validate_findings_ledger, validate_review_submission, ExpectedRepo,
    LedgerJsonResult,
};
use crate::preflight::{AnalyzerRun, PreflightReport};
use crate::preflight_rules::{analyze_file, is_analyzable_source};
use crate::reconcile::extract_and_validate_reconciliation;
use crate::util::{
    bot_head, env_opt, extract_fence_blocks, fetch_paginated, gh_api_bytes, gh_json, is_blocking_sev, jptr, jstr,
    req_env, write_str, BOT_LOGIN,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PREFLIGHT_MARKER: &str = "<!-- headgate-preflight-review -->";
const SEC_REG_MARKER: &str = "<!-- headgate-security-pass-registry:v1";
const MAX_INLINE_COMMENTS: usize = 10;
const OPEN_THREADS_QUERY: &str = "query($owner: String!, $repo: String!, $pr: Int!) { repository(owner: $owner, name: $repo) { pullRequest(number: $pr) { reviewThreads(first: 100) { nodes { isResolved path line originalLine comments(first: 20) { nodes { author { login } } } } } } } }";
const FEEDBACK_NUDGE: &str = "> Reply to any inline comment to give feedback: replies get a reaction, questions get an answer, and fixes trigger a re-review.";
const WIRING_LIMITATION: &str =
    "Name-level CI wiring only; script body, command substance, and test adequacy are not evaluated.";
type ValidatedLedgers = (Vec<(Option<u64>, Value)>, Vec<String>);

pub fn expected_from_env() -> Result<ExpectedRepo, String> {
    let pr_number =
        req_env("PR_NUMBER")?.parse::<u64>().map_err(|_| "PR_NUMBER must be a positive integer".to_string())?;
    Ok(ExpectedRepo { repository: req_env("GITHUB_REPOSITORY")?, pr_number, head_sha: req_env("HEAD_SHA")? })
}
fn reviews_ep(e: &ExpectedRepo) -> String {
    format!("repos/{}/pulls/{}/reviews", e.repository, e.pr_number)
}
fn post_review(e: &ExpectedRepo, payload: &Value, silent: bool) -> Result<(), String> {
    let ep = reviews_ep(e);
    let args: Vec<&str> = if silent {
        vec![&ep, "--method", "POST", "--input", "-", "--silent"]
    } else {
        vec![&ep, "--method", "POST", "--input", "-"]
    };
    gh_api_bytes(&args, Some(&format!("{payload}\n")))?;
    Ok(())
}
fn post_review_with_fallback(
    e: &ExpectedRepo,
    risk: &str,
    primary: &Value,
    fallback: Option<&Value>,
    silent: bool,
) -> Result<(), String> {
    match post_review(e, primary, silent) {
        Ok(()) => Ok(()),
        Err(err)
            if fallback.is_some()
                && (err.contains("422") || err.contains("Unprocessable") || err.contains("could not be resolved")) =>
        {
            eprintln!("::warning::HeadGate inline review comments rejected by GitHub (HTTP 422); retrying as summary-only review.");
            let fb = fallback.expect("checked");
            validate_review_submission(
                fb,
                e,
                risk,
                env_opt("HEADGATE_FINDING_REGISTRY").map(PathBuf::from).as_deref(),
            )?;
            post_review(e, fb, silent)
        }
        Err(err) => Err(err),
    }
}
#[allow(clippy::too_many_arguments)]
fn finding_entry(
    id: String,
    cat: &str,
    sev: &str,
    conf: &str,
    det: String,
    path: String,
    line: u64,
    ev: String,
    fix: &str,
    dup: Option<&str>,
    pub_d: &str,
) -> Value {
    json!({
        "id": id, "category": cat, "severity": sev, "confidence": conf, "source_detector": det,
        "location": { "path": path, "start_line": line, "end_line": line }, "evidence": ev, "suggested_fix": fix,
        "suggestion": { "applicability": "non_committable_guidance", "state": "withheld", "accepted": null },
        "duplicate_group": dup, "publish_decision": pub_d
    })
}

fn is_review_post(args: &[String]) -> bool {
    let m = args
        .iter()
        .position(|a| a == "--method" || a == "-X")
        .and_then(|i| args.get(i + 1))
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_else(|| "GET".into());
    if args.first().map(String::as_str) != Some("api") || m != "POST" {
        return false;
    }
    let (mut i, mut ep) = (1usize, None);
    while i < args.len() {
        match args[i].as_str() {
            "--method" | "-X" | "--input" | "--jq" => i += 2,
            "--paginate" | "--slurp" | "--silent" => i += 1,
            a if !a.starts_with('-') => {
                ep = Some(a);
                break;
            }
            _ => i += 1,
        }
    }
    ep.is_some_and(|e| {
        let p: Vec<_> = e.split('/').collect();
        p.len() == 6
            && p[0] == "repos"
            && !p[1].is_empty()
            && !p[2].is_empty()
            && p[3] == "pulls"
            && p[4].bytes().all(|b| b.is_ascii_digit())
            && p[5] == "reviews"
    })
}

pub fn cmd_gh_guard(args: &[String]) -> i32 {
    let Ok(real_gh) = req_env("HEADGATE_REAL_GH") else {
        eprintln!("::error::HeadGate review submission rejected: HEADGATE_REAL_GH is required");
        return 65;
    };
    let reads_stdin = args.windows(2).any(|w| w[0] == "--input" && w[1] == "-");
    let mut stdin_buf = String::new();
    if reads_stdin && io::stdin().read_to_string(&mut stdin_buf).is_err() {
        return 65;
    }
    if is_review_post(args) {
        let res = (|| -> Result<(), String> {
            if !reads_stdin {
                return Err("HeadGate review submissions must use `gh api ... --input -`".into());
            }
            let val = serde_json::from_str(&stdin_buf).map_err(|e| format!("invalid review JSON: {e}"))?;
            validate_review_submission(
                &val,
                &expected_from_env()?,
                &env::var("RISK_TIER").unwrap_or_default(),
                env_opt("HEADGATE_FINDING_REGISTRY").map(PathBuf::from).as_deref(),
            )
        })();
        if let Err(e) = res {
            eprintln!("::error::HeadGate review submission rejected: {e}");
            return 65;
        }
    }
    let Ok(mut ch) =
        Command::new(&real_gh).args(args).stdin(if reads_stdin { Stdio::piped() } else { Stdio::inherit() }).spawn()
    else {
        return 1;
    };
    if reads_stdin {
        if let Some(mut s) = ch.stdin.take() {
            let _ = s.write_all(stdin_buf.as_bytes());
        }
    }
    ch.wait().map(|s| s.code().unwrap_or(1)).unwrap_or(1)
}

fn should_downgrade_empty_approve(reviews: &[Value], head_sha: &str) -> Option<String> {
    for r in reviews.iter().filter(|r| bot_head(r, head_sha) && jstr(r, "state") != "DISMISSED") {
        let (st, id) =
            (jstr(r, "state"), r.get("id").and_then(Value::as_u64).map(|n| n.to_string()).unwrap_or_default());
        if st == "CHANGES_REQUESTED" {
            return Some(format!("same-head review {id} has CHANGES_REQUESTED"));
        }
        match extract_json_findings_ledger(jstr(r, "body")) {
            LedgerJsonResult::Missing(w) | LedgerJsonResult::Invalid(w) => {
                return Some(format!("same-head review {id} unreadable ({w})"))
            }
            LedgerJsonResult::Ok(v) => {
                let fnd = v.get("findings").and_then(Value::as_array);
                if fnd.into_iter().flatten().any(is_blocking_sev) {
                    return Some(format!("same-head review {id} has blocking findings"));
                }
                if st == "COMMENTED" && fnd.is_some_and(|a| !a.is_empty()) {
                    return Some(format!("same-head COMMENTED review {id} has findings"));
                }
            }
        }
    }
    None
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct DiffVisibleLines {
    right: BTreeSet<u64>,
    left: BTreeSet<u64>,
    right_hunks: Vec<BTreeSet<u64>>,
    left_hunks: Vec<BTreeSet<u64>>,
}

impl DiffVisibleLines {
    fn resolve_anchor(&self, start_line: u64, end_line: u64) -> Option<(&'static str, Option<u64>, u64)> {
        if start_line == 0 {
            return None;
        }
        if self.right.contains(&start_line) {
            if end_line > start_line
                && self.right_hunks.iter().any(|h| h.contains(&start_line) && h.contains(&end_line))
            {
                return Some(("RIGHT", Some(start_line), end_line));
            }
            return Some(("RIGHT", None, start_line));
        }
        if self.left.contains(&start_line) {
            if end_line > start_line && self.left_hunks.iter().any(|h| h.contains(&start_line) && h.contains(&end_line))
            {
                return Some(("LEFT", Some(start_line), end_line));
            }
            return Some(("LEFT", None, start_line));
        }
        None
    }
}

fn normalize_diff_path(mut p: &str) -> &str {
    loop {
        if let Some(rest) = p.strip_prefix("./").or_else(|| p.strip_prefix("b/")).or_else(|| p.strip_prefix("a/")) {
            p = rest;
        } else {
            return p;
        }
    }
}

fn parse_diff_visible_lines(patch: &str) -> DiffVisibleLines {
    let mut vis = DiffVisibleLines::default();
    let (mut old_line, mut new_line) = (None::<u64>, None::<u64>);
    for raw in patch.lines() {
        if raw.starts_with("@@ ") {
            old_line = raw.find('-').and_then(|i| raw[i + 1..].split([',', ' ']).next()).and_then(|s| s.parse().ok());
            new_line = raw.find('+').and_then(|i| raw[i + 1..].split([',', ' ']).next()).and_then(|s| s.parse().ok());
            vis.right_hunks.push(BTreeSet::new());
            vis.left_hunks.push(BTreeSet::new());
        } else if old_line.is_some() || new_line.is_some() {
            if raw.starts_with('\\') {
                continue;
            }
            if raw.starts_with('+') && !raw.starts_with("+++") {
                if let Some(cur) = new_line {
                    vis.right.insert(cur);
                    if let Some(h) = vis.right_hunks.last_mut() {
                        h.insert(cur);
                    }
                    new_line = Some(cur + 1);
                }
            } else if raw.starts_with('-') && !raw.starts_with("---") {
                if let Some(cur) = old_line {
                    vis.left.insert(cur);
                    if let Some(h) = vis.left_hunks.last_mut() {
                        h.insert(cur);
                    }
                    old_line = Some(cur + 1);
                }
            } else if raw.starts_with(' ') || raw.is_empty() {
                if let Some(cur) = new_line {
                    vis.right.insert(cur);
                    if let Some(h) = vis.right_hunks.last_mut() {
                        h.insert(cur);
                    }
                    new_line = Some(cur + 1);
                }
                if let Some(cur) = old_line {
                    vis.left.insert(cur);
                    if let Some(h) = vis.left_hunks.last_mut() {
                        h.insert(cur);
                    }
                    old_line = Some(cur + 1);
                }
            }
        }
    }
    vis
}

fn fetch_visible_diff_lines(expected: &ExpectedRepo) -> BTreeMap<String, DiffVisibleLines> {
    let mut visible = BTreeMap::new();
    for f in fetch_paginated(&format!("repos/{}/pulls/{}/files", expected.repository, expected.pr_number))
        .unwrap_or_default()
    {
        let (n, p) = (normalize_diff_path(jstr(&f, "filename")), jstr(&f, "patch"));
        if !n.is_empty() && !p.is_empty() {
            visible.insert(n.into(), parse_diff_visible_lines(p));
        }
    }
    visible
}

fn fetch_open_bot_threads(expected: &ExpectedRepo) -> HashSet<(String, u64)> {
    let mut out = HashSet::new();
    let Some((owner, name)) = expected.repository.split_once('/') else {
        return out;
    };
    let Ok(resp) = gh_json::<Value>(&[
        "api",
        "graphql",
        "-f",
        &format!("query={OPEN_THREADS_QUERY}"),
        "-f",
        &format!("owner={owner}"),
        "-f",
        &format!("repo={name}"),
        "-F",
        &format!("pr={}", expected.pr_number),
    ]) else {
        return out;
    };
    let bot_short = BOT_LOGIN.trim_end_matches("[bot]");
    for t in
        resp.pointer("/data/repository/pullRequest/reviewThreads/nodes").and_then(Value::as_array).into_iter().flatten()
    {
        if t.get("isResolved").and_then(Value::as_bool) != Some(false) {
            continue;
        }
        let path = normalize_diff_path(jstr(t, "path"));
        let Some(line) =
            t.get("line").and_then(Value::as_u64).or_else(|| t.get("originalLine").and_then(Value::as_u64))
        else {
            continue;
        };
        if path.is_empty() || line == 0 {
            continue;
        }
        let has_bot = t
            .pointer("/comments/nodes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .any(|c| matches!(jptr(c, "/author/login"), l if l == BOT_LOGIN || l == bot_short));
        if has_bot {
            out.insert((path.into(), line));
        }
    }
    out
}

fn sev_rank(sev: &str) -> u8 {
    match sev {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        "info" => 4,
        _ => 5,
    }
}

fn format_inline_comment(f: &Value) -> String {
    let sev_lc = jstr(f, "severity").to_ascii_lowercase();
    let label = match sev_lc.as_str() {
        "critical" | "high" => "issue (blocking):",
        "medium" => "issue:",
        "low" => "suggestion:",
        _ => "nit:",
    };
    let sev = sev_lc.to_ascii_uppercase();
    let (id, cat, ev_full, fix, det) =
        (jstr(f, "id"), jstr(f, "category"), jstr(f, "evidence"), jstr(f, "suggested_fix"), jstr(f, "source_detector"));
    let mut parts = vec![format!("**{label}** `[{sev} · {cat}]` (`{id}`)")];
    if let Some((ev, cons)) = ev_full.split_once(" Consequence: ") {
        parts.push(ev.trim().into());
        if !cons.trim().is_empty() {
            parts.push(format!("**Why it matters:** {}", cons.trim()));
        }
    } else if !ev_full.trim().is_empty() {
        parts.push(ev_full.trim().into());
    }
    if !fix.trim().is_empty() {
        parts.push(format!("**Fix:** {}", fix.trim()));
    }
    if det.starts_with("deterministic-preflight:") {
        parts.push(format!("_Detector: `{det}`_"));
    }
    parts.join("\n\n")
}

fn append_finding_bullets(lines: &mut Vec<String>, indices: &[usize], findings: &[Value]) {
    for &idx in indices {
        let f = &findings[idx];
        let (sev, path, start, end, ev, fix) = (
            jstr(f, "severity").to_ascii_uppercase(),
            jptr(f, "/location/path"),
            f.pointer("/location/start_line").and_then(Value::as_u64).unwrap_or(0),
            f.pointer("/location/end_line").and_then(Value::as_u64).unwrap_or(0),
            jstr(f, "evidence"),
            jstr(f, "suggested_fix"),
        );
        let loc = if end > start {
            format!("{path}:{start}-{end}")
        } else if start > 0 {
            format!("{path}:{start}")
        } else {
            path.into()
        };
        lines.push(format!("- **{sev}** `{loc}` (`{}`): {ev} Fix: {fix}", jstr(f, "id")));
    }
}

#[allow(clippy::too_many_arguments)]
fn build_inline_review_payload(
    raw_body: &str,
    event: &str,
    expected: &ExpectedRepo,
    risk: &str,
    visible: &BTreeMap<String, DiffVisibleLines>,
    open_threads: &HashSet<(String, u64)>,
    max_inline: usize,
    extra_marker: Option<&str>,
) -> Result<(Value, Option<Value>), String> {
    let body_only = || json!({ "commit_id": expected.head_sha, "event": event, "body": raw_body });
    let raw_val = match extract_json_findings_ledger(raw_body) {
        LedgerJsonResult::Ok(v) => v,
        LedgerJsonResult::Missing(_) | LedgerJsonResult::Invalid(_) => return Ok((body_only(), None)),
    };
    if visible.is_empty() || parse_verdict_line(raw_body).is_none() {
        return Ok((body_only(), None));
    }
    let mut inline_ledger = validate_findings_ledger(&raw_val, expected)?;
    let orig_len = inline_ledger["findings"].as_array().map_or(0, Vec::len);
    if orig_len == 0 {
        return Ok((body_only(), None));
    }
    let mut eligible: Vec<usize> = (0..orig_len)
        .filter(|&i| {
            !matches!(
                jstr(&inline_ledger["findings"][i], "publish_decision"),
                "duplicate_suppressed" | "artifact_only" | "not_published"
            )
        })
        .collect();
    if eligible.is_empty() {
        return Ok((body_only(), None));
    }
    eligible.sort_by_key(|&i| (sev_rank(jstr(&inline_ledger["findings"][i], "severity")), i));

    let mut fallback_ledger = inline_ledger.clone();
    for &i in &eligible {
        if let Some(obj) = fallback_ledger["findings"][i].as_object_mut() {
            obj.insert("publish_decision".into(), json!("summary"));
        }
    }
    if let Some(arr) = fallback_ledger["findings"].as_array().cloned() {
        fallback_ledger["summary"] = summarize_ledger(&arr);
    }

    let (mut comments, mut seen_keys, mut inline_idxs, mut summary_only) =
        (Vec::new(), HashSet::new(), Vec::new(), Vec::new());
    for &i in &eligible {
        let f = inline_ledger["findings"][i].clone();
        let norm_path = normalize_diff_path(jptr(&f, "/location/path"));
        let start = f.pointer("/location/start_line").and_then(Value::as_u64).unwrap_or(0);
        let end = f.pointer("/location/end_line").and_then(Value::as_u64).unwrap_or(start);
        let anchor = visible.get(norm_path).and_then(|v| v.resolve_anchor(start, end));
        let placed = if let Some((side, range_start, line)) = anchor {
            let dedupe_tok = match jstr(&f, "duplicate_group") {
                "" => jstr(&f, "id").to_string(),
                g => g.to_string(),
            };
            let key = format!("{norm_path}:{line}:{dedupe_tok}");
            if comments.len() < max_inline
                && !open_threads.contains(&(norm_path.to_string(), line))
                && seen_keys.insert(key)
            {
                let mut c = json!({
                    "path": norm_path,
                    "line": line,
                    "side": side,
                    "body": format_inline_comment(&f),
                });
                if let Some(rs) = range_start {
                    c["start_line"] = json!(rs);
                    c["start_side"] = json!(side);
                }
                comments.push(c);
                true
            } else {
                false
            }
        } else {
            false
        };
        if let Some(obj) = inline_ledger["findings"][i].as_object_mut() {
            obj.insert("publish_decision".into(), json!(if placed { "inline" } else { "summary" }));
        }
        if placed {
            inline_idxs.push(i);
        } else {
            summary_only.push(i);
        }
    }
    if comments.is_empty() {
        return Ok((body_only(), None));
    }
    let inline_arr = inline_ledger["findings"].as_array().cloned().unwrap_or_default();
    inline_ledger["summary"] = summarize_ledger(&inline_arr);

    let verdict_line = match parse_verdict_line(raw_body) {
        Some(p) => raw_body[p.line_start..p.line_end].to_string(),
        None => format!("## Verdict: {} | Risk: {risk}", canonical_label(event)?),
    };
    let sev_breakdown = ["critical", "high", "medium", "low", "info"]
        .into_iter()
        .filter_map(|s| {
            let cnt = inline_idxs.iter().filter(|&&i| jstr(&inline_arr[i], "severity") == s).count();
            (cnt > 0).then(|| format!("{cnt} {s}"))
        })
        .collect::<Vec<_>>()
        .join(", ");
    let recon_section: Option<String> = {
        let hdr = "## Reconciliation";
        raw_body
            .starts_with("## Reconciliation\n")
            .then_some(0)
            .or_else(|| raw_body.find("\n## Reconciliation\n").map(|i| i + 1))
            .and_then(|start| {
                let rest = &raw_body[start..];
                let after = &rest[hdr.len()..];
                let end_rel = ["\n```json-reconciliation", "\n<!-- headgate-findings-ledger", "\n## "]
                    .into_iter()
                    .filter_map(|m| after.find(m))
                    .min()
                    .unwrap_or(after.len());
                (!after[..end_rel].trim().is_empty()).then(|| rest[..hdr.len() + end_rel].trim_end().to_string())
            })
    };
    let recon_blocks: Vec<String> = extract_fence_blocks(raw_body, "```json-reconciliation", "```")
        .into_iter()
        .filter(|b| !b.is_empty())
        .map(|b| format!("```json-reconciliation\n{b}\n```"))
        .collect();

    let mut primary_lines = vec![verdict_line.clone(), String::new()];
    let mut lead = format!("Posted {} inline comment(s) ({sev_breakdown}).", comments.len());
    if !summary_only.is_empty() {
        lead.push_str(&format!(" {} additional finding(s) below.", summary_only.len()));
    }
    primary_lines.push(lead);
    if !summary_only.is_empty() {
        primary_lines.extend([String::new(), "### Additional Findings".into()]);
        append_finding_bullets(&mut primary_lines, &summary_only, &inline_arr);
    }
    if event == "REQUEST_CHANGES" {
        primary_lines.extend([String::new(), FEEDBACK_NUDGE.into()]);
    }
    if let Some(ref rs) = recon_section {
        primary_lines.extend([String::new(), rs.clone()]);
    }
    for rb in &recon_blocks {
        primary_lines.extend([String::new(), rb.clone()]);
    }
    primary_lines.extend([String::new(), render_findings_ledger_comment(&inline_ledger)]);
    if let Some(m) = extra_marker {
        primary_lines.extend([String::new(), m.into()]);
    }
    let primary = json!({
        "commit_id": expected.head_sha,
        "event": event,
        "body": primary_lines.join("\n"),
        "comments": comments,
    });

    let fb_arr = fallback_ledger["findings"].as_array().cloned().unwrap_or_default();
    let mut fb_lines = vec![verdict_line, String::new(), "### Findings".into()];
    append_finding_bullets(&mut fb_lines, &eligible, &fb_arr);
    if event == "REQUEST_CHANGES" {
        fb_lines.extend([String::new(), FEEDBACK_NUDGE.into()]);
    }
    if let Some(ref rs) = recon_section {
        fb_lines.extend([String::new(), rs.clone()]);
    }
    for rb in &recon_blocks {
        fb_lines.extend([String::new(), rb.clone()]);
    }
    fb_lines.extend([String::new(), render_findings_ledger_comment(&fallback_ledger)]);
    if let Some(m) = extra_marker {
        fb_lines.extend([String::new(), m.into()]);
    }
    let fallback = json!({
        "commit_id": expected.head_sha,
        "event": event,
        "body": fb_lines.join("\n"),
    });
    Ok((primary, Some(fallback)))
}

pub fn cmd_submit_review(
    event: &str,
    body_file: Option<&Path>,
    body_base64: Option<&str>,
    body_stdin: bool,
    empty_findings: bool,
    no_inline: bool,
) -> Result<(), String> {
    let expected = expected_from_env()?;
    if usize::from(body_file.is_some())
        + usize::from(body_base64.is_some())
        + usize::from(body_stdin)
        + usize::from(empty_findings)
        != 1
    {
        return Err("provide exactly one of --body-file, --body-base64, --body-stdin, or --empty-findings".into());
    }
    let mut ev = event.trim().to_ascii_uppercase();
    if !matches!(ev.as_str(), "APPROVE" | "REQUEST_CHANGES" | "COMMENT") {
        return Err("--event must be APPROVE, REQUEST_CHANGES, or COMMENT".into());
    }
    if empty_findings && ev == "APPROVE" {
        let reg_ok = env_opt("HEADGATE_FINDING_REGISTRY").is_none_or(|rp| {
            fs::read_to_string(rp)
                .ok()
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .is_some_and(|v| jstr(&v, "status") == "ok")
        });
        if !reg_ok
            || fetch_paginated(&reviews_ep(&expected))
                .map_or(true, |revs| should_downgrade_empty_approve(&revs, &expected.head_sha).is_some())
        {
            ev = "COMMENT".into();
        }
    }
    let risk = env::var("RISK_TIER").unwrap_or_else(|_| "unclassified".into());
    let mut body = if empty_findings {
        if ev == "REQUEST_CHANGES" {
            return Err("--empty-findings cannot be used with REQUEST_CHANGES".into());
        }
        let verdict = if ev == "COMMENT" { "Human Review Required" } else { "Ship It" };
        let ledger = json!({ "schema_version": 1, "repository": expected.repository, "pr_number": expected.pr_number, "head_sha": expected.head_sha, "findings": [] });
        format!(
            "## Verdict: {verdict} | Confidence: HIGH | Risk: {risk}\n\nNo findings identified in this pass.\n\n{}",
            render_findings_ledger_comment(&ledger)
        )
    } else if let Some(p) = body_file {
        fs::read_to_string(p).map_err(|e| format!("failed reading {}: {e}", p.display()))?
    } else if let Some(b64) = body_base64 {
        String::from_utf8(decode_base64(b64).ok_or_else(|| "--body-base64 invalid".to_string())?)
            .map_err(|_| "--body-base64 not UTF-8".to_string())?
    } else {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf).map_err(|e| e.to_string())?;
        buf
    };
    body = reframe_raw_ledger_to_base64(&body);
    let has_findings = matches!(
        extract_json_findings_ledger(&body),
        LedgerJsonResult::Ok(v) if v.get("findings").and_then(Value::as_array).is_some_and(|a| !a.is_empty())
    );
    if !empty_findings && !no_inline && has_findings {
        let visible = fetch_visible_diff_lines(&expected);
        let open_threads = if visible.is_empty() { HashSet::new() } else { fetch_open_bot_threads(&expected) };
        let (primary, fallback) = build_inline_review_payload(
            &body,
            &ev,
            &expected,
            &risk,
            &visible,
            &open_threads,
            MAX_INLINE_COMMENTS,
            None,
        )?;
        validate_review_submission(
            &primary,
            &expected,
            &risk,
            env_opt("HEADGATE_FINDING_REGISTRY").map(PathBuf::from).as_deref(),
        )?;
        return post_review_with_fallback(&expected, &risk, &primary, fallback.as_ref(), false);
    }
    let payload = json!({ "commit_id": expected.head_sha, "event": ev, "body": body });
    validate_review_submission(
        &payload,
        &expected,
        &risk,
        env_opt("HEADGATE_FINDING_REGISTRY").map(PathBuf::from).as_deref(),
    )?;
    post_review(&expected, &payload, false)
}

pub fn cmd_submit_preflight(github_output: Option<PathBuf>) -> Result<(), String> {
    let expected = expected_from_env()?;
    let risk = env::var("RISK_TIER").unwrap_or_else(|_| "unclassified".into());
    let pf: Value = serde_json::from_str(
        &fs::read_to_string(env::var("PREFLIGHT_FILE").unwrap_or_else(|_| "headgate_preflight.json".into()))
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let out_path = resolve_output_path(github_output);
    let emit = |blocking: usize, sub: bool, reused: bool| -> Result<(), String> {
        if let Some(ref p) = out_path {
            append_outputs(
                p,
                &[
                    ("has_blocking".into(), (blocking > 0).to_string()),
                    ("blocking_count".into(), blocking.to_string()),
                    ("submitted_review".into(), sub.to_string()),
                    ("review_reused".into(), reused.to_string()),
                ],
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(())
    };
    let blocking: Vec<&Value> =
        pf.get("findings").and_then(Value::as_array).into_iter().flatten().filter(|f| is_blocking_sev(f)).collect();
    if blocking.is_empty() {
        return emit(0, false, false);
    }
    let visible = fetch_visible_diff_lines(&expected);
    let lf: Vec<Value> = blocking
        .iter()
        .enumerate()
        .filter_map(|(idx, f)| {
            let (rule_id, fp, line) = (
                jstr(f, "rule_id"),
                normalize_diff_path(jstr(f, "path")),
                f.get("line").and_then(Value::as_u64).unwrap_or(0),
            );
            if !visible.get(fp).is_some_and(|s| s.resolve_anchor(line, line).is_some()) {
                return None;
            }
            let cat = if rule_id.starts_with("SEC-") || rule_id.starts_with("GOSEC-") {
                "security"
            } else if ["GO-RACE-", "GO-GLOBAL-", "GO-GOROUTINE-"].iter().any(|p| rule_id.starts_with(p)) {
                "concurrency"
            } else if ["GO-FUNC-", "GO-TYPED-", "GO-DEPRECATED-"].iter().any(|p| rule_id.starts_with(p)) {
                "quality"
            } else {
                "correctness"
            };
            let title = match jstr(f, "title") {
                "" => rule_id,
                t => t,
            };
            Some(finding_entry(
                format!("PF-{:03}-{rule_id}-{line}", idx + 1),
                cat,
                &match jstr(f, "severity") {
                    "" => "high".into(),
                    s => s.to_ascii_lowercase(),
                },
                &match jstr(f, "confidence") {
                    "" => "medium".into(),
                    c => c.to_ascii_lowercase(),
                },
                format!("deterministic-preflight:{rule_id}"),
                fp.into(),
                line,
                format!(
                    "{title}: {}",
                    match jstr(f, "message") {
                        "" => title,
                        m => m,
                    }
                ),
                match jstr(f, "remediation") {
                    "" => "Review and fix.",
                    r => r,
                },
                Some(rule_id),
                "summary",
            ))
        })
        .collect();
    if lf.is_empty() {
        return emit(0, false, false);
    }
    if fetch_paginated(&reviews_ep(&expected))?.iter().any(|r| {
        bot_head(r, &expected.head_sha)
            && ["<!-- headgate-findings-ledger", "```json-findings-ledger", PREFLIGHT_MARKER]
                .iter()
                .any(|m| jstr(r, "body").contains(m))
    }) {
        return emit(lf.len(), false, true);
    }
    let ledger = json!({ "schema_version": 1, "repository": expected.repository, "pr_number": expected.pr_number, "head_sha": expected.head_sha, "findings": lf });
    let mut lines = vec![
        format!("## Verdict: Needs Work | Confidence: HIGH | Risk: {risk}"),
        String::new(),
        format!("Deterministic HeadGate preflight found {} blocking finding(s).", lf.len()),
        String::new(),
    ];
    for f in lf.iter().take(12) {
        lines.push(format!(
            "- {} {}:{} - {}",
            jstr(f, "severity").to_ascii_uppercase(),
            jptr(f, "/location/path"),
            f.pointer("/location/start_line").and_then(Value::as_u64).unwrap_or(0),
            jstr(f, "evidence")
        ));
    }
    lines.extend([String::new(), render_findings_ledger_comment(&ledger), String::new(), PREFLIGHT_MARKER.into()]);
    let open_threads = fetch_open_bot_threads(&expected);
    let (primary, fallback) = build_inline_review_payload(
        &lines.join("\n"),
        "REQUEST_CHANGES",
        &expected,
        &risk,
        &visible,
        &open_threads,
        12,
        Some(PREFLIGHT_MARKER),
    )?;
    validate_review_submission(&primary, &expected, &risk, None)?;
    post_review_with_fallback(&expected, &risk, &primary, fallback.as_ref(), true)?;
    emit(lf.len(), true, false)
}

fn current_head_bot_reviews(reviews: Vec<Value>, head_sha: &str, ignore_preflight: bool) -> Vec<Value> {
    let mut out: Vec<Value> = reviews
        .into_iter()
        .filter(|r| bot_head(r, head_sha) && (!ignore_preflight || !jstr(r, "body").contains(PREFLIGHT_MARKER)))
        .collect();
    out.sort_by(|a, b| jstr(a, "submitted_at").cmp(jstr(b, "submitted_at")));
    out
}
fn ignore_preflight_env(explicit: Option<bool>) -> bool {
    explicit.map(|b| !b).unwrap_or_else(|| {
        env::var("PREFLIGHT_HAS_BLOCKING")
            .is_ok_and(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "false" | "0"))
    })
}

fn collect_validated_ledgers(reviews: &[Value], expected: &ExpectedRepo) -> Result<ValidatedLedgers, String> {
    if reviews.is_empty() {
        return Err("No current-head HeadGate review was found after the model review steps.".into());
    }
    let terminal_id = reviews
        .iter()
        .rfind(|r| matches!(jstr(r, "state"), "APPROVED" | "CHANGES_REQUESTED"))
        .and_then(|r| r.get("id").and_then(Value::as_u64));
    let (mut ok_ledgers, mut warnings, mut first_bad) = (Vec::new(), Vec::new(), None);
    for r in reviews {
        let (rid, st, body) = (r.get("id").and_then(Value::as_u64), jstr(r, "state"), jstr(r, "body"));
        let res = match extract_json_findings_ledger(body) {
            LedgerJsonResult::Missing(w) => Err((st == "COMMENTED", w)),
            LedgerJsonResult::Invalid(w) => Err((false, w)),
            LedgerJsonResult::Ok(v) => {
                validate_findings_ledger(&coerce_legacy_findings_ledger(v, expected), expected).map_err(|w| (false, w))
            }
        };
        match res {
            Ok(v) => ok_ledgers.push((rid, v)),
            Err((harmless, warn)) => {
                if terminal_id.is_some_and(|tid| Some(tid) == rid) {
                    return Err(format!("Latest terminal review {rid:?} invalid: {warn}"));
                }
                if harmless {
                    warnings.push(format!("review {rid:?}: skipped COMMENTED review without ledger"));
                } else {
                    warnings.push(format!("review {rid:?}: skipped superseded review ({warn})"));
                    if first_bad.is_none() {
                        first_bad = Some(warn);
                    }
                }
            }
        }
    }
    if terminal_id.is_none() {
        if let Some(w) = first_bad {
            return Err(format!("Malformed non-terminal ledger: {w}"));
        }
    }
    if ok_ledgers.is_empty() {
        return Err("No current-head HeadGate review with a valid findings ledger was found.".into());
    }
    Ok((ok_ledgers, warnings))
}

pub fn probe_valid_review(
    repo: &str,
    pr_number: &str,
    head_sha: &str,
    preflight_has_blocking: Option<bool>,
) -> Result<bool, String> {
    let expected = ExpectedRepo {
        repository: repo.into(),
        pr_number: pr_number.parse().map_err(|_| "invalid PR_NUMBER".to_string())?,
        head_sha: head_sha.into(),
    };
    let revs = current_head_bot_reviews(
        fetch_paginated(&reviews_ep(&expected))?,
        head_sha,
        ignore_preflight_env(preflight_has_blocking),
    );
    Ok(collect_validated_ledgers(&revs, &expected).is_ok())
}

pub fn cmd_ensure_review(probe: bool) -> i32 {
    let (Ok(exp), Ok(raw)) = (expected_from_env(), expected_from_env().and_then(|e| fetch_paginated(&reviews_ep(&e))))
    else {
        return 65;
    };
    match collect_validated_ledgers(&current_head_bot_reviews(raw, &exp.head_sha, ignore_preflight_env(None)), &exp) {
        Ok(_) => {
            println!("::notice::HeadGate review validation passed");
            0
        }
        Err(reason) if probe => {
            let _ = reason;
            1
        }
        Err(reason) => {
            let full =
                format!("HeadGate review incomplete: {}", reason.split_whitespace().collect::<Vec<_>>().join(" "));
            let desc = if full.chars().count() <= 140 {
                full
            } else {
                format!("{}...", full.chars().take(137).collect::<String>())
            };
            let _ = gh_api_bytes(
                &[
                    &format!("repos/{}/statuses/{}", exp.repository, exp.head_sha),
                    "--method",
                    "POST",
                    "-f",
                    "state=failure",
                    "-f",
                    "context=headgate/gate",
                    "-f",
                    &format!("description={desc}"),
                    "--silent",
                ],
                None,
            );
            eprintln!("::error::HeadGate review incomplete: {reason}");
            66
        }
    }
}

pub fn cmd_ledger() -> Result<(), String> {
    let exp = expected_from_env()?;
    let revs = current_head_bot_reviews(fetch_paginated(&reviews_ep(&exp))?, &exp.head_sha, ignore_preflight_env(None));
    let (validated, mut warnings) = collect_validated_ledgers(&revs, &exp)?;
    let (mut findings, mut used) = (Vec::new(), HashSet::new());
    for (rid, v) in &validated {
        for mut f in v["findings"].as_array().cloned().unwrap_or_default() {
            let fid = jstr(&f, "id").to_string();
            if !used.insert(fid.clone()) {
                let base = format!("review-{}-{fid}", rid.map_or("unknown".into(), |n| n.to_string()));
                let (mut cand, mut n) = (base.clone(), 2);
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
    if let Some(tw) = env_opt("TEST_WIRING_FILE")
        .filter(|s| Path::new(s).exists())
        .and_then(|s| fs::read_to_string(s).ok())
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
    {
        if jstr(&tw, "status") == "NOT-wired"
            && tw.get("new_or_moved_tests").and_then(Value::as_u64).unwrap_or(0) > 0
            && !findings.iter().any(|f| jstr(f, "id") == "WIRING-001")
        {
            let dir = jptr(&tw, "/results/0/dir");
            findings.push(finding_entry(
                "WIRING-001".into(),
                "tests",
                "medium",
                "high",
                "test-wiring".into(),
                if dir.is_empty() { "package.json".into() } else { format!("{dir}/package.json") },
                1,
                format!("New or moved tests are NOT wired into CI (name-level check). {WIRING_LIMITATION}"),
                "Align the package test script name with the exact CI command or turbo task.",
                None,
                "artifact_only",
            ));
        }
    }
    let review_ids: Vec<Value> = revs.iter().filter_map(|r| r.get("id").cloned()).collect();
    let normalized = json!({
        "schema_version": 1, "repository": exp.repository, "pr_number": exp.pr_number, "head_sha": exp.head_sha,
        "review_id": review_ids.last().cloned().unwrap_or(Value::Null), "review_ids": review_ids,
        "generated_at": "", "warnings": warnings, "findings": findings, "summary": summarize_ledger(&findings),
    });
    write_str(
        env::var("LEDGER_OUTPUT").unwrap_or_else(|_| "headgate-findings-ledger.json".into()),
        &format!("{}\n", serde_json::to_string_pretty(&normalized).unwrap_or_default()),
    )?;
    write_str(
        env::var("SUMMARY_OUTPUT").unwrap_or_else(|_| "headgate-findings-ledger.md".into()),
        &render_summary_markdown(&normalized),
    )
}

fn recover_payload(body: &str, exp: &ExpectedRepo, risk: &str, reg: Option<&Path>) -> Option<Value> {
    // Only recover a complete review. An interrupted or degraded draft is never an implicit approval.
    let verdict = parse_verdict_line(body)?;
    let LedgerJsonResult::Ok(val) = extract_json_findings_ledger(body) else { return None };
    let ledger = validate_findings_ledger(&val, exp).ok()?;
    let findings = ledger["findings"].as_array()?;
    let prior = extract_and_validate_reconciliation(body, &exp.pr_number.to_string(), &exp.head_sha).ok()?;
    let event = if findings.iter().any(is_blocking_sev)
        || prior.is_some_and(|p| p.entries.iter().any(|e| e.blocks_automation))
    {
        "REQUEST_CHANGES"
    } else if findings.is_empty() && verdict.event == "REQUEST_CHANGES" {
        return None;
    } else if !matches!(risk.trim(), "R0" | "R1" | "R2") || verdict.event == "COMMENT" {
        "COMMENT"
    } else {
        "APPROVE"
    };
    let canonical = canonicalize_verdict_line(&reframe_raw_ledger_to_base64(body), event).ok()?;
    let payload = json!({ "commit_id": exp.head_sha, "event": event, "body": canonical });
    validate_review_submission(&payload, exp, risk, reg).ok()?;
    Some(payload)
}

pub fn cmd_recover_review() -> i32 {
    let Ok(exp) = expected_from_env() else { return 65 };
    let exec_file = env_opt("CLAUDE_EXECUTION_FILE")
        .or_else(|| env_opt("RUNNER_TEMP").map(|t| format!("{t}/claude-execution-output.json")));
    let Some(msgs) = exec_file
        .filter(|p| Path::new(p).exists())
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|raw| serde_json::from_str::<Vec<Value>>(&raw).ok())
    else {
        return 0;
    };
    let (risk, reg) =
        (env::var("RISK_TIER").unwrap_or_default(), env_opt("HEADGATE_FINDING_REGISTRY").map(PathBuf::from));
    let mut latest = None;
    for item in msgs
        .iter()
        .filter_map(|m| m.pointer("/message/content").or_else(|| m.get("content")).and_then(Value::as_array))
        .flatten()
    {
        let text = match (jstr(item, "type"), jstr(item, "name")) {
            ("tool_use", "Write") => Some(("write-tool-body", jptr(item, "/input/content"))),
            ("text", _) => Some(("assistant-text", jstr(item, "text"))),
            _ => None,
        };
        if let Some((src, c)) = text.filter(|(_, c)| c.contains("headgate-findings-ledger")) {
            latest = Some((src, c));
        }
    }
    let Some((src, body)) = latest else { return 0 };
    let Some(payload) = recover_payload(body, &exp, &risk, reg.as_deref()) else { return 0 };
    if fetch_paginated(&reviews_ep(&exp)).is_ok_and(|revs| {
        revs.iter().any(|r| {
            bot_head(r, &exp.head_sha) && reframe_raw_ledger_to_base64(jstr(r, "body")) == jstr(&payload, "body")
        })
    }) {
        return 0;
    }
    if let Err(e) = post_review(&exp, &payload, false) {
        eprintln!("::error::HeadGate review recovery failed: {e}");
        return 65;
    }
    println!("::notice::HeadGate recovered {} review from {src}", jstr(&payload, "event"));
    0
}

pub fn cmd_record_security_pass() {
    let (Ok(exp), Ok(pre)) = (expected_from_env(), env::var("PRECOUNT").unwrap_or_default().trim().parse::<usize>())
    else {
        return;
    };
    let hash = env::var("SECURITY_DIFF_HASH").unwrap_or_default();
    if hash.len() != 64 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return;
    }
    if fetch_paginated(&reviews_ep(&exp))
        .ok()
        .is_none_or(|revs| revs.iter().filter(|r| bot_head(r, &exp.head_sha)).count() <= pre)
    {
        return;
    }
    let Ok(comments) = fetch_paginated(&format!("repos/{}/issues/{}/comments", exp.repository, exp.pr_number)) else {
        return;
    };
    let mut reg_match: Option<(u64, String, Vec<Value>)> = None;
    for c in &comments {
        if jptr(c, "/user/login") != BOT_LOGIN || jptr(c, "/user/type") != "Bot" {
            continue;
        }
        let blks = extract_fence_blocks(jstr(c, "body"), SEC_REG_MARKER, "-->");
        if blks.len() != 1 {
            continue;
        }
        if let Some(reg) =
            serde_json::from_str::<Value>(blks[0]).ok().filter(|r| r.get("version").and_then(Value::as_u64) == Some(1))
        {
            let (cid, created) = (c.get("id").and_then(Value::as_u64).unwrap_or(0), jstr(c, "created_at").to_string());
            if reg_match.as_ref().is_none_or(|(_, old, _)| &created < old) {
                reg_match =
                    Some((cid, created, reg.get("entries").and_then(Value::as_array).cloned().unwrap_or_default()));
            }
        }
    }
    let (target_id, mut entries) = reg_match.map_or((None, Vec::new()), |(id, _, e)| (Some(id), e));
    if entries.iter().any(|e| jstr(e, "h") == hash) {
        return;
    }
    entries.push(json!({ "h": hash, "head_sha": exp.head_sha, "base_sha": env::var("BASE_SHA").unwrap_or_default(), "run_id": env::var("RUN_ID").unwrap_or_default(), "completed_at": "recorded" }));
    while entries.len() > 20 {
        entries.remove(0);
    }
    let payload = json!({ "body": format!("HeadGate security-pass dedup registry (machine-managed; do not edit).\n\n{SEC_REG_MARKER}\n{}\n-->", json!({ "version": 1, "pr": exp.pr_number, "entries": entries })) }).to_string();
    let ep = target_id.map_or_else(
        || format!("repos/{}/issues/{}/comments", exp.repository, exp.pr_number),
        |cid| format!("repos/{}/issues/comments/{cid}", exp.repository),
    );
    let _ = gh_api_bytes(
        &[&ep, "--method", if target_id.is_some() { "PATCH" } else { "POST" }, "--input", "-"],
        Some(&payload),
    );
}

pub fn cmd_prepare_git_refs() -> Result<(), String> {
    let exp = expected_from_env()?;
    let base_ref = match env_opt("BASE_REF") {
        Some(r) => r,
        None => {
            let o = Command::new("gh")
                .args([
                    "pr",
                    "view",
                    &exp.pr_number.to_string(),
                    "--repo",
                    &exp.repository,
                    "--json",
                    "baseRefName",
                    "-q",
                    ".baseRefName",
                ])
                .output()
                .map_err(|e| e.to_string())?;
            if !o.status.success() {
                return Err("failed resolving PR baseRefName".into());
            }
            String::from_utf8_lossy(&o.stdout).trim().into()
        }
    };
    if base_ref.is_empty() || base_ref.starts_with('-') {
        return Err(format!("invalid PR base ref {base_ref:?}"));
    }
    let git = |args: &[&str]| -> Result<String, String> {
        let o = Command::new("git").args(args).output().map_err(|e| e.to_string())?;
        if !o.status.success() {
            return Err(format!("git {} failed: {}", args.join(" "), String::from_utf8_lossy(&o.stderr)));
        }
        Ok(String::from_utf8_lossy(&o.stdout).trim().into())
    };
    git(&["check-ref-format", "--branch", &base_ref])?;
    let head = git(&["rev-parse", "--verify", "HEAD^{commit}"])?;
    if head != exp.head_sha {
        return Err(format!("review checkout HEAD mismatch: expected {}, got {head}", exp.head_sha));
    }
    git(&["fetch", "--no-tags", "origin", &format!("+refs/heads/{base_ref}:refs/remotes/origin/{base_ref}")])?;
    git(&["update-ref", &format!("refs/heads/{base_ref}"), &format!("refs/remotes/origin/{base_ref}")])?;
    Ok(())
}

pub fn cmd_test_wiring() {
    let cf = env::var("CONTEXT_FILE").unwrap_or_default();
    let cd = env_opt("CONTEXT_DIR")
        .or_else(|| Path::new(&cf).parent().map(|p| p.display().to_string()))
        .unwrap_or_else(|| "/tmp".into());
    let run_inner = || -> Result<(), String> {
        if cf.is_empty() || !Path::new(&cf).exists() {
            return Err("CONTEXT_FILE is required".into());
        }
        let root = PathBuf::from(env::var("REPO_ROOT").unwrap_or_else(|_| ".".into()));
        let (head, base) = (req_env("HEAD_SHA")?, env_opt("BASE_SHA").unwrap_or_default());
        let o = Command::new("git")
            .args(["diff", "--name-status", &format!("{base}..{head}")])
            .current_dir(&root)
            .output()
            .map_err(|e| e.to_string())?;
        let (mut new_tests, mut fe_files, mut pkg_dirs) = (Vec::new(), Vec::new(), BTreeSet::new());
        for l in String::from_utf8_lossy(&o.stdout).lines().filter(|l| !l.trim().is_empty()) {
            let cols: Vec<&str> = l.split('\t').collect();
            let (st, p) = (
                cols[0],
                if cols[0].starts_with(['R', 'C']) && cols.len() >= 3 {
                    cols[2]
                } else if cols.len() >= 2 {
                    cols[1]
                } else {
                    continue;
                },
            );
            if (p.contains("/tests/")
                || p.contains("/__tests__/")
                || [".test.js", ".test.ts", ".test.tsx", ".spec.ts", "_test.go"].iter().any(|s| p.ends_with(s)))
                && st.starts_with(['A', 'R'])
            {
                new_tests.push(p.to_string());
                let mut cur = Path::new(p).parent().unwrap_or(Path::new(""));
                while !cur.as_os_str().is_empty() {
                    if root.join(cur).join("package.json").exists() {
                        pkg_dirs.insert(cur.display().to_string());
                        break;
                    }
                    cur = cur.parent().unwrap_or(Path::new(""));
                }
                if cur.as_os_str().is_empty() && root.join("package.json").exists() {
                    pkg_dirs.insert(String::new());
                }
            }
            if [".tsx", ".jsx", ".ts", ".js"].iter().any(|e| p.ends_with(e)) && st != "D" {
                fe_files.push(p.to_string());
            }
        }
        let reason = if !pkg_dirs.is_empty() {
            "no provable command targets this package (workspace fanout, indirection, or external CI)"
        } else if new_tests.is_empty() {
            "no test, package-script, turbo, or workflow changes"
        } else {
            "changed tests belong to no local package.json (non-JS runner)"
        };
        let mut sec = format!("\n### Test Wiring\n- **Status:** `not-applicable` — {reason}\n");
        let lifecycle: Vec<_> = fe_files
            .iter()
            .take(40)
            .filter(|p| {
                Command::new("git")
                    .args(["diff", &format!("{base}..{head}"), "--", p])
                    .current_dir(&root)
                    .output()
                    .ok()
                    .is_some_and(|d| {
                        String::from_utf8_lossy(&d.stdout)
                            .lines()
                            .filter(|l| l.starts_with('+') && !l.starts_with("+++"))
                            .any(|l| {
                                ["useEffect", "useMemo", "useCallback", "React.lazy", "Suspense", "unmount"]
                                    .iter()
                                    .any(|k| l.contains(k))
                            })
                    })
            })
            .cloned()
            .collect();
        if !lifecycle.is_empty() {
            sec.push_str(&format!("\n#### Behavior-Parity Lens (lifecycle/data-flow changes detected)\nFiles: {}\nTrace runtime state on unmount, pre-deferral interaction, and effect re-runs; static reachability is not sufficient.\n", lifecycle.join(", ")));
        }
        sec.push('\n');
        if let Ok(mut f) = OpenOptions::new().append(true).open(&cf) {
            let _ = f.write_all(sec.as_bytes());
        }
        let snap = json!({ "schema_version": 1, "status": "not-applicable", "limitation": WIRING_LIMITATION, "new_or_moved_tests": new_tests.len(), "results": [], "reason": reason });
        write_str(
            Path::new(&cd).join("headgate_test_wiring.json"),
            &serde_json::to_string_pretty(&snap).unwrap_or_default(),
        )
    };
    if let Err(e) = run_inner() {
        println!("::warning::HeadGate test wiring check failed: {e}");
    }
}

const SAMPLE_GO: &str = "package payment\n\nimport (\n\t\"database/sql\"\n\t\"fmt\"\n\t\"net/http\"\n)\n\nconst gatewayEndpoint = \"http://payments.internal/v1/capture\"\n\nfunc NewGatewayClient() *http.Client {\n\treturn &http.Client{}\n}\n\nfunc FindInvoice(db *sql.DB, invoiceID string) (*sql.Rows, error) {\n\tquery := fmt.Sprintf(\"SELECT id, amount_cents FROM invoices WHERE id = '%s'\", invoiceID)\n\treturn db.Query(query)\n}\n";
const SAMPLE_TSX: &str = "import React from 'react';\n\nexport function CheckoutBadge({ labelHtml }: { labelHtml: string }) {\n  return <span dangerouslySetInnerHTML={{ __html: labelHtml }} />;\n}\n";

fn unified_diff(path: &str, content: &str) -> String {
    let ls: Vec<&str> = content.lines().collect();
    let mut s = format!(
        "diff --git a/{path} b/{path}\nnew file mode 100644\n--- /dev/null\n+++ b/{path}\n@@ -0,0 +1,{} @@\n",
        ls.len()
    );
    for l in ls {
        s.push('+');
        s.push_str(l);
        s.push('\n');
    }
    s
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
    if !dry_run && !sample {
        return Err("use `node scripts/headgate-local-review.js` for live LLM review or pass --sample --dry-run".into());
    }
    let provider = if !provider_arg.trim().is_empty() {
        provider_arg.trim().to_ascii_lowercase()
    } else if env_opt("XAI_API_KEY").is_some() {
        "xai".into()
    } else if env_opt("ANTHROPIC_API_KEY").is_some() {
        "anthropic".into()
    } else if env_opt("OPENAI_API_KEY").is_some() {
        "openai-compatible".into()
    } else {
        "xai".into()
    };
    let (mut file_list, mut diff_lines, mut findings, mut covered, mut diff) =
        (Vec::new(), 0usize, Vec::new(), Vec::new(), String::new());
    let items: Vec<(String, String)> = if sample || files.is_empty() {
        vec![
            ("internal/payment/client.go".into(), SAMPLE_GO.into()),
            ("web/CheckoutBadge.tsx".into(), SAMPLE_TSX.into()),
        ]
    } else {
        files.iter().filter_map(|f| fs::read_to_string(f).ok().map(|c| (f.clone(), c))).collect()
    };
    for (p, body) in items {
        diff_lines += body.lines().count();
        diff.push_str(&unified_diff(&p, &body));
        if is_analyzable_source(Path::new(&p), &body) {
            covered.push(p.clone());
        }
        findings.extend(analyze_file(Path::new(&p), &body));
        file_list.push(p);
    }
    let sec_files = file_list.iter().filter(|f| is_security_path(f, "")).count().max(
        findings
            .iter()
            .filter(|f| {
                matches!(f.severity, "critical" | "high")
                    && (f.rule_id.starts_with("SEC-") || f.rule_id.starts_with("GOSEC-"))
            })
            .count(),
    );
    let (has_go, has_fe) = (
        file_list.iter().any(|f| f.ends_with(".go")),
        file_list.iter().any(|f| f.ends_with(".ts") || f.ends_with(".tsx") || f.ends_with(".jsx")),
    );
    let risk_tier = if !risk_arg.trim().is_empty() {
        risk_arg.trim().to_ascii_uppercase()
    } else if sec_files > 0 || file_list.iter().any(|f| is_governance_path(f)) {
        "R3".into()
    } else if diff_lines > 400 || file_list.len() > 8 {
        "R2".into()
    } else {
        "R1".into()
    };
    let plan = plan_budget(BudgetInput {
        mode: "gate".into(),
        risk_tier: risk_tier.clone(),
        review_files: file_list.len(),
        skipped_files: 0,
        security_files: sec_files,
        diff_lines,
        has_go,
        has_frontend: has_fe,
        resolved_features: "{}".into(),
        min_complexity: String::new(),
        provider: provider.clone(),
        model_override: model_arg.into(),
    })?;
    let status = if findings.is_empty() { "passed" } else { "completed_with_findings" };
    let report = PreflightReport {
        status,
        duration_ms: 0,
        findings,
        covered_paths: covered,
        analyzers: vec![AnalyzerRun { id: "headgate-custom-go-security", status, duration_ms: 0, message: None }],
    };
    if json_out {
        println!("{}", serde_json::to_string_pretty(&json!({ "mode": "dry-run", "provider": provider, "model": plan.model, "riskTier": risk_tier, "files": file_list, "diff": diff, "preflight": report, "budgetPlan": plan })).unwrap_or_default());
    } else {
        println!(
            "HeadGate Dry Run | provider={provider} model={} risk={risk_tier} route={} findings={}",
            plan.model,
            plan.review_route,
            report.findings.len()
        );
        for f in &report.findings {
            println!("  - [{}] {} {}:{} — {}", f.rule_id, f.severity.to_ascii_uppercase(), f.path, f.line, f.title);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::extract_json_findings_ledger;

    #[test]
    fn recovery_distinguishes_advice_blockers_and_incomplete_reviews() {
        let exp = ExpectedRepo { repository: "sample/app".into(), pr_number: 29, head_sha: "abc".into() };
        let review = |severity: &str| {
            let findings: Vec<_> = (!severity.is_empty())
                .then(|| {
                    finding_entry(
                        "FAST-003".into(),
                        "correctness",
                        severity,
                        "medium",
                        "model".into(),
                        "review.js".into(),
                        1,
                        "A resolution matches two records.".into(),
                        "Bind the exact record.",
                        None,
                        "summary",
                    )
                })
                .into_iter()
                .collect();
            let ledger = render_findings_ledger_comment(&json!({
                "schema_version": 1, "repository": exp.repository, "pr_number": 29, "head_sha": "abc", "findings": findings,
            }));
            format!("## Verdict: Needs Work\n\n{ledger}")
        };
        let advice = review("medium");
        let recovered = recover_payload(&advice, &exp, "R2", None).unwrap();
        assert_eq!(recovered["event"], "APPROVE");
        assert!(jstr(&recovered, "body").starts_with("## Verdict: Ship It"));
        assert_eq!(recover_payload(&advice, &exp, "R3", None).unwrap()["event"], "COMMENT");
        let high = review("high").replace("Needs Work", "Ship It");
        assert_eq!(recover_payload(&high, &exp, "R0", None).unwrap()["event"], "REQUEST_CHANGES");
        assert!(recover_payload(&review(""), &exp, "R1", None).is_none());
        assert!(recover_payload(&review("unparseable"), &exp, "R1", None).is_none());
        let pending = advice
            + r#"
```json-reconciliation
{"pr":29,"head_sha":"abc","reconciliation_failed":false,"entries":[{"prior_finding_ref":"FAST-001","thread_id":null,"status":"STILL OPEN","automation_eligible":false,"blocks_automation":true}]}
```"#;
        assert_eq!(recover_payload(&pending, &exp, "R2", None).unwrap()["event"], "REQUEST_CHANGES");
        assert!(recover_payload(&pending.replace("abc", "wrong"), &exp, "R2", None).is_none());
    }

    #[test]
    fn review_post_endpoint_and_sample_dry_run_work() {
        let s = |xs: &[&str]| xs.iter().map(|x| (*x).into()).collect::<Vec<String>>();
        assert!(is_review_post(&s(&["api", "repos/o/r/pulls/42/reviews", "--method", "POST", "--input", "-"])));
        assert!(!is_review_post(&s(&["api", "repos/o/r/issues/42/comments", "--method", "POST", "--input", "-"])));
        assert!(cmd_review(true, true, true, "xai", "", "", &[]).is_ok());
    }

    #[test]
    fn diff_visibility_handles_right_left_ranges_and_cross_hunk_fallback() {
        let patch = concat!(
            "@@ -5,3 +5,4 @@\n",
            " ctx5\n",
            "-deleted6\n",
            "+added6\n",
            "+added7\n",
            " ctx8\n",
            "@@ -40,2 +41,2 @@\n",
            " ctx41\n",
            "+added42\n",
        );
        let vis = parse_diff_visible_lines(patch);
        assert_eq!(vis.resolve_anchor(6, 7), Some(("RIGHT", Some(6), 7)));
        assert_eq!(vis.resolve_anchor(6, 42), Some(("RIGHT", None, 6)));
        assert_eq!(vis.resolve_anchor(6, 6), Some(("RIGHT", None, 6)));
        assert_eq!(vis.resolve_anchor(99, 99), None);

        let left_only = parse_diff_visible_lines("@@ -10,3 +10,1 @@\n keep10\n-gone11\n-gone12\n");
        assert!(!left_only.right.contains(&11) && !left_only.right.contains(&12));
        assert_eq!(left_only.resolve_anchor(11, 12), Some(("LEFT", Some(11), 12)));
        assert_eq!(left_only.resolve_anchor(11, 11), Some(("LEFT", None, 11)));
    }

    #[test]
    fn build_inline_review_payload_pins_dedupes_preserves_recon_and_builds_fallback() {
        let exp = ExpectedRepo { repository: "o/r".into(), pr_number: 42, head_sha: "abc123".into() };
        let mut visible = BTreeMap::new();
        visible.insert("a.go".into(), parse_diff_visible_lines("@@ -10,2 +10,5 @@\n c10\n+l11\n+l12\n+l13\n+l14\n"));
        let open_threads: HashSet<(String, u64)> = [("a.go".into(), 14)].into_iter().collect();
        let ledger = json!({
            "schema_version": 1, "repository": "o/r", "pr_number": 42, "head_sha": "abc123",
            "findings": [
                {
                    "id": "F-LOW", "category": "quality", "severity": "low", "confidence": "medium",
                    "source_detector": "fast-structured-markdown",
                    "location": { "path": "a.go", "start_line": 11, "end_line": 11 },
                    "evidence": "Minor naming detail.", "suggested_fix": "Rename var.",
                    "suggestion": { "applicability": "non_committable_guidance", "state": "withheld", "accepted": null },
                    "duplicate_group": null, "publish_decision": "summary"
                },
                {
                    "id": "F-CRIT", "category": "security", "severity": "critical", "confidence": "high",
                    "source_detector": "fast-structured-markdown",
                    "location": { "path": "./b/a.go", "start_line": 12, "end_line": 13 },
                    "evidence": "SQL built from string. Consequence: Auth bypass.", "suggested_fix": "Use parameterized query.",
                    "suggestion": { "applicability": "non_committable_guidance", "state": "withheld", "accepted": null },
                    "duplicate_group": null, "publish_decision": "summary"
                },
                {
                    "id": "F-OPEN", "category": "correctness", "severity": "high", "confidence": "high",
                    "source_detector": "fast-structured-markdown",
                    "location": { "path": "a.go", "start_line": 14, "end_line": 14 },
                    "evidence": "Open thread exists here.", "suggested_fix": "Fix open thread.",
                    "suggestion": { "applicability": "non_committable_guidance", "state": "withheld", "accepted": null },
                    "duplicate_group": null, "publish_decision": "summary"
                },
                {
                    "id": "F-OUT", "category": "missing_tests", "severity": "medium", "confidence": "medium",
                    "source_detector": "fast-structured-markdown",
                    "location": { "path": "outside.go", "start_line": 99, "end_line": 99 },
                    "evidence": "Not in diff.", "suggested_fix": "Add test.",
                    "suggestion": { "applicability": "non_committable_guidance", "state": "withheld", "accepted": null },
                    "duplicate_group": null, "publish_decision": "summary"
                },
                {
                    "id": "F-DUP", "category": "quality", "severity": "info", "confidence": "low",
                    "source_detector": "fast-structured-markdown",
                    "location": { "path": "a.go", "start_line": 11, "end_line": 11 },
                    "evidence": "Suppressed dup.", "suggested_fix": "Skip.",
                    "suggestion": { "applicability": "not_applicable", "state": "not_applicable", "accepted": null },
                    "duplicate_group": "g1", "publish_decision": "duplicate_suppressed", "carried_from_round": 1
                }
            ]
        });
        let b64 = render_findings_ledger_comment(&ledger);
        let raw_body = format!(
            "## Verdict: Needs Work | Risk: R2\n\n### Findings\n\n- big text\n\n## Reconciliation\n\n- `PRIOR-1`: fixed\n\n```json-reconciliation\n{{\"pr\":42,\"head_sha\":\"abc123\",\"reconciliation_failed\":false,\"entries\":[]}}\n```\n\n{b64}"
        );

        let (primary, fb) =
            build_inline_review_payload(&raw_body, "REQUEST_CHANGES", &exp, "R2", &visible, &open_threads, 1, None)
                .unwrap();
        let comments = primary["comments"].as_array().unwrap();
        assert_eq!(comments.len(), 1);
        assert_eq!(comments[0]["path"].as_str(), Some("a.go"));
        assert_eq!(comments[0]["start_line"].as_u64(), Some(12));
        assert_eq!(comments[0]["line"].as_u64(), Some(13));
        assert_eq!(comments[0]["side"].as_str(), Some("RIGHT"));
        let cbody = comments[0]["body"].as_str().unwrap();
        assert!(cbody.contains("**issue (blocking):**") && cbody.contains("**Why it matters:** Auth bypass."));
        let pbody = primary["body"].as_str().unwrap();
        assert!(pbody.contains("Posted 1 inline comment(s) (1 critical)."));
        assert!(
            pbody.contains("### Additional Findings")
                && pbody.contains("F-OPEN")
                && pbody.contains("F-OUT")
                && pbody.contains("F-LOW")
        );
        assert!(!pbody.contains("F-DUP"));
        assert!(pbody.contains("## Reconciliation\n\n- `PRIOR-1`: fixed"));
        assert!(pbody.contains("json-reconciliation"));
        let LedgerJsonResult::Ok(pl) = extract_json_findings_ledger(pbody) else { panic!("missing ledger") };
        assert_eq!(pl["summary"]["by_publish_decision"]["inline"].as_u64(), Some(1));
        assert_eq!(pl["summary"]["by_publish_decision"]["summary"].as_u64(), Some(3));
        assert_eq!(pl["summary"]["by_publish_decision"]["duplicate_suppressed"].as_u64(), Some(1));
        assert!(validate_review_submission(&primary, &exp, "R2", None).is_ok());

        let fallback = fb.expect("fallback expected");
        assert!(fallback.get("comments").is_none());
        let fbody = fallback["body"].as_str().unwrap();
        assert!(fbody.contains("## Reconciliation\n\n- `PRIOR-1`: fixed"));
        assert!(fbody.contains("json-reconciliation"));
        assert!(validate_review_submission(&fallback, &exp, "R2", None).is_ok());
        let LedgerJsonResult::Ok(fbl) = extract_json_findings_ledger(fallback["body"].as_str().unwrap()) else {
            panic!("missing fb ledger");
        };
        assert_eq!(fbl["summary"]["by_publish_decision"]["inline"].as_u64(), None);
        assert_eq!(fbl["summary"]["by_publish_decision"]["summary"].as_u64(), Some(4));
    }
}
