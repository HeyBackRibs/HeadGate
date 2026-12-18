use crate::ledger::has_blocking_review;
pub use crate::util::BOT_LOGIN;
use crate::util::*;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::{env, fs};

const ACTIONS_LOGIN: &str = "github-actions[bot]";
const REVIEW_THREADS_QUERY: &str = "query($owner: String!, $repo: String!, $pr: Int!) { repository(owner: $owner, name: $repo) { pullRequest(number: $pr) { reviewThreads(first: 100) { nodes { id isResolved path line comments(first: 50) { nodes { id url author { login } } } } } } } }";
const RESOLVE_THREAD_MUTATION: &str =
    "mutation($threadId: ID!) { resolveReviewThread(input: { threadId: $threadId }) { thread { id isResolved } } }";
pub type Review = Value;
pub enum ExtractedReconciliation {
    Ok(Value),
    Missing(String),
    Invalid(String),
}
pub type ReconcileOutcome = (Vec<(String, String)>, Vec<String>, Option<String>);
type ThreadMap = BTreeMap<String, (bool, Vec<(String, String, String)>)>;

pub fn fetch_reviews(repo: &str, pr: &str) -> Result<Vec<Review>, String> {
    fetch_paginated(&format!("repos/{repo}/pulls/{pr}/reviews"))
}
pub fn env_or_fetch_reviews(repo: &str, pr: &str) -> Result<Vec<Review>, String> {
    let Ok(r) = env::var("REVIEWS_JSON") else { return fetch_reviews(repo, pr) };
    let v: Value = serde_json::from_str(&r).map_err(|e| format!("reviews JSON: {e}"))?;
    v.as_array().cloned().ok_or_else(|| "reviews JSON must be array".into())
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GateInput {
    pub reviews: Vec<Review>,
    pub head_sha: String,
    pub pr_number: String,
    pub risk_tier: String,
    pub auto_approve_tiers: String,
    pub human_review_tiers: String,
    pub has_prior_findings: bool,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GateDecision {
    pub state: &'static str,
    pub description: &'static str,
    pub mirror: &'static str,
    pub cleanup_stale_actions_reviews: Option<bool>,
    pub auto_merge_eligible: bool,
    pub reason: &'static str,
    pub warning: Option<String>,
    pub headgate_state: String,
    pub active_blockers: usize,
}
impl GateDecision {
    fn new(state: &'static str, description: &'static str, reason: &'static str, hg: &str) -> Self {
        Self { state, description, mirror: "none", reason, headgate_state: hg.into(), ..Default::default() }
    }
    pub fn outputs(&self) -> String {
        let mut s = format!("state={}\ndescription={}\nmirror={}\nauto_merge_eligible={}\nreason={}\nheadgateState={}\nactiveBlockers={}\n", self.state, self.description, self.mirror, self.auto_merge_eligible, self.reason, self.headgate_state, self.active_blockers);
        if let Some(c) = self.cleanup_stale_actions_reviews {
            s.push_str(&format!("cleanup_stale_actions_reviews={c}\n"));
        }
        if let Some(w) = &self.warning {
            s.push_str(&format!("warning={w}\n"));
        }
        s
    }
}
pub fn read_has_prior_findings() -> bool {
    if let Some(raw) = env_opt("HAS_PRIOR_FINDINGS") {
        if matches!(raw.trim(), "true" | "false") {
            return raw.trim() == "true";
        }
    }
    let p = context_dir().join("prior_headgate_context.json");
    let Ok(val) = fs::read_to_string(p).and_then(|s| serde_json::from_str::<Value>(&s).map_err(Into::into)) else {
        return false;
    };
    let ctx = val.get("prior_review_context").unwrap_or(&val);
    ctx.b("reconciliation_failed")
        || ctx.get("has_prior_findings").and_then(Value::as_bool).unwrap_or_else(|| !ctx.a("findings").is_empty())
}
fn input_from_env() -> Result<GateInput, String> {
    let (repo, pr_number, head_sha) = (req_env("GITHUB_REPOSITORY")?, req_env("PR_NUMBER")?, req_env("HEAD_SHA")?);
    Ok(GateInput {
        reviews: env_or_fetch_reviews(&repo, &pr_number)?,
        head_sha,
        pr_number,
        risk_tier: env_s("RISK_TIER"),
        auto_approve_tiers: env_d("AUTO_APPROVE_TIERS", "null"),
        human_review_tiers: env_d("HUMAN_REVIEW_TIERS", "null"),
        has_prior_findings: read_has_prior_findings(),
    })
}
fn blocker_dec(ok: bool, n: usize, w: Option<String>, st: &str) -> GateDecision {
    let r = if ok { "headgate_active_blockers" } else { "headgate_reconciliation_invalid" };
    let mut d = GateDecision::new("failure", "HeadGate blockers remain", r, st);
    (d.warning, d.active_blockers) = (w, n);
    d
}
fn log_decision(d: &GateDecision) {
    if let Some(w) = &d.warning {
        println!("::warning::HeadGate gate: {w}");
    }
    println!(
        "::notice::HeadGate gate decision: reason={} state={} headgate={} blockers={}",
        d.reason, d.state, d.headgate_state, d.active_blockers
    );
}
fn rtime(r: &Review) -> i64 {
    r.s("submitted_at").bytes().filter(u8::is_ascii_digit).fold(0i64, |a, b| a.saturating_mul(10) + i64::from(b - b'0'))
}
pub fn tier_in_array(tier: &str, raw: &str) -> bool {
    !raw.is_empty()
        && raw != "null"
        && serde_json::from_str::<Value>(raw)
            .ok()
            .is_some_and(|v| v.as_array().is_some_and(|a| a.iter().any(|c| c.as_str() == Some(tier))))
}
fn active_blockers(rev: &Review, pr: &str, sha: &str, has_prior: bool) -> (bool, usize, Option<String>) {
    if !matches!(rev.s("state"), "APPROVED" | "COMMENTED") {
        return (true, 0, None);
    }
    match extract_and_validate_reconciliation(rev.s("body"), pr, sha) {
        Ok(Some(p)) => (true, p.a("entries").iter().filter(|e| e.b("blocks_automation")).count(), None),
        Ok(None) if has_prior => {
            (false, 1, Some("HeadGate review dropped json-reconciliation with prior findings; failing closed".into()))
        }
        Ok(None) => (true, 0, Some("no json-reconciliation block; treating as no active blockers".into())),
        Err(w) => (false, 1, Some(w)),
    }
}
pub fn evaluate_gate(i: &GateInput) -> GateDecision {
    let dec = GateDecision::new;
    let head: Vec<&Review> = i.reviews.iter().filter(|r| r.s("commit_id") == i.head_sha).collect();
    let bot = |r: &&Review| r.p("/user/login") == BOT_LOGIN;
    let hg_latest = head.iter().copied().filter(bot).max_by_key(|r| rtime(r));
    let is_term = |r: &&Review| bot(r) && matches!(r.s("state"), "APPROVED" | "CHANGES_REQUESTED");
    let hg_term = head.iter().copied().filter(is_term).max_by_key(|r| rtime(r));
    let human = head.iter().copied().filter(|r| r.s("state") == "APPROVED" && is_human_rev(r)).max_by_key(|r| rtime(r));
    if let Some(h) = human {
        let hg = hg_term.or(hg_latest);
        if hg.is_none_or(|b| rtime(h) > rtime(b)) {
            let st = hg
                .map(|r| match r.s("state") {
                    "" => "NONE",
                    s => s,
                })
                .unwrap_or("NONE");
            let mut d = dec("success", "Human approved", "human_approved_after_headgate", st);
            d.cleanup_stale_actions_reviews = Some(true);
            return d;
        }
    }
    if let Some(l) = hg_latest.filter(|l| l.s("state") == "COMMENTED" && hg_term.is_none_or(|t| rtime(l) > rtime(t))) {
        let (ok, blk, w) = active_blockers(l, &i.pr_number, &i.head_sha, i.has_prior_findings);
        if blk > 0 {
            return blocker_dec(ok, blk, w, "COMMENTED");
        }
    }
    let Some(hg) = hg_term.or(hg_latest) else {
        return dec("failure", "Awaiting approval (HeadGate or human)", "no_current_head_headgate_review", "NONE");
    };
    match hg.s("state") {
        "CHANGES_REQUESTED" => {
            let mut d = dec("failure", "HeadGate requested changes", "headgate_changes_requested", "CHANGES_REQUESTED");
            (d.mirror, d.active_blockers) = ("request_changes", 1);
            d
        }
        st @ ("APPROVED" | "COMMENTED") => {
            let is_app = st == "APPROVED";
            let prior = is_app
                && head
                    .iter()
                    .any(|r| !std::ptr::eq(*r, hg) && bot(r) && rtime(r) <= rtime(hg) && has_blocking_review(r));
            let (ok, blk, w) = active_blockers(hg, &i.pr_number, &i.head_sha, i.has_prior_findings || prior);
            if blk > 0 {
                return blocker_dec(ok, blk, w, st);
            }
            let human_req = tier_in_array(&i.risk_tier, &i.human_review_tiers);
            if human_req {
                return dec("failure", "Human review required for this risk tier", "r3_requires_human_review", st);
            }
            let mut d = if is_app {
                let mut x = dec("success", "HeadGate approved", "headgate_approved_no_blockers", "APPROVED");
                let mir = i.auto_approve_tiers.is_empty()
                    || i.auto_approve_tiers == "null"
                    || tier_in_array(&i.risk_tier, &i.auto_approve_tiers);
                (x.mirror, x.auto_merge_eligible) = (if mir { "approve" } else { "none" }, true);
                x
            } else {
                dec("success", "HeadGate commented with no blockers", "headgate_commented_no_blockers", "COMMENTED")
            };
            d.cleanup_stale_actions_reviews = Some(true);
            d
        }
        s => dec(
            "failure",
            "Awaiting approval (HeadGate or human)",
            "headgate_no_approval",
            if s.is_empty() { "NONE" } else { s },
        ),
    }
}
pub fn cmd_evaluate_gate(github_output: Option<PathBuf>) -> Result<(), String> {
    let d = evaluate_gate(&input_from_env()?);
    log_decision(&d);
    let outs = d.outputs();
    match resolve_output_path(github_output) {
        Some(p) => append_str(p, &outs).map_err(|e| e.to_string()),
        None => {
            print!("{outs}");
            Ok(())
        }
    }
}
pub fn stale_actions_change_requests(reviews: &[Review], head_sha: &str) -> Vec<u64> {
    reviews
        .iter()
        .filter(|r| {
            r.p("/user/login") == ACTIONS_LOGIN && r.s("state") == "CHANGES_REQUESTED" && r.s("commit_id") != head_sha
        })
        .filter_map(|r| r.ou("id"))
        .collect()
}
pub fn run_cleanup(repo: &str, pr: &str, head_sha: &str, reviews: &[Review]) -> Result<Vec<u64>, String> {
    let (mut dis, mut fail, toks) = (Vec::new(), Vec::new(), [env_s("GH_TOKEN"), env_s("APP_TOKEN")]);
    let msg = r#"{"message":"Clearing stale HeadGate mirror after current-head approval."}"#;
    for id in stale_actions_change_requests(reviews, head_sha) {
        let ep = format!("repos/{repo}/pulls/{pr}/reviews/{id}/dismissals");
        let ok = toks
            .iter()
            .filter(|t| !t.is_empty())
            .any(|t| gh_cmd("gh", &["api", &ep, "--method", "PUT", "--input", "-"], Some(msg), Some(t)).is_ok());
        if ok {
            dis.push(id);
        } else {
            fail.push(id);
        }
    }
    ensure(fail.is_empty(), format!("Failed to dismiss stale reviews: {fail:?}")).map(|()| dis)
}
pub fn run_gate_apply_with_reviews(
    github_output: Option<PathBuf>,
    prefetched: Option<Vec<Review>>,
) -> Result<(), String> {
    let (repo, pr, sha, sr) =
        (req_env("GITHUB_REPOSITORY")?, req_env("PR_NUMBER")?, req_env("HEAD_SHA")?, req_env("SHOULD_REVIEW")?);
    let (opt_in, risk, am_en) = (env_s("OPT_IN"), env_s("RISK_TIER"), env_s("AUTO_MERGE_ENABLED"));
    let (am_st, am_t) = (env_d("AUTO_MERGE_STRATEGY", "squash"), env_d("AUTO_MERGE_TIERS", "null"));
    let out_p = resolve_output_path(github_output);
    if opt_in != "true" {
        println!("::notice::HeadGate gate: repo not opted in; skipping");
        return Ok(());
    }
    if sr == "false" {
        return gh_post_status(&repo, &sha, "success", "No reviewable changes");
    }
    let mut gate_in = input_from_env()?;
    if let Some(revs) = prefetched {
        gate_in.reviews = revs;
    }
    let d = evaluate_gate(&gate_in);
    log_decision(&d);
    if d.state == "failure" && suppress_downgrade(&repo, &pr, &sha) {
        if let Some(p) = out_p {
            append_str(p, "state=success\nreason=suppressed_stale_downgrade\ngate_suppressed=true\nmirror=none\ncleanup_stale_actions_reviews=false\nauto_merge_eligible=false\n").map_err(|e| e.to_string())?;
        }
        return Ok(());
    }
    let mut outs = d.outputs();
    if d.cleanup_stale_actions_reviews.is_none() {
        outs.push_str("cleanup_stale_actions_reviews=false\n");
    }
    if let Some(p) = out_p {
        append_str(p, &outs).map_err(|e| e.to_string())?;
    }
    if matches!(d.mirror, "approve" | "request_changes") {
        let (ev, body) = if d.mirror == "approve" {
            ("APPROVE", "HeadGate approved this PR.")
        } else {
            ("REQUEST_CHANGES", "HeadGate requested changes.")
        };
        let (gh, ep, pay) = (
            env_d("HEADGATE_REAL_GH", "gh"),
            format!("repos/{repo}/pulls/{pr}/reviews"),
            json!({"commit_id": sha, "event": ev, "body": body}).to_string(),
        );
        if let Err(e) = gh_cmd(&gh, &["api", &ep, "--method", "POST", "--input", "-", "--silent"], Some(&pay), None) {
            println!("::warning::Failed to mirror {ev}: {e}");
        }
    }
    if d.cleanup_stale_actions_reviews == Some(true) {
        let dis = run_cleanup(&repo, &pr, &sha, &gate_in.reviews)?;
        let lbl =
            if dis.is_empty() { "none".into() } else { dis.iter().map(u64::to_string).collect::<Vec<_>>().join(", ") };
        println!("::notice::Dismissed stale github-actions reviews: {lbl}");
    }
    gh_post_status(&repo, &sha, d.state, d.description)?;
    if am_en == "true" && d.auto_merge_eligible && tier_in_array(&risk, &am_t) {
        let revs = fetch_reviews(&repo, &pr)?;
        let ok = revs
            .iter()
            .any(|r| r.s("commit_id") == sha && r.s("state") == "APPROVED" && r.p("/user/login") == BOT_LOGIN)
            && human_blocks(&revs, &sha) == 0;
        let args = ["pr", "merge", &pr, "--repo", &repo, &format!("--{am_st}"), "--auto", "--match-head-commit", &sha];
        if ok && gh_cmd("gh", &args, None, env_opt("APP_TOKEN").as_deref()).is_err() {
            println!("::warning::HeadGate auto-merge failed for PR #{pr}.");
        }
    }
    Ok(())
}
fn suppress_downgrade(repo: &str, pr: &str, sha: &str) -> bool {
    let Ok(reviews) = fetch_reviews(repo, pr) else { return false };
    let blocked = human_blocks(&reviews, sha) > 0;
    let Ok(mut fresh) = input_from_env() else { return false };
    fresh.reviews = reviews;
    let fd = evaluate_gate(&fresh);
    let ep = format!("repos/{repo}/commits/{sha}/status");
    let jq = ".statuses[] | select(.context==\"headgate/gate\") | .state";
    let st = cmd_ok("gh", &["api", &ep, "--jq", jq]).and_then(|s| {
        let ls: Vec<&str> = s.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        (ls.len() == 1).then(|| ls[0].to_string())
    });
    reconcile_gate_write("failure", st.as_deref(), Some((fd.state, fd.reason)), blocked)
}
fn reconcile_gate_write(init: &str, cur: Option<&str>, refetched: Option<(&str, &str)>, human_blocked: bool) -> bool {
    init == "failure"
        && cur == Some("success")
        && refetched == Some(("success", "human_approved_after_headgate"))
        && !human_blocked
}
fn human_blocks(reviews: &[Review], sha: &str) -> usize {
    let mut latest = HashMap::new();
    for (i, r) in reviews.iter().enumerate().filter(|(_, r)| r.s("commit_id") == sha && is_human_rev(r)) {
        latest.insert(
            match r.p("/user/login") {
                "" => format!("anon-{i}"),
                s => s.into(),
            },
            r.s("state"),
        );
    }
    latest.values().filter(|&&s| s == "CHANGES_REQUESTED").count()
}

pub fn run_reconcile(
    repo: &str,
    pr: &str,
    sha: &str,
    reviews: &[Value],
    threads: Option<&Value>,
) -> Result<ReconcileOutcome, String> {
    let Some(rev) = reviews.iter().filter(|r| bot_head(r, sha)).max_by_key(|r| r.s("submitted_at")) else {
        return Ok((
            Vec::new(),
            Vec::new(),
            Some("HeadGate reconciliation: no current-head HeadGate review found".into()),
        ));
    };
    let payload = match extract_and_validate_reconciliation(rev.s("body"), pr, sha) {
        Ok(Some(p)) => p,
        Ok(None) => {
            return Ok((Vec::new(), vec!["latest HeadGate review has no json-reconciliation block".into()], None))
        }
        Err(w) => return Ok((Vec::new(), vec![w], None)),
    };
    let fetched;
    let ths = match threads {
        Some(t) => t,
        None => {
            let (o, n) = repo.split_once('/').ok_or_else(|| format!("invalid repo: {repo}"))?;
            fetched = fetch_graphql(REVIEW_THREADS_QUERY, o, n, pr)?;
            &fetched
        }
    };
    let (plan, warnings) = plan_thread_resolutions(payload.a("entries"), &flatten_threads(ths));
    let (mut resolved, q) = (Vec::with_capacity(plan.len()), format!("query={RESOLVE_THREAD_MUTATION}"));
    for (tid, st) in plan {
        gh_json(&["api", "graphql", "-f", &q, "-f", &format!("threadId={tid}")])
            .map_err(|e| format!("resolve {tid}: {e}"))?;
        resolved.push((tid, st));
    }
    Ok((resolved, warnings, None))
}
pub fn extract_json_reconciliation(body: &str) -> ExtractedReconciliation {
    let inv = |s: &str| ExtractedReconciliation::Invalid(s.into());
    if body.find("```json-reconciliation").is_some_and(|pos| !body[pos + 22..].contains("```")) {
        return inv("malformed json-reconciliation: missing fence");
    }
    let m = extract_fence_blocks(body, "```json-reconciliation", "```");
    if m.is_empty() {
        return ExtractedReconciliation::Missing("latest review has no json-reconciliation".into());
    }
    if m.len() > 1 {
        return inv("multiple json-reconciliation blocks");
    }
    let Ok(val) = serde_json::from_str::<Value>(m[0]) else { return inv("malformed json-reconciliation JSON") };
    let Some(obj) = val.as_object() else { return inv("json-reconciliation not object") };
    let has_hdr = obj.contains_key("pr")
        && obj.get("head_sha").is_some_and(Value::is_string)
        && obj.get("reconciliation_failed").is_some_and(Value::is_boolean);
    if !has_hdr {
        return inv("malformed json-reconciliation fields");
    }
    let Some(arr) = obj.get("entries").and_then(Value::as_array) else {
        return inv("malformed json-reconciliation entries");
    };
    let ok = arr.iter().all(|item| {
        item.as_object().is_some_and(|e| {
            ["prior_finding_ref", "status"].iter().all(|k| e.get(*k).is_some_and(Value::is_string))
                && ["automation_eligible", "blocks_automation"].iter().all(|k| e.get(*k).is_some_and(Value::is_boolean))
                && matches!(e.get("thread_id"), None | Some(Value::Null) | Some(Value::String(_)))
        })
    });
    if ok {
        ExtractedReconciliation::Ok(val)
    } else {
        inv("malformed json-reconciliation entry fields")
    }
}
pub fn extract_and_validate_reconciliation(
    body: &str,
    pr_number: &str,
    head_sha: &str,
) -> Result<Option<Value>, String> {
    let p = match extract_json_reconciliation(body) {
        ExtractedReconciliation::Missing(_) => return Ok(None),
        ExtractedReconciliation::Invalid(w) => return Err(w),
        ExtractedReconciliation::Ok(p) => p,
    };
    let pr_s = p["pr"].as_u64().map(|n| n.to_string()).or_else(|| p["pr"].as_str().map(str::to_string));
    ensure(!p.b("reconciliation_failed"), "json-reconciliation reports reconciliation_failed")?;
    ensure(
        pr_s.as_deref() == Some(pr_number) && p.s("head_sha") == head_sha,
        "json-reconciliation PR or head_sha mismatch",
    )?;
    for (i, e) in p.a("entries").iter().enumerate() {
        let (st, term) = (
            e.s("status"),
            is_term_res(e.s("status")) && matches!(e.s("status"), "RESOLVED" | "RETRACTED" | "SUPERSEDED"),
        );
        let ok = (term || st == "STILL OPEN")
            && !e.s("prior_finding_ref").trim().is_empty()
            && !(e.b("automation_eligible") && st != "RESOLVED")
            && !(term && e.b("blocks_automation"));
        ensure(ok, format!("json-reconciliation entries[{i}] invalid"))?;
    }
    Ok(Some(p))
}
fn flatten_threads(resp: &Value) -> ThreadMap {
    resp.pa("/data/repository/pullRequest/reviewThreads/nodes")
        .iter()
        .filter_map(|t| {
            let id = t.s("id");
            let cmts = t
                .pa("/comments/nodes")
                .iter()
                .map(|c| (c.s("id").into(), c.s("url").into(), c.p("/author/login").into()))
                .collect();
            (!id.is_empty()).then(|| (id.into(), (t.b("isResolved"), cmts)))
        })
        .collect()
}
fn plan_thread_resolutions(entries: &[Value], by_id: &ThreadMap) -> (Vec<(String, String)>, Vec<String>) {
    let (mut seen, mut plan, mut warnings) = (BTreeSet::new(), Vec::new(), Vec::new());
    for e in entries {
        let (st, rref) = (e.s("status"), e.s("prior_finding_ref"));
        if !matches!(st, "RESOLVED" | "RETRACTED" | "SUPERSEDED") {
            continue;
        }
        let Some(tid) = e.get("thread_id").and_then(Value::as_str) else {
            warnings.push(format!("Skip {rref}: no thread_id"));
            continue;
        };
        if !seen.insert(tid.to_string()) {
            warnings.push(format!("Skip dup {tid}"));
            continue;
        }
        let Some((resolved, comments)) = by_id.get(tid) else {
            warnings.push(format!("Skip {tid}: not found"));
            continue;
        };
        if *resolved {
            continue;
        }
        let bots: Vec<_> = comments.iter().filter(|c| c.2 == BOT_LOGIN).collect();
        if bots.is_empty() {
            warnings.push(format!("Skip {tid}: no bot comment"));
        } else if (rref.starts_with("http") || rref.starts_with("IC_"))
            && !bots.iter().any(|c| c.1 == rref || c.0 == rref)
        {
            warnings.push(format!("Skip {tid}: ref mismatch"));
        } else {
            plan.push((tid.into(), st.into()));
        }
    }
    (plan, warnings)
}
pub fn cmd_reconcile() -> Result<(), String> {
    let (repo, pr, sha) = (req_env("GITHUB_REPOSITORY")?, req_env("PR_NUMBER")?, req_env("HEAD_SHA")?);
    let revs = env_or_fetch_reviews(&repo, &pr)?;
    let (resolved, warnings, notice) = run_reconcile(&repo, &pr, &sha, &revs, env_json("THREADS_JSON")?.as_ref())?;
    if let Some(n) = notice {
        println!("::notice::{n}");
    }
    for w in warnings {
        println!("::warning::HeadGate reconciliation: {w}");
    }
    for (tid, st) in &resolved {
        println!("::notice::HeadGate reconciliation: resolved {tid} ({st})");
    }
    println!("::notice::HeadGate reconciliation: resolved {} thread(s)", resolved.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cleanup_and_non_downgrade_work() {
        let mk = |id, st, sha, login| json!({"id": id, "state": st, "commit_id": sha, "user": {"login": login, "type": "Bot"}});
        let revs = vec![
            mk(1, "CHANGES_REQUESTED", "old", ACTIONS_LOGIN),
            mk(2, "CHANGES_REQUESTED", "head", ACTIONS_LOGIN),
            mk(3, "APPROVED", "old", ACTIONS_LOGIN),
        ];
        assert_eq!(stale_actions_change_requests(&revs, "head"), vec![1]);
        assert!(reconcile_gate_write(
            "failure",
            Some("success"),
            Some(("success", "human_approved_after_headgate")),
            false
        ));
        assert!(!reconcile_gate_write(
            "failure",
            Some("success"),
            Some(("success", "human_approved_after_headgate")),
            true
        ));
    }
    #[test]
    fn reconciliation_plans_bot_threads_and_rejects_malformed() {
        assert!(matches!(
            extract_json_reconciliation("```json-reconciliation\n{\"pr\":["),
            ExtractedReconciliation::Invalid(_)
        ));
        let by_id: ThreadMap =
            [("T1".into(), (false, vec![("IC_1".into(), "u1".into(), BOT_LOGIN.into())]))].into_iter().collect();
        let entry = json!({"prior_finding_ref": "IC_1", "thread_id": "T1", "status": "RESOLVED", "automation_eligible": true, "blocks_automation": false});
        let (plan, w) = plan_thread_resolutions(&[entry], &by_id);
        assert!(w.is_empty() && plan.len() == 1);
    }
}
