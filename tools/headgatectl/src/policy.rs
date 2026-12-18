use crate::reconcile::{extract_json_reconciliation, ExtractedReconciliation};
use crate::util::*;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fmt::{self, Write as _};
use std::fs;
use std::path::{Path, PathBuf};

const SEC_SEG: &str = "auth/|payment/|billing/|payout/|transfer/|transaction/|security/|middleware/auth|crypto/|secret";
const SEC_WORDS: &str = "token|jwt|oauth|oidc|saml|permission|rbac|acl|session|credential|password|passwd|login|signin|apikey|api_key|api-key|private_key|private-key|signing|hmac|x509|tls|mtls|cert|certificate|auth|authz|key|keyring|keystore|kms|vault";
const PAY_TOK: &str = "payment/|billing/|payout/|transfer/|transaction/|funding|virtual_card|card_transfer|chargeback|refund|dispute|/bill_|/payment_|/billing_|/payout_|/transfer_|/transaction_|/ach_|_ach|settlement";
const DOC_EXTS: &str = ".md|.txt|.rst|.lock|.yml|.yaml|.toml|.json";
const DOC_FILES: &str = "CODEOWNERS|.gitignore|.editorconfig|go.sum|go.mod|package-lock.json|yarn.lock|pnpm-lock.yaml|Gemfile.lock|.headgate.yml";
const RUNTIME_FILES: &str = ".github/workflows/headgate.yml|.github/workflows/headgate-feedback.yml|.github/workflows/headgate-human-gate.yml|.github/workflows/review.yml|.github/workflows/feedback.yml|.github/workflows/human-gate.yml|.github/actions/headgate-auth/action.yml|.github/actions/headgate-review-setup/action.yml|.github/actions/headgate-runtime/action.yml";
pub const FIELDS: &[&str] = &[
    "risk_tier",
    "review_routing",
    "gate_state",
    "mirror_action",
    "cleanup_flag",
    "reconciliation_plan",
    "auto_merge_eligible",
];
const REQ_COV: &str = "r0|r1_r2|r3|human_approval_override|stale_github_actions_cleanup|malformed_reconciliation|feedback_triggered_rereview|no_review|workflow_load_recovery|final_governance_r3";
const BP_KEYS: &[&str] = &[
    "budget_mode",
    "provider",
    "should_review",
    "review_route",
    "complexity",
    "model",
    "turns",
    "token_budget",
    "estimated_cost_usd",
    "latency_budget_seconds",
    "review_timeout_minutes",
    "ledger",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClassifyInput {
    pub changed_files: Vec<String>,
    pub diff_lines: usize,
    pub risk_override: Option<String>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClassifyOutput {
    pub risk_tier: String,
    pub security_count: usize,
    pub payment_count: usize,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BudgetInput {
    pub mode: String,
    pub risk_tier: String,
    pub review_files: usize,
    pub skipped_files: usize,
    pub security_files: usize,
    pub diff_lines: usize,
    pub has_go: bool,
    pub has_frontend: bool,
    pub resolved_features: String,
    pub min_complexity: String,
    pub provider: String,
    pub model_override: String,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BudgetPlan {
    pub review_route: String,
    pub data: Value,
}
impl BudgetPlan {
    pub fn outputs(&self) -> String {
        let mut s = String::new();
        for &k in BP_KEYS {
            let v = &self.data[k];
            let _ = match v.as_str() {
                Some(t) => writeln!(s, "{k}={t}"),
                None => writeln!(s, "{k}={v}"),
            };
        }
        let rs: Vec<&str> = self.data.a("routing_reasons").iter().filter_map(Value::as_str).collect();
        let _ = writeln!(s, "routing_reasons={}", rs.join(","));
        s
    }
    pub fn to_json(&self) -> Result<String, String> {
        json_pretty(&self.data)
    }
}
pub fn is_security_path(path: &str, extra: &str) -> bool {
    let seg = SEC_SEG.split('|').any(|s| path.contains(s));
    let word = std::iter::once(0).chain(path.match_indices('/').map(|(i, _)| i + 1)).any(|idx| {
        let tail = &path[idx..];
        SEC_WORDS.split('|').any(|kw| {
            let r = tail.strip_prefix(kw).map(|x| x.strip_prefix('s').unwrap_or(x));
            r.is_some_and(|x| x.is_empty() || matches!(x.as_bytes()[0], b'.' | b'_' | b'/' | b'-'))
        })
    });
    seg || word || extra.split('|').map(str::trim).any(|p| !p.is_empty() && path.contains(p))
}
pub fn is_payment_path(p: &str) -> bool {
    PAY_TOK.split('|').any(|t| p.contains(t))
}
pub fn is_governance_path(p: &str) -> bool {
    p.starts_with(".github/") || matches!(p, ".headgate.yml" | "CODEOWNERS" | "docs/CODEOWNERS" | "go.mod")
}
fn is_docs(p: &str) -> bool {
    let ext = DOC_EXTS.split('|').any(|e| p.ends_with(e));
    let pfx = p.starts_with("LICENSE") || p.starts_with("CHANGELOG") || p.starts_with(".github/workflows/");
    ext || pfx || DOC_FILES.split('|').any(|f| f == p)
}
pub fn valid_risk_override(label: Option<&str>) -> Option<String> {
    let s = label?.trim().strip_prefix("risk-override:")?;
    matches!(s, "R0" | "R1" | "R2" | "R3").then(|| s.into())
}
pub fn classify_risk(input: &ClassifyInput) -> Result<ClassifyOutput, String> {
    classify_with_extra_patterns(input, "")
}
pub fn classify_with_extra_patterns(i: &ClassifyInput, extra: &str) -> Result<ClassifyOutput, String> {
    let sec_fn = i.changed_files.iter().filter(|p| is_security_path(p, extra)).count();
    let pay = i.changed_files.iter().filter(|p| is_payment_path(p)).count();
    let sec = if pay > 0 && sec_fn == 0 { pay } else { sec_fn };
    let gov = i.changed_files.iter().any(|p| is_governance_path(p));
    let ov = valid_risk_override(i.risk_override.as_deref());
    let risk_tier = if gov {
        "R3".into()
    } else if let Some(t) = ov {
        t
    } else if i.changed_files.iter().all(|p| is_docs(p)) {
        "R0".into()
    } else if sec > 0 {
        if i.diff_lines >= 1500 { "R3" } else { "R2" }.into()
    } else if i.diff_lines < 200 {
        "R1".into()
    } else if i.diff_lines >= 3000 {
        "R3".into()
    } else {
        "R2".into()
    };
    Ok(ClassifyOutput { risk_tier, security_count: sec, payment_count: pay })
}
pub fn plan_budget(i: BudgetInput) -> Result<BudgetPlan, String> {
    let mode = match i.mode.to_ascii_lowercase().as_str() {
        m @ ("gate" | "gate-replay" | "audit") => m.to_string(),
        _ => return Err(format!("invalid budget mode '{}'", i.mode)),
    };
    let prov = match i.provider.trim().to_ascii_lowercase().as_str() {
        "" | "anthropic" => "anthropic",
        "xai" => "xai",
        "openai-compatible" => "openai-compatible",
        _ => return Err(format!("invalid provider '{}'", i.provider)),
    };
    let ft = i.resolved_features.trim();
    let feat: Value = if ft.is_empty() { json!({}) } else { serde_json::from_str(ft).map_err(|e| format!("{e}"))? };
    let risk = if matches!(i.risk_tier.as_str(), "R0" | "R1" | "R2" | "R3") { &i.risk_tier } else { "unclassified" };
    let mk = |sr: bool, rt: &str, cx: &str, m: &str, tr: u32, tk: u32, c: &str, lat: u32, to: u32, ld: &str| {
        let reasons = [format!("risk:{risk}"), format!("provider:{prov}"), format!("route:{rt}")];
        let data = json!({
            "budget_mode": mode, "provider": prov, "should_review": sr, "review_route": rt, "complexity": cx,
            "model": m, "turns": tr, "token_budget": tk, "estimated_cost_usd": c, "latency_budget_seconds": lat,
            "review_timeout_minutes": to, "ledger": ld, "routing_reasons": reasons,
        });
        BudgetPlan { review_route: rt.into(), data }
    };
    if i.review_files == 0 {
        return Ok(mk(false, "skip", "skip", "none", 0, 0, "0.00", 0, 0, "none"));
    }
    if mode == "gate-replay" {
        return Ok(mk(true, "gate-replay", "replay", "none", 0, 0, "0.00", 90, 2, "replay"));
    }
    let deep = i.diff_lines > 3_000;
    let large_fe = mode == "gate"
        && i.security_files == 0
        && i.has_frontend
        && deep
        && i.diff_lines <= 12_000
        && i.review_files <= 100;
    let mut cx = match mode.as_str() {
        "audit" => {
            if deep {
                "complex"
            } else {
                "standard"
            }
        }
        _ if large_fe => "standard",
        _ if deep => "complex",
        _ if risk == "R3" => "standard",
        _ if i.diff_lines < 200 && i.security_files == 0 && risk != "R2" => "trivial",
        _ => "standard",
    };
    let ex = feat.s("exhaustive_ledger").eq_ignore_ascii_case("on");
    let ld = if mode == "audit" || ex { "full" } else { "concise" };
    let mut fast = (mode == "gate" && i.security_files == 0 && i.has_go && !i.has_frontend && !deep) || large_fe;
    if i.min_complexity == "standard" && (cx == "trivial" || (cx == "standard" && fast)) {
        (cx, fast) = ("standard", false);
    }
    let (rt, cxo, tr, tk, lat, to, costs) = match cx {
        "trivial" => ("trivial-review", "trivial", 8, 12_000, 110, 10, ("0.02", "0.01", "0.02")),
        "standard" if fast => ("fast-review", "fast-standard", 18, 48_000, 115, 10, ("0.22", "0.08", "0.18")),
        "standard" if i.has_frontend => {
            ("standard-review", "standard", 30, 80_000, 1_500, 28, ("0.45", "0.25", "0.35"))
        }
        "standard" if mode == "audit" || i.diff_lines >= 750 || i.review_files >= 8 => {
            ("standard-review", "standard", 20, 45_000, 1_200, 20, ("0.18", "0.16", "0.15"))
        }
        "standard" => ("standard-review", "standard", 15, 32_000, 900, 15, ("0.12", "0.12", "0.10")),
        _ => ("deep-review", "complex", 60, 120_000, 2_250, 60, ("1.50", "0.65", "0.90")),
    };
    let (def, cost) = match prov {
        "xai" => (if cxo == "complex" { "grok-4.7" } else { "grok-4.3" }, costs.1),
        "openai-compatible" => ("gpt-5.4", costs.2),
        _ => (if cxo == "complex" { "claude-opus-4-6" } else { "claude-sonnet-4-6" }, costs.0),
    };
    let ov = i.model_override.trim();
    Ok(mk(true, rt, cxo, if ov.is_empty() { def } else { ov }, tr, tk, cost, lat, to, ld))
}

pub type Violation = (String, usize, &'static str, String);
pub fn check_runtime_dependencies(root: &Path) -> Result<Vec<Violation>, String> {
    let mut vs = Vec::new();
    let ok = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b));
    let flush = |rel: &str, st: Option<usize>, blk: &[&str], out: &mut Vec<Violation>| {
        let j = blk.join("\n");
        let rp = blk.iter().find_map(|l| l.trim().strip_prefix("repository:"));
        let repo = rp.map(|s| s.trim().trim_matches(['\'', '"']));
        let ext = repo.is_some_and(|r| r != "HeyBackRibs/headgate" && r.contains('/'));
        let has_p = j.contains("sparse-checkout: apps/headgate") || j.contains("path: .headgate-src");
        let bad = ext && (has_p || blk.iter().any(|l| l.trim() == "path: headgate"));
        if let Some(line) = st.filter(|_| bad) {
            out.push((rel.into(), line, "remote HeadGate checkout forbidden", j.trim().into()));
        }
    };
    for rel in RUNTIME_FILES.split('|').filter(|r| root.join(r).exists()) {
        let content = fs::read_to_string(root.join(rel)).map_err(|e| format!("read {rel}: {e}"))?;
        let (mut start, mut block) = (None, Vec::new());
        for (i, line) in content.lines().enumerate() {
            let t = line.trim_start();
            let u = t.strip_prefix("uses:").or_else(|| t.strip_prefix("- uses:"));
            if let Some(val) = u.map(|r| r.trim().trim_matches(['\'', '"']).split('#').next().unwrap_or("").trim()) {
                let mut ps = val.splitn(3, '/');
                if let (Some(o), Some(r), Some(tl)) = (ps.next(), ps.next(), ps.next()) {
                    let (o, r, tl) = (o.trim(), r.trim(), tl.trim());
                    if ok(o) && ok(r) && !tl.is_empty() && (o, r) != ("HeyBackRibs", "headgate") {
                        if tl.starts_with(".github/workflows/headgate-") && val.ends_with("@main") {
                            vs.push((rel.into(), i + 1, "external floating headgate-* workflow forbidden", t.into()));
                        }
                        if tl == "apps/headgate-auth@main" {
                            vs.push((rel.into(), i + 1, "external headgate-auth forbidden", t.into()));
                        }
                    }
                }
            }
            if line.contains("secrets.ACCESS_TOKEN") {
                vs.push((rel.into(), i + 1, "secrets.ACCESS_TOKEN fallback forbidden", t.into()));
            }
            if t.starts_with("- name:") || t.starts_with("- uses:") {
                flush(rel, start, &block, &mut vs);
                (start, _) = (Some(i + 1), block.clear());
            }
            if start.is_some() {
                block.push(line);
            }
        }
        flush(rel, start, &block, &mut vs);
    }
    Ok(vs)
}
pub fn cmd_check_runtime_deps(root: PathBuf, github_output: Option<PathBuf>) -> Result<(), String> {
    let vs = check_runtime_dependencies(&root)?;
    let st = if vs.is_empty() { "passed" } else { "failed" };
    for (f, l, msg, m) in &vs {
        eprintln!("{f}:{l}: {msg}\n{m}");
    }
    if let Some(p) = resolve_output_path(github_output) {
        let s = format!(
            "command=check-runtime-deps\nstatus={st}\nruntime_deps_status={st}\nruntime_deps_violations={}\n",
            vs.len()
        );
        append_str(p, &s).map_err(|e| e.to_string())?;
    }
    ensure(vs.is_empty(), format!("runtime dependency guard failed ({} violations)", vs.len()))?;
    println!("HeadGate runtime dependency guard passed ({st}).");
    Ok(())
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum FieldOwner {
    Classifier,
    Budget,
    Reconcile,
    EstablishedInput,
    Documentation,
}
impl FieldOwner {
    pub fn is_executed(self) -> bool {
        matches!(self, Self::Classifier | Self::Budget | Self::Reconcile)
    }
}
pub fn owner(id: &str, field: &str) -> Option<FieldOwner> {
    use FieldOwner::*;
    let (rt, rr, rp) = match id {
        "r0-docs-auto-merge" | "r1-r2-mirror-approve" | "headgate-policy-r3-governance" => {
            (Classifier, Budget, Documentation)
        }
        "headgate-self-edit-recovery" => (Classifier, Documentation, Documentation),
        "r3-human-review-required" => (EstablishedInput, Budget, Documentation),
        "malformed-reconciliation" => (EstablishedInput, Documentation, Reconcile),
        "human-approval-override" | "feedback-triggered-rereview" | "stale-github-actions-cleanup" => {
            (EstablishedInput, Documentation, Documentation)
        }
        "no-review-synchronize" => (Documentation, Documentation, Documentation),
        _ => return None,
    };
    match field {
        "risk_tier" => Some(rt),
        "review_routing" => Some(rr),
        "reconciliation_plan" => Some(rp),
        "gate_state" | "mirror_action" | "cleanup_flag" | "auto_merge_eligible" => Some(Documentation),
        _ => None,
    }
}
#[derive(Debug)]
pub enum ParityError {
    InvalidFixture(String),
    UnregisteredOwner(String),
    ExecutedMismatch { field: String, detail: String },
    MissingCoverage { category: &'static str },
    Msg(String),
}
impl fmt::Display for ParityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFixture(m) => write!(f, "invalid fixture: {m}"),
            Self::UnregisteredOwner(m) => write!(f, "unregistered owner: {m}"),
            Self::ExecutedMismatch { detail, .. } => f.write_str(detail),
            Self::MissingCoverage { category } => write!(f, "missing required coverage: {category}"),
            Self::Msg(s) => f.write_str(s),
        }
    }
}
impl std::error::Error for ParityError {}

pub fn run_parity(dir: &Path) -> Result<Value, ParityError> {
    let rd = fs::read_dir(dir).map_err(|e| ParityError::Msg(e.to_string()))?;
    let mut paths: Vec<PathBuf> =
        rd.filter_map(|e| e.ok().map(|x| x.path())).filter(|p| p.extension().is_some_and(|e| e == "json")).collect();
    paths.sort();
    let (mut cov, n) = (BTreeSet::new(), paths.len());
    for path in paths {
        let raw = fs::read_to_string(&path).map_err(|e| ParityError::Msg(e.to_string()))?;
        let v: Value =
            serde_json::from_str(&raw).map_err(|e| ParityError::InvalidFixture(format!("{}: {e}", path.display())))?;
        let (id, covers) = validate_fixture(&v)?;
        cov.extend(covers);
        for &field in FIELDS {
            let own = owner(&id, field).ok_or_else(|| ParityError::UnregisteredOwner(format!("{id}.{field}")))?;
            if own.is_executed() {
                exec_field(&id, &v, field, own)?;
            }
        }
    }
    for cat in REQ_COV.split('|') {
        if !cov.contains(cat) {
            return Err(ParityError::MissingCoverage { category: cat });
        }
    }
    Ok(json!({"status": "passed", "fixture_count": n, "coverage": cov.into_iter().collect::<Vec<_>>()}))
}
fn validate_fixture(v: &Value) -> Result<(String, Vec<String>), ParityError> {
    let inv = ParityError::InvalidFixture;
    let chk = |ok: bool, m: &str| if ok { Ok(()) } else { Err(inv(m.into())) };
    let obj = v.as_object().ok_or_else(|| inv("fixture must be object".into()))?;
    let id = v.s("id").to_string();
    let id_ok = !id.trim().is_empty()
        && id.split('-').all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()));
    chk(id_ok, &format!("invalid id: {id}"))?;
    let carr = obj.get("covers").and_then(Value::as_array).ok_or_else(|| inv("covers required".into()))?;
    let covers: Vec<String> = carr.iter().filter_map(|x| x.as_str().map(str::to_string)).collect();
    chk(!covers.is_empty(), "covers empty")?;
    let src = obj.get("source").ok_or_else(|| inv("source required".into()))?;
    let pr = src.get("pr").and_then(Value::as_u64).ok_or_else(|| inv("source.pr required".into()))?;
    chk(
        !src.s("event").trim().is_empty() && !src.s("motivation").trim().is_empty(),
        "source event/motivation required",
    )?;
    let slug = src.s("url").strip_prefix("https://github.com/").and_then(|r| r.strip_suffix(&format!("/pull/{pr}")));
    let ok_url = slug.is_some_and(|sl| {
        sl.split('/').count() == 2 && sl.split('/').all(|p| !p.is_empty() && !p.contains(char::is_whitespace))
    });
    chk(ok_url, &format!("source.url mismatch PR {pr}"))?;
    let exp = obj.get("expected").and_then(Value::as_object).ok_or_else(|| inv("expected required".into()))?;
    for (f, al) in [
        ("risk_tier", "R0|R1|R2|R3|unclassified"),
        ("gate_state", "pass|blocked|human_required|human_override_pass|pending_rereview|pending_manual_trigger"),
        ("review_routing", "trivial-review|fast-review|standard-review|deep-review|human-gate|cleanup-stale-actions-reviews|reconciliation-contract-check|feedback-rereview|self-edit-recovery|none"),
        ("mirror_action", "none|github-actions-approve|dismiss-stale-github-actions-review|preserve-existing-review-state|append-feedback-receipt"),
        ("reconciliation_plan", "none|preserve-active-findings|retract-stale-actions-mirror|invalid-json-noop|supersede-addressed-finding"),
    ] {
        let val = exp.get(f).and_then(Value::as_str).ok_or_else(|| inv(format!("expected.{f} string required")))?;
        chk(al.split('|').any(|x| x == val), &format!("expected.{f} invalid '{val}'"))?;
    }
    for f in ["cleanup_flag", "auto_merge_eligible"] {
        chk(exp.get(f).and_then(Value::as_bool).is_some(), &format!("expected.{f} bool required"))?;
    }
    Ok((id, covers))
}
fn exec_field(id: &str, v: &Value, field: &str, own: FieldOwner) -> Result<(), ParityError> {
    let pf = |m: String| ParityError::Msg(format!("{id}.{field}: {m}"));
    let input = v.get("input").ok_or_else(|| pf("missing input".into()))?;
    let exp = &v["expected"];
    let expected = exp.s(field);
    let files: Vec<String> = input.a("changed_files").iter().filter_map(|x| x.as_str().map(str::to_string)).collect();
    let dl = input.u("diff_lines") as usize;
    let (os, actual) = match own {
        FieldOwner::Classifier => {
            let ov = input.get("risk_override").and_then(Value::as_str).map(str::to_string);
            let ci = ClassifyInput { changed_files: files, diff_lines: dl, risk_override: ov };
            ("classifier", classify_risk(&ci).map_err(pf)?.risk_tier)
        }
        FieldOwner::Budget => {
            let ci = ClassifyInput { changed_files: files.clone(), diff_lines: dl, risk_override: None };
            let sec = classify_risk(&ci).map_err(pf)?.security_count;
            let rt = match exp.s("risk_tier") {
                "" => "unclassified",
                s => s,
            }
            .into();
            let bi = BudgetInput {
                mode: "gate".into(),
                risk_tier: rt,
                review_files: files.len(),
                security_files: sec,
                diff_lines: dl,
                has_go: files.iter().any(|f| f.ends_with(".go")),
                has_frontend: files.iter().any(|f| is_fe_file(f)),
                provider: "anthropic".into(),
                ..Default::default()
            };
            ("budget", plan_budget(bi).map_err(pf)?.review_route)
        }
        FieldOwner::Reconcile => {
            let raw = input
                .get("reconciliation_output")
                .and_then(Value::as_str)
                .ok_or_else(|| pf("missing reconciliation_output".into()))?;
            let block = format!("```json-reconciliation\n{raw}\n```");
            let bad = matches!(extract_json_reconciliation(&block), ExtractedReconciliation::Invalid(_));
            if !bad {
                return Err(pf("expected malformed reconciliation payload".into()));
            }
            ("reconcile", "invalid-json-noop".into())
        }
        _ => return Ok(()),
    };
    if actual != expected {
        return Err(ParityError::ExecutedMismatch {
            field: field.into(),
            detail: format!("{id}.{field} ({os}): expected '{expected}', got '{actual}'"),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn security_paths_respect_boundaries() {
        let pos = ["internal/session/token.go", "pkg/jwt/jwt.go", "oauth_handler.go", "crypto/keystore.go"];
        let neg = ["README.md", "frontend/TokenBadge.tsx", "pkg/tokenizer/tokenizer.go", "certification/report.go"];
        assert!(pos.iter().all(|p| is_security_path(p, "")) && neg.iter().all(|p| !is_security_path(p, "")));
    }
}
