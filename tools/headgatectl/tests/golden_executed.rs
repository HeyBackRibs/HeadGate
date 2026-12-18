use headgatectl::budget::{plan_budget, BudgetInput};
use headgatectl::classify::{classify_risk, ClassifyInput};
use headgatectl::evaluate_gate::{evaluate_gate, GateInput};
use headgatectl::ownership::{owner, FieldOwner, FIELDS};
use headgatectl::parity::{run_parity, ParityError};
use headgatectl::reconcile::{extract_json_reconciliation, ExtractedReconciliation};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const HEAD: &str = "head-sha-abc";
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn read_json(p: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn read_dir_json(dir: &Path) -> Vec<(String, Value)> {
    let mut out: Vec<(String, Value)> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| {
            let p = e.ok()?.path();
            (p.extension().is_some_and(|s| s == "json"))
                .then(|| (p.file_stem().unwrap().to_string_lossy().into(), read_json(&p)))
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}
fn e2e(id: &str) -> Value {
    read_json(&root().join(format!(".github/headgate/tests/golden/fixtures/{id}.json")))
}
fn cls(files: Vec<String>, dl: usize, ov: Option<String>) -> String {
    classify_risk(&ClassifyInput { changed_files: files, diff_lines: dl, risk_override: ov }).unwrap().risk_tier
}
#[test]
fn classifier_golden_set_executes_live_classifier() {
    let dir = root().join(".github/headgate/tests/golden/classifier");
    let fxs: Vec<_> = read_dir_json(&dir).into_iter().filter(|(id, _)| id != "README").collect();
    assert!(fxs.len() >= 10);
    let mut br = std::collections::BTreeSet::new();
    for (id, fx) in &fxs {
        let files: Vec<String> =
            fx["changed_files"].as_array().unwrap().iter().filter_map(|x| x.as_str().map(str::to_string)).collect();
        let (dl, ov) = (
            fx["diff_lines"].as_u64().unwrap() as usize,
            fx.get("risk_override").and_then(Value::as_str).map(str::to_string),
        );
        let out = classify_risk(&ClassifyInput { changed_files: files, diff_lines: dl, risk_override: ov }).unwrap();
        assert_eq!(out.risk_tier, fx["expected_risk_tier"].as_str().unwrap(), "tier mismatch {id}");
        if let Some(sec) = fx.get("expected_security_count").and_then(Value::as_u64) {
            assert_eq!(out.security_count as u64, sec, "sec mismatch {id}");
        }
        br.insert(fx["covers_branch"].as_str().unwrap().to_string());
    }
    let exp = "docs_only|small_diff_lt_200|non_security_200_to_2999|non_security_ge_3000|security_lt_1500_floor|security_ge_1500|payment_promotion_floor|governance_force|risk_override_honored|governance_beats_override";
    for b in exp.split('|') {
        assert!(br.contains(b), "uncovered branch: {b}");
    }
}
#[test]
fn classifier_negative_control_input_change_flips_tier() {
    assert_eq!(cls(vec![".github/workflows/headgate.yml".into()], 40, None), "R3");
    assert_eq!(cls(vec!["docs/headgate.md".into()], 40, None), "R0");
}
#[test]
fn e2e_classifier_budget_and_reconcile_owners_match() {
    let cls_ids =
        ["r0-docs-auto-merge", "r1-r2-mirror-approve", "headgate-policy-r3-governance", "headgate-self-edit-recovery"];
    let bud_ids =
        ["r0-docs-auto-merge", "r1-r2-mirror-approve", "r3-human-review-required", "headgate-policy-r3-governance"];
    for id in cls_ids {
        assert_eq!(owner(id, "risk_tier"), Some(FieldOwner::Classifier));
    }
    for id in bud_ids {
        assert_eq!(owner(id, "review_routing"), Some(FieldOwner::Budget));
    }
    assert_eq!(run_parity(&root().join(".github/headgate/tests/golden/fixtures")).unwrap()["status"], "passed");
    let bi = BudgetInput {
        mode: "gate".into(),
        risk_tier: "R1".into(),
        review_files: 1,
        diff_lines: 250,
        has_go: true,
        provider: "anthropic".into(),
        ..Default::default()
    };
    assert_eq!(plan_budget(bi).unwrap().review_route, "fast-review");
    let raw = e2e("malformed-reconciliation")["input"]["reconciliation_output"].as_str().unwrap().to_string();
    assert!(matches!(
        extract_json_reconciliation(&format!("```json-reconciliation\n{raw}\n```")),
        ExtractedReconciliation::Invalid(_)
    ));
}
#[test]
fn evaluate_gate_human_override_negative_controls_and_fail_closed() {
    let rev = |login: &str, ut: &str, st: &str, at: &str, c: &str, body: Option<&str>| json!({"state": st, "submitted_at": at, "commit_id": c, "user": {"login": login, "type": ut}, "body": body});
    let r = |reviews, rt: &str, ht: &str, hp| {
        let (head_sha, pr_number, risk_tier, human_review_tiers) = (HEAD.into(), "42".into(), rt.into(), ht.into());
        evaluate_gate(&GateInput {
            reviews,
            head_sha,
            pr_number,
            risk_tier,
            auto_approve_tiers: "null".into(),
            human_review_tiers,
            has_prior_findings: hp,
        })
    };
    let clean = format!("```json-reconciliation\n{{\"pr\":42,\"head_sha\":\"{HEAD}\",\"reconciliation_failed\":false,\"entries\":[]}}\n```");
    let bot_ok = rev("headgate-code-reviewer[bot]", "Bot", "APPROVED", "2026-04-24T10:00:00Z", HEAD, Some(&clean));
    let hu = |at, sha| rev("octocat", "User", "APPROVED", at, sha, None);
    assert_eq!(
        r(vec![bot_ok.clone(), hu("2026-04-24T11:00:00Z", HEAD)], "R3", "[\"R3\"]", false).reason,
        "human_approved_after_headgate"
    );
    assert_eq!(
        r(vec![hu("2026-04-24T09:00:00Z", HEAD), bot_ok.clone()], "R3", "[\"R3\"]", false).reason,
        "r3_requires_human_review"
    );
    assert_ne!(
        r(vec![bot_ok.clone(), hu("2026-04-24T11:00:00Z", "stale")], "R3", "[\"R3\"]", false).reason,
        "human_approved_after_headgate"
    );
    assert!(!r(vec![bot_ok], "R3", "[\"R3\"]", false).auto_merge_eligible);
    let bad = rev(
        "headgate-code-reviewer[bot]",
        "Bot",
        "COMMENTED",
        "2026-04-24T10:00:00Z",
        HEAD,
        Some("```json-reconciliation\n{\"threads\":[\n```"),
    );
    assert_eq!(r(vec![bad], "R0", "null", true).reason, "headgate_reconciliation_invalid");
}
#[test]
fn ownership_and_parity_negative_controls() {
    let real = read_dir_json(&root().join(".github/headgate/tests/golden/fixtures"));
    assert_eq!(real.len(), 10);
    for (id, _) in &real {
        for field in FIELDS {
            let o = owner(id, field).unwrap();
            if o == FieldOwner::Documentation {
                assert!(!o.is_executed());
            }
        }
    }
    let with_tmp = |tag: &str, pop: &dyn Fn(&Path)| {
        let d = std::env::temp_dir().join(format!("hg-pneg-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        pop(&d);
        let res = run_parity(&d);
        let _ = std::fs::remove_dir_all(&d);
        res
    };
    let wr = |d: &Path, name: &str, v: &Value| {
        std::fs::write(d.join(format!("{name}.json")), serde_json::to_string_pretty(v).unwrap()).unwrap()
    };
    let base = e2e("r0-docs-auto-merge");
    type Fx = (&'static str, fn(&mut Value));
    let bads: [Fx; 5] = [
        ("badid", |f| f["id"] = Value::from("Bad_Id")),
        ("noevent", |f| {
            f["source"].as_object_mut().unwrap().remove("event");
        }),
        ("url", |f| f["source"]["url"] = Value::from("https://github.com/o/r/pull/99999")),
        ("enum", |f| f["expected"]["risk_tier"] = Value::from("R9")),
        ("key", |f| {
            f["expected"].as_object_mut().unwrap().remove("gate_state");
        }),
    ];
    for (tag, m) in bads {
        let mut fx = base.clone();
        m(&mut fx);
        assert!(matches!(with_tmp(tag, &|d| wr(d, "fx", &fx)), Err(ParityError::InvalidFixture { .. })));
    }
    let mut unreg = base.clone();
    (unreg["id"], unreg["source"]["pr"], unreg["source"]["url"]) =
        (Value::from("new-unregistered"), Value::from(1), Value::from("https://github.com/o/r/pull/1"));
    assert!(matches!(with_tmp("unreg", &|d| wr(d, "fx", &unreg)), Err(ParityError::UnregisteredOwner { .. })));
    let copy_all = |d: &Path, skip: Option<&str>, edit: Option<(&str, Value)>| {
        for (id, v) in &real {
            if skip != Some(id.as_str()) {
                wr(d, id, v);
            }
        }
        if let Some((id, v)) = edit {
            wr(d, id, &v);
        }
    };
    let (mut f2, mut f3) = (base.clone(), e2e("r1-r2-mirror-approve"));
    (f2["expected"]["risk_tier"], f3["expected"]["review_routing"]) = (Value::from("R1"), Value::from("deep-review"));
    assert!(
        matches!(with_tmp("dt", &|d| copy_all(d, None, Some(("r0-docs-auto-merge", f2.clone())))), Err(ParityError::ExecutedMismatch { field, .. }) if field == "risk_tier")
    );
    assert!(
        matches!(with_tmp("dl", &|d| copy_all(d, None, Some(("r1-r2-mirror-approve", f3.clone())))), Err(ParityError::ExecutedMismatch { field, .. }) if field == "review_routing")
    );
    assert!(matches!(
        with_tmp("nc", &|d| copy_all(d, Some("headgate-self-edit-recovery"), None)),
        Err(ParityError::MissingCoverage { category: "workflow_load_recovery" })
    ));
    assert_eq!(run_parity(&root().join(".github/headgate/tests/golden/fixtures")).unwrap()["status"], "passed");
}
