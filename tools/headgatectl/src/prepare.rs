use crate::budget::{plan_budget, BudgetInput};
use crate::classify::{
    classify_with_extra_patterns, is_governance_path, is_payment_path, is_security_path, valid_risk_override,
    ClassifyInput,
};
use crate::finding_registry::{run_finding_registry, write_failed_registry};
use crate::github_output::{append_outputs, resolve_output_path};
use crate::ledger::decode_base64;
use crate::preflight::{run_preflight, AnalyzerRun, PreflightOptions, PreflightReport};
use crate::prior_context::{
    input_from_env as prior_input_env, run_prior_context, run_prior_context_fail_closed, PriorContextError,
};
use crate::repo_context::{input_from_env as repo_input_env, run_repo_context};
use crate::review_ops::probe_valid_review;
use crate::util::{cmd_ok, env_opt, extract_fence_blocks, jptr, write_str, BOT_LOGIN};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::num::Wrapping;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const DEFAULT_EXCLUDE: &str = "*.pb.go,*_grpc.pb.go,*_generated.go,*_gen.go,*_mock.go,go.sum,package-lock.json,yarn.lock,pnpm-lock.yaml,vendor/**,node_modules/**,*.min.js,*.min.css,*.lock";

#[derive(Default, Debug, Clone)]
pub struct RepoConfig {
    pub provider: String,
    pub model: String,
    pub exclude_patterns: String,
    pub security_patterns: String,
    pub review_focus: String,
    pub additional_rules: String,
    pub features: BTreeMap<String, String>,
    pub opt_in: bool,
    pub auto_merge_enabled: bool,
    pub auto_merge_strategy: String,
    pub auto_merge_tiers: Option<Vec<String>>,
    pub auto_approve_tiers: Option<Vec<String>>,
    pub human_review_tiers: Option<Vec<String>>,
}

pub fn parse_headgate_yml(yaml: &str) -> Result<RepoConfig, String> {
    let mut cfg = RepoConfig { auto_merge_strategy: "squash".into(), ..Default::default() };
    let lines: Vec<&str> = yaml.lines().collect();
    let (mut i, mut section, mut sub, mut list_target) = (0usize, "", "", None::<&str>);
    while i < lines.len() {
        let raw = lines[i];
        let tr = raw.trim();
        if tr.is_empty() || tr.starts_with('#') || tr == "---" {
            i += 1;
            continue;
        }
        let indent = raw.len() - raw.trim_start().len();
        if indent == 0 {
            (section, sub, list_target) = ("", "", None);
        } else if indent <= 2 && !tr.starts_with('-') {
            (sub, list_target) = ("", None);
        }
        if let Some(target) = list_target {
            if let Some(item) = tr.strip_prefix('-').map(strip_yaml) {
                let up = item.to_ascii_uppercase();
                if matches!(up.as_str(), "R0" | "R1" | "R2" | "R3") {
                    tier_slot(&mut cfg, target).get_or_insert_with(Vec::new).push(up);
                }
                i += 1;
                continue;
            }
            list_target = None;
        }
        let Some((kr, vr)) = tr.split_once(':') else { return Err(format!("invalid yaml line {}: {tr}", i + 1)) };
        let (key, val) = (kr.trim(), vr.trim());
        if val == "|" || val == "|-" {
            let mut blk = Vec::new();
            i += 1;
            while i < lines.len()
                && (lines[i].trim().is_empty() || lines[i].len() - lines[i].trim_start().len() > indent)
            {
                blk.push(lines[i].trim());
                i += 1;
            }
            let joined = blk.join("\n").trim().into();
            if key == "review_focus" {
                cfg.review_focus = joined;
            } else if key == "additional_rules" {
                cfg.additional_rules = joined;
            }
            continue;
        }
        if val.is_empty() {
            if indent == 0 {
                section = if matches!(key, "features" | "auto-approval") { key } else { "other" };
            } else if section == "auto-approval" && indent <= 4 {
                if matches!(key, "auto-merge" | "auto-approve" | "human-review" | "loop-controls") {
                    sub = key;
                } else if key == "tiers" && !sub.is_empty() {
                    *tier_slot(&mut cfg, sub) = Some(Vec::new());
                    list_target = Some(sub);
                }
            }
            i += 1;
            continue;
        }
        let clean = strip_yaml(val);
        if indent == 0 {
            match key {
                "provider" => cfg.provider = clean,
                "model" => cfg.model = clean,
                "exclude_patterns" => cfg.exclude_patterns = clean,
                "security_patterns" => cfg.security_patterns = clean,
                "review_focus" => cfg.review_focus = clean,
                "additional_rules" => cfg.additional_rules = clean,
                _ => {}
            }
        } else if section == "features" {
            cfg.features.insert(key.into(), clean);
        } else if section == "auto-approval" {
            match (sub, key) {
                ("", "enabled") => cfg.opt_in = clean == "true",
                ("auto-merge", "enabled") => cfg.auto_merge_enabled = clean == "true",
                ("auto-merge", "strategy") => {
                    cfg.auto_merge_strategy =
                        if matches!(clean.as_str(), "squash" | "merge" | "rebase") { clean } else { "squash".into() }
                }
                ("auto-merge" | "auto-approve" | "human-review", "tiers") => {
                    if let Some(inner) = clean.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                        *tier_slot(&mut cfg, sub) = Some(
                            inner
                                .split(',')
                                .map(strip_yaml)
                                .map(|s| s.to_ascii_uppercase())
                                .filter(|u| matches!(u.as_str(), "R0" | "R1" | "R2" | "R3"))
                                .collect(),
                        );
                    } else if clean == "null" {
                        *tier_slot(&mut cfg, sub) = None;
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    if let Some(ref mut tiers) = cfg.auto_approve_tiers {
        if tiers.iter().any(|t| t == "R3") {
            println!("::warning::HeadGate: ignoring forbidden R3 in auto-approve.tiers");
            tiers.retain(|t| t != "R3");
        }
    }
    Ok(cfg)
}
fn tier_slot<'a>(cfg: &'a mut RepoConfig, sub: &str) -> &'a mut Option<Vec<String>> {
    match sub {
        "auto-merge" => &mut cfg.auto_merge_tiers,
        "auto-approve" => &mut cfg.auto_approve_tiers,
        _ => &mut cfg.human_review_tiers,
    }
}
fn strip_yaml(s: &str) -> String {
    let s = s.trim();
    if s.len() >= 2 && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\''))) {
        return s[1..s.len() - 1].into();
    }
    s.split('#').next().unwrap_or("").trim().trim_matches(['"', '\'']).into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
        0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
        0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
        0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h = [0x6a09e667u32, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
        .map(Wrapping);
    let mut p = data.to_vec();
    p.push(0x80);
    while p.len() % 64 != 56 {
        p.push(0);
    }
    p.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for blk in p.as_chunks::<64>().0 {
        let mut w = [Wrapping(0u32); 64];
        for (i, &c) in blk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = Wrapping(u32::from_be_bytes(c));
        }
        for i in 16..64 {
            let s0 = Wrapping(w[i - 15].0.rotate_right(7) ^ w[i - 15].0.rotate_right(18) ^ (w[i - 15].0 >> 3));
            let s1 = Wrapping(w[i - 2].0.rotate_right(17) ^ w[i - 2].0.rotate_right(19) ^ (w[i - 2].0 >> 10));
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = Wrapping(e.0.rotate_right(6) ^ e.0.rotate_right(11) ^ e.0.rotate_right(25));
            let t1 = hh + s1 + ((e & f) ^ ((!e) & g)) + Wrapping(K[i]) + w[i];
            let s0 = Wrapping(a.0.rotate_right(2) ^ a.0.rotate_right(13) ^ a.0.rotate_right(22));
            (hh, g, f, e, d, c, b, a) = (g, f, e, d + t1, c, b, a, t1 + s0 + ((a & b) ^ (a & c) ^ (b & c)));
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot += delta;
        }
    }
    h.iter().map(|w| format!("{:08x}", w.0)).collect()
}

fn glob_rec(pat: &[u8], s: &[u8]) -> bool {
    if pat.starts_with(b"**") {
        return (0..=s.len()).any(|i| glob_rec(pat.strip_prefix(b"**/").unwrap_or(&pat[2..]), &s[i..]));
    }
    if pat.is_empty() {
        return s.is_empty();
    }
    if pat[0] == b'*' {
        return (0..=s.len()).take_while(|&i| i == 0 || s[i - 1] != b'/').any(|i| glob_rec(&pat[1..], &s[i..]));
    }
    !s.is_empty() && pat[0] == s[0] && glob_rec(&pat[1..], &s[1..])
}
fn excluded_and_generated(patterns: &[&str], file: &str) -> bool {
    let base = file.rsplit('/').next().unwrap_or(file);
    patterns.iter().map(|p| p.trim()).filter(|p| !p.is_empty()).any(|p| {
        glob_rec(p.as_bytes(), file.as_bytes()) || (!p.contains('/') && glob_rec(p.as_bytes(), base.as_bytes()))
    }) && fs::File::open(file).ok().is_some_and(|f| {
        BufReader::new(f).lines().take(5).flatten().any(|l| {
            let lo = l.to_ascii_lowercase();
            ["code generated", "do not edit", "auto-generated", "generated file"].iter().any(|k| lo.contains(k))
        })
    })
}

fn resolve_features(cfg: &RepoConfig, pr_labels: &[String]) -> (Value, Vec<String>) {
    const SPECS: &[(&str, &str, &str)] = &[
        ("security", "required|on|warn", "required"),
        ("correctness", "on|warn|off", "on"),
        ("concurrency", "on|warn|off", "on"),
        ("missing_tests", "on|warn|off", "on"),
        ("style_quality", "on|warn|off", "warn"),
        ("repo_context", "on|warn|off", "on"),
        ("suggestions", "safe_only|on|warn|off", "safe_only"),
        ("exhaustive_ledger", "on|warn|off", "on"),
    ];
    let (mut map, mut invalid, mut notes) = (serde_json::Map::new(), Vec::new(), Vec::new());
    for &(k, al, def) in SPECS {
        let v = cfg
            .features
            .get(k)
            .map(|s| s.to_ascii_lowercase())
            .filter(|v| al.split('|').any(|x| x == v))
            .unwrap_or_else(|| def.into());
        map.insert(k.into(), json!(v));
    }
    for (k, rv) in &cfg.features {
        let v = rv.to_ascii_lowercase();
        if !SPECS.iter().any(|(sk, al, _)| sk == k && al.split('|').any(|x| x == v)) {
            invalid.push(format!("{k}={v}"));
        }
    }
    if !invalid.is_empty() {
        notes.push(format!("ignored_invalid_config={}", invalid.join(",")));
    }
    for l in pr_labels {
        for &(pfx, k) in &[
            ("headgate:missing-tests:", "missing_tests"),
            ("headgate:style-quality:", "style_quality"),
            ("headgate:security:", "security"),
        ] {
            if let Some(v) = l.strip_prefix(pfx).map(str::to_ascii_lowercase) {
                if k == "security" {
                    notes.push(format!("rejected_security_override=label:{v}"));
                } else if matches!(v.as_str(), "on" | "warn" | "off") {
                    map.insert(k.into(), json!(v));
                    notes.push(format!("applied={k}:{v}@label"));
                }
            }
        }
    }
    (Value::Object(map), notes)
}

fn single_git_diff_stats(
    base: &str,
    head: &str,
    files: &[String],
) -> (String, BTreeMap<String, (usize, usize)>, Vec<String>) {
    if base.is_empty() || head.is_empty() || files.is_empty() {
        return (String::new(), BTreeMap::new(), Vec::new());
    }
    let Ok(out) = Command::new("git").arg("diff").arg(format!("{base}..{head}")).arg("--").args(files).output() else {
        return (String::new(), BTreeMap::new(), Vec::new());
    };
    let patch = String::from_utf8_lossy(&out.stdout).into_owned();
    let (mut stats, mut hunks, mut cur) = (BTreeMap::<String, (usize, usize)>::new(), Vec::new(), String::new());
    for l in patch.lines() {
        if let Some((_, b)) = l.strip_prefix("diff --git a/").and_then(|r| r.split_once(" b/")) {
            cur = b.into();
        } else if l.starts_with('+') && !l.starts_with("+++") && !cur.is_empty() {
            stats.entry(cur.clone()).or_default().0 += 1;
        } else if l.starts_with('-') && !l.starts_with("---") && !cur.is_empty() {
            stats.entry(cur.clone()).or_default().1 += 1;
        } else if l.starts_with("@@ ")
            && hunks.len() < 120
            && [".go", ".ts", ".tsx", ".js", ".jsx", ".py", ".rb", ".rs", ".java", ".kt"]
                .iter()
                .any(|e| cur.ends_with(e))
        {
            let ctx =
                l[3..].split_once("@@").map(|(_, c)| c.trim()).filter(|c| !c.is_empty()).unwrap_or("changed hunk");
            let range = l.find('+').map(|i| &l[i + 1..]).unwrap_or("0").split([' ', '@']).next().unwrap_or("0");
            let (s, sp) = range.split_once(',').unwrap_or((range, "1"));
            let start = s.parse().unwrap_or(0usize);
            hunks.push(format!(
                "- `{cur}` lines {start}-{}: {ctx}",
                start + sp.parse::<usize>().unwrap_or(1).saturating_sub(1)
            ));
        }
    }
    (patch, stats, hunks)
}

pub fn annotate_diff_line_numbers(patch: &str) -> String {
    let mut out = String::with_capacity(patch.len() + patch.lines().count() * 6);
    let (mut old_ln, mut new_ln, mut in_hunk) = (0u64, 0u64, false);
    for raw in patch.lines() {
        if raw.starts_with("@@ ") {
            old_ln = raw
                .find('-')
                .and_then(|i| raw[i + 1..].split([',', ' ']).next())
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            new_ln = raw
                .find('+')
                .and_then(|i| raw[i + 1..].split([',', ' ']).next())
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            in_hunk = old_ln > 0 || new_ln > 0;
            out.push_str(raw);
        } else if raw.starts_with("diff --git ")
            || raw.starts_with("index ")
            || raw.starts_with("--- ")
            || raw.starts_with("+++ ")
            || raw.starts_with("new file ")
            || raw.starts_with("deleted file ")
            || raw.starts_with("rename ")
            || raw.starts_with("Binary files ")
        {
            in_hunk = false;
            out.push_str(raw);
        } else if in_hunk {
            if raw.starts_with('\\') {
                out.push_str(raw);
            } else if raw.starts_with('+') {
                out.push_str(&format!("L{new_ln:<4} {raw}"));
                new_ln += 1;
            } else if raw.starts_with('-') {
                out.push_str(&format!("D{old_ln:<4} {raw}"));
                old_ln += 1;
            } else if raw.starts_with(' ') || raw.is_empty() {
                out.push_str(&format!("L{new_ln:<4} {raw}"));
                old_ln += 1;
                new_ln += 1;
            } else {
                out.push_str(raw);
            }
        } else {
            out.push_str(raw);
        }
        out.push('\n');
    }
    if !patch.ends_with('\n') && out.ends_with('\n') {
        out.pop();
    }
    out
}

pub fn build_context_from_env(log: bool, fatal_prior: bool, replay: bool) -> Result<bool, String> {
    let pin = prior_input_env().map_err(|e| e.to_string())?;
    if let Err(err) = run_prior_context(&pin) {
        let msg = match err {
            PriorContextError::Fetch(_) => "failed to fetch prior HeadGate context",
            PriorContextError::Json(_) => "failed to parse prior HeadGate context",
            PriorContextError::Fatal(_) if fatal_prior => return Err(err.to_string()),
            PriorContextError::Fatal(_) => "failed to fetch prior HeadGate context",
        };
        if fatal_prior {
            run_prior_context_fail_closed(&pin, msg).map_err(|e| e.to_string())?;
        } else {
            let _ = run_prior_context_fail_closed(&pin, msg);
        }
        if log {
            println!("::warning::HeadGate prior context: {msg}");
        }
    }
    let reg_path = crate::util::context_dir().join("headgate_finding_registry.json");
    if let Ok(ef) = env::var("GITHUB_ENV") {
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(ef) {
            let _ = writeln!(f, "HEADGATE_FINDING_REGISTRY={}", reg_path.display());
        }
    }
    let escalate = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_finding_registry(&pin))) {
        Ok(r) => {
            if log {
                println!(
                    "::notice::HeadGate finding registry: status={} entries={} unreadable={}",
                    r.status, r.entries, r.unreadable
                );
            }
            !replay
                && (r.status != "ok"
                    || fs::read_to_string(&reg_path)
                        .ok()
                        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                        .and_then(|v| v.pointer("/counts/open_current_blockers").and_then(Value::as_u64))
                        .unwrap_or(1)
                        > 0)
        }
        Err(_) => {
            write_failed_registry(&pin, "registry panicked on malformed input");
            if log {
                println!("::warning::HeadGate finding registry: panicked; recorded failed status");
            }
            true
        }
    };
    if fatal_prior {
        let r = run_repo_context(&repo_input_env()?)?;
        if log {
            println!(
                "::notice::HeadGate repo context: status={} cache_hit={} tokens={}",
                r.status, r.cache_hit, r.estimated_tokens
            );
        }
    } else if let Ok(r) = repo_input_env().and_then(|rin| run_repo_context(&rin)) {
        if log {
            println!(
                "::notice::HeadGate repo context: status={} cache_hit={} tokens={}",
                r.status, r.cache_hit, r.estimated_tokens
            );
        }
    }
    Ok(escalate)
}

pub fn run_prepare(github_output: Option<PathBuf>) -> Result<(), String> {
    let out_path = resolve_output_path(github_output);
    let ctx_dir = env_opt("HEADGATE_CONTEXT_DIR")
        .or_else(|| env_opt("RUNNER_TEMP").map(|t| format!("{t}/headgate-context")))
        .unwrap_or_else(|| "/tmp".into());
    fs::create_dir_all(&ctx_dir).map_err(|e| e.to_string())?;
    let (repo, pr_number, event_name) = (
        env::var("GITHUB_REPOSITORY").unwrap_or_default(),
        env_opt("INPUT_PR_NUMBER")
            .or_else(|| env_opt("EVENT_PR_NUMBER"))
            .or_else(|| env_opt("EVENT_ISSUE_NUMBER"))
            .unwrap_or_default(),
        env::var("EVENT_NAME").unwrap_or_default(),
    );
    if event_name == "workflow_dispatch" {
        println!("::notice::HeadGate recovery PR #{pr_number}: {}", env::var("RECOVERY_REASON").unwrap_or_default());
    }

    let pr_meta: Value = if pr_number.is_empty() {
        Value::Null
    } else {
        cmd_ok(
            "gh",
            &["pr", "view", &pr_number, "--json", "baseRefOid,headRefOid,labels,title,author,baseRefName,body"],
        )
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(Value::Null)
    };
    let meta = |k, def: &str| {
        pr_meta.pointer(k).and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or(def).trim().to_string()
    };
    let (base_sha, head_sha) = (
        env_opt("EVENT_BASE_SHA").unwrap_or_else(|| meta("/baseRefOid", "")),
        env_opt("EVENT_HEAD_SHA").unwrap_or_else(|| meta("/headRefOid", "")),
    );

    let base_yaml = (!base_sha.is_empty() && !repo.is_empty())
        .then(|| {
            cmd_ok("gh", &["api", &format!("repos/{repo}/contents/.headgate.yml?ref={base_sha}"), "--jq", ".content"])
                .and_then(|b64| decode_base64(&b64.replace('\n', "")))
                .and_then(|b| String::from_utf8(b).ok())
        })
        .flatten();
    let mut base_cfg = base_yaml
        .as_deref()
        .and_then(|y| parse_headgate_yml(y).ok())
        .unwrap_or_else(|| RepoConfig { auto_merge_strategy: "squash".into(), ..Default::default() });
    let opt_in = base_cfg.opt_in;
    if base_yaml.is_none() || !opt_in {
        (
            base_cfg.auto_merge_enabled,
            base_cfg.auto_approve_tiers,
            base_cfg.human_review_tiers,
            base_cfg.auto_merge_tiers,
        ) = (false, None, None, None);
    }
    let tj = |o: &Option<Vec<String>>| {
        o.as_ref().and_then(|v| serde_json::to_string(v).ok()).unwrap_or_else(|| "null".into())
    };
    let (am_tiers, aa_tiers, hr_tiers) =
        (tj(&base_cfg.auto_merge_tiers), tj(&base_cfg.auto_approve_tiers), tj(&base_cfg.human_review_tiers));
    let cfg = if base_yaml.is_some() {
        base_cfg.clone()
    } else {
        fs::read_to_string(".headgate.yml")
            .ok()
            .and_then(|l| parse_headgate_yml(&l).ok())
            .unwrap_or_else(|| base_cfg.clone())
    };
    let pr_labels: Vec<String> = pr_meta
        .get("labels")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|l| l.get("name").and_then(Value::as_str).map(|s| s.trim().into()))
        .filter(|s: &String| !s.is_empty())
        .collect();
    let (feat_val, feat_notes) = resolve_features(&cfg, &pr_labels);
    let (feat_str, notes_str) = (
        serde_json::to_string(&feat_val).unwrap_or_else(|_| "{}".into()),
        serde_json::to_string(&feat_notes).unwrap_or_else(|_| "[]".into()),
    );
    write_str(
        Path::new(&ctx_dir).join("headgate_features.json"),
        &serde_json::to_string_pretty(&json!({ "resolved_features": feat_val, "feature_override_notes": feat_notes }))
            .unwrap_or_default(),
    )?;

    let provider = env_opt("INPUT_PROVIDER")
        .or_else(|| env_opt("HEADGATE_PROVIDER"))
        .or_else(|| (!cfg.provider.is_empty()).then(|| cfg.provider.clone()))
        .unwrap_or_else(|| {
            if env::var("HAS_XAI_KEY").as_deref() == Ok("true")
                && env::var("HAS_ANTHROPIC_KEY").as_deref() != Ok("true")
            {
                "xai".into()
            } else if env::var("HAS_OPENAI_KEY").as_deref() == Ok("true")
                && env::var("HAS_ANTHROPIC_KEY").as_deref() != Ok("true")
            {
                "openai-compatible".into()
            } else {
                "anthropic".into()
            }
        });
    let model_override = env_opt("HEADGATE_MODEL_OVERRIDE").unwrap_or_else(|| cfg.model.clone());

    let raw_files = cmd_ok("gh", &["pr", "diff", &pr_number, "--name-only"])
        .or_else(|| {
            (!base_sha.is_empty() && !head_sha.is_empty())
                .then(|| cmd_ok("git", &["diff", "--name-only", &format!("{base_sha}..{head_sha}")]))
                .flatten()
        })
        .unwrap_or_default();
    let all_files: Vec<String> =
        raw_files.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect();
    let all_files_path = PathBuf::from("/tmp/all_files.txt");
    write_str(&all_files_path, &(all_files.join("\n") + if all_files.is_empty() { "" } else { "\n" }))?;

    let exc_str = if cfg.exclude_patterns.is_empty() {
        DEFAULT_EXCLUDE.into()
    } else {
        format!("{DEFAULT_EXCLUDE},{}", cfg.exclude_patterns)
    };
    let exc_pats: Vec<&str> = exc_str.split(',').collect();
    let (mut review_files, mut skipped_files) = (Vec::new(), Vec::new());
    for f in &all_files {
        if excluded_and_generated(&exc_pats, f) {
            skipped_files.push(f.clone());
        } else {
            review_files.push(f.clone());
        }
    }

    let sec_fn = review_files.iter().filter(|f| is_security_path(f, &cfg.security_patterns)).count();
    let pay_cnt = review_files.iter().filter(|f| is_payment_path(f)).count();
    let mut sec_cnt = if pay_cnt > 0 && sec_fn == 0 { pay_cnt } else { sec_fn };
    let (has_go, has_fe) = (
        review_files.iter().any(|f| f.ends_with(".go")),
        review_files.iter().any(|f| [".ts", ".tsx", ".jsx"].iter().any(|e| f.ends_with(e))),
    );
    let (diff_patch, file_stats, hunk_candidates) = single_git_diff_stats(&base_sha, &head_sha, &review_files);
    write_str("/tmp/filtered_diff.patch", &diff_patch)?;
    let diff_lines = diff_patch.lines().count();

    let mut risk_tier = if let Some((_, t)) =
        pr_labels.iter().find_map(|l| valid_risk_override(Some(l)).map(|t| (l, t)))
    {
        t
    } else if let Some(rt) = (!base_sha.is_empty())
        .then(|| {
            let (cp, sp) = ("/tmp/headgate_repo_risk_config.yml", "/tmp/headgate_repo_classify_risk.mjs");
            fs::write(cp, cmd_ok("git", &["show", &format!("{base_sha}:.github/risk-config.yml")])?).ok()?;
            fs::write(sp, cmd_ok("git", &["show", &format!("{base_sha}:.github/scripts/classify-risk.mjs")])?).ok()?;
            let o = Command::new("node")
                .args([
                    sp,
                    "--config",
                    cp,
                    "--changed-files",
                    all_files_path.to_str()?,
                    "--base-ref",
                    &base_sha,
                    "--repo-root",
                    ".",
                ])
                .output()
                .ok()?;
            let r = o
                .status
                .success()
                .then(|| serde_json::from_slice::<Value>(&o.stdout).ok())
                .flatten()?
                .get("risk")?
                .as_str()?
                .to_string();
            matches!(r.as_str(), "R0" | "R1" | "R2" | "R3").then_some(r)
        })
        .flatten()
    {
        rt
    } else {
        classify_with_extra_patterns(
            &ClassifyInput { changed_files: review_files.clone(), diff_lines, risk_override: None },
            &cfg.security_patterns,
        )?
        .risk_tier
    };
    if all_files.iter().any(|f| is_governance_path(f)) {
        risk_tier = "R3".into();
    }

    let mut budget_mode = env_opt("INPUT_REVIEW_MODE").unwrap_or_else(|| "gate".into());
    if budget_mode == "gate"
        && event_name != "issue_comment"
        && !review_files.is_empty()
        && !repo.is_empty()
        && !pr_number.is_empty()
        && !head_sha.is_empty()
        && probe_valid_review(&repo, &pr_number, &head_sha, Some(false)).is_ok_and(|b| b)
    {
        budget_mode = "gate-replay".into();
    }

    let empty_rep = |st: &'static str, msg: Option<String>| PreflightReport {
        status: st,
        duration_ms: 0,
        findings: Vec::new(),
        covered_paths: Vec::new(),
        analyzers: vec![AnalyzerRun { id: "headgate-custom-go-security", status: st, duration_ms: 0, message: msg }],
    };
    let pf = if review_files.is_empty() {
        empty_rep("passed", None)
    } else if budget_mode == "gate-replay" {
        empty_rep("skipped_gate_replay", None)
    } else {
        run_preflight(PreflightOptions {
            paths: review_files.iter().map(PathBuf::from).collect(),
            paths_file: None,
            budget_ms: 5000,
        })
        .unwrap_or_else(|_| empty_rep("tool_unavailable", Some("headgatectl preflight failed".into())))
    };
    write_str(Path::new(&ctx_dir).join("headgate_preflight.json"), &pf.to_json().unwrap_or_default())?;
    let pf_sec = pf
        .findings
        .iter()
        .filter(|f| {
            matches!(f.severity, "critical" | "high")
                && (f.rule_id.starts_with("SEC-") || f.rule_id.starts_with("GOSEC-"))
        })
        .count();
    if budget_mode != "gate-replay" && pf_sec > 0 && sec_cnt == 0 {
        sec_cnt = pf_sec;
    }

    let mut b_in = BudgetInput {
        mode: budget_mode.clone(),
        risk_tier: risk_tier.clone(),
        review_files: review_files.len(),
        skipped_files: skipped_files.len(),
        security_files: sec_cnt,
        diff_lines,
        has_go,
        has_frontend: has_fe,
        resolved_features: feat_str.clone(),
        min_complexity: String::new(),
        provider,
        model_override,
    };
    let mut plan = plan_budget(b_in.clone())?;

    let (mut spd_dec, mut spd_rsn, mut spd_hash, mut spd_gate) = ("run", "none", String::new(), "not_evaluated");
    if plan.should_review && budget_mode != "gate-replay" {
        if sec_cnt == 0 {
            spd_rsn = "not_applicable";
        } else if budget_mode == "audit" {
            spd_rsn = "audit_mode";
        } else if sec_fn == 0 {
            spd_rsn = "promoted_trigger";
        } else {
            let mut trig: Vec<&String> =
                review_files.iter().filter(|f| is_security_path(f, &cfg.security_patterns)).collect();
            trig.sort();
            match compute_security_diff_hash(&base_sha, &head_sha, &trig) {
                None => spd_rsn = "hash_unavailable",
                Some(h) => {
                    spd_hash = h;
                    spd_gate =
                        if event_name != "pull_request" || !matches!(pf.status, "passed" | "completed_with_findings") {
                            "unavailable"
                        } else if trig.iter().any(|p| !pf.covered_paths.contains(p)) {
                            "uncovered"
                        } else if pf.findings.iter().any(|f| {
                            (f.rule_id.starts_with("SEC-") || f.rule_id.starts_with("GOSEC-"))
                                && trig.iter().any(|p| **p == f.path)
                        }) {
                            "findings"
                        } else {
                            "suppress"
                        };
                    if spd_gate == "suppress" {
                        (spd_dec, spd_rsn) = ("skip", "content_gated");
                    } else if lookup_security_marker(&repo, &pr_number, &spd_hash).is_some() {
                        (spd_dec, spd_rsn) = ("skip", "hash_match");
                    } else {
                        spd_rsn = if spd_gate == "uncovered" { "uncovered_domain" } else { "no_marker" };
                    }
                }
            }
        }
    }

    let ctx_file = Path::new(&ctx_dir).join("review_context.md");
    if plan.should_review && plan.complexity == "replay" {
        write_str(&ctx_file, &format!("## HeadGate Gate Replay\n\n- **PR:** #{pr_number} | **HEAD:** `{head_sha}` | **Tier:** `{risk_tier}` | **Files:** {}\n", review_files.len()))?;
        write_str(
            Path::new(&ctx_dir).join("prior_headgate_context.json"),
            r#"{"prior_review_context":{"findings":[],"reconciliation_failed":false}}"#,
        )?;
        write_str(Path::new(&ctx_dir).join("headgate_repo_context.json"), "{}")?;
    } else if plan.should_review {
        let mut hdr = format!("## PR #{pr_number}: {}\n**Author:** @{} | **Base:** `{}`\n**Complexity:** {} | **Files:** {} to review, {} skipped | **Risk Tier:** `{risk_tier}`\n**Security files:** {sec_cnt} | **Features:** `{feat_str}` | **Notes:** `{notes_str}`\n**Preflight:** `{}` ({} findings, {}ms)\n\n### PR Description\n{}\n\n### Deterministic Preflight Findings\n",
            env_opt("EVENT_PR_TITLE").unwrap_or_else(|| meta("/title", "Unknown")), env_opt("EVENT_PR_AUTHOR").unwrap_or_else(|| meta("/author/login", "Unknown")), env_opt("EVENT_PR_BASE").unwrap_or_else(|| meta("/baseRefName", "main")),
            plan.complexity, review_files.len(), skipped_files.len(), pf.status, pf.findings.len(), pf.duration_ms, if pr_number.is_empty() { "Local run".into() } else { meta("/body", "No description provided.") });
        for f in &pf.findings {
            hdr.push_str(&format!(
                "- [`{}`] {} {}:{} - {} Remediation: {} Confidence: `{}`.\n",
                f.rule_id,
                f.severity.to_ascii_uppercase(),
                f.path,
                f.line,
                f.message,
                f.remediation,
                f.confidence
            ));
        }
        if pf.findings.is_empty() {
            hdr.push_str(&format!("- None (`{}`, {}ms).\n", pf.status, pf.duration_ms));
        }
        write_str(&ctx_file, &hdr)?;

        env::set_var("CONTEXT_FILE", &ctx_file);
        env::set_var("HEADGATE_CONTEXT_DIR", &ctx_dir);
        env::set_var("PR_NUMBER", &pr_number);
        env::set_var("HEAD_SHA", &head_sha);
        env::set_var("REPO_CONTEXT_MODE", feat_val.get("repo_context").and_then(Value::as_str).unwrap_or("on"));
        if build_context_from_env(false, false, budget_mode == "gate-replay").unwrap_or(false) {
            b_in.min_complexity = "standard".into();
            plan = plan_budget(b_in)?;
        }

        let mut tail = String::from("\n### Changed Files\n");
        for f in &review_files {
            let (a, d) = file_stats.get(f).copied().unwrap_or((0, 0));
            tail.push_str(&format!(
                "- `{f}` (+{a}/-{d}){}\n",
                if is_security_path(f, &cfg.security_patterns) { " **[SECURITY]**" } else { "" }
            ));
        }
        tail.push_str("\n### Impact-Chain Context\nTrace changed functions + preflight hints. Deduplicate with `duplicate_suppressed`.\n\n#### Analyzer Hints\n");
        for f in &pf.findings {
            tail.push_str(&format!("- [`{}`] {}:{} {} -> {}\n", f.rule_id, f.path, f.line, f.message, f.remediation));
        }
        tail.push_str("\n#### Changed Function Candidates\n");
        for h in &hunk_candidates {
            tail.push_str(h);
            tail.push('\n');
        }
        if !skipped_files.is_empty() {
            tail.push_str("\n### Skipped Files\n");
            for f in &skipped_files {
                tail.push_str(&format!("- `{f}`\n"));
            }
        }
        if !cfg.review_focus.is_empty() {
            tail.push_str(&format!("\n### Review Focus\n{}\n", cfg.review_focus));
        }
        if !cfg.additional_rules.is_empty() {
            tail.push_str(&format!("\n### Additional Rules\n{}\n", cfg.additional_rules));
        }
        let before_diff = tail.len();
        tail.push_str("\n### Diff\n\n```diff\n");
        let annotated_diff = annotate_diff_line_numbers(&diff_patch);
        if diff_lines > 4000 {
            for l in annotated_diff.lines().take(4000) {
                tail.push_str(l);
                tail.push('\n');
            }
            tail.push_str(&format!("\n... [TRUNCATED at 4000 of {diff_lines} lines]\n"));
        } else {
            tail.push_str(&annotated_diff);
        }
        tail.push_str("```\n");
        // The planner runs before test-wiring appends its section. A byte boundary
        // avoids parsing headings inside the untrusted PR description or patch.
        write_str(
            Path::new(&ctx_dir).join("review_scope.json"),
            &json!({
                "repository": repo, "pr_number": pr_number, "head_sha": head_sha, "base_sha": base_sha,
                "files": review_files, "diff_bytes": tail.len() - before_diff
            })
            .to_string(),
        )?;
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&ctx_file)
            .map_err(|e| e.to_string())?
            .write_all(tail.as_bytes())
            .map_err(|e| e.to_string())?;
    }

    write_str(Path::new(&ctx_dir).join("headgate_budget.json"), &plan.to_json().unwrap_or_default())?;
    let mut kvs: Vec<(String, String)> = [
        ("opt_in", opt_in.to_string()),
        ("auto_merge_enabled", base_cfg.auto_merge_enabled.to_string()),
        ("auto_merge_strategy", base_cfg.auto_merge_strategy),
        ("auto_merge_tiers", am_tiers),
        ("auto_approve_tiers", aa_tiers),
        ("human_review_tiers", hr_tiers),
        ("resolved_features", feat_str),
        ("feature_override_notes", notes_str),
        ("review_files", review_files.len().to_string()),
        ("skipped_files", skipped_files.len().to_string()),
        ("security_files", sec_cnt.to_string()),
        ("has_go", has_go.to_string()),
        ("has_frontend", has_fe.to_string()),
        ("has_payment_paths", (pay_cnt > 0).to_string()),
        ("diff_lines", diff_lines.to_string()),
        ("risk_tier", risk_tier),
        ("security_pass_dedup", spd_dec.into()),
        ("security_dedup_reason", spd_rsn.into()),
        ("security_diff_hash", spd_hash),
        ("security_content_gate", spd_gate.into()),
        ("skip_reason", if plan.should_review { "none" } else { "no_reviewable_files" }.into()),
        ("head_sha", head_sha),
        ("pr_number", pr_number),
    ]
    .into_iter()
    .map(|(k, v)| (k.into(), v))
    .collect();
    kvs.extend(plan.outputs());
    if let Some(ref p) = out_path {
        append_outputs(p, &kvs).map_err(|e| e.to_string())?;
    }
    println!(
        "::notice::HeadGate budget: mode={} complexity={} model={} turns={} cost={} latency={}s timeout={}m tokens={}",
        plan.budget_mode,
        plan.complexity,
        plan.model,
        plan.turns,
        plan.estimated_cost_usd,
        plan.latency_budget_seconds,
        plan.review_timeout_minutes,
        plan.token_budget
    );
    Ok(())
}

fn compute_security_diff_hash(base: &str, head: &str, files: &[&String]) -> Option<String> {
    if base.is_empty() || head.is_empty() || files.is_empty() {
        return None;
    }
    let out = Command::new("git")
        .args([
            "-c",
            "core.quotePath=false",
            "-c",
            "diff.algorithm=myers",
            "-c",
            "diff.mnemonicPrefix=false",
            "-c",
            "diff.noprefix=false",
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--full-index",
            "--unified=3",
            &format!("{base}..{head}"),
            "--",
        ])
        .args(files)
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let mut pre = Vec::from(b"headgate-security-pass:v1\n".as_slice());
    pre.extend_from_slice(files.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("\n").as_bytes());
    pre.extend_from_slice(b"\n--\n");
    pre.extend_from_slice(&out.stdout);
    Some(sha256_hex(&pre))
}
fn lookup_security_marker(repo: &str, pr: &str, hash: &str) -> Option<(String, String)> {
    let raw = cmd_ok("gh", &["api", &format!("repos/{repo}/issues/{pr}/comments"), "--paginate", "--slurp"])?;
    for c in serde_json::from_str::<Vec<Vec<Value>>>(&raw).ok()?.into_iter().flatten() {
        if jptr(&c, "/user/login") != BOT_LOGIN || jptr(&c, "/user/type") != "Bot" {
            continue;
        }
        let blks = extract_fence_blocks(
            c.get("body").and_then(Value::as_str).unwrap_or(""),
            "<!-- headgate-security-pass-registry:v1",
            "-->",
        );
        if blks.len() != 1 {
            continue;
        }
        let Ok(reg) = serde_json::from_str::<Value>(blks[0]) else { continue };
        if reg.get("version").and_then(Value::as_u64) != Some(1) {
            continue;
        }
        for e in reg.get("entries").and_then(Value::as_array).into_iter().flatten() {
            if e.get("h").and_then(Value::as_str) == Some(hash) {
                return Some((
                    e.get("run_id").and_then(Value::as_str).unwrap_or("?").into(),
                    e.get("completed_at").and_then(Value::as_str).unwrap_or("?").into(),
                ));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_headgate_yml_and_sha256_vector() {
        let cfg = parse_headgate_yml("provider: xai\nexclude_patterns: \"tools/target/**\"\nfeatures:\n  security: required\nauto-approval:\n  enabled: true\n  auto-merge:\n    enabled: true\n    strategy: squash\n    tiers: [R0]\n  auto-approve:\n    tiers: [R0, R1, R2, R3]\n  human-review:\n    tiers:\n      - R3\n").unwrap();
        assert!(cfg.opt_in && cfg.provider == "xai" && cfg.auto_merge_tiers == Some(vec!["R0".into()]));
        assert_eq!(
            (cfg.auto_approve_tiers, cfg.human_review_tiers),
            (Some(vec!["R0".into(), "R1".into(), "R2".into()]), Some(vec!["R3".into()]))
        );
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
    #[test]
    fn annotates_diff_hunks_with_right_and_left_line_numbers() {
        let patch = concat!(
            "diff --git a/a.go b/a.go\n",
            "index 111..222 100644\n",
            "--- a/a.go\n",
            "+++ b/a.go\n",
            "@@ -10,3 +10,3 @@ func f() {\n",
            " \tx := 1\n",
            "-\told := x\n",
            "+\tnewV := x\n",
            "\\ No newline at end of file\n",
            "@@ -30,1 +30,2 @@ func g() {\n",
            "+\ty := 2\n",
            " \treturn\n",
        );
        let ann = annotate_diff_line_numbers(patch);
        assert!(ann.contains("L10    \tx := 1\n"));
        assert!(ann.contains("D11   -\told := x\n"));
        assert!(ann.contains("L11   +\tnewV := x\n"));
        assert!(ann.contains("\\ No newline at end of file\n"));
        assert!(ann.contains("L30   +\ty := 2\n"));
        assert!(ann.contains("L31    \treturn\n"));
        assert!(ann.starts_with("diff --git a/a.go b/a.go\n"));
    }
}
