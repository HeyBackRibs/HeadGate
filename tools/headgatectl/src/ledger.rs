use crate::util::*;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

const LEDGER_MARKER: &str = "<!-- headgate-findings-ledger";
const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_DEC: [u8; 256] = {
    let (mut t, mut i) = ([0xFFu8; 256], 0);
    while i < 64 {
        t[B64[i] as usize] = i as u8;
        i += 1;
    }
    t
};
const VERDICT_MAP: &str = "Human Review Required:COMMENT|Changes Requested:REQUEST_CHANGES|Request Changes:REQUEST_CHANGES|REQUEST_CHANGES:REQUEST_CHANGES|Do Not Merge:REQUEST_CHANGES|Needs Work:REQUEST_CHANGES|Looks Good:COMMENT|Ship It:APPROVE|APPROVE:APPROVE|COMMENT:COMMENT";

#[derive(Clone, Debug)]
pub struct ExpectedRepo {
    pub repository: String,
    pub pr_number: u64,
    pub head_sha: String,
}
pub enum LedgerJsonResult {
    Ok(Value),
    Missing(String),
    Invalid(String),
}

pub fn encode_base64(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for c in input.chunks(3) {
        let n = ((c[0] as u32) << 16) | ((*c.get(1).unwrap_or(&0) as u32) << 8) | (*c.get(2).unwrap_or(&0) as u32);
        let ch = |sh: u32, ok| if ok { B64[((n >> sh) & 63) as usize] as char } else { '=' };
        out.extend([ch(18, true), ch(12, true), ch(6, c.len() > 1), ch(0, c.len() > 2)]);
    }
    out
}
pub(crate) fn decode_base64(value: &str) -> Option<Vec<u8>> {
    let (mut out, mut buf, mut bits) = (Vec::with_capacity(value.len() * 3 / 4), 0u32, 0u8);
    for b in value.bytes().filter(|b| !b.is_ascii_whitespace()) {
        if b == b'=' {
            break;
        }
        let v = B64_DEC[b as usize];
        if v == 0xFF {
            return None;
        }
        (buf, bits) = ((buf << 6) | u32::from(v), bits + 6);
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}
pub(crate) fn has_blocking_review(r: &Value) -> bool {
    let st = r.s("state");
    if st == "CHANGES_REQUESTED" {
        return true;
    }
    if !matches!(st, "COMMENTED" | "APPROVED") {
        return false;
    }
    match extract_json_findings_ledger(r.s("body")) {
        LedgerJsonResult::Invalid(_) => true,
        LedgerJsonResult::Missing(_) => st == "COMMENTED",
        LedgerJsonResult::Ok(v) => match v.get("findings").and_then(Value::as_array) {
            None => true,
            Some(fs) if st == "COMMENTED" => !fs.is_empty(),
            Some(fs) => fs.iter().any(is_blocking_sev),
        },
    }
}
pub(crate) fn sanitize_text(value: &str, max_chars: usize) -> String {
    let (mut s, mut trunc) = (String::with_capacity(value.len().min(max_chars * 4)), false);
    for (i, ch) in value.chars().enumerate() {
        if i == max_chars {
            trunc = true;
            break;
        }
        if !matches!(ch, '\u{0}'..='\u{8}' | '\u{b}' | '\u{c}' | '\u{e}'..='\u{1f}' | '\u{7f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            s.push(ch);
        }
    }
    let mut out = s.replace("```", "ʼʼʼ").replace("~~~", "∼∼∼").replace("<!--", "<ʼ!--").replace("-->", "--ʼ>");
    if trunc {
        out.push('…');
    }
    out
}
pub fn render_findings_ledger_comment(ledger: &Value) -> String {
    format!("{LEDGER_MARKER}:base64:{} -->", encode_base64(ledger.to_string().as_bytes()))
}
fn find_ledger_spans(body: &str) -> Vec<(usize, usize, &str)> {
    let (mut spans, mut off) = (Vec::new(), 0);
    while let Some(pos) = body[off..].find(LEDGER_MARKER) {
        let s = off + pos + LEDGER_MARKER.len();
        let Some(e) = body[s..].find("-->") else {
            off = s;
            continue;
        };
        spans.push((off + pos, s + e + 3, body[s..s + e].trim()));
        off = s + e + 3;
    }
    spans
}
pub fn reframe_raw_ledger_to_base64(body: &str) -> String {
    let spans = find_ledger_spans(body);
    if spans.len() != 1 || spans[0].2.starts_with(":base64:") {
        return body.into();
    }
    let Ok(parsed) = serde_json::from_str::<Value>(spans[0].2) else { return body.into() };
    format!("{}{}{}", &body[..spans[0].0], render_findings_ledger_comment(&parsed), &body[spans[0].1..])
}
pub fn extract_json_findings_ledger(body: &str) -> LedgerJsonResult {
    let mut payloads = Vec::new();
    for (_, _, inner) in find_ledger_spans(body) {
        if let Some(b64) = inner.strip_prefix(":base64:").map(str::trim) {
            let ok = b64.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b));
            if !ok {
                return LedgerJsonResult::Invalid("invalid base64 findings ledger".into());
            }
            let Some(dec) = decode_base64(b64).and_then(|v| String::from_utf8(v).ok()) else {
                return LedgerJsonResult::Invalid("undecodable base64 findings ledger".into());
            };
            payloads.push(dec);
        } else {
            payloads.push(inner.into());
        }
    }
    payloads.extend(extract_fence_blocks(body, "```json-findings-ledger", "```").into_iter().map(str::to_string));
    if payloads.is_empty() {
        return LedgerJsonResult::Missing("HeadGate review has no findings ledger block".into());
    }
    if payloads.len() > 1 {
        return LedgerJsonResult::Invalid("latest HeadGate review has multiple findings ledger blocks".into());
    }
    serde_json::from_str::<Value>(payloads[0].trim())
        .map(LedgerJsonResult::Ok)
        .unwrap_or_else(|e| LedgerJsonResult::Invalid(format!("malformed findings ledger: {e}")))
}
pub fn validate_findings_ledger(payload: &Value, expected: &ExpectedRepo) -> Result<Value, String> {
    let obj = payload.as_object().ok_or("findings ledger must be an object")?;
    let mut errs = Vec::new();
    let mut chk = |ok: bool, msg: String| {
        if !ok {
            errs.push(msg);
        }
    };
    chk(obj.get("schema_version").and_then(Value::as_u64) == Some(1), "schema_version must be 1".into());
    chk(
        payload.s("repository") == expected.repository,
        format!("repository mismatch: expected {}", expected.repository),
    );
    let pr = obj.get("pr_number").and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())));
    chk(pr == Some(expected.pr_number), format!("pr_number mismatch: expected {}", expected.pr_number));
    chk(payload.s("head_sha") == expected.head_sha, "head_sha does not match current HEAD".into());
    let (mut norm, mut seen) = (Vec::new(), HashSet::new());
    match obj.get("findings").and_then(Value::as_array) {
        None => errs.push("findings must be an array".into()),
        Some(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                if let Some(f) = validate_finding(item, idx, &mut errs) {
                    let id = f.s("id");
                    if !id.is_empty() && !seen.insert(id.to_string()) {
                        errs.push(format!("duplicate finding id {id}"));
                    }
                    norm.push(f);
                }
            }
        }
    }
    ensure(errs.is_empty(), errs.join("; "))?;
    let mut out = obj.clone();
    out.insert("findings".into(), Value::Array(norm));
    Ok(Value::Object(out))
}
fn norm_enum(obj: &Map<String, Value>, k: &str, al: &str, p: &str, errs: &mut Vec<String>) -> String {
    let Some(raw) = obj.get(k).and_then(Value::as_str) else {
        errs.push(format!("{p}.{k} string required"));
        return String::new();
    };
    let low = raw.trim().to_ascii_lowercase();
    if al.split('|').any(|x| x == low) {
        low
    } else {
        errs.push(format!("{p}.{k} invalid {raw:?}"));
        String::new()
    }
}
fn norm_line(val: Option<&Value>, p: &str, errs: &mut Vec<String>) -> Option<u64> {
    match val {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(Value::Number(n)) if n.as_u64().is_some_and(|u| u >= 1) => n.as_u64(),
        _ => {
            errs.push(format!("{p} invalid line"));
            None
        }
    }
}
fn opt_str(v: Option<&Value>, ctx: &str, errs: &mut Vec<String>) -> Option<String> {
    match v {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().into()),
        _ => {
            errs.push(format!("{ctx} invalid"));
            None
        }
    }
}
fn validate_finding(val: &Value, idx: usize, errs: &mut Vec<String>) -> Option<Value> {
    let p = format!("findings[{idx}]");
    let Some(obj) = val.as_object() else {
        errs.push(format!("{p} must be object"));
        return None;
    };
    let mut m = Map::new();
    for k in ["id", "category", "source_detector", "evidence", "suggested_fix"] {
        let s = match obj.get(k).and_then(Value::as_str).map(str::trim) {
            Some(v) if !v.is_empty() => {
                if k == "category" {
                    v.to_ascii_lowercase()
                } else {
                    v.into()
                }
            }
            _ => {
                errs.push(format!("{p}.{k} required"));
                String::new()
            }
        };
        m.insert(k.into(), json!(s));
    }
    for (k, al) in [
        ("severity", "critical|high|medium|low|info"),
        ("confidence", "high|medium|low"),
        ("publish_decision", "inline|summary|artifact_only|duplicate_suppressed|not_published"),
    ] {
        m.insert(k.into(), json!(norm_enum(obj, k, al, &p, errs)));
    }
    let loc = obj.get("location").and_then(Value::as_object);
    if obj.get("location").is_some() && loc.is_none() {
        errs.push(format!("{p}.location must be object"));
    }
    let sl = norm_line(loc.and_then(|l| l.get("start_line")), &format!("{p}.location.start_line"), errs);
    let el = norm_line(loc.and_then(|l| l.get("end_line")), &format!("{p}.location.end_line"), errs);
    if el.is_some() && (sl.is_none() || el < sl) {
        errs.push(format!("{p}.location.end_line invalid"));
    }
    let lp = opt_str(loc.and_then(|l| l.get("path")), &format!("{p}.location.path"), errs);
    m.insert("location".into(), json!({"path": lp, "start_line": sl, "end_line": el}));
    let na = json!({"applicability": "not_applicable", "state": "not_applicable", "accepted": null});
    let sug = match obj.get("suggestion") {
        None | Some(Value::Null) => na,
        Some(Value::Object(so)) => {
            let sp = format!("{p}.suggestion");
            let app = norm_enum(so, "applicability", "committable|non_committable_guidance|not_applicable", &sp, errs);
            let mut st = norm_enum(so, "state", "emitted|withheld|not_applicable", &sp, errs);
            let acc = match so.get("accepted") {
                None | Some(Value::Null) => None,
                Some(Value::Bool(b)) => Some(*b),
                _ => {
                    errs.push(format!("{sp}.accepted invalid"));
                    None
                }
            };
            if app == "non_committable_guidance" && st == "emitted" {
                st = "withheld".into();
            }
            let bad = (app == "committable" && !matches!(st.as_str(), "emitted" | "withheld"))
                || (st == "emitted" && app != "committable")
                || (acc.is_some() && st != "emitted");
            if bad {
                errs.push(format!("{sp} invalid combination"));
            }
            json!({"applicability": app, "state": st, "accepted": acc})
        }
        _ => {
            errs.push(format!("{p}.suggestion must be object"));
            na
        }
    };
    m.insert("suggestion".into(), sug);
    m.insert(
        "duplicate_group".into(),
        json!(opt_str(obj.get("duplicate_group"), &format!("{p}.duplicate_group"), errs)),
    );
    if obj.get("provenance").is_some_and(|v| !v.is_null()) {
        m.insert("provenance".into(), json!(norm_enum(obj, "provenance", "headgate|peer|human", &p, errs)));
    }
    if let Some(cr) = obj.get("carried_from_round").filter(|v| !v.is_null()) {
        match cr.as_u64().filter(|&n| n > 0) {
            Some(n) => {
                m.insert("carried_from_round".into(), json!(n));
            }
            None => errs.push(format!("{p}.carried_from_round invalid")),
        }
    }
    Some(Value::Object(m))
}
pub fn summarize_ledger(findings: &[Value]) -> Value {
    let mut b: [BTreeMap<String, usize>; 5] = std::array::from_fn(|_| BTreeMap::new());
    let bump = |m: &mut BTreeMap<String, usize>, k: &str| {
        if !k.is_empty() {
            *m.entry(k.into()).or_default() += 1;
        }
    };
    let (mut em, mut kn, mut ac) = (0usize, 0usize, 0usize);
    for f in findings {
        for (i, k) in ["severity", "category", "publish_decision"].into_iter().enumerate() {
            bump(&mut b[i], f.s(k));
        }
        let (a, s) = (
            match f.p("/suggestion/applicability") {
                "" => "not_applicable",
                x => x,
            },
            match f.p("/suggestion/state") {
                "" => "not_applicable",
                x => x,
            },
        );
        bump(&mut b[3], a);
        bump(&mut b[4], s);
        if s == "emitted" {
            em += 1;
            if let Some(acc) = f.pointer("/suggestion/accepted").and_then(Value::as_bool) {
                (kn, ac) = (kn + 1, ac + usize::from(acc));
            }
        }
    }
    let rate = if kn == 0 { Value::Null } else { json!(ac as f64 / kn as f64) };
    json!({"total": findings.len(), "by_severity": b[0], "by_category": b[1], "by_publish_decision": b[2], "by_suggestion_applicability": b[3], "by_suggestion_state": b[4], "suggestion_acceptance": {"emitted": em, "known": kn, "accepted": ac, "rate": rate}})
}
pub fn render_summary_markdown(ledger: &Value) -> String {
    let cnt = |ptr: &str| {
        let m = ledger.pointer(ptr).and_then(Value::as_object).filter(|m| !m.is_empty());
        m.map_or_else(|| "none".into(), |o| o.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join(", "))
    };
    let (s, acc) = (&ledger["summary"], &ledger["summary"]["suggestion_acceptance"]);
    let (em, kn, ac) = (acc.u("emitted"), acc.u("known"), acc.u("accepted"));
    let rate = acc["rate"].as_f64().filter(|_| kn > 0).map_or_else(|| "n/a".into(), |r| format!("{:.1}%", r * 100.0));
    let mut out = format!("## HeadGate Findings Ledger\n\nArtifact: `headgate-findings-ledger`\nTotal findings: {}\nBy severity: {}\nBy category: {}\nBy publish decision: {}\nBy suggestion applicability: {}\nBy suggestion state: {}\nSuggestion acceptance: emitted: {em}, known: {kn}, accepted: {ac}, rate: {rate}\n", s.u("total"), cnt("/summary/by_severity"), cnt("/summary/by_category"), cnt("/summary/by_publish_decision"), cnt("/summary/by_suggestion_applicability"), cnt("/summary/by_suggestion_state"));
    if !ledger.a("warnings").is_empty() {
        out.push_str("\nWarnings:\n");
        for w in ledger.a("warnings").iter().filter_map(Value::as_str) {
            let _ = writeln!(out, "- {w}");
        }
    }
    out
}
pub fn mask_non_visible_regions(markdown: &str) -> String {
    let mut chars = markdown.as_bytes().to_vec();
    let blank = |buf: &mut [u8], s: usize, e: usize| {
        let end = e.min(buf.len());
        for b in &mut buf[s..end] {
            if *b != b'\n' {
                *b = b' ';
            }
        }
    };
    let (mut off, mut open) = (0usize, None::<(u8, usize, usize)>);
    for raw in markdown.split('\n') {
        let tr = raw.trim_start_matches(' ');
        if raw.len() - tr.len() <= 3 && (tr.starts_with("```") || tr.starts_with("~~~")) {
            let (m, n) = (tr.as_bytes()[0], tr.bytes().take_while(|&b| b == tr.as_bytes()[0]).count());
            match open {
                None => open = Some((m, n, off)),
                Some((om, on, s)) if om == m && n >= on => {
                    blank(&mut chars, s, off + raw.len());
                    open = None;
                }
                _ => {}
            }
        }
        off += raw.len() + 1;
    }
    if let Some((_, _, s)) = open {
        blank(&mut chars, s, usize::MAX);
    }
    off = 0;
    while off < chars.len() {
        let sl = String::from_utf8_lossy(&chars[off..]);
        let Some(pos) = sl.find("<!--") else { break };
        let (s, end) = (off + pos, sl[pos + 4..].find("-->").map_or(chars.len(), |e| off + pos + e + 7));
        blank(&mut chars, s, end);
        off = end;
    }
    String::from_utf8(chars).unwrap_or_else(|_| markdown.into())
}
pub fn parse_verdict_line(body: &str) -> Option<(&'static str, &'static str, usize, usize, usize)> {
    if body.is_empty() {
        return None;
    }
    let mut off = 0usize;
    for raw in mask_non_visible_regions(body).split('\n') {
        let (ml, h) = (raw.trim_end_matches('\r'), raw.bytes().take_while(|&b| b == b'#').count());
        if (2..=4).contains(&h) && ml[h..].trim_start_matches([' ', '\t']).starts_with("Verdict:") {
            let rest = body[off..off + ml.len()][h..].trim_start_matches([' ', '\t']).strip_prefix("Verdict:")?.trim();
            for pair in VERDICT_MAP.split('|') {
                let (label, event) = pair.split_once(':')?;
                if rest
                    .strip_prefix(label)
                    .is_some_and(|a| a.is_empty() || a.trim_start_matches([' ', '\t']).starts_with('|'))
                {
                    return Some((event, label, h, off, off + ml.len()));
                }
            }
        }
        off += raw.len() + 1;
    }
    None
}
fn registry_blocks_approve(registry_path: &Path, body: &str) -> Option<String> {
    let reg = fs::read_to_string(registry_path).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let Some(reg) = reg else { return Some("registry unreadable".into()) };
    if reg.s("status") != "ok" {
        return Some("registry status is incomplete".into());
    }
    let Some(entries) = reg["entries"].as_array() else { return Some("missing registry entries".into()) };
    let mut blockers = Vec::new();
    for e in entries {
        if !e.b("active")
            || e.s("currency") != "current_head"
            || !is_blocking_sev(e)
            || is_term_res(e.s("resolution_latest"))
        {
            continue;
        }
        let ids: Vec<_> = e.a("ids").iter().filter_map(Value::as_str).collect();
        if ids.is_empty() {
            return Some("missing blocker identity".into());
        }
        let name = ids.join(", ");
        let has_id = |o: &&Value| {
            o.a("ids").iter().filter_map(Value::as_str).any(|id| ids.iter().any(|a| a.eq_ignore_ascii_case(id)))
        };
        let key = if entries.iter().filter(has_id).count() > 1 {
            format!("{name} ({}:{}, r{})", e.s("path"), e["line"], e["first_seen_round"])
        } else {
            name
        };
        if blockers.contains(&key) {
            return Some("ambiguous blocker identity".into());
        }
        blockers.push(key);
    }
    if blockers.is_empty() {
        return None;
    }
    let mut resolved = HashSet::new();
    for blk in extract_fence_blocks(body, "```json-reconciliation", "```") {
        let Ok(parsed) = serde_json::from_str::<Value>(blk) else { continue };
        for e in parsed.a("entries") {
            if is_term_res(e.s("status")) {
                resolved.insert(e.s("prior_finding_ref").to_string());
            }
        }
    }
    let rem: Vec<String> = blockers.into_iter().filter(|id| !resolved.contains(id)).collect();
    (!rem.is_empty()).then(|| format!("open current-head critical/high findings ({}) are not resolved", rem.join(", ")))
}
pub fn validate_review_submission(
    payload: &Value,
    expected: &ExpectedRepo,
    risk_tier: &str,
    registry_path: Option<&Path>,
) -> Result<(), String> {
    let obj = payload.as_object().ok_or("review payload must be object")?;
    let sha_ok = obj.get("commit_id").and_then(Value::as_str) == Some(expected.head_sha.as_str());
    ensure(sha_ok, format!("review commit_id must match {}", expected.head_sha))?;
    let body = obj.get("body").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or("review body required")?;
    let val = match extract_json_findings_ledger(body) {
        LedgerJsonResult::Ok(v) => v,
        LedgerJsonResult::Missing(w) | LedgerJsonResult::Invalid(w) => return Err(w),
    };
    let validated = validate_findings_ledger(&val, expected)?;
    let event = obj.get("event").and_then(Value::as_str).unwrap_or("").to_ascii_uppercase();
    let (v_ev, v_lbl, _, _, _) = parse_verdict_line(body).ok_or("review body has no parseable \"## Verdict:\" line")?;
    if event == "APPROVE" {
        let blk: Vec<&str> = validated
            .a("findings")
            .iter()
            .filter(|f| is_blocking_sev(f))
            .map(|f| match f.s("id") {
                "" => "(unnamed)",
                id => id,
            })
            .collect();
        ensure(
            blk.is_empty(),
            format!("APPROVE rejected: blocking findings ({}); use REQUEST_CHANGES", blk.join(", ")),
        )?;
    }
    ensure(v_ev == event, format!("review event {event} contradicts body verdict \"{v_lbl}\""))?;
    if event == "APPROVE" {
        let tier = risk_tier.trim();
        let tl = if tier.is_empty() { "missing" } else { tier };
        ensure(matches!(tier, "R0" | "R1" | "R2"), format!("APPROVE rejected for risk tier \"{tl}\"; use COMMENT"))?;
        if let Some(msg) = registry_path.and_then(|p| registry_blocks_approve(p, body)) {
            return Err(format!("APPROVE rejected by finding registry: {msg}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn current_head_veto_and_ledger_invariants_hold() {
        let file = std::env::temp_dir().join(format!("hg-current-{}.json", std::process::id()));
        let entry = |line| json!({"ids": ["FAST-004"], "severity": "high", "currency": "current_head", "active": true, "path": "policy.yml", "line": line, "first_seen_round": 1});
        fs::write(&file, json!({"status": "ok", "entries": [entry(10), entry(14)]}).to_string()).unwrap();
        let rejects = |refs: &[&str]| {
            let entries: Vec<_> =
                refs.iter().map(|id| json!({"prior_finding_ref": id, "status": "RESOLVED"})).collect();
            registry_blocks_approve(&file, &format!("```json-reconciliation\n{}\n```", json!({"entries": entries})))
                .is_some()
        };
        let (a, b) = ("FAST-004 (policy.yml:10, r1)", "FAST-004 (policy.yml:14, r1)");
        assert!(rejects(&["FAST-004"]) && rejects(&[a]) && !rejects(&[a, b]));
        fs::remove_file(&file).unwrap();
        assert!(rejects(&[a, b]));
        let exp = ExpectedRepo { repository: "owner/repo".into(), pr_number: 42, head_sha: "abc123".into() };
        let b64 = render_findings_ledger_comment(
            &json!({"schema_version": 1, "repository": "owner/repo", "pr_number": 42, "head_sha": "abc123", "findings": []}),
        );
        let payload = json!({"commit_id": "abc123", "event": "APPROVE", "body": format!("## Verdict: Ship It\n\nClean.\n\n{b64}")});
        assert!(
            validate_review_submission(&payload, &exp, "R1", None).is_ok()
                && validate_review_submission(&payload, &exp, "R3", None).is_err()
        );
        assert!(
            parse_verdict_line(&format!("<!-- ## Verdict: Ship It -->\n{b64}")).is_none()
                && !sanitize_text("a```b<!--c-->d|e", 50).contains("```")
        );
    }
}
