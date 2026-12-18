use crate::util::{extract_fence_blocks, is_blocking_sev, jptr, jstr};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

const LEDGER_MARKER: &str = "<!-- headgate-findings-ledger";
const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn encode_base64(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for c in input.chunks(3) {
        let n = ((c[0] as u32) << 16) | ((*c.get(1).unwrap_or(&0) as u32) << 8) | (*c.get(2).unwrap_or(&0) as u32);
        out.push(B64[((n >> 18) & 63) as usize] as char);
        out.push(B64[((n >> 12) & 63) as usize] as char);
        out.push(if c.len() > 1 { B64[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if c.len() > 2 { B64[(n & 63) as usize] as char } else { '=' });
    }
    out
}

pub(crate) fn decode_base64(value: &str) -> Option<Vec<u8>> {
    let (mut out, mut buf, mut bits) = (Vec::with_capacity(value.len() * 3 / 4), 0u32, 0u8);
    for b in value.bytes() {
        if b == b'=' {
            break;
        }
        if b.is_ascii_whitespace() {
            continue;
        }
        buf = (buf << 6) | (B64.iter().position(|&c| c == b)? as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LedgerExtract {
    Absent,
    Unreadable(&'static str),
    Findings(Vec<Value>),
}

pub(crate) fn extract_ledger_findings(body: &str) -> LedgerExtract {
    if !body.contains(LEDGER_MARKER) {
        return LedgerExtract::Absent;
    }
    match extract_json_findings_ledger(body) {
        LedgerJsonResult::Missing(_) => LedgerExtract::Absent,
        LedgerJsonResult::Invalid(_) => LedgerExtract::Unreadable("unreadable ledger"),
        LedgerJsonResult::Ok(parsed) => match parsed.get("findings").and_then(Value::as_array) {
            Some(f) => LedgerExtract::Findings(f.clone()),
            None => LedgerExtract::Unreadable("ledger has no findings array"),
        },
    }
}

pub(crate) fn sanitize_text(value: &str, max_chars: usize) -> String {
    let (mut cleaned, mut trunc) = (String::with_capacity(value.len().min(max_chars * 4)), false);
    for (i, ch) in value.chars().enumerate() {
        if i == max_chars {
            trunc = true;
            break;
        }
        if !matches!(ch, '\u{0}'..='\u{8}' | '\u{b}' | '\u{c}' | '\u{e}'..='\u{1f}' | '\u{7f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            cleaned.push(ch);
        }
    }
    let mut out = cleaned.replace("```", "ʼʼʼ").replace("~~~", "∼∼∼").replace("<!--", "<ʼ!--").replace("-->", "--ʼ>");
    if trunc {
        out.push('…');
    }
    out
}

pub(crate) fn sanitize_table_cell(value: &str, max_chars: usize) -> String {
    sanitize_text(value, max_chars).replace('|', "\\|").replace('\n', " ")
}
pub fn render_findings_ledger_comment(ledger: &Value) -> String {
    format!(
        "{LEDGER_MARKER}:base64:{} -->",
        encode_base64(serde_json::to_string(ledger).unwrap_or_else(|_| "{}".into()).as_bytes())
    )
}

pub fn reframe_raw_ledger_to_base64(body: &str) -> String {
    let (mut blocks, mut off) = (Vec::new(), 0);
    while let Some(pos) = body[off..].find(LEDGER_MARKER) {
        let start = off + pos;
        let after = &body[start + LEDGER_MARKER.len()..];
        let Some(end_rel) = after.find("-->") else { return body.into() };
        let stop = start + LEDGER_MARKER.len() + end_rel + 3;
        blocks.push((start, stop, after[..end_rel].trim()));
        off = stop;
    }
    if blocks.len() != 1 || blocks[0].2.starts_with(":base64:") {
        return body.into();
    }
    let Ok(parsed) = serde_json::from_str::<Value>(blocks[0].2) else { return body.into() };
    format!("{}{}{}", &body[..blocks[0].0], render_findings_ledger_comment(&parsed), &body[blocks[0].1..])
}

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

pub fn extract_json_findings_ledger(body: &str) -> LedgerJsonResult {
    let (mut payloads, mut off) = (Vec::<(&'static str, String)>::new(), 0);
    while let Some(pos) = body[off..].find(LEDGER_MARKER) {
        let s = off + pos + LEDGER_MARKER.len();
        let Some(e) = body[s..].find("-->") else {
            off = s;
            continue;
        };
        let inner = body[s..s + e].trim();
        if let Some(b64) = inner.strip_prefix(":base64:").map(str::trim) {
            if !b64.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')) {
                return LedgerJsonResult::Invalid("invalid base64 findings ledger".into());
            }
            let Some(dec) = decode_base64(b64).and_then(|v| String::from_utf8(v).ok()) else {
                return LedgerJsonResult::Invalid("undecodable base64 findings ledger".into());
            };
            payloads.push(("headgate-findings-ledger base64 comment", dec));
        } else {
            payloads.push(("headgate-findings-ledger comment", inner.into()));
        }
        off = s + e + 3;
    }
    for blk in extract_fence_blocks(body, "```json-findings-ledger", "```") {
        payloads.push(("json-findings-ledger block", blk.into()));
    }
    if payloads.is_empty() {
        return LedgerJsonResult::Missing("HeadGate review has no findings ledger block".into());
    }
    if payloads.len() > 1 {
        return LedgerJsonResult::Invalid("latest HeadGate review has multiple findings ledger blocks".into());
    }
    serde_json::from_str::<Value>(payloads[0].1.trim())
        .map(LedgerJsonResult::Ok)
        .map_err(|e| format!("malformed {}: {e}", payloads[0].0))
        .unwrap_or_else(LedgerJsonResult::Invalid)
}

pub fn coerce_legacy_findings_ledger(payload: Value, expected: &ExpectedRepo) -> Value {
    let Some(mut obj) = payload.as_object().cloned() else { return payload };
    let legacy = obj.get("headgate_version").is_some_and(|v| !v.is_null())
        || (obj.get("pr").is_some_and(|v| !v.is_null()) && obj.get("pr_number").is_none())
        || (obj.get("commit_id").is_some_and(Value::is_string) && obj.get("head_sha").is_none())
        || obj.get("verdict").is_some_and(Value::is_string);
    if matches!(obj.get("schema_version"), None | Some(Value::Null))
        || obj.get("schema_version").and_then(Value::as_str).is_some_and(|s| matches!(s.trim(), "1" | "1.0" | "1.1"))
        || obj.get("schema").and_then(Value::as_str).is_some_and(|s| s.trim() == "1.1")
    {
        obj.insert("schema_version".into(), json!(1));
    }
    if legacy || obj.get("repository").is_none_or(Value::is_null) {
        obj.insert("repository".into(), json!(expected.repository));
    }
    if legacy || obj.get("pr_number").is_none_or(Value::is_null) {
        obj.insert(
            "pr_number".into(),
            json!(if legacy {
                expected.pr_number
            } else {
                obj.get("pr").and_then(Value::as_u64).unwrap_or(expected.pr_number)
            }),
        );
    }
    if legacy || obj.get("head_sha").is_none_or(Value::is_null) {
        let sha: String = if legacy {
            expected.head_sha.clone()
        } else {
            obj.get("commit_id").and_then(Value::as_str).unwrap_or(&expected.head_sha).into()
        };
        obj.insert("head_sha".into(), json!(sha));
    }
    let top_conf = obj.get("confidence").and_then(Value::as_str).map(|s| s.trim().to_ascii_lowercase());
    if let Some(arr) = obj.get("findings").and_then(Value::as_array) {
        obj.insert(
            "findings".into(),
            Value::Array(arr.iter().map(|f| coerce_finding(f, top_conf.as_deref())).collect()),
        );
    }
    Value::Object(obj)
}

fn coerce_finding(val: &Value, top_conf: Option<&str>) -> Value {
    let Some(mut f) = val.as_object().cloned() else { return val.clone() };
    if let Some(s) =
        f.get("severity").and_then(Value::as_str).and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
            "suggestion" | "nit" | "note" => Some("info"),
            "warning" => Some("medium"),
            "error" => Some("high"),
            _ => None,
        })
    {
        f.insert("severity".into(), json!(s));
    }
    if non_empty(&f, &["confidence"]).is_none() {
        f.insert("confidence".into(), json!(top_conf.filter(|s| !s.is_empty()).unwrap_or("medium")));
    }
    if non_empty(&f, &["source_detector"]).is_none() {
        f.insert("source_detector".into(), json!("legacy-headgate-review"));
    }
    if !f.get("location").is_some_and(Value::is_object) {
        let line = f.get("line").or_else(|| f.get("start_line")).and_then(Value::as_u64).filter(|&n| n > 0);
        f.insert(
            "location".into(),
            json!({ "path": non_empty(&f, &["file", "path"]), "start_line": line, "end_line": line }),
        );
    }
    let (detail, title) = (non_empty(&f, &["detail", "message", "description"]), non_empty(&f, &["title"]));
    if non_empty(&f, &["evidence"]).is_none() {
        f.insert(
            "evidence".into(),
            json!(detail.as_deref().or(title.as_deref()).unwrap_or("Legacy ledger entry; omitted evidence text.")),
        );
    }
    if non_empty(&f, &["suggested_fix"]).is_none() {
        let fix =
            non_empty(&f, &["remediation", "fix"]).unwrap_or_else(|| match (title.as_deref(), detail.as_deref()) {
                (Some(t), Some(d)) => format!("{t}: {d}"),
                (Some(t), None) => t.into(),
                (None, Some(d)) => d.into(),
                _ => "Address the legacy finding.".into(),
            });
        f.insert("suggested_fix".into(), json!(fix));
    }
    if non_empty(&f, &["publish_decision"]).is_none() {
        f.insert("publish_decision".into(), json!("artifact_only"));
    }
    Value::Object(f)
}
fn non_empty(obj: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string))
}

pub fn validate_findings_ledger(payload: &Value, expected: &ExpectedRepo) -> Result<Value, String> {
    let obj = payload.as_object().ok_or_else(|| "findings ledger must be an object".to_string())?;
    let mut errs = Vec::new();
    if obj.get("schema_version").and_then(Value::as_u64) != Some(1) {
        errs.push("schema_version must be 1".into());
    }
    if obj.get("repository").and_then(Value::as_str) != Some(expected.repository.as_str()) {
        errs.push(format!("repository mismatch: expected {}", expected.repository));
    }
    if obj.get("pr_number").and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
        != Some(expected.pr_number)
    {
        errs.push(format!("pr_number mismatch: expected {}", expected.pr_number));
    }
    if obj.get("head_sha").and_then(Value::as_str) != Some(expected.head_sha.as_str()) {
        errs.push("head_sha does not match current HEAD".into());
    }
    let (mut norm, mut seen) = (Vec::new(), HashSet::new());
    match obj.get("findings").and_then(Value::as_array) {
        None => errs.push("findings must be an array".into()),
        Some(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                if let Some(f) = validate_finding(item, idx, &mut errs) {
                    let id = jstr(&f, "id").to_string();
                    if !id.is_empty() && !seen.insert(id.clone()) {
                        errs.push(format!("duplicate finding id {id}"));
                    }
                    norm.push(f);
                }
            }
        }
    }
    if !errs.is_empty() {
        return Err(errs.join("; "));
    }
    let mut out = obj.clone();
    out.insert("findings".into(), Value::Array(norm));
    Ok(Value::Object(out))
}

fn req_str(obj: &Map<String, Value>, k: &str, p: &str, errs: &mut Vec<String>) -> String {
    match obj.get(k).and_then(Value::as_str).map(str::trim) {
        Some(s) if !s.is_empty() => s.into(),
        _ => {
            errs.push(format!("{p}.{k} required"));
            String::new()
        }
    }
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

fn validate_finding(val: &Value, idx: usize, errs: &mut Vec<String>) -> Option<Value> {
    let p = format!("findings[{idx}]");
    let Some(obj) = val.as_object() else {
        errs.push(format!("{p} must be object"));
        return None;
    };
    let loc = obj.get("location").and_then(Value::as_object);
    if obj.get("location").is_some() && loc.is_none() {
        errs.push(format!("{p}.location must be object"));
    }
    let loc_path = match loc.and_then(|l| l.get("path")) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        _ => {
            errs.push(format!("{p}.location.path invalid"));
            None
        }
    };
    let (sl, el) = (
        norm_line(loc.and_then(|l| l.get("start_line")), &format!("{p}.location.start_line"), errs),
        norm_line(loc.and_then(|l| l.get("end_line")), &format!("{p}.location.end_line"), errs),
    );
    if el.is_some() && (sl.is_none() || el < sl) {
        errs.push(format!("{p}.location.end_line invalid"));
    }
    let sug = match obj.get("suggestion") {
        None | Some(Value::Null) => {
            json!({ "applicability": "not_applicable", "state": "not_applicable", "accepted": null })
        }
        Some(Value::Object(so)) => {
            let app = norm_enum(
                so,
                "applicability",
                "committable|non_committable_guidance|not_applicable",
                &format!("{p}.suggestion"),
                errs,
            );
            let mut st = norm_enum(so, "state", "emitted|withheld|not_applicable", &format!("{p}.suggestion"), errs);
            let acc = match so.get("accepted") {
                None | Some(Value::Null) => None,
                Some(Value::Bool(b)) => Some(*b),
                _ => {
                    errs.push(format!("{p}.suggestion.accepted invalid"));
                    None
                }
            };
            if app == "non_committable_guidance" && st == "emitted" {
                st = "withheld".into();
            }
            if (app == "committable" && !matches!(st.as_str(), "emitted" | "withheld"))
                || (st == "emitted" && app != "committable")
                || (acc.is_some() && st != "emitted")
            {
                errs.push(format!("{p}.suggestion invalid combination"));
            }
            json!({ "applicability": app, "state": st, "accepted": acc })
        }
        _ => {
            errs.push(format!("{p}.suggestion must be object"));
            json!({ "applicability": "not_applicable", "state": "not_applicable", "accepted": null })
        }
    };
    let dup = match obj.get("duplicate_group") {
        None | Some(Value::Null) => Value::Null,
        Some(Value::String(s)) if !s.trim().is_empty() => json!(s.trim()),
        _ => {
            errs.push(format!("{p}.duplicate_group invalid"));
            Value::Null
        }
    };
    let mut out = json!({
        "id": req_str(obj, "id", &p, errs), "category": req_str(obj, "category", &p, errs).to_ascii_lowercase(),
        "severity": norm_enum(obj, "severity", "critical|high|medium|low|info", &p, errs), "confidence": norm_enum(obj, "confidence", "high|medium|low", &p, errs),
        "source_detector": req_str(obj, "source_detector", &p, errs), "location": { "path": loc_path, "start_line": sl, "end_line": el },
        "evidence": req_str(obj, "evidence", &p, errs), "suggested_fix": req_str(obj, "suggested_fix", &p, errs), "suggestion": sug, "duplicate_group": dup,
        "publish_decision": norm_enum(obj, "publish_decision", "inline|summary|artifact_only|duplicate_suppressed|not_published", &p, errs),
    });
    if let Some(m) = out.as_object_mut() {
        if obj.get("provenance").is_some_and(|v| !v.is_null()) {
            m.insert("provenance".into(), json!(norm_enum(obj, "provenance", "headgate|peer|human", &p, errs)));
        }
        if let Some(cr) = obj.get("carried_from_round").filter(|v| !v.is_null()) {
            if let Some(n) = cr.as_u64().filter(|&n| n > 0) {
                m.insert("carried_from_round".into(), json!(n));
            } else {
                errs.push(format!("{p}.carried_from_round invalid"));
            }
        }
    }
    Some(out)
}

pub fn summarize_ledger(findings: &[Value]) -> Value {
    let (mut sev, mut cat, mut pubd, mut app, mut st) =
        (BTreeMap::new(), BTreeMap::new(), BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    let bump = |m: &mut BTreeMap<String, usize>, k: &str| {
        if !k.is_empty() {
            *m.entry(k.into()).or_default() += 1;
        }
    };
    let (mut emitted, mut known, mut accepted) = (0usize, 0usize, 0usize);
    for f in findings {
        bump(&mut sev, jstr(f, "severity"));
        bump(&mut cat, jstr(f, "category"));
        bump(&mut pubd, jstr(f, "publish_decision"));
        let a = match jptr(f, "/suggestion/applicability") {
            "" => "not_applicable",
            x => x,
        };
        let s = match jptr(f, "/suggestion/state") {
            "" => "not_applicable",
            x => x,
        };
        bump(&mut app, a);
        bump(&mut st, s);
        if s == "emitted" {
            emitted += 1;
            if let Some(acc) = f.pointer("/suggestion/accepted").and_then(Value::as_bool) {
                known += 1;
                if acc {
                    accepted += 1;
                }
            }
        }
    }
    json!({
        "total": findings.len(), "by_severity": sev, "by_category": cat, "by_publish_decision": pubd,
        "by_suggestion_applicability": app, "by_suggestion_state": st,
        "suggestion_acceptance": { "emitted": emitted, "known": known, "accepted": accepted, "rate": if known == 0 { Value::Null } else { json!(accepted as f64 / known as f64) } },
    })
}

pub fn render_summary_markdown(ledger: &Value) -> String {
    let counts = |ptr: &str| -> String {
        let Some(m) = ledger.pointer(ptr).and_then(Value::as_object).filter(|m| !m.is_empty()) else {
            return "none".into();
        };
        let mut ks: Vec<_> = m.keys().collect();
        ks.sort();
        ks.into_iter().map(|k| format!("{k}: {}", m[k])).collect::<Vec<_>>().join(", ")
    };
    let (s, acc) = (&ledger["summary"], &ledger["summary"]["suggestion_acceptance"]);
    let (em, kn, ac) = (
        acc["emitted"].as_u64().unwrap_or(0),
        acc["known"].as_u64().unwrap_or(0),
        acc["accepted"].as_u64().unwrap_or(0),
    );
    let acc_str = acc["rate"].as_f64().filter(|_| kn > 0).map_or_else(
        || format!("emitted: {em}, known: 0, accepted: 0, rate: n/a"),
        |r| format!("emitted: {em}, known: {kn}, accepted: {ac}, rate: {:.1}%", r * 100.0),
    );
    let mut lines = vec![
        "## HeadGate Findings Ledger".into(),
        String::new(),
        "Artifact: `headgate-findings-ledger`".into(),
        format!("Total findings: {}", s["total"].as_u64().unwrap_or(0)),
        format!("By severity: {}", counts("/summary/by_severity")),
        format!("By category: {}", counts("/summary/by_category")),
        format!("By publish decision: {}", counts("/summary/by_publish_decision")),
        format!("By suggestion applicability: {}", counts("/summary/by_suggestion_applicability")),
        format!("By suggestion state: {}", counts("/summary/by_suggestion_state")),
        format!("Suggestion acceptance: {acc_str}"),
        String::new(),
    ];
    if let Some(ws) = ledger["warnings"].as_array().filter(|w| !w.is_empty()) {
        lines.push("Warnings:".into());
        lines.extend(ws.iter().filter_map(Value::as_str).map(|t| format!("- {t}")));
        lines.push(String::new());
    }
    lines.join("\n")
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ParsedVerdict {
    pub event: &'static str,
    pub label: &'static str,
    pub suffix: String,
    pub heading: String,
    pub line_start: usize,
    pub line_end: usize,
}
const VERDICT_LABELS: &[(&str, &str)] = &[
    ("Human Review Required", "COMMENT"),
    ("Changes Requested", "REQUEST_CHANGES"),
    ("Request Changes", "REQUEST_CHANGES"),
    ("REQUEST_CHANGES", "REQUEST_CHANGES"),
    ("Do Not Merge", "REQUEST_CHANGES"),
    ("Needs Work", "REQUEST_CHANGES"),
    ("Looks Good", "COMMENT"),
    ("Ship It", "APPROVE"),
    ("APPROVE", "APPROVE"),
    ("COMMENT", "COMMENT"),
];
pub fn canonical_label(event: &str) -> Result<&'static str, String> {
    match event.to_ascii_uppercase().as_str() {
        "APPROVE" => Ok("Ship It"),
        "REQUEST_CHANGES" => Ok("Needs Work"),
        "COMMENT" => Ok("Human Review Required"),
        _ => Err(format!("unknown review event: {event}")),
    }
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
        let l = chars.len();
        blank(&mut chars, s, l);
    }
    off = 0;
    while off < chars.len() {
        let sl = String::from_utf8_lossy(&chars[off..]);
        let Some(pos) = sl.find("<!--") else { break };
        let s = off + pos;
        if let Some(end) = sl[pos + 4..].find("-->") {
            let stop = s + 4 + end + 3;
            blank(&mut chars, s, stop);
            off = stop;
        } else {
            let l = chars.len();
            blank(&mut chars, s, l);
            break;
        }
    }
    String::from_utf8(chars).unwrap_or_else(|_| markdown.into())
}

pub fn parse_verdict_line(body: &str) -> Option<ParsedVerdict> {
    if body.is_empty() {
        return None;
    }
    let mut off = 0usize;
    for raw in mask_non_visible_regions(body).split('\n') {
        let ml = &raw[..raw.len() - usize::from(raw.ends_with('\r'))];
        let h = ml.bytes().take_while(|&b| b == b'#').count();
        if (2..=4).contains(&h) && ml[h..].trim_start_matches([' ', '\t']).starts_with("Verdict:") {
            let rest = body[off..off + ml.len()][h..].trim_start_matches([' ', '\t']).strip_prefix("Verdict:")?.trim();
            for &(label, event) in VERDICT_LABELS {
                if let Some(after) = rest
                    .strip_prefix(label)
                    .filter(|a| a.is_empty() || a.trim_start_matches([' ', '\t']).starts_with('|'))
                {
                    return Some(ParsedVerdict {
                        event,
                        label,
                        suffix: after.trim().into(),
                        heading: "#".repeat(h),
                        line_start: off,
                        line_end: off + ml.len(),
                    });
                }
            }
        }
        off += raw.len() + 1;
    }
    None
}

pub fn canonicalize_verdict_line(body: &str, event: &str) -> Result<String, String> {
    let label = canonical_label(event)?;
    if let Some(p) = parse_verdict_line(body) {
        if p.label == label {
            return Ok(body.into());
        }
        let sfx = if p.suffix.is_empty() { String::new() } else { format!(" {}", p.suffix) };
        return Ok(format!("{}{} Verdict: {label}{sfx}{}", &body[..p.line_start], p.heading, &body[p.line_end..]));
    }
    let (vline, masked) = (format!("## Verdict: {label}"), mask_non_visible_regions(body));
    if let Some(idx) = masked.find("## Prior Findings Reconciliation") {
        return Ok(if let Some(next) = masked[idx + 1..].find("\n## ") {
            let pos = idx + 1 + next;
            format!("{}\n\n{vline}{}", &body[..pos], &body[pos..])
        } else {
            format!("{}\n\n{vline}\n", body.trim_end())
        });
    }
    Ok(format!("{vline}\n\n{body}"))
}

fn registry_blocks_approve(registry_path: &Path, body: &str) -> Option<String> {
    let Ok(reg) = fs::read_to_string(registry_path).and_then(|s| serde_json::from_str::<Value>(&s).map_err(Into::into))
    else {
        return Some("registry unreadable".into());
    };
    if jstr(&reg, "status") != "ok" {
        return Some("registry status is incomplete".into());
    }
    let Some(entries) = reg["entries"].as_array() else { return Some("missing registry entries".into()) };
    let mut blockers = Vec::new();
    for e in entries {
        if e["active"] != true
            || jstr(e, "currency") != "current_head"
            || !is_blocking_sev(e)
            || matches!(
                jstr(e, "resolution_latest").to_ascii_uppercase().as_str(),
                "RESOLVED" | "RETRACTED" | "SUPERSEDED"
            )
        {
            continue;
        }
        let ids: Vec<_> = e["ids"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        if ids.is_empty() {
            return Some("missing blocker identity".into());
        }
        let name = ids.join(", ");
        let shared = entries
            .iter()
            .filter(|other| {
                other["ids"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .any(|id| ids.iter().any(|a| a.eq_ignore_ascii_case(id)))
            })
            .count()
            > 1;
        let key = if shared {
            format!("{name} ({}:{}, r{})", jstr(e, "path"), e["line"], e["first_seen_round"])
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
        for e in parsed.get("entries").and_then(Value::as_array).into_iter().flatten() {
            if matches!(jstr(e, "status").to_ascii_uppercase().as_str(), "RESOLVED" | "RETRACTED" | "SUPERSEDED") {
                let ref_s = jstr(e, "prior_finding_ref");
                resolved.insert(ref_s.to_string());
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
    let obj = payload.as_object().ok_or_else(|| "review payload must be a JSON object".to_string())?;
    if obj.get("commit_id").and_then(Value::as_str) != Some(expected.head_sha.as_str()) {
        return Err(format!("review commit_id must match HEAD_SHA {}", expected.head_sha));
    }
    let body = obj
        .get("body")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "review body is required".to_string())?;
    let val = match extract_json_findings_ledger(body) {
        LedgerJsonResult::Ok(v) => v,
        LedgerJsonResult::Missing(w) | LedgerJsonResult::Invalid(w) => return Err(w),
    };
    let validated = validate_findings_ledger(&val, expected)?;
    let event = obj.get("event").and_then(Value::as_str).unwrap_or("").to_ascii_uppercase();
    if event == "APPROVE" {
        let blocking: Vec<&str> = validated["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|f| is_blocking_sev(f))
            .map(|f| match jstr(f, "id") {
                "" => "(unnamed)",
                id => id,
            })
            .collect();
        if !blocking.is_empty() {
            return Err(format!("APPROVE rejected: blocking findings ({}); use REQUEST_CHANGES", blocking.join(", ")));
        }
    }
    let verdict = parse_verdict_line(body).ok_or_else(|| {
        "review body has no parseable \"## Verdict:\" line (required by review-protocol.md)".to_string()
    })?;
    if verdict.event != event {
        return Err(format!("review event {event} contradicts body verdict \"{}\"", verdict.label));
    }
    if event == "APPROVE" {
        let tier = risk_tier.trim();
        if !matches!(tier, "R0" | "R1" | "R2") {
            return Err(format!("APPROVE rejected for risk tier \"{}\": only R0/R1/R2 may be approved; use COMMENT (Human Review Required)", if tier.is_empty() { "missing" } else { tier }));
        }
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
    fn current_head_veto_needs_exact_resolution_of_each_reused_id() {
        let file = std::env::temp_dir().join(format!("hg-current-{}.json", std::process::id()));
        let entry = |line| {
            json!({
                "ids": ["FAST-004"], "severity": "high", "currency": "current_head", "active": true,
                "path": "policy.yml", "line": line, "first_seen_round": 1,
            })
        };
        let snapshot = json!({"status": "ok", "entries": [entry(10), entry(14)]});
        fs::write(&file, snapshot.to_string()).unwrap();
        let rejects = |refs: &[&str]| {
            let entries =
                refs.iter().map(|id| json!({"prior_finding_ref":id, "status":"RESOLVED"})).collect::<Vec<_>>();
            let body = format!("```json-reconciliation\n{}\n```", json!({"entries":entries}));
            registry_blocks_approve(&file, &body).is_some()
        };
        let a = "FAST-004 (policy.yml:10, r1)";
        let b = "FAST-004 (policy.yml:14, r1)";
        assert!(rejects(&["FAST-004"]));
        assert!(rejects(&[a]));
        assert!(!rejects(&[a, b]));
        fs::remove_file(&file).unwrap();
        assert!(rejects(&[a, b]));
    }

    #[test]
    fn ledger_extract_sanitize_verdict_and_guard_invariants() {
        let exp = ExpectedRepo { repository: "owner/repo".into(), pr_number: 42, head_sha: "abc123".into() };
        let b64 = render_findings_ledger_comment(
            &json!({ "schema_version": 1, "repository": "owner/repo", "pr_number": 42, "head_sha": "abc123", "findings": [] }),
        );
        let body = format!("## Verdict: Ship It\n\nClean.\n\n{b64}");
        let payload = json!({ "commit_id": "abc123", "event": "APPROVE", "body": body });
        assert!(
            validate_review_submission(&payload, &exp, "R1", None).is_ok()
                && validate_review_submission(&payload, &exp, "R3", None).is_err()
        );
        assert!(parse_verdict_line(&format!("<!-- ## Verdict: Ship It -->\n{b64}")).is_none());
        assert!(canonicalize_verdict_line(&body, "REQUEST_CHANGES").unwrap().starts_with("## Verdict: Needs Work"));
        let cleaned = sanitize_text("a```b<!--c-->d|e", 50);
        assert!(!cleaned.contains("```") && !cleaned.contains("<!--"));
    }
}
