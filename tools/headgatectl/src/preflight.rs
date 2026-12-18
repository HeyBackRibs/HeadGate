use crate::util::json_pretty;
use serde_json::{json, Value};
use std::borrow::Cow;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

const PARAMETER_LIMIT: usize = 5;
const LUT: [u8; 256] = {
    let mut t = [0u8; 256];
    (t[b'"' as usize], t[b'\'' as usize], t[b'`' as usize]) = (1, 1, 1);
    (t[b'.' as usize], t[b'(' as usize], t[b'=' as usize], t[b'_' as usize]) = (2, 4, 8, 16);
    (t[b'[' as usize], t[b'-' as usize], t[b'{' as usize], t[b'}' as usize]) = (32, 64, 128, 128);
    t
};
#[derive(Debug, Eq, PartialEq)]
pub struct RuleFinding {
    pub rule_id: &'static str,
    pub title: &'static str,
    pub severity: &'static str,
    pub confidence: &'static str,
    pub path: String,
    pub line: usize,
    pub message: String,
    pub remediation: &'static str,
}
#[derive(Debug)]
pub struct PreflightReport {
    pub status: &'static str,
    pub duration_ms: u128,
    pub findings: Vec<RuleFinding>,
    pub covered_paths: Vec<String>,
    pub message: Option<String>,
}
impl PreflightReport {
    pub fn empty(status: &'static str, message: Option<String>) -> Self {
        Self { status, duration_ms: 0, findings: Vec::new(), covered_paths: Vec::new(), message }
    }
    pub fn to_json(&self) -> Result<String, String> {
        let fnd: Vec<Value> = self.findings.iter().map(|f| json!({"rule_id": f.rule_id, "title": f.title, "severity": f.severity, "confidence": f.confidence, "path": f.path, "line": f.line, "message": f.message, "remediation": f.remediation})).collect();
        let mut an =
            json!({"id": "headgate-custom-go-security", "status": self.status, "duration_ms": self.duration_ms as u64});
        if let Some(ref msg) = self.message {
            an["message"] = json!(msg);
        }
        json_pretty(
            &json!({"status": self.status, "duration_ms": self.duration_ms as u64, "findings": fnd, "covered_paths": self.covered_paths, "analyzers": [an]}),
        )
    }
}
const RULES: &[&str] = &[
    "GO-CTX-001|medium|medium|Exported handler or service method lacks context|Exported handler/service function does not accept context.Context.|Accept context.Context as the first parameter where repository patterns require cancellation and deadlines.",
    "GO-FUNC-001|medium|medium|Function parameter count exceeds threshold||Group related parameters into an input struct.",
    "GO-RETRY-001|high|medium|Recursive retry/control flow|Function appears to call itself, which is risky for retry control flow.|Use bounded loops with explicit retry limits and context cancellation.",
    "GO-RACE-001|high|medium|Unsynchronized global mutation|Mutable package-level state appears to be changed from executable code.|Avoid globals or protect shared state with synchronization.",
    "SEC-SECRET-001|critical|medium|Hardcoded secret-like value|Code contains a hardcoded credential or secret-like value.|Load secrets from the approved secret manager or environment wiring and avoid logging them.",
    "SEC-SQL-001|critical|high|Dynamic SQL construction|SQL is constructed dynamically from string interpolation or concatenation.|Use parameterized queries and allowlist dynamic identifiers such as ORDER BY columns.",
    "GOSEC-HTTP-001|high|high|Plaintext internal or payment HTTP endpoint|Sensitive service path uses plaintext HTTP.|Use HTTPS or an internal transport with authenticated encryption.",
    "SEC-REDIRECT-001|critical|medium|Redirect target controlled by request input|Redirect target appears to come directly from request input.|Allowlist redirect destinations or resolve them to internal routes.",
    "SEC-XSS-001|critical|medium|Request input reflected into response|Request input appears to be reflected into an HTTP response.|Escape output or render through a safe template context.",
    "GO-ERR-001|high|high|Ignored error result|An error result is ignored in executable code.|Check the error and return or log with a concrete reason.",
    "GO-RESOURCE-001|high|medium|HTTP response body may not be closed|HTTP response is created without a nearby Body.Close call.|Close response bodies with `defer resp.Body.Close()` after nil/error checks.",
    "GO-RESOURCE-002|high|medium|Opened file may not be closed|File handle is opened without a nearby Close call.|Close opened files with `defer file.Close()` after checking the open error.",
    "GOSEC-FILE-001|high|medium|Permissive sensitive file mode|Sensitive file is opened with group/world permissions.|Use the narrowest owner-only permission such as 0600 for sensitive logs or data.",
    "GO-PANIC-001|high|medium|Panic in production path|Production code appears to panic instead of returning an error.|Return an error with context so callers can handle the failure.",
    "GO-GOROUTINE-001|critical|medium|Unbounded goroutine loop|A goroutine appears to run an unbounded loop.|Use context cancellation, bounded retries, and clear exit conditions.",
    "GO-HTTP-001|high|high|HTTP client without timeout|HTTP client has no timeout and can hang indefinitely.|Set a non-zero Timeout or use a client factory that enforces deadlines.",
    "GO-HTTP-002|high|high|HTTP request without context|HTTP request is created without caller context.|Use `http.NewRequestWithContext` so cancellation and deadlines propagate.",
    "GO-DEPRECATED-001|medium|high|Deprecated ioutil usage|Code uses deprecated ioutil APIs.|Use the corresponding `io` or `os` package replacement.",
    "GO-TYPED-001|medium|high|Untyped map in sensitive path|Sensitive payment/audit/cache code uses an untyped string map.|Use a typed struct so required fields and redaction behavior are explicit.",
    "GOSEC-CORS-001|critical|high|Wildcard CORS origin with credentials|CORS allows any origin while credentials are enabled.|Return an allowlisted origin when credentials are enabled.",
    "GO-GLOBAL-001|high|medium|Mutable package-level state|Package-level mutable state can race across requests or retain sensitive data.|Inject dependencies through constructors and guard shared mutable state with synchronization.",
];
fn push_rule(out: &mut Vec<RuleFinding>, idx: usize, path: &str, line: usize, custom: Option<String>) {
    let mut ps = RULES[idx].splitn(6, '|');
    let mut n = || ps.next().unwrap();
    let (rule_id, severity, confidence, title, msg, remediation) = (n(), n(), n(), n(), n(), n());
    out.push(RuleFinding {
        rule_id,
        title,
        severity,
        confidence,
        path: path.into(),
        line,
        message: custom.unwrap_or_else(|| msg.into()),
        remediation,
    });
}
#[inline]
pub fn contains_icase(hay: &[u8], needle_lo: &[u8]) -> bool {
    let n = needle_lo.len();
    if n == 0 {
        return true;
    }
    if hay.len() < n {
        return false;
    }
    let (f0, fu, tail) = (needle_lo[0], needle_lo[0].to_ascii_uppercase(), &needle_lo[1..]);
    hay[..=hay.len() - n]
        .iter()
        .enumerate()
        .any(|(i, &b)| (b == f0 || b == fu) && hay[i + 1..i + n].eq_ignore_ascii_case(tail))
}
#[inline]
fn any_pipe_icase(hay: &[u8], pipe_lo: &[u8]) -> bool {
    pipe_lo.split(|&b| b == b'|').any(|n| contains_icase(hay, n))
}
#[inline]
fn ends_icase(hay: &[u8], sfx: &[u8]) -> bool {
    hay.len() >= sfx.len() && hay[hay.len() - sfx.len()..].eq_ignore_ascii_case(sfx)
}
#[inline]
fn is_id_byte(b: u8) -> bool {
    b == b'_' || b.is_ascii_alphanumeric()
}
#[inline]
pub fn is_analyzable_path_str(p: &str) -> bool {
    let b = p.as_bytes();
    let bad_s = [b"_test.go".as_slice(), b"_mock.go", b"_mocks.go", b"_generated.go", b".generated.go"];
    let base = b.rsplit(|&c| c == b'/' || c == b'\\').next();
    ends_icase(b, b".go")
        && !any_pipe_icase(b, b"/tests/|/testdata/|/mocks/|/mock/|/internal/generated/")
        && !(b.len() >= 19 && b[..19].eq_ignore_ascii_case(b"internal/generated/"))
        && !bad_s.iter().any(|s| ends_icase(b, s))
        && !base.is_some_and(|f| f.len() >= 5 && f[..5].eq_ignore_ascii_case(b"mock_"))
}
pub fn is_analyzable_source(path: &Path, contents: &str) -> bool {
    is_analyzable_path_str(&path.to_string_lossy()) && !has_generated(contents)
}
pub fn analyze_file(path: &Path, contents: &str) -> Vec<RuleFinding> {
    let p = path.to_string_lossy();
    if is_analyzable_path_str(&p) {
        analyze_checked_str(&p, contents).1
    } else {
        Vec::new()
    }
}
fn has_generated(text: &str) -> bool {
    text.lines()
        .take(5)
        .any(|l| contains_icase(l.as_bytes(), b"code generated") && contains_icase(l.as_bytes(), b"do not edit"))
}

pub fn analyze_checked_str(pt: &str, text: &str) -> (bool, Vec<RuleFinding>) {
    if has_generated(text) {
        return (false, Vec::new());
    }
    let sens =
        any_pipe_icase(pt.as_bytes(), b"payment|billing|payout|transfer|transaction|auth|security|audit|cache|secret");
    let req_ctx = any_pipe_icase(
        pt.as_bytes(),
        b"internal/handlers|internal/commands|internal/queries|internal/grpc|internal/api|server",
    );
    let (mut fnd, mut pkg, mut in_var, mut globals) = (Vec::new(), true, false, Vec::<(&str, usize, bool)>::new());
    type Afn<'a> = (Cow<'a, str>, Option<Cow<'a, str>>, usize, bool);
    let (mut cors_line, mut cors_cred, mut afn, mut fdepth, mut fentered, mut fstart) =
        (None, false, None::<Afn<'_>>, 0i32, false, 0usize);
    let base = text.as_ptr() as usize;
    for (i, line) in text.lines().enumerate() {
        let (off, lb, ln) =
            ((line.as_ptr() as usize).saturating_sub(base), line.strip_suffix('\r').unwrap_or(line), i + 1);
        let tr = lb.trim_start();
        if tr.is_empty() || tr.starts_with("//") {
            continue;
        }
        let mut flags = 0u8;
        for &b in lb.as_bytes() {
            flags |= LUT[b as usize];
        }
        if flags == 0 && !pkg {
            continue;
        }
        macro_rules! hit {
            ($c:expr, $r:expr) => {
                if $c {
                    push_rule(&mut fnd, $r, pt, ln, None);
                }
            };
        }
        let (opens, closes) = if (flags & 128) != 0 {
            lb.bytes().fold((0i32, 0i32), |(o, c), b| (o + i32::from(b == b'{'), c + i32::from(b == b'}')))
        } else {
            (0, 0)
        };
        let (mut is_marshal, mut is_func) = (false, false);
        if tr.starts_with("func ") {
            (pkg, is_func) = (false, true);
            let (fast, closed) =
                (opens == 1 && closes == 0 && lb.trim_end().ends_with('{'), opens > 0 && opens <= closes);
            let sig: Cow<'_, str> = if opens == 0 { collect_signature(text, off).into() } else { tr.into() };
            if (opens == 0 || sig.bytes().filter(|&b| b == b',').count() >= PARAMETER_LIMIT)
                && count_params(&sig) > PARAMETER_LIMIT
            {
                push_rule(
                    &mut fnd,
                    1,
                    pt,
                    ln,
                    Some(format!(
                        "Function has more than {PARAMETER_LIMIT} parameters, which makes call sites error-prone."
                    )),
                );
            }
            let (nm, rv) = (fn_name(&sig), fn_recv(&sig));
            let exp_no_ctx = !sig.contains("context.Context")
                && nm.is_some_and(|n| n.as_bytes()[0].is_ascii_uppercase() && !n.starts_with("New"));
            hit!(req_ctx && exp_no_ctx, 0);
            is_marshal = nm == Some("MarshalGQL") && (closed || ((flags & 24) == 24 && lb.contains("io.WriteString")));
            if !closed {
                let entry = nm.map(|n| match &sig {
                    Cow::Borrowed(s) => (Cow::Borrowed(fn_name(s).unwrap()), fn_recv(s).map(Cow::Borrowed), ln, false),
                    Cow::Owned(_) => (Cow::Owned(n.into()), rv.map(|r| Cow::Owned(r.into())), ln, false),
                });
                (afn, fdepth, fentered, fstart) = (entry, if fast { 1 } else { opens - closes }, fast || opens > 0, i);
            }
            if fast {
                hit!(
                    sens && (flags & 32) != 0
                        && (lb.contains("map[string]interface{}") || lb.contains("map[string]any")),
                    18
                );
                continue;
            }
        }
        if pkg {
            if in_var {
                if tr.starts_with(')') {
                    in_var = false;
                } else if let Some(g) = mut_global(tr, ln) {
                    globals.push(g);
                }
            } else if let Some(d) = tr.strip_prefix("var ").map(str::trim_start) {
                if d.starts_with('(') {
                    in_var = true;
                } else if let Some(g) = mut_global(d, ln) {
                    globals.push(g);
                }
            }
        } else {
            for g in &mut globals {
                if is_global_write(tr, g.0) {
                    g.2 = true;
                    push_rule(&mut fnd, 3, pt, ln, None);
                }
            }
        }
        if (flags & 1) != 0 {
            let lbb = lb.as_bytes();
            let has_eq_set = (flags & 8) != 0
                || ((flags & 4) != 0 && contains_icase(lbb, b"set") && any_pipe_icase(lbb, b"set(|setenv("));
            hit!(
                has_eq_set
                    && any_pipe_icase(lbb, b"password|secret|api_key|apikey|token|private_key")
                    && quoted_min_len(lbb, 8)
                    && !secret_neg(lbb),
                4
            );
            let dyn_sql = ((flags & 6) == 6 && lb.contains("fmt.Sprintf"))
                || lb.contains(" + ")
                || ((flags & 128) != 0 && lb.contains("${"));
            hit!(dyn_sql && any_pipe_icase(lbb, b"select |insert |update |delete |order by"), 5);
            hit!(sens && lb.contains("http://"), 6);
        }
        if (flags & 64) != 0 && lb.contains("Access-Control-Allow-") {
            if cors_line.is_none() && lb.contains("Access-Control-Allow-Origin") && lb.contains('*') {
                cors_line = Some(ln);
            }
            if !cors_cred && lb.contains("Access-Control-Allow-Credentials") && contains_icase(lb.as_bytes(), b"true") {
                cors_cred = true;
            }
        }
        if (flags & 4) != 0 {
            let (mut m, lbb, mut matched_rec) = (0u8, lb.as_bytes(), false);
            let rec_hit =
                (!is_func && i > fstart && i - fstart < 80).then_some(()).and_then(|_| afn.as_mut().filter(|a| !a.3));
            for (k, &b) in lbb.iter().enumerate() {
                if b != b'(' {
                    continue;
                }
                let mut s = k;
                while s > 0 && is_id_byte(lbb[s - 1]) {
                    s -= 1;
                }
                let (before, tok) = (&lb[..s], &lb[s..k]);
                if !matched_rec {
                    if let Some((nm, rv, sl, _)) = rec_hit.as_deref() {
                        if tok == nm.as_ref() && k <= lb.find("//").unwrap_or(lb.len()) {
                            let ok = match rv.as_deref() {
                                Some("" | "_") => false,
                                Some(r) => before.strip_suffix('.').is_some_and(|p| {
                                    p.ends_with(r) && !p[..p.len() - r.len()].bytes().last().is_some_and(is_id_byte)
                                }),
                                None => !before.bytes().last().is_some_and(|c| is_id_byte(c) || c == b'.'),
                            };
                            if ok {
                                matched_rec = true;
                                push_rule(&mut fnd, 2, pt, *sl, None);
                            }
                        }
                    }
                }
                if tok.ends_with("panic") {
                    m |= 16;
                }
                if tok.ends_with("Write") {
                    m |= 2;
                }
                if s >= 3 && lb[..k].trim_end().ends_with("go func") {
                    m |= 32;
                }
                if (flags & 2) != 0 && before.ends_with('.') {
                    match tok {
                        "Redirect" if before.ends_with("http.") => m |= 1,
                        "Fprintf" if before.ends_with("fmt.") => m |= 2,
                        "Do" => m |= 4,
                        "Get" if before.ends_with("http.") => m |= 4,
                        "OpenFile" if before.ends_with("os.") => m |= 8,
                        "NewRequest" if before.ends_with("http.") => m |= 64,
                        _ => {}
                    }
                }
            }
            if matched_rec {
                if let Some(af) = rec_hit {
                    af.3 = true;
                }
            }
            if m != 0 {
                if (m & 3) != 0 {
                    let q = lb.contains("URL.Query()") || lb.contains("Query().Get(");
                    hit!((m & 1) != 0 && (q || lb.contains("FormValue(")), 7);
                    hit!((m & 2) != 0 && q, 8);
                }
                hit!((m & 4) != 0 && !lookahead_has(text, off, 12, "Body.Close"), 10);
                hit!((m & 8) != 0 && !lookahead_has(text, off, 12, ".Close()"), 11);
                hit!(
                    (m & 8) != 0
                        && sens
                        && ["0666", "0777", "0o666", "0o777", "fs.ModePerm"].iter().any(|p| lb.contains(p)),
                    12
                );
                hit!((m & 16) != 0, 13);
                hit!((m & 32) != 0 && lookahead_has(text, off, 12, "for {"), 14);
                hit!((m & 64) != 0, 16);
            }
        }
        if (flags & 2) != 0 {
            hit!(opens > 0 && lb.contains("http.Client{") && !block_has(text, off, "Timeout:"), 15);
            hit!(lb.contains("ioutil."), 17);
        }
        let ign = (flags & 24) == 24
            && ["_, _ :=", ", _ :=", ", _ =", "_ = json.", "_ = ioutil.", "_ = io."].iter().any(|p| lb.contains(p));
        hit!(
            ign && !(lb.contains("io.WriteString")
                && (is_marshal || afn.as_ref().is_some_and(|a| a.0 == "MarshalGQL"))),
            9
        );
        hit!(sens && (flags & 32) != 0 && (lb.contains("map[string]interface{}") || lb.contains("map[string]any")), 18);
        if !is_func && afn.is_some() {
            fentered |= opens > 0;
            fdepth += opens - closes;
            if fentered && fdepth <= 0 {
                afn = None;
            }
        }
    }
    if let (Some(ln), true) = (cors_line, cors_cred) {
        push_rule(&mut fnd, 19, pt, ln, None);
    }
    for (_, line, flagged) in globals {
        if flagged {
            push_rule(&mut fnd, 20, pt, line, None);
        }
    }
    (true, fnd)
}
fn lookahead_has(text: &str, off: usize, count: usize, needle: &str) -> bool {
    text[off..].lines().take(count).any(|l| l.contains(needle))
}
fn block_has(text: &str, off: usize, needle: &str) -> bool {
    let mut d = 0i32;
    for l in text[off..].lines().take(12) {
        if l.contains(needle) {
            return true;
        }
        d += l.bytes().fold(0i32, |a, b| a + i32::from(b == b'{') - i32::from(b == b'}'));
        if d <= 0 && l.contains('}') {
            break;
        }
    }
    false
}
fn mut_global(decl: &str, line: usize) -> Option<(&str, usize, bool)> {
    let code = decl.split("//").next().unwrap_or("").trim();
    let (c, kw) = (code.as_bytes(), b"password|secret|api_key|apikey|token|private_key");
    let skip = code.is_empty() || any_pipe_icase(c, b"promauto.new|prometheus.new");
    if skip || (!any_pipe_icase(c, b"map[|*sql.db|counter") && !any_pipe_icase(c, kw)) {
        return None;
    }
    let name = code.split(|ch: char| ch.is_ascii_whitespace() || ch == '=').next()?.trim();
    let nb = name.as_bytes();
    let bad =
        nb.is_empty() || !(nb[0] == b'_' || nb[0].is_ascii_alphabetic()) || !nb[1..].iter().copied().all(is_id_byte);
    if bad {
        return None;
    }
    let flag = any_pipe_icase(c, b"*sql.db")
        || any_pipe_icase(nb, b"cache|counter")
        || any_pipe_icase(c, kw)
        || any_pipe_icase(nb, kw);
    Some((name, line, flag))
}
fn is_global_write(line: &str, g: &str) -> bool {
    let code = line.split("//").next().unwrap_or("").trim();
    if code.is_empty() {
        return false;
    }
    let inc = ["++", "--"].iter().any(|s| {
        code.match_indices(s).any(|(k, _)| {
            code[..k].strip_suffix(g).is_some_and(|p| !p.bytes().last().is_some_and(|b| is_id_byte(b) || b == b'.'))
        })
    });
    if inc || ["delete(", "clear("].iter().any(|f| code.strip_prefix(f).is_some_and(|a| a.trim_start().starts_with(g)))
    {
        return true;
    }
    let cb = code.as_bytes();
    let is_eq = |&i: &usize| {
        cb[i] == b'='
            && !i.checked_sub(1).is_some_and(|j| b":=!<>".contains(&cb[j]))
            && !matches!(cb.get(i + 1), Some(b'=' | b'>'))
    };
    let Some(eq) = (0..cb.len()).find(is_eq) else { return false };
    code[..eq].trim_end_matches(|c| "+-*/%&|^".contains(c)).split(',').any(|p| {
        let p = p.trim().trim_start_matches('*').trim();
        p == g || p.strip_prefix(g).is_some_and(|r| r.trim_start().starts_with('['))
    })
}
fn collect_signature(text: &str, off: usize) -> String {
    let mut s = String::new();
    for l in text[off..].lines() {
        if !s.is_empty() {
            s.push(' ');
        }
        s.push_str(l.trim());
        if l.contains('{') {
            break;
        }
    }
    s
}
fn fn_recv(sig: &str) -> Option<&str> {
    sig.strip_prefix("func ")?.strip_prefix('(').and_then(|a| a[..a.find(')')?].split_whitespace().next())
}
fn fn_name(sig: &str) -> Option<&str> {
    let a = sig.strip_prefix("func ")?;
    let n = if a.starts_with('(') { a[a.find(')')? + 1..].trim_start() } else { a }.split('(').next()?.trim();
    (!n.is_empty()).then_some(n)
}
fn count_params(sig: &str) -> usize {
    let Some(a) = sig.strip_prefix("func ") else { return 0 };
    let r = if a.starts_with('(') { &a[a.find(')').unwrap_or(0)..] } else { a };
    let Some((i, j)) = r.find('(').and_then(|i| r[i + 1..].find(')').map(|j| (i, j))) else { return 0 };
    let inn = r[i + 1..i + 1 + j].trim();
    if inn.is_empty() {
        0
    } else {
        inn.split(',').count()
    }
}
fn secret_neg(lb: &[u8]) -> bool {
    let lit = any_pipe_icase(lb, b".set(\"x-api-key\"|.set(\"authorization\"|.set(\"proxy-authorization\"");
    let non_q = lb
        .iter()
        .position(|&b| b == b',')
        .is_some_and(|c| !matches!(lb[c + 1..].iter().find(|b| !b.is_ascii_whitespace()), Some(b'"' | b'`' | b'\'')));
    any_pipe_icase(lb, b"token_budget|token budget|\"max_tokens\"|sec_pattern|secret pattern|secret-like|secret manager|github_token|gh_token|token may lack|${{ secrets.") || (lit && non_q)
}
fn quoted_min_len(lb: &[u8], min_len: usize) -> bool {
    b"\"`'".iter().any(|&q| {
        let mut p = lb.split(|&b| b == q);
        while p.next().is_some() {
            if p.next().is_some_and(|v| v.len() >= min_len) {
                return true;
            }
        }
        false
    })
}
pub fn run_preflight(
    mut paths: Vec<PathBuf>,
    paths_file: Option<PathBuf>,
    budget_ms: u64,
) -> Result<PreflightReport, String> {
    let started = Instant::now();
    if let Some(pf) = &paths_file {
        let txt = fs::read_to_string(pf).map_err(|e| format!("read {}: {e}", pf.display()))?;
        paths.extend(txt.lines().map(str::trim).filter(|l| !l.is_empty()).map(PathBuf::from));
    }
    paths.sort_unstable();
    paths.dedup();
    let timed_out_flag = AtomicBool::new(false);
    let threads = if paths.len() >= 8 {
        std::thread::available_parallelism().map(|n| n.get().min(paths.len())).unwrap_or(1)
    } else {
        1
    };
    let scan_chunk = |chunk: &[PathBuf]| {
        let (mut cov, mut fnd, mut bad, mut buf) =
            (Vec::with_capacity(chunk.len()), Vec::new(), Vec::new(), Vec::with_capacity(65_536));
        for (n, p) in chunk.iter().enumerate() {
            if (n & 31) == 0 && budget_ms > 0 && started.elapsed().as_millis() > u128::from(budget_ms) {
                timed_out_flag.store(true, Ordering::Relaxed);
                break;
            }
            let ps = p.to_string_lossy();
            if !is_analyzable_path_str(&ps) {
                continue;
            }
            let Ok(mut f) = fs::File::open(p) else { continue };
            buf.clear();
            if let Err(e) = f.read_to_end(&mut buf) {
                if !matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::IsADirectory) {
                    bad.push(format!("{}: {e}", p.display()));
                }
                continue;
            }
            let (is_cov, hits) = match std::str::from_utf8(&buf) {
                Ok(s) => analyze_checked_str(&ps, s),
                Err(_) => analyze_checked_str(&ps, &String::from_utf8_lossy(&buf)),
            };
            if is_cov {
                cov.push(ps.into_owned());
            }
            fnd.extend(hits);
        }
        (cov, fnd, bad)
    };
    let (covered_paths, findings, unreadable) = if threads <= 1 {
        scan_chunk(&paths)
    } else {
        let (mut c, mut f, mut b) = (Vec::new(), Vec::new(), Vec::new());
        let res = std::thread::scope(|s| {
            let hs: Vec<_> = paths.chunks(paths.len().div_ceil(threads)).map(|ch| s.spawn(|| scan_chunk(ch))).collect();
            hs.into_iter().map(|h| h.join().unwrap_or_default()).collect::<Vec<_>>()
        });
        for (cc, cf, cb) in res {
            c.extend(cc);
            f.extend(cf);
            b.extend(cb);
        }
        if f.len() > 1 {
            f.sort_by(|a, b| (&a.path, a.line, a.rule_id).cmp(&(&b.path, b.line, b.rule_id)));
        }
        (c, f, b)
    };
    let is_timeout = timed_out_flag.load(Ordering::Relaxed);
    let status = if is_timeout {
        "timeout"
    } else if !findings.is_empty() {
        "completed_with_findings"
    } else {
        "passed"
    };
    let msg_u = (!unreadable.is_empty())
        .then(|| format!("skipped {} unreadable path(s): {}", unreadable.len(), unreadable.join("; ")));
    let message = if is_timeout { Some(format!("preflight exceeded {budget_ms} ms budget")) } else { msg_u };
    Ok(PreflightReport { status, duration_ms: started.elapsed().as_millis(), findings, covered_paths, message })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn emits_all_21_rules_negative_controls_and_parallel_scan() {
        let code = "package payment\nvar cacheData = map[string]string{}\nvar globalApiKey = \"\"\nvar safeMetric = promauto.NewCounter(prometheus.CounterOpts{Name: \"x\"})\nfunc CreatePayment(a, b, c, d, e, f string) error {\n\tsecret := \"super-secret-value\"\n\ttokenBudget := \"token_budget=12345678\"\n\treq.Header.Set(\"Authorization\", headerValue)\n\tq := fmt.Sprintf(\"SELECT * FROM bills WHERE id = '%s'\", a)\n\turl := \"http://payments.internal/v1\"\n\tw.Header().Set(\"Access-Control-Allow-Origin\", \"*\")\n\tw.Header().Set(\"Access-Control-Allow-Credentials\", \"true\")\n\thttp.Redirect(w, r, r.URL.Query().Get(\"next\"), 302)\n\tfmt.Fprintf(w, \"%s\", r.URL.Query().Get(\"q\"))\n\tcacheData[a] = b\n\tval, _ := doThing()\n\t_ = val\n\tresp, _ := http.Get(url)\n\t_ = resp\n\tf1, _ := os.OpenFile(\"key.pem\", os.O_CREATE, 0666)\n\t_ = f1\n\tclient := &http.Client{}\n\t_, _ = client, http.NewRequest(\"GET\", url, nil)\n\tioutil.ReadAll(r.Body)\n\tvar m map[string]any\n\t_ = m\n\tgo func() {\n\t\tfor {\n\t\t\tbreak\n\t\t}\n\t}()\n\tif a != \"\" { return CreatePayment(a, b, c, d, e, f) }\n\tpanic(\"boom\")\n}\nfunc (s *Srv) MarshalGQL(w io.Writer) { _, _ = io.WriteString(w, \"null\") }\n";
        let hit: Vec<&str> =
            analyze_file(&PathBuf::from("internal/api/payment/handler.go"), code).iter().map(|f| f.rule_id).collect();
        for exp in "SEC-SECRET-001|SEC-SQL-001|GOSEC-HTTP-001|GOSEC-CORS-001|SEC-REDIRECT-001|SEC-XSS-001|GO-RACE-001|GO-GLOBAL-001|GO-ERR-001|GO-RESOURCE-001|GO-RESOURCE-002|GOSEC-FILE-001|GO-PANIC-001|GO-RETRY-001|GO-GOROUTINE-001|GO-HTTP-001|GO-HTTP-002|GO-DEPRECATED-001|GO-CTX-001|GO-FUNC-001|GO-TYPED-001".split('|') {
            assert!(hit.contains(&exp), "missing {exp} in {hit:?}");
        }
        assert!(
            hit.iter().filter(|&&r| r == "SEC-SECRET-001").count() == 1
                && hit.iter().filter(|&&r| r == "GO-GLOBAL-001").count() == 2
        );
        let gen_code = "// Code generated by sqlc. DO NOT EDIT.\npackage a\nfunc F(){panic(1)}";
        assert!(
            analyze_file(&PathBuf::from("internal/generated/foo.go"), code).is_empty()
                && analyze_file(&PathBuf::from("pkg/a.go"), gen_code).is_empty()
        );
        let dir = std::env::temp_dir().join(format!("hg-pf-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ps: Vec<_> = (0..10)
            .map(|k| {
                let p = dir.join(format!("f{k}.go"));
                fs::write(&p, "package p\nfunc F() { panic(1) }\n").unwrap();
                p
            })
            .collect();
        let rep = run_preflight(ps, None, 5000).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert_eq!((rep.covered_paths.len(), rep.findings.len()), (10, 10));
    }
}
