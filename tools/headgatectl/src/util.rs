use serde_json::Value;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const BOT_LOGIN: &str = "headgate-code-reviewer[bot]";
pub trait ValExt {
    fn s(&self, k: &str) -> &str;
    fn p(&self, ptr: &str) -> &str;
    fn b(&self, k: &str) -> bool;
    fn u(&self, k: &str) -> u64;
    fn ou(&self, k: &str) -> Option<u64>;
    fn pu(&self, ptr: &str) -> u64;
    fn a(&self, k: &str) -> &[Value];
    fn pa(&self, ptr: &str) -> &[Value];
}
impl ValExt for Value {
    fn s(&self, k: &str) -> &str {
        self.get(k).and_then(Value::as_str).unwrap_or("")
    }
    fn p(&self, ptr: &str) -> &str {
        self.pointer(ptr).and_then(Value::as_str).unwrap_or("")
    }
    fn b(&self, k: &str) -> bool {
        self.get(k).and_then(Value::as_bool) == Some(true)
    }
    fn u(&self, k: &str) -> u64 {
        self.ou(k).unwrap_or(0)
    }
    fn ou(&self, k: &str) -> Option<u64> {
        self.get(k).and_then(Value::as_u64)
    }
    fn pu(&self, ptr: &str) -> u64 {
        self.pointer(ptr).and_then(Value::as_u64).unwrap_or(0)
    }
    fn a(&self, k: &str) -> &[Value] {
        self.get(k).and_then(Value::as_array).map_or(&[], Vec::as_slice)
    }
    fn pa(&self, ptr: &str) -> &[Value] {
        self.pointer(ptr).and_then(Value::as_array).map_or(&[], Vec::as_slice)
    }
}
pub fn ensure(ok: bool, msg: impl Into<String>) -> Result<(), String> {
    ok.then_some(()).ok_or_else(|| msg.into())
}
pub fn json_pretty(v: &Value) -> Result<String, String> {
    serde_json::to_string_pretty(v).map_err(|e| e.to_string())
}
pub fn env_opt(k: &str) -> Option<String> {
    env::var(k).ok().filter(|s| !s.is_empty())
}
pub fn env_s(k: &str) -> String {
    env::var(k).unwrap_or_default()
}
pub fn env_d(k: &str, d: &str) -> String {
    env_opt(k).unwrap_or_else(|| d.into())
}
pub fn req_env(k: &str) -> Result<String, String> {
    env_opt(k).ok_or_else(|| format!("{k} is required"))
}
pub fn env_json(k: &str) -> Result<Option<Value>, String> {
    env::var(k).ok().map(|r| serde_json::from_str(&r).map_err(|e| format!("JSON: {e}"))).transpose()
}
pub fn set_env_opt(k: &str, v: Option<&str>) {
    match v {
        Some(s) => env::set_var(k, s),
        None => env::remove_var(k),
    }
}
pub fn context_dir() -> PathBuf {
    PathBuf::from(env_d("HEADGATE_CONTEXT_DIR", "/tmp"))
}
pub fn resolve_output_path(x: Option<PathBuf>) -> Option<PathBuf> {
    x.or_else(|| env::var_os("GITHUB_OUTPUT").map(PathBuf::from))
}
pub fn write_str(p: impl AsRef<Path>, s: &str) -> Result<(), String> {
    fs::write(p.as_ref(), s).map_err(|e| format!("write {}: {e}", p.as_ref().display()))
}
pub fn append_str(p: impl AsRef<Path>, s: &str) -> io::Result<()> {
    OpenOptions::new().create(true).append(true).open(p)?.write_all(s.as_bytes())
}
pub fn is_blocking_sev(v: &Value) -> bool {
    matches!(v.s("severity").to_ascii_lowercase().as_str(), "critical" | "high")
}
pub fn is_sec_rule(r: &str) -> bool {
    r.starts_with("SEC-") || r.starts_with("GOSEC-")
}
pub fn is_term_res(s: &str) -> bool {
    matches!(s.to_ascii_uppercase().as_str(), "RESOLVED" | "RETRACTED" | "SUPERSEDED")
}
pub fn is_fe_file(f: &str) -> bool {
    f.ends_with(".ts") || f.ends_with(".tsx") || f.ends_with(".jsx")
}
pub fn is_human_rev(r: &Value) -> bool {
    r.p("/user/type") != "Bot"
}
pub fn bot_head(r: &Value, sha: &str) -> bool {
    r.p("/user/login") == BOT_LOGIN && r.s("commit_id") == sha
}
pub fn parse_hunk_header(raw: &str) -> (Option<u64>, Option<u64>) {
    let n = |c| raw.find(c).and_then(|i| raw[i + 1..].split([',', ' ']).next()).and_then(|s| s.parse().ok());
    (n('-'), n('+'))
}
pub fn cmd_ok(prog: &str, args: &[&str]) -> Option<String> {
    let o = Command::new(prog).args(args).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}
pub fn gh_cmd(prog: &str, args: &[&str], stdin: Option<&str>, token: Option<&str>) -> Result<Vec<u8>, String> {
    let mut cmd = Command::new(prog);
    let si = if stdin.is_some() { Stdio::piped() } else { Stdio::null() };
    cmd.args(args).stdin(si).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(t) = token {
        cmd.env("GH_TOKEN", t);
    }
    let mut ch = cmd.spawn().map_err(|e| format!("{prog}: {e}"))?;
    if let Some((s, mut p)) = stdin.zip(ch.stdin.take()) {
        let _ = p.write_all(s.as_bytes());
    }
    let out = ch.wait_with_output().map_err(|e| format!("{prog}: {e}"))?;
    ensure(out.status.success(), format!("{prog} failed: {}", String::from_utf8_lossy(&out.stderr)))?;
    Ok(out.stdout)
}
pub fn gh_api_bytes(args: &[&str], stdin: Option<&str>) -> Result<Vec<u8>, String> {
    gh_cmd("gh", &[&["api"], args].concat(), stdin, None)
}
pub fn gh_json(args: &[&str]) -> Result<Value, String> {
    serde_json::from_slice(&gh_cmd("gh", args, None, None)?).map_err(|e| format!("JSON: {e}"))
}
pub fn gh_post_status(repo: &str, sha: &str, state: &str, desc: &str) -> Result<(), String> {
    let (ep, st, ds) =
        (format!("repos/{repo}/statuses/{sha}"), format!("state={state}"), format!("description={desc}"));
    let args = [ep.as_str(), "--method", "POST", "-f", &st, "-f", "context=headgate/gate", "-f", &ds, "--silent"];
    gh_api_bytes(&args, None).map(|_| ())
}
pub fn fetch_paginated(ep: &str) -> Result<Vec<Value>, String> {
    let v: Value = serde_json::from_slice(&gh_api_bytes(&[ep, "--paginate", "--slurp"], None)?)
        .map_err(|e| format!("{ep}: {e}"))?;
    let arr = v.as_array().ok_or_else(|| format!("expected array {ep}"))?;
    Ok(arr.iter().filter_map(Value::as_array).flatten().cloned().collect())
}
pub fn fetch_graphql(q: &str, owner: &str, repo: &str, pr: &str) -> Result<Value, String> {
    let (qa, oa, ra, pa) = (format!("query={q}"), format!("owner={owner}"), format!("repo={repo}"), format!("pr={pr}"));
    gh_json(&["api", "graphql", "-f", &qa, "-f", &oa, "-f", &ra, "-F", &pa])
}
pub fn extract_fence_blocks<'a>(body: &'a str, marker: &str, close: &str) -> Vec<&'a str> {
    let (mut out, mut rest) = (Vec::new(), body);
    while let Some((_, after)) = rest.split_once(marker) {
        let (blk, next) = after.split_once(close).unwrap_or((after, ""));
        out.push(blk.trim());
        rest = next;
    }
    out
}
