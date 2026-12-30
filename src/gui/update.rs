//! Online version check backed by the GitHub commits/compare API.

use std::env;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::header::{self, HeaderValue};
use axum::http::Uri;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const REPO_API: &str = "https://api.github.com/repos/Ado1phu5/FastPortScan";
const REPO_WEB: &str = "https://github.com/Ado1phu5/FastPortScan";
const REPO_ATOM: &str = "https://github.com/Ado1phu5/FastPortScan/commits/main.atom";
const LOCAL_FALLBACK_PROXY: &str = "http://host.docker.internal:7890";
const CACHE_TTL: Duration = Duration::from_secs(600);
const FORCE_MIN_INTERVAL: Duration = Duration::from_secs(30);
const HTTP_TIMEOUT: Duration = Duration::from_secs(12);

const CURRENT_SHA: &str = env!("FPS_GIT_SHA");
const BUILD_TIME_RAW: &str = env!("FPS_BUILD_TIME");
const CURRENT_VERSION: &str = env!("FPS_VERSION");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentCommit {
    pub sha: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub current_sha: String,
    pub build_time_unix: u64,
    pub latest_sha: Option<String>,
    pub latest_short_sha: Option<String>,
    pub latest_message: Option<String>,
    pub latest_committed_at: Option<String>,
    pub update_available: bool,
    pub ahead_by: u64,
    pub recent_commits: Vec<RecentCommit>,
    pub compare_url: String,
    pub checked_at_unix: u64,
    pub cached: bool,
    pub error: Option<String>,
}

struct UpdateState {
    cache: Mutex<Option<(Instant, UpdateCheckResult)>>,
    last_force: Mutex<Option<Instant>>,
    refresh_lock: tokio::sync::Mutex<()>,
}

impl UpdateState {
    fn new() -> Self {
        Self {
            cache: Mutex::new(None),
            last_force: Mutex::new(None),
            refresh_lock: tokio::sync::Mutex::new(()),
        }
    }

    async fn check(&self, force: bool) -> UpdateCheckResult {
        if let Some(hit) = self.cache_hit(force) {
            return hit;
        }

        // Serialize upstream refreshes without holding a std Mutex across await.
        let _refresh_guard = self.refresh_lock.lock().await;
        if let Some(hit) = self.cache_hit(force) {
            return hit;
        }
        if force {
            *lock(&self.last_force) = Some(Instant::now());
        }

        match fetch_update().await {
            Ok(mut fresh) => {
                fresh.cached = false;
                fresh.error = None;
                *lock(&self.cache) = Some((Instant::now(), fresh.clone()));
                fresh
            }
            Err(reason) => self.failure_result(&reason),
        }
    }

    fn cache_hit(&self, force: bool) -> Option<UpdateCheckResult> {
        let guard = lock(&self.cache);
        let (stored_at, cached) = guard.as_ref()?;
        let elapsed = stored_at.elapsed();
        if !force && elapsed < CACHE_TTL {
            let mut hit = cached.clone();
            hit.cached = true;
            return Some(hit);
        }
        if force {
            if let Some(last_force) = *lock(&self.last_force) {
                if last_force.elapsed() < FORCE_MIN_INTERVAL {
                    let mut hit = cached.clone();
                    hit.cached = true;
                    return Some(hit);
                }
            }
        }
        None
    }

    fn failure_result(&self, reason: &str) -> UpdateCheckResult {
        if let Some((_, cached)) = lock(&self.cache).as_ref() {
            let mut fallback = cached.clone();
            fallback.cached = true;
            fallback.error = Some(format!("刷新失败已展示缓存：{reason}"));
            return fallback;
        }
        let mut shell = empty_result();
        shell.error = Some(format!("检查更新失败：{reason}"));
        shell
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Returns the update-check router with its internal state already attached.
pub fn router() -> Router {
    Router::new()
        .route("/api/update/check", get(check_handler))
        .with_state(Arc::new(UpdateState::new()))
}

async fn check_handler(State(state): State<Arc<UpdateState>>, uri: Uri) -> Response {
    let force = force_requested(&uri);
    let result = state.check(force).await;
    (
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(result),
    )
        .into_response()
}

fn force_requested(uri: &Uri) -> bool {
    uri.query().is_some_and(|query| {
        query.split('&').any(|pair| {
            pair.split_once('=')
                .is_some_and(|(key, value)| key == "force" && value == "1")
        })
    })
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn build_time_unix() -> u64 {
    BUILD_TIME_RAW.parse::<u64>().unwrap_or(0)
}

fn empty_result() -> UpdateCheckResult {
    UpdateCheckResult {
        current_version: CURRENT_VERSION.to_owned(),
        current_sha: CURRENT_SHA.to_owned(),
        build_time_unix: build_time_unix(),
        latest_sha: None,
        latest_short_sha: None,
        latest_message: None,
        latest_committed_at: None,
        update_available: false,
        ahead_by: 0,
        recent_commits: Vec::new(),
        compare_url: format!("{REPO_WEB}/compare/{CURRENT_SHA}...main"),
        checked_at_unix: now_unix(),
        cached: false,
        error: None,
    }
}

#[derive(Debug)]
struct UpdateDraft {
    latest_sha: Option<String>,
    latest_message: Option<String>,
    latest_committed_at: Option<String>,
    update_available: bool,
    ahead_by: u64,
    recent_commits: Vec<RecentCommit>,
    compare_url: String,
}

impl UpdateDraft {
    fn finish(self) -> UpdateCheckResult {
        let mut result = empty_result();
        let latest_short_sha = self
            .latest_sha
            .as_deref()
            .map(|sha| sha.chars().take(7).collect());
        result.latest_sha = self.latest_sha;
        result.latest_short_sha = latest_short_sha;
        result.latest_message = self.latest_message;
        result.latest_committed_at = self.latest_committed_at;
        result.update_available = self.update_available;
        result.ahead_by = self.ahead_by;
        result.recent_commits = self.recent_commits;
        result.compare_url = self.compare_url;
        result
    }

    fn fill_latest_from(&mut self, other: &Self) {
        if other.latest_sha.is_some() {
            self.latest_sha = other.latest_sha.clone();
        }
        if other.latest_message.is_some() {
            self.latest_message = other.latest_message.clone();
        }
        if other.latest_committed_at.is_some() {
            self.latest_committed_at = other.latest_committed_at.clone();
        }
    }
}

fn is_valid_sha(sha: &str) -> bool {
    let sha = sha.trim();
    (7..=40).contains(&sha.len())
        && sha.bytes().all(|b| b.is_ascii_hexdigit())
        && !sha.eq_ignore_ascii_case("unknown")
        && !sha.eq_ignore_ascii_case("local")
}

fn short_sha(sha: &str) -> String {
    sha.chars().take(7).collect()
}

fn message_summary(message: &str) -> String {
    message
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .chars()
        .take(120)
        .collect()
}

/// Extracts (full sha, first-line summary, commit date) from a GitHub commit object.
fn commit_parts(value: &Value) -> Option<(String, String, Option<String>)> {
    let sha = value.get("sha")?.as_str()?.trim();
    if sha.is_empty() {
        return None;
    }
    let commit = value.get("commit");
    let message = commit
        .and_then(|c| c.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let date = commit
        .and_then(|c| c.get("committer"))
        .and_then(|c| c.get("date"))
        .and_then(Value::as_str)
        .or_else(|| {
            commit
                .and_then(|c| c.get("author"))
                .and_then(|a| a.get("date"))
                .and_then(Value::as_str)
        })
        .map(str::to_owned);
    Some((sha.to_owned(), message_summary(message), date))
}

/// Pure parser for GitHub's `compare/{base}...main` payload (base = local sha).
fn draft_from_compare(current_sha: &str, body: &Value) -> Result<UpdateDraft, String> {
    let status = body
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let ahead_by = body.get("ahead_by").and_then(Value::as_u64).unwrap_or(0);
    let (update_available, ahead_by) = match status {
        "identical" => (false, 0),
        "ahead" => (true, ahead_by),
        "behind" => (false, 0),
        "diverged" => (ahead_by > 0, ahead_by),
        other => return Err(format!("GitHub 返回未知比较状态：{other}")),
    };

    let commits = body
        .get("commits")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let recent_commits = commits
        .iter()
        .skip(commits.len().saturating_sub(10))
        .filter_map(commit_parts)
        .map(|(sha, message, _)| RecentCommit {
            sha: short_sha(&sha),
            message,
        })
        .collect();
    let latest = commits.iter().rev().find_map(commit_parts);

    let (latest_sha, latest_message, latest_committed_at) = match latest {
        Some((sha, message, date)) => (Some(sha), Some(message), date),
        None => (None, None, None),
    };
    let compare_url = body
        .get("html_url")
        .and_then(Value::as_str)
        .filter(|url| !url.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{REPO_WEB}/compare/{current_sha}...main"));

    Ok(UpdateDraft {
        latest_sha,
        latest_message,
        latest_committed_at,
        update_available,
        ahead_by,
        recent_commits,
        compare_url,
    })
}

/// Pure parser for a single GitHub commit payload (used when local sha is unknown).
fn draft_from_commit(body: &Value) -> Result<UpdateDraft, String> {
    let (sha, message, date) =
        commit_parts(body).ok_or_else(|| "GitHub 提交响应缺少 sha".to_owned())?;
    Ok(UpdateDraft {
        latest_sha: Some(sha),
        latest_message: Some(message),
        latest_committed_at: date,
        update_available: false,
        ahead_by: 0,
        recent_commits: Vec::new(),
        compare_url: format!("{REPO_WEB}/commits/main"),
    })
}

fn first_non_empty<I>(values: I) -> Option<String>
where
    I: IntoIterator<Item = Option<String>>,
{
    values
        .into_iter()
        .flatten()
        .map(|s| s.trim().to_owned())
        .find(|s| !s.is_empty())
}

fn proxy_url_from_env() -> Option<String> {
    first_non_empty([
        env::var("FPS_UPDATE_PROXY").ok(),
        env::var("HTTPS_PROXY").ok(),
        env::var("https_proxy").ok(),
        env::var("HTTP_PROXY").ok(),
        env::var("http_proxy").ok(),
    ])
}

fn github_token() -> Option<String> {
    env::var("FPS_GITHUB_TOKEN")
        .ok()
        .filter(|token| !token.trim().is_empty())
}

async fn get_github_text(
    client: &reqwest::Client,
    url: &str,
    token: Option<&str>,
) -> Result<String, String> {
    let mut request = client.get(url);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.map_err(|error| {
        if error.is_timeout() {
            "请求 GitHub 超时".to_owned()
        } else {
            "GitHub 网络连接失败".to_owned()
        }
    })?;
    let status = response.status();
    if status.as_u16() == 403 || status.as_u16() == 429 {
        return Err(format!(
            "GitHub API 限流或拒绝访问（HTTP {}）",
            status.as_u16()
        ));
    }
    if !status.is_success() {
        return Err(format!("GitHub 返回 HTTP {}", status.as_u16()));
    }
    response
        .text()
        .await
        .map_err(|_| "读取 GitHub 响应失败".to_owned())
}

async fn get_github_json(
    client: &reqwest::Client,
    url: &str,
    token: Option<&str>,
) -> Result<Value, String> {
    let body = get_github_text(client, url, token).await?;
    serde_json::from_str::<Value>(&body).map_err(|_| "GitHub 响应 JSON 解析失败".to_owned())
}

fn collapse_ws(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Pure parser for GitHub's public Atom commits feed (`commits/main.atom`),
/// newest commit first. Used as a rate-limit-free fallback to api.github.com.
fn draft_from_atom(current_sha: &str, xml: &str) -> Result<UpdateDraft, String> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|_| "GitHub Atom 订阅源 XML 解析失败".to_owned())?;

    let mut entries: Vec<(String, String, Option<String>)> = Vec::new();
    for node in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "entry")
    {
        let mut sha = None;
        let mut title = None;
        let mut updated = None;
        for child in node.children().filter(|c| c.is_element()) {
            let name = child.tag_name().name();
            let text = child.text().unwrap_or("").trim();
            if name == "id" {
                if let Some((_, tail)) = text.rsplit_once('/') {
                    if tail.len() >= 7 && tail.bytes().all(|b| b.is_ascii_hexdigit()) {
                        sha = Some(tail.to_owned());
                    }
                }
            } else if name == "title" && !text.is_empty() {
                title = Some(message_summary(&collapse_ws(text)));
            } else if name == "updated" && !text.is_empty() {
                updated = Some(text.to_owned());
            }
        }
        if let Some(sha) = sha {
            let message = title.unwrap_or_else(|| "（无提交说明）".to_owned());
            entries.push((sha, message, updated));
        }
    }

    if entries.is_empty() {
        return Err("GitHub Atom 订阅源为空".to_owned());
    }

    let (latest_sha, latest_message, latest_committed_at) = {
        let (sha, msg, date) = &entries[0];
        (Some(sha.clone()), Some(msg.clone()), date.clone())
    };
    let compare_url = format!("{REPO_WEB}/compare/{current_sha}...main");

    if !is_valid_sha(current_sha) {
        let recent_commits = entries
            .iter()
            .take(10)
            .map(|(sha, msg, _)| RecentCommit {
                sha: short_sha(sha),
                message: msg.clone(),
            })
            .collect();
        return Ok(UpdateDraft {
            latest_sha,
            latest_message,
            latest_committed_at,
            update_available: false,
            ahead_by: 0,
            recent_commits,
            compare_url,
        });
    }

    let cur = current_sha.to_ascii_lowercase();
    let found_pos = entries.iter().position(|(sha, _, _)| {
        let full = sha.to_ascii_lowercase();
        full.starts_with(&cur) || cur.starts_with(&full[..7])
    });

    match found_pos {
        Some(0) => Ok(UpdateDraft {
            latest_sha,
            latest_message,
            latest_committed_at,
            update_available: false,
            ahead_by: 0,
            recent_commits: Vec::new(),
            compare_url,
        }),
        Some(pos) => {
            let recent_commits = entries
                .iter()
                .take(pos.min(10))
                .map(|(sha, msg, _)| RecentCommit {
                    sha: short_sha(sha),
                    message: msg.clone(),
                })
                .collect();
            Ok(UpdateDraft {
                latest_sha,
                latest_message,
                latest_committed_at,
                update_available: true,
                ahead_by: pos as u64,
                recent_commits,
                compare_url,
            })
        }
        None => {
            // Local SHA is not within recent history (far behind or local-only commits).
            let recent_commits = entries
                .iter()
                .take(10)
                .map(|(sha, msg, _)| RecentCommit {
                    sha: short_sha(sha),
                    message: msg.clone(),
                })
                .collect();
            Ok(UpdateDraft {
                latest_sha,
                latest_message,
                latest_committed_at,
                update_available: true,
                ahead_by: entries.len() as u64,
                recent_commits,
                compare_url,
            })
        }
    }
}

fn build_client_with_proxy(proxy_url: Option<&str>) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .user_agent("FastPortScan-Updater");
    if let Some(p) = proxy_url.filter(|s| !s.trim().is_empty()) {
        if let Ok(proxy) = reqwest::Proxy::all(p) {
            builder = builder.proxy(proxy);
        }
    }
    builder
        .build()
        .map_err(|_| "无法初始化 HTTP 客户端".to_owned())
}

async fn fetch_api_draft(client: &reqwest::Client) -> Result<UpdateDraft, String> {
    let token = github_token();
    let current_sha = CURRENT_SHA.trim();
    if is_valid_sha(current_sha) {
        let compare_api = format!("{REPO_API}/compare/{current_sha}...main");
        let compare_body = get_github_json(client, &compare_api, token.as_deref()).await?;
        let mut draft = draft_from_compare(current_sha, &compare_body)?;
        if draft.latest_sha.is_none()
            || draft.latest_message.is_none()
            || draft.latest_committed_at.is_none()
        {
            let latest_url = format!("{REPO_API}/commits/main");
            let latest_body = get_github_json(client, &latest_url, token.as_deref()).await?;
            let latest_draft = draft_from_commit(&latest_body)?;
            draft.fill_latest_from(&latest_draft);
        }
        Ok(draft)
    } else {
        let latest_url = format!("{REPO_API}/commits/main");
        let latest_body = get_github_json(client, &latest_url, token.as_deref()).await?;
        draft_from_commit(&latest_body)
    }
}

async fn try_all_with_client(client: &reqwest::Client) -> Result<UpdateCheckResult, String> {
    let current_sha = CURRENT_SHA.trim();
    let api_err = match fetch_api_draft(client).await {
        Ok(draft) => return Ok(draft.finish()),
        Err(e) => e,
    };
    // Fallback: GitHub web Atom feed does not consume the 60/h REST API budget.
    // Do NOT send bearer tokens to non-API web endpoints.
    match get_github_text(client, REPO_ATOM, None).await {
        Ok(xml) => match draft_from_atom(current_sha, &xml) {
            Ok(draft) => Ok(draft.finish()),
            Err(atom_parse_err) => Err(format!("{api_err}；备用源解析失败（{atom_parse_err}）")),
        },
        Err(atom_err) => Err(format!("{api_err}；备用源也不可达（{atom_err}）")),
    }
}

async fn fetch_update() -> Result<UpdateCheckResult, String> {
    let configured_proxy = proxy_url_from_env();
    let primary = build_client_with_proxy(configured_proxy.as_deref())?;
    match try_all_with_client(&primary).await {
        Ok(result) => Ok(result),
        Err(primary_err) => {
            // Last-resort convenience: on local Docker setups (Kiri / Docker Desktop)
            // a host proxy on 7890 may be reachable via host.docker.internal even
            // when no proxy env was configured. Fast connection-refused elsewhere.
            if configured_proxy.is_none() {
                if let Ok(fallback) = build_client_with_proxy(Some(LOCAL_FALLBACK_PROXY)) {
                    if let Ok(result) = try_all_with_client(&fallback).await {
                        return Ok(result);
                    }
                }
            }
            Err(format!("{primary_err}（可配置 FPS_UPDATE_PROXY 指定代理）"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn commit(sha: &str, message: &str) -> Value {
        json!({
            "sha": sha,
            "commit": {
                "message": message,
                "committer": { "date": "2026-12-30T16:00:00Z" }
            }
        })
    }

    #[test]
    fn sha_validation_rejects_non_hex_and_placeholders() {
        assert!(is_valid_sha("dbad67d"));
        assert!(is_valid_sha("dbad67dd5fb7abcdef0123456789abcdef012345"));
        assert!(!is_valid_sha("dbad67"));
        assert!(!is_valid_sha("unknown"));
        assert!(!is_valid_sha("local"));
        assert!(!is_valid_sha("zzzzzzz"));
        assert!(!is_valid_sha(
            "abc123456789012345678901234567890123456789012"
        ));
    }

    #[test]
    fn compare_identical_has_no_update() {
        let body = json!({
            "status": "identical",
            "ahead_by": 0,
            "commits": [],
            "html_url": "https://github.com/Ado1phu5/FastPortScan/compare/aaa...bbb"
        });
        let draft = draft_from_compare("aaaaaaa", &body).expect("identical parses");
        assert!(!draft.update_available);
        assert_eq!(draft.ahead_by, 0);
        assert!(draft.recent_commits.is_empty());
        assert!(draft.latest_sha.is_none());
        assert_eq!(
            draft.compare_url,
            "https://github.com/Ado1phu5/FastPortScan/compare/aaa...bbb"
        );
    }

    #[test]
    fn compare_ahead_marks_remote_leading_and_truncates_commits() {
        let mut commits = Vec::new();
        for i in 0..14u32 {
            commits.push(commit(
                &format!("abc{i:06}def123456789"),
                &format!("  commit title {i}\n\nbody line"),
            ));
        }
        let long_message = format!("  {}\nsecond line", "长".repeat(130));
        commits[13] = commit("fffffffffffffff0123456789", &long_message);
        let body = json!({
            "status": "ahead",
            "ahead_by": 3,
            "commits": commits
        });
        let draft = draft_from_compare("aaaaaaa", &body).expect("ahead parses");
        assert!(draft.update_available);
        assert_eq!(draft.ahead_by, 3);
        assert_eq!(draft.recent_commits.len(), 10);
        assert_eq!(draft.recent_commits[0].sha.len(), 7);
        assert_eq!(draft.recent_commits[9].sha, "fffffff");
        assert_eq!(draft.recent_commits[9].message.chars().count(), 120);
        assert!(draft.recent_commits[9].message.starts_with("长长"));
        assert!(draft
            .recent_commits
            .iter()
            .all(|c| !c.message.contains("body line")));
        assert_eq!(
            draft.latest_committed_at.as_deref(),
            Some("2026-12-30T16:00:00Z")
        );
        assert_eq!(
            draft.compare_url,
            "https://github.com/Ado1phu5/FastPortScan/compare/aaaaaaa...main"
        );
        assert_eq!(draft.recent_commits[8].message, "commit title 12");
    }

    #[test]
    fn compare_behind_never_reports_update() {
        let body = json!({
            "status": "behind",
            "ahead_by": 0,
            "commits": [commit("bbbbbbbbbbbb", "local commit")],
            "html_url": "https://example.test/compare"
        });
        let draft = draft_from_compare("aaaaaaa", &body).expect("behind parses");
        assert!(!draft.update_available);
        assert_eq!(draft.ahead_by, 0);
        assert_eq!(draft.recent_commits.len(), 1);
    }

    #[test]
    fn compare_diverged_depends_on_remote_ahead_by() {
        let ahead = json!({
            "status": "diverged",
            "ahead_by": 2,
            "commits": [commit("1234567890abcdef", "remote title\nmore")]
        });
        let draft = draft_from_compare("aaaaaaa", &ahead).expect("diverged ahead");
        assert!(draft.update_available);
        assert_eq!(draft.ahead_by, 2);
        assert_eq!(draft.latest_message.as_deref(), Some("remote title"));

        let zero = json!({ "status": "diverged", "ahead_by": 0, "commits": [] });
        let draft_zero = draft_from_compare("aaaaaaa", &zero).expect("diverged zero");
        assert!(!draft_zero.update_available);
        assert_eq!(draft_zero.ahead_by, 0);
    }

    #[test]
    fn invalid_current_sha_uses_single_commit_parser() {
        let body = commit("abcdef1234567890", "  latest remote subject\n\nbody");
        let draft = draft_from_commit(&body).expect("commit parses");
        assert!(!draft.update_available);
        assert_eq!(draft.ahead_by, 0);
        assert_eq!(draft.latest_sha.as_deref(), Some("abcdef1234567890"));
        assert_eq!(
            draft.latest_message.as_deref(),
            Some("latest remote subject")
        );
        let result = draft.finish();
        assert_eq!(result.latest_short_sha.as_deref(), Some("abcdef1"));
        assert!(result.recent_commits.is_empty());
        assert_eq!(result.error, None);
    }

    #[test]
    fn error_result_serializes_exact_contract_fields_without_token() {
        let mut shell = empty_result();
        shell.error = Some("检查更新失败：GitHub API 限流或拒绝访问（HTTP 403）".to_owned());
        let value = serde_json::to_value(&shell).expect("serialize result");
        let obj = value.as_object().expect("json object");
        let expected_keys = [
            "current_version",
            "current_sha",
            "build_time_unix",
            "latest_sha",
            "latest_short_sha",
            "latest_message",
            "latest_committed_at",
            "update_available",
            "ahead_by",
            "recent_commits",
            "compare_url",
            "checked_at_unix",
            "cached",
            "error",
        ];
        assert_eq!(obj.len(), expected_keys.len());
        for key in expected_keys {
            assert!(obj.contains_key(key), "missing key {:?}", key);
        }
        assert_eq!(value["update_available"], Value::Bool(false));
        assert_eq!(value["ahead_by"], Value::from(0));
        assert!(value["build_time_unix"].is_u64());
        assert!(value["checked_at_unix"].is_u64());
        assert_eq!(value["recent_commits"], json!([]));
        assert!(value["latest_sha"].is_null());
        assert!(value["error"].is_string());
        assert!(!value.to_string().contains("secret-token-value"));

        let cached_with_error = serde_json::to_value(UpdateCheckResult {
            cached: true,
            error: Some("刷新失败已展示缓存：请求 GitHub 超时".to_owned()),
            ..empty_result()
        })
        .expect("serialize cached error");
        assert_eq!(cached_with_error["cached"], Value::Bool(true));
        assert!(cached_with_error["error"]
            .as_str()
            .unwrap_or("")
            .contains("超时"));
    }

    #[test]
    fn cache_control_and_force_query_helpers() {
        let uri: Uri = "/api/update/check?force=1&foo=bar".parse().expect("uri");
        assert!(force_requested(&uri));
        let uri: Uri = "/api/update/check?force=0".parse().expect("uri");
        assert!(!force_requested(&uri));
        let uri: Uri = "/api/update/check".parse().expect("uri");
        assert!(!force_requested(&uri));
        assert_eq!(
            first_non_empty([
                Some("  ".to_owned()),
                Some("http://127.0.0.1:7890".to_owned())
            ]),
            Some("http://127.0.0.1:7890".to_owned())
        );
    }

    #[test]
    fn atom_parser_handles_up_to_date_newer_commits_and_unknown_local() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>tag:github.com,2008:Grit::Commit/dbad67dd5fb79485475ffaaf88915a8fd344763b</id>
    <title>
        latest commit title
        wrapped second line
    </title>
    <updated>2026-12-30T15:55:24Z</updated>
  </entry>
  <entry>
    <id>tag:github.com,2008:Grit::Commit/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</id>
    <title>older commit</title>
    <updated>2026-12-30T14:00:00Z</updated>
  </entry>
</feed>"#;

        let up_to_date = draft_from_atom("dbad67dd5fb7", xml).expect("atom parses");
        assert!(!up_to_date.update_available);
        assert_eq!(up_to_date.ahead_by, 0);
        assert_eq!(
            up_to_date.latest_sha.as_deref(),
            Some("dbad67dd5fb79485475ffaaf88915a8fd344763b")
        );
        assert_eq!(
            up_to_date.latest_message.as_deref(),
            Some("latest commit title wrapped second line")
        );

        let behind = draft_from_atom("aaaaaaa", xml).expect("atom parses");
        assert!(behind.update_available);
        assert_eq!(behind.ahead_by, 1);
        assert_eq!(behind.recent_commits.len(), 1);

        let far_behind = draft_from_atom("bbbbbbb", xml).expect("atom parses");
        assert!(far_behind.update_available);
        assert_eq!(far_behind.recent_commits.len(), 2);

        let unknown_local = draft_from_atom("unknown", xml).expect("atom parses");
        assert!(!unknown_local.update_available);
        assert_eq!(unknown_local.recent_commits.len(), 2);

        assert!(draft_from_atom("dbad67d", "not xml").is_err());
    }

}
