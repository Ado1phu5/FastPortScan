//! The axum HTTP server: unified run-record JSON API, legacy `/api/scans`
//! compatibility, incremental SSE and the embedded FPS (FastPortScan) frontend.

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode, Uri};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::middleware;
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::StreamExt;
use serde_derive::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::time::MissedTickBehavior;

use crate::gui::{
    auth, build_opts, build_udp_opts, command_line, lock, update, validate_title, RecordError,
    RunQuery, ScanManager, ScanRequest, RunStats, RunSummary, Summary, DEFAULT_BATCH_SIZE,
    DEFAULT_SCRIPTS_PARALLEL, DEFAULT_TIMEOUT_MS, DEFAULT_TRIES,
};
use crate::scanner::{check_syn_scan, probe_proxy};
use crate::gui::store::Store;

static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);

/// Called by the binary on SIGINT/SIGTERM so open SSE loops close and axum's
/// graceful shutdown finishes immediately.
pub fn notify_shutdown() {
    SHUTTING_DOWN.store(true, Ordering::Relaxed);
}

/// Everything `GET /api/meta` reports about the server and its defaults.
#[derive(Debug, Clone, Serialize)]
pub struct Meta {
    pub version: String,
    pub platform: String,
    pub syn_available: bool,
    pub ipv6_available: bool,
    pub config_path: String,
    pub scripts_dir: String,
    pub defaults: Defaults,
}

/// The form defaults, so the frontend stays in sync with the CLI.
#[derive(Debug, Clone, Serialize)]
pub struct Defaults {
    pub batch_size: usize,
    pub timeout_ms: u32,
    pub tries: u8,
    pub scan_order: String,
    pub scan_type: String,
    pub scripts: String,
    pub scripts_parallel: u16,
    pub scripts_timeout: u64,
}

/// Shared state handed to every handler.
#[derive(Clone)]
pub struct AppState {
    pub manager: Arc<ScanManager>,
    pub meta: Arc<Meta>,
}

/// An error mapped to an HTTP status code and a `{ "error": "..." }` body.
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }

    fn conflict(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: message.into(),
        }
    }
}

impl From<RecordError> for ApiError {
    fn from(error: RecordError) -> Self {
        match error {
            RecordError::NotFound => Self::not_found("记录不存在或已被清理"),
            RecordError::Conflict(message) => Self::conflict(message),
            RecordError::BadRequest(message) => Self::bad_request(message),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

/// Builds a manager backed by disk storage at `data_dir` (or in-memory fallback
/// if the directory cannot be created).
fn make_manager(data_dir: PathBuf, max_concurrent: usize) -> Arc<ScanManager> {
    match Store::new(data_dir.clone(), 300, 500) {
        Ok(store) => ScanManager::with_store(Arc::new(store), max_concurrent),
        Err(error) => {
            eprintln!(
                "rustscan-gui: cannot open data dir {} ({error}), falling back to temp dir",
                data_dir.display()
            );
            let fallback = std::env::temp_dir().join("rustscan-gui-data");
            match Store::new(fallback, 300, 500) {
                Ok(store) => ScanManager::with_store(Arc::new(store), max_concurrent),
                Err(fallback_err) => {
                    eprintln!("rustscan-gui: temp data dir also unavailable: {fallback_err}");
                    Arc::new(ScanManager::default())
                }
            }
        }
    }
}

fn make_meta() -> Meta {
    let syn_available = check_syn_scan(&[IpAddr::V4(Ipv4Addr::LOCALHOST)]).is_ok();
    let ipv6_available = std::net::UdpSocket::bind((std::net::Ipv6Addr::LOCALHOST, 0)).is_ok();
    let config_path = dirs::config_dir()
        .map(|mut path| {
            path.push("rustscan");
            path.push("config.toml");
            path.to_string_lossy().into_owned()
        })
        .unwrap_or_else(|| "~/.config/rustscan/config.toml".to_owned());
    let scripts_dir = dirs::home_dir()
        .map(|home| home.join(".rustscan_scripts").to_string_lossy().into_owned())
        .unwrap_or_else(|| "~/.rustscan_scripts".to_owned());

    Meta {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        syn_available,
        ipv6_available,
        config_path,
        scripts_dir,
        defaults: Defaults {
            batch_size: DEFAULT_BATCH_SIZE,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            tries: DEFAULT_TRIES,
            scan_order: "serial".to_owned(),
            scan_type: "connect".to_owned(),
            scripts: "none".to_owned(),
            scripts_parallel: DEFAULT_SCRIPTS_PARALLEL,
            scripts_timeout: 0,
        },
    }
}

fn router_with_manager(manager: Arc<ScanManager>, data_dir: PathBuf, bind_host: &str) -> Router {
    let state = AppState {
        manager,
        meta: Arc::new(make_meta()),
    };
    let auth_mgr = auth::AuthManager::from_env(&data_dir, bind_host);

    let main_router: Router = Router::new()
        .route("/", get(serve_index))
        .route("/style.css", get(serve_css))
        .route("/app.js", get(serve_js))
        .route("/api/meta", get(meta_handler))
        .route("/api/proxy/test", post(test_proxy))
        // Legacy endpoints (kept compatible; backed by the same engine).
        .route("/api/scans", get(list_scans).post(create_scan))
        .route("/api/scans/{id}", get(get_scan))
        .route("/api/scans/{id}/events", get(scan_events))
        .route("/api/scans/{id}/cancel", post(cancel_scan))
        // Unified run-record API.
        .route("/api/runs", get(list_runs))
        .route("/api/runs/stats", get(run_stats))
        .route("/api/runs/cleanup", post(cleanup_runs))
        .route(
            "/api/runs/{id}",
            get(get_run).patch(patch_run).delete(delete_run),
        )
        .route("/api/runs/{id}/events", get(run_events))
        .route("/api/runs/{id}/cancel", post(run_cancel))
        .route("/api/runs/{id}/rerun", post(run_rerun))
        .route("/api/runs/{id}/previous", get(run_previous))
        .fallback(fallback)
        .with_state(state);

    Router::new()
        .merge(main_router)
        .merge(auth_mgr.public_routes())
        .merge(auth_mgr.protected_routes())
        .merge(update::router())
        .layer(middleware::from_fn_with_state(
            auth_mgr,
            auth::auth_middleware,
        ))
}

/// Production app: data directory from `RUSTSCAN_DATA_DIR` (default `./data`).
pub fn app() -> Router {
    let dir = std::env::var("RUSTSCAN_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("./data"));
    let max_concurrent = std::env::var("RUSTSCAN_MAX_CONCURRENT")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(1);
    let bind_host = std::env::var("FPS_BIND_HOST").unwrap_or_else(|_| "127.0.0.1".to_owned());
    router_with_manager(make_manager(dir.clone(), max_concurrent), dir, &bind_host)
}

/// Test/embedding constructor with an explicit data directory.
pub fn app_with_dir(data_dir: PathBuf, max_concurrent: usize) -> Router {
    router_with_manager(
        make_manager(data_dir.clone(), max_concurrent),
        data_dir,
        "127.0.0.1",
    )
}

/// Constructor with an explicit bind host for testing auth auto-detection.
pub fn app_with_bind(data_dir: PathBuf, max_concurrent: usize, bind_host: &str) -> Router {
    router_with_manager(
        make_manager(data_dir.clone(), max_concurrent),
        data_dir,
        bind_host,
    )
}

async fn meta_handler(State(state): State<AppState>) -> Json<Meta> {
    Json((*state.meta).clone())
}

async fn test_proxy(Json(request): Json<crate::gui::ProxyTestRequest>) -> Result<Json<Value>, ApiError> {
    let (url, target_text, timeout) = request.parse().map_err(ApiError::bad_request)?;
    let target = match target_text {
        Some(text) => {
            let mut addresses = tokio::net::lookup_host(text.as_str())
                .await
                .map_err(|error| ApiError::bad_request(format!("无法解析 target {text}：{error}")))?;
            let address = addresses
                .next()
                .ok_or_else(|| ApiError::bad_request(format!("target {text} 没有解析到地址")))?;
            Some(address)
        }
        None => None,
    };
    let report = probe_proxy(&url, target, timeout).await;
    Ok(Json(json!({
        "ok": report.ok,
        "stage": report.stage,
        "elapsed_ms": report.elapsed_ms,
        "proxy": {
            "host": url.host(),
            "port": url.port(),
            "address": report.address.map(|address| address.to_string()),
        },
        "auth": report.auth,
        "target": target.map(|address| address.to_string()),
        "reply_code": report.reply_code,
        "message": report.message,
    })))
}

async fn create_scan(
    State(state): State<AppState>,
    Json(request): Json<ScanRequest>,
) -> Result<Json<Value>, ApiError> {
    if let Some(title) = request.title.as_deref() {
        if !title.trim().is_empty() {
            validate_title(title).map_err(ApiError::bad_request)?;
        }
    }
    let command = command_line(&request);
    let opts = build_opts(&request).map_err(ApiError::bad_request)?;
    let udp_opts = build_udp_opts(&request, &opts).map_err(ApiError::bad_request)?;
    let scan = state.manager.submit(request, opts, udp_opts);
    let guard = lock(&scan);
    Ok(Json(json!({
        "id": guard.id,
        "title": guard.to_summary().title,
        "command": command,
        "status": guard.status.as_str(),
        "warnings": guard.warnings,
    })))
}

async fn list_scans(State(state): State<AppState>) -> Json<Vec<Summary>> {
    Json(state.manager.list())
}

async fn get_scan(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<crate::gui::Snapshot>, ApiError> {
    let scan = state
        .manager
        .get(&id)
        .ok_or_else(|| ApiError::not_found("记录不存在或已被清理"))?;
    state.manager.ensure_result_loaded(&scan);
    let snapshot = lock(&scan).snapshot();
    Ok(Json(snapshot))
}

async fn cancel_scan(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let status = state
        .manager
        .cancel(&id)
        .ok_or_else(|| ApiError::not_found("记录不存在或已被清理"))?;
    Ok(Json(json!({ "ok": true, "status": status })))
}

async fn scan_events(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match state.manager.get(&id) {
        Some(scan) => sse_for_scan(scan),
        None => ApiError::not_found("记录不存在或已被清理").into_response(),
    }
}

fn sse_for_scan(scan: Arc<std::sync::Mutex<crate::gui::Scan>>) -> Response {
    let (mut tx, rx) = futures::channel::mpsc::channel::<String>(4);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(300));
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut last_version = 0u64;
        let mut last_event_seq = 0u64;
        loop {
            interval.tick().await;
            if SHUTTING_DOWN.load(Ordering::Relaxed) {
                break;
            }
            let (next_version, next_event_seq, terminal, mut json) = {
                let guard = lock(&scan);
                let frame = guard.delta_since(last_version, last_event_seq);
                (
                    frame.seq,
                    frame.event_seq,
                    frame.done,
                    serde_json::to_string(&frame).unwrap_or_default(),
                )
            };

            let sent = loop {
                match tx.try_send(json) {
                    Ok(()) => break true,
                    Err(error) if error.is_full() => {
                        if !terminal {
                            break false;
                        }
                        json = error.into_inner();
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    Err(_) => return,
                }
            };

            if terminal {
                break;
            }
            if sent {
                last_version = next_version;
                last_event_seq = next_event_seq;
            }
        }
    });

    let stream = rx.map(|json| Ok::<_, Infallible>(Event::default().data(json)));
    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

// ---- Unified run-record handlers ----

/// Parses simple URL query strings without pulling in extra crate features.
fn query_map(uri: &Uri) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    let Some(query) = uri.query() else {
        return map;
    };
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(url_decode(k), url_decode(v));
    }
    map
}

fn url_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn list_runs(
    State(state): State<AppState>,
    uri: Uri,
) -> Json<Value> {
    let params = query_map(&uri);
    let starred = params.get("starred").map(String::as_str).and_then(|s| match s {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    });
    let port = params.get("port").and_then(|p| p.parse::<u16>().ok());
    let query = RunQuery {
        q: params.get("q").cloned(),
        port,
        status: params.get("status").cloned(),
        starred,
        limit: params
            .get("limit")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(50)
            .clamp(1, 200),
        offset: params.get("offset").and_then(|v| v.parse::<usize>().ok()).unwrap_or(0),
    };
    let (total, items) = state.manager.list_runs(&query);
    Json(json!({ "total": total, "items": items }))
}

async fn get_run(
    State(state): State<AppState>,
    Path(id): Path<String>,
    uri: Uri,
) -> Result<Json<crate::gui::RunDetail>, ApiError> {
    let include_closed = query_map(&uri)
        .get("include_closed")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);
    let detail = state.manager.detail(&id, include_closed).map_err(ApiError::from)?;
    Ok(Json(detail))
}

#[derive(Debug, Deserialize)]
struct PatchRunBody {
    title: Option<String>,
    starred: Option<bool>,
}

async fn patch_run(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<PatchRunBody>,
) -> Result<Json<RunSummary>, ApiError> {
    let summary = state
        .manager
        .patch(&id, body.title, body.starred)
        .map_err(ApiError::from)?;
    Ok(Json(summary))
}

async fn delete_run(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    state.manager.delete(&id).map_err(ApiError::from)?;
    Ok(Json(json!({ "ok": true })))
}

async fn run_events(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match state.manager.get(&id) {
        Some(scan) => sse_for_scan(scan),
        None => ApiError::not_found("记录不存在或已被清理").into_response(),
    }
}

async fn run_cancel(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    cancel_scan(State(state), Path(id)).await
}

#[derive(Debug, Default, Deserialize)]
struct RerunBody {
    title: Option<String>,
    mode: Option<String>,
}

async fn run_rerun(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Option<Json<RerunBody>>,
) -> Result<Json<Value>, ApiError> {
    let rerun_mode = body
        .as_ref()
        .and_then(|Json(b)| b.mode.as_deref())
        .unwrap_or("new");
    if rerun_mode != "in_place" && rerun_mode != "new" {
        return Err(ApiError::bad_request("mode 仅支持 in_place 或 new"));
    }

    if rerun_mode == "in_place" {
        let scan = state
            .manager
            .get(&id)
            .ok_or_else(|| ApiError::not_found("记录不存在或已被清理"))?;
        let request = lock(&scan).params.clone();
        let opts = build_opts(&request).map_err(ApiError::bad_request)?;
        let udp_opts = build_udp_opts(&request, &opts).map_err(ApiError::bad_request)?;
        let command = command_line(&request);
        let rerun_scan = state
            .manager
            .rerun_in_place(&id, opts, udp_opts)
            .map_err(ApiError::from)?;
        let guard = lock(&rerun_scan);
        return Ok(Json(json!({
            "id": guard.id,
            "title": guard.to_summary().title,
            "command": command,
            "status": guard.status.as_str(),
            "mode": "in_place",
            "warnings": guard.warnings,
        })));
    }

    let detail = state.manager.detail(&id, false).map_err(ApiError::from)?;
    let mut request = detail.params;
    request.title = Some(detail.summary.title.clone());
    if let Some(custom_title) = body.and_then(|Json(b)| b.title) {
        if !custom_title.trim().is_empty() {
            validate_title(&custom_title).map_err(ApiError::bad_request)?;
            request.title = Some(custom_title.trim().to_owned());
        }
    }
    let command = command_line(&request);
    let opts = build_opts(&request).map_err(ApiError::bad_request)?;
    let udp_opts = build_udp_opts(&request, &opts).map_err(ApiError::bad_request)?;
    let scan = state.manager.submit(request, opts, udp_opts);
    let guard = lock(&scan);
    Ok(Json(json!({
        "id": guard.id,
        "title": guard.to_summary().title,
        "command": command,
        "status": guard.status.as_str(),
        "warnings": guard.warnings,
    })))
}

async fn run_previous(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let prev = state.manager.previous(&id).map_err(ApiError::from)?;
    match prev {
        Some(p) => Ok(Json(json!({
            "has_previous": true,
            "finished_at": p.finished_at,
            "duration_ms": p.duration_ms,
            "hosts": p.hosts,
        }))),
        None => Ok(Json(json!({ "has_previous": false, "hosts": [] }))),
    }
}

#[derive(Debug, Deserialize)]
struct CleanupBody {
    all_unstarred: Option<bool>,
    before_ms: Option<u64>,
}

async fn cleanup_runs(
    State(state): State<AppState>,
    body: Option<Json<CleanupBody>>,
) -> Json<Value> {
    let (all_unstarred, before_ms) = body
        .map(|Json(b)| (b.all_unstarred, b.before_ms))
        .unwrap_or((None, None));
    let removed = state.manager.cleanup(all_unstarred, before_ms);
    Json(json!({ "ok": true, "removed": removed }))
}

async fn run_stats(State(state): State<AppState>) -> Json<RunStats> {
    Json(state.manager.stats())
}

async fn serve_index() -> Response {
    text_response("text/html; charset=utf-8", include_str!("web/index.html"))
}

async fn serve_css() -> Response {
    text_response("text/css; charset=utf-8", include_str!("web/style.css"))
}

async fn serve_js() -> Response {
    text_response("text/javascript; charset=utf-8", include_str!("web/app.js"))
}

async fn fallback(uri: Uri) -> Response {
    if uri.path().starts_with("/api") {
        (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" }))).into_response()
    } else {
        serve_index().await
    }
}

fn text_response(content_type: &'static str, body: &'static str) -> Response {
    let mut response = Response::new(Body::from(body));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
        .headers_mut()
        .insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    response
        .headers_mut()
        .insert("x-frame-options", HeaderValue::from_static("DENY"));
    response
        .headers_mut()
        .insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use axum::http::Request;
    use tower::ServiceExt;

    fn temp_auth_dir(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("fps-srv-test-{}-{}-{}", name, std::process::id(), nanos))
    }

    async fn call(
        router: &Router,
        method: &str,
        uri: &str,
        body: &str,
        cookie: Option<&str>,
    ) -> (StatusCode, String, Option<String>) {
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json");
        if let Some(c) = cookie {
            b = b.header("cookie", c);
        }
        let req = b.body(Body::from(body.to_owned())).expect("request");
        let res = router.clone().oneshot(req).await.expect("response");
        let status = res.status();
        let set_cookie = res
            .headers()
            .get("set-cookie")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let bytes = to_bytes(res.into_body(), 65536).await.expect("bytes");
        (status, String::from_utf8_lossy(&bytes).to_string(), set_cookie)
    }

    #[tokio::test]
    async fn loopback_bind_leaves_auth_disabled() {
        let dir = temp_auth_dir("loopback");
        let app = app_with_bind(dir.clone(), 1, "127.0.0.1");
        let (st, body, _) = call(&app, "GET", "/api/runs", "", None).await;
        assert_eq!(st, StatusCode::OK, "{}", body);
        let (st, body, _) = call(&app, "GET", "/api/auth/status", "", None).await;
        assert_eq!(st, StatusCode::OK);
        assert!(body.contains("\"auth_enabled\":false"), "{}", body);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn non_loopback_bind_enforces_auth_on_all_api_routes() {
        let dir = temp_auth_dir("public");
        let app = app_with_bind(dir.clone(), 1, "0.0.0.0");
        let (st, body, _) = call(&app, "GET", "/api/runs", "", None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{}", body);
        let (st, _, _) = call(&app, "GET", "/api/update/check", "", None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        let (st, _, _) = call(&app, "GET", "/", "", None).await;
        assert_eq!(st, StatusCode::OK);

        let init_pw = std::fs::read_to_string(dir.join("initial_password.txt"))
            .unwrap()
            .trim()
            .to_owned();
        let login_body = serde_json::json!({"password": init_pw}).to_string();
        let (st, body, cookie) = call(&app, "POST", "/api/auth/login", &login_body, None).await;
        assert_eq!(st, StatusCode::OK, "{}", body);
        let cookie = cookie.expect("session cookie");
        let pair = cookie.split(';').next().unwrap().to_owned();
        assert!(body.contains("\"must_change_password\":true"), "{}", body);

        let (st, _, _) = call(&app, "GET", "/api/runs", "", Some(&pair)).await;
        assert_eq!(st, StatusCode::OK);
        std::fs::remove_dir_all(dir).ok();
    }
}
