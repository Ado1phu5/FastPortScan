//! Web authentication for FastPortScan (FPS).
//!
//! Provides Argon2id password verification, cookie-based in-memory sessions,
//! login rate limiting, CSRF origin checks and the axum middleware guarding
//! `/api/*` routes. Enabled automatically when binding to non-loopback hosts.

use std::collections::{HashMap, VecDeque};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use argon2::password_hash::rand_core::{OsRng, RngCore};
use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::extract::{ConnectInfo, FromRequest, Json, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde_derive::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Semaphore;

pub const SESSION_COOKIE_NAME: &str = "fps_session";

const SESSION_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const MAX_SESSIONS: usize = 256;
const MAX_IP_FAILURES: u32 = 5;
const IP_LOCK_DURATION: Duration = Duration::from_secs(60);
const GLOBAL_FAILURE_WINDOW: Duration = Duration::from_secs(10 * 60);
const GLOBAL_FAILURE_THRESHOLD: usize = 30;
const GLOBAL_DELAY: Duration = Duration::from_millis(1500);

const COMMON_PASSWORDS: &[&str] = &[
    "1234567890",
    "password",
    "password123",
    "admin123456",
    "qwerty12345",
    "fastportscan",
    "12345678",
    "123456789",
    "qwertyuiop",
    "1111111111",
    "0000000000",
    "adminadmin",
    "password1",
    "passw0rd123",
];

struct Session {
    created_at: Instant,
    expires_at: Instant,
}

#[derive(Default)]
struct IpFailureRecord {
    failures: u32,
    locked_until: Option<Instant>,
}

#[derive(Default)]
struct RateLimitState {
    per_ip: HashMap<IpAddr, IpFailureRecord>,
    global_failures: VecDeque<Instant>,
}

#[derive(Serialize, Deserialize)]
struct AuthFile {
    password_hash: String,
}

pub struct AuthManager {
    data_dir: PathBuf,
    enabled: bool,
    env_locked: bool,
    cookie_secure: bool,
    password_hash: Mutex<String>,
    must_change_password: AtomicBool,
    sessions: Mutex<HashMap<String, Session>>,
    rate_limit: Mutex<RateLimitState>,
    argon2_sem: Arc<Semaphore>,
}

fn lock<'a, T>(mutex: &'a Mutex<T>) -> MutexGuard<'a, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

fn hash_password_blocking(password: &str) -> Result<String, argon2::password_hash::Error> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
}

fn verify_password_blocking(hash: &str, password: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

fn is_loopback_host(bind_host: &str) -> bool {
    let host = bind_host.trim();
    host == "127.0.0.1"
        || host == "::1"
        || host == "[::1]"
        || host.eq_ignore_ascii_case("localhost")
}

fn resolve_enabled(fps_auth: Option<&str>, bind_host: &str) -> bool {
    let mode = fps_auth.unwrap_or("auto").trim().to_ascii_lowercase();
    match mode.as_str() {
        "on" | "1" | "true" | "force" => true,
        "off" | "0" | "false" => false,
        _ => !is_loopback_host(bind_host),
    }
}

fn resolve_cookie_secure() -> bool {
    matches!(
        env::var("FPS_COOKIE_SECURE")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true"
    )
}

fn load_stored_hash(path: &Path) -> Option<String> {
    let content = fs::read_to_string(path).ok()?;
    let parsed: AuthFile = serde_json::from_str(&content).ok()?;
    if PasswordHash::new(&parsed.password_hash).is_ok() {
        Some(parsed.password_hash)
    } else {
        None
    }
}

fn write_file_private(path: &Path, content: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true).mode(0o600);
        let mut file = opts.open(path)?;
        file.write_all(content)?;
        file.sync_all()?;
        // Ensure permissions are 0600 even if the file already existed.
        fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        file.write_all(content)?;
        file.sync_all()
    }
}

fn atomic_write_private(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    write_file_private(&tmp, content)?;
    fs::rename(&tmp, path)
}

fn save_hash_atomic(data_dir: &Path, hash: &str) -> std::io::Result<()> {
    let body = serde_json::to_vec_pretty(&AuthFile {
        password_hash: hash.to_string(),
    })
    .map_err(std::io::Error::other)?;
    atomic_write_private(&data_dir.join("auth.json"), &body)
}

impl AuthManager {
    pub fn from_env(data_dir: &Path, bind_host: &str) -> Arc<Self> {
        Self::with_config(
            data_dir,
            bind_host,
            env::var("FPS_AUTH").ok().as_deref(),
            env::var("FPS_PASSWORD").ok(),
            resolve_cookie_secure(),
        )
    }

    fn with_config(
        data_dir: &Path,
        bind_host: &str,
        fps_auth: Option<&str>,
        fps_password: Option<String>,
        cookie_secure: bool,
    ) -> Arc<Self> {
        let enabled = resolve_enabled(fps_auth, bind_host);
        let _ = fs::create_dir_all(data_dir);
        let auth_file = data_dir.join("auth.json");

        let env_password = fps_password
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let (password_hash, env_locked, must_change) = if let Some(pw) = env_password {
            let hash = hash_password_blocking(&pw).expect("argon2 hash of env password");
            (hash, true, false)
        } else if let Some(hash) = load_stored_hash(&auth_file) {
            (hash, false, false)
        } else {
            let initial = generate_initial_password();
            let hash = hash_password_blocking(&initial).expect("argon2 hash of initial password");
            if enabled {
                if let Err(e) = save_hash_atomic(data_dir, &hash) {
                    eprintln!("[FPS Auth] WARNING: failed to persist auth.json: {}", e);
                }
                let pw_file = data_dir.join("initial_password.txt");
                if let Err(e) = write_file_private(&pw_file, format!("{}\n", initial).as_bytes()) {
                    eprintln!(
                        "[FPS Auth] WARNING: failed to write {}: {}",
                        pw_file.display(),
                        e
                    );
                }
                eprintln!(
                    "\n================ [FPS Auth] SECURITY NOTICE ================\n\
                     [FPS Auth] Initial password generated. Saved to {} : {}\n\
                     [FPS Auth] Please log in and change your password immediately.\n\
                     ============================================================\n",
                    pw_file.display(),
                    initial
                );
                (hash, false, true)
            } else {
                // Auth disabled: keep an in-memory hash only, no password files on disk.
                (hash, false, false)
            }
        };

        Arc::new(Self {
            data_dir: data_dir.to_path_buf(),
            enabled,
            env_locked,
            cookie_secure,
            password_hash: Mutex::new(password_hash),
            must_change_password: AtomicBool::new(must_change),
            sessions: Mutex::new(HashMap::new()),
            rate_limit: Mutex::new(RateLimitState::default()),
            argon2_sem: Arc::new(Semaphore::new(2)),
        })
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn public_routes(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/api/auth/status", get(status_handler))
            .route("/api/auth/login", post(login_handler))
            .with_state(self.clone())
    }

    pub fn protected_routes(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/api/auth/logout", post(logout_handler))
            .route("/api/auth/password", post(password_handler))
            .with_state(self.clone())
    }

    async fn verify_password(&self, password: String) -> bool {
        let hash = lock(&self.password_hash).clone();
        self.verify_hash(hash, password).await
    }

    async fn verify_hash(&self, hash: String, password: String) -> bool {
        let permit = match self.argon2_sem.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => return false,
        };
        let result =
            tokio::task::spawn_blocking(move || verify_password_blocking(&hash, &password)).await;
        drop(permit);
        result.unwrap_or(false)
    }

    fn create_session(&self) -> String {
        let now = Instant::now();
        let mut sessions = lock(&self.sessions);
        sessions.retain(|_, s| s.expires_at > now);
        while sessions.len() >= MAX_SESSIONS {
            let oldest = sessions
                .iter()
                .min_by_key(|(_, s)| s.created_at)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    sessions.remove(&k);
                }
                None => break,
            }
        }
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        let token = hex_encode(&bytes);
        sessions.insert(
            token.clone(),
            Session {
                created_at: now,
                expires_at: now + SESSION_TTL,
            },
        );
        token
    }

    fn validate_session(&self, token: &str) -> bool {
        let now = Instant::now();
        let mut sessions = lock(&self.sessions);
        match sessions.get_mut(token) {
            Some(session) if session.expires_at > now => {
                session.expires_at = now + SESSION_TTL;
                true
            }
            _ => {
                sessions.remove(token);
                false
            }
        }
    }

    fn remove_session(&self, token: &str) {
        lock(&self.sessions).remove(token);
    }

    fn retain_only_session(&self, keep: &str) {
        lock(&self.sessions).retain(|k, _| k == keep);
    }

    fn cookie_attributes(&self) -> &'static str {
        if self.cookie_secure {
            "Path=/; HttpOnly; SameSite=Strict; Secure"
        } else {
            "Path=/; HttpOnly; SameSite=Strict"
        }
    }
}

fn generate_initial_password() -> String {
    // 12 random bytes -> 16 hex characters (64 bits of entropy, unambiguous alphanumerics).
    let mut bytes = [0u8; 12];
    OsRng.fill_bytes(&mut bytes);
    hex_encode(&bytes)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn extract_session_token(headers: &HeaderMap) -> Option<String> {
    for value in headers.get_all(header::COOKIE).iter() {
        let Ok(s) = value.to_str() else {
            continue;
        };
        for part in s.split(';') {
            let part = part.trim();
            if let Some((k, v)) = part.split_once('=') {
                if k.trim() == SESSION_COOKIE_NAME {
                    let v = v.trim().trim_matches('"');
                    if !v.is_empty() {
                        return Some(v.to_string());
                    }
                }
            }
        }
    }
    None
}

fn client_ip(req: &axum::extract::Request) -> IpAddr {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

fn json_response(
    status: StatusCode,
    body: Value,
    extra_headers: Vec<(HeaderName, String)>,
) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    for (name, value) in extra_headers {
        if let Ok(v) = HeaderValue::from_str(&value) {
            resp.headers_mut().append(name, v);
        }
    }
    resp
}

#[derive(Deserialize)]
struct LoginBody {
    password: String,
}

#[derive(Deserialize)]
struct PasswordBody {
    current_password: String,
    new_password: String,
}

enum RateCheck {
    Allow { delay: bool },
    Locked { retry_after: u64 },
}

fn check_rate_limit(manager: &AuthManager, ip: IpAddr) -> RateCheck {
    let now = Instant::now();
    let mut state = lock(&manager.rate_limit);
    while let Some(front) = state.global_failures.front() {
        if now.saturating_duration_since(*front) > GLOBAL_FAILURE_WINDOW {
            state.global_failures.pop_front();
        } else {
            break;
        }
    }

    if let Some(rec) = state.per_ip.get(&ip) {
        if let Some(until) = rec.locked_until {
            if until > now {
                let remaining = until.saturating_duration_since(now);
                let secs = remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0);
                return RateCheck::Locked {
                    retry_after: secs.max(1),
                };
            }
        }
    }
    // Clear expired locks so the failure count restarts at zero.
    state
        .per_ip
        .retain(|_, r| r.locked_until.map(|u| u > now).unwrap_or(true));

    RateCheck::Allow {
        delay: state.global_failures.len() > GLOBAL_FAILURE_THRESHOLD,
    }
}

fn record_login_failure(manager: &AuthManager, ip: IpAddr) -> Option<u64> {
    let now = Instant::now();
    let mut state = lock(&manager.rate_limit);
    while let Some(front) = state.global_failures.front() {
        if now.saturating_duration_since(*front) > GLOBAL_FAILURE_WINDOW {
            state.global_failures.pop_front();
        } else {
            break;
        }
    }
    state.global_failures.push_back(now);

    let rec = state.per_ip.entry(ip).or_default();
    rec.failures += 1;
    if rec.failures >= MAX_IP_FAILURES {
        rec.failures = 0;
        rec.locked_until = Some(now + IP_LOCK_DURATION);
        Some(IP_LOCK_DURATION.as_secs())
    } else {
        None
    }
}

fn clear_login_failures(manager: &AuthManager, ip: IpAddr) {
    lock(&manager.rate_limit).per_ip.remove(&ip);
}

async fn status_handler(State(manager): State<Arc<AuthManager>>, headers: HeaderMap) -> Response {
    if !manager.enabled() {
        return json_response(
            StatusCode::OK,
            json!({
                "auth_enabled": false,
                "authenticated": true,
                "must_change_password": false,
            }),
            Vec::new(),
        );
    }
    let authed = extract_session_token(&headers)
        .map(|t| manager.validate_session(&t))
        .unwrap_or(false);
    let must_change = authed && manager.must_change_password.load(Ordering::SeqCst);
    json_response(
        StatusCode::OK,
        json!({
            "auth_enabled": true,
            "authenticated": authed,
            "must_change_password": must_change,
        }),
        Vec::new(),
    )
}

async fn login_handler(
    State(manager): State<Arc<AuthManager>>,
    req: axum::extract::Request,
) -> Response {
    if !manager.enabled() {
        return json_response(
            StatusCode::OK,
            json!({"ok": true, "must_change_password": false}),
            Vec::new(),
        );
    }

    let ip = client_ip(&req);
    match check_rate_limit(&manager, ip) {
        RateCheck::Locked { retry_after } => {
            return json_response(
                StatusCode::TOO_MANY_REQUESTS,
                json!({
                    "error": format!("尝试次数过多，请 {} 秒后重试", retry_after),
                    "retry_after_sec": retry_after,
                }),
                vec![(header::RETRY_AFTER, retry_after.to_string())],
            );
        }
        RateCheck::Allow { delay } => {
            if delay {
                tokio::time::sleep(GLOBAL_DELAY).await;
            }
        }
    }

    let body = match Json::<LoginBody>::from_request(req, &()).await {
        Ok(Json(b)) => b,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({"error": "请求格式错误"}),
                Vec::new(),
            );
        }
    };

    if manager.verify_password(body.password).await {
        clear_login_failures(&manager, ip);
        let token = manager.create_session();
        let must_change = manager.must_change_password.load(Ordering::SeqCst);
        let cookie = format!(
            "{}={}; {}",
            SESSION_COOKIE_NAME,
            token,
            manager.cookie_attributes()
        );
        json_response(
            StatusCode::OK,
            json!({"ok": true, "must_change_password": must_change}),
            vec![(header::SET_COOKIE, cookie)],
        )
    } else if let Some(retry_after) = record_login_failure(&manager, ip) {
        json_response(
            StatusCode::TOO_MANY_REQUESTS,
            json!({
                "error": format!("尝试次数过多，请 {} 秒后重试", retry_after),
                "retry_after_sec": retry_after,
            }),
            vec![(header::RETRY_AFTER, retry_after.to_string())],
        )
    } else {
        json_response(
            StatusCode::UNAUTHORIZED,
            json!({"error": "密码错误"}),
            Vec::new(),
        )
    }
}

async fn logout_handler(State(manager): State<Arc<AuthManager>>, headers: HeaderMap) -> Response {
    if let Some(token) = extract_session_token(&headers) {
        manager.remove_session(&token);
    }
    let cookie = format!(
        "{}=; {}; Max-Age=0",
        SESSION_COOKIE_NAME,
        manager.cookie_attributes()
    );
    json_response(
        StatusCode::OK,
        json!({"ok": true}),
        vec![(header::SET_COOKIE, cookie)],
    )
}

fn validate_new_password(current: &str, new_password: &str) -> Result<(), &'static str> {
    if new_password.chars().count() < 10 {
        return Err("新密码长度不能少于 10 个字符");
    }
    let lower = new_password.to_lowercase();
    if COMMON_PASSWORDS.contains(&lower.as_str()) {
        return Err("新密码过于常见，请使用更强的密码");
    }
    if new_password == current {
        return Err("新密码不能与当前密码相同");
    }
    Ok(())
}

async fn password_handler(
    State(manager): State<Arc<AuthManager>>,
    req: axum::extract::Request,
) -> Response {
    let Some(current_token) = extract_session_token(req.headers()) else {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({"error": "未登录或会话已过期", "auth_required": true}),
            Vec::new(),
        );
    };
    if !manager.validate_session(&current_token) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({"error": "未登录或会话已过期", "auth_required": true}),
            Vec::new(),
        );
    }

    if manager.env_locked {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({"error": "密码由环境变量 FPS_PASSWORD 固定，请在部署配置中修改后重启容器"}),
            Vec::new(),
        );
    }

    let body = match Json::<PasswordBody>::from_request(req, &()).await {
        Ok(Json(b)) => b,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({"error": "请求格式错误"}),
                Vec::new(),
            );
        }
    };

    if !manager.verify_password(body.current_password.clone()).await {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({"error": "当前密码不正确"}),
            Vec::new(),
        );
    }

    if let Err(msg) = validate_new_password(&body.current_password, &body.new_password) {
        return json_response(StatusCode::BAD_REQUEST, json!({"error": msg}), Vec::new());
    }

    // Hash with Argon2id, bounded by the same concurrency semaphore.
    let permit = match manager.argon2_sem.clone().acquire_owned().await {
        Ok(p) => p,
        Err(_) => {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "密码服务不可用"}),
                Vec::new(),
            );
        }
    };
    let new_pw = body.new_password.clone();
    let hashed = tokio::task::spawn_blocking(move || hash_password_blocking(&new_pw)).await;
    drop(permit);

    let new_hash = match hashed {
        Ok(Ok(h)) => h,
        _ => {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "密码哈希失败"}),
                Vec::new(),
            );
        }
    };

    if let Err(e) = save_hash_atomic(&manager.data_dir, &new_hash) {
        eprintln!("[FPS Auth] Failed to save new password hash: {}", e);
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": "保存密码失败，请检查数据目录权限"}),
            Vec::new(),
        );
    }

    *lock(&manager.password_hash) = new_hash;
    manager.must_change_password.store(false, Ordering::SeqCst);
    let _ = fs::remove_file(manager.data_dir.join("initial_password.txt"));
    manager.retain_only_session(&current_token);

    json_response(StatusCode::OK, json!({"ok": true}), Vec::new())
}

fn origin_authority(origin: &str) -> Option<&str> {
    let origin = origin.trim();
    let (_, rest) = origin.split_once("://")?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        None
    } else {
        Some(authority)
    }
}

pub async fn auth_middleware(
    State(manager): State<Arc<AuthManager>>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    if !manager.enabled() {
        return next.run(req).await;
    }

    let path = req.uri().path();
    if path == "/api/auth/login" || path == "/api/auth/status" {
        return next.run(req).await;
    }
    if path != "/api" && !path.starts_with("/api/") {
        return next.run(req).await;
    }

    let method = req.method();
    if method != Method::GET && method != Method::HEAD && method != Method::OPTIONS {
        if let Some(origin_val) = req.headers().get(header::ORIGIN) {
            let origin_ok = origin_val
                .to_str()
                .ok()
                .and_then(origin_authority)
                .zip(
                    req.headers()
                        .get(header::HOST)
                        .and_then(|h| h.to_str().ok()),
                )
                .map(|(auth_part, host)| auth_part.eq_ignore_ascii_case(host))
                .unwrap_or(false);
            if !origin_ok {
                return json_response(
                    StatusCode::FORBIDDEN,
                    json!({"error": "跨站请求被拒绝"}),
                    Vec::new(),
                );
            }
        }
    }

    let authed = extract_session_token(req.headers())
        .map(|t| manager.validate_session(&t))
        .unwrap_or(false);
    if !authed {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({"error": "未登录或会话已过期", "auth_required": true}),
            Vec::new(),
        );
    }

    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::middleware;
    use axum::routing::get;
    use tower::ServiceExt;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let mut bytes = [0u8; 8];
            OsRng.fill_bytes(&mut bytes);
            let path = env::temp_dir().join(format!(
                "fps-auth-test-{}-{}",
                std::process::id(),
                hex_encode(&bytes)
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn build_app(manager: &Arc<AuthManager>) -> Router {
        Router::new()
            .merge(manager.public_routes())
            .merge(manager.protected_routes())
            .route("/api/runs", get(|| async { Json(json!({"runs": []})) }))
            .route(
                "/api/proxy/test",
                post(|| async { Json(json!({"ok": true})) }),
            )
            .route("/", get(|| async { "index-html" }))
            .layer(middleware::from_fn_with_state(
                manager.clone(),
                auth_middleware,
            ))
    }

    fn json_req(
        method: &str,
        uri: &str,
        body: Value,
        headers: &[(&str, &str)],
    ) -> axum::extract::Request {
        let mut builder = axum::extract::Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        builder.body(Body::from(body.to_string())).unwrap()
    }

    async fn body_json(resp: Response) -> Value {
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn session_cookie_from(resp: &Response) -> String {
        let raw = resp
            .headers()
            .get(header::SET_COOKIE)
            .expect("set-cookie present")
            .to_str()
            .unwrap();
        let first = raw.split(';').next().unwrap();
        first.to_string()
    }

    async fn login_and_get_cookie(app: &Router, password: &str) -> (Response, String) {
        let resp = app
            .clone()
            .oneshot(json_req(
                "POST",
                "/api/auth/login",
                json!({"password": password}),
                &[],
            ))
            .await
            .unwrap();
        let cookie = if resp.status() == StatusCode::OK {
            session_cookie_from(&resp)
        } else {
            String::new()
        };
        (resp, cookie)
    }

    #[tokio::test]
    async fn test_enablement_rules() {
        let dir = TempDir::new();
        assert!(
            !AuthManager::with_config(&dir.0, "127.0.0.1", Some("auto"), None, false).enabled()
        );
        assert!(!AuthManager::with_config(&dir.0, "::1", Some("auto"), None, false).enabled());
        assert!(!AuthManager::with_config(&dir.0, "[::1]", None, None, false).enabled());
        assert!(!AuthManager::with_config(&dir.0, "localhost", None, None, false).enabled());
        assert!(AuthManager::with_config(&dir.0, "0.0.0.0", Some("auto"), None, false).enabled());
        assert!(AuthManager::with_config(&dir.0, "::", Some("auto"), None, false).enabled());
        assert!(
            AuthManager::with_config(&dir.0, "192.168.1.10", Some("auto"), None, false).enabled()
        );
        assert!(!AuthManager::with_config(&dir.0, "0.0.0.0", Some("off"), None, false).enabled());
        assert!(!AuthManager::with_config(&dir.0, "0.0.0.0", Some("0"), None, false).enabled());
        assert!(!AuthManager::with_config(&dir.0, "0.0.0.0", Some("FALSE"), None, false).enabled());
        assert!(AuthManager::with_config(&dir.0, "127.0.0.1", Some("on"), None, false).enabled());
        assert!(AuthManager::with_config(&dir.0, "127.0.0.1", Some("TRUE"), None, false).enabled());
        assert!(
            AuthManager::with_config(&dir.0, "127.0.0.1", Some("force"), None, false).enabled()
        );
        assert!(AuthManager::with_config(&dir.0, "127.0.0.1", Some("1"), None, false).enabled());
    }

    #[tokio::test]
    async fn test_disabled_auth_passthrough() {
        let dir = TempDir::new();
        let mgr = AuthManager::with_config(&dir.0, "127.0.0.1", Some("auto"), None, false);
        let app = build_app(&mgr);

        let resp = app
            .clone()
            .oneshot(json_req("GET", "/api/runs", json!(null), &[]))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let resp = app
            .clone()
            .oneshot(json_req("GET", "/api/auth/status", json!(null), &[]))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_json(resp).await;
        assert_eq!(body["auth_enabled"], json!(false));
        assert_eq!(body["authenticated"], json!(true));
        assert_eq!(body["must_change_password"], json!(false));
    }

    #[tokio::test]
    async fn test_unauthenticated_protection_and_static_passthrough() {
        let dir = TempDir::new();
        let mgr = AuthManager::with_config(
            &dir.0,
            "0.0.0.0",
            Some("auto"),
            Some("SecretPass999".into()),
            false,
        );
        let app = build_app(&mgr);

        let resp = app
            .clone()
            .oneshot(json_req("GET", "/api/runs", json!(null), &[]))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let ct = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(ct.starts_with("application/json"), "ct={}", ct);
        let body = body_json(resp).await;
        assert_eq!(body["auth_required"], json!(true));

        let resp = app
            .clone()
            .oneshot(json_req("GET", "/api/auth/status?x=1", json!(null), &[]))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_json(resp).await;
        assert_eq!(body["auth_enabled"], json!(true));
        assert_eq!(body["authenticated"], json!(false));

        let resp = app
            .clone()
            .oneshot(json_req("GET", "/", json!(null), &[]))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let resp = app
            .clone()
            .oneshot(json_req("POST", "/api/proxy/test", json!({}), &[]))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_initial_password_login_change_and_persistence() {
        let dir = TempDir::new();
        let mgr = AuthManager::with_config(&dir.0, "0.0.0.0", None, None, false);
        assert!(mgr.enabled());
        assert!(!dir.0.join("auth.json").to_string_lossy().is_empty());
        let auth_json_content = fs::read_to_string(dir.0.join("auth.json")).unwrap();
        assert!(
            !auth_json_content.contains("password") || auth_json_content.contains("password_hash")
        );

        let pw_file = dir.0.join("initial_password.txt");
        assert!(pw_file.exists(), "initial password file should exist");
        let initial_pw = fs::read_to_string(&pw_file).unwrap().trim().to_string();
        assert!(initial_pw.len() >= 16, "len={}", initial_pw.len());
        assert!(initial_pw.chars().all(|c| c.is_ascii_alphanumeric()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&pw_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let auth_mode = fs::metadata(dir.0.join("auth.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(auth_mode, 0o600);
        }

        let app = build_app(&mgr);
        // Login with wrong password first.
        let (resp, _) = login_and_get_cookie(&app, "wrong-password-xyz").await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body = body_json(resp).await;
        assert_eq!(body["error"], json!("密码错误"));

        // Login with initial password.
        let (resp, cookie) = login_and_get_cookie(&app, &initial_pw).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let set_cookie_raw = resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(set_cookie_raw.contains("HttpOnly"));
        assert!(set_cookie_raw.contains("SameSite=Strict"));
        assert!(set_cookie_raw.contains("Path=/"));
        let body = body_json(resp).await;
        assert_eq!(body["ok"], json!(true));
        assert_eq!(body["must_change_password"], json!(true));

        let resp = app
            .clone()
            .oneshot(json_req(
                "GET",
                "/api/runs",
                json!(null),
                &[("Cookie", &cookie)],
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Change password to a weak one -> 400.
        let new_pw = "BrandNewPass2026";
        let resp = app
            .clone()
            .oneshot(json_req(
                "POST",
                "/api/auth/password",
                json!({"current_password": initial_pw, "new_password": "1234567890"}),
                &[("Cookie", &cookie)],
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Change password successfully.
        let resp = app
            .clone()
            .oneshot(json_req(
                "POST",
                "/api/auth/password",
                json!({"current_password": initial_pw, "new_password": new_pw}),
                &[("Cookie", &cookie)],
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(!pw_file.exists(), "initial_password.txt should be deleted");
        let disk_text = fs::read_to_string(dir.0.join("auth.json")).unwrap();
        assert!(!disk_text.contains(new_pw), "plaintext must not be stored");
        assert_eq!(body_json(resp).await["ok"], json!(true));

        // Old password invalid now.
        let (resp, _) = login_and_get_cookie(&app, &initial_pw).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Restart manager from disk: new password still works, must_change_password false.
        let mgr2 = AuthManager::with_config(&dir.0, "0.0.0.0", None, None, false);
        assert!(!mgr2.must_change_password.load(Ordering::SeqCst));
        let app2 = build_app(&mgr2);
        let (resp, cookie2) = login_and_get_cookie(&app2, new_pw).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_json(resp).await["must_change_password"], json!(false));

        // Logout invalidates session and clears cookie.
        let resp = app2
            .clone()
            .oneshot(json_req(
                "POST",
                "/api/auth/logout",
                json!({}),
                &[("Cookie", &cookie2)],
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let sc = resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(sc.contains("Max-Age=0"), "sc={}", sc);
        let resp = app2
            .clone()
            .oneshot(json_req(
                "GET",
                "/api/runs",
                json!(null),
                &[("Cookie", &cookie2)],
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_password_change_errors_and_env_lock() {
        let dir = TempDir::new();
        let mgr = AuthManager::with_config(
            &dir.0,
            "0.0.0.0",
            None,
            Some("EnvSecretPass1".into()),
            false,
        );
        let app = build_app(&mgr);
        let (_, cookie) = login_and_get_cookie(&app, "EnvSecretPass1").await;
        assert!(!cookie.is_empty());

        // env_locked -> 400 with specific message.
        let resp = app
            .clone()
            .oneshot(json_req(
                "POST",
                "/api/auth/password",
                json!({"current_password": "EnvSecretPass1", "new_password": "AnotherStrong99"}),
                &[("Cookie", &cookie)],
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            body_json(resp).await["error"],
            json!("密码由环境变量 FPS_PASSWORD 固定，请在部署配置中修改后重启容器")
        );

        // Non-env locked: wrong current_password -> 400 (not 401), weak & same rejected.
        let dir2 = TempDir::new();
        let mgr2 = AuthManager::with_config(
            &dir2.0,
            "0.0.0.0",
            Some("on"),
            Some("CurrentPass123".into()),
            false,
        );
        let app2 = build_app(&mgr2);
        let (_, cookie2) = login_and_get_cookie(&app2, "CurrentPass123").await;

        for (cur, new) in [
            ("WrongCurrent999", "AnotherStrong99"),
            ("CurrentPass123", "password123"),
            ("CurrentPass123", "PASSWORD"),
            ("CurrentPass123", "short1"),
            ("CurrentPass123", "CurrentPass123"),
        ] {
            let resp = app2
                .clone()
                .oneshot(json_req(
                    "POST",
                    "/api/auth/password",
                    json!({"current_password": cur, "new_password": new}),
                    &[("Cookie", &cookie2)],
                ))
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "case cur={} new={}",
                cur,
                new
            );
        }
    }

    #[tokio::test]
    async fn test_brute_force_lockout_and_csrf() {
        let dir = TempDir::new();
        let mgr = AuthManager::with_config(
            &dir.0,
            "0.0.0.0",
            Some("on"),
            Some("StrongPass9999".into()),
            false,
        );
        let app = build_app(&mgr);

        // 5 consecutive wrong attempts -> 429 triggered by 5th attempt.
        let mut saw_429 = false;
        for i in 1..=5 {
            let resp = app
                .clone()
                .oneshot(json_req(
                    "POST",
                    "/api/auth/login",
                    json!({"password": format!("wrong-{}", i)}),
                    &[],
                ))
                .await
                .unwrap();
            if i < 5 {
                assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "attempt {}", i);
            } else {
                assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
                assert!(resp.headers().contains_key(header::RETRY_AFTER));
                assert!(body_json(resp).await["retry_after_sec"].as_u64().unwrap() >= 1);
                saw_429 = true;
            }
        }
        assert!(saw_429);

        // Locked: even correct password gets 429 without Argon2 verification.
        let (resp, _) = login_and_get_cookie(&app, "StrongPass9999").await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

        // CSRF test on fresh manager/IP state (use distinct client IP via ConnectInfo).
        let dir2 = TempDir::new();
        let mgr2 = AuthManager::with_config(
            &dir2.0,
            "0.0.0.0",
            Some("on"),
            Some("StrongPass9999".into()),
            false,
        );
        let app2 = build_app(&mgr2);
        let (_, cookie) = login_and_get_cookie(&app2, "StrongPass9999").await;

        // Matching Origin passes.
        let mut req = json_req(
            "POST",
            "/api/proxy/test",
            json!({}),
            &[
                ("Cookie", &cookie),
                ("Host", "127.0.0.1:6026"),
                ("Origin", "http://127.0.0.1:6026"),
            ],
        );
        req.extensions_mut()
            .insert(ConnectInfo("10.1.2.3:4567".parse::<SocketAddr>().unwrap()));
        let resp = app2.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Evil Origin rejected with 403.
        let mut req = json_req(
            "POST",
            "/api/proxy/test",
            json!({}),
            &[
                ("Cookie", &cookie),
                ("Host", "127.0.0.1:6026"),
                ("Origin", "http://evil.example"),
            ],
        );
        req.extensions_mut()
            .insert(ConnectInfo("10.1.2.4:4567".parse::<SocketAddr>().unwrap()));
        let resp = app2.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(body_json(resp).await["error"], json!("跨站请求被拒绝"));

        // No Origin header (curl) allowed; spoofed X-Forwarded-For does not bypass IP rate limit.
        let mut req = json_req(
            "POST",
            "/api/auth/login",
            json!({"password": "bad"}),
            &[("X-Forwarded-For", "8.8.8.8")],
        );
        req.extensions_mut()
            .insert(ConnectInfo("10.1.2.99:1234".parse::<SocketAddr>().unwrap()));
        for _ in 0..5 {
            let mut req2 = json_req(
                "POST",
                "/api/auth/login",
                json!({"password": "bad"}),
                &[("X-Forwarded-For", "8.8.8.8")],
            );
            req2.extensions_mut()
                .insert(ConnectInfo("10.1.2.99:1234".parse::<SocketAddr>().unwrap()));
            let _ = app2.clone().oneshot(req2).await.unwrap();
        }
        drop(req);
        let mut req_after = json_req(
            "POST",
            "/api/auth/login",
            json!({"password": "bad"}),
            &[("X-Forwarded-For", "9.9.9.9")],
        );
        req_after
            .extensions_mut()
            .insert(ConnectInfo("10.1.2.99:1234".parse::<SocketAddr>().unwrap()));
        let resp = app2.clone().oneshot(req_after).await.unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    }
}
