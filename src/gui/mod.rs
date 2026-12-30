//! The local web GUI served by the `rustscan-gui` binary.
//!
//! This module only maps the web form onto the existing [`Opts`] type and
//! orchestrates the library's scanner and script runner. It contains no scan
//! logic of its own. It is compiled only when the `gui` feature is enabled.

pub mod auth;
pub mod runner;
pub mod server;
pub mod store;
pub mod update;

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_derive::{Deserialize, Serialize};

use crate::input::{self, Opts, PortRanges, ScanOrder, ScanType, ScriptsOutput, ScriptsRequired};
use crate::scanner::ProxyUrl;

/// The default batch size, mirroring the CLI's default.
pub const DEFAULT_BATCH_SIZE: usize = 4500;
/// The default timeout in milliseconds, mirroring the CLI's default.
pub const DEFAULT_TIMEOUT_MS: u32 = 1500;
/// The default number of tries, mirroring the CLI's default.
pub const DEFAULT_TRIES: u8 = 1;
/// The default number of hosts whose scripts run at the same time.
pub const DEFAULT_SCRIPTS_PARALLEL: u16 = 4;
/// How many events a scan keeps, from which point the oldest are dropped.
const MAX_EVENTS: usize = 2000;

static ID_COUNTER: AtomicU64 = AtomicU64::new(0);

/// The form submitted by the web page. Every field is optional except
/// `targets`, so an empty or partial form can still be validated.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanRequest {
    pub title: Option<String>,
    pub targets: String,
    pub ports: Option<String>,
    pub exclude_ports: Option<String>,
    pub batch_size: Option<usize>,
    pub timeout_ms: Option<u32>,
    pub tries: Option<u8>,
    pub ulimit: Option<usize>,
    pub scan_order: Option<String>,
    pub scan_type: Option<String>,
    pub udp: Option<bool>,
    /// Port list for the UDP phase; independent from the TCP `ports` list.
    pub udp_ports: Option<String>,
    pub top: Option<bool>,
    pub closed: Option<bool>,
    pub adaptive: Option<bool>,
    pub interval_ms: Option<u64>,
    pub stop_after: Option<usize>,
    pub host_group: Option<usize>,
    pub resolver: Option<String>,
    pub exclude_addresses: Option<String>,
    pub proxy: Option<String>,
    pub scripts: Option<String>,
    pub scripts_config: Option<String>,
    pub scripts_parallel: Option<u16>,
    pub scripts_timeout: Option<u64>,
    pub nse: Option<String>,
    pub nse_args: Option<String>,
    pub nse_path: Option<String>,
    /// IP protocol family: `"ipv4"` (default) or `"ipv6"`.
    pub ip_family: Option<String>,
}

/// Smallest accepted IPv6 CIDR prefix length (2^(128-112) = 65,536 addresses).
/// IPv6 blocks like `/64` are far too large to expand into individual hosts.
pub const MIN_IPV6_CIDR_PREFIX: u8 = 112;

/// Cleans one target token: trims whitespace and accepts `[::1]`, `[v6]:port`
/// or URL forms like `http://[2001:db8::1]:8080/path`.
pub fn clean_target_token(raw: &str) -> String {
    let mut s = raw.trim();
    if let Some(idx) = s.find("://") {
        s = &s[idx + 3..];
        s = s.split(['/', '?', '#']).next().unwrap_or(s);
        if let Some(rest) = s.strip_prefix('[') {
            if let Some(end) = rest.find(']') {
                return rest[..end].to_owned();
            }
        }
        if s.matches(':').count() == 1 {
            return s.split(':').next().unwrap_or(s).to_owned();
        }
        return s.to_owned();
    }
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let inner = &rest[..end];
            let tail = &rest[end + 1..];
            if let Some(cidr) = tail.strip_prefix('/') {
                return format!("{inner}/{cidr}");
            }
            return inner.to_owned();
        }
    }
    s.to_owned()
}

impl ScanRequest {
    /// Normalized address-family selector: `"ipv6"` or `"ipv4"` (default).
    pub fn family_label(&self) -> &str {
        match self.ip_family.as_deref().map(str::trim) {
            Some(v) if v.eq_ignore_ascii_case("ipv6") || v == "6" => "ipv6",
            _ => "ipv4",
        }
    }

    /// True when IPv6 scan mode is selected.
    pub fn is_ipv6(&self) -> bool {
        self.family_label() == "ipv6"
    }

    /// Splits and normalizes the targets textarea into target strings.
    pub fn targets(&self) -> Vec<String> {
        split_list(&self.targets)
            .into_iter()
            .map(|t| clean_target_token(&t))
            .filter(|t| !t.is_empty())
            .collect()
    }
}

/// Validates address family consistency between `ip_family` and explicit
/// IP / CIDR targets (hostnames and files are filtered after resolution).
pub fn validate_targets_for_family(request: &ScanRequest) -> Result<(), String> {
    use cidr_utils::cidr::IpInet;
    use std::net::IpAddr;

    if let Some(raw) = request.ip_family.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let lower = raw.to_ascii_lowercase();
        if !matches!(lower.as_str(), "ipv4" | "ipv6" | "4" | "6") {
            return Err(format!("未知 IP 协议模式 ip_family={raw:?}，应为 ipv4 或 ipv6"));
        }
    }

    let want_v6 = request.is_ipv6();
    for token in request.targets() {
        // Local target-list files are expanded later; their contents are filtered by family.
        if std::path::Path::new(&token).is_file() {
            continue;
        }
        if let Ok(ip) = IpAddr::from_str(&token) {
            if want_v6 && ip.is_ipv4() {
                return Err(format!(
                    "IPv6 模式下包含 IPv4 目标 {token}，请移除该目标或切换回 IPv4 模式"
                ));
            }
            if !want_v6 && ip.is_ipv6() {
                return Err(format!(
                    "检测到 IPv6 目标 {token}，当前为 IPv4 模式，请切换到 IPv6 模式后扫描"
                ));
            }
        } else if let Ok(net) = IpInet::from_str(&token) {
            if want_v6 && net.is_ipv4() {
                return Err(format!(
                    "IPv6 模式下包含 IPv4 网段 {token}，请移除该网段或切换回 IPv4 模式"
                ));
            }
            if !want_v6 && net.is_ipv6() {
                return Err(format!(
                    "检测到 IPv6 网段 {token}，当前为 IPv4 模式，请切换到 IPv6 模式后扫描"
                ));
            }
            if net.is_ipv6() && net.network_length() < MIN_IPV6_CIDR_PREFIX {
                return Err(format!(
                    "IPv6 网段 {token} 包含地址过多（IPv6 网段限 /{MIN_IPV6_CIDR_PREFIX}～/128，避免 /64 等大网段无法展开），请缩小网段或直接指定 IPv6 地址"
                ));
            }
        }
    }
    Ok(())
}

/// The default timeout for `POST /api/proxy/test`.
pub const DEFAULT_PROXY_TEST_TIMEOUT_MS: u64 = 3_000;
/// Accepted range for `timeout_ms` in `POST /api/proxy/test`.
pub const MIN_PROXY_TEST_TIMEOUT_MS: u64 = 500;
pub const MAX_PROXY_TEST_TIMEOUT_MS: u64 = 10_000;

/// The body of `POST /api/proxy/test`: a proxy URL, an optional target to ask
/// the proxy to connect to, and an optional timeout for the whole test.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ProxyTestRequest {
    pub url: String,
    pub target: Option<String>,
    pub timeout_ms: Option<u64>,
}

impl ProxyTestRequest {
    /// Validates the proxy URL and timeout. `target` is returned trimmed but
    /// unresolved, because resolving it may need async DNS in the handler.
    ///
    /// # Errors
    ///
    /// Returns a message when the URL is empty or invalid, or the timeout is
    /// outside the accepted range.
    pub fn parse(&self) -> Result<(ProxyUrl, Option<String>, Duration), String> {
        let text = self.url.trim();
        if text.is_empty() {
            return Err("url: 代理地址不能为空".to_owned());
        }
        let url: ProxyUrl = text.parse().map_err(|e: String| format!("url: {e}"))?;
        let timeout_ms = self.timeout_ms.unwrap_or(DEFAULT_PROXY_TEST_TIMEOUT_MS);
        if !(MIN_PROXY_TEST_TIMEOUT_MS..=MAX_PROXY_TEST_TIMEOUT_MS).contains(&timeout_ms) {
            return Err(format!(
                "timeout_ms 必须在 {MIN_PROXY_TEST_TIMEOUT_MS} 到 {MAX_PROXY_TEST_TIMEOUT_MS} 之间"
            ));
        }
        let target = self
            .target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        Ok((url, target, Duration::from_millis(timeout_ms)))
    }
}

/// Maps the web form onto the CLI's [`Opts`]. The scanner and its options are
/// built from this, never from raw form data.
///
/// # Errors
///
/// Returns a human-readable message when a field is out of range or cannot be
/// parsed. It never panics on user input.
pub fn build_opts(request: &ScanRequest) -> Result<Opts, String> {
    let addresses = request.targets();
    if addresses.is_empty() {
        return Err("no targets: enter at least one IP, CIDR or hostname".to_owned());
    }
    validate_targets_for_family(request)?;

    let ports = match request.ports.as_deref() {
        Some(text) if !text.trim().is_empty() => Some(input::parse_ports(text)?),
        _ => None,
    };
    let range = if ports.is_none() {
        Some(PortRanges(vec![(1, 65_535)]))
    } else {
        None
    };

    let exclude_ports = match request.exclude_ports.as_deref() {
        Some(text) if !text.trim().is_empty() => Some(input::parse_ports(text)?),
        _ => None,
    };

    let batch_size = request.batch_size.unwrap_or(DEFAULT_BATCH_SIZE);
    if !(1..=65_535).contains(&batch_size) {
        return Err("batch_size must be between 1 and 65535".to_owned());
    }
    let timeout = request.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
    if !(1..=600_000).contains(&timeout) {
        return Err("timeout_ms must be between 1 and 600000".to_owned());
    }
    let tries = request.tries.unwrap_or(DEFAULT_TRIES);
    if !(1..=10).contains(&tries) {
        return Err("tries must be between 1 and 10".to_owned());
    }

    let scan_order = match request.scan_order.as_deref().unwrap_or("serial") {
        "serial" => ScanOrder::Serial,
        "random" => ScanOrder::Random,
        other => {
            return Err(format!(
                "unknown scan_order {other:?}; expected serial or random"
            ));
        }
    };
    let scan_type = match request.scan_type.as_deref().unwrap_or("connect") {
        "connect" => ScanType::Connect,
        "syn" => ScanType::Syn,
        other => {
            return Err(format!(
                "unknown scan_type {other:?}; expected connect or syn"
            ));
        }
    };
    let scripts = match request.scripts.as_deref().unwrap_or("none") {
        "default" => ScriptsRequired::Default,
        "custom" => ScriptsRequired::Custom,
        "none" => ScriptsRequired::None,
        other => {
            return Err(format!(
                "unknown scripts {other:?}; expected default, custom or none"
            ));
        }
    };

    if request.ulimit == Some(0) {
        return Err("ulimit must be at least 1".to_owned());
    }
    if request.scripts_parallel == Some(0) {
        return Err("scripts_parallel must be at least 1".to_owned());
    }
    let stop_after = match request.stop_after {
        Some(0) => return Err("stop_after must be at least 1".to_owned()),
        Some(n) => std::num::NonZeroUsize::new(n),
        None => None,
    };

    let exclude_addresses = request
        .exclude_addresses
        .as_deref()
        .map(split_list)
        .map(|items| {
            items
                .into_iter()
                .map(|t| clean_target_token(&t))
                .filter(|t| !t.is_empty())
                .collect::<Vec<_>>()
        })
        .filter(|items| !items.is_empty());
    let proxy = match request.proxy.as_deref() {
        Some(text) if !text.trim().is_empty() => Some(text.trim().parse::<ProxyUrl>()?),
        _ => None,
    };
    if proxy.is_some() && scan_type == ScanType::Syn {
        return Err("SYN 扫描不支持代理，请改用 TCP connect 或关闭代理".to_owned());
    }

    Ok(Opts {
        addresses,
        ports,
        range,
        greppable: false,
        batch_size,
        timeout,
        tries,
        ulimit: request.ulimit,
        adaptive: request.adaptive.unwrap_or(false),
        scan_order,
        scan_type,
        scripts,
        scripts_config: request.scripts_config.as_deref().map(PathBuf::from),
        scripts_parallel: request.scripts_parallel.unwrap_or(DEFAULT_SCRIPTS_PARALLEL),
        scripts_timeout: request.scripts_timeout.unwrap_or(0),
        scripts_output: ScriptsOutput::Text,
        nse: request.nse.clone(),
        nse_args: request.nse_args.clone(),
        nse_path: request.nse_path.as_deref().map(PathBuf::from),
        nse_list: false,
        host_group: request.host_group,
        top: request.top.unwrap_or(false),
        // UDP is scanned as its own phase with its own port list; see
        // [`build_udp_opts`]. These opts always describe the TCP phase.
        udp: false,
        closed: request.closed.unwrap_or(false),
        interval: request.interval_ms.unwrap_or(0),
        stop_after,
        proxy,
        exclude_ports,
        exclude_addresses,
        resolver: request.resolver.clone(),
        ..Opts::default()
    })
}

/// Builds the options for the UDP phase. Returns `Ok(None)` when UDP scanning
/// is off. The UDP phase uses the same targets and timing options as the TCP
/// phase, but its own `udp_ports` list and never runs scripts or reports
/// closed ports.
///
/// # Errors
///
/// Returns a message when UDP is enabled without a valid `udp_ports` list.
pub fn build_udp_opts(request: &ScanRequest, base: &Opts) -> Result<Option<Opts>, String> {
    if !request.udp.unwrap_or(false) {
        return Ok(None);
    }
    if base.proxy.is_some() {
        return Err("UDP 扫描不支持代理，请关闭 UDP 扫描或代理".to_owned());
    }
    let text = request.udp_ports.as_deref().unwrap_or("").trim();
    if text.is_empty() {
        return Err("udp_ports: UDP 扫描需要填写 UDP 端口列表".to_owned());
    }
    let ports = input::parse_ports(text).map_err(|e| format!("udp_ports: {e}"))?;
    let mut opts = base.clone();
    opts.udp = true;
    opts.ports = Some(ports);
    opts.range = None;
    opts.closed = false;
    opts.scan_type = ScanType::Connect;
    Ok(Some(opts))
}

/// True when the parsed port list covers every port from 1 to 65535, i.e. the
/// explicit full list a user may paste into the form.
fn is_full_port_list(ports: &[u16]) -> bool {
    ports.len() == usize::from(u16::MAX) && ports.contains(&1) && ports.contains(&u16::MAX)
}

/// Compresses an explicit 1..65535 list back to `1-65535` for display, so the
/// command line stays copy-pasteable (a 380 KB `-p` argument would exceed the
/// OS limit for a single argument).
fn display_ports(text: &str) -> String {
    match input::parse_ports(text) {
        Ok(ports) if is_full_port_list(&ports) => "1-65535".to_owned(),
        _ => text.to_owned(),
    }
}

/// The equivalent `rustscan ...` command line for the current form, so the GUI
/// can teach the CLI. Built from the same request and the same defaults as
/// [`build_opts`]. With UDP enabled this returns two lines: the TCP phase and
/// the UDP phase.
pub fn command_line(request: &ScanRequest) -> String {
    let tcp_ports = request
        .ports
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty());
    let tcp = command_line_for(
        request,
        tcp_ports,
        false,
        request.closed.unwrap_or(false),
        request.scripts.as_deref().unwrap_or("none"),
    );
    if !request.udp.unwrap_or(false) {
        return tcp;
    }
    let udp_ports = request
        .udp_ports
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty());
    let udp = command_line_for(request, udp_ports, true, false, "none");
    format!("{tcp}\n{udp}")
}

fn command_line_for(
    request: &ScanRequest,
    ports: Option<&str>,
    udp: bool,
    closed: bool,
    scripts: &str,
) -> String {
    let mut parts: Vec<String> = vec!["rustscan".to_owned()];

    parts.push("-a".to_owned());
    parts.push(quote(&request.targets().join(",")));

    if let Some(ports) = ports {
        parts.push("-p".to_owned());
        parts.push(quote(&display_ports(ports)));
    }
    if let Some(exclude) = request
        .exclude_ports
        .as_deref()
        .filter(|p| !p.trim().is_empty())
    {
        parts.push("-e".to_owned());
        parts.push(quote(exclude.trim()));
    }

    let batch_size = request.batch_size.unwrap_or(DEFAULT_BATCH_SIZE);
    parts.push("-b".to_owned());
    parts.push(batch_size.to_string());
    let timeout = request.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
    parts.push("-t".to_owned());
    parts.push(timeout.to_string());
    let tries = request.tries.unwrap_or(DEFAULT_TRIES);
    parts.push("--tries".to_owned());
    parts.push(tries.to_string());

    let scan_order = request.scan_order.as_deref().unwrap_or("serial");
    parts.push("--scan-order".to_owned());
    parts.push(scan_order.to_owned());
    if !udp {
        let scan_type = request.scan_type.as_deref().unwrap_or("connect");
        parts.push("--scan-type".to_owned());
        parts.push(scan_type.to_owned());
    }

    if udp {
        parts.push("--udp".to_owned());
    }
    if request.top.unwrap_or(false) {
        parts.push("--top".to_owned());
    }
    if closed {
        parts.push("--closed".to_owned());
    }
    if !udp && request.adaptive.unwrap_or(false) {
        parts.push("--adaptive".to_owned());
    }

    if let Some(interval) = request.interval_ms.filter(|n| *n > 0) {
        parts.push("--interval".to_owned());
        parts.push(interval.to_string());
    }
    if let Some(n) = request.stop_after.filter(|n| *n > 0) {
        parts.push("--stop-after".to_owned());
        parts.push(n.to_string());
    }
    if let Some(hosts) = request.host_group {
        parts.push("--host-group".to_owned());
        parts.push(hosts.to_string());
    }
    if let Some(ulimit) = request.ulimit {
        parts.push("--ulimit".to_owned());
        parts.push(ulimit.to_string());
    }
    if let Some(resolver) = request.resolver.as_deref().filter(|s| !s.trim().is_empty()) {
        parts.push("--resolver".to_owned());
        parts.push(quote(resolver.trim()));
    }
    if let Some(exclude) = request
        .exclude_addresses
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        parts.push("-x".to_owned());
        parts.push(quote(exclude.trim()));
    }
    if !udp {
        if let Some(proxy) = request.proxy.as_deref().filter(|s| !s.trim().is_empty()) {
            parts.push("--proxy".to_owned());
            parts.push(quote(proxy.trim()));
        }
    }

    if scripts != "default" {
        parts.push("--scripts".to_owned());
        parts.push(scripts.to_owned());
    }
    if !udp {
        if let Some(config) = request
            .scripts_config
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            parts.push("--scripts-config".to_owned());
            parts.push(quote(config.trim()));
        }
        if let Some(parallel) = request
            .scripts_parallel
            .filter(|n| *n != DEFAULT_SCRIPTS_PARALLEL)
        {
            parts.push("--scripts-parallel".to_owned());
            parts.push(parallel.to_string());
        }
        if let Some(timeout) = request.scripts_timeout.filter(|n| *n > 0) {
            parts.push("--scripts-timeout".to_owned());
            parts.push(timeout.to_string());
        }
        if let Some(nse) = request.nse.as_deref().filter(|s| !s.trim().is_empty()) {
            parts.push("--nse".to_owned());
            parts.push(quote(nse.trim()));
        }
        if let Some(args) = request.nse_args.as_deref().filter(|s| !s.trim().is_empty()) {
            parts.push("--nse-args".to_owned());
            parts.push(quote(args.trim()));
        }
        if let Some(path) = request.nse_path.as_deref().filter(|s| !s.trim().is_empty()) {
            parts.push("--nse-path".to_owned());
            parts.push(quote(path.trim()));
        }
    }

    parts.join(" ")
}

/// Quotes one command-line argument if it contains spaces or quotes.
fn quote(arg: &str) -> String {
    if arg.contains(char::is_whitespace) || arg.contains('"') {
        format!("\"{}\"", arg.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        arg.to_owned()
    }
}

/// Splits a textarea value on commas, newlines and carriage returns.
fn split_list(text: &str) -> Vec<String> {
    text.split([',', '\n', '\r'])
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn generate_id() -> String {
    format!(
        "{}-{}",
        now_ms(),
        ID_COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

/// What a scan is doing right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanStatus {
    Queued,
    Running,
    Finished,
    Failed,
    Cancelled,
}

impl ScanStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Finished => "finished",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Finished | Self::Failed | Self::Cancelled)
    }

    pub fn from_label(text: &str) -> Option<Self> {
        match text {
            "queued" => Some(Self::Queued),
            "running" => Some(Self::Running),
            "finished" => Some(Self::Finished),
            "failed" => Some(Self::Failed),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

/// Which stage of the scan is running now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanPhase {
    Resolving,
    Scanning,
    Scripts,
    Done,
}

impl ScanPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Resolving => "resolving",
            Self::Scanning => "scanning",
            Self::Scripts => "scripts",
            Self::Done => "done",
        }
    }

    pub fn from_label(text: &str) -> Option<Self> {
        match text {
            "resolving" => Some(Self::Resolving),
            "scanning" => Some(Self::Scanning),
            "scripts" => Some(Self::Scripts),
            "done" => Some(Self::Done),
            _ => None,
        }
    }
}

/// One line of the live log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanEvent {
    pub at: u64,
    pub level: String,
    pub text: String,
}

/// One open port found on a host, tagged with the protocol it was found on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenPort {
    pub port: u16,
    /// `"tcp"` or `"udp"`.
    pub protocol: String,
}

/// Everything the scan found on one host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostResult {
    pub ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    pub open_ports: Vec<OpenPort>,
    pub closed_ports: Vec<u16>,
    /// True once every port of this host has been scanned.
    pub done: bool,
    /// Monotonic state version for delta SSE frames; never sent over JSON.
    #[serde(skip)]
    pub version: u64,
}

/// Incremental update pushed over SSE. Only hosts changed since `seq` and
/// events newer than the client's cursor are included, so per-tick cost stays
/// proportional to new findings rather than total scan size.
#[derive(Debug, Clone, Serialize)]
pub struct DeltaSnapshot {
    pub id: String,
    pub title: String,
    pub starred: bool,
    pub command: String,
    /// State version cursor for the next frame.
    pub seq: u64,
    /// Event sequence cursor for the next frame.
    pub event_seq: u64,
    pub status: String,
    pub phase: String,
    pub hosts_total: usize,
    pub hosts_done: usize,
    pub open_ports_total: usize,
    pub ports_scanned: usize,
    pub ports_total: usize,
    pub started_at: Option<u64>,
    pub finished_at: Option<u64>,
    pub duration_ms: Option<u64>,
    pub error: Option<String>,
    pub hosts: Vec<HostResult>,
    pub events: Vec<ScanEvent>,
    /// True when older events fell out of the ring buffer before delivery;
    /// clients should clear their log view before appending `events`.
    pub events_reset: bool,
    pub done: bool,
}

/// A point-in-time view of one scan, sent over the JSON API and SSE.
#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    pub id: String,
    pub status: String,
    pub phase: String,
    pub hosts_total: usize,
    pub hosts_done: usize,
    pub open_ports_total: usize,
    pub ports_scanned: usize,
    pub ports_total: usize,
    pub resolved_targets: Vec<String>,
    pub started_at: Option<u64>,
    pub finished_at: Option<u64>,
    pub duration_ms: Option<u64>,
    pub command: String,
    pub error: Option<String>,
    pub warnings: Vec<String>,
    pub hosts: Vec<HostResult>,
    pub events: Vec<ScanEvent>,
}

/// A short form of one scan for the scan list endpoint.
#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub id: String,
    pub status: String,
    pub phase: String,
    pub hosts_total: usize,
    pub hosts_done: usize,
    pub open_ports_total: usize,
    pub started_at: Option<u64>,
    pub finished_at: Option<u64>,
    pub duration_ms: Option<u64>,
    pub command: String,
}

/// Summary row used by the unified records list and PATCH responses.
#[derive(Debug, Clone, Serialize)]
pub struct RunSummary {
    pub id: String,
    pub title: String,
    pub starred: bool,
    pub status: String,
    pub phase: String,
    pub targets: Vec<String>,
    pub targets_total: usize,
    pub targets_label: String,
    pub ports_label: String,
    pub hosts_total: usize,
    pub hosts_done: usize,
    pub open_ports_total: usize,
    pub has_previous: bool,
    pub ports_scanned: usize,
    pub ports_total: usize,
    pub preview_ports: Vec<OpenPort>,
    pub created_at: u64,
    pub started_at: Option<u64>,
    pub finished_at: Option<u64>,
    pub duration_ms: Option<u64>,
    pub command: String,
    pub error: Option<String>,
}

/// Full persisted record detail for the right-hand workbench panel.
#[derive(Debug, Clone, Serialize)]
pub struct RunDetail {
    #[serde(flatten)]
    pub summary: RunSummary,
    pub params: ScanRequest,
    pub warnings: Vec<String>,
    pub hosts: Vec<HostResult>,
    pub events: Vec<ScanEvent>,
    pub closed_ports_included: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunStats {
    pub total: usize,
    pub starred: usize,
    pub running: usize,
    pub queued: usize,
    pub disk_bytes: u64,
    pub data_dir: String,
    pub max_unstarred: usize,
}

/// Validation errors surfaced to HTTP handlers without coupling models to axum.
#[derive(Debug)]
pub enum RecordError {
    NotFound,
    Conflict(String),
    BadRequest(String),
}

/// Validates and normalizes a task title (trimmed, 1..80 characters).
pub fn validate_title(title: &str) -> Result<String, String> {
    let trimmed = title.trim();
    if trimmed.is_empty() {
        return Err("任务名称不能为空".to_owned());
    }
    if trimmed.chars().count() > 80 {
        return Err("任务名称不能超过 80 个字符".to_owned());
    }
    Ok(trimmed.to_owned())
}

fn ports_label_for(params: &ScanRequest) -> String {
    if params.top.unwrap_or(false) {
        return "Top 100".to_owned();
    }
    match params.ports.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(text) if text.chars().count() > 18 => "自定义端口".to_owned(),
        Some(text) => text.to_owned(),
        None => "全端口".to_owned(),
    }
}

/// Same default title rule as the frontend smart prefill.
pub fn default_title(params: &ScanRequest) -> String {
    let tokens = params.targets();
    let count = tokens.len();
    let first = tokens.first().map(String::as_str).unwrap_or("未命名扫描");
    let label = ports_label_for(params);
    let raw = if count > 1 {
        format!("{first} 等{count}个 · {label}")
    } else {
        format!("{first} · {label}")
    };
    raw.chars().take(80).collect()
}

/// One scan and everything the runner has reported about it.
pub struct Scan {
    pub id: String,
    pub title: String,
    pub starred: bool,
    pub created_at: u64,
    pub params: ScanRequest,
    pub result_loaded: bool,
    pub has_previous: bool,
    pub status: ScanStatus,
    pub phase: ScanPhase,
    pub command: String,
    pub hosts_total: usize,
    pub hosts_done: usize,
    pub open_ports_total: usize,
    /// Updated atomically without taking the scan mutex on closed ports.
    pub ports_scanned: Arc<AtomicUsize>,
    pub ports_total: usize,
    pub resolved_targets: Vec<String>,
    pub started_at: Option<u64>,
    pub finished_at: Option<u64>,
    pub error: Option<String>,
    pub warnings: Vec<String>,
    pub hosts: Vec<HostResult>,
    /// O(1) index from `ip` string to its position in `hosts`.
    pub host_index: HashMap<String, usize>,
    pub events: VecDeque<ScanEvent>,
    /// Monotonic version of `hosts` content (not scalar counters).
    pub version: u64,
    /// Total events ever recorded (including ones evicted from `events`).
    pub event_seq: u64,
    pub stop: Arc<AtomicBool>,
}

/// Locks a scan, recovering from poisoning so one panicking thread cannot
/// freeze the UI or the SSE stream.
pub fn lock(scan: &Mutex<Scan>) -> MutexGuard<'_, Scan> {
    scan.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Scan {
    pub fn new(id: String, command: String) -> Self {
        Self {
            id,
            title: String::new(),
            starred: false,
            created_at: now_ms(),
            params: ScanRequest::default(),
            result_loaded: true,
            has_previous: false,
            command,
            status: ScanStatus::Queued,
            phase: ScanPhase::Resolving,
            hosts_total: 0,
            hosts_done: 0,
            open_ports_total: 0,
            ports_scanned: Arc::new(AtomicUsize::new(0)),
            ports_total: 0,
            resolved_targets: Vec::new(),
            started_at: None,
            finished_at: None,
            error: None,
            warnings: Vec::new(),
            hosts: Vec::new(),
            host_index: HashMap::new(),
            events: VecDeque::new(),
            version: 0,
            event_seq: 0,
            stop: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn add_event(&mut self, level: &str, text: impl Into<String>) {
        self.event_seq = self.event_seq.saturating_add(1);
        self.events.push_back(ScanEvent {
            at: now_ms(),
            level: level.to_owned(),
            text: text.into(),
        });
        if self.events.len() > MAX_EVENTS {
            self.events.pop_front();
        }
    }

    /// Marks one host as changed and advances the state version cursor.
    pub fn touch_host(&mut self, index: usize) -> u64 {
        self.version = self.version.saturating_add(1);
        self.hosts[index].version = self.version;
        self.version
    }

    pub fn duration_ms(&self) -> Option<u64> {
        self.started_at.map(|start| {
            self.finished_at
                .unwrap_or_else(now_ms)
                .saturating_sub(start)
        })
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            id: self.id.clone(),
            status: self.status.as_str().to_owned(),
            phase: self.phase.as_str().to_owned(),
            hosts_total: self.hosts_total,
            hosts_done: self.hosts_done,
            open_ports_total: self.open_ports_total,
            ports_scanned: self.ports_scanned.load(Ordering::Relaxed),
            ports_total: self.ports_total,
            resolved_targets: self.resolved_targets.clone(),
            started_at: self.started_at,
            finished_at: self.finished_at,
            duration_ms: self.duration_ms(),
            command: self.command.clone(),
            error: self.error.clone(),
            warnings: self.warnings.clone(),
            hosts: self.hosts.clone(),
            events: self.events.iter().cloned().collect(),
        }
    }

    /// Builds an incremental frame for a client that last saw `since_version`
    /// and `since_event_seq`. Never clones unchanged hosts or old events.
    pub fn delta_since(&self, since_version: u64, since_event_seq: u64) -> DeltaSnapshot {
        let hosts = self
            .hosts
            .iter()
            .filter(|host| host.version > since_version)
            .cloned()
            .collect();

        let buffered = self.events.len() as u64;
        let first_seq = self.event_seq.saturating_sub(buffered);
        let events_reset = since_event_seq > 0 && first_seq > since_event_seq;
        let skip = if first_seq >= since_event_seq {
            0
        } else {
            (since_event_seq - first_seq).min(buffered) as usize
        };
        let events = self.events.iter().skip(skip).cloned().collect();

        DeltaSnapshot {
            id: self.id.clone(),
            title: self.title.clone(),
            starred: self.starred,
            command: self.command.clone(),
            seq: self.version,
            event_seq: self.event_seq,
            status: self.status.as_str().to_owned(),
            phase: self.phase.as_str().to_owned(),
            hosts_total: self.hosts_total,
            hosts_done: self.hosts_done,
            open_ports_total: self.open_ports_total,
            ports_scanned: self.ports_scanned.load(Ordering::Relaxed),
            ports_total: self.ports_total,
            started_at: self.started_at,
            finished_at: self.finished_at,
            duration_ms: self.duration_ms(),
            error: self.error.clone(),
            hosts,
            events,
            events_reset,
            done: self.status.is_terminal(),
        }
    }

    pub fn to_summary(&self) -> RunSummary {
        let tokens = self.params.targets();
        let targets_total = tokens.len();
        let targets_label = match tokens.first() {
            None => "—".to_owned(),
            Some(first) if targets_total == 1 => first.clone(),
            Some(first) => format!("{first} 等 {targets_total} 个目标"),
        };
        let mut preview_ports: Vec<OpenPort> = Vec::new();
        'outer: for host in &self.hosts {
            for port in &host.open_ports {
                if !preview_ports.iter().any(|p| p.port == port.port && p.protocol == port.protocol) {
                    preview_ports.push(port.clone());
                    if preview_ports.len() >= 12 {
                        break 'outer;
                    }
                }
            }
        }
        RunSummary {
            id: self.id.clone(),
            title: if self.title.trim().is_empty() {
                default_title(&self.params)
            } else {
                self.title.clone()
            },
            starred: self.starred,
            status: self.status.as_str().to_owned(),
            phase: self.phase.as_str().to_owned(),
            targets: tokens.into_iter().take(10).collect(),
            targets_total,
            targets_label,
            ports_label: ports_label_for(&self.params),
            hosts_total: self.hosts_total,
            hosts_done: self.hosts_done,
            open_ports_total: self.open_ports_total,
            has_previous: self.has_previous,
            ports_scanned: self.ports_scanned.load(Ordering::Relaxed),
            ports_total: self.ports_total,
            preview_ports,
            created_at: self.created_at,
            started_at: self.started_at,
            finished_at: self.finished_at,
            duration_ms: self.duration_ms(),
            command: self.command.clone(),
            error: self.error.clone(),
        }
    }

    pub fn to_detail(&self, include_closed: bool) -> RunDetail {
        let mut hosts = self.hosts.clone();
        if !include_closed {
            for host in &mut hosts {
                host.closed_ports.clear();
            }
        }
        RunDetail {
            summary: self.to_summary(),
            params: self.params.clone(),
            warnings: self.warnings.clone(),
            hosts,
            events: self.events.iter().cloned().collect(),
            closed_ports_included: include_closed,
        }
    }

    pub fn summary(&self) -> Summary {
        Summary {
            id: self.id.clone(),
            status: self.status.as_str().to_owned(),
            phase: self.phase.as_str().to_owned(),
            hosts_total: self.hosts_total,
            hosts_done: self.hosts_done,
            open_ports_total: self.open_ports_total,
            started_at: self.started_at,
            finished_at: self.finished_at,
            duration_ms: self.duration_ms(),
            command: self.command.clone(),
        }
    }
}

/// A queued port-scanning job handed to a scan thread once a slot frees up.
pub struct QueuedJob {
    pub id: String,
    pub opts: Opts,
    pub udp_opts: Option<Opts>,
}

/// Releases a port-scanning slot at most once (on Scripts phase or thread exit).
pub struct PortSlotGuard {
    manager: Arc<ScanManager>,
    released: AtomicBool,
}

impl PortSlotGuard {
    pub(crate) fn new(manager: Arc<ScanManager>) -> Self {
        Self {
            manager,
            released: AtomicBool::new(false),
        }
    }

    pub fn release(&self) {
        if !self.released.swap(true, Ordering::Relaxed) {
            self.manager.release_port_slot();
        }
    }
}

impl Drop for PortSlotGuard {
    fn drop(&mut self) {
        self.release();
    }
}

#[derive(Debug, Clone, Default)]
pub struct RunQuery {
    pub q: Option<String>,
    pub port: Option<u16>,
    pub status: Option<String>,
    pub starred: Option<bool>,
    pub limit: usize,
    pub offset: usize,
}

fn lock_t<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Registry of scan records plus the background execution queue and disk store.
///
/// Lock discipline: never hold more than one of `scans` / `order` / `queue` locks
/// at a time, and never lock a `Scan` mutex while holding a manager lock. Snapshot
/// Arc clones first, then read locks on `Scan`.
pub struct ScanManager {
    scans: Mutex<HashMap<String, Arc<Mutex<Scan>>>>,
    order: Mutex<VecDeque<String>>,
    queue: Mutex<VecDeque<QueuedJob>>,
    wake: Condvar,
    active_ports: AtomicUsize,
    pub max_concurrent_scans: AtomicUsize,
    store: Option<Arc<store::Store>>,
    /// Serializes (snapshot + disk write) and directory deletion so an in-flight
    /// persist cannot overwrite a newer PATCH or resurrect a deleted run.
    persist_gate: Mutex<()>,
}

impl Default for ScanManager {
    fn default() -> Self {
        Self {
            scans: Mutex::new(HashMap::new()),
            order: Mutex::new(VecDeque::new()),
            queue: Mutex::new(VecDeque::new()),
            wake: Condvar::new(),
            active_ports: AtomicUsize::new(0),
            max_concurrent_scans: AtomicUsize::new(1),
            store: None,
            persist_gate: Mutex::new(()),
        }
    }
}

impl ScanManager {
    /// Creates a persistent manager, reloads existing records and starts the
    /// queue/persistence engine thread.
    pub fn with_store(
        store: Arc<store::Store>,
        max_concurrent_scans: usize,
    ) -> Arc<Self> {
        let manager = Arc::new(Self {
            max_concurrent_scans: AtomicUsize::new(max_concurrent_scans.max(1)),
            store: Some(Arc::clone(&store)),
            ..Self::default()
        });

        let metas = store.load_metas();
        for meta in metas {
            let interrupted = matches!(meta.status.as_str(), "queued" | "running");
            let id = meta.id.clone();
            let scan = Arc::new(Mutex::new(store.into_scan(meta)));
            {
                let mut map = lock_t(&manager.scans);
                map.insert(id.clone(), Arc::clone(&scan));
            }
            {
                let mut order = lock_t(&manager.order);
                if !order.contains(&id) {
                    order.push_back(id);
                }
            }
            if interrupted {
                manager.persist_full_arc(&scan);
            }
        }
        manager.auto_retention();
        manager.start_engine();
        manager
    }

    fn ordered_arcs(&self) -> Vec<(String, Arc<Mutex<Scan>>)> {
        let (order_snap, map_snap) = {
            let order = lock_t(&self.order).clone();
            let map = lock_t(&self.scans).clone();
            (order, map)
        };
        order_snap
            .into_iter()
            .filter_map(|id| map_snap.get(&id).map(|arc| (id.clone(), Arc::clone(arc))))
            .collect()
    }

    /// Registers an in-memory scan without queueing (used by legacy unit tests).
    pub fn create(&self, command: String) -> Arc<Mutex<Scan>> {
        let scan = Arc::new(Mutex::new(Scan::new(generate_id(), command)));
        let id = lock(&scan).id.clone();
        {
            let mut scans = lock_t(&self.scans);
            scans.insert(id.clone(), Arc::clone(&scan));
        }
        lock_t(&self.order).push_back(id);
        scan
    }

    pub fn get(&self, id: &str) -> Option<Arc<Mutex<Scan>>> {
        lock_t(&self.scans).get(id).cloned()
    }

    /// Creates a queued scan record from validated options and wakes the queue.
    pub fn submit(
        &self,
        request: ScanRequest,
        opts: Opts,
        udp_opts: Option<Opts>,
    ) -> Arc<Mutex<Scan>> {
        let id = loop {
            let candidate = generate_id();
            if self.get(&candidate).is_none() {
                break candidate;
            }
        };
        let title = request
            .title
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .and_then(|t| validate_title(t).ok())
            .unwrap_or_else(|| default_title(&request));
        let command = command_line(&request);

        let mut model = Scan::new(id.clone(), command);
        model.title = title;
        model.params = request;
        model.status = ScanStatus::Queued;
        model.phase = ScanPhase::Resolving;
        model.add_event("info", "任务已创建，进入执行队列。");
        let scan = Arc::new(Mutex::new(model));

        {
            let mut scans = lock_t(&self.scans);
            scans.insert(id.clone(), Arc::clone(&scan));
        }
        lock_t(&self.order).push_back(id.clone());
        {
            let mut q = lock_t(&self.queue);
            q.push_back(QueuedJob {
                id,
                opts,
                udp_opts,
            });
        }
        self.wake.notify_all();
        self.persist_full_arc(&scan);
        scan
    }

    fn start_engine(self: &Arc<Self>) {
        let manager = Arc::clone(self);
        let launched = thread::Builder::new()
            .name("rustscan-gui-engine".to_owned())
            .spawn(move || {
                let mut last_meta = Instant::now();
                let mut last_result = Instant::now();
                loop {
                    let next_job = {
                        let mut q = lock_t(&manager.queue);
                        if manager.active_ports.load(Ordering::Relaxed)
                            < manager.max_concurrent_scans.load(Ordering::Relaxed)
                        {
                            q.pop_front()
                        } else {
                            None
                        }
                    };

                    if let Some(job) = next_job {
                        let scan_opt = manager.get(&job.id);
                        let runnable = scan_opt
                            .as_ref()
                            .map(|s| {
                                let g = lock(s);
                                g.status == ScanStatus::Queued
                                    && !g.stop.load(Ordering::Relaxed)
                            })
                            .unwrap_or(false);
                        if let (Some(scan), true) = (scan_opt, runnable) {
                            manager.active_ports.fetch_add(1, Ordering::Relaxed);
                            runner::spawn_queued(
                                scan,
                                job.opts,
                                job.udp_opts,
                                Arc::clone(&manager),
                            );
                        }
                        continue;
                    }

                    manager.flush_due(&mut last_meta, &mut last_result);
                    let q = lock_t(&manager.queue);
                    let wait = manager
                        .wake
                        .wait_timeout(q, Duration::from_millis(200))
                        .unwrap_or_else(|e| e.into_inner());
                    drop(wait);
                }
            });
        if let Err(error) = launched {
            eprintln!("rustscan-gui: failed to start queue engine thread: {error}");
        }
    }

    pub fn release_port_slot(&self) {
        let _ = self
            .active_ports
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| Some(n.saturating_sub(1)));
        self.wake.notify_all();
    }

    fn flush_due(&self, last_meta: &mut Instant, last_result: &mut Instant) {
        let now = Instant::now();
        let do_meta = now.duration_since(*last_meta) >= Duration::from_secs(2);
        let do_result = now.duration_since(*last_result) >= Duration::from_secs(15);
        if !do_meta && !do_result {
            return;
        }
        if do_meta {
            *last_meta = now;
        }
        if do_result {
            *last_result = now;
        }
        let entries = self.ordered_arcs();
        for (_, scan) in entries {
            let active = {
                let g = lock(&scan);
                matches!(g.status, ScanStatus::Queued | ScanStatus::Running)
            };
            if active {
                if do_meta {
                    self.persist_meta_arc(&scan);
                }
                if do_result {
                    self.persist_result_arc(&scan);
                }
            }
        }
    }

    /// Called on the scan thread exit (normal, error, cancel, or panic) so the
    /// terminal state and full result are durably flushed once.
    pub fn on_run_thread_done(&self, scan: &Arc<Mutex<Scan>>) {
        {
            let mut g = lock(scan);
            if !g.status.is_terminal() {
                if g.stop.load(Ordering::Relaxed) {
                    g.status = ScanStatus::Cancelled;
                } else {
                    g.status = ScanStatus::Failed;
                    g.error = Some("扫描线程异常结束".to_owned());
                }
            }
            g.phase = ScanPhase::Done;
            if g.finished_at.is_none() {
                g.finished_at = Some(now_ms());
            }
        }
        self.persist_full_arc(scan);
        self.auto_retention();
        self.wake.notify_all();
    }

    pub fn ensure_result_loaded(&self, scan: &Arc<Mutex<Scan>>) {
        let (already, id) = {
            let g = lock(scan);
            (g.result_loaded, g.id.clone())
        };
        if already {
            return;
        }
        let Some(store) = &self.store else {
            return;
        };
        if let Ok(result) = store.load_result(&id) {
            let mut g = lock(scan);
            if !g.result_loaded {
                g.hosts = result.hosts;
                g.host_index = g
                    .hosts
                    .iter()
                    .enumerate()
                    .map(|(i, h)| (h.ip.clone(), i))
                    .collect();
                g.events = result.events.into();
                g.result_loaded = true;
            }
        }
    }

    fn is_registered(&self, scan: &Arc<Mutex<Scan>>) -> bool {
        let id = lock(scan).id.clone();
        lock_t(&self.scans)
            .get(&id)
            .is_some_and(|cur| Arc::ptr_eq(cur, scan))
    }

    /// Caller must hold `persist_gate`.
    fn write_meta_inner(&self, meta: &store::MetaFile) {
        if let Some(store) = &self.store {
            if let Err(error) = store.save_meta_file(meta) {
                eprintln!("rustscan-gui: failed to write meta.json: {error}");
            }
        }
    }

    /// Caller must hold `persist_gate`.
    fn write_result_inner(&self, id: &str, result: &store::ResultFile) {
        if let Some(store) = &self.store {
            if let Err(error) = store.save_result_file(id, result) {
                eprintln!("rustscan-gui: failed to write result.json: {error}");
            }
        }
    }

    /// Caller must hold `persist_gate`.
    fn persist_full_inner(&self, scan: &Arc<Mutex<Scan>>) {
        if !self.is_registered(scan) {
            return;
        }
        let (meta, result, id) = {
            let g = lock(scan);
            (
                store::MetaFile::from_scan(&g),
                store::ResultFile::from_scan(&g),
                g.id.clone(),
            )
        };
        self.write_meta_inner(&meta);
        self.write_result_inner(&id, &result);
    }

    fn persist_meta_arc(&self, scan: &Arc<Mutex<Scan>>) {
        let _gate = lock_t(&self.persist_gate);
        if !self.is_registered(scan) {
            return;
        }
        let meta = {
            let g = lock(scan);
            store::MetaFile::from_scan(&g)
        };
        self.write_meta_inner(&meta);
    }

    fn persist_result_arc(&self, scan: &Arc<Mutex<Scan>>) {
        let _gate = lock_t(&self.persist_gate);
        if !self.is_registered(scan) {
            return;
        }
        let (id, result) = {
            let g = lock(scan);
            (g.id.clone(), store::ResultFile::from_scan(&g))
        };
        self.write_result_inner(&id, &result);
    }

    pub fn persist_full_arc(&self, scan: &Arc<Mutex<Scan>>) {
        let _gate = lock_t(&self.persist_gate);
        self.persist_full_inner(scan);
    }

    /// Re-queues an existing terminal record in place: keeps its id/title/starred,
    /// archives the previous open-port results as a baseline snapshot, and resets
    /// the record back to `queued`.
    pub fn rerun_in_place(
        &self,
        id: &str,
        opts: Opts,
        udp_opts: Option<Opts>,
    ) -> Result<Arc<Mutex<Scan>>, RecordError> {
        let _gate = lock_t(&self.persist_gate);
        let scan = self.get(id).ok_or(RecordError::NotFound)?;
        let prev_snapshot = {
            let g = lock(&scan);
            if !g.status.is_terminal() {
                return Err(RecordError::Conflict(
                    "该任务正在扫描或排队中，请稍后再重扫或选择新建复扫".to_owned(),
                ));
            }
            let hosts: Vec<HostResult> = g
                .hosts
                .iter()
                .filter(|h| !h.open_ports.is_empty())
                .map(|h| {
                    let mut clone = h.clone();
                    clone.closed_ports.clear();
                    clone
                })
                .collect();
            store::PreviousResult {
                finished_at: g.finished_at,
                duration_ms: g.duration_ms(),
                hosts,
            }
        };

        if let Some(store) = &self.store {
            store.save_previous(id, &prev_snapshot).map_err(|e| {
                RecordError::Conflict(format!("保存上一次结果快照失败：{e}"))
            })?;
        }

        {
            let mut g = lock(&scan);
            // Re-check under lock in case a scan started in between (only via queue,
            // and this record was not queued, so normally unchanged).
            if !g.status.is_terminal() {
                return Err(RecordError::Conflict(
                    "该任务正在扫描或排队中，请稍后再重扫".to_owned(),
                ));
            }
            g.stop = Arc::new(AtomicBool::new(false));
            g.status = ScanStatus::Queued;
            g.phase = ScanPhase::Resolving;
            g.hosts.clear();
            g.host_index.clear();
            g.hosts_total = 0;
            g.hosts_done = 0;
            g.open_ports_total = 0;
            g.ports_scanned.store(0, Ordering::Relaxed);
            g.ports_total = 0;
            g.resolved_targets.clear();
            g.started_at = None;
            g.finished_at = None;
            g.error = None;
            g.warnings.clear();
            g.events.clear();
            g.event_seq = 0;
            g.version = 0;
            g.result_loaded = true;
            g.has_previous = true;
            g.add_event("info", "开始原地复扫：已沿用原参数，上一次结果已保存为对比基线。");
        }

        self.persist_full_inner(&scan);
        {
            let mut q = lock_t(&self.queue);
            q.push_back(QueuedJob {
                id: id.to_owned(),
                opts,
                udp_opts,
            });
        }
        self.wake.notify_all();
        Ok(scan)
    }

    pub fn previous(&self, id: &str) -> Result<Option<store::PreviousResult>, RecordError> {
        if self.get(id).is_none() {
            return Err(RecordError::NotFound);
        }
        let Some(store) = &self.store else {
            return Ok(None);
        };
        Ok(store.load_previous(id).ok())
    }

    /// The last 20 legacy summaries, newest first (for compatibility `/api/scans`).
    pub fn list(&self) -> Vec<Summary> {
        let mut entries = self.ordered_arcs();
        entries.reverse();
        entries
            .into_iter()
            .take(20)
            .map(|(_, s)| lock(&s).summary())
            .collect()
    }

    pub fn list_runs(&self, query: &RunQuery) -> (usize, Vec<RunSummary>) {
        let statuses: Vec<String> = query
            .status
            .as_deref()
            .map(|s| s.split(',').map(|p| p.trim().to_owned()).filter(|p| !p.is_empty()).collect())
            .unwrap_or_default();
        let needle = query.q.as_deref().map(str::trim).unwrap_or("").to_lowercase();
        let entries = self.ordered_arcs();

        if query.port.is_some() {
            for (_, s) in &entries {
                self.ensure_result_loaded(s);
            }
        }

        let mut entries = entries;
        entries.reverse();
        let mut rows: Vec<RunSummary> = Vec::new();
        for (_, s) in entries {
            let g = lock(&s);
            if let Some(starred) = query.starred {
                if g.starred != starred {
                    continue;
                }
            }
            let status_str = g.status.as_str();
            if !statuses.is_empty() && !statuses.iter().any(|st| st == status_str) {
                continue;
            }
            if !needle.is_empty() {
                let title_match = g.title.to_lowercase().contains(&needle);
                let target_match = g.params.targets().join(" ").to_lowercase().contains(&needle);
                let command_match = g.command.to_lowercase().contains(&needle);
                let port_match = query.q.as_deref().map(str::trim).and_then(|q| q.parse::<u16>().ok())
                    .is_some_and(|port_num| {
                        g.hosts.iter().any(|h| h.open_ports.iter().any(|p| p.port == port_num))
                    });
                if !(title_match || target_match || command_match || port_match) {
                    continue;
                }
            }
            if let Some(port_num) = query.port {
                if !g.hosts.iter().any(|h| h.open_ports.iter().any(|p| p.port == port_num)) {
                    continue;
                }
            }
            rows.push(g.to_summary());
        }
        rows.sort_by(|a, b| b.created_at.cmp(&a.created_at).then_with(|| b.id.cmp(&a.id)));
        let total = rows.len();
        let page = rows
            .into_iter()
            .skip(query.offset)
            .take(query.limit.clamp(1, 200))
            .collect();
        (total, page)
    }

    pub fn detail(&self, id: &str, include_closed: bool) -> Result<RunDetail, RecordError> {
        let scan = self.get(id).ok_or(RecordError::NotFound)?;
        self.ensure_result_loaded(&scan);
        let g = lock(&scan);
        Ok(g.to_detail(include_closed))
    }

    pub fn stats(&self) -> RunStats {
        let mut running = 0usize;
        let mut queued = 0usize;
        let mut starred = 0usize;
        let mut total = 0usize;
        for (_, s) in self.ordered_arcs() {
            let g = lock(&s);
            total += 1;
            if g.starred {
                starred += 1;
            }
            match g.status {
                ScanStatus::Running => running += 1,
                ScanStatus::Queued => queued += 1,
                _ => {}
            }
        }
        RunStats {
            total,
            starred,
            running,
            queued,
            disk_bytes: self.store.as_ref().map_or(0, |s| s.disk_bytes()),
            data_dir: self
                .store
                .as_ref()
                .map_or_else(String::new, |s| s.root_dir().to_string_lossy().into_owned()),
            max_unstarred: self.store.as_ref().map_or(300, |s| s.max_unstarred),
        }
    }

    pub fn patch(
        &self,
        id: &str,
        title: Option<String>,
        starred: Option<bool>,
    ) -> Result<RunSummary, RecordError> {
        let clean_title = match title {
            Some(ref t) => Some(validate_title(t).map_err(RecordError::BadRequest)?),
            None => None,
        };
        let scan = self.get(id).ok_or(RecordError::NotFound)?;
        let summary = {
            let mut g = lock(&scan);
            if let Some(t) = clean_title {
                g.params.title = Some(t.clone());
                g.title = t;
            }
            if let Some(st) = starred {
                g.starred = st;
            }
            g.to_summary()
        };
        self.persist_meta_arc(&scan);
        Ok(summary)
    }

    pub fn cancel(&self, id: &str) -> Option<String> {
        let scan = self.get(id)?;
        let status_text = {
            let mut g = lock(&scan);
            if g.status.is_terminal() {
                return Some(g.status.as_str().to_owned());
            }
            g.stop.store(true, Ordering::Relaxed);
            g.status = ScanStatus::Cancelled;
            g.phase = ScanPhase::Done;
            g.finished_at = Some(now_ms());
            g.add_event("warning", "任务已取消（排队或运行中的连接均已停止）。");
            g.status.as_str().to_owned()
        };
        {
            let mut q = lock_t(&self.queue);
            q.retain(|job| job.id != id);
        }
        self.wake.notify_all();
        self.persist_full_arc(&scan);
        Some(status_text)
    }

    fn remove_record(&self, id: &str) {
        self.remove_record_checked(id, false);
    }

    fn remove_record_checked(&self, id: &str, only_unstarred_terminal: bool) -> bool {
        let _gate = lock_t(&self.persist_gate);
        if let Some(scan) = self.get(id) {
            let g = lock(&scan);
            if !g.status.is_terminal() || (only_unstarred_terminal && g.starred) {
                return false;
            }
        }
        {
            let mut q = lock_t(&self.queue);
            q.retain(|job| job.id != id);
        }
        {
            let mut order = lock_t(&self.order);
            order.retain(|item| item != id);
        }
        lock_t(&self.scans).remove(id);
        if let Some(store) = &self.store {
            store.delete_run(id);
        }
        self.wake.notify_all();
        true
    }

    pub fn delete(&self, id: &str) -> Result<(), RecordError> {
        let scan = self.get(id).ok_or(RecordError::NotFound)?;
        {
            let g = lock(&scan);
            if !g.status.is_terminal() {
                return Err(RecordError::Conflict(
                    "任务正在排队或运行中，请先停止再删除".to_owned(),
                ));
            }
        }
        self.remove_record(id);
        Ok(())
    }

    pub fn cleanup(
        &self,
        all_unstarred: Option<bool>,
        before_ms: Option<u64>,
    ) -> usize {
        if all_unstarred.is_none() && before_ms.is_none() {
            return self.auto_retention();
        }
        let mut victims: Vec<(u64, String)> = Vec::new();
        for (id, s) in self.ordered_arcs() {
            let g = lock(&s);
            if g.starred || !g.status.is_terminal() {
                continue;
            }
            let by_time = before_ms.is_some_and(|t| g.created_at < t);
            if all_unstarred.unwrap_or(false) || by_time {
                victims.push((g.created_at, id));
            }
        }
        victims.sort_by_key(|(t, _)| *t);
        let mut removed = 0usize;
        for (_, id) in victims {
            if self.remove_record_checked(&id, true) {
                removed += 1;
            }
        }
        removed
    }

    /// Keeps starred and active runs forever; trims oldest unstarred completed
    /// runs beyond count / disk limits.
    pub fn auto_retention(&self) -> usize {
        let Some(store) = &self.store else {
            return 0;
        };
        let mut candidates: Vec<(u64, String, u64)> = Vec::new();
        for (id, s) in self.ordered_arcs() {
            let (starred, active, created_at) = {
                let g = lock(&s);
                (g.starred, !g.status.is_terminal(), g.created_at)
            };
            if !starred && !active {
                candidates.push((created_at, id.clone(), store.run_size(&id)));
            }
        }
        candidates.sort_by_key(|(t, _, _)| *t);

        let mut victims: Vec<String> = Vec::new();
        if candidates.len() > store.max_unstarred {
            let overflow = candidates.len() - store.max_unstarred;
            for item in candidates.iter().take(overflow) {
                victims.push(item.1.clone());
            }
        }

        let mut projected_bytes = store.disk_bytes()
            - candidates
                .iter()
                .filter(|(_, id, _)| victims.contains(id))
                .map(|(_, _, size)| *size)
                .sum::<u64>();
        if projected_bytes > store.max_disk_bytes {
            for (_, id, size) in &candidates {
                if projected_bytes <= store.max_disk_bytes {
                    break;
                }
                if !victims.contains(id) {
                    projected_bytes = projected_bytes.saturating_sub(*size);
                    victims.push(id.clone());
                }
            }
        }

        let mut removed = 0usize;
        for id in victims {
            if self.remove_record_checked(&id, true) {
                removed += 1;
            }
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> ScanRequest {
        ScanRequest {
            targets: "127.0.0.1, example.com".to_owned(),
            ..ScanRequest::default()
        }
    }

    #[test]
    fn targets_split_on_commas_and_newlines() {
        let request = ScanRequest {
            targets: "127.0.0.1\nexample.com, 10.0.0.0/8\r\n".to_owned(),
            ..ScanRequest::default()
        };
        assert_eq!(
            request.targets(),
            ["127.0.0.1", "example.com", "10.0.0.0/8"]
        );
    }

    #[test]
    fn build_opts_applies_defaults() {
        let opts = build_opts(&request()).expect("valid request");
        assert_eq!(opts.addresses, ["127.0.0.1", "example.com"]);
        assert_eq!(opts.batch_size, DEFAULT_BATCH_SIZE);
        assert_eq!(opts.timeout, DEFAULT_TIMEOUT_MS);
        assert_eq!(opts.tries, DEFAULT_TRIES);
        assert_eq!(opts.scan_order, ScanOrder::Serial);
        assert_eq!(opts.scan_type, ScanType::Connect);
        assert_eq!(opts.scripts, ScriptsRequired::None);
        assert_eq!(opts.scripts_parallel, DEFAULT_SCRIPTS_PARALLEL);
        assert!(!opts.greppable);
        assert!(opts.range.is_some());
        assert!(opts.ports.is_none());
    }

    #[test]
    fn build_opts_maps_every_field() {
        let request = ScanRequest {
            title: None,
            targets: "192.0.2.1".to_owned(),
            ports: Some("80,443,8000-8002".to_owned()),
            exclude_ports: Some("21,22".to_owned()),
            batch_size: Some(2_000),
            timeout_ms: Some(2_500),
            tries: Some(3),
            ulimit: Some(5_000),
            scan_order: Some("random".to_owned()),
            scan_type: Some("syn".to_owned()),
            ip_family: None,
            udp: Some(true),
            udp_ports: Some("53,161".to_owned()),
            top: Some(true),
            closed: Some(true),
            adaptive: Some(true),
            interval_ms: Some(10),
            stop_after: Some(7),
            host_group: Some(4),
            resolver: Some("1.1.1.1".to_owned()),
            exclude_addresses: Some("10.0.0.0/8, 192.168.0.1".to_owned()),
            proxy: None,
            scripts: Some("custom".to_owned()),
            scripts_config: Some("/tmp/scripts.toml".to_owned()),
            scripts_parallel: Some(8),
            scripts_timeout: Some(30),
            nse: Some("vuln".to_owned()),
            nse_args: Some("http.useragent=test".to_owned()),
            nse_path: Some("/tmp/nse".to_owned()),
        };

        let opts = build_opts(&request).expect("valid request");

        assert_eq!(opts.addresses, ["192.0.2.1"]);
        assert_eq!(
            opts.ports.as_deref(),
            Some(&[80, 443, 8000, 8001, 8002][..])
        );
        assert_eq!(opts.exclude_ports.as_deref(), Some(&[21, 22][..]));
        assert_eq!(opts.batch_size, 2_000);
        assert_eq!(opts.timeout, 2_500);
        assert_eq!(opts.tries, 3);
        assert_eq!(opts.ulimit, Some(5_000));
        assert_eq!(opts.scan_order, ScanOrder::Random);
        assert_eq!(opts.scan_type, ScanType::Syn);
        // build_opts describes the TCP phase only; UDP lives in build_udp_opts.
        assert!(!opts.udp);
        let udp = build_udp_opts(&request, &opts)
            .expect("valid udp request")
            .expect("udp enabled");
        assert!(udp.udp);
        assert_eq!(udp.ports.as_deref(), Some(&[53, 161][..]));
        assert!(udp.range.is_none());
        assert!(!udp.closed);
        assert_eq!(udp.scan_type, ScanType::Connect);
        assert!(opts.top);
        assert!(opts.closed);
        assert!(opts.adaptive);
        assert_eq!(opts.interval, 10);
        assert_eq!(opts.stop_after.map(|n| n.get()), Some(7));
        assert_eq!(opts.host_group, Some(4));
        assert_eq!(opts.resolver.as_deref(), Some("1.1.1.1"));
        assert_eq!(
            opts.exclude_addresses,
            Some(vec!["10.0.0.0/8".to_owned(), "192.168.0.1".to_owned()])
        );
        assert!(opts.proxy.is_none());
        assert_eq!(opts.scripts, ScriptsRequired::Custom);
        assert_eq!(
            opts.scripts_config.as_deref(),
            Some(std::path::Path::new("/tmp/scripts.toml"))
        );
        assert_eq!(opts.scripts_parallel, 8);
        assert_eq!(opts.scripts_timeout, 30);
        assert_eq!(opts.nse.as_deref(), Some("vuln"));
        assert_eq!(opts.nse_args.as_deref(), Some("http.useragent=test"));
        assert_eq!(
            opts.nse_path.as_deref(),
            Some(std::path::Path::new("/tmp/nse"))
        );
    }

    #[test]
    fn build_opts_uses_full_range_without_ports() {
        let opts = build_opts(&request()).expect("valid request");
        assert_eq!(opts.range, Some(PortRanges(vec![(1, 65_535)])));
    }

    #[test]
    fn build_opts_rejects_empty_targets() {
        let request = ScanRequest::default();
        let error = build_opts(&request).expect_err("empty targets must fail");
        assert!(error.contains("targets"));
    }

    #[test]
    fn build_opts_rejects_port_out_of_range() {
        let request = ScanRequest {
            ports: Some("70000".to_owned()),
            ..request()
        };
        assert!(build_opts(&request).is_err());
    }

    #[test]
    fn build_opts_rejects_zero_batch() {
        let request = ScanRequest {
            batch_size: Some(0),
            ..request()
        };
        assert!(build_opts(&request).is_err());
    }

    #[test]
    fn build_opts_rejects_zero_tries() {
        let request = ScanRequest {
            tries: Some(0),
            ..request()
        };
        assert!(build_opts(&request).is_err());
    }

    #[test]
    fn build_opts_rejects_zero_timeout() {
        let request = ScanRequest {
            timeout_ms: Some(0),
            ..request()
        };
        assert!(build_opts(&request).is_err());
    }

    #[test]
    fn command_line_for_a_representative_request() {
        let request = ScanRequest {
            targets: "127.0.0.1, example.com".to_owned(),
            ports: Some("1-1024".to_owned()),
            batch_size: Some(2_000),
            timeout_ms: Some(2_000),
            tries: Some(2),
            scan_order: Some("random".to_owned()),
            scan_type: Some("syn".to_owned()),
            closed: Some(true),
            scripts: Some("none".to_owned()),
            ..ScanRequest::default()
        };
        assert_eq!(
            command_line(&request),
            "rustscan -a 127.0.0.1,example.com -p 1-1024 -b 2000 -t 2000 --tries 2 \
             --scan-order random --scan-type syn --closed --scripts none"
        );
    }

    #[test]
    fn command_line_quotes_arguments_with_spaces() {
        let request = ScanRequest {
            targets: "192.0.2.1".to_owned(),
            nse: Some("default and safe".to_owned()),
            ..ScanRequest::default()
        };
        let command = command_line(&request);
        assert!(command.contains("--nse \"default and safe\""));
    }

    #[test]
    fn build_opts_accepts_socks5_proxy_with_connect() {
        let request = ScanRequest {
            targets: "127.0.0.1".to_owned(),
            proxy: Some("socks5://user:pass@127.0.0.1:1080".to_owned()),
            ..ScanRequest::default()
        };
        let opts = build_opts(&request).expect("valid request");
        assert!(opts.proxy.is_some());
        assert!(command_line(&request).contains("--proxy socks5://user:pass@127.0.0.1:1080"));
    }

    #[test]
    fn build_opts_rejects_proxy_with_syn() {
        let request = ScanRequest {
            targets: "127.0.0.1".to_owned(),
            scan_type: Some("syn".to_owned()),
            proxy: Some("socks5://127.0.0.1:1080".to_owned()),
            ..ScanRequest::default()
        };
        let error = build_opts(&request).expect_err("syn with proxy must fail");
        assert!(error.contains("代理"), "{}", error);
    }

    #[test]
    fn build_udp_opts_rejects_proxy() {
        let request = ScanRequest {
            targets: "127.0.0.1".to_owned(),
            udp: Some(true),
            udp_ports: Some("53".to_owned()),
            proxy: Some("socks5://127.0.0.1:1080".to_owned()),
            ..ScanRequest::default()
        };
        let opts = build_opts(&request).expect("tcp phase is valid");
        let error = build_udp_opts(&request, &opts).expect_err("udp with proxy must fail");
        assert!(error.contains("代理"), "{}", error);
    }

    #[test]
    fn build_udp_opts_is_none_when_udp_disabled() {
        let base = request();
        let opts = build_opts(&base).expect("valid request");
        assert!(build_udp_opts(&base, &opts)
            .expect("udp disabled is not an error")
            .is_none());
    }

    #[test]
    fn build_udp_opts_requires_ports() {
        let request = ScanRequest {
            udp: Some(true),
            ..request()
        };
        let opts = build_opts(&request).expect("valid request");
        let error = build_udp_opts(&request, &opts).expect_err("missing udp_ports must fail");
        assert!(error.contains("udp_ports"));
    }

    #[test]
    fn build_udp_opts_rejects_invalid_ports() {
        let request = ScanRequest {
            udp: Some(true),
            udp_ports: Some("70000".to_owned()),
            ..request()
        };
        let opts = build_opts(&request).expect("valid request");
        assert!(build_udp_opts(&request, &opts).is_err());
    }

    #[test]
    fn command_line_has_two_phases_with_udp() {
        let request = ScanRequest {
            targets: "127.0.0.1".to_owned(),
            ports: Some("22,80".to_owned()),
            udp: Some(true),
            udp_ports: Some("53,161".to_owned()),
            closed: Some(true),
            scripts: Some("none".to_owned()),
            ..ScanRequest::default()
        };
        let command = command_line(&request);
        let lines: Vec<&str> = command.lines().collect();
        assert_eq!(lines.len(), 2, "command was: {command}");
        assert!(lines[0].contains("-p 22,80"));
        assert!(lines[0].contains("--closed"));
        assert!(!lines[0].contains("--udp"));
        assert!(lines[1].contains("-p 53,161"));
        assert!(lines[1].contains("--udp"));
        assert!(!lines[1].contains("--closed"));
        assert!(!lines[1].contains("--scan-type"));
    }

    #[test]
    fn command_line_compresses_explicit_full_port_list() {
        let full: String = (1..=65_535)
            .map(|port| port.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let request = ScanRequest {
            targets: "127.0.0.1".to_owned(),
            ports: Some(full),
            ..ScanRequest::default()
        };
        assert!(command_line(&request).contains("-p 1-65535"));
    }

    #[test]
    fn proxy_test_request_uses_defaults() {
        let request = ProxyTestRequest {
            url: " socks5://127.0.0.1:1080 ".to_owned(),
            ..ProxyTestRequest::default()
        };
        let (url, target, timeout) = request.parse().expect("valid request");
        assert_eq!(url.to_string(), "127.0.0.1:1080");
        assert_eq!(url.host(), "127.0.0.1");
        assert_eq!(url.port(), 1080);
        assert!(target.is_none());
        assert_eq!(
            timeout,
            Duration::from_millis(DEFAULT_PROXY_TEST_TIMEOUT_MS)
        );
    }

    #[test]
    fn proxy_test_request_keeps_target_and_timeout() {
        let request = ProxyTestRequest {
            url: "socks5://proxy.example".to_owned(),
            target: Some(" 192.0.2.1:443 ".to_owned()),
            timeout_ms: Some(5_000),
        };
        let (url, target, timeout) = request.parse().expect("valid request");
        assert_eq!(url.port(), 1080);
        assert_eq!(target.as_deref(), Some("192.0.2.1:443"));
        assert_eq!(timeout, Duration::from_millis(5_000));
    }

    #[test]
    fn proxy_test_request_rejects_bad_input() {
        for (url, timeout, expected) in [
            ("", None, "url"),
            ("http://127.0.0.1:8080", None, "socks5"),
            ("socks5://127.0.0.1:1080", Some(499), "timeout_ms"),
            ("socks5://127.0.0.1:1080", Some(10_001), "timeout_ms"),
        ] {
            let request = ProxyTestRequest {
                url: url.to_owned(),
                timeout_ms: timeout,
                ..ProxyTestRequest::default()
            };
            let error = request.parse().expect_err("must fail");
            assert!(error.contains(expected), "{}", error);
        }
    }

    #[test]
    fn status_names_and_transitions() {
        let scan = Scan::new("test".to_owned(), "rustscan -a 127.0.0.1".to_owned());
        assert_eq!(scan.status, ScanStatus::Queued);
        assert_eq!(scan.phase, ScanPhase::Resolving);
        assert_eq!(scan.snapshot().status, "queued");
        assert!(!scan.status.is_terminal());

        let mut scan = scan;
        scan.status = ScanStatus::Running;
        assert_eq!(scan.snapshot().status, "running");
        scan.phase = ScanPhase::Done;
        scan.status = ScanStatus::Finished;
        assert_eq!(scan.snapshot().phase, "done");
        assert!(scan.status.is_terminal());
    }

    #[test]
    fn delta_since_only_sends_changed_hosts_and_new_events() {
        let mut scan = Scan::new("delta".to_owned(), "rustscan".to_owned());
        let first = scan.delta_since(0, 0);
        assert!(first.hosts.is_empty() && first.events.is_empty());
        assert!(!first.done && !first.events_reset);

        scan.hosts.push(HostResult {
            ip: "127.0.0.1".to_owned(),
            hostname: None,
            open_ports: vec![OpenPort { port: 80, protocol: "tcp".to_owned() }],
            closed_ports: Vec::new(),
            done: false,
            version: 0,
        });
        scan.touch_host(0);
        scan.add_event("port", "127.0.0.1:80/tcp open");
        let second = scan.delta_since(0, 0);
        assert_eq!(second.hosts.len(), 1);
        assert_eq!(second.events.len(), 1);

        let unchanged = scan.delta_since(second.seq, second.event_seq);
        assert!(unchanged.hosts.is_empty() && unchanged.events.is_empty());

        scan.hosts[0].done = true;
        scan.touch_host(0);
        let updated = scan.delta_since(second.seq, second.event_seq);
        assert_eq!(updated.hosts.len(), 1);
        assert!(updated.hosts[0].done);
    }

    #[test]
    fn delta_since_flags_ring_overflow() {
        let mut scan = Scan::new("ring".to_owned(), "rustscan".to_owned());
        for i in 0..(MAX_EVENTS + 5) {
            scan.add_event("info", format!("event {i}"));
        }
        let initial = scan.delta_since(0, 0);
        assert!(!initial.events_reset);
        assert_eq!(initial.events.len(), MAX_EVENTS);

        let overflowed = scan.delta_since(0, 1);
        assert!(overflowed.events_reset);
        assert_eq!(overflowed.events.len(), MAX_EVENTS);

        let caught_up = scan.delta_since(0, initial.event_seq - 5);
        assert!(!caught_up.events_reset);
        assert_eq!(caught_up.events.len(), 5);
    }

    #[test]
    fn title_validation_and_default_title_and_command() {
        assert!(validate_title("   ").is_err());
        assert!(validate_title(&"字".repeat(81)).is_err());
        assert_eq!(validate_title("  内网初扫  ").unwrap(), "内网初扫");

        let mut params = ScanRequest {
            targets: "10.0.0.1, 10.0.0.2".to_owned(),
            ports: Some("80,443".to_owned()),
            ..ScanRequest::default()
        };
        assert_eq!(default_title(&params), "10.0.0.1 等2个 · 80,443");
        params.ports = None;
        params.targets = "192.168.1.0/24".to_owned();
        assert_eq!(default_title(&params), "192.168.1.0/24 · 全端口");
        params.title = Some("自定义名称 XYZ".to_owned());
        assert!(!command_line(&params).contains("自定义名称 XYZ"));
    }

    #[test]
    fn store_persists_star_title_and_marks_interrupted_failed() {
        let dir = std::env::temp_dir().join(format!("rustscan-gui-test-store-{}", generate_id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let store = std::sync::Arc::new(store::Store::new(dir.clone(), 10, 100).unwrap());
            let manager = ScanManager::with_store(store, 1);
            let mut model = Scan::new("run1".to_owned(), "rustscan -a 127.0.0.1".to_owned());
            model.title = "测试保留任务".to_owned();
            model.starred = true;
            model.status = ScanStatus::Running;
            model.phase = ScanPhase::Scanning;
            model.add_event("info", "模拟中途重启");
            let scan = std::sync::Arc::new(Mutex::new(model));
            {
                let mut map = lock_t(&manager.scans);
                map.insert("run1".to_owned(), std::sync::Arc::clone(&scan));
            }
            lock_t(&manager.order).push_back("run1".to_owned());
            manager.persist_full_arc(&scan);
        }
        {
            let store = std::sync::Arc::new(store::Store::new(dir.clone(), 10, 100).unwrap());
            let reloaded = ScanManager::with_store(store, 1);
            let (_, summary_list) = reloaded.list_runs(&RunQuery::default());
            assert_eq!(summary_list.len(), 1);
            assert_eq!(summary_list[0].title, "测试保留任务");
            assert!(summary_list[0].starred);
            assert_eq!(summary_list[0].status, "failed");
            assert!(summary_list[0].error.as_deref().unwrap_or("").contains("重启"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn retention_never_removes_starred_records() {
        let dir = std::env::temp_dir().join(format!("rustscan-gui-test-ret-{}", generate_id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let store = std::sync::Arc::new(store::Store::new(dir.clone(), 2, 100).unwrap());
            let manager = ScanManager::with_store(store, 1);
            for i in 0..5 {
                let mut model = Scan::new(format!("r{i}"), "cmd".to_owned());
                model.title = format!("任务{i}");
                model.starred = i == 0; // oldest is starred
                model.created_at = 1000 + i as u64;
                model.status = ScanStatus::Finished;
                model.phase = ScanPhase::Done;
                model.finished_at = Some(now_ms());
                let scan = std::sync::Arc::new(Mutex::new(model));
                lock_t(&manager.scans).insert(format!("r{i}"), std::sync::Arc::clone(&scan));
                lock_t(&manager.order).push_back(format!("r{i}"));
                manager.persist_full_arc(&scan);
            }
            let removed = manager.auto_retention();
            assert_eq!(removed, 2); // 4 unstarred with limit 2 -> removes 2 oldest
            assert!(manager.get("r0").is_some(), "starred record must survive");
            assert!(manager.get("r4").is_some() && manager.get("r1").is_none());
            assert_eq!(manager.stats().total, 3);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rerun_in_place_preserves_identity_and_saves_baseline() {
        let dir = std::env::temp_dir().join(format!("rustscan-gui-test-inplace-{}", generate_id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = std::sync::Arc::new(store::Store::new(dir.clone(), 50, 100).unwrap());
        let manager = Arc::new(ScanManager {
            store: Some(store),
            max_concurrent_scans: AtomicUsize::new(0), // do not start engine in test
            ..Default::default()
        });
        let request = ScanRequest {
            title: Some("保留我".to_owned()),
            targets: "127.0.0.1".to_owned(),
            ports: Some("80".to_owned()),
            ..ScanRequest::default()
        };
        let scan = {
            let mut model = Scan::new("keep-me".to_owned(), "rustscan".to_owned());
            model.title = "保留我".to_owned();
            model.starred = true;
            model.params = request;
            model.status = ScanStatus::Finished;
            model.phase = ScanPhase::Done;
            model.finished_at = Some(now_ms());
            model.open_ports_total = 1;
            model.hosts.push(HostResult {
                ip: "127.0.0.1".to_owned(),
                hostname: None,
                open_ports: vec![OpenPort { port: 8080, protocol: "tcp".to_owned() }],
                closed_ports: vec![81],
                done: true,
                version: 1,
            });
            model.host_index.insert("127.0.0.1".to_owned(), 0);
            std::sync::Arc::new(Mutex::new(model))
        };
        lock_t(&manager.scans).insert("keep-me".to_owned(), std::sync::Arc::clone(&scan));
        lock_t(&manager.order).push_back("keep-me".to_owned());
        manager.persist_full_arc(&scan);

        let opts = build_opts(&ScanRequest { targets: "127.0.0.1".to_owned(), ports: Some("80".to_owned()), ..ScanRequest::default() }).unwrap();
        let same = manager.rerun_in_place("keep-me", opts.clone(), None).unwrap();
        assert!(Arc::ptr_eq(&same, &scan));
        {
            let g = lock(&same);
            assert_eq!(g.id, "keep-me");
            assert_eq!(g.title, "保留我");
            assert!(g.starred);
            assert_eq!(g.status, ScanStatus::Queued);
            assert!(g.has_previous);
            assert!(g.hosts.is_empty());
            assert_eq!(g.open_ports_total, 0);
            assert!(!g.stop.load(Ordering::Relaxed));
        }
        assert_eq!(lock_t(&manager.queue).len(), 1);
        let prev = manager.previous("keep-me").unwrap().expect("has baseline");
        assert_eq!(prev.hosts.len(), 1);
        assert_eq!(prev.hosts[0].open_ports[0].port, 8080);
        assert!(prev.hosts[0].closed_ports.is_empty());

        // Active record must be rejected with Conflict
        lock(&same).status = ScanStatus::Running;
        assert!(matches!(manager.rerun_in_place("keep-me", opts, None), Err(RecordError::Conflict(_))));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deleted_record_cannot_be_resurrected_by_late_persist() {
        let dir = std::env::temp_dir().join(format!("rustscan-gui-test-zombie-{}", generate_id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = std::sync::Arc::new(store::Store::new(dir.clone(), 50, 100).unwrap());
        let manager = ScanManager::with_store(store.clone(), 1);
        let mut model = Scan::new("zombie1".to_owned(), "cmd".to_owned());
        model.title = "即将被删".to_owned();
        model.status = ScanStatus::Finished;
        model.phase = ScanPhase::Done;
        model.finished_at = Some(now_ms());
        let old_arc = std::sync::Arc::new(Mutex::new(model));
        lock_t(&manager.scans).insert("zombie1".to_owned(), std::sync::Arc::clone(&old_arc));
        lock_t(&manager.order).push_back("zombie1".to_owned());
        manager.persist_full_arc(&old_arc);
        assert_eq!(store.load_metas().len(), 1);

        // Simulate user deleting right after status turned terminal, then the
        // scan thread's late on_run_thread_done / persist running with stale Arc.
        manager.delete("zombie1").unwrap();
        manager.persist_full_arc(&old_arc);
        manager.persist_meta_arc(&old_arc);
        manager.persist_result_arc(&old_arc);

        assert!(store.load_metas().is_empty(), "deleted run was resurrected on disk");
        assert!(!dir.join("runs").join("zombie1").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cancelling_queued_run_removes_from_queue() {
        let manager = ScanManager::default(); // no engine thread -> stays queued
        let request = ScanRequest {
            targets: "192.0.2.1".to_owned(),
            ports: Some("80".to_owned()),
            ..ScanRequest::default()
        };
        let opts = build_opts(&request).unwrap();
        let scan = manager.submit(request, opts, None);
        assert_eq!(lock(&scan).status, ScanStatus::Queued);
        assert_eq!(lock_t(&manager.queue).len(), 1);
        let scan_id = lock(&scan).id.clone();
        let status = manager.cancel(&scan_id).unwrap();
        assert_eq!(status, "cancelled");
        assert_eq!(lock_t(&manager.queue).len(), 0);
        assert_eq!(lock(&scan).status, ScanStatus::Cancelled);
    }

    #[test]
    fn manager_keeps_newest_scans_first() {
        let manager = ScanManager::default();
        let first = manager.create("rustscan -a 1.1.1.1".to_owned());
        let second = manager.create("rustscan -a 2.2.2.2".to_owned());

        let list = manager.list();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].command, "rustscan -a 2.2.2.2");
        assert_eq!(list[1].command, "rustscan -a 1.1.1.1");

        let first_id = lock(&first).id.clone();
        let second_id = lock(&second).id.clone();
        assert!(manager.get(&first_id).is_some());
        assert!(manager.get(&second_id).is_some());
        assert!(manager.get("missing").is_none());
    }
}


#[cfg(test)]
mod ipv6_mode_tests {
    use super::*;

    #[test]
    fn default_family_is_ipv4_and_legacy_json_deserializes() {
        let legacy = r#"{"targets":"127.0.0.1","ports":"80"}"#;
        let req: ScanRequest = serde_json::from_str(legacy).unwrap();
        assert!(!req.is_ipv6());
        assert_eq!(req.family_label(), "ipv4");
        let opts = build_opts(&req).unwrap();
        assert_eq!(opts.addresses, vec!["127.0.0.1".to_owned()]);
    }

    #[test]
    fn ipv6_literals_brackets_urls_and_small_cidrs_accepted() {
        let req = ScanRequest {
            targets: "::1, [2001:db8::1], https://[2001:db8::5]:8443/x, 2001:db8::/120".to_owned(),
            ports: Some("80,443".to_owned()),
            ip_family: Some("ipv6".to_owned()),
            ..ScanRequest::default()
        };
        let opts = build_opts(&req).unwrap();
        assert_eq!(
            opts.addresses,
            vec!["::1", "2001:db8::1", "2001:db8::5", "2001:db8::/120"]
        );
        let cmd = command_line(&req);
        assert!(cmd.contains("-a ::1,2001:db8::1,2001:db8::5,2001:db8::/120"), "cmd={}", cmd);
        assert_eq!(default_title(&req), "::1 等4个 · 80,443");
    }

    #[test]
    fn family_mismatch_and_huge_ipv6_cidr_rejected_with_clear_errors() {
        // IPv6 mode + IPv4 literal
        let r1 = ScanRequest {
            targets: "2001:db8::1, 192.168.1.10".to_owned(),
            ip_family: Some("ipv6".to_owned()),
            ..ScanRequest::default()
        };
        let e1 = build_opts(&r1).unwrap_err();
        assert!(e1.contains("192.168.1.10") && e1.contains("IPv4"), "err={}", e1);

        // Default IPv4 mode + IPv6 literal -> prompt to switch to IPv6
        let r2 = ScanRequest {
            targets: "2001:db8::1".to_owned(),
            ip_family: None,
            ..ScanRequest::default()
        };
        let e2 = build_opts(&r2).unwrap_err();
        assert!(e2.contains("IPv6") && e2.contains("IPv6 模式"), "err={}", e2);

        // IPv6 CIDR smaller than /112 rejected
        let r3 = ScanRequest {
            targets: "2001:db8::/64".to_owned(),
            ip_family: Some("ipv6".to_owned()),
            ..ScanRequest::default()
        };
        let e3 = build_opts(&r3).unwrap_err();
        assert!(e3.contains("/112"), "err={}", e3);

        // IPv4 CIDR in IPv6 mode rejected
        let r4 = ScanRequest {
            targets: "10.0.0.0/24".to_owned(),
            ip_family: Some("ipv6".to_owned()),
            ..ScanRequest::default()
        };
        assert!(build_opts(&r4).is_err());

        // Invalid ip_family string rejected
        let r5 = ScanRequest {
            targets: "::1".to_owned(),
            ip_family: Some("bogus".to_owned()),
            ..ScanRequest::default()
        };
        assert!(build_opts(&r5).is_err());

        // /112 boundary accepted, /128 accepted
        let r6 = ScanRequest {
            targets: "2001:db8::/112, ::1/128".to_owned(),
            ip_family: Some("ipv6".to_owned()),
            ..ScanRequest::default()
        };
        assert!(build_opts(&r6).is_ok());
    }

    #[test]
    fn exclude_addresses_brackets_cleaned() {
        let req = ScanRequest {
            targets: "::1, ::2".to_owned(),
            exclude_addresses: Some("[::2]".to_owned()),
            ip_family: Some("ipv6".to_owned()),
            ..ScanRequest::default()
        };
        let opts = build_opts(&req).unwrap();
        assert_eq!(opts.exclude_addresses, Some(vec!["::2".to_owned()]));
    }
}
