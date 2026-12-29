//! Connecting to targets through a SOCKS5 proxy: [RFC 1928], with the user
//! name and password logins of [RFC 1929].
//!
//! [RFC 1928]: https://www.rfc-editor.org/rfc/rfc1928
//! [RFC 1929]: https://www.rfc-editor.org/rfc/rfc1929
use super::errors::is_descriptor_exhaustion;
use super::timed_out;
use percent_encoding::percent_decode_str;
use serde_derive::Deserialize;
use std::convert::TryFrom;
use std::net::{SocketAddr, ToSocketAddrs};
use std::str::FromStr;
use std::time::Duration;
use std::{fmt, io};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio::time::Instant;
use url::Url;

const DEFAULT_PORT: u16 = 1080;

const SOCKS_VERSION: u8 = 5;
const LOGIN_VERSION: u8 = 1;
const COMMAND_CONNECT: u8 = 1;
const ADDRESS_IPV4: u8 = 1;
const ADDRESS_IPV6: u8 = 4;
const METHOD_NONE: u8 = 0;
const METHOD_PASSWORD: u8 = 2;

/// A proxy as written by the user: `socks5://[user:password@]host[:port]`.
///
/// Special characters in the user name and password can be percent-encoded.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct ProxyUrl {
    host: String,
    port: u16,
    login: Option<Login>,
}

/// A proxy that accepted a connection, as returned by [`ProxyUrl::find`].
#[derive(Debug, Clone)]
pub struct Proxy {
    address: SocketAddr,
    login: Option<Login>,
}

/// Both fields are 1 to 255 bytes long, which is what the protocol allows.
#[derive(Clone, PartialEq, Eq)]
struct Login {
    user: Vec<u8>,
    password: Vec<u8>,
}

// The options are written to the debug log, which people paste into issues.
impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Login(hidden)")
    }
}

impl FromStr for ProxyUrl {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let url = Url::parse(text)
            .map_err(|e| format!("{e}, expected something like socks5://127.0.0.1:1080"))?;
        if url.scheme() != "socks5" {
            return Err("only socks5:// proxies are supported".to_owned());
        }
        let host = url.host_str().unwrap_or_default();
        if host.is_empty() {
            return Err("the host of the proxy is missing".to_owned());
        }
        if !matches!(url.path(), "" | "/") || url.query().is_some() || url.fragment().is_some() {
            return Err("unexpected text after the address of the proxy".to_owned());
        }

        let login = match (url.username(), url.password()) {
            ("", None) => None,
            (user, password) => {
                let login = Login {
                    user: percent_decode_str(user).collect(),
                    password: percent_decode_str(password.unwrap_or_default()).collect(),
                };
                if [&login.user, &login.password]
                    .iter()
                    .any(|field| !(1..=255).contains(&field.len()))
                {
                    return Err(
                        "the user name and password must both be 1 to 255 bytes long".to_owned(),
                    );
                }
                Some(login)
            }
        };

        Ok(Self {
            // IPv6 addresses are in brackets, which the resolver doesn't take.
            host: host.trim_matches(|c| matches!(c, '[' | ']')).to_owned(),
            port: url.port().unwrap_or(DEFAULT_PORT),
            login,
        })
    }
}

impl TryFrom<String> for ProxyUrl {
    type Error = String;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl ProxyUrl {
    /// The proxy host as written by the user (without brackets for IPv6).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The proxy port, defaulting to 1080 when the URL had none.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Looks up the proxy and logs in to it, waiting up to `wait` for each of
    /// its addresses.
    ///
    /// Doing this before a scan tells a proxy that is down or refuses the
    /// login apart from a target without open ports. A name can have more than
    /// one address: `localhost` is often both `::1` and `127.0.0.1`, while the
    /// proxy listens on one of them. The first address that works is used.
    ///
    /// # Errors
    ///
    /// Returns the last error if the name can't be resolved or none of the
    /// addresses has a SOCKS5 proxy that accepts the login.
    pub async fn find(&self, wait: Duration) -> io::Result<Proxy> {
        let mut last_error = io::Error::other("its name has no addresses");
        for address in (self.host.as_str(), self.port).to_socket_addrs()? {
            let proxy = Proxy {
                address,
                login: self.login.clone(),
            };
            match timeout(wait, proxy.log_in()).await {
                Ok(Ok(_)) => return Ok(proxy),
                Ok(Err(e)) => last_error = e,
                Err(_elapsed) => last_error = timed_out(),
            }
        }
        Err(last_error)
    }
}

impl fmt::Display for ProxyUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

impl Proxy {
    /// Asks the proxy to connect to `target`.
    ///
    /// The error kind is `ConnectionRefused` only if the target refused the
    /// connection, never if the proxy itself did.
    pub(super) async fn connect(&self, target: SocketAddr) -> io::Result<TcpStream> {
        let mut stream = self.log_in().await?;
        request_connection(&mut stream, target).await?;
        Ok(stream)
    }

    /// Opens a connection to the proxy that is ready for a request.
    async fn log_in(&self) -> io::Result<TcpStream> {
        let mut stream = TcpStream::connect(self.address).await.map_err(|e| {
            if is_descriptor_exhaustion(&e) {
                e
            } else {
                io::Error::other(format!("no connection to the proxy: {e}"))
            }
        })?;
        negotiate(&mut stream, self.login.as_ref()).await?;
        Ok(stream)
    }
}

/// Agrees on a login method with the proxy and logs in if it asks for that.
async fn negotiate<S>(stream: &mut S, login: Option<&Login>) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let greeting: &[u8] = match login {
        Some(_) => &[SOCKS_VERSION, 2, METHOD_NONE, METHOD_PASSWORD],
        None => &[SOCKS_VERSION, 1, METHOD_NONE],
    };
    stream.write_all(greeting).await?;

    let mut reply = [0; 2];
    stream.read_exact(&mut reply).await?;
    let [version, method] = reply;
    check_version(version)?;

    match (method, login) {
        (METHOD_NONE, _) => Ok(()),
        (METHOD_PASSWORD, Some(login)) => send_login(stream, login).await,
        (_, None) => Err(io::Error::other("the proxy needs a user name and password")),
        (_, Some(_)) => Err(io::Error::other(
            "the proxy doesn't accept a user name and password",
        )),
    }
}

async fn send_login<S>(stream: &mut S, login: &Login) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut request = vec![LOGIN_VERSION];
    for field in [&login.user, &login.password] {
        // `ProxyUrl` only takes fields of up to 255 bytes.
        request.push(u8::try_from(field.len()).map_err(io::Error::other)?);
        request.extend_from_slice(field);
    }
    stream.write_all(&request).await?;

    let mut reply = [0; 2];
    stream.read_exact(&mut reply).await?;
    if reply[1] == 0 {
        Ok(())
    } else {
        Err(io::Error::other(
            "the proxy rejected the user name or password",
        ))
    }
}

/// Builds a SOCKS5 CONNECT request for `target`.
fn connect_request(target: SocketAddr) -> Vec<u8> {
    let mut request = vec![SOCKS_VERSION, COMMAND_CONNECT, 0];
    match target {
        SocketAddr::V4(target) => {
            request.push(ADDRESS_IPV4);
            request.extend_from_slice(&target.ip().octets());
        }
        SocketAddr::V6(target) => {
            request.push(ADDRESS_IPV6);
            request.extend_from_slice(&target.ip().octets());
        }
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    request
}

/// Requests a connection to `target` and waits until the proxy has made it.
async fn request_connection<S>(stream: &mut S, target: SocketAddr) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = connect_request(target);
    stream.write_all(&request).await?;

    // The address that follows is not needed: a scan never sends anything
    // over the connection.
    let mut reply = [0; 2];
    stream.read_exact(&mut reply).await?;
    let [version, status] = reply;
    check_version(version)?;

    let problem = match status {
        0 => return Ok(()),
        5 => return Err(io::ErrorKind::ConnectionRefused.into()),
        2 => "connection not allowed by its rules",
        3 => "network unreachable",
        4 => "host unreachable",
        6 => "TTL expired",
        7 => "command not supported",
        8 => "address type not supported",
        _ => "general failure",
    };
    Err(io::Error::other(format!("error from the proxy: {problem}")))
}

fn check_version(version: u8) -> io::Result<()> {
    if version == SOCKS_VERSION {
        Ok(())
    } else {
        Err(io::Error::other("the server is not a SOCKS5 proxy"))
    }
}

/// The outcome of testing a SOCKS5 proxy from the GUI. `stage` is one of
/// `resolve`, `tcp`, `greeting`, `auth`, `connect` or `done` when it succeeds.
#[derive(Debug, Clone)]
pub struct ProxyProbe {
    pub ok: bool,
    pub stage: &'static str,
    pub elapsed_ms: u64,
    /// The proxy address that answered, or the last one that was tried.
    pub address: Option<SocketAddr>,
    /// `none`, `password`, or `unknown` when the test failed before login.
    pub auth: &'static str,
    /// The CONNECT reply code, only set when the proxy answered the CONNECT.
    pub reply_code: Option<u8>,
    pub message: String,
}

#[derive(Debug, Clone)]
struct Failure {
    stage: &'static str,
    reply_code: Option<u8>,
    auth: &'static str,
    message: String,
}

impl Failure {
    fn new(stage: &'static str, message: impl Into<String>) -> Self {
        Self {
            stage,
            reply_code: None,
            auth: "unknown",
            message: message.into(),
        }
    }
}

enum StepErr {
    Timeout,
    Io(io::Error),
}

async fn step<T>(
    deadline: Instant,
    future: impl std::future::Future<Output = io::Result<T>>,
) -> Result<T, StepErr> {
    match tokio::time::timeout_at(deadline, future).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(StepErr::Io(error)),
        Err(_) => Err(StepErr::Timeout),
    }
}

fn timeout_failure(stage: &'static str, label: &str, timeout_ms: u64) -> Failure {
    Failure::new(stage, format!("{label}超时（{timeout_ms} ms）"))
}

fn connect_reply_text(status: u8) -> &'static str {
    match status {
        1 => "代理内部错误",
        2 => "代理规则不允许连接该目标",
        3 => "网络不可达",
        4 => "主机不可达",
        5 => "目标连接被拒绝",
        6 => "TTL 过期",
        7 => "代理不支持 CONNECT 命令",
        8 => "代理不支持该地址类型",
        _ => "未知错误",
    }
}

/// Runs the SOCKS5 greeting, optional username/password login and, when
/// `target` is given, a CONNECT to it. Never sends any data to the target.
/// Returns the auth method that was used (`none` or `password`).
async fn handshake_and_connect<S>(
    stream: &mut S,
    login: Option<&Login>,
    target: Option<SocketAddr>,
    deadline: Instant,
    timeout_ms: u64,
) -> Result<&'static str, Failure>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let greeting: &[u8] = match login {
        Some(_) => &[SOCKS_VERSION, 2, METHOD_NONE, METHOD_PASSWORD],
        None => &[SOCKS_VERSION, 1, METHOD_NONE],
    };
    step(deadline, stream.write_all(greeting))
        .await
        .map_err(|error| match error {
            StepErr::Timeout => timeout_failure("greeting", "SOCKS5 握手", timeout_ms),
            StepErr::Io(error) => {
                Failure::new("greeting", format!("向代理发送握手请求失败：{error}"))
            }
        })?;

    let mut reply = [0u8; 2];
    step(deadline, stream.read_exact(&mut reply))
        .await
        .map_err(|error| match error {
            StepErr::Timeout => timeout_failure("greeting", "SOCKS5 握手", timeout_ms),
            StepErr::Io(_) => {
                Failure::new("greeting", "代理在握手时关闭了连接（可能不是 SOCKS5 代理）")
            }
        })?;
    let [version, method] = reply;
    if version != SOCKS_VERSION {
        return Err(Failure::new(
            "greeting",
            format!("对方不是 SOCKS5 代理（返回版本字节 {version}）"),
        ));
    }

    let auth = match (method, login) {
        (METHOD_NONE, _) => "none",
        (METHOD_PASSWORD, Some(login)) => {
            let mut request = vec![LOGIN_VERSION];
            for field in [&login.user, &login.password] {
                request.push(u8::try_from(field.len()).unwrap_or(u8::MAX));
                request.extend_from_slice(field);
            }
            let auth_failure = |error: StepErr| match error {
                StepErr::Timeout => timeout_failure("auth", "用户名密码认证", timeout_ms),
                StepErr::Io(error) => Failure::new("auth", format!("认证阶段连接中断：{error}")),
            };
            step(deadline, stream.write_all(&request))
                .await
                .map_err(auth_failure)?;
            let mut reply = [0u8; 2];
            step(deadline, stream.read_exact(&mut reply))
                .await
                .map_err(auth_failure)?;
            if reply[1] != 0 {
                return Err(Failure::new("auth", "代理拒绝了用户名或密码"));
            }
            "password"
        }
        (METHOD_PASSWORD, None) => {
            return Err(Failure::new(
                "greeting",
                "代理要求用户名密码，但代理地址里没有提供",
            ));
        }
        _ if login.is_some() => {
            return Err(Failure::new("greeting", "代理不接受用户名密码认证"));
        }
        _ => {
            return Err(Failure::new(
                "greeting",
                "代理不接受免认证连接（可能只允许指定客户端）",
            ));
        }
    };

    let Some(target) = target else {
        return Ok(auth);
    };

    let connect_failure = |error: StepErr| match error {
        StepErr::Timeout => Failure {
            auth,
            ..timeout_failure("connect", "代理连接目标", timeout_ms)
        },
        StepErr::Io(error) => Failure {
            stage: "connect",
            reply_code: None,
            auth,
            message: format!("代理在连接目标时中断：{error}"),
        },
    };
    let request = connect_request(target);
    step(deadline, stream.write_all(&request))
        .await
        .map_err(connect_failure)?;
    let mut reply = [0u8; 2];
    step(deadline, stream.read_exact(&mut reply))
        .await
        .map_err(connect_failure)?;
    let [version, status] = reply;
    if version != SOCKS_VERSION {
        return Err(Failure {
            stage: "connect",
            reply_code: None,
            auth,
            message: format!("代理返回了非 SOCKS5 应答（版本字节 {version}）"),
        });
    }
    if status == 0 {
        return Ok(auth);
    }
    Err(Failure {
        stage: "connect",
        reply_code: Some(status),
        auth,
        message: format!("代理无法连接目标 {target}：{}", connect_reply_text(status)),
    })
}

/// Tests a SOCKS5 proxy: resolves it, connects, performs the SOCKS5 greeting
/// and optional username/password login, and, when `target` is given, asks
/// the proxy to connect to it. `timeout` bounds the whole test.
pub async fn probe_proxy(
    url: &ProxyUrl,
    target: Option<SocketAddr>,
    timeout: Duration,
) -> ProxyProbe {
    let started = Instant::now();
    let deadline = started + timeout;
    let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
    let elapsed_ms = || u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let report = |ok: bool,
                  stage: &'static str,
                  address: Option<SocketAddr>,
                  auth: &'static str,
                  reply_code: Option<u8>,
                  message: String| ProxyProbe {
        ok,
        stage,
        elapsed_ms: elapsed_ms(),
        address,
        auth,
        reply_code,
        message,
    };

    let addresses = match tokio::time::timeout_at(
        deadline,
        tokio::net::lookup_host((url.host.as_str(), url.port)),
    )
    .await
    {
        Ok(Ok(addresses)) => addresses.collect::<Vec<_>>(),
        Ok(Err(error)) => {
            return report(
                false,
                "resolve",
                None,
                "unknown",
                None,
                format!("无法解析代理主机名 {}：{error}", url.host),
            );
        }
        Err(_) => {
            return report(
                false,
                "resolve",
                None,
                "unknown",
                None,
                format!("解析代理主机名超时（{timeout_ms} ms）"),
            );
        }
    };
    if addresses.is_empty() {
        return report(
            false,
            "resolve",
            None,
            "unknown",
            None,
            format!("代理主机名 {} 没有解析到地址", url.host),
        );
    }

    let mut last_failure: Option<(SocketAddr, Failure)> = None;
    for address in addresses {
        let failure = match tokio::time::timeout_at(deadline, TcpStream::connect(address)).await {
            Ok(Ok(mut stream)) => {
                match handshake_and_connect(
                    &mut stream,
                    url.login.as_ref(),
                    target,
                    deadline,
                    timeout_ms,
                )
                .await
                {
                    Ok(auth) => {
                        let mut message = format!("代理可用：握手+认证 {} ms", elapsed_ms());
                        if auth == "password" {
                            message.push_str("（用户名密码认证）");
                        }
                        if let Some(target) = target {
                            message.push_str(&format!("，已通过代理连到 {target}"));
                        }
                        return report(
                            true,
                            "done",
                            Some(address),
                            auth,
                            target.map(|_| 0),
                            message,
                        );
                    }
                    Err(failure) => failure,
                }
            }
            Ok(Err(error)) => Failure::new("tcp", format!("无法连接代理 {address}：{error}")),
            Err(_) => Failure::new("tcp", format!("连接代理 {address} 超时（{timeout_ms} ms）")),
        };
        last_failure = Some((address, failure));
    }

    let (address, failure) = last_failure.expect("the address list was not empty");
    report(
        false,
        failure.stage,
        Some(address),
        failure.auth,
        failure.reply_code,
        failure.message,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use tokio::io::DuplexStream;

    // Like the other unit tests, these never open sockets: the proxy is the
    // other end of an in-memory stream.

    /// Runs `client` against a proxy that reads each request in `script`,
    /// sends the reply next to it, and hangs up at the end.
    fn with_proxy<C, F>(script: &[(&[u8], &[u8])], client: C) -> io::Result<()>
    where
        C: FnOnce(DuplexStream) -> F,
        F: Future<Output = io::Result<()>>,
    {
        let (stream, mut proxy) = tokio::io::duplex(1024);
        let proxy = async move {
            for (request, reply) in script {
                let mut received = vec![0; request.len()];
                proxy.read_exact(&mut received).await.unwrap();
                assert_eq!(&received, request);
                proxy.write_all(reply).await.unwrap();
            }
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime
            .block_on(futures::future::join(client(stream), proxy))
            .0
    }

    fn login() -> Login {
        Login {
            user: b"bee".to_vec(),
            password: b"hunter2".to_vec(),
        }
    }

    #[test]
    fn parses_proxy_urls() {
        for (text, host, port, has_login) in [
            ("socks5://127.0.0.1:9050", "127.0.0.1", 9050, false),
            ("socks5://proxy.example", "proxy.example", 1080, false),
            ("SOCKS5://localhost:1080/", "localhost", 1080, false),
            ("socks5://[::1]:1081", "::1", 1081, false),
            ("socks5://bee:hunter2@[::1]", "::1", 1080, true),
        ] {
            let expected = ProxyUrl {
                host: host.to_owned(),
                port,
                login: has_login.then(login),
            };
            assert_eq!(text.parse(), Ok(expected), "{}", text);
        }
    }

    #[test]
    fn decodes_special_characters_in_the_login() {
        let url: ProxyUrl = "socks5://b%3Ae:p%40ss%2F@localhost".parse().unwrap();
        let login = url.login.unwrap();

        assert_eq!(login.user, b"b:e");
        assert_eq!(login.password, b"p@ss/");
    }

    #[test]
    fn rejects_other_proxy_urls() {
        let long_password = format!("socks5://bee:{}@localhost", "a".repeat(256));
        for text in [
            "",
            "127.0.0.1:1080",
            "localhost:1080",
            "http://127.0.0.1:8080",
            "socks4://127.0.0.1:1080",
            "socks5://",
            "socks5://:1080",
            "socks5://localhost:99999",
            "socks5://localhost/path",
            "socks5://bee@localhost",
            "socks5://:hunter2@localhost",
            long_password.as_str(),
        ] {
            assert!(text.parse::<ProxyUrl>().is_err(), "{}", text);
        }
    }

    #[test]
    fn login_is_hidden_from_debug_output() {
        let url: ProxyUrl = "socks5://bee:hunter2@localhost".parse().unwrap();
        let debug = format!("{url:?}");

        assert!(debug.contains("localhost"));
        assert!(!debug.contains("bee") && !debug.contains("hunter2"));
        assert!(!debug.contains(&format!("{:?}", login().password)));
    }

    #[test]
    fn negotiates_without_a_login() {
        let script: &[(&[u8], &[u8])] = &[(&[5, 1, 0], &[5, 0])];

        with_proxy(script, |mut s| async move { negotiate(&mut s, None).await }).unwrap();
    }

    #[test]
    fn logs_in_when_the_proxy_asks_for_it() {
        for (status, accepted) in [(0, true), (1, false)] {
            let script: &[(&[u8], &[u8])] = &[
                (&[5, 2, 0, 2], &[5, 2]),
                (b"\x01\x03bee\x07hunter2", &[1, status]),
            ];
            let result = with_proxy(script, |mut s| async move {
                negotiate(&mut s, Some(&login())).await
            });

            assert_eq!(result.is_ok(), accepted);
        }
    }

    #[test]
    fn reports_missing_logins_and_other_servers() {
        for (reply, message) in [
            ([5, 0xff], "the proxy needs a user name and password"),
            (*b"HT", "the server is not a SOCKS5 proxy"),
        ] {
            let script: &[(&[u8], &[u8])] = &[(&[5, 1, 0], &reply)];
            let error = with_proxy(script, |mut s| async move { negotiate(&mut s, None).await })
                .unwrap_err();

            assert_eq!(error.to_string(), message);
        }
    }

    #[test]
    fn requests_ipv4_and_ipv6_targets() {
        let mut ipv6_request = vec![5, 1, 0, 4];
        ipv6_request.extend([0; 15]);
        ipv6_request.extend([1, 0x01, 0xbb]);

        for (target, request) in [
            ("192.0.2.7:80", vec![5, 1, 0, 1, 192, 0, 2, 7, 0, 80]),
            ("[::1]:443", ipv6_request),
        ] {
            let target = target.parse().unwrap();
            let reply = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];

            with_proxy(&[(&request, &reply)], |mut s| async move {
                request_connection(&mut s, target).await
            })
            .unwrap();
        }
    }

    #[test]
    fn only_a_refusal_by_the_target_counts_as_closed() {
        let target = SocketAddr::from(([192, 0, 2, 7], 80));
        let request = [5, 1, 0, 1, 192, 0, 2, 7, 0, 80];
        let kind = |reply: &[u8]| {
            with_proxy(&[(&request, reply)], |mut s| async move {
                request_connection(&mut s, target).await
            })
            .unwrap_err()
            .kind()
        };

        assert_eq!(kind(&[5, 5]), io::ErrorKind::ConnectionRefused);
        for status in [1, 2, 3, 4, 6, 7, 8, 200] {
            assert_eq!(kind(&[5, status]), io::ErrorKind::Other);
        }
        // OpenSSH hangs up when it can't connect to the target.
        assert_eq!(kind(&[]), io::ErrorKind::UnexpectedEof);
    }

    fn run_staged(
        script: &[(&[u8], &[u8])],
        login: Option<Login>,
        target: Option<SocketAddr>,
    ) -> Result<&'static str, Failure> {
        let (stream, mut proxy) = tokio::io::duplex(1024);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let proxy_task = async move {
                for (request, reply) in script {
                    let mut received = vec![0; request.len()];
                    proxy.read_exact(&mut received).await.unwrap();
                    assert_eq!(&received, *request);
                    proxy.write_all(reply).await.unwrap();
                }
            };
            let mut stream = stream;
            let deadline = Instant::now() + Duration::from_millis(500);
            let client = handshake_and_connect(&mut stream, login.as_ref(), target, deadline, 500);
            let (result, ()) = tokio::join!(client, proxy_task);
            result
        })
    }

    const LOGIN_REQUEST: &[u8] = &[
        1, 3, b'b', b'e', b'e', 7, b'h', b'u', b'n', b't', b'e', b'r', b'2',
    ];

    #[test]
    fn probe_accepts_no_auth() {
        let auth = run_staged(&[(&[5, 1, 0], &[5, 0])], None, None).expect("handshake ok");
        assert_eq!(auth, "none");
    }

    #[test]
    fn probe_logs_in_with_user_and_password() {
        let script: &[(&[u8], &[u8])] = &[(&[5, 2, 0, 2], &[5, 2]), (LOGIN_REQUEST, &[1, 0])];
        let auth = run_staged(script, Some(login()), None).expect("login ok");
        assert_eq!(auth, "password");
    }

    #[test]
    fn probe_reports_a_rejected_password() {
        let script: &[(&[u8], &[u8])] = &[(&[5, 2, 0, 2], &[5, 2]), (LOGIN_REQUEST, &[1, 1])];
        let failure = run_staged(script, Some(login()), None).unwrap_err();
        assert_eq!(failure.stage, "auth");
        assert!(failure.message.contains("拒绝"), "{}", failure.message);
    }

    #[test]
    fn probe_reports_greeting_failures() {
        for (reply, expected) in [(&[5, 0xff][..], "不接受"), (&[4, 0][..], "不是 SOCKS5")] {
            let script: &[(&[u8], &[u8])] = &[(&[5, 1, 0], reply)];
            let failure = run_staged(script, None, None).unwrap_err();
            assert_eq!(failure.stage, "greeting");
            assert!(failure.message.contains(expected), "{}", failure.message);
        }
        // The proxy wants a password but the URL has none.
        let failure = run_staged(&[(&[5, 1, 0], &[5, 2])], None, None).unwrap_err();
        assert_eq!(failure.stage, "greeting");
        assert!(failure.message.contains("没有提供"), "{}", failure.message);
    }

    #[test]
    fn probe_reports_connect_reply_codes() {
        let target: SocketAddr = "192.0.2.7:80".parse().unwrap();
        let script: &[(&[u8], &[u8])] = &[
            (&[5, 1, 0], &[5, 0]),
            (&[5, 1, 0, 1, 192, 0, 2, 7, 0, 80], &[5, 5]),
        ];
        let failure = run_staged(script, None, Some(target)).unwrap_err();
        assert_eq!(failure.stage, "connect");
        assert_eq!(failure.reply_code, Some(5));
        assert_eq!(failure.auth, "none");
        assert!(
            failure.message.contains("目标连接被拒绝"),
            "{}",
            failure.message
        );
    }

    #[test]
    fn probe_accepts_a_connect_reply() {
        let target: SocketAddr = "192.0.2.7:80".parse().unwrap();
        let script: &[(&[u8], &[u8])] = &[
            (&[5, 1, 0], &[5, 0]),
            (&[5, 1, 0, 1, 192, 0, 2, 7, 0, 80], &[5, 0]),
        ];
        let auth = run_staged(script, None, Some(target)).expect("connect ok");
        assert_eq!(auth, "none");
    }

    #[test]
    fn probe_times_out_during_the_greeting() {
        let (mut stream, mut proxy) = tokio::io::duplex(1024);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let failure = runtime.block_on(async move {
            let proxy_task = async move {
                let mut buf = [0u8; 3];
                proxy.read_exact(&mut buf).await.unwrap();
                tokio::time::sleep(Duration::from_millis(400)).await;
            };
            let deadline = Instant::now() + Duration::from_millis(50);
            let client = handshake_and_connect(&mut stream, None, None, deadline, 50);
            let (result, ()) = tokio::join!(client, proxy_task);
            result.unwrap_err()
        });
        assert_eq!(failure.stage, "greeting");
        assert!(failure.message.contains("超时"), "{}", failure.message);
    }
}
