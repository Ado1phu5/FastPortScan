//! Runs one scan on a dedicated thread and forwards its results into a
//! [`Scan`] that the HTTP layer watches.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::address::parse_targets;
use crate::batch::{scan_runtime, set_up_scanner};
use crate::gui::{lock, now_ms, HostResult, OpenPort, Scan, ScanPhase, ScanStatus};
use crate::input::Opts;
use crate::scanner::{HostScan, PortStatus, ScanEvent};
use crate::scripts::{init_scripts, run_scripts, Host, ScriptEvent, ScriptFile};

/// One port-scanning phase: TCP always runs, UDP runs second when requested.
struct Phase<'a> {
    protocol: &'static str,
    opts: &'a Opts,
    final_phase: bool,
}

/// How many ports one phase scans per host.
fn port_count(opts: &Opts) -> usize {
    let all = match &opts.ports {
        Some(ports) => ports.clone(),
        None => opts
            .range
            .as_ref()
            .map_or_else(|| (1..=u16::MAX).collect(), |ranges| ranges.ports()),
    };
    match &opts.exclude_ports {
        Some(exclude) if !exclude.is_empty() => {
            let ex: std::collections::HashSet<u16> = exclude.iter().copied().collect();
            all.into_iter().filter(|p| !ex.contains(p)).count()
        }
        _ => all.len(),
    }
}

use crate::gui::{PortSlotGuard, ScanManager};

/// Starts a queued scan on a dedicated thread, releasing its port slot once
/// port phases finish (so the next queued scan can overlap script execution).
pub(crate) fn spawn_queued(
    scan: Arc<Mutex<Scan>>,
    opts: Opts,
    udp_opts: Option<Opts>,
    manager: Arc<ScanManager>,
) {
    let scan_for_thread = Arc::clone(&scan);
    let manager_for_thread = Arc::clone(&manager);
    let launched = thread::Builder::new()
        .name("rustscan-gui-scan".to_owned())
        .spawn(move || {
            let slot_guard = PortSlotGuard::new(manager_for_thread.clone());
            if catch_unwind(AssertUnwindSafe(|| {
                run(&scan_for_thread, &opts, udp_opts.as_ref(), &slot_guard);
            }))
            .is_err()
            {
                fail(&scan_for_thread, "the scan thread panicked");
            }
            slot_guard.release();
            drop(slot_guard);
            manager_for_thread.on_run_thread_done(&scan_for_thread);
        });
    if let Err(error) = launched {
        fail(&scan, &format!("could not start the scan thread: {error}"));
        manager.release_port_slot();
    }
}

fn run(
    scan: &Arc<Mutex<Scan>>,
    opts: &Opts,
    udp_opts: Option<&Opts>,
    slot_guard: &PortSlotGuard,
) {
    {
        let mut guard = lock(scan);
        guard.status = ScanStatus::Running;
        guard.phase = ScanPhase::Resolving;
        guard.started_at = Some(now_ms());
        guard.add_event("info", "开始解析扫描目标…");
    }

    let family_v6 = lock(scan).params.is_ipv6();
    let mut targets = parse_targets(opts);
    // Filter resolved addresses by requested family so dual-stack hostnames
    // scan only their AAAA records in IPv6 mode and A records in IPv4 mode.
    targets.ips.retain(|ip| ip.is_ipv6() == family_v6);
    let hostnames: HashMap<IpAddr, String> = targets.hostnames.clone();
    let ips = targets.ips.clone();
    let stop = {
        let guard = lock(scan);
        Arc::clone(&guard.stop)
    };

    if stop.load(Ordering::Relaxed) {
        mark_cancelled(scan);
        return;
    }

    {
        let mut guard = lock(scan);
        guard.resolved_targets = ips.iter().map(IpAddr::to_string).collect();
        guard.hosts_total = ips.len();
        // Progress covers both phases: TCP ports plus UDP ports per host.
        let total_ports = port_count(opts) + udp_opts.map_or(0, port_count);
        guard.ports_total = total_ports.saturating_mul(ips.len());
        guard.ports_scanned.store(0, Ordering::Relaxed);
        for message in &targets.warnings {
            guard.warnings.push(message.clone());
            guard.add_event("warning", message.clone());
        }
        guard.add_event("info", format!("解析到 {} 个目标地址", ips.len()));
        if family_v6 && std::net::UdpSocket::bind((std::net::Ipv6Addr::LOCALHOST, 0)).is_err() {
            let msg = "当前运行环境未检测到可用的 IPv6 回环协议栈，IPv6 扫描可能失败（请确认宿主机与容器已启用 IPv6）".to_owned();
            guard.warnings.push(msg.clone());
            guard.add_event("warning", msg);
        }
        if ips.is_empty() {
            let msg = if family_v6 {
                "未解析到任何 IPv6 地址：若目标为域名，请确认存在 AAAA 记录；或检查目标与 IP 协议模式是否匹配。".to_owned()
            } else {
                "未解析到任何 IPv4 地址：若目标为域名，请确认存在 A 记录；或检查目标与 IP 协议模式是否匹配。".to_owned()
            };
            guard.status = ScanStatus::Failed;
            guard.phase = ScanPhase::Done;
            guard.error = Some(msg.clone());
            guard.add_event("error", msg);
            guard.finished_at = Some(now_ms());
            return;
        }
    }

    let selected = if opts.runs_scripts() {
        match init_scripts(opts) {
            Ok(selected) => Some(selected),
            Err(error) => {
                fail(scan, &format!("Initiating scripts failed!\n{error}"));
                return;
            }
        }
    } else {
        None
    };

    // Same pipeline as the CLI: scripts run on worker threads *while* ports are
    // still being scanned, up to `scripts_parallel` hosts at once.
    let scripts_during_scan = match &selected {
        Some(_) if ips.len() > 1 => usize::from(opts.scripts_parallel).max(1),
        _ => 0,
    };
    let script_pool = selected.as_ref().map(|selected| {
        let parallel = usize::from(opts.scripts_parallel).clamp(1, ips.len().max(1));
        let timeout = (opts.scripts_timeout > 0).then(|| Duration::from_secs(opts.scripts_timeout));
        ScriptPool::start(
            Arc::new(selected.scripts.clone()),
            timeout,
            parallel,
            Arc::clone(scan),
            Arc::clone(&stop),
        )
    });

    if let Some(pool) = &script_pool {
        lock(scan).add_event(
            "info",
            format!("脚本流水线已启动：{} 个并行工作线程，随扫随跑。", pool.workers()),
        );
    }

    let phases: Vec<Phase<'_>> = {
        let mut phases = vec![Phase {
            protocol: "tcp",
            opts,
            final_phase: udp_opts.is_none(),
        }];
        if let Some(udp) = udp_opts {
            phases.push(Phase {
                protocol: "udp",
                opts: udp,
                final_phase: true,
            });
        }
        phases
    };

    {
        let mut guard = lock(scan);
        guard.phase = ScanPhase::Scanning;
        guard.add_event("info", "开始扫描端口…");
    }

    let warn = |message: String| {
        let mut guard = lock(scan);
        guard.warnings.push(message.clone());
        guard.add_event("warning", message);
    };

    let runtime = match scan_runtime() {
        Ok(runtime) => runtime,
        Err(error) => {
            fail(scan, &format!("could not start the scan: {error}"));
            return;
        }
    };

    for phase in &phases {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if phase.protocol == "udp" {
            lock(scan).add_event("info", "TCP 端口扫描完成，开始 UDP 端口扫描…");
        }
        let (scanner, _batch_size) =
            match set_up_scanner(phase.opts, &ips, scripts_during_scan, warn) {
                Ok(pair) => pair,
                Err(error) => {
                    fail(scan, &error);
                    return;
                }
            };
        let scanner = scanner
            .with_quiet_output()
            .with_cancel_flag(Arc::clone(&stop));

        let protocol = phase.protocol;
        let final_phase = phase.final_phase;
        let closed = phase.opts.closed;
        let scan_arc = Arc::clone(scan);
        let stop_for_host = Arc::clone(&stop);
        let hostnames_for_host = hostnames.clone();
        let pool_for_host = script_pool.as_ref();
        let mut scripts_submitted: HashSet<IpAddr> = HashSet::new();
        let mut on_host_done = move |host: HostScan| {
            if stop_for_host.load(Ordering::Relaxed) {
                return;
            }
            // Collect TCP script input before record_host_done consumes `host`.
            let script_job = if protocol == "tcp" {
                pool_for_host.map(|_| Host {
                    ip: host.ip,
                    hostname: hostnames_for_host.get(&host.ip).cloned(),
                    open_ports: host.open_ports.clone(),
                    closed_ports: if closed {
                        Some(host.closed_ports.clone())
                    } else {
                        None
                    },
                })
            } else {
                None
            };
            record_host_done(
                &scan_arc,
                &hostnames_for_host,
                host,
                closed,
                protocol,
                final_phase,
            );
            if let (Some(pool), Some(job)) = (pool_for_host, script_job) {
                if !job.open_ports.is_empty() && scripts_submitted.insert(job.ip) {
                    pool.submit(job);
                }
            }
        };

        let scan_for_events = Arc::clone(scan);
        let stop_for_events = Arc::clone(&stop);
        let ports_counter = lock(scan).ports_scanned.clone();
        let hostnames_for_events = hostnames.clone();
        let mut on_event = move |event: ScanEvent| {
            if let ScanEvent::Scanned { ip, status } = event {
                record_port(
                    &scan_for_events,
                    &ports_counter,
                    &stop_for_events,
                    &hostnames_for_events,
                    ip,
                    status,
                    protocol,
                );
            }
        };

        // Drop the scan future immediately on cancel so in-flight sockets and
        // interval sleeps are torn down at once, instead of waiting a batch.
        let scan_future =
            scanner.run_with_hosts_and_events(&mut on_host_done, &mut on_event);
        runtime.block_on(run_until_cancelled(scan_future, &stop));
    }
    slot_guard.release();

    if stop.load(Ordering::Relaxed) {
        drop(script_pool);
        mark_cancelled(scan);
        return;
    }

    // Hosts that had no finding in the final phase never receive a host-done
    // callback, so finalize every host card once all phases have finished.
    {
        let mut guard = lock(scan);
        guard.hosts_done = guard.hosts_total;
        let mut any_changed = false;
        for host in &mut guard.hosts {
            if !host.done {
                host.done = true;
                any_changed = true;
            }
        }
        if any_changed {
            guard.version = guard.version.saturating_add(1);
            let version = guard.version;
            for host in &mut guard.hosts {
                host.version = version;
            }
        }
    }

    if let Some(pool) = script_pool {
        let pending = pool.pending();
        {
            let mut guard = lock(scan);
            if pending > 0 {
                guard.phase = ScanPhase::Scripts;
                guard.add_event(
                    "info",
                    format!("端口扫描完成，等待剩余脚本收尾（{pending} 台主机排队/执行中）…"),
                );
            } else {
                guard.add_event("info", "端口扫描完成，脚本已随扫随跑全部结束。");
            }
        }
        pool.finish();
        if stop.load(Ordering::Relaxed) {
            mark_cancelled(scan);
            return;
        }
    }

    let (hosts, ports) = {
        let guard = lock(scan);
        (guard.hosts.len(), guard.open_ports_total)
    };
    {
        let mut guard = lock(scan);
        guard.status = ScanStatus::Finished;
        guard.phase = ScanPhase::Done;
        guard.finished_at = Some(now_ms());
        guard.add_event(
            "info",
            format!("扫描完成：{hosts} 台主机，{ports} 个开放端口。"),
        );
    }
}

async fn run_until_cancelled<F: std::future::Future<Output = Vec<PortStatus>>>(
    future: F,
    stop: &AtomicBool,
) {
    tokio::pin!(future);
    tokio::select! {
        _ = &mut future => {}
        _ = async {
            while !stop.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        } => {}
    }
}

/// Sort key for open ports: ascending by port, TCP before UDP on the same port.
fn port_key(entry: &OpenPort) -> (u16, &str) {
    (entry.port, entry.protocol.as_str())
}

/// Records one finished port the moment the scanner reports it. Closed or
/// filtered ports only touch the atomic progress counter and never lock the
/// scan mutex, keeping the hot scan loop free of lock contention.
fn record_port(
    scan: &Arc<Mutex<Scan>>,
    ports_counter: &AtomicUsize,
    stop: &AtomicBool,
    hostnames: &HashMap<IpAddr, String>,
    ip: IpAddr,
    status: Option<PortStatus>,
    protocol: &'static str,
) {
    if stop.load(Ordering::Relaxed) {
        return;
    }
    let Some(PortStatus::Open(socket)) = status else {
        ports_counter.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let found = OpenPort {
        port: socket.port(),
        protocol: protocol.to_owned(),
    };
    let mut guard = lock(scan);
    if guard.stop.load(Ordering::Relaxed) || guard.status == ScanStatus::Cancelled {
        return;
    }
    ports_counter.fetch_add(1, Ordering::Relaxed);
    let ip_text = ip.to_string();
    let index = match guard.host_index.get(&ip_text).copied() {
        Some(index) => index,
        None => {
            let index = guard.hosts.len();
            guard.hosts.push(HostResult {
                ip: ip_text.clone(),
                hostname: hostnames.get(&ip).cloned(),
                open_ports: Vec::new(),
                closed_ports: Vec::new(),
                done: false,
                version: 0,
            });
            guard.host_index.insert(ip_text, index);
            index
        }
    };
    let inserted = {
        let host = &mut guard.hosts[index];
        match host
            .open_ports
            .binary_search_by(|probe| port_key(probe).cmp(&port_key(&found)))
        {
            Ok(_) => false,
            Err(position) => {
                host.open_ports.insert(position, found.clone());
                true
            }
        }
    };
    if inserted {
        guard.open_ports_total += 1;
        guard.touch_host(index);
        guard.add_event("port", format!("{}/{} open", std::net::SocketAddr::new(ip, found.port), protocol));
    }
}

/// Finalizes one host once every port of a phase has been scanned: merges any
/// open ports the per-port events have not reported yet (the last port's event
/// is delivered just after this callback), fills in closed ports (TCP only),
/// and marks the host as done after the last phase.
fn record_host_done(
    scan: &Arc<Mutex<Scan>>,
    hostnames: &HashMap<IpAddr, String>,
    host: HostScan,
    closed: bool,
    protocol: &'static str,
    final_phase: bool,
) {
    let mut guard = lock(scan);
    if guard.stop.load(Ordering::Relaxed) || guard.status == ScanStatus::Cancelled {
        return;
    }
    let ip_text = host.ip.to_string();
    let index = match guard.host_index.get(&ip_text).copied() {
        Some(index) => index,
        None => {
            let index = guard.hosts.len();
            guard.hosts.push(HostResult {
                ip: ip_text.clone(),
                hostname: hostnames.get(&host.ip).cloned(),
                open_ports: Vec::new(),
                closed_ports: Vec::new(),
                done: false,
                version: 0,
            });
            guard.host_index.insert(ip_text.clone(), index);
            index
        }
    };
    let mut newly_added: Vec<OpenPort> = Vec::new();
    let mut changed = false;
    let total_open;
    {
        let entry = &mut guard.hosts[index];
        for &port in &host.open_ports {
            let found = OpenPort {
                port,
                protocol: protocol.to_owned(),
            };
            if let Err(position) = entry
                .open_ports
                .binary_search_by(|probe| port_key(probe).cmp(&port_key(&found)))
            {
                entry.open_ports.insert(position, found.clone());
                newly_added.push(found);
                changed = true;
            }
        }
        if closed && protocol == "tcp" && entry.closed_ports != host.closed_ports {
            entry.closed_ports = host.closed_ports;
            changed = true;
        }
        if final_phase && !entry.done {
            entry.done = true;
            changed = true;
        }
        total_open = entry.open_ports.len();
    }
    if final_phase {
        guard.hosts_done += 1;
    }
    guard.open_ports_total += newly_added.len();
    for port in newly_added {
        guard.add_event(
            "port",
            format!("{ip_text}:{}/{} open", port.port, port.protocol),
        );
    }
    if final_phase {
        guard.add_event("host", format!("{}: {} 个开放端口", host.ip, total_open));
    }
    if changed {
        guard.touch_host(index);
    }
}

fn record_script_event(scan: &Arc<Mutex<Scan>>, ip: IpAddr, event: ScriptEvent) {
    let mut guard = lock(scan);
    if guard.stop.load(Ordering::Relaxed) {
        return;
    }
    match event {
        ScriptEvent::Started(line) => {
            guard.add_event("script", format!("$ [{ip}] {line}"));
        }
        ScriptEvent::Finished(result) => {
            let code = result
                .exit_code
                .map_or_else(|| "n/a".to_owned(), |code| code.to_string());
            let text = match result.error.as_deref() {
                Some(error) if result.timed_out => {
                    format!("[{ip}] {} 超时结束: {error}", result.script)
                }
                Some(error) => format!("[{ip}] {} 结束 (exit {code}): {error}", result.script),
                None => format!("[{ip}] {} 结束 (exit {code})", result.script),
            };
            guard.add_event("script", text);
            if !result.stdout.trim().is_empty() {
                for line in result.stdout.lines().take(20) {
                    guard.add_event("script", format!("[{ip}] {line}"));
                }
            }
        }
    }
}

/// Runs scripts on `parallel` worker threads while ports are still scanning.
/// Shares the scan's `stop` flag, so cancelling stops child processes too.
struct ScriptPool {
    sender: Option<mpsc::Sender<Host>>,
    threads: Vec<JoinHandle<()>>,
    pending: Arc<AtomicUsize>,
}

impl ScriptPool {
    fn start(
        scripts: Arc<Vec<ScriptFile>>,
        timeout: Option<Duration>,
        parallel: usize,
        scan: Arc<Mutex<Scan>>,
        stop: Arc<AtomicBool>,
    ) -> Self {
        let workers = parallel.max(1);
        let (sender, receiver) = mpsc::channel::<Host>();
        let receiver = Arc::new(Mutex::new(receiver));
        let pending = Arc::new(AtomicUsize::new(0));

        let threads = (0..workers)
            .filter_map(|worker_id| {
                let receiver = Arc::clone(&receiver);
                let scripts = Arc::clone(&scripts);
                let pending = Arc::clone(&pending);
                let scan = Arc::clone(&scan);
                let stop = Arc::clone(&stop);
                thread::Builder::new()
                    .name(format!("rustscan-gui-script-{worker_id}"))
                    .spawn(move || loop {
                        if stop.load(Ordering::Relaxed) {
                            break;
                        }
                        let received = {
                            let receiver = receiver
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            receiver.recv()
                        };
                        let Ok(host) = received else { break };
                        if !stop.load(Ordering::Relaxed) {
                            run_scripts(&scripts, &host, timeout, &stop, |event| {
                                record_script_event(&scan, host.ip, event);
                            });
                        }
                        pending.fetch_sub(1, Ordering::AcqRel);
                    })
                    .ok()
            })
            .collect();

        Self {
            sender: Some(sender),
            threads,
            pending,
        }
    }

    fn workers(&self) -> usize {
        self.threads.len()
    }

    fn submit(&self, host: Host) {
        let Some(sender) = &self.sender else { return };
        self.pending.fetch_add(1, Ordering::AcqRel);
        if sender.send(host).is_err() {
            self.pending.fetch_sub(1, Ordering::AcqRel);
        }
    }

    fn pending(&self) -> usize {
        self.pending.load(Ordering::Acquire)
    }

    fn finish(mut self) {
        self.close_and_join();
    }

    fn close_and_join(&mut self) {
        // Closing the channel lets idle workers exit once the queue is drained.
        drop(self.sender.take());
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

impl Drop for ScriptPool {
    fn drop(&mut self) {
        // Called on cancel/error paths too: close the channel and join workers,
        // which exit as soon as `stop` aborts their current script.
        self.close_and_join();
    }
}

fn mark_cancelled(scan: &Arc<Mutex<Scan>>) {
    let mut guard = lock(scan);
    let already_logged = guard.status == ScanStatus::Cancelled
        && guard.finished_at.is_some()
        && guard
            .events
            .back()
            .is_some_and(|event| event.text == "扫描已停止。");
    guard.status = ScanStatus::Cancelled;
    guard.phase = ScanPhase::Done;
    if guard.finished_at.is_none() {
        guard.finished_at = Some(now_ms());
    }
    if !already_logged {
        guard.add_event("warning", "扫描已停止。");
    }
}

fn fail(scan: &Arc<Mutex<Scan>>, message: &str) {
    let mut guard = lock(scan);
    if guard.status == ScanStatus::Cancelled {
        return;
    }
    guard.status = ScanStatus::Failed;
    guard.phase = ScanPhase::Done;
    guard.error = Some(message.to_owned());
    guard.add_event("error", message);
    guard.finished_at = Some(now_ms());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::Scan;
    use crate::input::PortRanges;

    #[test]
    #[cfg(unix)]
    fn script_pool_runs_hosts_in_parallel() {
        let scan = Arc::new(Mutex::new(Scan::new("t1".to_owned(), String::new())));
        let stop = Arc::new(AtomicBool::new(false));
        let script = ScriptFile {
            port: Some(PortRanges(vec![(80, 80)])),
            call_format: Some("sleep 0.3 && echo hello".to_owned()),
            ..ScriptFile::default()
        };
        let pool = ScriptPool::start(
            Arc::new(vec![script]),
            None,
            3,
            Arc::clone(&scan),
            Arc::clone(&stop),
        );
        let started = std::time::Instant::now();
        for i in 1..=3 {
            pool.submit(Host {
                ip: IpAddr::from([127, 0, 0, i]),
                hostname: None,
                open_ports: vec![80],
                closed_ports: None,
            });
        }
        assert_eq!(pool.pending(), 3);
        pool.finish();
        let elapsed = started.elapsed();
        // Sequential execution would take >= 0.9 s; parallel takes ~0.3 s.
        assert!(
            elapsed < Duration::from_millis(800),
            "expected parallel scripts, took {:?}", elapsed
        );
        let guard = lock(&scan);
        assert_eq!(
            guard.events.iter().filter(|e| e.text.contains("结束")).count(),
            3,
            "events: {:?}",
            guard.events.iter().map(|e| &e.text).collect::<Vec<_>>()
        );
        assert_eq!(
            guard
                .events
                .iter()
                .filter(|e| e.text.starts_with('[') && e.text.ends_with(" hello"))
                .count(),
            3
        );
    }

    #[test]
    #[cfg(unix)]
    fn script_pool_stop_kills_running_script() {
        let scan = Arc::new(Mutex::new(Scan::new("t2".to_owned(), String::new())));
        let stop = Arc::new(AtomicBool::new(false));
        let script = ScriptFile {
            port: Some(PortRanges(vec![(80, 80)])),
            call_format: Some("sleep 30".to_owned()),
            ..ScriptFile::default()
        };
        let pool = ScriptPool::start(
            Arc::new(vec![script]),
            None,
            2,
            Arc::clone(&scan),
            Arc::clone(&stop),
        );
        for i in 1..=2 {
            pool.submit(Host {
                ip: IpAddr::from([127, 0, 0, i]),
                hostname: None,
                open_ports: vec![80],
                closed_ports: None,
            });
        }
        std::thread::sleep(Duration::from_millis(150));
        let started = std::time::Instant::now();
        stop.store(true, Ordering::Relaxed);
        drop(pool);
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(3),
            "stop did not abort running script quickly: {:?}", elapsed
        );
    }
}
