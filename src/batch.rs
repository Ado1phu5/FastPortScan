//! Shared logic for turning resolved targets and [`Opts`] into a ready
//! [`Scanner`].
//!
//! The command-line binary and the GUI server build the scanner in exactly
//! the same way, so both call [`set_up_scanner`]. The batch-size helpers were
//! moved out of `src/main.rs` so the GUI can reuse them without duplicating
//! any of the scan logic.

use crate::input::{Opts, ScanType};
use crate::port_strategy::PortStrategy;
use crate::scanner::{check_syn_scan, Scanner};
use crate::{detail, warning};
use log::{debug, info};
use std::net::IpAddr;
use std::time::Duration;

// Average value for Ubuntu.
#[cfg(unix)]
pub(crate) const DEFAULT_FILE_DESCRIPTORS_LIMIT: usize = 8000;
// Safest batch size based on experimentation.
#[cfg(unix)]
pub(crate) const AVERAGE_BATCH_SIZE: usize = 3000;

/// Sets up the scan of `ips` that the options ask for. Returns the scanner and
/// its batch size.
///
/// `warn` is called if this has to be a connect scan instead of a SYN scan.
///
/// # Errors
///
/// Returns an error if the proxy can't be used.
pub fn set_up_scanner(
    opts: &Opts,
    ips: &[IpAddr],
    scripts_during_scan: usize,
    warn: impl FnOnce(String),
) -> Result<(Scanner, usize), String> {
    let syn_scan = can_syn_scan(opts, ips, warn);
    // The open file limit does not matter to a SYN scan, which sends every
    // probe over the same socket.
    let batch_size = if syn_scan {
        opts.batch_size
    } else {
        effective_batch_size(opts, scripts_during_scan)
    };
    debug!("Effective batch size: {batch_size}");

    let mut scanner = Scanner::new(
        ips,
        batch_size,
        Duration::from_millis(opts.timeout.into()),
        opts.tries,
        opts.greppable,
        PortStrategy::pick(&opts.range, opts.ports.clone(), opts.scan_order),
        opts.accessible,
        opts.exclude_ports.clone().unwrap_or_default(),
        opts.udp,
    )
    .with_host_group(host_group(opts, batch_size, scripts_during_scan))
    .with_open_port_output();
    if opts.closed {
        scanner = scanner.with_closed_ports();
    }
    if opts.interval > 0 {
        scanner = scanner.with_interval(Duration::from_millis(opts.interval));
    }
    if let Some(count) = opts.stop_after {
        scanner = scanner.with_stop_after(count);
    }
    if let Some(url) = &opts.proxy {
        let wait = Duration::from_millis(opts.timeout.into());
        let proxy = scan_runtime()
            .and_then(|runtime| runtime.block_on(url.find(wait)))
            .map_err(|e| format!("could not use the proxy at {url}: {e}"))?;
        scanner = scanner.with_proxy(proxy);
    }
    if syn_scan {
        scanner = scanner.with_syn_scan();
    }
    if opts.adaptive {
        scanner = scanner.with_adaptive_timing();
    }
    debug!("Scanner finished building: {scanner:?}");
    Ok((scanner, batch_size))
}

/// Whether to run a SYN scan: the user asked for one and the system allows it.
/// Calls `warn` when it has to fall back to a connect scan.
pub fn can_syn_scan(opts: &Opts, ips: &[IpAddr], warn: impl FnOnce(String)) -> bool {
    if opts.scan_type != ScanType::Syn || opts.udp {
        return false;
    }
    match check_syn_scan(ips) {
        Ok(()) => true,
        Err(e) => {
            warn(format!(
                "no SYN scan possible: {e}. Running a connect scan instead."
            ));
            false
        }
    }
}

/// Determines the actual batch size used by the scanner.
///
/// Unix systems may reduce the requested batch size according to the process
/// file-descriptor limit. Other platforms, including Windows, use the batch
/// size explicitly requested by the user.
pub fn effective_batch_size(opts: &Opts, scripts_during_scan: usize) -> usize {
    #[cfg(unix)]
    {
        let ulimit = adjust_ulimit_size(opts);
        let batch_size = infer_batch_size(opts, ulimit);
        leave_room_for_scripts(batch_size, ulimit, scripts_during_scan)
    }

    #[cfg(not(unix))]
    {
        let _ = scripts_during_scan;
        opts.batch_size
    }
}

/// Lowers the batch size if scripts that run during the scan would otherwise
/// run into the file descriptor limit, which also ends the scan.
#[cfg(unix)]
pub fn leave_room_for_scripts(
    batch_size: usize,
    ulimit: usize,
    scripts_during_scan: usize,
) -> usize {
    // RustScan's own files, and the pipes of each script while it starts.
    const OWN_FILES: usize = 32;
    const FILES_PER_SCRIPT: usize = 8;

    if scripts_during_scan == 0 {
        return batch_size;
    }
    let reserved = OWN_FILES + FILES_PER_SCRIPT * scripts_during_scan;
    batch_size.min(ulimit.saturating_sub(reserved)).max(1)
}

/// How many hosts to scan at a time, where 0 means all of them.
///
/// The scanner goes through all hosts for one port before the next port, so
/// they would all be done at the very end, and so would the scripts. If scripts
/// run during the scan, keep to as many hosts as the batch can be spread over
/// without opening more connections to each than most devices can take.
pub fn host_group(opts: &Opts, batch_size: usize, scripts_during_scan: usize) -> usize {
    const CONNECTIONS_PER_HOST: usize = 256;

    match opts.host_group {
        Some(hosts) => hosts,
        // Each group would wait for the interval on its own.
        None if opts.interval > 0 => 0,
        None if scripts_during_scan == 0 => 0,
        None => batch_size
            .div_ceil(CONNECTIONS_PER_HOST)
            .max(scripts_during_scan),
    }
}

/// Builds the current-thread runtime that runs one scan.
pub fn scan_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
}

#[cfg(unix)]
fn adjust_ulimit_size(opts: &Opts) -> usize {
    use rlimit::Resource;
    use std::convert::TryInto;

    if let Some(limit) = opts.ulimit {
        let limit = limit as u64;
        if Resource::NOFILE.set(limit, limit).is_ok() {
            detail!(
                format!("Automatically increasing ulimit value to {limit}."),
                opts.greppable,
                opts.accessible
            );
        } else {
            warning!(
                "ERROR. Failed to set ulimit value.",
                opts.greppable,
                opts.accessible
            );
        }
    }

    let (soft, _) = Resource::NOFILE.get().unwrap();
    // On 32-bit targets the soft limit (e.g. RLIM_INFINITY) may not fit in a
    // usize. Fall back to the conservative default rather than usize::MAX,
    // which would skip every batch-size adjustment in infer_batch_size.
    soft.try_into().unwrap_or(DEFAULT_FILE_DESCRIPTORS_LIMIT)
}

#[cfg(unix)]
fn infer_batch_size(opts: &Opts, ulimit: usize) -> usize {
    let mut batch_size = opts.batch_size;

    // Adjust the batch size when the ulimit value is lower than the desired batch size
    if ulimit < batch_size {
        warning!("File limit is lower than default batch size. Consider upping with --ulimit. May cause harm to sensitive servers",
            opts.greppable, opts.accessible
        );

        // When the OS supports high file limits like 8000, but the user
        // selected a batch size higher than this we should reduce it to
        // a lower number.
        if ulimit < AVERAGE_BATCH_SIZE {
            // ulimit is smaller than average batch size
            // user must have very small ulimit
            // decrease batch size to half of ulimit
            warning!("Your file limit is very small, which negatively impacts RustScan's speed. Use the Docker image, or up the Ulimit with '--ulimit 5000'. ", opts.greppable, opts.accessible);
            info!("Halving batch_size because ulimit is smaller than average batch size");
            batch_size = ulimit / 2;
        } else if ulimit > DEFAULT_FILE_DESCRIPTORS_LIMIT {
            info!("Batch size is now average batch size");
            batch_size = AVERAGE_BATCH_SIZE;
        } else {
            batch_size = ulimit - 100;
        }
    }
    // When the ulimit is higher than the batch size let the user know that the
    // batch size can be increased unless they specified the ulimit themselves.
    // With a proxy, the proxy is the limit.
    else if ulimit + 2 > batch_size && opts.ulimit.is_none() && opts.proxy.is_none() {
        detail!(format!("File limit higher than batch size. Can increase speed by increasing batch size '-b {}'.", ulimit - 100),
        opts.greppable, opts.accessible);
    }

    batch_size
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    use super::effective_batch_size;
    #[cfg(unix)]
    use super::{adjust_ulimit_size, infer_batch_size, leave_room_for_scripts};
    use super::{host_group, Opts};

    #[test]
    #[cfg(unix)]
    fn batch_size_lowered() {
        let opts = Opts {
            batch_size: 50_000,
            ..Default::default()
        };
        let batch_size = infer_batch_size(&opts, 120);

        assert!(batch_size < opts.batch_size);
    }

    #[test]
    #[cfg(unix)]
    fn batch_size_lowered_average_size() {
        let opts = Opts {
            batch_size: 50_000,
            ..Default::default()
        };
        let batch_size = infer_batch_size(&opts, 9_000);

        assert_eq!(batch_size, 3_000);
    }

    #[test]
    #[cfg(unix)]
    fn batch_size_equals_ulimit_lowered() {
        // because ulimit and batch size are same size, batch size is lowered
        // to ULIMIT - 100
        let opts = Opts {
            batch_size: 50_000,
            ..Default::default()
        };
        let batch_size = infer_batch_size(&opts, 5_000);

        assert_eq!(batch_size, 4_900);
    }

    #[test]
    #[cfg(unix)]
    fn batch_size_adjusted_2000() {
        // ulimit == batch_size
        let opts = Opts {
            batch_size: 50_000,
            ulimit: Some(2_000),
            ..Default::default()
        };
        let batch_size = adjust_ulimit_size(&opts);

        assert_eq!(batch_size, 2_000);
    }

    #[test]
    #[cfg(unix)]
    fn batch_size_leaves_room_for_scripts() {
        // Far below the limit, or no scripts during the scan: no change.
        assert_eq!(leave_room_for_scripts(4_500, 8_000, 4), 4_500);
        assert_eq!(leave_room_for_scripts(5_000, 5_000, 0), 5_000);

        assert_eq!(leave_room_for_scripts(5_000, 5_000, 4), 4_936);
        assert_eq!(leave_room_for_scripts(20, 40, 4), 1);
    }

    #[test]
    fn hosts_are_scanned_in_groups_if_scripts_run_during_the_scan() {
        let opts = Opts::default();
        assert_eq!(host_group(&opts, 4_500, 4), 18);
        assert_eq!(host_group(&opts, 100, 4), 4);
        assert_eq!(host_group(&opts, 4_500, 0), 0);

        let opts = Opts {
            interval: 100,
            ..Default::default()
        };
        assert_eq!(host_group(&opts, 4_500, 4), 0);

        let opts = Opts {
            host_group: Some(2),
            ..opts
        };
        assert_eq!(host_group(&opts, 4_500, 0), 2);
    }

    #[test]
    #[cfg(unix)]
    fn test_high_ulimit_no_greppable_mode() {
        let opts = Opts {
            batch_size: 10,
            greppable: false,
            ..Default::default()
        };

        let batch_size = infer_batch_size(&opts, 1_000_000);

        assert_eq!(batch_size, opts.batch_size);
    }

    #[test]
    #[cfg(windows)]
    fn windows_batch_size_uses_requested_value() {
        let opts = Opts {
            batch_size: 50,
            ..Default::default()
        };

        assert_eq!(effective_batch_size(&opts, 4), 50);
    }

    #[test]
    #[cfg(windows)]
    fn windows_batch_size_preserves_large_requested_value() {
        let opts = Opts {
            batch_size: 12_345,
            ..Default::default()
        };

        assert_eq!(effective_batch_size(&opts, 4), 12_345);
    }

    #[test]
    #[cfg(windows)]
    fn windows_batch_size_preserves_single_connection() {
        let opts = Opts {
            batch_size: 1,
            ..Default::default()
        };

        assert_eq!(effective_batch_size(&opts, 4), 1);
    }
}
