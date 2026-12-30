//! The `rustscan-gui` binary: starts the local web GUI.

use clap::Parser;
use std::time::Duration;

/// Serve FastPortScan (FPS), the local web workbench.
#[derive(Debug, Parser)]
#[command(
    name = "rustscan-gui",
    version,
    about = "FastPortScan (FPS) - local web workbench",
    max_term_width = 120
)]
struct Args {
    /// The interface to bind to. Loopback (127.0.0.1) by default.
    #[arg(long, default_value = "127.0.0.1")]
    host: String,

    /// The TCP port to listen on.
    #[arg(long, default_value_t = 6026)]
    port: u16,

    /// Do not open the browser automatically.
    #[arg(long)]
    no_open: bool,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let address = format!("{}:{}", args.host, args.port);

    let listener = match tokio::net::TcpListener::bind(&address).await {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("error: could not bind to {address}: {error}");
            std::process::exit(1);
        }
    };

    let display_host = if matches!(args.host.as_str(), "0.0.0.0" | "::" | "[::]") {
        "127.0.0.1".to_owned()
    } else {
        args.host.clone()
    };
    let url = format!("http://{display_host}:{}/", args.port);
    println!("RustScan GUI is running at {url}");
    println!("Press Ctrl-C to stop.");

    if !args.no_open {
        open_browser(&url);
    }

    // Let the GUI auth manager know the real bind address so `FPS_AUTH=auto`
    // forces authentication whenever we listen on non-loopback interfaces.
    std::env::set_var("FPS_BIND_HOST", &args.host);

    let service = rustscan::gui::server::app()
        .into_make_service_with_connect_info::<std::net::SocketAddr>();

    if let Err(error) = axum::serve(listener, service)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        eprintln!("error: server stopped: {error}");
        std::process::exit(1);
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            eprintln!("error: failed to listen for Ctrl-C: {error}");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(error) => {
                eprintln!("error: failed to listen for SIGTERM: {error}");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
    // Let long-lived SSE streams end promptly so graceful shutdown never
    // hangs until Docker escalates to SIGKILL.
    rustscan::gui::server::notify_shutdown();
}

/// Opens the GUI in the default browser, best effort.
fn open_browser(url: &str) {
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    return;

    let url = url.to_owned();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        #[cfg(target_os = "linux")]
        let mut command = std::process::Command::new("xdg-open");
        #[cfg(target_os = "macos")]
        let mut command = std::process::Command::new("open");
        #[cfg(target_os = "windows")]
        let mut command = std::process::Command::new("cmd");

        #[cfg(not(target_os = "windows"))]
        command.arg(&url);
        #[cfg(target_os = "windows")]
        command.args(["/C", "start", "", url.as_str()]);

        let _ = command.spawn();
    });
}
