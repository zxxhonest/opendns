use anyhow::Context;
use clap::Parser;
use opendns::cache::persist::{load_snapshot, save_snapshot, spawn_persist_loop};
use opendns::cache::prefetch::spawn_prefetch_loop;
use opendns::config::Config;
use opendns::dhcp::DhcpService;
use opendns::dns::handler::AppState;
use opendns::dns::{bind_dns_listeners, spawn_dns_servers};
use opendns::web::spawn_webui_server;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(name = "opendns", version, about = "High hit-rate DNS server with optimistic caching, GeoSite routing, and embedded React WebUI")]
struct Cli {
    /// Path to dnsmasq-style configuration file
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Override DNS listening port
    #[arg(long)]
    port: Option<u16>,

    /// Override WebUI listening address (e.g. 0.0.0.0:8080)
    #[arg(long)]
    webui_listen: Option<String>,

    /// Validate configuration file and exit
    #[arg(long)]
    check_config: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // rustls 0.23 requires installing a default CryptoProvider before TLS handshakes
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("opendns=info,warn")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();
    let explicit_config = cli.config.is_some();
    let config_path = cli
        .config
        .unwrap_or_else(|| PathBuf::from("opendns.conf"));

    let (mut cfg, warnings) = if config_path.exists() {
        match Config::load_from_file(&config_path) {
            Ok(res) => res,
            Err(errors) => {
                for err in &errors {
                    eprintln!("Config error: {err}");
                }
                std::process::exit(1);
            }
        }
    } else if explicit_config {
        eprintln!("Config error: file not found: {}", config_path.display());
        std::process::exit(1);
    } else {
        tracing::info!(
            "No '{}' found; starting with built-in optimistic caching defaults",
            config_path.display()
        );
        (Config::default(), Vec::new())
    };

    for w in &warnings {
        tracing::warn!("{w}");
    }

    if let Some(p) = cli.port {
        cfg.port = p;
    }
    if let Some(addr) = cli.webui_listen {
        cfg.webui.listen = addr;
    }

    if cli.check_config {
        println!("Configuration OK ({})", config_path.display());
        return Ok(());
    }

    let persist_path = cfg.cache.persist_file.clone();
    let dhcp_lease_path = cfg.dhcp.lease_file.clone();
    let webui_enabled = cfg.webui.enabled;
    let webui_listen = cfg.webui.listen.clone();
    let dns_listen_addrs = cfg.listen_addresses.clone();
    let dns_port = cfg.port;

    let state = Arc::new(AppState::new(cfg, config_path)?);

    // Load persisted cache snapshot if present
    if let Some(ref path) = persist_path {
        match load_snapshot(&state.cache, path) {
            Ok((fresh, stale)) => {
                if fresh > 0 || stale > 0 {
                    tracing::info!(
                        "Restored cache from {} ({fresh} fresh, {stale} stale warm entries)",
                        path.display()
                    );
                }
            }
            Err(e) => {
                tracing::warn!("Failed to restore cache snapshot {}: {e}", path.display());
            }
        }
    }

    // Load persisted DHCP leases if present
    if let Some(ref path) = dhcp_lease_path {
        match state.dhcp.leases.load_from_file(path) {
            Ok((v4, v6)) => {
                if v4 > 0 || v6 > 0 {
                    tracing::info!(
                        "Restored DHCP leases from {} ({v4} IPv4, {v6} IPv6)",
                        path.display()
                    );
                }
            }
            Err(e) => {
                tracing::warn!("Failed to restore DHCP leases {}: {e}", path.display());
            }
        }
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Bind & start DNS UDP/TCP listeners
    let dns_listeners = bind_dns_listeners(&dns_listen_addrs, dns_port)?;
    for addr in &dns_listeners.bound_addrs {
        tracing::info!("DNS server listening on {addr} (UDP + TCP)");
    }
    spawn_dns_servers(state.clone(), dns_listeners, shutdown_rx.clone());

    // Start DHCPv4 / DHCPv6 / IPv6 RA (SLAAC) services when configured
    DhcpService::restart_services(state.clone()).await;

    // Start background proactive prefetch & periodic persistence tasks
    spawn_prefetch_loop(state.clone(), shutdown_rx.clone());
    spawn_persist_loop(state.clone(), shutdown_rx.clone());

    // Start embedded React WebUI + REST API
    if webui_enabled {
        let web_addr: SocketAddr = webui_listen
            .parse()
            .with_context(|| format!("invalid webui-listen address: '{webui_listen}'"))?;
        let web_listener = TcpListener::bind(web_addr).await.with_context(|| {
            format!(
                "failed to bind WebUI HTTP server on {web_addr} (port may be in use or reserved by Windows Hyper-V/WSL; try --webui-listen 127.0.0.1:18080 or another port)"
            )
        })?;
        let actual_web_addr = web_listener.local_addr()?;
        tracing::info!("WebUI listening on http://{actual_web_addr}");
        spawn_webui_server(state.clone(), web_listener, shutdown_rx.clone());
    }

    // Unix SIGHUP hot-reload handler
    #[cfg(unix)]
    {
        let st = state.clone();
        tokio::spawn(async move {
            use tokio::signal::unix::{signal, SignalKind};
            if let Ok(mut sighup) = signal(SignalKind::hangup()) {
                while sighup.recv().await.is_some() {
                    tracing::info!("Received SIGHUP, reloading configuration...");
                    match st.reload_from_disk().await {
                        Ok(_) => tracing::info!("Configuration reloaded successfully"),
                        Err(errs) => {
                            for e in errs {
                                tracing::error!("Reload error: {e}");
                            }
                        }
                    }
                }
            }
        });
    }

    wait_for_shutdown().await;
    tracing::info!("Shutting down OpenDNS...");
    let _ = shutdown_tx.send(true);
    state.dhcp.shutdown_services();

    // Persist cache & DHCP leases on clean shutdown
    let final_persist_path = state.runtime.load().config.cache.persist_file.clone();
    if let Some(path) = final_persist_path {
        match save_snapshot(&state.cache, &path) {
            Ok(n) => tracing::info!("Saved {n} cache entries to {}", path.display()),
            Err(e) => tracing::warn!("Failed to save cache snapshot on shutdown: {e}"),
        }
    }
    let final_lease_path = state.runtime.load().config.dhcp.lease_file.clone();
    if let Some(path) = final_lease_path {
        match state.dhcp.leases.save_to_file(&path) {
            Ok(n) => tracing::info!("Saved {n} DHCP leases to {}", path.display()),
            Err(e) => tracing::warn!("Failed to save DHCP leases on shutdown: {e}"),
        }
    }

    Ok(())
}

async fn wait_for_shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).expect("failed to register SIGTERM");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
