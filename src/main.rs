use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use gotatun::noise::index_table::IndexTable;
use gotatun::packet::PacketBufPool;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use wgproxy::config::{Options, load_configs, validate_admin_address};
use wgproxy::log;
use wgproxy::profile::{Profile, ProfileStatus, build_tls_client_config, default_check_fn, run_health};
use wgproxy::proxy::{Gateway, eligible_for_restart, serve_admin_listener, serve_proxy_listener};

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();

    let result = match args.len() {
        1 => serve().await,
        2 if args[1] == "healthcheck" => healthcheck_command().await,
        _ => Err(format!("usage: {} [healthcheck]", args[0])),
    };

    if let Err(err) = result {
        log::error("exiting", &[("error", Value::String(err))]);
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

async fn serve() -> Result<(), String> {
    let opts = Options::load_from_env()?;
    let configs = load_configs(Path::new(&opts.config_dir))?;

    let index_table = IndexTable::from_os_rng();
    let packet_pool = PacketBufPool::<2048>::new(8);
    let tls_config = build_tls_client_config();

    let mut profiles = Vec::with_capacity(configs.len());
    for cfg in configs {
        let id = cfg.id.clone();
        match Profile::new(
            cfg,
            &opts,
            index_table.clone(),
            packet_pool.clone(),
            Arc::clone(&tls_config),
        ) {
            Ok(p) => profiles.push(p),
            Err(err) => {
                for p in &profiles {
                    p.close();
                }
                return Err(format!("profile {id}: {err}"));
            }
        }
    }

    let proxy_listener = TcpListener::bind(&opts.proxy_addr)
        .await
        .map_err(|e| format!("listen for proxy clients: {e}"))?;
    let admin_listener = TcpListener::bind(&opts.admin_addr)
        .await
        .map_err(|e| format!("listen for administration: {e}"))?;

    let proxy_local = proxy_listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| opts.proxy_addr.clone());
    let admin_local = admin_listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| opts.admin_addr.clone());

    let gateway = Gateway::new(profiles.clone(), opts.max_active);

    let (proxy_stop_tx, proxy_stop_rx) = watch::channel(false);
    let (admin_stop_tx, admin_stop_rx) = watch::channel(false);
    let (health_stop_tx, health_stop_rx) = watch::channel(false);

    let proxy_task = tokio::spawn(serve_proxy_listener(
        proxy_listener,
        Arc::clone(&gateway),
        proxy_stop_rx,
    ));
    let admin_task = tokio::spawn(serve_admin_listener(
        admin_listener,
        Arc::clone(&gateway),
        admin_stop_rx,
    ));

    let check_fn = default_check_fn(opts.health_url.clone());
    let mut health_tasks = Vec::with_capacity(profiles.len());
    let profile_count = profiles.len();
    for (index, p) in profiles.iter().enumerate() {
        let delay = Duration::from_secs_f64(
            opts.health_interval.as_secs_f64() * (index as f64) / (profile_count as f64),
        );
        health_tasks.push(tokio::spawn(run_health(
            health_stop_rx.clone(),
            Arc::clone(p),
            opts.clone(),
            delay,
            Arc::clone(&check_fn),
        )));
    }

    log::info(
        "started",
        &[
            ("proxy", Value::String(proxy_local)),
            ("admin", Value::String(admin_local)),
            ("profiles", Value::from(profile_count)),
            ("max_active", Value::from(opts.max_active)),
        ],
    );

    let mut monitor = tokio::time::interval(Duration::from_secs(30));
    monitor.tick().await; // skip immediate first tick to match Go time.NewTicker(30s)

    let shutdown_signal = wait_shutdown_signal();
    tokio::pin!(shutdown_signal);

    let mut serve_err: Option<String> = None;

    loop {
        tokio::select! {
            _ = &mut shutdown_signal => {
                break;
            }
            _ = monitor.tick() => {
                let status = gateway.status();
                let mut healthy = 0usize;
                let mut checked = 0usize;
                let mut repeated_failures = 0usize;
                let mut states: Vec<ProfileStatus> = Vec::with_capacity(profiles.len());

                for p in &profiles {
                    let s = p.status();
                    if s.healthy {
                        healthy += 1;
                    }
                    if s.checked {
                        checked += 1;
                    }
                    if s.consecutive_failures >= 2 {
                        repeated_failures += 1;
                    }
                    states.push(s);
                }

                log::info(
                    "proxy status",
                    &[
                        ("active", Value::from(status.active)),
                        ("max_active", Value::from(status.max_active)),
                        ("open_tunnels", Value::from(status.open_tunnels)),
                        ("full_for_seconds", Value::from(status.full_for_seconds)),
                        ("oldest_tunnel_seconds", Value::from(status.oldest_tunnel_seconds)),
                        ("completed_total", Value::from(status.completed_total)),
                        ("rejected_capacity_total", Value::from(status.rejected_capacity_total)),
                        ("rejected_profiles_total", Value::from(status.rejected_profiles_total)),
                        ("half_closed_timeouts_total", Value::from(status.half_closed_timeouts_total)),
                        ("last_activity_seconds", Value::from(status.last_activity_seconds)),
                        ("last_rejection_seconds", Value::from(status.last_rejection_seconds)),
                        ("healthy_profiles", Value::from(healthy)),
                        ("checked_profiles", Value::from(checked)),
                        ("repeatedly_failed_profiles", Value::from(repeated_failures)),
                        ("profiles", Value::from(profile_count)),
                    ],
                );

                if eligible_for_restart(&states, status.active) && gateway.begin_recovery() {
                    log::error(
                        "all WireGuard profiles failed repeated probes without active operations; restarting",
                        &[
                            ("profiles", Value::from(profile_count)),
                            ("active", Value::from(status.active)),
                        ],
                    );
                    serve_err = Some("all WireGuard profiles failed repeated checks".to_string());
                    break;
                }
            }
        }
    }

    log::info("draining", &[]);
    let _ = health_stop_tx.send(true);
    gateway.begin_drain();
    let _ = proxy_stop_tx.send(true);

    if tokio::time::timeout(opts.shutdown_timeout, gateway.wait_active_zero())
        .await
        .is_err()
    {
        log::info("drain deadline reached", &[]);
    }

    gateway.force_close();
    let _ = admin_stop_tx.send(true);

    let _ = tokio::time::timeout(Duration::from_secs(2), gateway.wait_active_zero()).await;
    let _ = proxy_task.await;
    let _ = admin_task.await;
    for task in health_tasks {
        let _ = task.await;
    }
    for p in &profiles {
        p.close();
    }

    match serve_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("install SIGTERM handler");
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

async fn healthcheck_command() -> Result<(), String> {
    let address = std::env::var("ADMIN_ADDR").unwrap_or_else(|_| Options::default().admin_addr);
    validate_admin_address(&address)?;

    let check = async {
        let mut stream = TcpStream::connect(&address)
            .await
            .map_err(|e| format!("connect {address}: {e}"))?;
        let req = format!(
            "GET /readyz HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"
        );
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write request: {e}"))?;
        let mut buf = [0u8; 512];
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| format!("read response: {e}"))?;
        let line = std::str::from_utf8(&buf[..n])
            .ok()
            .and_then(|s| s.lines().next())
            .ok_or_else(|| "invalid HTTP response".to_string())?;
        let code: u16 = line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("unexpected status line: {line}"))?;
        if code != 200 {
            return Err(format!("not ready: status {code}"));
        }
        Ok(())
    };

    tokio::time::timeout(Duration::from_secs(3), check)
        .await
        .map_err(|_| "healthcheck timed out".to_string())?
}
