use std::future::Future;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use gotatun::noise::index_table::IndexTable;
use gotatun::packet::PacketBufPool;
use http::{Request, Response};
use http_body_util::combinators::BoxBody;
use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde::Serialize;
use serde_json::Value;
use tokio::sync::{Notify, watch};
use tokio_rustls::TlsConnector;

use crate::config::{Options, ProfileConfig, join_host_port, parse_health_url};
use crate::tunnel::{Tunnel, TunnelStream};
use crate::{http1_get_status, log, wait_true};

const MAX_IDLE_CONNS: usize = 16;
const MAX_IDLE_CONNS_PER_HOST: usize = 4;
const IDLE_CONN_TIMEOUT: Duration = Duration::from_secs(90);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub type ProxyBoxBody = BoxBody<Bytes, hyper::Error>;

pub struct HealthState {
    pub checked: bool,
    pub healthy: bool,
    pub last_success: Option<SystemTime>,
    pub last_check: Option<SystemTime>,
    pub failed_checks: u64,
    pub last_error: String,
    pub endpoint_set: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProfileStatus {
    pub id: String,
    pub checked: bool,
    pub healthy: bool,
    pub consecutive_failures: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_check: Option<String>,
    pub active: i64,
    pub selections: u64,
    #[serde(
        rename = "last_successful_check",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_successful: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_error: String,
}

struct PooledConn {
    key: String,
    sender: SendRequest<ProxyBoxBody>,
    idle_since: Instant,
}

/// Small bounded LIFO keep-alive pool (`MAX_IDLE_CONNS = 16`), stored as a flat `Vec`
/// in insertion order so oldest-entry eviction is index 0 with zero `HashMap` overhead.
struct ConnPool(Vec<PooledConn>);

impl ConnPool {
    fn prune(&mut self, now: Instant) {
        self.0.retain(|c| {
            now.duration_since(c.idle_since) < IDLE_CONN_TIMEOUT && !c.sender.is_closed()
        });
    }

    fn take(&mut self, key: &str) -> Option<SendRequest<ProxyBoxBody>> {
        self.prune(Instant::now());
        self.0
            .iter()
            .rposition(|c| c.key == key)
            .map(|i| self.0.remove(i).sender)
    }

    fn put(&mut self, key: String, sender: SendRequest<ProxyBoxBody>) {
        if sender.is_closed() {
            return;
        }
        let now = Instant::now();
        self.prune(now);
        while self.0.iter().filter(|c| c.key == key).count() >= MAX_IDLE_CONNS_PER_HOST {
            if let Some(i) = self.0.iter().position(|c| c.key == key) {
                self.0.remove(i);
            }
        }
        while self.0.len() >= MAX_IDLE_CONNS {
            self.0.remove(0);
        }
        self.0.push(PooledConn {
            key,
            sender,
            idle_since: now,
        });
    }
}

pub fn build_tls_client_config() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    // Share the `ring` provider already linked by `gotatun` to avoid a second TLS backend.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("default TLS protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

pub struct Profile {
    pub config: ProfileConfig,
    pub tunnel: Arc<Tunnel>,
    pub dial_timeout: Duration,
    pub response_header_timeout: Duration,
    tls_config: Arc<rustls::ClientConfig>,
    pool: Mutex<ConnPool>,
    pub health: RwLock<HealthState>,
    health_pending: AtomicBool,
    health_notify: Notify,
    pub active: AtomicI64,
    pub selected: AtomicU64,
}

impl Profile {
    pub fn new(
        config: ProfileConfig,
        opts: &Options,
        index_table: IndexTable,
        packet_pool: PacketBufPool<2048>,
        tls_config: Arc<rustls::ClientConfig>,
    ) -> io::Result<Arc<Self>> {
        let tunnel = Tunnel::start(&config, index_table, packet_pool)?;
        let endpoint_set = tunnel.has_endpoint();

        Ok(Arc::new(Self {
            config,
            tunnel,
            dial_timeout: opts.dial_timeout,
            response_header_timeout: opts.response_header_timeout,
            tls_config,
            pool: Mutex::new(ConnPool(Vec::new())),
            health: RwLock::new(HealthState {
                checked: false,
                healthy: false,
                last_success: None,
                last_check: None,
                failed_checks: 0,
                last_error: String::new(),
                endpoint_set,
            }),
            health_pending: AtomicBool::new(false),
            health_notify: Notify::new(),
            active: AtomicI64::new(0),
            selected: AtomicU64::new(0),
        }))
    }

    pub fn is_healthy(&self) -> bool {
        self.health.read().unwrap().healthy
    }

    pub fn endpoint_set(&self) -> bool {
        self.health.read().unwrap().endpoint_set
    }

    pub fn has_pending_health_request(&self) -> bool {
        self.health_pending.load(Ordering::Acquire)
    }

    pub fn take_pending_health_request(&self) -> bool {
        self.health_pending.swap(false, Ordering::AcqRel)
    }

    pub fn status(&self) -> ProfileStatus {
        let h = self.health.read().unwrap();
        ProfileStatus {
            id: self.config.id.clone(),
            checked: h.checked,
            healthy: h.healthy,
            consecutive_failures: h.failed_checks,
            last_check: h.last_check.map(log::format_utc_rfc3339),
            active: self.active.load(Ordering::Relaxed),
            selections: self.selected.load(Ordering::Relaxed),
            last_successful: h.last_success.map(log::format_utc_rfc3339),
            last_error: h.last_error.clone(),
        }
    }

    pub fn set_health(&self, result: Result<(), String>) {
        let (changed, err_msg) = {
            let mut h = self.health.write().unwrap();
            let now = SystemTime::now();
            let healthy = result.is_ok();
            let changed = !h.checked || h.healthy != healthy;
            h.checked = true;
            h.healthy = healthy;
            h.last_check = Some(now);
            match result {
                Ok(()) => {
                    h.failed_checks = 0;
                    h.last_error.clear();
                    h.last_success = Some(now);
                    (changed, None)
                }
                Err(msg) => {
                    h.failed_checks += 1;
                    h.last_error = msg.clone();
                    (changed, Some(msg))
                }
            }
        };

        if let Some(err) = err_msg {
            log::warn(
                "profile unhealthy",
                &[
                    ("profile", Value::String(self.config.id.clone())),
                    ("error", Value::String(err)),
                ],
            );
        } else if changed {
            log::info(
                "profile healthy",
                &[("profile", Value::String(self.config.id.clone()))],
            );
        }
    }

    pub fn request_health_check(&self, canceled: bool, has_error: bool) {
        if has_error
            && !canceled
            && self.is_healthy()
            && !self.health_pending.swap(true, Ordering::AcqRel)
        {
            self.health_notify.notify_one();
        }
    }

    pub async fn dial(&self, address: &str) -> io::Result<TunnelStream> {
        self.tunnel.dial_tcp(address, self.dial_timeout).await
    }

    pub async fn dial_with_timeout(
        &self,
        address: &str,
        timeout: Duration,
    ) -> io::Result<TunnelStream> {
        self.tunnel.dial_tcp(address, timeout).await
    }

    pub async fn ensure_endpoint(&self, timeout: Duration) -> Result<(), String> {
        if self.endpoint_set() {
            return Ok(());
        }

        let ip = if let Ok(ip) = self.config.endpoint_host.parse::<IpAddr>() {
            ip
        } else {
            let addrs: Vec<IpAddr> = tokio::time::timeout(
                timeout,
                tokio::net::lookup_host((
                    self.config.endpoint_host.as_str(),
                    self.config.endpoint_port,
                )),
            )
            .await
            .map_err(|_| "resolve WireGuard endpoint: i/o timeout".to_string())?
            .map_err(|e| format!("resolve WireGuard endpoint: {e}"))?
            .map(|sa| unmap_ip(sa.ip()))
            .collect();
            addrs
                .iter()
                .copied()
                .find(IpAddr::is_ipv4)
                .or_else(|| addrs.first().copied())
                .ok_or_else(|| "WireGuard endpoint has no IP addresses".to_string())?
        };

        self.tunnel.set_endpoint(
            SocketAddr::new(ip, self.config.endpoint_port),
            self.config.keepalive,
        );
        self.health.write().unwrap().endpoint_set = true;
        Ok(())
    }

    pub async fn check(&self, health_url: &str, timeout: Duration) -> Result<(), String> {
        let deadline = tokio::time::Instant::now() + timeout;
        let rem = || deadline.saturating_duration_since(tokio::time::Instant::now());

        self.ensure_endpoint(rem()).await?;

        let parsed = parse_health_url(health_url)?;
        let dest = join_host_port(&parsed.host, parsed.port);
        let stream = self
            .tunnel
            .dial_tcp(&dest, rem().min(self.dial_timeout))
            .await
            .map_err(|e| format!("health request: {e}"))?;

        async fn probe<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
            stream: S,
            host: &str,
            path: &str,
            timeout: Duration,
        ) -> Result<u16, String> {
            tokio::time::timeout(timeout, http1_get_status(stream, host, path))
                .await
                .map_err(|_| "health request: i/o timeout".to_string())?
                .map_err(|e| format!("health request: {e}"))
        }

        let status = if parsed.scheme == "https" {
            let server_name = ServerName::try_from(parsed.host.clone())
                .map_err(|e| format!("health request: invalid TLS server name: {e}"))?;
            let connector = TlsConnector::from(Arc::clone(&self.tls_config));
            let tls_stream = tokio::time::timeout(
                rem().min(TLS_HANDSHAKE_TIMEOUT),
                connector.connect(server_name, stream),
            )
            .await
            .map_err(|_| "health request: TLS handshake timeout".to_string())?
            .map_err(|e| format!("health request: TLS handshake: {e}"))?;
            probe(
                tls_stream,
                &parsed.host_header,
                &parsed.path_and_query,
                rem(),
            )
            .await?
        } else {
            probe(stream, &parsed.host_header, &parsed.path_and_query, rem()).await?
        };

        if status != 204 {
            return Err(format!(
                "health endpoint returned status {status}, expected 204"
            ));
        }
        Ok(())
    }

    /// Sends an HTTP/1.1 request through this profile's isolated tunnel with connection pooling.
    /// `req_body_done` signals when the request body finishes streaming so
    /// `response_header_timeout` measures wait time for response headers, not upload duration.
    pub async fn send_http(
        self: &Arc<Self>,
        dest: &str,
        mut req: Request<ProxyBoxBody>,
        req_body_done: Arc<watch::Receiver<bool>>,
    ) -> Result<(Response<hyper::body::Incoming>, PooledConnReturn), UpstreamError> {
        for attempt in 0..2 {
            let mut sender = if attempt == 0 {
                let Some(mut s) = self.pool.lock().unwrap().take(dest) else {
                    continue;
                };
                if !matches!(
                    tokio::time::timeout(self.response_header_timeout, s.ready()).await,
                    Ok(Ok(()))
                ) {
                    continue;
                }
                s
            } else {
                let stream = self.dial(dest).await.map_err(UpstreamError::from_io)?;
                let (mut s, conn) = http1::Builder::new()
                    .handshake::<_, ProxyBoxBody>(TokioIo::new(stream))
                    .await
                    .map_err(UpstreamError::from_hyper)?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                tokio::time::timeout(self.response_header_timeout, s.ready())
                    .await
                    .map_err(|_| UpstreamError::Timeout)?
                    .map_err(UpstreamError::from_hyper)?;
                s
            };

            match send_with_header_timeout(
                &mut sender,
                req,
                self.response_header_timeout,
                &req_body_done,
            )
            .await
            {
                Ok(resp) => {
                    return Ok((
                        resp,
                        PooledConnReturn {
                            profile: Arc::clone(self),
                            key: dest.to_string(),
                            sender: Some(sender),
                            reusable: false,
                        },
                    ));
                }
                Err(SendAttemptError::Retryable(returned)) if attempt == 0 => {
                    req = *returned;
                }
                Err(SendAttemptError::Retryable(_)) => {
                    return Err(UpstreamError::Other("upstream connection closed".into()));
                }
                Err(SendAttemptError::Fatal(err)) => return Err(err),
            }
        }
        unreachable!()
    }

    pub fn close(&self) {
        self.pool.lock().unwrap().0.clear();
        self.tunnel.close();
    }
}

/// Returns an upstream HTTP/1.1 connection back to the profile's idle pool once the
/// response body finishes streaming cleanly and keep-alive is permitted.
pub struct PooledConnReturn {
    profile: Arc<Profile>,
    key: String,
    sender: Option<SendRequest<ProxyBoxBody>>,
    reusable: bool,
}

impl PooledConnReturn {
    pub fn mark_reusable(&mut self) {
        self.reusable = true;
    }
}

impl Drop for PooledConnReturn {
    fn drop(&mut self) {
        if self.reusable
            && let Some(sender) = self.sender.take()
            && !sender.is_closed()
        {
            self.profile
                .pool
                .lock()
                .unwrap()
                .put(std::mem::take(&mut self.key), sender);
        }
    }
}

enum SendAttemptError {
    Retryable(Box<Request<ProxyBoxBody>>),
    Fatal(UpstreamError),
}

async fn send_with_header_timeout(
    sender: &mut SendRequest<ProxyBoxBody>,
    req: Request<ProxyBoxBody>,
    header_timeout: Duration,
    req_body_done: &watch::Receiver<bool>,
) -> Result<Response<hyper::body::Incoming>, SendAttemptError> {
    let send_fut = sender.try_send_request(req);
    tokio::pin!(send_fut);

    let mut body_done_rx = req_body_done.clone();
    let header_wait = async move {
        wait_true(&mut body_done_rx).await;
        tokio::time::sleep(header_timeout).await;
    };
    tokio::pin!(header_wait);

    tokio::select! {
        res = &mut send_fut => match res {
            Ok(resp) => Ok(resp),
            Err(mut try_err) => match try_err.take_message() {
                Some(req_back) => Err(SendAttemptError::Retryable(Box::new(req_back))),
                None => Err(SendAttemptError::Fatal(UpstreamError::from_hyper(try_err.into_error()))),
            },
        },
        _ = &mut header_wait => Err(SendAttemptError::Fatal(UpstreamError::Timeout)),
    }
}

#[derive(Debug)]
pub enum UpstreamError {
    Timeout,
    ClientAborted(String),
    Other(String),
}

impl UpstreamError {
    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Timeout)
    }

    pub fn is_client_aborted(&self) -> bool {
        matches!(self, Self::ClientAborted(_))
    }

    fn from_io(err: io::Error) -> Self {
        if err.kind() == ErrorKind::TimedOut {
            Self::Timeout
        } else {
            Self::Other(err.to_string())
        }
    }

    fn from_hyper(err: hyper::Error) -> Self {
        if err.is_body_write_aborted() || err.is_user() {
            Self::ClientAborted(err.to_string())
        } else {
            Self::Other(err.to_string())
        }
    }
}

impl std::fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => f.write_str("i/o timeout"),
            Self::ClientAborted(msg) | Self::Other(msg) => f.write_str(msg),
        }
    }
}

fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

pub async fn run_health<F, Fut>(
    mut cancel_rx: watch::Receiver<bool>,
    profile: Arc<Profile>,
    opts: Options,
    initial_delay: Duration,
    check_fn: F,
) where
    F: Fn(&Arc<Profile>, Duration) -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    let recheck_interval = Duration::from_secs(5).min(opts.health_interval);
    let mut next_deadline = tokio::time::Instant::now() + initial_delay;
    let mut last_start: Option<tokio::time::Instant> = None;

    loop {
        if *cancel_rx.borrow() {
            return;
        }

        loop {
            let sleep = tokio::time::sleep_until(next_deadline);
            tokio::pin!(sleep);
            tokio::select! {
                biased;
                _ = wait_true(&mut cancel_rx) => return,
                _ = profile.health_notify.notified() => {
                    if profile.take_pending_health_request() && profile.is_healthy() {
                        let now = tokio::time::Instant::now();
                        next_deadline = last_start
                            .map_or(now, |start| (start + recheck_interval).max(now));
                    }
                }
                _ = &mut sleep => break,
            }
        }

        if *cancel_rx.borrow() {
            return;
        }

        last_start = Some(tokio::time::Instant::now());
        let result = tokio::select! {
            biased;
            _ = wait_true(&mut cancel_rx) => return,
            res = check_fn(&profile, opts.health_timeout) => res,
        };
        if *cancel_rx.borrow() {
            return;
        }

        profile.take_pending_health_request();
        profile.set_health(result);
        next_deadline = tokio::time::Instant::now() + opts.health_interval;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::IpPrefix;
    use std::net::Ipv4Addr;
    use std::sync::atomic::AtomicU32;

    fn dummy_profile(healthy: bool) -> Arc<Profile> {
        let cfg = ProfileConfig {
            id: "test".into(),
            private_key: [1u8; 32],
            public_key: [2u8; 32],
            preshared_key: None,
            addresses: vec![IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2))],
            dns: vec![IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1))],
            allowed_ips: vec![IpPrefix {
                addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                prefix_len: 0,
            }],
            endpoint_host: "127.0.0.1".into(),
            endpoint_port: 51820,
            keepalive: 0,
            mtu: 1420,
            ipv6: false,
        };
        let p = Profile::new(
            cfg,
            &Options::default(),
            IndexTable::from_os_rng(),
            PacketBufPool::<2048>::new(2),
            build_tls_client_config(),
        )
        .unwrap();
        p.health.write().unwrap().healthy = healthy;
        p
    }

    #[tokio::test(flavor = "current_thread")]
    async fn request_health_check_rules() {
        for (name, has_err, canceled, healthy, want_pending) in [
            ("failure", true, false, true, true),
            ("no error", false, false, true, false),
            ("canceled request", true, true, true, false),
            ("already unhealthy", true, false, false, false),
        ] {
            let p = dummy_profile(healthy);
            for _ in 0..4 {
                p.request_health_check(canceled, has_err);
            }
            assert_eq!(p.has_pending_health_request(), want_pending, "case {name}");
            assert_eq!(p.is_healthy(), healthy, "case {name} mutated health");
            p.close();
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn run_health_expedited_and_rate_limited() {
        for interval in [Duration::from_secs(30), Duration::from_secs(2)] {
            let p = dummy_profile(false);
            let checks = Arc::new(AtomicU32::new(0));
            let ok_flag = Arc::new(AtomicBool::new(true));

            let checks_c = Arc::clone(&checks);
            let ok_c = Arc::clone(&ok_flag);
            let opts = Options {
                health_interval: interval,
                ..Options::default()
            };
            let (cancel_tx, cancel_rx) = watch::channel(false);
            let handle = tokio::spawn(run_health(
                cancel_rx,
                Arc::clone(&p),
                opts,
                Duration::ZERO,
                move |_, _| {
                    let checks = Arc::clone(&checks_c);
                    let ok = Arc::clone(&ok_c);
                    async move {
                        checks.fetch_add(1, Ordering::SeqCst);
                        if ok.load(Ordering::SeqCst) {
                            Ok(())
                        } else {
                            Err("status 503".into())
                        }
                    }
                },
            ));

            tokio::task::yield_now().await;
            tokio::task::yield_now().await;
            assert_eq!(checks.load(Ordering::SeqCst), 1);
            assert!(p.is_healthy());

            let gap = Duration::from_secs(5).min(interval);
            for _ in 0..20 {
                p.request_health_check(false, true);
            }
            tokio::task::yield_now().await;
            assert_eq!(checks.load(Ordering::SeqCst), 1);

            tokio::time::advance(gap / 2).await;
            p.request_health_check(false, true);
            tokio::task::yield_now().await;
            assert_eq!(checks.load(Ordering::SeqCst), 1);

            tokio::time::advance(gap - gap / 2 + Duration::from_millis(1)).await;
            tokio::task::yield_now().await;
            assert_eq!(checks.load(Ordering::SeqCst), 2);

            ok_flag.store(false, Ordering::SeqCst);
            p.request_health_check(false, true);
            tokio::time::advance(gap + Duration::from_millis(1)).await;
            tokio::task::yield_now().await;
            assert_eq!(checks.load(Ordering::SeqCst), 3);
            assert!(!p.is_healthy());

            p.request_health_check(false, true);
            tokio::time::advance(interval / 2).await;
            tokio::task::yield_now().await;
            assert_eq!(checks.load(Ordering::SeqCst), 3);

            ok_flag.store(true, Ordering::SeqCst);
            tokio::time::advance(interval - interval / 2 + Duration::from_millis(1)).await;
            tokio::task::yield_now().await;
            assert_eq!(checks.load(Ordering::SeqCst), 4);
            assert!(p.is_healthy());

            let _ = cancel_tx.send(true);
            handle.await.unwrap();
            p.close();
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn run_health_coalesces_requests_during_check() {
        let p = dummy_profile(true);
        let checks = Arc::new(AtomicU32::new(0));
        let release = Arc::new(Notify::new());

        let checks_c = Arc::clone(&checks);
        let release_c = Arc::clone(&release);
        let opts = Options::default();
        let interval = opts.health_interval;
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let handle = tokio::spawn(run_health(
            cancel_rx,
            Arc::clone(&p),
            opts,
            Duration::ZERO,
            move |_, _| {
                let checks = Arc::clone(&checks_c);
                let release = Arc::clone(&release_c);
                async move {
                    if checks.fetch_add(1, Ordering::SeqCst) == 0 {
                        release.notified().await;
                    }
                    Ok(())
                }
            },
        ));

        tokio::task::yield_now().await;
        assert_eq!(checks.load(Ordering::SeqCst), 1);

        for _ in 0..20 {
            p.request_health_check(false, true);
        }

        tokio::time::advance(Duration::from_secs(6)).await;
        tokio::task::yield_now().await;
        assert_eq!(checks.load(Ordering::SeqCst), 1);

        release.notify_one();
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        assert_eq!(checks.load(Ordering::SeqCst), 1);

        tokio::time::advance(interval + Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(checks.load(Ordering::SeqCst), 2);

        let _ = cancel_tx.send(true);
        handle.await.unwrap();
        p.close();
    }
}
