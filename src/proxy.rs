use std::collections::{HashMap, HashSet};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Version};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Serialize;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Notify, watch};

use crate::config::{join_host_port, parse_authority, parse_http_url};
use crate::log;
use crate::profile::{Profile, ProfileStatus, ProxyBoxBody};

/// After either side of a CONNECT tunnel half-closes, the opposite direction
/// has a 90-second inactivity timeout reset on bounded forward progress.
pub const HALF_CLOSED_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// Bounded write chunk size for CONNECT relay so slow active receivers make
/// measurable progress within the half-close inactivity deadline.
pub const RELAY_WRITE_CHUNK: usize = 1024;

const RELAY_READ_BUF: usize = 4 * 1024;

struct TunnelRecord {
    started: Instant,
    abort_tx: watch::Sender<bool>,
}

struct GatewayState {
    next_profile: usize,
    full_since: Option<Instant>,
    draining: bool,
    closed: bool,
    active: usize,
    max_active: usize,
    next_tunnel_id: u64,
    tunnels: HashMap<u64, TunnelRecord>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GatewayStatus {
    pub active: usize,
    pub max_active: usize,
    pub open_tunnels: usize,
    pub oldest_tunnel_seconds: i64,
    pub full_for_seconds: i64,
    pub rejected_capacity_total: u64,
    pub rejected_profiles_total: u64,
    pub half_closed_timeouts_total: u64,
    pub completed_total: u64,
    pub last_activity_seconds: i64,
    pub last_rejection_seconds: i64,
}

pub struct Gateway {
    pub profiles: Vec<Arc<Profile>>,
    state: Mutex<GatewayState>,
    active_zero: Notify,
    force_close_tx: watch::Sender<bool>,
    rejected_capacity: AtomicU64,
    rejected_profiles: AtomicU64,
    half_close_timeouts: AtomicU64,
    completed: AtomicU64,
    last_activity_ns: AtomicI64,
    last_capacity_reject_ns: AtomicI64,
}

impl Gateway {
    pub fn new(profiles: Vec<Arc<Profile>>, max_active: usize) -> Arc<Self> {
        let (force_close_tx, _) = watch::channel(false);
        Arc::new(Self {
            profiles,
            state: Mutex::new(GatewayState {
                next_profile: 0,
                full_since: None,
                draining: false,
                closed: false,
                active: 0,
                max_active,
                next_tunnel_id: 1,
                tunnels: HashMap::new(),
            }),
            active_zero: Notify::new(),
            force_close_tx,
            rejected_capacity: AtomicU64::new(0),
            rejected_profiles: AtomicU64::new(0),
            half_close_timeouts: AtomicU64::new(0),
            completed: AtomicU64::new(0),
            last_activity_ns: AtomicI64::new(unix_now_ns()),
            last_capacity_reject_ns: AtomicI64::new(0),
        })
    }

    pub fn note_activity(&self) {
        self.last_activity_ns
            .store(unix_now_ns(), Ordering::Relaxed);
    }

    pub fn last_activity_ns(&self) -> i64 {
        self.last_activity_ns.load(Ordering::Relaxed)
    }

    pub fn set_last_activity_ns(&self, ns: i64) {
        self.last_activity_ns.store(ns, Ordering::Relaxed);
    }

    pub fn force_close_rx(&self) -> watch::Receiver<bool> {
        self.force_close_tx.subscribe()
    }

    pub fn begin(&self) -> bool {
        let rejected_info = {
            let mut st = self.state.lock().unwrap();
            if st.draining {
                return false;
            }
            if st.active < st.max_active {
                st.active += 1;
                self.note_activity();
                if st.active == st.max_active {
                    st.full_since = Some(Instant::now());
                }
                return true;
            }
            let total = self.rejected_capacity.fetch_add(1, Ordering::Relaxed) + 1;
            self.last_capacity_reject_ns
                .store(unix_now_ns(), Ordering::Relaxed);
            (total, st.active, st.max_active)
        };

        let (total, active, maximum) = rejected_info;
        if total == 1 || total & (total - 1) == 0 {
            log::warn(
                "proxy admission rejected",
                &[
                    ("reason", Value::String("capacity".into())),
                    ("active", Value::from(active)),
                    ("max_active", Value::from(maximum)),
                    ("rejected_capacity_total", Value::from(total)),
                ],
            );
        }
        false
    }

    pub fn end(&self) {
        let reached_zero = {
            let mut st = self.state.lock().unwrap();
            st.active = st.active.saturating_sub(1);
            st.full_since = None;
            st.active == 0
        };
        self.completed.fetch_add(1, Ordering::Relaxed);
        self.note_activity();
        if reached_zero {
            self.active_zero.notify_waiters();
        }
    }

    pub async fn wait_active_zero(&self) {
        loop {
            let notified = self.active_zero.notified();
            if self.state.lock().unwrap().active == 0 {
                return;
            }
            notified.await;
        }
    }

    pub fn choose(&self) -> Option<Arc<Profile>> {
        if self.profiles.is_empty() {
            return None;
        }
        let mut st = self.state.lock().unwrap();
        let len = self.profiles.len();
        for _ in 0..len {
            let idx = st.next_profile;
            st.next_profile = (idx + 1) % len;
            let p = &self.profiles[idx];
            if p.is_healthy() {
                p.selected.fetch_add(1, Ordering::Relaxed);
                return Some(Arc::clone(p));
            }
        }
        None
    }

    pub fn begin_drain(&self) {
        self.state.lock().unwrap().draining = true;
    }

    /// Admission-safe recovery authorization: rechecks all profiles while holding
    /// the gateway lock and every profile's health read lock simultaneously.
    pub fn begin_recovery(&self) -> bool {
        let mut st = self.state.lock().unwrap();
        if st.draining || st.closed || st.active != 0 || self.profiles.is_empty() {
            return false;
        }

        let guards: Vec<_> = self
            .profiles
            .iter()
            .map(|p| p.health.read().unwrap())
            .collect();

        for h in &guards {
            if !h.checked || h.healthy || h.failed_checks < 2 {
                return false;
            }
        }

        st.draining = true;
        drop(guards);
        true
    }

    pub fn force_close(&self) {
        let aborts: Vec<watch::Sender<bool>> = {
            let mut st = self.state.lock().unwrap();
            st.draining = true;
            st.closed = true;
            st.tunnels.values().map(|t| t.abort_tx.clone()).collect()
        };
        let _ = self.force_close_tx.send(true);
        for abort_tx in aborts {
            let _ = abort_tx.send(true);
        }
    }

    fn add_tunnel(&self, abort_tx: watch::Sender<bool>) -> Option<u64> {
        let mut st = self.state.lock().unwrap();
        if st.closed {
            return None;
        }
        let id = st.next_tunnel_id;
        st.next_tunnel_id += 1;
        st.tunnels.insert(
            id,
            TunnelRecord {
                started: Instant::now(),
                abort_tx,
            },
        );
        Some(id)
    }

    fn remove_tunnel(&self, id: u64) {
        self.state.lock().unwrap().tunnels.remove(&id);
    }

    pub fn ready(&self) -> (bool, &'static str) {
        {
            let st = self.state.lock().unwrap();
            if st.draining {
                return (false, "draining");
            }
            if st.active >= st.max_active {
                return (false, "capacity exhausted");
            }
        }
        for p in &self.profiles {
            if p.is_healthy() {
                return (true, "");
            }
        }
        (false, "no healthy WireGuard profiles")
    }

    pub fn status(&self) -> GatewayStatus {
        let st = self.state.lock().unwrap();
        let now = Instant::now();
        let oldest = st.tunnels.values().map(|t| t.started).min();
        let oldest_tunnel_seconds = oldest
            .map(|s| now.saturating_duration_since(s).as_secs() as i64)
            .unwrap_or(0);
        let full_for_seconds = st
            .full_since
            .map(|s| now.saturating_duration_since(s).as_secs() as i64)
            .unwrap_or(0);

        let now_ns = unix_now_ns();
        let last_act = self.last_activity_ns.load(Ordering::Relaxed);
        let last_activity_seconds = if last_act > 0 {
            ((now_ns - last_act).max(0)) / 1_000_000_000
        } else {
            0
        };
        let last_rej = self.last_capacity_reject_ns.load(Ordering::Relaxed);
        let last_rejection_seconds = if last_rej > 0 {
            ((now_ns - last_rej).max(0)) / 1_000_000_000
        } else {
            0
        };

        GatewayStatus {
            active: st.active,
            max_active: st.max_active,
            open_tunnels: st.tunnels.len(),
            oldest_tunnel_seconds,
            full_for_seconds,
            rejected_capacity_total: self.rejected_capacity.load(Ordering::Relaxed),
            rejected_profiles_total: self.rejected_profiles.load(Ordering::Relaxed),
            half_closed_timeouts_total: self.half_close_timeouts.load(Ordering::Relaxed),
            completed_total: self.completed.load(Ordering::Relaxed),
            last_activity_seconds,
            last_rejection_seconds,
        }
    }

    pub fn full_since_is_some(&self) -> bool {
        self.state.lock().unwrap().full_since.is_some()
    }
}

pub fn eligible_for_restart(states: &[ProfileStatus], active: usize) -> bool {
    if active != 0 || states.is_empty() {
        return false;
    }
    states
        .iter()
        .all(|p| p.checked && !p.healthy && p.consecutive_failures >= 2)
}

/// Releases the gateway admission slot and profile active count when dropped.
struct OperationGuard {
    gateway: Arc<Gateway>,
    profile: Option<Arc<Profile>>,
}

impl OperationGuard {
    fn new(gateway: Arc<Gateway>) -> Self {
        Self {
            gateway,
            profile: None,
        }
    }

    fn attach_profile(&mut self, profile: Arc<Profile>) {
        profile.active.fetch_add(1, Ordering::Relaxed);
        self.profile = Some(profile);
    }
}

impl Drop for OperationGuard {
    fn drop(&mut self) {
        if let Some(p) = self.profile.take() {
            p.active.fetch_sub(1, Ordering::Relaxed);
        }
        self.gateway.end();
    }
}

/// Body wrapper that records gateway activity on every streamed frame, signals
/// optional request-body completion, and holds optional guards (admission slot +
/// pooled connection return) until stream completion.
struct TrackedBody<B> {
    inner: B,
    gateway: Arc<Gateway>,
    on_end: Option<watch::Sender<bool>>,
    _guard: Option<OperationGuard>,
    pool_return: Option<crate::profile::PooledConnReturn>,
    allow_reuse: bool,
}

impl<B> Drop for TrackedBody<B> {
    fn drop(&mut self) {
        if let Some(tx) = self.on_end.take() {
            let _ = tx.send(true);
        }
    }
}

impl<B> Body for TrackedBody<B>
where
    B: Body<Data = Bytes, Error = hyper::Error> + Unpin,
{
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let poll = Pin::new(&mut self.inner).poll_frame(cx);
        match &poll {
            Poll::Ready(Some(Ok(frame))) => {
                if frame.data_ref().is_some_and(|d| !d.is_empty()) {
                    self.gateway.note_activity();
                }
                if self.inner.is_end_stream() {
                    if let Some(tx) = self.on_end.take() {
                        let _ = tx.send(true);
                    }
                    if self.allow_reuse
                        && let Some(pr) = self.pool_return.as_mut()
                    {
                        pr.mark_reusable();
                    }
                }
            }
            Poll::Ready(None) => {
                if let Some(tx) = self.on_end.take() {
                    let _ = tx.send(true);
                }
                if self.allow_reuse
                    && let Some(pr) = self.pool_return.as_mut()
                {
                    pr.mark_reusable();
                }
            }
            Poll::Ready(Some(Err(_))) => {
                if let Some(tx) = self.on_end.take() {
                    let _ = tx.send(true);
                }
            }
            Poll::Pending => {}
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

fn text_response(status: StatusCode, body: &str) -> Response<ProxyBoxBody> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(
            Full::new(Bytes::from(format!("{body}\n")))
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap()
}

fn empty_response(status: StatusCode) -> Response<ProxyBoxBody> {
    Response::builder()
        .status(status)
        .body(
            Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap()
}

pub async fn handle_proxy_request(
    gateway: Arc<Gateway>,
    req: Request<Incoming>,
) -> Result<Response<ProxyBoxBody>, std::convert::Infallible> {
    let is_connect = req.method() == Method::CONNECT;

    let (destination, parsed_http) = if is_connect {
        let authority = req.uri().to_string();
        if parse_authority(&authority).is_err() {
            return Ok(text_response(
                StatusCode::BAD_REQUEST,
                "CONNECT requires a valid host:port",
            ));
        }
        (authority, None)
    } else {
        let raw_uri = req.uri().to_string();
        let Ok(parsed) = parse_http_url(&raw_uri, false) else {
            return Ok(text_response(
                StatusCode::BAD_REQUEST,
                "use an absolute http:// URL, or CONNECT for HTTPS",
            ));
        };
        if req.headers().contains_key(http::header::UPGRADE)
            || header_has_token(req.headers(), http::header::CONNECTION, "upgrade")
        {
            return Ok(text_response(
                StatusCode::NOT_IMPLEMENTED,
                "HTTP Upgrade is not supported; use CONNECT",
            ));
        }
        let dest = join_host_port(&parsed.host, parsed.port);
        (dest, Some(parsed))
    };

    if !gateway.begin() {
        return Ok(text_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "proxy is draining or at its active-operation limit",
        ));
    }
    let mut guard = OperationGuard::new(Arc::clone(&gateway));

    let Some(profile) = gateway.choose() else {
        let total = gateway.rejected_profiles.fetch_add(1, Ordering::Relaxed) + 1;
        if total == 1 || total & (total - 1) == 0 {
            log::warn(
                "proxy admission rejected",
                &[
                    ("reason", Value::String("no_healthy_profiles".into())),
                    ("rejected_profiles_total", Value::from(total)),
                ],
            );
        }
        return Ok(text_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "no healthy WireGuard profiles",
        ));
    };

    guard.attach_profile(Arc::clone(&profile));

    if is_connect {
        return Ok(handle_connect(gateway, profile, guard, req, destination).await);
    }

    let parsed = parsed_http.unwrap();
    Ok(handle_http_forward(gateway, profile, guard, req, destination, parsed).await)
}

async fn handle_connect(
    gateway: Arc<Gateway>,
    profile: Arc<Profile>,
    guard: OperationGuard,
    req: Request<Incoming>,
    destination: String,
) -> Response<ProxyBoxBody> {
    let mut force_rx = gateway.force_close_rx();
    let dial_res = tokio::select! {
        biased;
        _ = wait_true(&mut force_rx) => {
            return text_response(StatusCode::SERVICE_UNAVAILABLE, "proxy shutting down");
        }
        res = profile.dial(&destination) => res,
    };

    let upstream = match dial_res {
        Ok(s) => s,
        Err(err) => {
            let is_timeout = err.kind() == io::ErrorKind::TimedOut;
            profile.request_health_check(false, true);
            log::warn(
                "CONNECT upstream failed",
                &[
                    ("profile", Value::String(profile.config.id.clone())),
                    ("destination", Value::String(destination)),
                    ("error", Value::String(err.to_string())),
                ],
            );
            let status = if is_timeout {
                StatusCode::GATEWAY_TIMEOUT
            } else {
                StatusCode::BAD_GATEWAY
            };
            return text_response(status, status.canonical_reason().unwrap_or("Bad Gateway"));
        }
    };

    let (abort_tx, mut abort_rx) = watch::channel(false);
    let Some(tunnel_id) = gateway.add_tunnel(abort_tx) else {
        return text_response(StatusCode::SERVICE_UNAVAILABLE, "proxy shutting down");
    };

    let upgrade = hyper::upgrade::on(req);
    let gw_task = Arc::clone(&gateway);
    let prof_id = profile.config.id.clone();

    tokio::spawn(async move {
        let _guard = guard;
        struct TunnelRemoveGuard {
            gateway: Arc<Gateway>,
            id: u64,
        }
        impl Drop for TunnelRemoveGuard {
            fn drop(&mut self) {
                self.gateway.remove_tunnel(self.id);
            }
        }
        let _tunnel_guard = TunnelRemoveGuard {
            gateway: Arc::clone(&gw_task),
            id: tunnel_id,
        };

        let upgraded = tokio::select! {
            biased;
            _ = wait_true(&mut abort_rx) => return,
            res = upgrade => match res {
                Ok(u) => u,
                Err(_) => return,
            }
        };

        let Ok(parts) = upgraded.downcast::<TokioIo<tokio::net::TcpStream>>() else {
            return;
        };
        let client_stream = parts.io.into_inner();
        let initial_client_bytes = parts.read_buf;

        let gw_activity = Arc::clone(&gw_task);
        let gw_timeout = Arc::clone(&gw_task);
        let dest_log = destination.clone();

        relay_with_idle_timeout(
            client_stream,
            upstream,
            initial_client_bytes,
            HALF_CLOSED_IDLE_TIMEOUT,
            Some(abort_rx),
            move || gw_activity.note_activity(),
            move |direction| {
                let total = gw_timeout
                    .half_close_timeouts
                    .fetch_add(1, Ordering::Relaxed)
                    + 1;
                log::warn(
                    "CONNECT half-closed peer idle timeout",
                    &[
                        ("profile", Value::String(prof_id.clone())),
                        ("destination", Value::String(dest_log.clone())),
                        ("direction", Value::String(direction.to_string())),
                        (
                            "idle_timeout",
                            Value::from(HALF_CLOSED_IDLE_TIMEOUT.as_nanos() as u64),
                        ),
                        ("half_closed_timeouts_total", Value::from(total)),
                    ],
                );
            },
        )
        .await;
    });

    empty_response(StatusCode::OK)
}

async fn handle_http_forward(
    gateway: Arc<Gateway>,
    profile: Arc<Profile>,
    guard: OperationGuard,
    req: Request<Incoming>,
    destination: String,
    parsed: crate::config::ParsedUrl,
) -> Response<ProxyBoxBody> {
    let (parts, body) = req.into_parts();
    let mut out_builder = Request::builder()
        .method(parts.method)
        .uri(&parsed.path_and_query)
        .version(Version::HTTP_11);

    let stripped = hop_by_hop_headers(&parts.headers);
    for (name, value) in &parts.headers {
        let lower = name.as_str().to_ascii_lowercase();
        if lower == "host" || stripped.contains(&lower) {
            continue;
        }
        if lower == "te" {
            if value
                .to_str()
                .is_ok_and(|v| v.eq_ignore_ascii_case("trailers"))
            {
                out_builder = out_builder.header(name, value);
            }
            continue;
        }
        out_builder = out_builder.header(name, value);
    }

    if let Ok(host_val) = HeaderValue::from_str(&parsed.host_header) {
        out_builder = out_builder.header(http::header::HOST, host_val);
    }

    let req_already_empty = body.is_end_stream();
    let (req_done_tx, req_done_rx) = watch::channel(req_already_empty);
    let tracked_req_body: ProxyBoxBody = TrackedBody {
        inner: body,
        gateway: Arc::clone(&gateway),
        on_end: (!req_already_empty).then_some(req_done_tx),
        _guard: None,
        pool_return: None,
        allow_reuse: false,
    }
    .boxed();

    let out_req = match out_builder.body(tracked_req_body) {
        Ok(r) => r,
        Err(_) => return text_response(StatusCode::BAD_REQUEST, "invalid proxy request"),
    };

    let mut force_rx = gateway.force_close_rx();
    let send_res = tokio::select! {
        biased;
        _ = wait_true(&mut force_rx) => {
            return text_response(StatusCode::SERVICE_UNAVAILABLE, "proxy shutting down");
        }
        res = profile.send_http(&destination, out_req, Arc::new(req_done_rx)) => res,
    };

    let (resp, mut pool_return) = match send_res {
        Ok(pair) => pair,
        Err(err) => {
            let is_timeout = err.is_timeout();
            profile.request_health_check(err.is_client_aborted(), true);
            log::warn(
                "HTTP upstream failed",
                &[
                    ("profile", Value::String(profile.config.id.clone())),
                    ("destination", Value::String(parsed.host_header)),
                    ("error", Value::String(err.to_string())),
                ],
            );
            let status = if is_timeout {
                StatusCode::GATEWAY_TIMEOUT
            } else {
                StatusCode::BAD_GATEWAY
            };
            return text_response(status, status.canonical_reason().unwrap_or("Bad Gateway"));
        }
    };

    let (resp_parts, resp_body) = resp.into_parts();
    let upstream_closing = header_has_token(&resp_parts.headers, http::header::CONNECTION, "close")
        || resp_parts.version == Version::HTTP_10;
    let allow_reuse = !upstream_closing;
    if allow_reuse && resp_body.is_end_stream() {
        pool_return.mark_reusable();
    }

    let resp_stripped = hop_by_hop_headers(&resp_parts.headers);
    let mut client_resp = Response::builder().status(resp_parts.status);
    for (name, value) in &resp_parts.headers {
        let lower = name.as_str().to_ascii_lowercase();
        if resp_stripped.contains(&lower) {
            continue;
        }
        client_resp = client_resp.header(name, value);
    }

    let streamed_body: ProxyBoxBody = TrackedBody {
        inner: resp_body,
        gateway,
        on_end: None,
        _guard: Some(guard),
        pool_return: Some(pool_return),
        allow_reuse,
    }
    .boxed();

    client_resp
        .body(streamed_body)
        .unwrap_or_else(|_| text_response(StatusCode::BAD_GATEWAY, "Bad Gateway"))
}

fn hop_by_hop_headers(headers: &http::HeaderMap) -> HashSet<String> {
    let mut set: HashSet<String> = [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
    ]
    .into_iter()
    .map(String::from)
    .collect();

    for value in headers.get_all(http::header::CONNECTION) {
        if let Ok(s) = value.to_str() {
            for token in s.split(',') {
                let t = token.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    set.insert(t);
                }
            }
        }
    }
    set
}

fn header_has_token(headers: &http::HeaderMap, name: HeaderName, token: &str) -> bool {
    for value in headers.get_all(name) {
        if let Ok(s) = value.to_str() {
            for part in s.split(',') {
                if part.trim().eq_ignore_ascii_case(token) {
                    return true;
                }
            }
        }
    }
    false
}

/// Bidirectional byte relay with TCP FIN half-close propagation, bounded 1 KiB writes,
/// and an inactivity deadline armed on the opposite direction after either peer half-closes.
pub async fn relay_with_idle_timeout<C, U, FA, FT>(
    client: C,
    upstream: U,
    initial_client_bytes: Bytes,
    idle_timeout: Duration,
    abort: Option<watch::Receiver<bool>>,
    on_activity: FA,
    on_timeout: FT,
) where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
    FA: Fn() + Send + Sync + 'static,
    FT: Fn(&'static str) + Send + Sync + 'static,
{
    let (client_r, client_w) = tokio::io::split(client);
    let (upstream_r, upstream_w) = tokio::io::split(upstream);

    let (c2u_arm_tx, c2u_arm_rx) = watch::channel(false);
    let (u2c_arm_tx, u2c_arm_rx) = watch::channel(false);
    let (stop_tx, stop_rx) = watch::channel(false);
    let on_activity = Arc::new(on_activity);
    let on_timeout = Arc::new(on_timeout);

    let c2u = copy_direction(
        "client_to_upstream",
        client_r,
        initial_client_bytes,
        upstream_w,
        idle_timeout,
        c2u_arm_rx,
        u2c_arm_tx,
        stop_tx.clone(),
        stop_rx.clone(),
        abort.clone(),
        Arc::clone(&on_activity),
        Arc::clone(&on_timeout),
    );

    let u2c = copy_direction(
        "upstream_to_client",
        upstream_r,
        Bytes::new(),
        client_w,
        idle_timeout,
        u2c_arm_rx,
        c2u_arm_tx,
        stop_tx,
        stop_rx,
        abort,
        on_activity,
        on_timeout,
    );

    let _ = tokio::join!(c2u, u2c);
}

#[allow(clippy::too_many_arguments)]
async fn copy_direction<R, W, FA, FT>(
    direction: &'static str,
    mut reader: R,
    initial: Bytes,
    mut writer: W,
    idle_timeout: Duration,
    mut self_arm_rx: watch::Receiver<bool>,
    opp_arm_tx: watch::Sender<bool>,
    stop_tx: watch::Sender<bool>,
    mut stop_rx: watch::Receiver<bool>,
    mut abort: Option<watch::Receiver<bool>>,
    on_activity: Arc<FA>,
    on_timeout: Arc<FT>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    FA: Fn() + Send + Sync + 'static,
    FT: Fn(&'static str) + Send + Sync + 'static,
{
    if !initial.is_empty() {
        match write_bounded_with_idle(
            &mut writer,
            &initial,
            idle_timeout,
            &mut self_arm_rx,
            &mut stop_rx,
            &mut abort,
            &on_activity,
        )
        .await
        {
            Ok(()) => {}
            Err(RelayErr::Timeout) => {
                on_timeout(direction);
                let _ = stop_tx.send(true);
                return;
            }
            Err(_) => {
                let _ = stop_tx.send(true);
                return;
            }
        }
    }

    let mut buf = vec![0u8; RELAY_READ_BUF];
    loop {
        let read_res = read_with_idle(
            &mut reader,
            &mut buf,
            idle_timeout,
            &mut self_arm_rx,
            &mut stop_rx,
            &mut abort,
        )
        .await;

        match read_res {
            Ok(0) => {
                // Clean EOF: propagate TCP FIN half-close and arm opposite direction.
                if writer.shutdown().await.is_err() {
                    let _ = stop_tx.send(true);
                    return;
                }
                let _ = opp_arm_tx.send(true);
                return;
            }
            Ok(n) => {
                on_activity();
                match write_bounded_with_idle(
                    &mut writer,
                    &buf[..n],
                    idle_timeout,
                    &mut self_arm_rx,
                    &mut stop_rx,
                    &mut abort,
                    &on_activity,
                )
                .await
                {
                    Ok(()) => {}
                    Err(RelayErr::Timeout) => {
                        on_timeout(direction);
                        let _ = stop_tx.send(true);
                        return;
                    }
                    Err(_) => {
                        let _ = stop_tx.send(true);
                        return;
                    }
                }
            }
            Err(RelayErr::Timeout) => {
                on_timeout(direction);
                let _ = stop_tx.send(true);
                return;
            }
            Err(_) => {
                let _ = stop_tx.send(true);
                return;
            }
        }
    }
}

pub enum RelayErr {
    Timeout,
    Stopped,
    Io,
}

async fn read_with_idle<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    idle_timeout: Duration,
    arm_rx: &mut watch::Receiver<bool>,
    stop_rx: &mut watch::Receiver<bool>,
    abort: &mut Option<watch::Receiver<bool>>,
) -> Result<usize, RelayErr> {
    if *stop_rx.borrow() || abort.as_ref().is_some_and(|a| *a.borrow()) {
        return Err(RelayErr::Stopped);
    }

    let abort_fut = async {
        match abort.as_mut() {
            Some(rx) => {
                let _ = rx.wait_for(|&v| v).await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(abort_fut);

    let read_fut = reader.read(buf);
    tokio::pin!(read_fut);

    let mut timer: Option<Pin<Box<tokio::time::Sleep>>> = if *arm_rx.borrow() {
        Some(Box::pin(tokio::time::sleep(idle_timeout)))
    } else {
        None
    };

    loop {
        let has_timer = timer.is_some();
        let timer_fut = async {
            match timer.as_mut() {
                Some(t) => t.as_mut().await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            biased;
            _ = wait_true(stop_rx) => return Err(RelayErr::Stopped),
            _ = &mut abort_fut => return Err(RelayErr::Stopped),
            res = &mut read_fut => return res.map_err(|_| RelayErr::Io),
            _ = timer_fut => return Err(RelayErr::Timeout),
            _ = wait_true(arm_rx), if !has_timer => {
                timer = Some(Box::pin(tokio::time::sleep(idle_timeout)));
            }
        }
    }
}

pub async fn write_bounded_with_idle<W, FA>(
    writer: &mut W,
    data: &[u8],
    idle_timeout: Duration,
    arm_rx: &mut watch::Receiver<bool>,
    stop_rx: &mut watch::Receiver<bool>,
    abort: &mut Option<watch::Receiver<bool>>,
    on_activity: &Arc<FA>,
) -> Result<(), RelayErr>
where
    W: AsyncWrite + Unpin,
    FA: Fn() + Send + Sync + 'static,
{
    let mut written = 0;
    while written < data.len() {
        if *stop_rx.borrow() || abort.as_ref().is_some_and(|a| *a.borrow()) {
            return Err(RelayErr::Stopped);
        }

        let end = (written + RELAY_WRITE_CHUNK).min(data.len());
        let chunk = &data[written..end];

        let abort_fut = async {
            match abort.as_mut() {
                Some(rx) => {
                    let _ = rx.wait_for(|&v| v).await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(abort_fut);

        let write_fut = writer.write(chunk);
        tokio::pin!(write_fut);

        let mut timer: Option<Pin<Box<tokio::time::Sleep>>> = if *arm_rx.borrow() {
            Some(Box::pin(tokio::time::sleep(idle_timeout)))
        } else {
            None
        };

        let n = loop {
            let has_timer = timer.is_some();
            let timer_fut = async {
                match timer.as_mut() {
                    Some(t) => t.as_mut().await,
                    None => std::future::pending::<()>().await,
                }
            };

            tokio::select! {
                biased;
                _ = wait_true(stop_rx) => return Err(RelayErr::Stopped),
                _ = &mut abort_fut => return Err(RelayErr::Stopped),
                res = &mut write_fut => break res.map_err(|_| RelayErr::Io)?,
                _ = timer_fut => return Err(RelayErr::Timeout),
                _ = wait_true(arm_rx), if !has_timer => {
                    timer = Some(Box::pin(tokio::time::sleep(idle_timeout)));
                }
            }
        };

        if n == 0 {
            return Err(RelayErr::Io);
        }
        written += n;
        on_activity();
    }
    Ok(())
}

pub async fn handle_admin_request(
    gateway: Arc<Gateway>,
    req: Request<Incoming>,
) -> Result<Response<ProxyBoxBody>, std::convert::Infallible> {
    if req.method() != Method::GET {
        return Ok(text_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "method not allowed",
        ));
    }

    match req.uri().path() {
        "/livez" => Ok(empty_response(StatusCode::OK)),
        "/readyz" => {
            let (ready, reason) = gateway.ready();
            if ready {
                Ok(empty_response(StatusCode::OK))
            } else {
                Ok(text_response(StatusCode::SERVICE_UNAVAILABLE, reason))
            }
        }
        "/status" => {
            #[derive(Serialize)]
            struct Payload {
                gateway: GatewayStatus,
                profiles: Vec<ProfileStatus>,
            }
            let profiles: Vec<ProfileStatus> =
                gateway.profiles.iter().map(|p| p.status()).collect();
            let payload = Payload {
                gateway: gateway.status(),
                profiles,
            };
            let body = serde_json::to_vec(&payload).unwrap_or_default();
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(
                    Full::new(Bytes::from(body))
                        .map_err(|never| match never {})
                        .boxed(),
                )
                .unwrap())
        }
        _ => Ok(text_response(StatusCode::NOT_FOUND, "not found")),
    }
}

pub async fn serve_proxy_listener(
    listener: TcpListener,
    gateway: Arc<Gateway>,
    mut drain_rx: watch::Receiver<bool>,
) {
    let mut force_rx_listener = gateway.force_close_rx();
    loop {
        let (stream, _) = tokio::select! {
            biased;
            _ = wait_true(&mut drain_rx) => break,
            _ = wait_true(&mut force_rx_listener) => break,
            res = listener.accept() => match res {
                Ok(pair) => pair,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            }
        };

        let _ = stream.set_nodelay(true);
        let gw = Arc::clone(&gateway);
        let mut conn_drain = drain_rx.clone();
        let mut conn_force = gateway.force_close_rx();

        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req| {
                let gw = Arc::clone(&gw);
                async move { handle_proxy_request(gw, req).await }
            });
            let mut conn = server_http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .max_buf_size(64 << 10)
                .half_close(true)
                .keep_alive(true)
                .serve_connection(io, svc)
                .with_upgrades();

            let mut pinned = Pin::new(&mut conn);
            let mut draining = false;

            loop {
                tokio::select! {
                    biased;
                    _ = wait_true(&mut conn_force) => {
                        // Forced shutdown: drop connection immediately (also drops TrackedBody + OperationGuard).
                        break;
                    }
                    _ = &mut pinned => break,
                    _ = wait_true(&mut conn_drain), if !draining => {
                        // Graceful drain: disable keep-alive and let the active request complete
                        // within SHUTDOWN_TIMEOUT until force_close fires.
                        draining = true;
                        pinned.as_mut().graceful_shutdown();
                    }
                }
            }
        });
    }
}

pub async fn serve_admin_listener(
    listener: TcpListener,
    gateway: Arc<Gateway>,
    mut stop_rx: watch::Receiver<bool>,
) {
    loop {
        let (stream, _) = tokio::select! {
            biased;
            _ = wait_true(&mut stop_rx) => break,
            res = listener.accept() => match res {
                Ok(pair) => pair,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            }
        };

        let _ = stream.set_nodelay(true);
        let gw = Arc::clone(&gateway);
        let mut conn_stop = stop_rx.clone();

        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req| {
                let gw = Arc::clone(&gw);
                async move { handle_admin_request(gw, req).await }
            });
            let conn = server_http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(5))
                .max_buf_size(16 << 10)
                .keep_alive(true)
                .serve_connection(io, svc);

            tokio::select! {
                _ = tokio::time::timeout(Duration::from_secs(30), conn) => {}
                _ = wait_true(&mut conn_stop) => {}
            }
        });
    }
}

async fn wait_true(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|&v| v).await;
}

fn unix_now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}
