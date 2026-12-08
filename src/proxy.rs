use std::collections::HashMap;
use std::future::Future;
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

use crate::config::{ParsedUrl, join_host_port, parse_authority, parse_http_url};
use crate::profile::{PooledConnReturn, Profile, ProfileStatus, ProxyBoxBody};
use crate::{log, wait_true};

/// After either side of a CONNECT tunnel half-closes, the opposite direction
/// has a 90-second inactivity timeout reset on bounded forward progress.
pub const HALF_CLOSED_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// Bounded write chunk size for CONNECT relay so slow active receivers make
/// measurable progress within the half-close inactivity deadline.
pub const RELAY_WRITE_CHUNK: usize = 1024;

const RELAY_READ_BUF: usize = 4 * 1024;

struct GatewayState {
    next_profile: usize,
    full_since: Option<Instant>,
    draining: bool,
    closed: bool,
    active: usize,
    max_active: usize,
    next_tunnel_id: u64,
    tunnels: HashMap<u64, Instant>,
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

    pub fn force_close_rx(&self) -> watch::Receiver<bool> {
        self.force_close_tx.subscribe()
    }

    pub fn begin(&self) -> bool {
        let (total, active, maximum) = {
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
        if guards
            .iter()
            .any(|h| !h.checked || h.healthy || h.failed_checks < 2)
        {
            return false;
        }
        st.draining = true;
        drop(guards);
        true
    }

    pub fn force_close(&self) {
        {
            let mut st = self.state.lock().unwrap();
            st.draining = true;
            st.closed = true;
        }
        let _ = self.force_close_tx.send(true);
    }

    fn add_tunnel(&self) -> Option<u64> {
        let mut st = self.state.lock().unwrap();
        if st.closed {
            return None;
        }
        let id = st.next_tunnel_id;
        st.next_tunnel_id += 1;
        st.tunnels.insert(id, Instant::now());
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
        if self.profiles.iter().any(|p| p.is_healthy()) {
            (true, "")
        } else {
            (false, "no healthy WireGuard profiles")
        }
    }

    pub fn status(&self) -> GatewayStatus {
        let st = self.state.lock().unwrap();
        let now = Instant::now();
        let elapsed_secs =
            |t: Option<Instant>| t.map_or(0, |s| now.saturating_duration_since(s).as_secs() as i64);
        let now_ns = unix_now_ns();
        let since_ns = |ts: i64| {
            if ts > 0 {
                (now_ns - ts).max(0) / 1_000_000_000
            } else {
                0
            }
        };

        GatewayStatus {
            active: st.active,
            max_active: st.max_active,
            open_tunnels: st.tunnels.len(),
            oldest_tunnel_seconds: elapsed_secs(st.tunnels.values().copied().min()),
            full_for_seconds: elapsed_secs(st.full_since),
            rejected_capacity_total: self.rejected_capacity.load(Ordering::Relaxed),
            rejected_profiles_total: self.rejected_profiles.load(Ordering::Relaxed),
            half_closed_timeouts_total: self.half_close_timeouts.load(Ordering::Relaxed),
            completed_total: self.completed.load(Ordering::Relaxed),
            last_activity_seconds: since_ns(self.last_activity_ns.load(Ordering::Relaxed)),
            last_rejection_seconds: since_ns(self.last_capacity_reject_ns.load(Ordering::Relaxed)),
        }
    }

    pub fn full_since_is_some(&self) -> bool {
        self.state.lock().unwrap().full_since.is_some()
    }
}

pub fn eligible_for_restart(states: &[ProfileStatus], active: usize) -> bool {
    active == 0
        && !states.is_empty()
        && states
            .iter()
            .all(|p| p.checked && !p.healthy && p.consecutive_failures >= 2)
}

/// Releases the gateway admission slot, profile active count, and optional tunnel
/// registration when dropped.
struct OperationGuard {
    gateway: Arc<Gateway>,
    profile: Option<Arc<Profile>>,
    tunnel_id: Option<u64>,
}

impl OperationGuard {
    fn new(gateway: Arc<Gateway>) -> Self {
        Self {
            gateway,
            profile: None,
            tunnel_id: None,
        }
    }

    fn attach_profile(&mut self, profile: Arc<Profile>) {
        profile.active.fetch_add(1, Ordering::Relaxed);
        self.profile = Some(profile);
    }

    fn attach_tunnel(&mut self, id: u64) {
        self.tunnel_id = Some(id);
    }
}

impl Drop for OperationGuard {
    fn drop(&mut self) {
        if let Some(id) = self.tunnel_id.take() {
            self.gateway.remove_tunnel(id);
        }
        if let Some(p) = self.profile.take() {
            p.active.fetch_sub(1, Ordering::Relaxed);
        }
        self.gateway.end();
    }
}

/// Body wrapper that records gateway activity on every streamed frame, signals
/// optional request-body completion, and holds optional guards until stream end.
struct TrackedBody<B> {
    inner: B,
    gateway: Arc<Gateway>,
    on_end: Option<watch::Sender<bool>>,
    _guard: Option<OperationGuard>,
    pool_return: Option<PooledConnReturn>,
    allow_reuse: bool,
}

impl<B> TrackedBody<B> {
    fn finish(&mut self, reusable: bool) {
        if let Some(tx) = self.on_end.take() {
            let _ = tx.send(true);
        }
        if reusable
            && self.allow_reuse
            && let Some(pr) = self.pool_return.as_mut()
        {
            pr.mark_reusable();
        }
    }
}

impl<B> Drop for TrackedBody<B> {
    fn drop(&mut self) {
        self.finish(false);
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
                    self.finish(true);
                }
            }
            Poll::Ready(None) => self.finish(true),
            Poll::Ready(Some(Err(_))) => self.finish(false),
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

fn boxed_full(bytes: Bytes) -> ProxyBoxBody {
    Full::new(bytes).map_err(|never| match never {}).boxed()
}

fn text_response(status: StatusCode, body: &str) -> Response<ProxyBoxBody> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(boxed_full(Bytes::from(format!("{body}\n"))))
        .unwrap()
}

fn empty_response(status: StatusCode) -> Response<ProxyBoxBody> {
    Response::builder()
        .status(status)
        .body(boxed_full(Bytes::new()))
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
        let Ok(parsed) = parse_http_url(&req.uri().to_string(), false) else {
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
        (join_host_port(&parsed.host, parsed.port), Some(parsed))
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
    Ok(handle_http_forward(
        gateway,
        profile,
        guard,
        req,
        destination,
        parsed_http.unwrap(),
    )
    .await)
}

async fn handle_connect(
    gateway: Arc<Gateway>,
    profile: Arc<Profile>,
    mut guard: OperationGuard,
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
            profile.request_health_check(false, true);
            log::warn(
                "CONNECT upstream failed",
                &[
                    ("profile", Value::String(profile.config.id.clone())),
                    ("destination", Value::String(destination)),
                    ("error", Value::String(err.to_string())),
                ],
            );
            let status = if err.kind() == io::ErrorKind::TimedOut {
                StatusCode::GATEWAY_TIMEOUT
            } else {
                StatusCode::BAD_GATEWAY
            };
            return text_response(status, status.canonical_reason().unwrap_or("Bad Gateway"));
        }
    };

    let Some(tunnel_id) = gateway.add_tunnel() else {
        return text_response(StatusCode::SERVICE_UNAVAILABLE, "proxy shutting down");
    };
    guard.attach_tunnel(tunnel_id);

    let upgrade = hyper::upgrade::on(req);
    let gw_task = Arc::clone(&gateway);
    let prof_id = profile.config.id.clone();

    tokio::spawn(async move {
        let _guard = guard;
        let upgraded = tokio::select! {
            biased;
            _ = wait_true(&mut force_rx) => return,
            res = upgrade => match res {
                Ok(u) => u,
                Err(_) => return,
            }
        };

        let Ok(parts) = upgraded.downcast::<TokioIo<tokio::net::TcpStream>>() else {
            return;
        };
        let gw_activity = Arc::clone(&gw_task);
        let gw_timeout = Arc::clone(&gw_task);

        relay_with_idle_timeout(
            parts.io.into_inner(),
            upstream,
            parts.read_buf,
            HALF_CLOSED_IDLE_TIMEOUT,
            Some(force_rx),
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
                        ("destination", Value::String(destination.clone())),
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
    parsed: ParsedUrl,
) -> Response<ProxyBoxBody> {
    let (parts, body) = req.into_parts();
    let mut out_builder = Request::builder()
        .method(parts.method)
        .uri(&parsed.path_and_query)
        .version(Version::HTTP_11);

    for (name, value) in &parts.headers {
        if name == http::header::HOST || is_hop_by_hop(&parts.headers, name) {
            continue;
        }
        if name == http::header::TE {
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

    let Ok(out_req) = out_builder.body(tracked_req_body) else {
        return text_response(StatusCode::BAD_REQUEST, "invalid proxy request");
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
            profile.request_health_check(err.is_client_aborted(), true);
            log::warn(
                "HTTP upstream failed",
                &[
                    ("profile", Value::String(profile.config.id.clone())),
                    ("destination", Value::String(parsed.host_header)),
                    ("error", Value::String(err.to_string())),
                ],
            );
            let status = if err.is_timeout() {
                StatusCode::GATEWAY_TIMEOUT
            } else {
                StatusCode::BAD_GATEWAY
            };
            return text_response(status, status.canonical_reason().unwrap_or("Bad Gateway"));
        }
    };

    let (resp_parts, resp_body) = resp.into_parts();
    let allow_reuse = resp_parts.version != Version::HTTP_10
        && !header_has_token(&resp_parts.headers, http::header::CONNECTION, "close");
    if allow_reuse && resp_body.is_end_stream() {
        pool_return.mark_reusable();
    }

    let mut client_resp = Response::builder().status(resp_parts.status);
    for (name, value) in &resp_parts.headers {
        if !is_hop_by_hop(&resp_parts.headers, name) {
            client_resp = client_resp.header(name, value);
        }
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

fn is_hop_by_hop(headers: &http::HeaderMap, name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "transfer-encoding"
            | "upgrade"
    ) || header_has_token(headers, http::header::CONNECTION, name.as_str())
}

fn header_has_token(headers: &http::HeaderMap, name: HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|part| part.trim().eq_ignore_ascii_case(token))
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
    FA: Fn() + Send + Sync,
    FT: Fn(&'static str) + Send + Sync,
{
    let (client_r, client_w) = tokio::io::split(client);
    let (upstream_r, upstream_w) = tokio::io::split(upstream);

    let (c2u_arm_tx, c2u_arm_rx) = watch::channel(false);
    let (u2c_arm_tx, u2c_arm_rx) = watch::channel(false);
    let (stop_tx, stop_rx) = watch::channel(false);

    let c2u = copy_direction(
        "client_to_upstream",
        client_r,
        initial_client_bytes,
        upstream_w,
        RelaySignals {
            idle_timeout,
            arm_rx: c2u_arm_rx,
            opp_arm_tx: u2c_arm_tx,
            stop_tx: stop_tx.clone(),
            stop_rx: stop_rx.clone(),
            abort: abort.clone(),
        },
        &on_activity,
        &on_timeout,
    );
    let u2c = copy_direction(
        "upstream_to_client",
        upstream_r,
        Bytes::new(),
        client_w,
        RelaySignals {
            idle_timeout,
            arm_rx: u2c_arm_rx,
            opp_arm_tx: c2u_arm_tx,
            stop_tx,
            stop_rx,
            abort,
        },
        &on_activity,
        &on_timeout,
    );

    let _ = tokio::join!(c2u, u2c);
}

struct RelaySignals {
    idle_timeout: Duration,
    arm_rx: watch::Receiver<bool>,
    opp_arm_tx: watch::Sender<bool>,
    stop_tx: watch::Sender<bool>,
    stop_rx: watch::Receiver<bool>,
    abort: Option<watch::Receiver<bool>>,
}

async fn copy_direction<R, W>(
    direction: &'static str,
    mut reader: R,
    initial: Bytes,
    mut writer: W,
    mut sig: RelaySignals,
    on_activity: &(impl Fn() + Send + Sync),
    on_timeout: &(impl Fn(&'static str) + Send + Sync),
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let res: Result<(), RelayErr> = async {
        if !initial.is_empty() {
            write_bounded_with_idle(
                &mut writer,
                &initial,
                sig.idle_timeout,
                &mut sig.arm_rx,
                &mut sig.stop_rx,
                &mut sig.abort,
                on_activity,
            )
            .await?;
        }

        let mut buf = vec![0u8; RELAY_READ_BUF];
        loop {
            let n = race_relay_io(
                reader.read(&mut buf),
                sig.idle_timeout,
                &mut sig.arm_rx,
                &mut sig.stop_rx,
                &mut sig.abort,
            )
            .await?;
            if n == 0 {
                writer.shutdown().await.map_err(|_| RelayErr::Io)?;
                let _ = sig.opp_arm_tx.send(true);
                return Ok(());
            }
            on_activity();
            write_bounded_with_idle(
                &mut writer,
                &buf[..n],
                sig.idle_timeout,
                &mut sig.arm_rx,
                &mut sig.stop_rx,
                &mut sig.abort,
                on_activity,
            )
            .await?;
        }
    }
    .await;

    if let Err(err) = res {
        if matches!(err, RelayErr::Timeout) {
            on_timeout(direction);
        }
        let _ = sig.stop_tx.send(true);
    }
}

pub enum RelayErr {
    Timeout,
    Stopped,
    Io,
}

async fn race_relay_io<T, F>(
    io_fut: F,
    idle_timeout: Duration,
    arm_rx: &mut watch::Receiver<bool>,
    stop_rx: &mut watch::Receiver<bool>,
    abort: &mut Option<watch::Receiver<bool>>,
) -> Result<T, RelayErr>
where
    F: Future<Output = io::Result<T>>,
{
    if *stop_rx.borrow() || abort.as_ref().is_some_and(|a| *a.borrow()) {
        return Err(RelayErr::Stopped);
    }

    tokio::pin!(io_fut);
    let mut armed = *arm_rx.borrow();
    let sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(sleep);

    loop {
        let abort_fut = async {
            match abort.as_mut() {
                Some(rx) => wait_true(rx).await,
                None => std::future::pending().await,
            }
        };

        tokio::select! {
            biased;
            _ = wait_true(stop_rx) => return Err(RelayErr::Stopped),
            _ = abort_fut => return Err(RelayErr::Stopped),
            res = &mut io_fut => return res.map_err(|_| RelayErr::Io),
            _ = &mut sleep, if armed => return Err(RelayErr::Timeout),
            _ = wait_true(arm_rx), if !armed => {
                armed = true;
                sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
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
    on_activity: &FA,
) -> Result<(), RelayErr>
where
    W: AsyncWrite + Unpin,
    FA: Fn() + Send + Sync,
{
    let mut written = 0;
    while written < data.len() {
        let end = (written + RELAY_WRITE_CHUNK).min(data.len());
        let n = race_relay_io(
            writer.write(&data[written..end]),
            idle_timeout,
            arm_rx,
            stop_rx,
            abort,
        )
        .await?;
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
        "/readyz" => match gateway.ready() {
            (true, _) => Ok(empty_response(StatusCode::OK)),
            (false, reason) => Ok(text_response(StatusCode::SERVICE_UNAVAILABLE, reason)),
        },
        "/status" => {
            #[derive(Serialize)]
            struct Payload {
                gateway: GatewayStatus,
                profiles: Vec<ProfileStatus>,
            }
            let payload = Payload {
                gateway: gateway.status(),
                profiles: gateway.profiles.iter().map(|p| p.status()).collect(),
            };
            let body = serde_json::to_vec(&payload).unwrap_or_default();
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(boxed_full(Bytes::from(body)))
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
            let svc = service_fn(move |req| handle_proxy_request(Arc::clone(&gw), req));
            let mut conn = server_http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .max_buf_size(64 << 10)
                .half_close(true)
                .keep_alive(true)
                .serve_connection(TokioIo::new(stream), svc)
                .with_upgrades();

            let mut pinned = Pin::new(&mut conn);
            let mut draining = false;
            loop {
                tokio::select! {
                    biased;
                    _ = wait_true(&mut conn_force) => break,
                    _ = &mut pinned => break,
                    _ = wait_true(&mut conn_drain), if !draining => {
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
            let svc = service_fn(move |req| handle_admin_request(Arc::clone(&gw), req));
            let conn = server_http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(5))
                .max_buf_size(16 << 10)
                .keep_alive(true)
                .serve_connection(TokioIo::new(stream), svc);

            tokio::select! {
                _ = tokio::time::timeout(Duration::from_secs(30), conn) => {}
                _ = wait_true(&mut conn_stop) => {}
            }
        });
    }
}

fn unix_now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos().min(i64::MAX as u128) as i64)
}
