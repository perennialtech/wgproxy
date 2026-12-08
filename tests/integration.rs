use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use gotatun::noise::index_table::IndexTable;
use gotatun::packet::PacketBufPool;
use gotatun::x25519::{PublicKey, StaticSecret};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body::{Body, Frame};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, watch};

use wgproxy::config::{IpPrefix, Options, ProfileConfig};
use wgproxy::profile::{Profile, ProfileStatus, ProxyBoxBody, build_tls_client_config};
use wgproxy::proxy::{
    Gateway, eligible_for_restart, relay_with_idle_timeout, serve_admin_listener,
    serve_proxy_listener, write_bounded_with_idle,
};
use wgproxy::tunnel::Tunnel;

struct TestExit {
    server_tunnel: Arc<Tunnel>,
    client_config: ProfileConfig,
    profile: Option<Arc<Profile>>,
    dns_queries: Arc<AtomicI64>,
    hold_start: Arc<Notify>,
    hold_end: Arc<Notify>,
    stop_tx: watch::Sender<bool>,
}

impl Drop for TestExit {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(p) = self.profile.take() {
            p.close();
        }
        self.server_tunnel.close();
    }
}

fn gen_keypair() -> ([u8; 32], [u8; 32]) {
    let priv_key = StaticSecret::from(rand::random::<[u8; 32]>());
    let pub_key = PublicKey::from(&priv_key);
    (priv_key.to_bytes(), pub_key.to_bytes())
}

struct StreamWithTrailer {
    remaining: usize,
    trailer_sent: bool,
}

impl Body for StreamWithTrailer {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.remaining > 0 {
            let chunk = self.remaining.min(16 * 1024);
            self.remaining -= chunk;
            return Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![0u8; chunk])))));
        }
        if !self.trailer_sent {
            self.trailer_sent = true;
            let mut trailers = HeaderMap::new();
            trailers.insert("x-complete", HeaderValue::from_static("yes"));
            return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
        }
        Poll::Ready(None)
    }
}

fn start_test_dns<F>(
    tunnel: &Arc<Tunnel>,
    addr: IpAddr,
    mut stop_rx: watch::Receiver<bool>,
    respond: F,
) where
    F: Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync + 'static,
{
    let udp = tunnel
        .bind_udp(Some(SocketAddr::new(addr, 53)), 4096, 4096)
        .expect("bind test dns");
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let recv = tokio::select! {
                _ = stop_rx.changed() => break,
                r = udp.recv_from(&mut buf) => r,
            };
            let Ok((n, src)) = recv else { break };
            if let Some(resp) = respond(&buf[..n]) {
                let _ = udp.send_to(&resp, src).await;
            }
        }
    });
}

fn read_dns_qname(msg: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    loop {
        let len = *msg.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            return Some((name, pos));
        }
        let label = std::str::from_utf8(msg.get(pos..pos + len)?).ok()?;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(label);
        pos += len;
    }
}

fn parse_dns_question(query: &[u8]) -> Option<(String, u16)> {
    if query.len() < 12 {
        return None;
    }
    let (name, end) = read_dns_qname(query, 12)?;
    if end + 4 > query.len() {
        return None;
    }
    Some((name, u16::from_be_bytes([query[end], query[end + 1]])))
}

fn build_dns_response(query: &[u8], answers: &[(u16, IpAddr)]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let (_, q_end) = read_dns_qname(query, 12)?;
    if q_end + 4 > query.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([query[q_end], query[q_end + 1]]);
    let matching: Vec<IpAddr> = answers
        .iter()
        .filter_map(|&(t, ip)| (t == qtype).then_some(ip))
        .collect();

    let rd = u16::from_be_bytes([query[2], query[3]]) & 0x0100;
    let mut out = Vec::with_capacity(query.len() + matching.len() * 28);
    out.extend_from_slice(&query[0..2]);
    out.extend_from_slice(&(0x8480 | rd).to_be_bytes());
    out.extend_from_slice(&[0, 1]);
    out.extend_from_slice(&(matching.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&query[12..q_end + 4]);

    for ip in matching {
        out.extend_from_slice(&[0xC0, 0x0C]);
        match ip {
            IpAddr::V4(v4) => {
                out.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.extend_from_slice(&[0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
                out.extend_from_slice(&v6.octets());
            }
        }
    }
    Some(out)
}

fn default_dns_respond(query: &[u8]) -> Option<Vec<u8>> {
    let (name, _qtype) = parse_dns_question(query)?;
    let lower = name.to_ascii_lowercase();
    let mut answers = Vec::new();
    if lower == "only-in-tunnel.invalid" || lower == "only-v4-in-tunnel.invalid" {
        answers.push((1, IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1))));
    }
    if lower == "only-in-tunnel.invalid" || lower == "only-v6-in-tunnel.invalid" {
        answers.push((28, IpAddr::V6("fd00::1".parse().unwrap())));
    }
    build_dns_response(query, &answers)
}

fn new_test_exit_peer(id: &str) -> TestExit {
    let (server_priv, server_pub) = gen_keypair();
    let (client_priv, client_pub) = gen_keypair();
    let index_table = IndexTable::from_os_rng();
    let pool = PacketBufPool::<2048>::new(8);

    let server_cfg = ProfileConfig {
        id: format!("{id}-server"),
        private_key: server_priv,
        public_key: client_pub,
        preshared_key: None,
        addresses: vec![
            IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)),
            IpAddr::V6("fd00::1".parse().unwrap()),
        ],
        dns: vec![IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1))],
        allowed_ips: vec![
            IpPrefix {
                addr: IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2)),
                prefix_len: 32,
            },
            IpPrefix {
                addr: IpAddr::V6("fd00::2".parse().unwrap()),
                prefix_len: 128,
            },
        ],
        endpoint_host: "unresolved.invalid".into(),
        endpoint_port: 1,
        keepalive: 0,
        mtu: 1420,
        ipv6: true,
    };

    let server_tunnel = Tunnel::start(&server_cfg, index_table, pool).expect("start exit peer");
    let server_port = server_tunnel.local_udp_port();
    let (stop_tx, stop_rx) = watch::channel(false);
    let hold_start = Arc::new(Notify::new());
    let hold_end = Arc::new(Notify::new());

    for addr in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)), 8081),
        SocketAddr::new(IpAddr::V6("fd00::1".parse().unwrap()), 8081),
    ] {
        let listener = server_tunnel.listen_tcp(addr).expect("listen tcp");
        let id_str = id.to_string();
        let hold_start = Arc::clone(&hold_start);
        let hold_end = Arc::clone(&hold_end);
        let mut stop = stop_rx.clone();

        tokio::spawn(async move {
            loop {
                let conn = tokio::select! {
                    _ = stop.changed() => break,
                    res = listener.accept() => match res {
                        Ok(c) => c,
                        Err(_) => break,
                    }
                };
                let id_str = id_str.clone();
                let hold_start = Arc::clone(&hold_start);
                let hold_end = Arc::clone(&hold_end);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let id_str = id_str.clone();
                        let hold_start = Arc::clone(&hold_start);
                        let hold_end = Arc::clone(&hold_end);
                        async move {
                            let path = req.uri().path();
                            if path == "/health" {
                                return Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::NO_CONTENT)
                                        .body(
                                            Full::new(Bytes::new()).map_err(|e| match e {}).boxed(),
                                        )
                                        .unwrap(),
                                );
                            }
                            if req.headers().contains_key("proxy-authorization")
                                || req.headers().contains_key("x-hop")
                            {
                                return Ok(Response::builder()
                                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                                    .body(
                                        Full::new(Bytes::from("hop-by-hop header leaked"))
                                            .map_err(|e| match e {})
                                            .boxed(),
                                    )
                                    .unwrap());
                            }
                            if path == "/echo-uri" {
                                let raw = req.uri().to_string();
                                return Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .body(
                                        Full::new(Bytes::from(raw)).map_err(|e| match e {}).boxed(),
                                    )
                                    .unwrap());
                            }
                            if path == "/hold" {
                                hold_start.notify_one();
                                hold_end.notified().await;
                            }
                            if path == "/stream" {
                                let body: ProxyBoxBody = StreamWithTrailer {
                                    remaining: 4 << 20,
                                    trailer_sent: false,
                                }
                                .boxed();
                                return Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .header("trailer", "X-Complete")
                                    .body(body)
                                    .unwrap());
                            }
                            Ok(Response::builder()
                                .status(StatusCode::OK)
                                .body(
                                    Full::new(Bytes::from(id_str))
                                        .map_err(|e| match e {})
                                        .boxed(),
                                )
                                .unwrap())
                        }
                    });
                    let _ = server_http1::Builder::new()
                        .timer(TokioTimer::new())
                        .half_close(true)
                        .serve_connection(TokioIo::new(conn), svc)
                        .await;
                });
            }
        });
    }

    let client_config = ProfileConfig {
        id: id.to_string(),
        private_key: client_priv,
        public_key: server_pub,
        preshared_key: None,
        addresses: vec![IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2))],
        dns: vec![IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1))],
        allowed_ips: vec![IpPrefix {
            addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            prefix_len: 0,
        }],
        endpoint_host: "127.0.0.1".into(),
        endpoint_port: server_port,
        keepalive: 0,
        mtu: 1420,
        ipv6: false,
    };

    TestExit {
        server_tunnel,
        client_config,
        profile: None,
        dns_queries: Arc::new(AtomicI64::new(0)),
        hold_start,
        hold_end,
        stop_tx,
    }
}

fn new_test_profile(cfg: ProfileConfig, opts: &Options) -> Arc<Profile> {
    Profile::new(
        cfg,
        opts,
        IndexTable::from_os_rng(),
        PacketBufPool::<2048>::new(8),
        build_tls_client_config(),
    )
    .expect("create profile")
}

async fn new_test_exit(id: &str) -> TestExit {
    let mut exit = new_test_exit_peer(id);
    let dns_queries = Arc::clone(&exit.dns_queries);
    start_test_dns(
        &exit.server_tunnel,
        IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)),
        exit.stop_tx.subscribe(),
        move |query| {
            dns_queries.fetch_add(1, Ordering::Relaxed);
            default_dns_respond(query)
        },
    );
    let p = new_test_profile(exit.client_config.clone(), &Options::default());
    p.check(
        "http://only-in-tunnel.invalid:8081/health",
        Duration::from_secs(10),
    )
    .await
    .expect("initial tunneled health check");
    p.set_health(Ok(()));
    exit.profile = Some(p);
    exit
}

async fn start_proxy_and_admin(
    gateway: Arc<Gateway>,
) -> (SocketAddr, SocketAddr, watch::Sender<bool>) {
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);

    tokio::spawn(serve_proxy_listener(
        proxy_listener,
        Arc::clone(&gateway),
        stop_rx.clone(),
    ));
    tokio::spawn(serve_admin_listener(admin_listener, gateway, stop_rx));
    (proxy_addr, admin_addr, stop_tx)
}

async fn http_get_via_proxy(
    proxy_addr: SocketAddr,
    url: &str,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, HeaderMap, Vec<u8>, Option<HeaderMap>) {
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder().method(Method::GET).uri(url);
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Full::new(Bytes::new())).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let collected = resp.into_body().collect().await.unwrap();
    let trailers = collected.trailers().cloned();
    let body = collected.to_bytes().to_vec();
    (status, headers, body, trailers)
}

async fn run_connect_check(proxy_addr: SocketAddr, expected: &str) {
    let mut conn = TcpStream::connect(proxy_addr).await.unwrap();
    // Send application bytes in the same write as CONNECT so hyper buffers them.
    conn.write_all(
        b"CONNECT only-in-tunnel.invalid:8081 HTTP/1.1\r\n\
          Host: only-in-tunnel.invalid:8081\r\n\r\n\
          GET / HTTP/1.1\r\nHost: only-in-tunnel.invalid:8081\r\n\r\n",
    )
    .await
    .unwrap();

    let (read_half, mut write_half) = conn.into_split();
    let mut reader = BufReader::new(read_half);

    // Read 200 Connection Established headers.
    let status_line = read_http_headers(&mut reader).await;
    assert!(
        status_line.contains(" 200 "),
        "CONNECT returned: {status_line}"
    );

    // Read first tunneled HTTP response (sent via buffered bytes!).
    let (st1, body1) = read_http1_response(&mut reader).await;
    assert!(st1.contains(" 200 "), "first status: {st1}");
    assert_eq!(body1, expected);

    // Send a second HTTP request and immediately half-close client write side!
    write_half
        .write_all(
            b"GET / HTTP/1.1\r\nHost: only-in-tunnel.invalid:8081\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    write_half.shutdown().await.unwrap();

    let (st2, body2) = read_http1_response(&mut reader).await;
    assert!(st2.contains(" 200 "), "second status: {st2}");
    assert_eq!(body2, expected, "CONNECT changed profiles");
}

async fn read_http_headers<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> String {
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.unwrap();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
    }
    status_line
}

async fn read_http1_response<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
) -> (String, String) {
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.unwrap();
    let mut content_length: Option<usize> = None;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = v.trim().parse().ok();
        }
    }
    let body = if let Some(len) = content_length {
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await.unwrap();
        String::from_utf8(buf).unwrap()
    } else {
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).await.unwrap();
        String::from_utf8(buf).unwrap()
    };
    (status_line, body)
}

#[tokio::test(flavor = "current_thread")]
async fn real_wireguard_round_robin_dns_and_connect() {
    let a = new_test_exit("a").await;
    let b = new_test_exit("b").await;
    let pa = Arc::clone(a.profile.as_ref().unwrap());
    let pb = Arc::clone(b.profile.as_ref().unwrap());
    let gateway = Gateway::new(vec![Arc::clone(&pa), Arc::clone(&pb)], 16);
    let (proxy_addr, _admin_addr, stop_tx) = start_proxy_and_admin(Arc::clone(&gateway)).await;

    for expected in ["a", "b", "a", "b"] {
        let (status, _, body, _) = http_get_via_proxy(
            proxy_addr,
            "http://only-in-tunnel.invalid:8081/",
            &[
                ("Connection", "X-Hop"),
                ("X-Hop", "must-not-arrive"),
                ("Proxy-Authorization", "Basic dGVzdDp0ZXN0"),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(String::from_utf8(body).unwrap(), expected);
    }

    // CONNECT round-robin + buffered post-CONNECT bytes + client half-close.
    for expected in ["a", "b"] {
        run_connect_check(proxy_addr, expected).await;
    }

    // Raw query preservation check.
    let (status, _, body, _) = http_get_via_proxy(
        proxy_addr,
        "http://only-in-tunnel.invalid:8081/echo-uri?z=1&a=2%203&raw==+",
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        String::from_utf8(body).unwrap(),
        "/echo-uri?z=1&a=2%203&raw==+"
    );

    assert!(a.dns_queries.load(Ordering::Relaxed) > 0);
    assert!(b.dns_queries.load(Ordering::Relaxed) > 0);

    // Mark b unhealthy -> only a selected.
    pb.set_health(Err("test failure".into()));
    for _ in 0..2 {
        let (status, _, body, _) =
            http_get_via_proxy(proxy_addr, "http://only-in-tunnel.invalid:8081/", &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(String::from_utf8(body).unwrap(), "a");
    }

    // Mark a unhealthy too -> 503.
    pa.set_health(Err("test failure".into()));
    let (status, _, _, _) =
        http_get_via_proxy(proxy_addr, "http://only-in-tunnel.invalid:8081/", &[]).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    // Recover b -> b selected.
    pb.set_health(Ok(()));
    let (status, _, body, _) =
        http_get_via_proxy(proxy_addr, "http://only-in-tunnel.invalid:8081/", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(String::from_utf8(body).unwrap(), "b");

    // Validation: invalid URL -> 400; Upgrade -> 501.
    let (st_upgrade, _, _, _) = http_get_via_proxy(
        proxy_addr,
        "http://only-in-tunnel.invalid:8081/",
        &[("Connection", "Upgrade"), ("Upgrade", "websocket")],
    )
    .await;
    assert_eq!(st_upgrade, StatusCode::NOT_IMPLEMENTED);

    let (st_bad, _, _, _) = http_get_via_proxy(proxy_addr, "/relative", &[]).await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);

    gateway.force_close();
    let _ = stop_tx.send(true);
}

#[tokio::test(flavor = "current_thread")]
async fn no_direct_dial_and_no_ipv6_fallback() {
    let exit = new_test_exit("isolated").await;
    let p = exit.profile.as_ref().unwrap();

    let host_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host_addr = host_listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicBool::new(false));
    let accepted_c = Arc::clone(&accepted);
    let accept_task = tokio::spawn(async move {
        if host_listener.accept().await.is_ok() {
            accepted_c.store(true, Ordering::SeqCst);
        }
    });

    let res = p
        .dial_with_timeout(&host_addr.to_string(), Duration::from_millis(400))
        .await;
    assert!(res.is_err(), "host-network listener must not be reachable");
    assert!(
        !accepted.load(Ordering::SeqCst),
        "destination traffic must never touch host network"
    );
    accept_task.abort();

    let v6_res = p
        .dial_with_timeout("[::1]:8081", Duration::from_secs(1))
        .await;
    assert!(
        v6_res.is_err(),
        "IPv4-only profile must reject IPv6 destination"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn limits_streaming_trailers_and_draining() {
    let exit = new_test_exit("a").await;
    let p = Arc::clone(exit.profile.as_ref().unwrap());
    let gateway = Gateway::new(vec![p], 1);
    let (proxy_addr, admin_addr, stop_tx) = start_proxy_and_admin(Arc::clone(&gateway)).await;

    let first_task = tokio::spawn(async move {
        http_get_via_proxy(proxy_addr, "http://only-in-tunnel.invalid:8081/hold", &[]).await
    });

    tokio::time::timeout(Duration::from_secs(10), exit.hold_start.notified())
        .await
        .expect("first request reached tunneled server");

    // Second request must be rejected with 503 while MAX_ACTIVE=1 slot is held.
    let (st_cap, _, _, _) =
        http_get_via_proxy(proxy_addr, "http://only-in-tunnel.invalid:8081/", &[]).await;
    assert_eq!(st_cap, StatusCode::SERVICE_UNAVAILABLE);

    exit.hold_end.notify_one();
    let (st1, _, _, _) = first_task.await.unwrap();
    assert_eq!(st1, StatusCode::OK);

    // 4 MiB streaming response + chunked response trailer (RFC 9110 TE: trailers).
    let (st_stream, _, body, trailers) = http_get_via_proxy(
        proxy_addr,
        "http://only-in-tunnel.invalid:8081/stream",
        &[("TE", "trailers")],
    )
    .await;
    assert_eq!(st_stream, StatusCode::OK);
    assert_eq!(body.len(), 4 << 20);
    let trailer_val = trailers
        .as_ref()
        .and_then(|t| t.get("x-complete"))
        .and_then(|v| v.to_str().ok());
    assert_eq!(
        trailer_val,
        Some("yes"),
        "response trailer was not forwarded"
    );

    // Draining returns 503 on proxy and /readyz.
    gateway.begin_drain();
    let (st_drain, _, _, _) =
        http_get_via_proxy(proxy_addr, "http://only-in-tunnel.invalid:8081/", &[]).await;
    assert_eq!(st_drain, StatusCode::SERVICE_UNAVAILABLE);

    let (st_ready, _, _, _) = http_get_via_proxy(admin_addr, "/readyz", &[]).await;
    assert_eq!(st_ready, StatusCode::SERVICE_UNAVAILABLE);

    gateway.force_close();
    let _ = stop_tx.send(true);
}

#[tokio::test(flavor = "current_thread")]
async fn upstream_failures_request_health_checks() {
    let exit = new_test_exit("a").await;
    let p = Arc::clone(exit.profile.as_ref().unwrap());
    let gateway = Gateway::new(vec![Arc::clone(&p)], 1);
    let (proxy_addr, _, stop_tx) = start_proxy_and_admin(Arc::clone(&gateway)).await;

    // Port 8082 inside the tunnel has no listener -> RST -> 502.
    let (st_http, _, _, _) = http_get_via_proxy(proxy_addr, "http://10.2.0.1:8082/", &[]).await;
    assert_eq!(st_http, StatusCode::BAD_GATEWAY);
    assert!(
        p.take_pending_health_request(),
        "HTTP upstream failure must request a health check"
    );
    assert!(
        p.is_healthy(),
        "destination failure must not directly disable a healthy profile"
    );

    // CONNECT to closed port -> 502 + health check request.
    let mut conn = TcpStream::connect(proxy_addr).await.unwrap();
    conn.write_all(b"CONNECT 10.2.0.1:8082 HTTP/1.1\r\nHost: 10.2.0.1:8082\r\n\r\n")
        .await
        .unwrap();
    let mut reader = BufReader::new(conn);
    let status_line = read_http_headers(&mut reader).await;
    assert!(status_line.contains(" 502 "), "CONNECT got: {status_line}");
    assert!(
        p.take_pending_health_request(),
        "CONNECT upstream failure must request a health check"
    );
    assert!(p.is_healthy());

    gateway.force_close();
    let _ = stop_tx.send(true);
}

#[tokio::test(flavor = "current_thread")]
async fn force_close_terminates_connect() {
    let exit = new_test_exit("a").await;
    let p = Arc::clone(exit.profile.as_ref().unwrap());
    let gateway = Gateway::new(vec![p], 1);
    let (proxy_addr, _, stop_tx) = start_proxy_and_admin(Arc::clone(&gateway)).await;

    let mut conn = TcpStream::connect(proxy_addr).await.unwrap();
    conn.write_all(
        b"CONNECT only-in-tunnel.invalid:8081 HTTP/1.1\r\nHost: only-in-tunnel.invalid:8081\r\n\r\n",
    )
    .await
    .unwrap();
    let mut reader = BufReader::new(conn);
    let status_line = read_http_headers(&mut reader).await;
    assert!(status_line.contains(" 200 "));

    gateway.begin_drain();
    gateway.force_close();

    let mut byte = [0u8; 1];
    let read_res = tokio::time::timeout(Duration::from_secs(3), reader.read(&mut byte))
        .await
        .expect("CONNECT must close promptly on force_close");
    match read_res {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!("unexpected {n} bytes after force_close"),
    }

    tokio::time::timeout(Duration::from_secs(3), gateway.wait_active_zero())
        .await
        .expect("CONNECT handler must release active slot");
    let _ = stop_tx.send(true);
}

fn dual_stack_config(mut cfg: ProfileConfig) -> ProfileConfig {
    cfg.addresses.push(IpAddr::V6("fd00::2".parse().unwrap()));
    cfg.allowed_ips.push(IpPrefix {
        addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        prefix_len: 0,
    });
    cfg.ipv6 = true;
    cfg
}

#[tokio::test(flavor = "current_thread")]
async fn profile_dual_stack_dns() {
    let cases = [
        ("IPv4 only", "10.2.0.1", false),
        ("dual stack with IPv4 DNS", "10.2.0.1", true),
        ("dual stack with IPv6 DNS", "fd00::1", true),
    ];

    for (name, dns_ip, ipv6) in cases {
        let exit = new_test_exit_peer("dns");
        let mut cfg = exit.client_config.clone();
        if ipv6 {
            cfg = dual_stack_config(cfg);
        }
        let dns_addr: IpAddr = dns_ip.parse().unwrap();
        cfg.dns = vec![dns_addr];

        let a_queries = Arc::new(AtomicI64::new(0));
        let aaaa_queries = Arc::new(AtomicI64::new(0));
        let aq = Arc::clone(&a_queries);
        let aaaa_q = Arc::clone(&aaaa_queries);

        start_test_dns(
            &exit.server_tunnel,
            dns_addr,
            exit.stop_tx.subscribe(),
            move |query| {
                if let Some((_, qtype)) = parse_dns_question(query) {
                    if qtype == 1 {
                        aq.fetch_add(1, Ordering::Relaxed);
                    } else if qtype == 28 {
                        aaaa_q.fetch_add(1, Ordering::Relaxed);
                    }
                }
                default_dns_respond(query)
            },
        );

        let p = new_test_profile(cfg, &Options::default());
        let mut targets: Vec<(&str, IpAddr)> = vec![(
            "only-v4-in-tunnel.invalid",
            IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)),
        )];
        if ipv6 {
            targets.push((
                "only-v6-in-tunnel.invalid",
                IpAddr::V6("fd00::1".parse().unwrap()),
            ));
        }

        for (host, want_ip) in targets {
            let before_a = a_queries.load(Ordering::Relaxed);
            let before_aaaa = aaaa_queries.load(Ordering::Relaxed);
            let stream = p
                .dial_with_timeout(&format!("{host}:8081"), Duration::from_secs(10))
                .await
                .unwrap_or_else(|e| panic!("{name}: dial {host}: {e}"));
            assert_eq!(stream.peer_addr().ip(), want_ip, "{name}: target {host}");
            drop(stream);

            assert!(
                a_queries.load(Ordering::Relaxed) > before_a,
                "{name}: no A query"
            );
            if ipv6 {
                assert!(
                    aaaa_queries.load(Ordering::Relaxed) > before_aaaa,
                    "{name}: no AAAA query"
                );
            } else {
                assert_eq!(
                    aaaa_queries.load(Ordering::Relaxed),
                    0,
                    "{name}: IPv4-only issued AAAA"
                );
            }
        }
        p.close();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn profile_dns_falls_back_after_silent_resolver() {
    let exit = new_test_exit_peer("dns-fallback");
    let mut cfg = dual_stack_config(exit.client_config.clone());
    cfg.dns = vec![
        IpAddr::V6("fd00::1".parse().unwrap()),
        IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)),
    ];

    let silent = Arc::new(AtomicI64::new(0));
    let responsive = Arc::new(AtomicI64::new(0));
    let silent_c = Arc::clone(&silent);
    let responsive_c = Arc::clone(&responsive);

    start_test_dns(
        &exit.server_tunnel,
        cfg.dns[0],
        exit.stop_tx.subscribe(),
        move |_| {
            silent_c.fetch_add(1, Ordering::Relaxed);
            None
        },
    );
    start_test_dns(
        &exit.server_tunnel,
        cfg.dns[1],
        exit.stop_tx.subscribe(),
        move |query| {
            responsive_c.fetch_add(1, Ordering::Relaxed);
            default_dns_respond(query)
        },
    );

    let p = new_test_profile(cfg, &Options::default());
    let stream = p
        .dial_with_timeout("only-v4-in-tunnel.invalid:8081", Duration::from_secs(15))
        .await
        .expect("dial through second resolver");
    assert_eq!(
        stream.peer_addr().ip(),
        IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1))
    );
    assert!(silent.load(Ordering::Relaxed) > 0);
    assert!(responsive.load(Ordering::Relaxed) > 0);
    p.close();
}

#[tokio::test(flavor = "current_thread")]
async fn profile_dns_retries_share_deadline() {
    let budget = Duration::from_secs(7);
    let exit = new_test_exit_peer("dns-deadline");
    let mut cfg = dual_stack_config(exit.client_config.clone());
    cfg.dns = vec![
        IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)),
        IpAddr::V6("fd00::1".parse().unwrap()),
    ];

    let q0 = Arc::new(AtomicI64::new(0));
    let q1 = Arc::new(AtomicI64::new(0));
    let q0_c = Arc::clone(&q0);
    let q1_c = Arc::clone(&q1);

    start_test_dns(
        &exit.server_tunnel,
        cfg.dns[0],
        exit.stop_tx.subscribe(),
        move |_| {
            q0_c.fetch_add(1, Ordering::Relaxed);
            None
        },
    );
    start_test_dns(
        &exit.server_tunnel,
        cfg.dns[1],
        exit.stop_tx.subscribe(),
        move |_| {
            q1_c.fetch_add(1, Ordering::Relaxed);
            None
        },
    );

    let opts = Options {
        dial_timeout: budget,
        ..Options::default()
    };
    let p = new_test_profile(cfg, &opts);

    let start = Instant::now();
    let err = p
        .dial("only-in-tunnel.invalid:8081")
        .await
        .err()
        .expect("silent resolvers must time out");
    let elapsed = start.elapsed();

    assert_eq!(err.kind(), io::ErrorKind::TimedOut, "err = {err}");
    assert!(
        elapsed >= budget - Duration::from_secs(1) && elapsed <= budget + Duration::from_secs(2),
        "elapsed {elapsed:?}, expected ~{budget:?}"
    );
    assert!(q0.load(Ordering::Relaxed) > 0, "resolver 1 not attempted");
    assert!(q1.load(Ordering::Relaxed) > 0, "resolver 2 not attempted");
    p.close();
}

#[tokio::test(flavor = "current_thread")]
async fn profile_startup_with_keepalive() {
    const KEEPALIVE: u16 = 25;
    for (name, endpoint, want_set) in [
        ("numeric endpoint", "127.0.0.1", true),
        ("hostname endpoint", "localhost", false),
    ] {
        let exit = new_test_exit_peer("keepalive");
        let mut cfg = exit.client_config.clone();
        cfg.endpoint_host = endpoint.into();
        cfg.keepalive = KEEPALIVE;

        let p = new_test_profile(cfg, &Options::default());
        assert_eq!(p.endpoint_set(), want_set, "{name}: startup endpoint_set");
        let want_initial_ka = if want_set { KEEPALIVE } else { 0 };
        assert_eq!(
            p.tunnel.persistent_keepalive(),
            want_initial_ka,
            "{name}: initial keepalive"
        );

        p.check("http://10.2.0.1:8081/health", Duration::from_secs(10))
            .await
            .unwrap_or_else(|e| panic!("{name}: health check failed: {e}"));
        assert!(p.endpoint_set(), "{name}: endpoint not installed");
        assert_eq!(
            p.tunnel.persistent_keepalive(),
            KEEPALIVE,
            "{name}: keepalive after endpoint resolution"
        );
        p.close();
    }
}

// --- Reliability tests ---

#[tokio::test(flavor = "current_thread")]
async fn capacity_readiness_and_status() {
    let exit = new_test_exit_peer("cap");
    let p = new_test_profile(exit.client_config.clone(), &Options::default());
    p.set_health(Ok(()));

    let gateway = Gateway::new(vec![Arc::clone(&p)], 1);
    let (proxy_addr, admin_addr, stop_tx) = start_proxy_and_admin(Arc::clone(&gateway)).await;

    assert!(gateway.begin(), "occupy slot");
    assert!(gateway.full_since_is_some(), "full_since must be recorded");

    let (st_ready, _, body_ready, _) = http_get_via_proxy(admin_addr, "/readyz", &[]).await;
    assert_eq!(st_ready, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        String::from_utf8(body_ready)
            .unwrap()
            .contains("capacity exhausted")
    );

    let (st_rej, _, _, _) = http_get_via_proxy(proxy_addr, "http://example.invalid/", &[]).await;
    assert_eq!(st_rej, StatusCode::SERVICE_UNAVAILABLE);

    let (st_status, _, body_status, _) = http_get_via_proxy(admin_addr, "/status", &[]).await;
    assert_eq!(st_status, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&body_status).unwrap();
    assert_eq!(v["gateway"]["active"], 1);
    assert_eq!(v["gateway"]["max_active"], 1);
    assert_eq!(v["gateway"]["rejected_capacity_total"], 1);

    // Active operations must block restart eligibility.
    let states = vec![ProfileStatus {
        id: "p".into(),
        checked: true,
        healthy: false,
        consecutive_failures: 3,
        last_check: None,
        active: 0,
        selections: 0,
        last_successful: None,
        last_error: String::new(),
    }];
    assert!(!eligible_for_restart(&states, 1));
    assert!(eligible_for_restart(&states, 0));

    gateway.end();
    gateway.force_close();
    let _ = stop_tx.send(true);
    p.close();
}

async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (a, b) = tokio::join!(TcpStream::connect(addr), listener.accept());
    (a.unwrap(), b.unwrap().0)
}

#[tokio::test(flavor = "current_thread")]
async fn abandoned_half_closed_relay_releases_slot() {
    let (client, client_peer) = tcp_pair().await;
    let (upstream, mut upstream_peer) = tcp_pair().await;

    let relay = tokio::spawn(relay_with_idle_timeout(
        client,
        upstream,
        Bytes::new(),
        Duration::from_millis(70),
        None,
        || {},
        |_| {},
    ));

    drop(client_peer);

    let mut b = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(1), upstream_peer.read(&mut b))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0, "client FIN must propagate");

    tokio::time::timeout(Duration::from_secs(1), relay)
        .await
        .expect("abandoned relay must release slot")
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn half_closed_relay_allows_streaming_response() {
    let (client, mut client_peer) = tcp_pair().await;
    let (upstream, mut upstream_peer) = tcp_pair().await;

    let relay = tokio::spawn(relay_with_idle_timeout(
        client,
        upstream,
        Bytes::new(),
        Duration::from_millis(120),
        None,
        || {},
        |_| {},
    ));

    client_peer.shutdown().await.unwrap();

    let mut b = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(1), upstream_peer.read(&mut b))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0, "client FIN must propagate");

    tokio::spawn(async move {
        for _ in 0..5 {
            let _ = upstream_peer.write_all(b"x").await;
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let _ = upstream_peer.shutdown().await;
    });

    let mut data = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), client_peer.read_to_end(&mut data))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(data, b"xxxxx");

    tokio::time::timeout(Duration::from_secs(1), relay)
        .await
        .expect("relay finishes after both half-closes")
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn blocked_half_closed_write_releases_slot() {
    let (client, mut client_peer) = tcp_pair().await;
    let (upstream, mut upstream_peer) = tcp_pair().await;

    let relay = tokio::spawn(relay_with_idle_timeout(
        client,
        upstream,
        Bytes::new(),
        Duration::from_millis(80),
        None,
        || {},
        |_| {},
    ));

    client_peer.shutdown().await.unwrap();

    let mut b = [0u8; 1];
    assert_eq!(upstream_peer.read(&mut b).await.unwrap(), 0);

    // Client stops reading while upstream floods data to block writes to client.
    let pump = tokio::spawn(async move {
        let chunk = vec![b'x'; 64 << 10];
        for _ in 0..256 {
            if upstream_peer.write_all(&chunk).await.is_err() {
                break;
            }
        }
    });

    tokio::time::timeout(Duration::from_secs(2), relay)
        .await
        .expect("blocked write must time out after half-close")
        .unwrap();
    drop(client_peer);
    let _ = tokio::time::timeout(Duration::from_secs(1), pump).await;
}

struct CountingWriter<W> {
    inner: W,
    writes: Arc<AtomicUsize>,
}

impl<W: AsyncWrite + Unpin> AsyncWrite for CountingWriter<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(res, Poll::Ready(Ok(n)) if n > 0) {
            self.writes.fetch_add(1, Ordering::Relaxed);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test(flavor = "current_thread")]
async fn slow_active_write_survives_half_close_deadline() {
    let (left, mut right) = tokio::io::duplex(256);
    let writes = Arc::new(AtomicUsize::new(0));
    let mut writer = CountingWriter {
        inner: left,
        writes: Arc::clone(&writes),
    };

    let (arm_tx, mut arm_rx) = watch::channel(false);
    let (_stop_tx, mut stop_rx) = watch::channel(false);
    let activity = Arc::new(|| {});

    let payload = vec![b'x'; 16 << 10];

    let write_task = tokio::spawn(async move {
        write_bounded_with_idle(
            &mut writer,
            &payload,
            Duration::from_millis(160),
            &mut arm_rx,
            &mut stop_rx,
            &mut None,
            &activity,
        )
        .await
        .is_ok()
    });

    // Read first 128 bytes, then arm mid-write (simulating opposite-direction half-close).
    let mut chunk = [0u8; 128];
    right.read_exact(&mut chunk).await.unwrap();
    let _ = arm_tx.send(true);

    for _ in 1..(16 << 10) / 128 {
        right.read_exact(&mut chunk).await.unwrap();
        tokio::time::sleep(Duration::from_millis(8)).await;
    }

    let ok = tokio::time::timeout(Duration::from_secs(2), write_task)
        .await
        .expect("paced stream must finish")
        .unwrap();
    assert!(ok, "slow active write should not time out");
    assert!(writes.load(Ordering::Relaxed) > 1, "writes must be chunked");
}

#[tokio::test(flavor = "current_thread")]
async fn health_locks_across_recovery() {
    let e1 = new_test_exit_peer("first");
    let e2 = new_test_exit_peer("second");
    let p1 = new_test_profile(e1.client_config.clone(), &Options::default());
    let p2 = new_test_profile(e2.client_config.clone(), &Options::default());
    for p in [&p1, &p2] {
        p.set_health(Err("initial failure".into()));
        p.set_health(Err("consecutive failure".into()));
    }

    let gateway = Gateway::new(vec![Arc::clone(&p1), Arc::clone(&p2)], 1);

    // Hold second profile's health write lock while running begin_recovery on a background thread.
    let p2_lock = p2.health.write().unwrap();

    let gw_bg = Arc::clone(&gateway);
    let decision = std::thread::spawn(move || gw_bg.begin_recovery());

    // Wait briefly for begin_recovery to lock p1's read lock and block on p2.
    std::thread::sleep(Duration::from_millis(20));

    let p1_bg = Arc::clone(&p1);
    let recovered = Arc::new(AtomicBool::new(false));
    let recovered_c = Arc::clone(&recovered);
    let recover_thread = std::thread::spawn(move || {
        p1_bg.set_health(Ok(()));
        recovered_c.store(true, Ordering::SeqCst);
    });

    std::thread::sleep(Duration::from_millis(20));
    assert!(
        !recovered.load(Ordering::SeqCst),
        "p1 health must not mutate while begin_recovery examines profiles"
    );

    drop(p2_lock);
    assert!(
        decision.join().unwrap(),
        "stable failed profiles authorize recovery"
    );
    recover_thread.join().unwrap();
    assert!(recovered.load(Ordering::SeqCst));

    p1.close();
    p2.close();
}

#[tokio::test(flavor = "current_thread")]
async fn force_close_terminates_stalled_http_request() {
    let exit = new_test_exit("a").await;
    let p = Arc::clone(exit.profile.as_ref().unwrap());
    let gateway = Gateway::new(vec![p], 1);
    let (proxy_addr, _, stop_tx) = start_proxy_and_admin(Arc::clone(&gateway)).await;

    let req_task = tokio::spawn(async move {
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(
            b"GET http://only-in-tunnel.invalid:8081/hold HTTP/1.1\r\n\
              Host: only-in-tunnel.invalid:8081\r\n\r\n",
        )
        .await
        .unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf).await;
    });

    tokio::time::timeout(Duration::from_secs(5), exit.hold_start.notified())
        .await
        .expect("held request reached tunneled server");

    gateway.begin_drain();
    gateway.force_close();

    tokio::time::timeout(Duration::from_secs(3), gateway.wait_active_zero())
        .await
        .expect("force_close must release held HTTP operation slot");
    let _ = tokio::time::timeout(Duration::from_secs(3), req_task).await;
    let _ = stop_tx.send(true);
}

#[tokio::test(flavor = "current_thread")]
async fn jumbo_mtu_tunnel_transfers_large_payload() {
    let (server_priv, server_pub) = gen_keypair();
    let (client_priv, client_pub) = gen_keypair();
    let index_table = IndexTable::from_os_rng();
    let pool = PacketBufPool::<2048>::new(8);

    let server_cfg = ProfileConfig {
        id: "jumbo-srv".into(),
        private_key: server_priv,
        public_key: client_pub,
        preshared_key: None,
        addresses: vec![IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1))],
        dns: vec![IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1))],
        allowed_ips: vec![IpPrefix {
            addr: IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2)),
            prefix_len: 32,
        }],
        endpoint_host: "unresolved.invalid".into(),
        endpoint_port: 1,
        keepalive: 0,
        mtu: 3000,
        ipv6: false,
    };
    let server = Tunnel::start(&server_cfg, index_table.clone(), pool.clone()).unwrap();
    let port = server.local_udp_port();

    let client_cfg = ProfileConfig {
        id: "jumbo-cli".into(),
        private_key: client_priv,
        public_key: server_pub,
        preshared_key: None,
        addresses: vec![IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2))],
        dns: vec![IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1))],
        allowed_ips: vec![IpPrefix {
            addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            prefix_len: 0,
        }],
        endpoint_host: "127.0.0.1".into(),
        endpoint_port: port,
        keepalive: 0,
        mtu: 3000,
        ipv6: false,
    };
    let client = Tunnel::start(&client_cfg, index_table, pool).unwrap();

    let listener = server
        .listen_tcp(SocketAddr::from((Ipv4Addr::new(10, 2, 0, 1), 8081)))
        .unwrap();
    let srv_task = tokio::spawn(async move {
        let mut conn = listener.accept().await.unwrap();
        let mut data = Vec::new();
        conn.read_to_end(&mut data).await.unwrap();
        conn.write_all(&data).await.unwrap();
        conn.shutdown().await.unwrap();
    });

    let payload = vec![0x5Au8; 12 * 1024];
    let mut stream = client
        .dial_tcp("10.2.0.1:8081", Duration::from_secs(5))
        .await
        .unwrap();
    stream.write_all(&payload).await.unwrap();
    stream.shutdown().await.unwrap();

    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, payload);

    srv_task.await.unwrap();
    client.close();
    server.close();
}

#[tokio::test(flavor = "current_thread")]
async fn health_check_rejects_non_204_and_updates_recovery_eligibility() {
    let exit = new_test_exit("hc").await;
    let p = exit.profile.as_ref().unwrap();

    // `/` returns 200, not 204 -> must fail health check.
    let err = p
        .check("http://10.2.0.1:8081/", Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(err.contains("expected 204"), "unexpected error: {err}");

    // Staggered unchecked profile or single-failure profile must block restart.
    let mut states = vec![
        ProfileStatus {
            id: "a".into(),
            checked: true,
            healthy: false,
            consecutive_failures: 2,
            last_check: None,
            active: 0,
            selections: 0,
            last_successful: None,
            last_error: String::new(),
        },
        ProfileStatus {
            id: "b".into(),
            checked: false,
            healthy: false,
            consecutive_failures: 0,
            last_check: None,
            active: 0,
            selections: 0,
            last_successful: None,
            last_error: String::new(),
        },
    ];
    assert!(!eligible_for_restart(&states, 0));
    states[1].checked = true;
    states[1].consecutive_failures = 1;
    assert!(!eligible_for_restart(&states, 0));
    states[1].consecutive_failures = 2;
    assert!(eligible_for_restart(&states, 0));
    assert!(!eligible_for_restart(&states, 1));
    states[0].healthy = true;
    assert!(!eligible_for_restart(&states, 0));
}
