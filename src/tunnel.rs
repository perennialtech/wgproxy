use std::collections::VecDeque;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use gotatun::noise::errors::WireGuardError;
use gotatun::noise::index_table::IndexTable;
use gotatun::noise::rate_limiter::RateLimiter;
use gotatun::noise::{Tunn, TunnResult};
use gotatun::packet::{Packet, PacketBufPool, WgKind};
use gotatun::tun::MtuWatcher;
use gotatun::x25519::{PublicKey, StaticSecret};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, Ipv4Address, Ipv6Address,
};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::Notify;

use crate::config::{IpPrefix, ProfileConfig, parse_authority};
use crate::log;

/// Per-stream userspace TCP ring buffer sizes.
/// 32 KiB RX + 32 KiB TX = 64 KiB total per active TCP stream, allocated on dial
/// and immediately freed when the socket closes.
pub const TCP_RX_BUF: usize = 32 * 1024;
pub const TCP_TX_BUF: usize = 32 * 1024;

const UDP_DNS_RX_BUF: usize = 2048;
const UDP_DNS_TX_BUF: usize = 1024;
const TCP_DNS_RX_BUF: usize = 4096;
const TCP_DNS_TX_BUF: usize = 1024;

const MAX_DEVICE_QUEUE: usize = 64;
const REAP_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);

struct VirtualIpDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl VirtualIpDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
        }
    }

    fn push_rx(&mut self, packet: Vec<u8>) {
        if self.rx_queue.len() < MAX_DEVICE_QUEUE {
            self.rx_queue.push_back(packet);
        }
    }
}

struct VirtualRxToken(Vec<u8>);

impl RxToken for VirtualRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&mut self.0)
    }
}

struct VirtualTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl TxToken for VirtualTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        if self.0.len() < MAX_DEVICE_QUEUE {
            self.0.push_back(buf);
        }
        result
    }
}

impl Device for VirtualIpDevice {
    type RxToken<'a>
        = VirtualRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = VirtualTxToken<'a>
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VirtualRxToken(pkt), VirtualTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        if self.tx_queue.len() >= MAX_DEVICE_QUEUE {
            return None;
        }
        Some(VirtualTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct StackInner {
    device: VirtualIpDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    reaping: Vec<(SocketHandle, Instant)>,
    next_ephemeral_port: u16,
    endpoint: Option<SocketAddr>,
    endpoint_changed: Option<(SocketAddr, u16)>,
    persistent_keepalive: u16,
    closed: bool,
    waiters: Vec<Waker>,
}

impl StackInner {
    fn alloc_ephemeral_port(&mut self) -> u16 {
        for _ in 0..16384 {
            let port = self.next_ephemeral_port;
            self.next_ephemeral_port = if port == 65535 { 49152 } else { port + 1 };
            let in_use = self.sockets.iter().any(|(_, s)| match s {
                smoltcp::socket::Socket::Tcp(t) => {
                    t.local_endpoint().is_some_and(|e| e.port == port)
                        || t.listen_endpoint().port == port
                }
                smoltcp::socket::Socket::Udp(u) => u.endpoint().port == port,
            });
            if !in_use {
                return port;
            }
        }
        self.next_ephemeral_port
    }

    fn wake_all(&mut self) {
        for w in self.waiters.drain(..) {
            w.wake();
        }
    }

    fn reap_sockets(&mut self) {
        let now = Instant::now();
        let mut idx = 0;
        while idx < self.reaping.len() {
            let (handle, dropped_at) = self.reaping[idx];
            let should_remove = {
                let sock = self.sockets.get_mut::<tcp::Socket>(handle);
                if matches!(sock.state(), tcp::State::Closed | tcp::State::TimeWait) {
                    true
                } else if now.duration_since(dropped_at) >= REAP_TIMEOUT {
                    sock.abort();
                    true
                } else {
                    false
                }
            };
            if should_remove {
                self.sockets.remove(handle);
                self.reaping.swap_remove(idx);
            } else {
                idx += 1;
            }
        }
    }
}

pub struct Tunnel {
    id: String,
    ipv4_addr: Ipv4Addr,
    ipv6_addr: Option<Ipv6Addr>,
    dns_servers: Vec<IpAddr>,
    ipv6: bool,
    local_udp_port: u16,
    started_at: Instant,
    inner: Mutex<StackInner>,
    notify: Notify,
    shutdown: AtomicBool,
    reactor_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Tunnel {
    pub fn start(
        config: &ProfileConfig,
        index_table: IndexTable,
        packet_pool: PacketBufPool<2048>,
    ) -> io::Result<Arc<Self>> {
        let (udp_socket, udp_is_v6) = bind_udp_socket()?;
        let local_udp_port = udp_socket.local_addr()?.port();

        let static_private = StaticSecret::from(config.private_key);
        let static_public = PublicKey::from(&static_private);
        let peer_public = PublicKey::from(config.public_key);

        let initial_endpoint = config
            .endpoint_host
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, config.endpoint_port));

        let initial_keepalive = if initial_endpoint.is_some() {
            config.keepalive
        } else {
            0
        };

        let rate_limiter = Arc::new(RateLimiter::new(&static_public, 100));
        let tunn = Box::new(Tunn::new(
            static_private,
            peer_public,
            config.preshared_key,
            (initial_keepalive > 0).then_some(initial_keepalive),
            index_table,
            rate_limiter,
        ));

        let mut device = VirtualIpDevice::new(config.mtu as usize);
        let started_at = Instant::now();
        let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
        iface_cfg.random_seed = rand::random();
        let mut iface = Interface::new(iface_cfg, &mut device, SmolInstant::from_micros(0));

        let mut ipv4_addr = None;
        let mut ipv6_addr = None;
        iface.update_ip_addrs(|addrs| {
            for &ip in &config.addresses {
                match ip {
                    IpAddr::V4(v4) => {
                        if ipv4_addr.is_none() {
                            ipv4_addr = Some(v4);
                        }
                        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(v4), 32));
                    }
                    IpAddr::V6(v6) if config.ipv6 => {
                        if ipv6_addr.is_none() {
                            ipv6_addr = Some(v6);
                        }
                        let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(v6), 128));
                    }
                    IpAddr::V6(_) => {}
                }
            }
        });

        let ipv4_addr = ipv4_addr.ok_or_else(|| {
            io::Error::new(ErrorKind::InvalidInput, "missing IPv4 interface address")
        })?;

        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::UNSPECIFIED);
        if config.ipv6 {
            let _ = iface
                .routes_mut()
                .add_default_ipv6_route(Ipv6Address::UNSPECIFIED);
        }

        let inner = StackInner {
            device,
            iface,
            sockets: SocketSet::new(Vec::new()),
            reaping: Vec::new(),
            next_ephemeral_port: 49152 + (rand::random::<u16>() % 16384),
            endpoint: initial_endpoint,
            endpoint_changed: None,
            persistent_keepalive: initial_keepalive,
            closed: false,
            waiters: Vec::new(),
        };

        let tunnel = Arc::new(Self {
            id: config.id.clone(),
            ipv4_addr,
            ipv6_addr,
            dns_servers: config.dns.clone(),
            ipv6: config.ipv6,
            local_udp_port,
            started_at,
            inner: Mutex::new(inner),
            notify: Notify::new(),
            shutdown: AtomicBool::new(false),
            reactor_handle: Mutex::new(None),
        });

        let allowed_ips = config.allowed_ips.clone();
        let mtu = config.mtu;
        let reactor_tunnel = Arc::clone(&tunnel);
        let handle = tokio::spawn(async move {
            reactor_loop(
                reactor_tunnel,
                udp_socket,
                udp_is_v6,
                tunn,
                allowed_ips,
                MtuWatcher::new(mtu),
                packet_pool,
            )
            .await;
        });

        *tunnel.reactor_handle.lock().unwrap() = Some(handle);
        Ok(tunnel)
    }

    pub fn local_udp_port(&self) -> u16 {
        self.local_udp_port
    }

    pub fn has_endpoint(&self) -> bool {
        self.inner.lock().unwrap().endpoint.is_some()
    }

    pub fn persistent_keepalive(&self) -> u16 {
        self.inner.lock().unwrap().persistent_keepalive
    }

    pub fn set_endpoint(&self, endpoint: SocketAddr, keepalive: u16) {
        {
            let mut inner = self.inner.lock().unwrap();
            inner.endpoint = Some(endpoint);
            inner.persistent_keepalive = keepalive;
            inner.endpoint_changed = Some((endpoint, keepalive));
        }
        self.notify.notify_one();
    }

    pub fn close(&self) {
        self.shutdown.store(true, Ordering::Release);
        {
            let mut inner = self.inner.lock().unwrap();
            inner.closed = true;
            for (_, sock) in inner.sockets.iter_mut() {
                if let smoltcp::socket::Socket::Tcp(t) = sock {
                    t.abort();
                }
            }
            inner.wake_all();
        }
        self.notify.notify_one();
        if let Some(handle) = self.reactor_handle.lock().unwrap().take() {
            handle.abort();
        }
    }

    fn smol_now(&self) -> SmolInstant {
        let micros = self.started_at.elapsed().as_micros().min(i64::MAX as u128) as i64;
        SmolInstant::from_micros(micros)
    }

    /// Dials a destination `host:port` strictly inside this isolated tunnel.
    /// Hostnames are resolved using only `config.dns` over this tunnel.
    pub async fn dial_tcp(
        self: &Arc<Self>,
        address: &str,
        timeout: Duration,
    ) -> io::Result<TunnelStream> {
        let deadline = tokio::time::Instant::now() + timeout;
        let (host, port) =
            parse_authority(address).map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?;

        let targets = if let Ok(ip) = host.parse::<IpAddr>() {
            if ip.is_ipv6() && !self.ipv6 {
                return Err(io::Error::new(
                    ErrorKind::AddrNotAvailable,
                    "IPv6 is disabled for this profile",
                ));
            }
            vec![ip]
        } else {
            self.resolve_host(&host, deadline).await?
        };

        let mut last_err = io::Error::new(ErrorKind::NotFound, "no suitable address found");
        for ip in targets {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(io::Error::new(ErrorKind::TimedOut, "i/o timeout"));
            }
            match self
                .connect_ip(SocketAddr::new(ip, port), deadline, TCP_RX_BUF, TCP_TX_BUF)
                .await
            {
                Ok(stream) => return Ok(stream),
                Err(err) => {
                    let is_timeout = err.kind() == ErrorKind::TimedOut;
                    last_err = err;
                    if is_timeout && tokio::time::Instant::now() >= deadline {
                        return Err(last_err);
                    }
                }
            }
        }
        Err(last_err)
    }

    async fn connect_ip(
        self: &Arc<Self>,
        remote: SocketAddr,
        deadline: tokio::time::Instant,
        rx_cap: usize,
        tx_cap: usize,
    ) -> io::Result<TunnelStream> {
        let local_ip = match remote.ip() {
            IpAddr::V4(_) => IpAddress::Ipv4(self.ipv4_addr),
            IpAddr::V6(_) => match self.ipv6_addr {
                Some(v6) if self.ipv6 => IpAddress::Ipv6(v6),
                _ => {
                    return Err(io::Error::new(
                        ErrorKind::AddrNotAvailable,
                        "IPv6 is disabled for this profile",
                    ));
                }
            },
        };

        let remote_ep = IpEndpoint::new(remote.ip().into(), remote.port());
        let handle = {
            let mut inner = self.inner.lock().unwrap();
            if inner.closed {
                return Err(io::Error::new(
                    ErrorKind::ConnectionAborted,
                    "tunnel closed",
                ));
            }
            let local_port = inner.alloc_ephemeral_port();
            let mut sock = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; rx_cap]),
                tcp::SocketBuffer::new(vec![0u8; tx_cap]),
            );
            sock.set_nagle_enabled(false);
            sock.set_timeout(Some(smoltcp::time::Duration::from_secs(30)));
            let cx = inner.iface.context();
            sock.connect(cx, remote_ep, IpEndpoint::new(local_ip, local_port))
                .map_err(|e| io::Error::other(format!("tcp connect: {e:?}")))?;
            inner.sockets.add(sock)
        };

        self.notify.notify_one();

        // Guard ensures socket is immediately aborted and removed if cancelled or timed out.
        struct DialGuard<'a> {
            tunnel: &'a Arc<Tunnel>,
            handle: Option<SocketHandle>,
        }
        impl Drop for DialGuard<'_> {
            fn drop(&mut self) {
                if let Some(h) = self.handle.take() {
                    let mut inner = self.tunnel.inner.lock().unwrap();
                    let sock = inner.sockets.get_mut::<tcp::Socket>(h);
                    sock.abort();
                    inner.sockets.remove(h);
                    self.tunnel.notify.notify_one();
                }
            }
        }

        let mut guard = DialGuard {
            tunnel: self,
            handle: Some(handle),
        };

        let connect_fut = std::future::poll_fn(|cx| {
            let mut inner = self.inner.lock().unwrap();
            if inner.closed {
                return Poll::Ready(Err(io::Error::new(
                    ErrorKind::ConnectionAborted,
                    "tunnel closed",
                )));
            }
            let sock = inner.sockets.get_mut::<tcp::Socket>(handle);
            match sock.state() {
                tcp::State::Established | tcp::State::CloseWait => Poll::Ready(Ok(())),
                tcp::State::Closed => Poll::Ready(Err(io::Error::new(
                    ErrorKind::ConnectionRefused,
                    "connection refused",
                ))),
                _ => {
                    sock.register_send_waker(cx.waker());
                    sock.register_recv_waker(cx.waker());
                    Poll::Pending
                }
            }
        });

        match tokio::time::timeout_at(deadline, connect_fut).await {
            Ok(Ok(())) => {
                let h = guard.handle.take().unwrap();
                Ok(TunnelStream {
                    tunnel: Arc::clone(self),
                    handle: Some(h),
                    remote,
                })
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(io::Error::new(ErrorKind::TimedOut, "i/o timeout")),
        }
    }

    /// Binds a UDP socket inside this userspace tunnel (used for in-tunnel DNS and tests).
    pub fn bind_udp(
        self: &Arc<Self>,
        bind_addr: Option<SocketAddr>,
        rx_bytes: usize,
        tx_bytes: usize,
    ) -> io::Result<TunnelUdpSocket> {
        let handle = {
            let mut inner = self.inner.lock().unwrap();
            if inner.closed {
                return Err(io::Error::new(
                    ErrorKind::ConnectionAborted,
                    "tunnel closed",
                ));
            }
            let endpoint = match bind_addr {
                Some(sa) => IpListenEndpoint {
                    addr: Some(sa.ip().into()),
                    port: if sa.port() == 0 {
                        inner.alloc_ephemeral_port()
                    } else {
                        sa.port()
                    },
                },
                None => IpListenEndpoint {
                    addr: None,
                    port: inner.alloc_ephemeral_port(),
                },
            };
            let mut sock = udp::Socket::new(
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; rx_bytes]),
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; tx_bytes]),
            );
            sock.bind(endpoint)
                .map_err(|e| io::Error::other(format!("udp bind: {e:?}")))?;
            inner.sockets.add(sock)
        };
        self.notify.notify_one();
        Ok(TunnelUdpSocket {
            tunnel: Arc::clone(self),
            handle: Some(handle),
        })
    }

    /// Listens for incoming TCP connections inside this userspace tunnel (used by tests).
    pub fn listen_tcp(self: &Arc<Self>, addr: SocketAddr) -> io::Result<TunnelTcpListener> {
        Ok(TunnelTcpListener {
            tunnel: Arc::clone(self),
            addr,
        })
    }

    async fn resolve_host(
        self: &Arc<Self>,
        host: &str,
        deadline: tokio::time::Instant,
    ) -> io::Result<Vec<IpAddr>> {
        if !is_domain_name(host) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "invalid domain name",
            ));
        }

        if !self.ipv6 {
            let ips = self.resolve_qtype(host, DNS_TYPE_A, deadline).await?;
            if ips.is_empty() {
                return Err(io::Error::new(ErrorKind::NotFound, "no such host"));
            }
            return Ok(ips);
        }

        // Dual-stack: issue A and AAAA queries concurrently sharing the exact same deadline.
        let (res_a, res_aaaa) = tokio::join!(
            self.resolve_qtype(host, DNS_TYPE_A, deadline),
            self.resolve_qtype(host, DNS_TYPE_AAAA, deadline),
        );

        let mut addrs = Vec::new();
        let mut last_err = None;
        match res_a {
            Ok(v) => addrs.extend(v),
            Err(e) => last_err = Some(e),
        }
        match res_aaaa {
            Ok(v) => addrs.extend(v),
            Err(e) => {
                if last_err.is_none() || e.kind() == ErrorKind::TimedOut {
                    last_err = Some(e);
                }
            }
        }
        if !addrs.is_empty() {
            return Ok(addrs);
        }
        Err(last_err.unwrap_or_else(|| io::Error::new(ErrorKind::NotFound, "no such host")))
    }

    async fn resolve_qtype(
        self: &Arc<Self>,
        name: &str,
        qtype: u16,
        deadline: tokio::time::Instant,
    ) -> io::Result<Vec<IpAddr>> {
        let mut last_err = io::Error::new(ErrorKind::NotFound, "no DNS servers configured");
        for _round in 0..2 {
            for &server in &self.dns_servers {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    return Err(io::Error::new(ErrorKind::TimedOut, "i/o timeout"));
                }
                let attempt_deadline = deadline.min(now + DNS_ATTEMPT_TIMEOUT);
                match self
                    .dns_exchange(server, name, qtype, attempt_deadline)
                    .await
                {
                    Ok(DnsOutcome::Records(ips)) => {
                        // NOERROR with 0 matching records (NODATA) is a terminal answer;
                        // do not retry other servers or rounds.
                        return Ok(ips);
                    }
                    Ok(DnsOutcome::NxDomain) => {
                        return Err(io::Error::new(ErrorKind::NotFound, "no such host"));
                    }
                    Err(e) => {
                        let timed_out_total = e.kind() == ErrorKind::TimedOut
                            && tokio::time::Instant::now() >= deadline;
                        last_err = e;
                        if timed_out_total {
                            return Err(last_err);
                        }
                    }
                }
            }
        }
        Err(last_err)
    }

    async fn dns_exchange(
        self: &Arc<Self>,
        server: IpAddr,
        name: &str,
        qtype: u16,
        deadline: tokio::time::Instant,
    ) -> io::Result<DnsOutcome> {
        let id: u16 = rand::random();
        let query = encode_dns_query(id, name, qtype)?;
        let target = SocketAddr::new(server, 53);

        // First try UDP.
        let udp = self.bind_udp(None, UDP_DNS_RX_BUF, UDP_DNS_TX_BUF)?;
        udp.send_to(&query, target).await?;

        let mut resp_buf = [0u8; 1280];
        loop {
            let (n, src) =
                match tokio::time::timeout_at(deadline, udp.recv_from(&mut resp_buf)).await {
                    Ok(Ok(pair)) => pair,
                    Ok(Err(e)) => return Err(e),
                    Err(_) => return Err(io::Error::new(ErrorKind::TimedOut, "i/o timeout")),
                };
            if src != target {
                continue;
            }
            match parse_dns_response(&resp_buf[..n], id, name, qtype) {
                Ok(DnsParseResult::Truncated) => break,
                Ok(DnsParseResult::Outcome(outcome)) => return Ok(outcome),
                Err(DnsParseError::Mismatch) => continue,
                Err(DnsParseError::ServerError(e)) => return Err(e),
            }
        }
        drop(udp);

        // Truncated UDP response: fall back to TCP within the same deadline.
        let mut stream = self
            .connect_ip(target, deadline, TCP_DNS_RX_BUF, TCP_DNS_TX_BUF)
            .await?;
        let mut tcp_req = Vec::with_capacity(query.len() + 2);
        tcp_req.extend_from_slice(&(query.len() as u16).to_be_bytes());
        tcp_req.extend_from_slice(&query);

        let tcp_exchange = async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            stream.write_all(&tcp_req).await?;
            let mut len_buf = [0u8; 2];
            stream.read_exact(&mut len_buf).await?;
            let msg_len = u16::from_be_bytes(len_buf) as usize;
            let mut msg = vec![0u8; msg_len];
            stream.read_exact(&mut msg).await?;
            match parse_dns_response(&msg, id, name, qtype) {
                Ok(DnsParseResult::Outcome(outcome)) => Ok(outcome),
                Ok(DnsParseResult::Truncated) => {
                    Err(io::Error::other("truncated TCP DNS response"))
                }
                Err(DnsParseError::Mismatch) => Err(io::Error::other("invalid DNS response")),
                Err(DnsParseError::ServerError(e)) => Err(e),
            }
        };

        tokio::time::timeout_at(deadline, tcp_exchange)
            .await
            .map_err(|_| io::Error::new(ErrorKind::TimedOut, "i/o timeout"))?
    }
}

pub struct TunnelStream {
    tunnel: Arc<Tunnel>,
    handle: Option<SocketHandle>,
    remote: SocketAddr,
}

impl TunnelStream {
    pub fn peer_addr(&self) -> SocketAddr {
        self.remote
    }

    pub fn abort(&mut self) {
        if let Some(h) = self.handle.take() {
            let mut inner = self.tunnel.inner.lock().unwrap();
            let sock = inner.sockets.get_mut::<tcp::Socket>(h);
            sock.abort();
            inner.sockets.remove(h);
            self.tunnel.notify.notify_one();
        }
    }
}

impl Drop for TunnelStream {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            let mut inner = self.tunnel.inner.lock().unwrap();
            let sock = inner.sockets.get_mut::<tcp::Socket>(h);
            if matches!(sock.state(), tcp::State::Closed | tcp::State::TimeWait) {
                inner.sockets.remove(h);
            } else {
                sock.close();
                inner.reaping.push((h, Instant::now()));
            }
            self.tunnel.notify.notify_one();
        }
    }
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(handle) = self.handle else {
            return Poll::Ready(Ok(()));
        };
        let mut inner = self.tunnel.inner.lock().unwrap();
        if inner.closed {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::ConnectionReset,
                "tunnel closed",
            )));
        }
        let sock = inner.sockets.get_mut::<tcp::Socket>(handle);
        if sock.can_recv() {
            let n = sock
                .recv_slice(buf.initialize_unfilled())
                .map_err(|e| io::Error::other(format!("tcp recv: {e:?}")))?;
            buf.advance(n);
            drop(inner);
            self.tunnel.notify.notify_one();
            return Poll::Ready(Ok(()));
        }
        if !sock.may_recv() {
            return Poll::Ready(Ok(()));
        }
        sock.register_recv_waker(cx.waker());
        Poll::Pending
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(handle) = self.handle else {
            return Poll::Ready(Err(io::Error::new(ErrorKind::BrokenPipe, "stream closed")));
        };
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut inner = self.tunnel.inner.lock().unwrap();
        if inner.closed {
            return Poll::Ready(Err(io::Error::new(ErrorKind::BrokenPipe, "tunnel closed")));
        }
        let sock = inner.sockets.get_mut::<tcp::Socket>(handle);
        if sock.can_send() {
            let n = sock
                .send_slice(buf)
                .map_err(|e| io::Error::other(format!("tcp send: {e:?}")))?;
            drop(inner);
            self.tunnel.notify.notify_one();
            return Poll::Ready(Ok(n));
        }
        if !sock.may_send() {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::BrokenPipe,
                "connection closed",
            )));
        }
        sock.register_send_waker(cx.waker());
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tunnel.notify.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(handle) = self.handle {
            let mut inner = self.tunnel.inner.lock().unwrap();
            let sock = inner.sockets.get_mut::<tcp::Socket>(handle);
            sock.close();
            drop(inner);
            self.tunnel.notify.notify_one();
        }
        Poll::Ready(Ok(()))
    }
}

pub struct TunnelUdpSocket {
    tunnel: Arc<Tunnel>,
    handle: Option<SocketHandle>,
}

impl TunnelUdpSocket {
    pub async fn send_to(&self, data: &[u8], target: SocketAddr) -> io::Result<()> {
        let handle = self
            .handle
            .ok_or_else(|| io::Error::new(ErrorKind::NotConnected, "udp socket closed"))?;
        let ep = IpEndpoint::new(target.ip().into(), target.port());
        std::future::poll_fn(|cx| {
            let mut inner = self.tunnel.inner.lock().unwrap();
            if inner.closed {
                return Poll::Ready(Err(io::Error::new(
                    ErrorKind::ConnectionAborted,
                    "tunnel closed",
                )));
            }
            let sock = inner.sockets.get_mut::<udp::Socket>(handle);
            if sock.can_send() {
                let res = sock
                    .send_slice(data, ep)
                    .map_err(|e| io::Error::other(format!("udp send: {e:?}")));
                drop(inner);
                self.tunnel.notify.notify_one();
                return Poll::Ready(res);
            }
            sock.register_send_waker(cx.waker());
            Poll::Pending
        })
        .await
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let handle = self
            .handle
            .ok_or_else(|| io::Error::new(ErrorKind::NotConnected, "udp socket closed"))?;
        std::future::poll_fn(|cx| {
            let mut inner = self.tunnel.inner.lock().unwrap();
            if inner.closed {
                return Poll::Ready(Err(io::Error::new(
                    ErrorKind::ConnectionAborted,
                    "tunnel closed",
                )));
            }
            let sock = inner.sockets.get_mut::<udp::Socket>(handle);
            if sock.can_recv() {
                let (n, meta) = sock
                    .recv_slice(buf)
                    .map_err(|e| io::Error::other(format!("udp recv: {e:?}")))?;
                let addr = SocketAddr::new(meta.endpoint.addr.into(), meta.endpoint.port);
                return Poll::Ready(Ok((n, addr)));
            }
            sock.register_recv_waker(cx.waker());
            Poll::Pending
        })
        .await
    }
}

impl Drop for TunnelUdpSocket {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            let mut inner = self.tunnel.inner.lock().unwrap();
            inner.sockets.remove(h);
            self.tunnel.notify.notify_one();
        }
    }
}

pub struct TunnelTcpListener {
    tunnel: Arc<Tunnel>,
    addr: SocketAddr,
}

impl TunnelTcpListener {
    pub async fn accept(&self) -> io::Result<TunnelStream> {
        let listen_ep = IpListenEndpoint {
            addr: Some(self.addr.ip().into()),
            port: self.addr.port(),
        };
        let handle = {
            let mut inner = self.tunnel.inner.lock().unwrap();
            if inner.closed {
                return Err(io::Error::new(
                    ErrorKind::ConnectionAborted,
                    "tunnel closed",
                ));
            }
            let mut sock = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; TCP_RX_BUF]),
                tcp::SocketBuffer::new(vec![0u8; TCP_TX_BUF]),
            );
            sock.set_nagle_enabled(false);
            sock.listen(listen_ep)
                .map_err(|e| io::Error::other(format!("tcp listen: {e:?}")))?;
            inner.sockets.add(sock)
        };
        self.tunnel.notify.notify_one();

        struct ListenGuard<'a> {
            tunnel: &'a Arc<Tunnel>,
            handle: Option<SocketHandle>,
        }
        impl Drop for ListenGuard<'_> {
            fn drop(&mut self) {
                if let Some(h) = self.handle.take() {
                    let mut inner = self.tunnel.inner.lock().unwrap();
                    inner.sockets.remove(h);
                    self.tunnel.notify.notify_one();
                }
            }
        }

        let mut guard = ListenGuard {
            tunnel: &self.tunnel,
            handle: Some(handle),
        };

        let remote = std::future::poll_fn(|cx| {
            let mut inner = self.tunnel.inner.lock().unwrap();
            if inner.closed {
                return Poll::Ready(Err(io::Error::new(
                    ErrorKind::ConnectionAborted,
                    "tunnel closed",
                )));
            }
            let sock = inner.sockets.get_mut::<tcp::Socket>(handle);
            match sock.state() {
                tcp::State::Established | tcp::State::CloseWait => {
                    let ep = sock
                        .remote_endpoint()
                        .map(|e| SocketAddr::new(e.addr.into(), e.port))
                        .unwrap_or(self.addr);
                    Poll::Ready(Ok(ep))
                }
                tcp::State::Closed => Poll::Ready(Err(io::Error::new(
                    ErrorKind::ConnectionAborted,
                    "listener closed",
                ))),
                _ => {
                    sock.register_recv_waker(cx.waker());
                    sock.register_send_waker(cx.waker());
                    Poll::Pending
                }
            }
        })
        .await?;

        let h = guard.handle.take().unwrap();
        Ok(TunnelStream {
            tunnel: Arc::clone(&self.tunnel),
            handle: Some(h),
            remote,
        })
    }
}

fn bind_udp_socket() -> io::Result<(UdpSocket, bool)> {
    // Prefer a dual-stack IPv6 socket (IPV6_V6ONLY=0) so one FD serves both IPv4 and IPv6 endpoints.
    if let Ok(sock) = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))
        && sock.set_only_v6(false).is_ok()
        && sock.set_nonblocking(true).is_ok()
        && sock
            .bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0).into())
            .is_ok()
    {
        let std_sock: std::net::UdpSocket = sock.into();
        return Ok((UdpSocket::from_std(std_sock)?, true));
    }

    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    sock.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)).into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    Ok((UdpSocket::from_std(std_sock)?, false))
}

fn to_udp_dest(dest: SocketAddr, udp_is_v6: bool) -> SocketAddr {
    if udp_is_v6 {
        match dest {
            SocketAddr::V4(v4) => {
                SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
            }
            v6 => v6,
        }
    } else {
        dest
    }
}

fn normalize_udp_src(src: SocketAddr) -> SocketAddr {
    match src {
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::new(IpAddr::V4(v4), v6.port())
            } else {
                SocketAddr::V6(v6)
            }
        }
        v4 => v4,
    }
}

fn ip_src_allowed(packet: &[u8], allowed: &[IpPrefix]) -> bool {
    if packet.is_empty() {
        return false;
    }
    let src = match packet[0] >> 4 {
        4 if packet.len() >= 20 => IpAddr::V4(Ipv4Addr::new(
            packet[12], packet[13], packet[14], packet[15],
        )),
        6 if packet.len() >= 40 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[8..24]);
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => return false,
    };

    allowed.iter().any(|p| prefix_contains(*p, src))
}

fn prefix_contains(prefix: IpPrefix, addr: IpAddr) -> bool {
    match (prefix.addr, addr) {
        (IpAddr::V4(net), IpAddr::V4(ip)) => {
            if prefix.prefix_len == 0 {
                true
            } else {
                let mask = u32::MAX << (32 - prefix.prefix_len);
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
        }
        (IpAddr::V6(net), IpAddr::V6(ip)) => {
            if prefix.prefix_len == 0 {
                true
            } else {
                let mask = u128::MAX << (128 - prefix.prefix_len);
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
        }
        _ => false,
    }
}

async fn send_wg(
    udp: &UdpSocket,
    udp_is_v6: bool,
    endpoint: Option<SocketAddr>,
    kind: WgKind,
    profile_id: &str,
) {
    let Some(ep) = endpoint else {
        return;
    };
    let pkt: Packet<[u8]> = kind.into();
    let dest = to_udp_dest(ep, udp_is_v6);
    if let Err(err) = udp.send_to(pkt.as_ref(), dest).await {
        log::error(
            "WireGuard error",
            &[
                ("profile", serde_json::Value::String(profile_id.to_string())),
                (
                    "error",
                    serde_json::Value::String(format!("udp send: {err}")),
                ),
            ],
        );
    }
}

async fn reactor_loop(
    tunnel: Arc<Tunnel>,
    udp: UdpSocket,
    udp_is_v6: bool,
    mut tunn: Box<Tunn>,
    allowed_ips: Vec<IpPrefix>,
    mut mtu_watcher: MtuWatcher,
    packet_pool: PacketBufPool<2048>,
) {
    let recv_cap = (usize::from(mtu_watcher.get()) + 64).clamp(2048, 65535);
    let mut recv_buf = vec![0u8; recv_cap];
    let mut endpoint = tunnel.inner.lock().unwrap().endpoint;
    let mut wg_timer = tokio::time::interval(Duration::from_millis(250));
    wg_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        if tunnel.shutdown.load(Ordering::Acquire) {
            break;
        }

        // Apply pending endpoint / keepalive updates from ensure_endpoint.
        let ep_update = tunnel.inner.lock().unwrap().endpoint_changed.take();
        if let Some((new_ep, keepalive)) = ep_update {
            endpoint = Some(new_ep);
            tunn.set_persistent_keepalive((keepalive > 0).then_some(keepalive));
            if keepalive > 0
                && let Ok(Some(pkt)) = tunn.update_timers()
            {
                send_wg(&udp, udp_is_v6, endpoint, pkt, &tunnel.id).await;
            }
        }

        // Poll smoltcp and drain outbound IP packets into WireGuard.
        let (outbound, poll_delay) = {
            let now = tunnel.smol_now();
            let mut inner = tunnel.inner.lock().unwrap();
            let StackInner {
                ref mut device,
                ref mut iface,
                ref mut sockets,
                ..
            } = *inner;
            iface.poll(now, device, sockets);
            inner.reap_sockets();
            let StackInner {
                ref mut device,
                ref mut iface,
                ref mut sockets,
                ..
            } = *inner;
            let delay = iface.poll_delay(now, sockets);
            let mut out = Vec::new();
            while let Some(pkt) = device.tx_queue.pop_front() {
                out.push(pkt);
            }
            (out, delay)
        };

        for raw in outbound {
            let mut pkt = packet_pool.get();
            pkt.buf_mut().clear();
            pkt.buf_mut().extend_from_slice(&raw);
            if let Some(wg_pkt) = tunn.handle_outgoing_packet(pkt, Some(&mut mtu_watcher)) {
                send_wg(&udp, udp_is_v6, endpoint, wg_pkt, &tunnel.id).await;
            }
        }

        let smol_sleep = async {
            match poll_delay {
                Some(d) => {
                    let dur = Duration::from_micros(d.total_micros());
                    tokio::time::sleep(dur).await;
                }
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            _ = tunnel.notify.notified() => {}

            recv = udp.recv_from(&mut recv_buf) => {
                match recv {
                    Ok((n, src)) if n > 0 => {
                        let src = normalize_udp_src(src);
                        let mut pkt = packet_pool.get();
                        pkt.buf_mut().clear();
                        pkt.buf_mut().extend_from_slice(&recv_buf[..n]);
                        let Ok(wg_kind) = pkt.try_into_wg() else {
                            continue;
                        };
                        let is_handshake_resp = matches!(wg_kind, WgKind::HandshakeResp(_));
                        match tunn.handle_incoming_packet(wg_kind) {
                            TunnResult::Done => {
                                // CookieReply is not peer-authenticated; never roam endpoint on Done.
                            }
                            TunnResult::WriteToNetwork(resp) => {
                                endpoint = Some(src);
                                tunnel.inner.lock().unwrap().endpoint = endpoint;
                                send_wg(&udp, udp_is_v6, endpoint, resp, &tunnel.id).await;
                                if is_handshake_resp {
                                    let queued: Vec<WgKind> = tunn.get_queued_packets(&mut mtu_watcher).collect();
                                    for q in queued {
                                        send_wg(&udp, udp_is_v6, endpoint, q, &tunnel.id).await;
                                    }
                                }
                            }
                            TunnResult::WriteToTunnel(ip_pkt) => {
                                endpoint = Some(src);
                                tunnel.inner.lock().unwrap().endpoint = endpoint;
                                let bytes = ip_pkt.as_ref();
                                if !bytes.is_empty() && ip_src_allowed(bytes, &allowed_ips) {
                                    let mut inner = tunnel.inner.lock().unwrap();
                                    inner.device.push_rx(bytes.to_vec());
                                }
                            }
                            TunnResult::Err(_) => {}
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        log::error(
                            "WireGuard error",
                            &[
                                ("profile", serde_json::Value::String(tunnel.id.clone())),
                                ("error", serde_json::Value::String(format!("udp recv: {err}"))),
                            ],
                        );
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }

            _ = smol_sleep => {}

            _ = wg_timer.tick() => {
                match tunn.update_timers() {
                    Ok(Some(pkt)) => {
                        send_wg(&udp, udp_is_v6, endpoint, pkt, &tunnel.id).await;
                    }
                    Ok(None) => {}
                    Err(WireGuardError::ConnectionExpired) => {
                        tunn.reset();
                    }
                    Err(_) => {}
                }
                // Periodically reap finished sockets even when idle.
                tunnel.inner.lock().unwrap().reap_sockets();
            }
        }
    }
}

// --- Minimal RFC 1035 in-tunnel DNS encoder/parser ---

const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_CLASS_IN: u16 = 1;

enum DnsOutcome {
    Records(Vec<IpAddr>),
    NxDomain,
}

enum DnsParseResult {
    Outcome(DnsOutcome),
    Truncated,
}

enum DnsParseError {
    Mismatch,
    ServerError(io::Error),
}

fn is_domain_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    let len = bytes.len();
    if len == 0 || len > 254 || (len == 254 && bytes[len - 1] != b'.') {
        return false;
    }
    let mut last = b'.';
    let mut non_numeric = false;
    let mut part_len = 0usize;
    for &c in bytes {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                non_numeric = true;
                part_len += 1;
            }
            b'0'..=b'9' => {
                part_len += 1;
            }
            b'-' => {
                if last == b'.' {
                    return false;
                }
                non_numeric = true;
                part_len += 1;
            }
            b'.' => {
                if last == b'.' || last == b'-' || part_len == 0 || part_len > 63 {
                    return false;
                }
                part_len = 0;
            }
            _ => return false,
        }
        last = c;
    }
    if last == b'-' || part_len > 63 {
        return false;
    }
    non_numeric
}

fn encode_dns_query(id: u16, name: &str, qtype: u16) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(name.len() + 20);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    let trimmed = name.strip_suffix('.').unwrap_or(name);
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(io::Error::new(ErrorKind::InvalidInput, "invalid DNS label"));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Ok(out)
}

fn read_dns_name(msg: &[u8], start: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut pos = start;
    let mut end_pos = None;
    let mut jumps = 0;

    loop {
        if pos >= msg.len() {
            return None;
        }
        let len = msg[pos];
        if len == 0 {
            let final_pos = end_pos.unwrap_or(pos + 1);
            return Some((name, final_pos));
        }
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= msg.len() {
                return None;
            }
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (msg[pos + 1] as usize);
            if ptr >= msg.len() {
                return None;
            }
            pos = ptr;
            continue;
        }
        if len & 0xC0 != 0 {
            return None;
        }
        let l = len as usize;
        pos += 1;
        if pos + l > msg.len() {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        if name.len() + l > 255 {
            return None;
        }
        let label = std::str::from_utf8(&msg[pos..pos + l]).ok()?;
        name.push_str(label);
        pos += l;
    }
}

fn parse_dns_response(
    msg: &[u8],
    expected_id: u16,
    expected_name: &str,
    expected_qtype: u16,
) -> Result<DnsParseResult, DnsParseError> {
    if msg.len() < 12 {
        return Err(DnsParseError::Mismatch);
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;

    let is_response = (flags & 0x8000) != 0;
    let truncated = (flags & 0x0200) != 0;
    let rcode = flags & 0x000F;

    if !is_response || id != expected_id || qdcount != 1 {
        return Err(DnsParseError::Mismatch);
    }

    let (qname, mut pos) = read_dns_name(msg, 12).ok_or(DnsParseError::Mismatch)?;
    if pos + 4 > msg.len() {
        return Err(DnsParseError::Mismatch);
    }
    let qtype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
    let qclass = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]);
    pos += 4;

    let want_name = expected_name.strip_suffix('.').unwrap_or(expected_name);
    if !qname.eq_ignore_ascii_case(want_name) || qtype != expected_qtype || qclass != DNS_CLASS_IN {
        return Err(DnsParseError::Mismatch);
    }

    if truncated {
        return Ok(DnsParseResult::Truncated);
    }

    match rcode {
        3 => return Ok(DnsParseResult::Outcome(DnsOutcome::NxDomain)),
        0 => {}
        2 => {
            return Err(DnsParseError::ServerError(io::Error::other(
                "DNS server failure",
            )));
        }
        _ => {
            return Err(DnsParseError::ServerError(io::Error::other(format!(
                "DNS server error rcode={rcode}"
            ))));
        }
    }

    let mut addrs = Vec::new();
    for _ in 0..ancount {
        let (_aname, next_pos) = read_dns_name(msg, pos)
            .ok_or_else(|| DnsParseError::ServerError(io::Error::other("malformed DNS answer")))?;
        pos = next_pos;
        if pos + 10 > msg.len() {
            return Err(DnsParseError::ServerError(io::Error::other(
                "truncated DNS answer",
            )));
        }
        let rtype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let rclass = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]);
        let rdlength = u16::from_be_bytes([msg[pos + 8], msg[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlength > msg.len() {
            return Err(DnsParseError::ServerError(io::Error::other(
                "truncated DNS rdata",
            )));
        }
        if rclass == DNS_CLASS_IN && rtype == expected_qtype {
            if rtype == DNS_TYPE_A && rdlength == 4 {
                addrs.push(IpAddr::V4(Ipv4Addr::new(
                    msg[pos],
                    msg[pos + 1],
                    msg[pos + 2],
                    msg[pos + 3],
                )));
            } else if rtype == DNS_TYPE_AAAA && rdlength == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&msg[pos..pos + 16]);
                addrs.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
        }
        pos += rdlength;
    }

    Ok(DnsParseResult::Outcome(DnsOutcome::Records(addrs)))
}

/// Helper to build an authoritative DNS response for tests.
pub fn build_dns_response(query: &[u8], answers: &[(u16, IpAddr)]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([query[0], query[1]]);
    let rd = u16::from_be_bytes([query[2], query[3]]) & 0x0100;
    let (_qname, q_end) = read_dns_name(query, 12)?;
    if q_end + 4 > query.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([query[q_end], query[q_end + 1]]);
    let matching: Vec<IpAddr> = answers
        .iter()
        .filter_map(|&(t, ip)| (t == qtype).then_some(ip))
        .collect();

    let mut out = Vec::with_capacity(query.len() + matching.len() * 28);
    out.extend_from_slice(&id.to_be_bytes());
    let flags: u16 = 0x8480 | rd; // QR=1, AA=1, RA=1
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(matching.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&query[12..q_end + 4]);

    for ip in matching {
        // Pointer to question name at offset 12 (0xC00C).
        out.extend_from_slice(&[0xC0, 0x0C]);
        match ip {
            IpAddr::V4(v4) => {
                out.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
                out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
                out.extend_from_slice(&60u32.to_be_bytes());
                out.extend_from_slice(&4u16.to_be_bytes());
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.extend_from_slice(&DNS_TYPE_AAAA.to_be_bytes());
                out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
                out.extend_from_slice(&60u32.to_be_bytes());
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&v6.octets());
            }
        }
    }
    Some(out)
}

/// Extracts the question (name, qtype) from a raw DNS query packet (for tests).
pub fn parse_dns_question(query: &[u8]) -> Option<(String, u16)> {
    if query.len() < 12 {
        return None;
    }
    let (name, end) = read_dns_name(query, 12)?;
    if end + 4 > query.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([query[end], query[end + 1]]);
    Some((name, qtype))
}

/// Ensures `BytesMut` is used cleanly for keepalive/empty packets when needed.
#[allow(dead_code)]
fn _empty_packet() -> Packet<[u8]> {
    Packet::from_bytes(BytesMut::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test(flavor = "current_thread")]
    async fn real_wireguard_tunnel_tcp_echo_and_half_close() {
        let server_priv = StaticSecret::from(rand::random::<[u8; 32]>());
        let server_pub = PublicKey::from(&server_priv);
        let client_priv = StaticSecret::from(rand::random::<[u8; 32]>());
        let client_pub = PublicKey::from(&client_priv);

        let index_table = IndexTable::from_os_rng();
        let pool = PacketBufPool::<2048>::new(8);

        // Server-side peer config (no initial endpoint; learns client via roaming).
        let server_cfg = ProfileConfig {
            id: "server".into(),
            private_key: server_priv.to_bytes(),
            public_key: client_pub.to_bytes(),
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
            mtu: 1420,
            ipv6: false,
        };
        let server = Tunnel::start(&server_cfg, index_table.clone(), pool.clone()).unwrap();
        let server_port = server.local_udp_port();

        let client_cfg = ProfileConfig {
            id: "client".into(),
            private_key: client_priv.to_bytes(),
            public_key: server_pub.to_bytes(),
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
        let client = Tunnel::start(&client_cfg, index_table, pool).unwrap();

        let listener = server
            .listen_tcp(SocketAddr::from((Ipv4Addr::new(10, 2, 0, 1), 8081)))
            .unwrap();
        let server_task = tokio::spawn(async move {
            let mut conn = listener.accept().await.unwrap();
            let mut data = Vec::new();
            conn.read_to_end(&mut data).await.unwrap();
            conn.write_all(&data).await.unwrap();
            conn.shutdown().await.unwrap();
        });

        let mut stream = client
            .dial_tcp("10.2.0.1:8081", Duration::from_secs(5))
            .await
            .unwrap();
        stream.write_all(b"hello over wireguard!").await.unwrap();
        // Half-close client write side while still reading server echo.
        stream.shutdown().await.unwrap();

        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"hello over wireguard!");

        server_task.await.unwrap();
        client.close();
        server.close();
    }
}
