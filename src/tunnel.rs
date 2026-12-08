use std::collections::VecDeque;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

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
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::Notify;

use crate::config::{IpPrefix, ProfileConfig, parse_authority};
use crate::log;

/// Per-stream userspace TCP ring buffer sizes (64 KiB total per active stream,
/// allocated on dial and freed when the socket closes).
pub const TCP_RX_BUF: usize = 32 * 1024;
pub const TCP_TX_BUF: usize = 32 * 1024;

const MAX_DEVICE_QUEUE: usize = 64;
const REAP_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_CLASS_IN: u16 = 1;

struct VirtualIpDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

struct VirtualRxToken(Vec<u8>);
impl RxToken for VirtualRxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

struct VirtualTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl TxToken for VirtualTxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        if self.0.len() < MAX_DEVICE_QUEUE {
            self.0.push_back(buf);
        }
        result
    }
}

impl Device for VirtualIpDevice {
    type RxToken<'a> = VirtualRxToken;
    type TxToken<'a> = VirtualTxToken<'a>;

    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        Some((
            VirtualRxToken(self.rx_queue.pop_front()?),
            VirtualTxToken(&mut self.tx_queue),
        ))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        (self.tx_queue.len() < MAX_DEVICE_QUEUE).then_some(VirtualTxToken(&mut self.tx_queue))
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

    fn reap_sockets(&mut self) {
        let now = Instant::now();
        self.reaping.retain(|&(handle, dropped_at)| {
            let sock = self.sockets.get_mut::<tcp::Socket>(handle);
            let remove = if matches!(sock.state(), tcp::State::Closed | tcp::State::TimeWait) {
                true
            } else if now.duration_since(dropped_at) >= REAP_TIMEOUT {
                sock.abort();
                true
            } else {
                false
            };
            if remove {
                self.sockets.remove(handle);
            }
            !remove
        });
    }
}

/// Aborts and removes a pending TCP socket if dial/accept is dropped or times out.
struct PendingTcpSocket<'a> {
    tunnel: &'a Tunnel,
    handle: Option<SocketHandle>,
}

impl Drop for PendingTcpSocket<'_> {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            let mut inner = self.tunnel.inner.lock().unwrap();
            inner.sockets.get_mut::<tcp::Socket>(h).abort();
            inner.sockets.remove(h);
            self.tunnel.notify.notify_one();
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

        let tunn = Box::new(Tunn::new(
            static_private,
            PublicKey::from(config.public_key),
            config.preshared_key,
            (initial_keepalive > 0).then_some(initial_keepalive),
            index_table,
            Arc::new(RateLimiter::new(&static_public, 100)),
        ));

        let mut device = VirtualIpDevice {
            mtu: config.mtu as usize,
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
        };
        let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
        iface_cfg.random_seed = rand::random();
        let mut iface = Interface::new(iface_cfg, &mut device, SmolInstant::from_micros(0));

        let (mut ipv4_addr, mut ipv6_addr) = (None, None);
        iface.update_ip_addrs(|addrs| {
            for &ip in &config.addresses {
                match ip {
                    IpAddr::V4(v4) => {
                        ipv4_addr.get_or_insert(v4);
                        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(v4), 32));
                    }
                    IpAddr::V6(v6) if config.ipv6 => {
                        ipv6_addr.get_or_insert(v6);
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

        let tunnel = Arc::new(Self {
            id: config.id.clone(),
            ipv4_addr,
            ipv6_addr,
            dns_servers: config.dns.clone(),
            ipv6: config.ipv6,
            local_udp_port,
            started_at: Instant::now(),
            inner: Mutex::new(StackInner {
                device,
                iface,
                sockets: SocketSet::new(Vec::new()),
                reaping: Vec::new(),
                next_ephemeral_port: 49152 + (rand::random::<u16>() % 16384),
                endpoint: initial_endpoint,
                endpoint_changed: None,
                persistent_keepalive: initial_keepalive,
                closed: false,
            }),
            notify: Notify::new(),
            shutdown: AtomicBool::new(false),
            reactor_handle: Mutex::new(None),
        });

        let reactor_tunnel = Arc::clone(&tunnel);
        let allowed_ips = config.allowed_ips.clone();
        let mtu = config.mtu;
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
        let mut inner = self.inner.lock().unwrap();
        inner.endpoint = Some(endpoint);
        inner.persistent_keepalive = keepalive;
        inner.endpoint_changed = Some((endpoint, keepalive));
        drop(inner);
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
        }
        self.notify.notify_one();
        if let Some(handle) = self.reactor_handle.lock().unwrap().take() {
            handle.abort();
        }
    }

    fn smol_now(&self) -> SmolInstant {
        SmolInstant::from_micros(self.started_at.elapsed().as_micros().min(i64::MAX as u128) as i64)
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
            if tokio::time::Instant::now() >= deadline {
                return Err(timeout_err());
            }
            match self
                .connect_ip(SocketAddr::new(ip, port), deadline, TCP_RX_BUF, TCP_TX_BUF)
                .await
            {
                Ok(stream) => return Ok(stream),
                Err(err) => {
                    let expired = err.kind() == ErrorKind::TimedOut
                        && tokio::time::Instant::now() >= deadline;
                    last_err = err;
                    if expired {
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
                return Err(closed_err());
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

        let mut guard = PendingTcpSocket {
            tunnel: self,
            handle: Some(handle),
        };

        let connect_fut = std::future::poll_fn(|cx| {
            let mut inner = self.inner.lock().unwrap();
            if inner.closed {
                return Poll::Ready(Err(closed_err()));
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

        tokio::time::timeout_at(deadline, connect_fut)
            .await
            .map_err(|_| timeout_err())??;

        Ok(TunnelStream {
            tunnel: Arc::clone(self),
            handle: guard.handle.take().unwrap(),
            remote,
        })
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
                return Err(closed_err());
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
            handle,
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
            return (!ips.is_empty())
                .then_some(ips)
                .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "no such host"));
        }

        // Dual-stack: issue A and AAAA concurrently sharing the exact same deadline.
        let (res_a, res_aaaa) = tokio::join!(
            self.resolve_qtype(host, DNS_TYPE_A, deadline),
            self.resolve_qtype(host, DNS_TYPE_AAAA, deadline),
        );
        let (mut addrs, mut last_err) = (Vec::new(), None);
        for res in [res_a, res_aaaa] {
            match res {
                Ok(v) => addrs.extend(v),
                Err(e) if last_err.is_none() || e.kind() == ErrorKind::TimedOut => {
                    last_err = Some(e);
                }
                Err(_) => {}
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
        for _ in 0..2 {
            for &server in &self.dns_servers {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    return Err(timeout_err());
                }
                let attempt_deadline = deadline.min(now + DNS_ATTEMPT_TIMEOUT);
                match self
                    .dns_exchange(server, name, qtype, attempt_deadline)
                    .await
                {
                    Ok(DnsReply::Records(ips)) => return Ok(ips),
                    Ok(DnsReply::NxDomain) => {
                        return Err(io::Error::new(ErrorKind::NotFound, "no such host"));
                    }
                    Ok(DnsReply::Truncated | DnsReply::Mismatch) => {
                        last_err = io::Error::other("invalid DNS response");
                    }
                    Err(e) => {
                        let expired = e.kind() == ErrorKind::TimedOut
                            && tokio::time::Instant::now() >= deadline;
                        last_err = e;
                        if expired {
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
    ) -> io::Result<DnsReply> {
        let id: u16 = rand::random();
        let query = encode_dns_query(id, name, qtype)?;
        let target = SocketAddr::new(server, 53);

        // Try UDP first; fall back to TCP only on TC=1 truncation.
        {
            let udp = self.bind_udp(None, 2048, 1024)?;
            udp.send_to(&query, target).await?;
            let mut resp_buf = [0u8; 1280];
            loop {
                let (n, src) = tokio::time::timeout_at(deadline, udp.recv_from(&mut resp_buf))
                    .await
                    .map_err(|_| timeout_err())??;
                if src != target {
                    continue;
                }
                match parse_dns_response(&resp_buf[..n], id, name, qtype)? {
                    DnsReply::Mismatch => continue,
                    DnsReply::Truncated => break,
                    reply => return Ok(reply),
                }
            }
        }

        let mut stream = self.connect_ip(target, deadline, 4096, 1024).await?;
        let mut tcp_req = Vec::with_capacity(query.len() + 2);
        tcp_req.extend_from_slice(&(query.len() as u16).to_be_bytes());
        tcp_req.extend_from_slice(&query);

        let tcp_exchange = async {
            stream.write_all(&tcp_req).await?;
            let mut len_buf = [0u8; 2];
            stream.read_exact(&mut len_buf).await?;
            let mut msg = vec![0u8; u16::from_be_bytes(len_buf) as usize];
            stream.read_exact(&mut msg).await?;
            parse_dns_response(&msg, id, name, qtype)
        };
        tokio::time::timeout_at(deadline, tcp_exchange)
            .await
            .map_err(|_| timeout_err())?
    }
}

pub struct TunnelStream {
    tunnel: Arc<Tunnel>,
    handle: SocketHandle,
    remote: SocketAddr,
}

impl TunnelStream {
    pub fn peer_addr(&self) -> SocketAddr {
        self.remote
    }
}

impl Drop for TunnelStream {
    fn drop(&mut self) {
        let mut inner = self.tunnel.inner.lock().unwrap();
        let sock = inner.sockets.get_mut::<tcp::Socket>(self.handle);
        if matches!(sock.state(), tcp::State::Closed | tcp::State::TimeWait) {
            inner.sockets.remove(self.handle);
        } else {
            sock.close();
            inner.reaping.push((self.handle, Instant::now()));
        }
        drop(inner);
        self.tunnel.notify.notify_one();
    }
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut inner = self.tunnel.inner.lock().unwrap();
        if inner.closed {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::ConnectionReset,
                "tunnel closed",
            )));
        }
        let sock = inner.sockets.get_mut::<tcp::Socket>(self.handle);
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
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut inner = self.tunnel.inner.lock().unwrap();
        if inner.closed {
            return Poll::Ready(Err(io::Error::new(ErrorKind::BrokenPipe, "tunnel closed")));
        }
        let sock = inner.sockets.get_mut::<tcp::Socket>(self.handle);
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

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tunnel.notify.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut inner = self.tunnel.inner.lock().unwrap();
        inner.sockets.get_mut::<tcp::Socket>(self.handle).close();
        drop(inner);
        self.tunnel.notify.notify_one();
        Poll::Ready(Ok(()))
    }
}

pub struct TunnelUdpSocket {
    tunnel: Arc<Tunnel>,
    handle: SocketHandle,
}

impl TunnelUdpSocket {
    pub async fn send_to(&self, data: &[u8], target: SocketAddr) -> io::Result<()> {
        let ep = IpEndpoint::new(target.ip().into(), target.port());
        std::future::poll_fn(|cx| {
            let mut inner = self.tunnel.inner.lock().unwrap();
            if inner.closed {
                return Poll::Ready(Err(closed_err()));
            }
            let sock = inner.sockets.get_mut::<udp::Socket>(self.handle);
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
        std::future::poll_fn(|cx| {
            let mut inner = self.tunnel.inner.lock().unwrap();
            if inner.closed {
                return Poll::Ready(Err(closed_err()));
            }
            let sock = inner.sockets.get_mut::<udp::Socket>(self.handle);
            if sock.can_recv() {
                let (n, meta) = sock
                    .recv_slice(buf)
                    .map_err(|e| io::Error::other(format!("udp recv: {e:?}")))?;
                return Poll::Ready(Ok((
                    n,
                    SocketAddr::new(meta.endpoint.addr.into(), meta.endpoint.port),
                )));
            }
            sock.register_recv_waker(cx.waker());
            Poll::Pending
        })
        .await
    }
}

impl Drop for TunnelUdpSocket {
    fn drop(&mut self) {
        self.tunnel
            .inner
            .lock()
            .unwrap()
            .sockets
            .remove(self.handle);
        self.tunnel.notify.notify_one();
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
                return Err(closed_err());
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

        let mut guard = PendingTcpSocket {
            tunnel: &self.tunnel,
            handle: Some(handle),
        };

        let remote = std::future::poll_fn(|cx| {
            let mut inner = self.tunnel.inner.lock().unwrap();
            if inner.closed {
                return Poll::Ready(Err(closed_err()));
            }
            let sock = inner.sockets.get_mut::<tcp::Socket>(handle);
            match sock.state() {
                tcp::State::Established | tcp::State::CloseWait => Poll::Ready(Ok(sock
                    .remote_endpoint()
                    .map(|e| SocketAddr::new(e.addr.into(), e.port))
                    .unwrap_or(self.addr))),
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

        Ok(TunnelStream {
            tunnel: Arc::clone(&self.tunnel),
            handle: guard.handle.take().unwrap(),
            remote,
        })
    }
}

fn closed_err() -> io::Error {
    io::Error::new(ErrorKind::ConnectionAborted, "tunnel closed")
}

fn timeout_err() -> io::Error {
    io::Error::new(ErrorKind::TimedOut, "i/o timeout")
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
        return Ok((UdpSocket::from_std(sock.into())?, true));
    }

    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    sock.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)).into())?;
    Ok((UdpSocket::from_std(sock.into())?, false))
}

fn to_udp_dest(dest: SocketAddr, udp_is_v6: bool) -> SocketAddr {
    match dest {
        SocketAddr::V4(v4) if udp_is_v6 => {
            SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
        }
        other => other,
    }
}

fn normalize_udp_src(src: SocketAddr) -> SocketAddr {
    match src {
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map_or(src, |v4| SocketAddr::new(IpAddr::V4(v4), v6.port())),
        v4 => v4,
    }
}

fn ip_src_allowed(packet: &[u8], allowed: &[IpPrefix]) -> bool {
    let src = match packet.first().map(|b| b >> 4) {
        Some(4) if packet.len() >= 20 => IpAddr::V4(Ipv4Addr::new(
            packet[12], packet[13], packet[14], packet[15],
        )),
        Some(6) if packet.len() >= 40 => {
            let octets: [u8; 16] = packet[8..24].try_into().unwrap();
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => return false,
    };
    allowed.iter().any(|p| p.contains(src))
}

async fn send_wg(
    udp: &UdpSocket,
    udp_is_v6: bool,
    endpoint: Option<SocketAddr>,
    kind: WgKind,
    profile_id: &str,
) {
    let Some(ep) = endpoint else { return };
    let pkt: Packet<[u8]> = kind.into();
    if let Err(err) = udp.send_to(pkt.as_ref(), to_udp_dest(ep, udp_is_v6)).await {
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
    let mut recv_buf = vec![0u8; (usize::from(mtu_watcher.get()) + 64).clamp(2048, 65535)];
    let mut endpoint = tunnel.inner.lock().unwrap().endpoint;
    let mut wg_timer = tokio::time::interval(Duration::from_millis(250));
    wg_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        if tunnel.shutdown.load(Ordering::Acquire) {
            break;
        }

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

        let (outbound, poll_delay) = {
            let now = tunnel.smol_now();
            let mut inner = tunnel.inner.lock().unwrap();
            let inner = &mut *inner;
            inner.iface.poll(now, &mut inner.device, &mut inner.sockets);
            inner.reap_sockets();
            let delay = inner.iface.poll_delay(now, &inner.sockets);
            let out: Vec<Vec<u8>> = inner.device.tx_queue.drain(..).collect();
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
                Some(d) => tokio::time::sleep(Duration::from_micros(d.total_micros())).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            _ = tunnel.notify.notified() => {}

            recv = udp.recv_from(&mut recv_buf) => match recv {
                Ok((n, src)) if n > 0 => {
                    let src = normalize_udp_src(src);
                    let mut pkt = packet_pool.get();
                    pkt.buf_mut().clear();
                    pkt.buf_mut().extend_from_slice(&recv_buf[..n]);
                    let Ok(wg_kind) = pkt.try_into_wg() else { continue };
                    let is_handshake_resp = matches!(wg_kind, WgKind::HandshakeResp(_));
                    match tunn.handle_incoming_packet(wg_kind) {
                        TunnResult::Done | TunnResult::Err(_) => {}
                        TunnResult::WriteToNetwork(resp) => {
                            endpoint = Some(src);
                            tunnel.inner.lock().unwrap().endpoint = endpoint;
                            send_wg(&udp, udp_is_v6, endpoint, resp, &tunnel.id).await;
                            if is_handshake_resp {
                                let queued: Vec<WgKind> =
                                    tunn.get_queued_packets(&mut mtu_watcher).collect();
                                for q in queued {
                                    send_wg(&udp, udp_is_v6, endpoint, q, &tunnel.id).await;
                                }
                            }
                        }
                        TunnResult::WriteToTunnel(ip_pkt) => {
                            endpoint = Some(src);
                            let mut inner = tunnel.inner.lock().unwrap();
                            inner.endpoint = endpoint;
                            let bytes = ip_pkt.as_ref();
                            if ip_src_allowed(bytes, &allowed_ips)
                                && inner.device.rx_queue.len() < MAX_DEVICE_QUEUE
                            {
                                inner.device.rx_queue.push_back(bytes.to_vec());
                            }
                        }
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
            },

            _ = smol_sleep => {}

            _ = wg_timer.tick() => {
                match tunn.update_timers() {
                    Ok(Some(pkt)) => send_wg(&udp, udp_is_v6, endpoint, pkt, &tunnel.id).await,
                    Err(WireGuardError::ConnectionExpired) => tunn.reset(),
                    Ok(None) | Err(_) => {}
                }
                tunnel.inner.lock().unwrap().reap_sockets();
            }
        }
    }
}

// --- Minimal RFC 1035 in-tunnel DNS encoder/parser ---

enum DnsReply {
    Records(Vec<IpAddr>),
    NxDomain,
    Truncated,
    Mismatch,
}

fn is_domain_name(s: &str) -> bool {
    let trimmed = s.strip_suffix('.').unwrap_or(s);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    let mut non_numeric = false;
    for label in trimmed.split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 || b[0] == b'-' || b[b.len() - 1] == b'-' {
            return false;
        }
        for &c in b {
            match c {
                b'a'..=b'z' | b'A'..=b'Z' | b'_' | b'-' => non_numeric = true,
                b'0'..=b'9' => {}
                _ => return false,
            }
        }
    }
    non_numeric
}

fn encode_dns_query(id: u16, name: &str, qtype: u16) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(name.len() + 20);
    let [hi, lo] = id.to_be_bytes();
    out.extend_from_slice(&[hi, lo, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.strip_suffix('.').unwrap_or(name).split('.') {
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
    let (mut name, mut pos, mut end_pos, mut jumps) = (String::new(), start, None, 0);
    loop {
        let len = *msg.get(pos)?;
        if len == 0 {
            return Some((name, end_pos.unwrap_or(pos + 1)));
        }
        if len & 0xC0 == 0xC0 {
            let next = *msg.get(pos + 1)?;
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            end_pos.get_or_insert(pos + 2);
            pos = (((len & 0x3F) as usize) << 8) | (next as usize);
            if pos >= msg.len() {
                return None;
            }
            continue;
        }
        if len & 0xC0 != 0 {
            return None;
        }
        let l = len as usize;
        pos += 1;
        let label = std::str::from_utf8(msg.get(pos..pos + l)?).ok()?;
        if !name.is_empty() {
            name.push('.');
        }
        if name.len() + l > 255 {
            return None;
        }
        name.push_str(label);
        pos += l;
    }
}

fn parse_dns_response(
    msg: &[u8],
    expected_id: u16,
    expected_name: &str,
    expected_qtype: u16,
) -> io::Result<DnsReply> {
    if msg.len() < 12 {
        return Ok(DnsReply::Mismatch);
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;

    if (flags & 0x8000) == 0 || id != expected_id || qdcount != 1 {
        return Ok(DnsReply::Mismatch);
    }

    let Some((qname, mut pos)) = read_dns_name(msg, 12) else {
        return Ok(DnsReply::Mismatch);
    };
    if pos + 4 > msg.len() {
        return Ok(DnsReply::Mismatch);
    }
    let qtype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
    let qclass = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]);
    pos += 4;

    let want = expected_name.strip_suffix('.').unwrap_or(expected_name);
    if !qname.eq_ignore_ascii_case(want) || qtype != expected_qtype || qclass != DNS_CLASS_IN {
        return Ok(DnsReply::Mismatch);
    }
    if (flags & 0x0200) != 0 {
        return Ok(DnsReply::Truncated);
    }

    match flags & 0x000F {
        3 => return Ok(DnsReply::NxDomain),
        0 => {}
        2 => return Err(io::Error::other("DNS server failure")),
        rcode => return Err(io::Error::other(format!("DNS server error rcode={rcode}"))),
    }

    let mut addrs = Vec::new();
    for _ in 0..ancount {
        let (_, next_pos) =
            read_dns_name(msg, pos).ok_or_else(|| io::Error::other("malformed DNS answer"))?;
        pos = next_pos;
        if pos + 10 > msg.len() {
            return Err(io::Error::other("truncated DNS answer"));
        }
        let rtype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let rclass = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]);
        let rdlen = u16::from_be_bytes([msg[pos + 8], msg[pos + 9]]) as usize;
        pos += 10;
        let rdata = msg
            .get(pos..pos + rdlen)
            .ok_or_else(|| io::Error::other("truncated DNS rdata"))?;
        if rclass == DNS_CLASS_IN && rtype == expected_qtype {
            match (rtype, rdata) {
                (DNS_TYPE_A, [a, b, c, d]) => addrs.push(IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d))),
                (DNS_TYPE_AAAA, bytes) if bytes.len() == 16 => {
                    let octets: [u8; 16] = bytes.try_into().unwrap();
                    addrs.push(IpAddr::V6(Ipv6Addr::from(octets)));
                }
                _ => {}
            }
        }
        pos += rdlen;
    }

    Ok(DnsReply::Records(addrs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn real_wireguard_tunnel_tcp_echo_and_half_close() {
        let server_priv = StaticSecret::from(rand::random::<[u8; 32]>());
        let server_pub = PublicKey::from(&server_priv);
        let client_priv = StaticSecret::from(rand::random::<[u8; 32]>());
        let client_pub = PublicKey::from(&client_priv);

        let index_table = IndexTable::from_os_rng();
        let pool = PacketBufPool::<2048>::new(8);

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
        stream.shutdown().await.unwrap();

        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"hello over wireguard!");

        server_task.await.unwrap();
        client.close();
        server.close();
    }
}
