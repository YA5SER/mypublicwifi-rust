use crate::ip_packet::{
    build_dns_a_query, extract_dns_qname, extract_tls_sni, parse_dns_first_ipv4,
};
use crate::net_bind::{
    bind_protected_udp, connect_protected_tcp, connect_protected_tcp_with_retry,
};
use crate::policy::PolicyEngine;
use crate::protocol::{
    read_udp_frame_over_tcp, UdpTunnelFrame, CMD_HEALTH_PING, CMD_TCP_CONNECT, CMD_UDP_OVER_TCP,
    MAGIC, STATUS_CONNECT_ERR, STATUS_OK, UDP_FRAME_DATA, UDP_FRAME_PING,
};
use crate::stats::EngineStats;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};

static DNS_TX_ID_SEQ: AtomicU16 = AtomicU16::new(100);

#[derive(Debug, Clone)]
pub struct HostConfig {
    pub tcp_port: u16,
    pub udp_port: u16,
    pub proxy_port: u16,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            tcp_port: crate::protocol::DEFAULT_TCP_TUNNEL_PORT,
            udp_port: crate::protocol::DEFAULT_UDP_TUNNEL_PORT,
            proxy_port: crate::protocol::DEFAULT_PROXY_PORT,
        }
    }
}

/// Live upstream network handle and DNS list updated dynamically by Android NetworkCallback.
pub struct LiveUpstreamNet {
    pub net_handle: AtomicU64,
    dns_servers: RwLock<Vec<SocketAddr>>,
}

impl LiveUpstreamNet {
    pub fn new(net_handle: u64, dns_servers: Vec<SocketAddr>) -> Self {
        Self {
            net_handle: AtomicU64::new(net_handle),
            dns_servers: RwLock::new(Self::normalize_dns(dns_servers)),
        }
    }

    pub fn handle(&self) -> u64 {
        self.net_handle.load(Ordering::Relaxed)
    }

    pub fn dns_list(&self) -> Vec<SocketAddr> {
        self.dns_servers
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| Self::normalize_dns(Vec::new()))
    }

    pub fn update(&self, net_handle: u64, dns_servers: Vec<SocketAddr>) -> bool {
        let normalized = Self::normalize_dns(dns_servers);
        let prev_handle = self.net_handle.swap(net_handle, Ordering::Relaxed);
        let mut dns_changed = false;
        if let Ok(mut guard) = self.dns_servers.write() {
            if *guard != normalized {
                *guard = normalized;
                dns_changed = true;
            }
        }
        prev_handle != net_handle || dns_changed
    }

    fn normalize_dns(mut dns: Vec<SocketAddr>) -> Vec<SocketAddr> {
        let fallback_8888 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53);
        let fallback_1111 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
        if !dns.contains(&fallback_8888) {
            dns.push(fallback_8888);
        }
        if !dns.contains(&fallback_1111) {
            dns.push(fallback_1111);
        }
        dns
    }
}

#[derive(Clone)]
enum UdpReplySink {
    DirectUdp {
        host_sock: Arc<UdpSocket>,
        client_addr: SocketAddr,
    },
    TcpStream {
        tx: mpsc::Sender<Vec<u8>>,
    },
}

impl UdpReplySink {
    async fn send_encoded(&self, frame_bytes: Vec<u8>) {
        match self {
            UdpReplySink::DirectUdp {
                host_sock,
                client_addr,
            } => {
                let _ = host_sock.send_to(&frame_bytes, *client_addr).await;
            }
            UdpReplySink::TcpStream { tx } => {
                let _ = tx.try_send(frame_bytes);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    sink_id: u64,
    client_src_port: u16,
}

struct SharedHostCtx {
    live_net: Arc<LiveUpstreamNet>,
    stats: Arc<EngineStats>,
    policy: Arc<PolicyEngine>,
    udp_flows: Mutex<HashMap<FlowKey, Arc<UdpSocket>>>,
    known_clients: Mutex<HashSet<IpAddr>>,
    dns_cache: Mutex<HashMap<String, (Ipv4Addr, Instant)>>,
}

impl SharedHostCtx {
    fn note_client_ip(&self, ip: IpAddr) {
        if let Ok(mut guard) = self.known_clients.lock() {
            if guard.insert(ip) {
                self.stats
                    .connected_clients
                    .store(guard.len() as u64, Ordering::Relaxed);
                self.stats.log(format!("عميل متصل بالنفق: {}", ip));
            }
        }
    }
}

async fn bind_tcp_with_retry(port: u16) -> io::Result<TcpListener> {
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    for attempt in 0..15 {
        match TcpListener::bind(addr).await {
            Ok(listener) => return Ok(listener),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && attempt < 14 => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => return Err(e),
        }
    }
    TcpListener::bind(addr).await
}

async fn bind_udp_with_retry(port: u16) -> io::Result<UdpSocket> {
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    for attempt in 0..15 {
        match UdpSocket::bind(addr).await {
            Ok(sock) => return Ok(sock),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && attempt < 14 => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => return Err(e),
        }
    }
    UdpSocket::bind(addr).await
}

/// Run the Host Engine until `shutdown_rx` signals `true`.
pub async fn run_host_server(
    cfg: HostConfig,
    live_net: Arc<LiveUpstreamNet>,
    stats: Arc<EngineStats>,
    policy: Arc<PolicyEngine>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let my_gen = stats.host_generation.fetch_add(1, Ordering::SeqCst) + 1;
    let tcp_listener = bind_tcp_with_retry(cfg.tcp_port).await?;
    let udp_listener = Arc::new(bind_udp_with_retry(cfg.udp_port).await?);
    let proxy_listener = if cfg.proxy_port > 0 {
        bind_tcp_with_retry(cfg.proxy_port).await.ok()
    } else {
        None
    };

    stats.reset_counters();
    stats.host_running.store(true, Ordering::SeqCst);
    stats.log(format!(
        "محرك المضيف نشط (TCP:{} | UDP:{} | Proxy:{} | Handle:{} | DNS:{:?})",
        cfg.tcp_port,
        cfg.udp_port,
        cfg.proxy_port,
        live_net.handle(),
        live_net.dns_list()
    ));

    let ctx = Arc::new(SharedHostCtx {
        live_net: live_net.clone(),
        stats: stats.clone(),
        policy,
        udp_flows: Mutex::new(HashMap::new()),
        known_clients: Mutex::new(HashSet::new()),
        dns_cache: Mutex::new(HashMap::new()),
    });

    // Spawn Fast-Path UDP Relay Loop (WhatsApp/Telegram VoIP + Google QUIC HTTP/3)
    let udp_ctx = ctx.clone();
    let udp_sock_loop = udp_listener.clone();
    let mut udp_shutdown = shutdown_rx.clone();
    let udp_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            tokio::select! {
                _ = udp_shutdown.changed() => {
                    if *udp_shutdown.borrow() {
                        break;
                    }
                }
                res = udp_sock_loop.recv_from(&mut buf) => {
                    let Ok((n, client_addr)) = res else { continue; };
                    let Some(frame) = UdpTunnelFrame::decode(&buf[..n]) else { continue; };
                    udp_ctx.note_client_ip(client_addr.ip());

                    if frame.frame_type == UDP_FRAME_PING {
                        let pong = UdpTunnelFrame::encode_pong(frame.client_src_port);
                        let _ = udp_sock_loop.send_to(&pong, client_addr).await;
                        continue;
                    }
                    if frame.frame_type != UDP_FRAME_DATA {
                        continue;
                    }

                    let sink_id = hash_socket_addr(client_addr);
                    let sink = UdpReplySink::DirectUdp {
                        host_sock: udp_sock_loop.clone(),
                        client_addr,
                    };
                    dispatch_client_udp_datagram(
                        udp_ctx.clone(),
                        sink_id,
                        sink,
                        frame,
                        udp_shutdown.clone(),
                    );
                }
            }
        }
    });

    // Spawn Upstream Wi-Fi Radio & Voucher Session Keepalive Task (every 18s)
    // Prevents Android Wi-Fi STA power-save dormancy and MikroTik idle-timeout disconnection.
    let ka_ctx = ctx.clone();
    let mut ka_shutdown = shutdown_rx.clone();
    let keepalive_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(18));
        interval.tick().await; // skip immediate first tick
        loop {
            tokio::select! {
                _ = ka_shutdown.changed() => {
                    if *ka_shutdown.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    let net_handle = ka_ctx.live_net.handle();
                    if let (Some(dns_server), Some(query)) = (
                        ka_ctx.live_net.dns_list().first().copied(),
                        build_dns_a_query("gstatic.com", 0x4D57),
                    ) {
                        if let Ok(sock) = bind_protected_udp(
                            SocketAddr::from(([0, 0, 0, 0], 0)),
                            net_handle,
                            None,
                        ) {
                            if sock.send_to(&query, dns_server).await.is_ok() {
                                let mut rbuf = [0u8; 256];
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(1500),
                                    sock.recv_from(&mut rbuf),
                                )
                                .await;
                            }
                        }
                    }
                }
            }
        }
    });

    // Dual-Protocol Proxy listener on :8282 (HTTP + HTTPS CONNECT + SOCKS5 + /pac)
    let proxy_task = if let Some(plistener) = proxy_listener {
        let pctx = ctx.clone();
        let mut p_shutdown = shutdown_rx.clone();
        Some(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = p_shutdown.changed() => {
                        if *p_shutdown.borrow() {
                            break;
                        }
                    }
                    accept_res = plistener.accept() => {
                        let Ok((stream, peer)) = accept_res else { continue; };
                        let _ = stream.set_nodelay(true);
                        pctx.note_client_ip(peer.ip());
                        let c = pctx.clone();
                        let s_rx = p_shutdown.clone();
                        tokio::spawn(async move {
                            let _ = handle_standard_proxy_client(c, stream, s_rx).await;
                        });
                    }
                }
            }
        }))
    } else {
        None
    };

    // Main TCP Tunnel Accept Loop (:9050)
    let mut next_tcp_sink_id: u64 = 1_000_000;
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accept_res = tcp_listener.accept() => {
                let Ok((stream, peer)) = accept_res else { continue; };
                let _ = stream.set_nodelay(true);
                ctx.note_client_ip(peer.ip());
                next_tcp_sink_id = next_tcp_sink_id.wrapping_add(1);
                let sink_id = next_tcp_sink_id;
                let c = ctx.clone();
                let s_rx = shutdown_rx.clone();
                tokio::spawn(async move {
                    let _ = handle_tunnel_tcp_client(c, stream, sink_id, s_rx).await;
                });
            }
        }
    }

    drop(tcp_listener);
    drop(udp_listener);
    udp_task.abort();
    keepalive_task.abort();
    if let Some(t) = proxy_task {
        t.abort();
        let _ = t.await;
    }
    let _ = udp_task.await;
    let _ = keepalive_task.await;
    if stats.host_generation.load(Ordering::SeqCst) == my_gen {
        stats.host_running.store(false, Ordering::SeqCst);
        stats.log("تم إيقاف محرك المضيف Rust");
    }
    Ok(())
}

fn hash_socket_addr(addr: SocketAddr) -> u64 {
    match addr {
        SocketAddr::V4(v4) => {
            let ip_u32 = u32::from(*v4.ip()) as u64;
            (ip_u32 << 16) | (v4.port() as u64)
        }
        SocketAddr::V6(v6) => {
            let segs = v6.ip().segments();
            ((segs[6] as u64) << 32) | ((segs[7] as u64) << 16) | (v6.port() as u64)
        }
    }
}

async fn connect_upstream_tcp(
    ctx: &Arc<SharedHostCtx>,
    target: SocketAddr,
) -> io::Result<TcpStream> {
    match connect_protected_tcp_with_retry(
        target,
        &ctx.live_net.net_handle,
        None,
        Duration::from_secs(20),
        1,
    )
    .await
    {
        Ok(s) => Ok(s),
        Err(e) => {
            ctx.stats
                .log_throttled(5, format!("فشل اتصال خارجي {}: {}", target, e));
            Err(e)
        }
    }
}

async fn handle_tunnel_tcp_client(
    ctx: Arc<SharedHostCtx>,
    mut stream: TcpStream,
    sink_id: u64,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut hdr = [0u8; 3];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut hdr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Handshake read timeout"))??;

    if hdr[0..2] != MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Bad tunnel magic"));
    }

    match hdr[2] {
        CMD_HEALTH_PING => {
            stream.write_all(&[STATUS_OK]).await?;
            stream.flush().await?;
            Ok(())
        }
        CMD_TCP_CONNECT => {
            let mut target_buf = [0u8; 6];
            stream.read_exact(&mut target_buf).await?;
            let dst_ip = Ipv4Addr::new(target_buf[0], target_buf[1], target_buf[2], target_buf[3]);
            let dst_port = u16::from_be_bytes([target_buf[4], target_buf[5]]);
            let target = SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port));

            let remote = match connect_upstream_tcp(&ctx, target).await {
                Ok(s) => s,
                Err(_) => {
                    let _ = stream.write_all(&[STATUS_CONNECT_ERR]).await;
                    return Ok(());
                }
            };

            stream.write_all(&[STATUS_OK]).await?;
            stream.flush().await?;

            ctx.stats.tcp_active.fetch_add(1, Ordering::Relaxed);
            ctx.stats.tcp_total.fetch_add(1, Ordering::Relaxed);

            let res = relay_bidirectional_tcp(ctx.clone(), stream, remote, &mut shutdown_rx).await;
            ctx.stats.tcp_active.fetch_sub(1, Ordering::Relaxed);
            res
        }
        CMD_UDP_OVER_TCP => {
            let (mut reader, mut writer) = stream.into_split();
            let (tx, mut rx) = mpsc::channel::<Vec<u8>>(512);
            let sink = UdpReplySink::TcpStream { tx };

            let mut writer_shutdown = shutdown_rx.clone();
            let writer_task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = writer_shutdown.changed() => {
                            if *writer_shutdown.borrow() {
                                break;
                            }
                        }
                        maybe_pkt = rx.recv() => {
                            let Some(pkt) = maybe_pkt else { break; };
                            if writer.write_all(&pkt).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });

            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    frame_res = read_udp_frame_over_tcp(&mut reader) => {
                        let Ok(frame) = frame_res else { break; };
                        if frame.frame_type == UDP_FRAME_PING {
                            let pong = UdpTunnelFrame::encode_pong(frame.client_src_port).to_vec();
                            sink.send_encoded(pong).await;
                        } else if frame.frame_type == UDP_FRAME_DATA {
                            dispatch_client_udp_datagram(
                                ctx.clone(),
                                sink_id,
                                sink.clone(),
                                frame,
                                shutdown_rx.clone(),
                            );
                        }
                    }
                }
            }

            writer_task.abort();
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Independent half-close-safe bidirectional TCP relay so closing the client write half
/// never aborts active image/file downloads arriving from the upstream server.
async fn relay_bidirectional_tcp(
    ctx: Arc<SharedHostCtx>,
    mut client: TcpStream,
    mut remote: TcpStream,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> io::Result<()> {
    let (mut c_read, mut c_write) = client.split();
    let (mut r_read, mut r_write) = remote.split();

    let stats_up = ctx.stats.clone();
    let policy_up = ctx.policy.clone();

    let mut up_fut = Box::pin(async {
        let mut buf = vec![0u8; 64 * 1024];
        let mut first_packet = true;
        loop {
            let n = match tokio::time::timeout(Duration::from_secs(600), c_read.read(&mut buf)).await {
                Ok(Ok(n)) => n,
                _ => {
                    let _ = r_write.shutdown().await;
                    break;
                }
            };
            if n == 0 {
                let _ = r_write.shutdown().await;
                break;
            }
            if first_packet {
                first_packet = false;
                if let Some(sni) = extract_tls_sni(&buf[..n]) {
                    stats_up.record_domain(&sni);
                    if policy_up.is_domain_blocked(&sni) {
                        stats_up.blocked_requests.fetch_add(1, Ordering::Relaxed);
                        stats_up.log(format!("حظر نطاق TLS SNI: {}", sni));
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "Blocked SNI",
                        ));
                    }
                }
            }
            stats_up.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
            if r_write.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        Ok::<(), io::Error>(())
    });

    let stats_down = ctx.stats.clone();
    let mut down_fut = Box::pin(async {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = match tokio::time::timeout(Duration::from_secs(600), r_read.read(&mut buf)).await {
                Ok(Ok(n)) => n,
                _ => {
                    let _ = c_write.flush().await;
                    let _ = c_write.shutdown().await;
                    break;
                }
            };
            if n == 0 {
                let _ = c_write.flush().await;
                let _ = c_write.shutdown().await;
                break;
            }
            stats_down.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
            if c_write.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        Ok::<(), io::Error>(())
    });

    tokio::select! {
        _ = shutdown_rx.changed() => Ok(()),
        res = &mut up_fut => {
            if res.is_err() {
                return res;
            }
            tokio::select! {
                _ = shutdown_rx.changed() => Ok(()),
                _ = &mut down_fut => Ok(()),
            }
        }
        _ = &mut down_fut => {
            tokio::select! {
                _ = shutdown_rx.changed() => Ok(()),
                _ = tokio::time::timeout(Duration::from_secs(15), &mut up_fut) => Ok(()),
            }
        }
    }
}

/// Dispatch a client UDP datagram:
/// - Port 53 -> Smart Voucher-Aware DNS Resolver (queries MikroTik/Router DNS + TCP:53 fallback!)
/// - All other ports -> Endpoint-Independent Mapping (Full-Cone) UDP NAT flow (VoIP STUN/RTP & QUIC)
fn dispatch_client_udp_datagram(
    ctx: Arc<SharedHostCtx>,
    sink_id: u64,
    sink: UdpReplySink,
    frame: UdpTunnelFrame,
    shutdown_rx: watch::Receiver<bool>,
) {
    ctx.stats.udp_packets_tx.fetch_add(1, Ordering::Relaxed);
    ctx.stats
        .bytes_up
        .fetch_add(frame.payload.len() as u64, Ordering::Relaxed);

    if frame.peer_port == 53 {
        tokio::spawn(async move {
            handle_smart_dns_query(ctx, sink, frame).await;
        });
        return;
    }

    let key = FlowKey {
        sink_id,
        client_src_port: frame.client_src_port,
    };

    let existing_sock = ctx
        .udp_flows
        .lock()
        .ok()
        .and_then(|g| g.get(&key).cloned());

    let outbound_sock = match existing_sock {
        Some(s) => s,
        None => {
            let Ok(new_sock) = bind_protected_udp(
                SocketAddr::from(([0, 0, 0, 0], 0)),
                ctx.live_net.handle(),
                None,
            ) else {
                return;
            };
            let arc_sock = Arc::new(new_sock);
            if let Ok(mut guard) = ctx.udp_flows.lock() {
                guard.insert(key, arc_sock.clone());
                ctx.stats
                    .udp_flows_active
                    .store(guard.len() as u64, Ordering::Relaxed);
            }

            // Spawn Full-Cone UDP Receiver Loop for this client source port (64KB buffer for QUIC)
            let rx_sock = arc_sock.clone();
            let rx_ctx = ctx.clone();
            let rx_sink = sink;
            let mut rx_shutdown = shutdown_rx;
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    tokio::select! {
                        _ = rx_shutdown.changed() => {
                            if *rx_shutdown.borrow() {
                                break;
                            }
                        }
                        recv_res = tokio::time::timeout(Duration::from_secs(180), rx_sock.recv_from(&mut buf)) => {
                            let Ok(Ok((n, remote_addr))) = recv_res else {
                                break;
                            };
                            let SocketAddr::V4(remote_v4) = remote_addr else {
                                continue;
                            };
                            rx_ctx.stats.udp_packets_rx.fetch_add(1, Ordering::Relaxed);
                            rx_ctx.stats.bytes_down.fetch_add(n as u64, Ordering::Relaxed);

                            let encoded = UdpTunnelFrame::encode_data(
                                key.client_src_port,
                                *remote_v4.ip(),
                                remote_v4.port(),
                                &buf[..n],
                            );
                            rx_sink.send_encoded(encoded).await;
                        }
                    }
                }
                if let Ok(mut guard) = rx_ctx.udp_flows.lock() {
                    guard.remove(&key);
                    rx_ctx
                        .stats
                        .udp_flows_active
                        .store(guard.len() as u64, Ordering::Relaxed);
                }
            });

            arc_sock
        }
    };

    let dst = SocketAddr::V4(SocketAddrV4::new(frame.peer_ip, frame.peer_port));
    tokio::spawn(async move {
        let _ = outbound_sock.send_to(&frame.payload, dst).await;
    });
}

async fn try_udp_dns_query(
    dns_server: SocketAddr,
    net_handle: u64,
    query: &[u8],
) -> Option<Vec<u8>> {
    let sock = bind_protected_udp(SocketAddr::from(([0, 0, 0, 0], 0)), net_handle, None).ok()?;
    sock.send_to(query, dns_server).await.ok()?;
    let mut rbuf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_millis(1500), sock.recv_from(&mut rbuf))
        .await
        .ok()?
        .ok()?;
    (n >= 12).then(|| rbuf[..n].to_vec())
}

async fn try_tcp_dns_query(
    dns_server: SocketAddr,
    net_handle: u64,
    query: &[u8],
) -> Option<Vec<u8>> {
    let mut tcp = connect_protected_tcp(
        dns_server,
        net_handle,
        None,
        Duration::from_millis(2000),
    )
    .await
    .ok()?;
    let qlen = (query.len() as u16).to_be_bytes();
    tcp.write_all(&qlen).await.ok()?;
    tcp.write_all(query).await.ok()?;
    tcp.flush().await.ok()?;
    let mut len_buf = [0u8; 2];
    tokio::time::timeout(Duration::from_millis(2000), tcp.read_exact(&mut len_buf))
        .await
        .ok()?
        .ok()?;
    let rlen = u16::from_be_bytes(len_buf) as usize;
    if !(12..=4096).contains(&rlen) {
        return None;
    }
    let mut rbuf = vec![0u8; rlen];
    tokio::time::timeout(Duration::from_millis(2000), tcp.read_exact(&mut rbuf))
        .await
        .ok()?
        .ok()?;
    Some(rbuf)
}

/// Forward raw wire DNS query over live upstream network (UDP:53 then OS-default UDP:53, then TCP:53 fallback).
async fn forward_raw_dns_query(live_net: &LiveUpstreamNet, query: &[u8]) -> Option<Vec<u8>> {
    let net_handle = live_net.handle();
    let dns_servers = live_net.dns_list();

    for &dns_server in &dns_servers {
        if let Some(resp) = try_udp_dns_query(dns_server, net_handle, query).await {
            return Some(resp);
        }
    }

    if net_handle != 0 {
        for &dns_server in dns_servers.iter().take(2) {
            if let Some(resp) = try_udp_dns_query(dns_server, 0, query).await {
                return Some(resp);
            }
        }
    }

    // Fallback: DNS-over-TCP (RFC 1035 Section 4.2.2) in case voucher router drops UDP:53
    for &dns_server in dns_servers.iter().take(2) {
        if let Some(resp) = try_tcp_dns_query(dns_server, net_handle, query).await {
            return Some(resp);
        }
    }

    if net_handle != 0 {
        for &dns_server in dns_servers.iter().take(2) {
            if let Some(resp) = try_tcp_dns_query(dns_server, 0, query).await {
                return Some(resp);
            }
        }
    }
    None
}

async fn handle_smart_dns_query(
    ctx: Arc<SharedHostCtx>,
    sink: UdpReplySink,
    frame: UdpTunnelFrame,
) {
    ctx.stats.dns_queries.fetch_add(1, Ordering::Relaxed);

    if let Some(qname) = extract_dns_qname(&frame.payload) {
        ctx.stats.record_domain(&qname);
        if ctx.policy.is_domain_blocked(&qname) {
            ctx.stats.blocked_requests.fetch_add(1, Ordering::Relaxed);
            ctx.stats.log(format!("حظر DNS: {}", qname));
            if let Some(nxdomain) = build_dns_nxdomain_reply(&frame.payload) {
                let encoded = UdpTunnelFrame::encode_data(
                    frame.client_src_port,
                    frame.peer_ip,
                    frame.peer_port,
                    &nxdomain,
                );
                sink.send_encoded(encoded).await;
            }
            return;
        }
    }

    if let Some(resp) = forward_raw_dns_query(&ctx.live_net, &frame.payload).await {
        ctx.stats.udp_packets_rx.fetch_add(1, Ordering::Relaxed);
        ctx.stats
            .bytes_down
            .fetch_add(resp.len() as u64, Ordering::Relaxed);
        let encoded = UdpTunnelFrame::encode_data(
            frame.client_src_port,
            frame.peer_ip,
            frame.peer_port,
            &resp,
        );
        sink.send_encoded(encoded).await;
    } else {
        ctx.stats.log_throttled(
            5,
            format!("تعذر حل DNS عبر الشبكة (Handle:{})", ctx.live_net.handle()),
        );
    }
}

/// Resolve domain to IPv4 through the Voucher Router's DNS + upstream net_handle first,
/// avoiding Android's `getaddrinfo` failures on captive-portal/unvalidated networks.
async fn resolve_domain_ipv4_smart(
    ctx: &Arc<SharedHostCtx>,
    host: &str,
    port: u16,
) -> io::Result<SocketAddr> {
    let clean = host.trim().trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = clean.parse::<Ipv4Addr>() {
        return Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)));
    }
    // Fail fast on IPv6 literals so browsers/Antigravity Happy Eyeballs switches to IPv4 immediately
    // instead of stalling 6-10s querying A records for an IPv6 string.
    if clean.parse::<Ipv6Addr>().is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "IPv6 literal not supported on IPv4-only upstream",
        ));
    }

    let key = clean.to_ascii_lowercase();
    if key == "localhost" {
        return Ok(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)));
    }
    if let Ok(guard) = ctx.dns_cache.lock() {
        if let Some((ip, ts)) = guard.get(&key) {
            if ts.elapsed() < Duration::from_secs(120) {
                return Ok(SocketAddr::V4(SocketAddrV4::new(*ip, port)));
            }
        }
    }

    let tx_id = DNS_TX_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    if let Some(query) = build_dns_a_query(&key, tx_id) {
        if let Some(resp) = forward_raw_dns_query(&ctx.live_net, &query).await {
            if let Some(ip) = parse_dns_first_ipv4(&resp) {
                if let Ok(mut guard) = ctx.dns_cache.lock() {
                    if guard.len() > 512 {
                        guard.clear();
                    }
                    guard.insert(key, (ip, Instant::now()));
                }
                return Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)));
            }
        }
    }

    // Fallback to OS resolver (e.g. for localhost or /etc/hosts)
    let resolved = tokio::net::lookup_host((clean.to_string(), port))
        .await?
        .find(|a| a.is_ipv4())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "DNS lookup failed"))?;
    Ok(resolved)
}

fn build_dns_nxdomain_reply(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut resp = query.to_vec();
    resp[2] = 0x81; // QR=1, RD=1
    resp[3] = 0x83; // RA=1, RCODE=3 (NXDOMAIN)
    Some(resp)
}

/// Dual-protocol SOCKS5 + HTTP CONNECT + Plain HTTP + `/pac` proxy on `:8282`
/// (Powers Laptop browsers, Windows NCSI, Antigravity IDE, and Telegram Desktop).
async fn handle_standard_proxy_client(
    ctx: Arc<SharedHostCtx>,
    mut stream: TcpStream,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut first = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(15), stream.peek(&mut first))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Proxy peek timeout"))??;

    if first[0] == 0x05 {
        // SOCKS5 (RFC 1928) — supports CONNECT (0x01) + UDP ASSOCIATE (0x03)
        let mut greeting = [0u8; 2];
        stream.read_exact(&mut greeting).await?;
        let nmethods = greeting[1] as usize;
        let mut methods = vec![0u8; nmethods];
        stream.read_exact(&mut methods).await?;
        if !methods.contains(&0x00) {
            let _ = stream.write_all(&[0x05, 0xFF]).await;
            let _ = stream.flush().await;
            return Ok(());
        }
        stream.write_all(&[0x05, 0x00]).await?; // NO AUTH
        stream.flush().await?;

        let mut req_hdr = [0u8; 4];
        stream.read_exact(&mut req_hdr).await?;
        let cmd = req_hdr[1];

        // CMD = 0x03 (UDP ASSOCIATE) — powers Telegram Desktop voice/video calls & SOCKS5 UDP clients
        if cmd == 0x03 {
            match req_hdr[3] {
                0x01 => {
                    let mut skip = [0u8; 6];
                    stream.read_exact(&mut skip).await?;
                }
                0x03 => {
                    let mut dlen = [0u8; 1];
                    stream.read_exact(&mut dlen).await?;
                    let mut skip = vec![0u8; dlen[0] as usize + 2];
                    stream.read_exact(&mut skip).await?;
                }
                0x04 => {
                    let mut skip = [0u8; 18];
                    stream.read_exact(&mut skip).await?;
                }
                _ => {
                    let _ = stream
                        .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return Ok(());
                }
            }
            return handle_socks5_udp_associate(ctx, stream, shutdown_rx).await;
        }

        if cmd != 0x01 {
            let _ = stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
        let target_addr = match req_hdr[3] {
            0x01 => {
                let mut ip_port = [0u8; 6];
                stream.read_exact(&mut ip_port).await?;
                let ip = Ipv4Addr::new(ip_port[0], ip_port[1], ip_port[2], ip_port[3]);
                let port = u16::from_be_bytes([ip_port[4], ip_port[5]]);
                SocketAddr::V4(SocketAddrV4::new(ip, port))
            }
            0x03 => {
                let mut dlen = [0u8; 1];
                stream.read_exact(&mut dlen).await?;
                let mut domain_bytes = vec![0u8; dlen[0] as usize];
                stream.read_exact(&mut domain_bytes).await?;
                let mut pbuf = [0u8; 2];
                stream.read_exact(&mut pbuf).await?;
                let port = u16::from_be_bytes(pbuf);
                let host = String::from_utf8_lossy(&domain_bytes).to_string();
                ctx.stats.record_domain(&host);
                if ctx.policy.is_domain_blocked(&host) {
                    ctx.stats.blocked_requests.fetch_add(1, Ordering::Relaxed);
                    // RFC 1928: 0x02 = Connection not allowed by ruleset
                    let _ = stream
                        .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return Ok(());
                }
                match resolve_domain_ipv4_smart(&ctx, &host, port).await {
                    Ok(addr) => addr,
                    Err(_) => {
                        let _ = stream
                            .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await;
                        return Ok(());
                    }
                }
            }
            0x04 => {
                // Consume IPv6 address (16B) + port (2B) and reply 0x08 (Address type not supported)
                // so Antigravity / Chrome / Edge Happy Eyeballs immediately falls back to IPv4!
                let mut ipv6_port = [0u8; 18];
                let _ = stream.read_exact(&mut ipv6_port).await;
                let _ = stream
                    .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Ok(());
            }
            _ => {
                let _ = stream
                    .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Ok(());
            }
        };

        let remote = match connect_upstream_tcp(&ctx, target_addr).await {
            Ok(r) => r,
            Err(_) => {
                let _ = stream
                    .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Ok(());
            }
        };

        stream
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        stream.flush().await?;
        ctx.stats.tcp_active.fetch_add(1, Ordering::Relaxed);
        ctx.stats.tcp_total.fetch_add(1, Ordering::Relaxed);
        let res = relay_bidirectional_tcp(ctx.clone(), stream, remote, &mut shutdown_rx).await;
        ctx.stats.tcp_active.fetch_sub(1, Ordering::Relaxed);
        res
    } else {
        // HTTP CONNECT + Plain HTTP + /pac
        let mut req_buf = Vec::with_capacity(2048);
        let mut tmp = [0u8; 2048];
        let hdr_end = loop {
            if let Some(pos) = find_crlfcrlf(&req_buf) {
                break pos;
            }
            if req_buf.len() >= 32 * 1024 {
                let _ = stream
                    .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n")
                    .await;
                return Ok(());
            }
            let n = match tokio::time::timeout(Duration::from_secs(15), stream.read(&mut tmp)).await {
                Ok(Ok(n)) if n > 0 => n,
                _ => return Ok(()),
            };
            req_buf.extend_from_slice(&tmp[..n]);
        };

        let header_str = String::from_utf8_lossy(&req_buf[..hdr_end]).to_string();
        let leftover_body = &req_buf[hdr_end + 4..];

        let mut lines = header_str.split("\r\n");
        let first_line = lines.next().unwrap_or("");
        let parts: Vec<&str> = first_line.split_whitespace().collect();
        if parts.len() < 2 {
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            return Ok(());
        }
        let method = parts[0];
        let target = parts[1];
        let version = parts.get(2).copied().unwrap_or("HTTP/1.1");

        let header_lines: Vec<&str> = lines.collect();
        let host_header = header_lines
            .iter()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim().eq_ignore_ascii_case("host").then(|| v.trim())
            });

        // 1. Serve DNS-free PAC Auto-Config if requested directly (/pac or /wpad.dat).
        //    CRITICAL: Never use `isInNet(host, ...)` in PAC — Microsoft Edge / WinHTTP runs a
        //    blocking local DNS lookup for `isInNet`, which stalls/fails on Wi-Fi Direct where
        //    Windows has no upstream DNS! Pure string checks (`shExpMatch`) require zero DNS.
        if method.eq_ignore_ascii_case("GET")
            && (target == "/pac" || target == "/wpad.dat" || target.starts_with("/pac?"))
        {
            let proxy_host = host_header
                .map(|h| h.trim())
                .filter(|h| !h.is_empty())
                .unwrap_or("192.168.49.1:8282");
            let pac_body = format!(
                r#"function FindProxyForURL(url, host) {{
  if (isPlainHostName(host) || host == "localhost" || shExpMatch(host, "*.local") || shExpMatch(host, "127.*") || shExpMatch(host, "192.168.*") || shExpMatch(host, "10.*") || shExpMatch(host, "172.16.*") || shExpMatch(host, "172.17.*") || shExpMatch(host, "172.18.*") || shExpMatch(host, "172.19.*") || shExpMatch(host, "172.2?.*") || shExpMatch(host, "172.30.*") || shExpMatch(host, "172.31.*")) return "DIRECT";
  return "PROXY {}";
}}
"#,
                proxy_host
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: {}\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n{}",
                pac_body.len(),
                pac_body
            );
            stream.write_all(resp.as_bytes()).await?;
            stream.flush().await?;
            return Ok(());
        }

        // 2. HTTPS / WebSocket / HTTP2 / gRPC Tunneling via HTTP CONNECT
        if method.eq_ignore_ascii_case("CONNECT") {
            let Some((host, port)) = split_host_port(target, 443) else {
                let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
                return Ok(());
            };
            ctx.stats.record_domain(&host);
            if ctx.policy.is_domain_blocked(&host) {
                ctx.stats.blocked_requests.fetch_add(1, Ordering::Relaxed);
                let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
                return Ok(());
            }
            let target_addr = match resolve_domain_ipv4_smart(&ctx, &host, port).await {
                Ok(a) => a,
                Err(_) => {
                    let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return Ok(());
                }
            };
            let mut remote = match connect_upstream_tcp(&ctx, target_addr).await {
                Ok(r) => r,
                Err(_) => {
                    let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return Ok(());
                }
            };
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            stream.flush().await?;
            if !leftover_body.is_empty() {
                remote.write_all(leftover_body).await?;
                remote.flush().await?;
            }
            ctx.stats.tcp_active.fetch_add(1, Ordering::Relaxed);
            ctx.stats.tcp_total.fetch_add(1, Ordering::Relaxed);
            let res = relay_bidirectional_tcp(ctx.clone(), stream, remote, &mut shutdown_rx).await;
            ctx.stats.tcp_active.fetch_sub(1, Ordering::Relaxed);
            return res;
        }

        // 3. Plain HTTP Forward Proxy (Windows NCSI, OCSP cert checks, WebSocket upgrades, plain HTTP)
        let Some((host, port, origin_path)) = parse_plain_http_target(target, host_header) else {
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            return Ok(());
        };
        ctx.stats.record_domain(&host);
        if ctx.policy.is_domain_blocked(&host) {
            ctx.stats.blocked_requests.fetch_add(1, Ordering::Relaxed);
            let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
            return Ok(());
        }

        let target_addr = match resolve_domain_ipv4_smart(&ctx, &host, port).await {
            Ok(a) => a,
            Err(_) => {
                let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                return Ok(());
            }
        };
        let mut remote = match connect_upstream_tcp(&ctx, target_addr).await {
            Ok(r) => r,
            Err(_) => {
                let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                return Ok(());
            }
        };

        let is_upgrade = header_lines.iter().any(|l| {
            l.split_once(':')
                .map(|(k, _)| k.trim().eq_ignore_ascii_case("upgrade"))
                .unwrap_or(false)
        });

        let mut rebuilt = String::with_capacity(header_str.len() + 64);
        rebuilt.push_str(&format!("{} {} {}\r\n", method, origin_path, version));
        let mut has_host = false;
        for line in header_lines {
            if let Some((k, _)) = line.split_once(':') {
                let k_trim = k.trim();
                if k_trim.eq_ignore_ascii_case("proxy-connection")
                    || k_trim.eq_ignore_ascii_case("proxy-authorization")
                    || (!is_upgrade && k_trim.eq_ignore_ascii_case("connection"))
                {
                    continue;
                }
                if k_trim.eq_ignore_ascii_case("host") {
                    has_host = true;
                }
            }
            rebuilt.push_str(line);
            rebuilt.push_str("\r\n");
        }
        if !has_host {
            if port == 80 {
                rebuilt.push_str(&format!("Host: {}\r\n", host));
            } else {
                rebuilt.push_str(&format!("Host: {}:{}\r\n", host, port));
            }
        }
        if !is_upgrade {
            rebuilt.push_str("Connection: close\r\n");
        }
        rebuilt.push_str("\r\n");

        remote.write_all(rebuilt.as_bytes()).await?;
        if !leftover_body.is_empty() {
            remote.write_all(leftover_body).await?;
        }
        remote.flush().await?;

        ctx.stats.tcp_active.fetch_add(1, Ordering::Relaxed);
        ctx.stats.tcp_total.fetch_add(1, Ordering::Relaxed);
        let res = relay_bidirectional_tcp(ctx.clone(), stream, remote, &mut shutdown_rx).await;
        ctx.stats.tcp_active.fetch_sub(1, Ordering::Relaxed);
        res
    }
}

/// RFC 1928 SOCKS5 `UDP ASSOCIATE` relay for Telegram Desktop VoIP and SOCKS5-UDP clients.
async fn handle_socks5_udp_associate(
    ctx: Arc<SharedHostCtx>,
    mut tcp_ctrl: TcpStream,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let lan_ip = match tcp_ctrl.local_addr()?.ip() {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => Ipv4Addr::new(192, 168, 49, 1),
    };
    let lan_udp = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 0))).await?;
    let lan_port = lan_udp.local_addr()?.port();

    let upstream_udp = bind_protected_udp(
        SocketAddr::from(([0, 0, 0, 0], 0)),
        ctx.live_net.handle(),
        None,
    )?;

    let mut reply = [0u8; 10];
    reply[0] = 0x05;
    reply[1] = 0x00;
    reply[2] = 0x00;
    reply[3] = 0x01;
    reply[4..8].copy_from_slice(&lan_ip.octets());
    reply[8..10].copy_from_slice(&lan_port.to_be_bytes());
    tcp_ctrl.write_all(&reply).await?;
    tcp_ctrl.flush().await?;

    let mut lan_buf = vec![0u8; 65536];
    let mut up_buf = vec![0u8; 65536];
    let mut ctrl_buf = [0u8; 64];
    let mut client_udp_addr: Option<SocketAddr> = None;

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            // RFC 1928: UDP association terminates when the TCP control connection closes
            ctrl_res = tcp_ctrl.read(&mut ctrl_buf) => {
                match ctrl_res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            lan_res = lan_udp.recv_from(&mut lan_buf) => {
                let Ok((n, src)) = lan_res else { break; };
                if n < 10 || lan_buf[0] != 0 || lan_buf[1] != 0 || lan_buf[2] != 0 {
                    continue; // Drop malformed or fragmented (FRAG != 0) packets
                }
                client_udp_addr = Some(src);
                let atyp = lan_buf[3];
                let (dst_opt, payload_off) = match atyp {
                    0x01 => {
                        let ip = Ipv4Addr::new(lan_buf[4], lan_buf[5], lan_buf[6], lan_buf[7]);
                        let port = u16::from_be_bytes([lan_buf[8], lan_buf[9]]);
                        (Some(SocketAddr::V4(SocketAddrV4::new(ip, port))), 10)
                    }
                    0x03 => {
                        let dlen = lan_buf[4] as usize;
                        if n < 5 + dlen + 2 {
                            continue;
                        }
                        let host = String::from_utf8_lossy(&lan_buf[5..5 + dlen]).to_string();
                        let port = u16::from_be_bytes([lan_buf[5 + dlen], lan_buf[6 + dlen]]);
                        ctx.stats.record_domain(&host);
                        if ctx.policy.is_domain_blocked(&host) {
                            ctx.stats.blocked_requests.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let resolved = resolve_domain_ipv4_smart(&ctx, &host, port).await.ok();
                        (resolved, 7 + dlen)
                    }
                    _ => (None, n),
                };
                if let Some(dst) = dst_opt {
                    let payload = &lan_buf[payload_off..n];
                    ctx.stats.udp_packets_tx.fetch_add(1, Ordering::Relaxed);
                    ctx.stats.bytes_up.fetch_add(payload.len() as u64, Ordering::Relaxed);
                    let _ = upstream_udp.send_to(payload, dst).await;
                }
            }
            up_res = upstream_udp.recv_from(&mut up_buf) => {
                let Ok((n, remote_addr)) = up_res else { break; };
                let Some(cli_addr) = client_udp_addr else { continue; };
                let SocketAddr::V4(v4) = remote_addr else { continue; };
                ctx.stats.udp_packets_rx.fetch_add(1, Ordering::Relaxed);
                ctx.stats.bytes_down.fetch_add(n as u64, Ordering::Relaxed);

                let mut pkt = Vec::with_capacity(10 + n);
                pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
                pkt.extend_from_slice(&v4.ip().octets());
                pkt.extend_from_slice(&v4.port().to_be_bytes());
                pkt.extend_from_slice(&up_buf[..n]);
                let _ = lan_udp.send_to(&pkt, cli_addr).await;
            }
        }
    }
    Ok(())
}

fn find_crlfcrlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn split_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((h, p_str)) = trimmed.rsplit_once(':') {
        if let Ok(port) = p_str.parse::<u16>() {
            let host = h.trim_matches(|c| c == '[' || c == ']').to_string();
            return (!host.is_empty()).then_some((host, port));
        }
    }
    Some((
        trimmed.trim_matches(|c| c == '[' || c == ']').to_string(),
        default_port,
    ))
}

fn parse_plain_http_target(target: &str, host_header: Option<&str>) -> Option<(String, u16, String)> {
    if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("HTTP://"))
    {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let (host, port) = split_host_port(authority, 80)?;
        return Some((host, port, path.to_string()));
    }
    if target.starts_with('/') {
        let authority = host_header?;
        let (host, port) = split_host_port(authority, 80)?;
        return Some((host, port, target.to_string()));
    }
    None
}
