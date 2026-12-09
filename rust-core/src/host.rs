use crate::ip_packet::{extract_dns_qname, extract_tls_sni};
use crate::net_bind::{bind_protected_udp, connect_protected_tcp};
use crate::policy::PolicyEngine;
use crate::protocol::{
    read_udp_frame_over_tcp, UdpTunnelFrame, CMD_HEALTH_PING, CMD_TCP_CONNECT, CMD_UDP_OVER_TCP,
    MAGIC, STATUS_BLOCKED, STATUS_CONNECT_ERR, STATUS_OK, UDP_FRAME_DATA, UDP_FRAME_PING,
};
use crate::stats::EngineStats;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};

#[derive(Debug, Clone)]
pub struct HostConfig {
    pub tcp_port: u16,
    pub udp_port: u16,
    pub proxy_port: u16,
    pub upstream_net_handle: u64,
    pub upstream_dns: Vec<SocketAddr>,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            tcp_port: crate::protocol::DEFAULT_TCP_TUNNEL_PORT,
            udp_port: crate::protocol::DEFAULT_UDP_TUNNEL_PORT,
            proxy_port: crate::protocol::DEFAULT_PROXY_PORT,
            upstream_net_handle: 0,
            upstream_dns: vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
            ],
        }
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
    cfg: HostConfig,
    stats: Arc<EngineStats>,
    policy: Arc<PolicyEngine>,
    udp_flows: Mutex<HashMap<FlowKey, Arc<UdpSocket>>>,
    known_clients: Mutex<HashSet<IpAddr>>,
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

/// Run the Host Engine until `shutdown_rx` signals `true`.
pub async fn run_host_server(
    mut cfg: HostConfig,
    stats: Arc<EngineStats>,
    policy: Arc<PolicyEngine>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    // Ensure fallback DNS servers are always appended after router's DHCP DNS
    let fallback_8888 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53);
    let fallback_1111 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
    if !cfg.upstream_dns.contains(&fallback_8888) {
        cfg.upstream_dns.push(fallback_8888);
    }
    if !cfg.upstream_dns.contains(&fallback_1111) {
        cfg.upstream_dns.push(fallback_1111);
    }

    let tcp_listener = TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], cfg.tcp_port))).await?;
    let udp_listener = Arc::new(
        UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], cfg.udp_port))).await?,
    );
    let proxy_listener = if cfg.proxy_port > 0 {
        TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], cfg.proxy_port)))
            .await
            .ok()
    } else {
        None
    };

    stats.reset_counters();
    stats.host_running.store(true, Ordering::Relaxed);
    stats.log(format!(
        "تم تشغيل محرك المضيف Rust (TCP:{} | UDP:{} | DNS:{:?})",
        cfg.tcp_port, cfg.udp_port, cfg.upstream_dns
    ));

    let ctx = Arc::new(SharedHostCtx {
        cfg,
        stats: stats.clone(),
        policy,
        udp_flows: Mutex::new(HashMap::new()),
        known_clients: Mutex::new(HashSet::new()),
    });

    // Spawn Fast-Path UDP Relay Loop (for WhatsApp / Telegram STUN/TURN/RTP VoIP & QUIC)
    let udp_ctx = ctx.clone();
    let udp_sock_loop = udp_listener.clone();
    let mut udp_shutdown = shutdown_rx.clone();
    let udp_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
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

    // Optional Standard SOCKS5 + HTTP CONNECT listener on :8282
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
                        pctx.note_client_ip(peer.ip());
                        let c = pctx.clone();
                        tokio::spawn(async move {
                            let _ = handle_standard_proxy_client(c, stream).await;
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

    udp_task.abort();
    if let Some(t) = proxy_task {
        t.abort();
    }
    stats.host_running.store(false, Ordering::Relaxed);
    stats.log("تم إيقاف محرك المضيف Rust");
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

            let remote = match connect_protected_tcp(
                target,
                ctx.cfg.upstream_net_handle,
                None,
                Duration::from_secs(12),
            )
            .await
            {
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
                        if frame.frame_type == UDP_FRAME_DATA {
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

    let up_fut = async {
        let mut buf = vec![0u8; 32 * 1024];
        let mut first_packet = true;
        loop {
            let n = c_read.read(&mut buf).await?;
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
                        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "Blocked SNI"));
                    }
                }
            }
            stats_up.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
            r_write.write_all(&buf[..n]).await?;
        }
        Ok::<(), io::Error>(())
    };

    let stats_down = ctx.stats.clone();
    let down_fut = async {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = r_read.read(&mut buf).await?;
            if n == 0 {
                let _ = c_write.shutdown().await;
                break;
            }
            stats_down.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
            c_write.write_all(&buf[..n]).await?;
        }
        Ok::<(), io::Error>(())
    };

    tokio::select! {
        _ = shutdown_rx.changed() => Ok(()),
        res = async { tokio::try_join!(up_fut, down_fut) } => {
            res.map(|_| ())
        }
    }
}

/// Dispatch a client UDP datagram:
/// - Port 53 -> Smart Voucher-Aware DNS Resolver (queries MikroTik/Router DNS + TCP:53 fallback!)
/// - All other ports -> Endpoint-Independent Mapping (Full-Cone) UDP NAT flow (ideal for WhatsApp/Telegram VoIP STUN/RTP & QUIC!)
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
                ctx.cfg.upstream_net_handle,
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

            // Spawn Full-Cone UDP Receiver Loop for this client source port
            let rx_sock = arc_sock.clone();
            let rx_ctx = ctx.clone();
            let rx_sink = sink;
            let mut rx_shutdown = shutdown_rx;
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    tokio::select! {
                        _ = rx_shutdown.changed() => {
                            if *rx_shutdown.borrow() {
                                break;
                            }
                        }
                        recv_res = tokio::time::timeout(Duration::from_secs(120), rx_sock.recv_from(&mut buf)) => {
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

/// Smart DNS Resolver tailored for MikroTik / Voucher Hotspot networks:
/// 1) Parses QNAME for telemetry & policy filtering.
/// 2) Tries the Host's active DHCP DNS server(s) first (critical when MikroTik intercepts/blocks external 8.8.8.8:53!).
/// 3) Falls back across backup DNS servers over UDP:53, and finally DNS-over-TCP (TCP:53) if UDP:53 is throttled.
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

    // 1. Try UDP:53 across configured upstream DNS servers (router DNS first!)
    for &dns_server in &ctx.cfg.upstream_dns {
        if let Ok(sock) = bind_protected_udp(
            SocketAddr::from(([0, 0, 0, 0], 0)),
            ctx.cfg.upstream_net_handle,
            None,
        ) {
            if sock.send_to(&frame.payload, dns_server).await.is_ok() {
                let mut rbuf = [0u8; 2048];
                if let Ok(Ok((n, _))) =
                    tokio::time::timeout(Duration::from_millis(1200), sock.recv_from(&mut rbuf))
                        .await
                {
                    if n >= 12 {
                        ctx.stats.udp_packets_rx.fetch_add(1, Ordering::Relaxed);
                        ctx.stats.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
                        let encoded = UdpTunnelFrame::encode_data(
                            frame.client_src_port,
                            frame.peer_ip,
                            frame.peer_port,
                            &rbuf[..n],
                        );
                        sink.send_encoded(encoded).await;
                        return;
                    }
                }
            }
        }
    }

    // 2. Fallback: DNS-over-TCP (RFC 1035 Section 4.2.2) in case voucher router drops UDP:53
    for &dns_server in ctx.cfg.upstream_dns.iter().take(2) {
        if let Ok(mut tcp) = connect_protected_tcp(
            dns_server,
            ctx.cfg.upstream_net_handle,
            None,
            Duration::from_millis(1800),
        )
        .await
        {
            let qlen = (frame.payload.len() as u16).to_be_bytes();
            if tcp.write_all(&qlen).await.is_ok()
                && tcp.write_all(&frame.payload).await.is_ok()
                && tcp.flush().await.is_ok()
            {
                let mut len_buf = [0u8; 2];
                if tokio::time::timeout(Duration::from_millis(1800), tcp.read_exact(&mut len_buf))
                    .await
                    .is_ok()
                {
                    let rlen = u16::from_be_bytes(len_buf) as usize;
                    if (12..=4096).contains(&rlen) {
                        let mut rbuf = vec![0u8; rlen];
                        if tokio::time::timeout(
                            Duration::from_millis(1800),
                            tcp.read_exact(&mut rbuf),
                        )
                        .await
                        .is_ok()
                        {
                            ctx.stats.udp_packets_rx.fetch_add(1, Ordering::Relaxed);
                            ctx.stats
                                .bytes_down
                                .fetch_add(rlen as u64, Ordering::Relaxed);
                            let encoded = UdpTunnelFrame::encode_data(
                                frame.client_src_port,
                                frame.peer_ip,
                                frame.peer_port,
                                &rbuf,
                            );
                            sink.send_encoded(encoded).await;
                            return;
                        }
                    }
                }
            }
        }
    }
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

/// Dual-protocol SOCKS5 + HTTP CONNECT proxy on `:8282` for optional PC/laptop convenience.
async fn handle_standard_proxy_client(
    ctx: Arc<SharedHostCtx>,
    mut stream: TcpStream,
) -> io::Result<()> {
    let mut first = [0u8; 1];
    stream.peek(&mut first).await?;

    if first[0] == 0x05 {
        // SOCKS5 (RFC 1928)
        let mut greeting = [0u8; 2];
        stream.read_exact(&mut greeting).await?;
        let nmethods = greeting[1] as usize;
        let mut methods = vec![0u8; nmethods];
        stream.read_exact(&mut methods).await?;
        stream.write_all(&[0x05, 0x00]).await?; // NO AUTH

        let mut req_hdr = [0u8; 4];
        stream.read_exact(&mut req_hdr).await?;
        if req_hdr[1] != 0x01 {
            // Only CONNECT needed on fallback port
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
                    let _ = stream
                        .write_all(&[0x05, STATUS_BLOCKED, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return Ok(());
                }
                let resolved = tokio::net::lookup_host((host, port))
                    .await?
                    .find(|a| a.is_ipv4())
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "DNS lookup failed"))?;
                resolved
            }
            _ => return Ok(()),
        };

        let remote = match connect_protected_tcp(
            target_addr,
            ctx.cfg.upstream_net_handle,
            None,
            Duration::from_secs(12),
        )
        .await
        {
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
        let (_tx, mut dummy_rx) = watch::channel(false);
        relay_bidirectional_tcp(ctx, stream, remote, &mut dummy_rx).await
    } else {
        // HTTP CONNECT
        let mut req_buf = Vec::with_capacity(1024);
        let mut byte = [0u8; 1];
        while req_buf.len() < 8192 {
            if stream.read_exact(&mut byte).await.is_err() {
                return Ok(());
            }
            req_buf.push(byte[0]);
            if req_buf.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let req_str = String::from_utf8_lossy(&req_buf);
        let first_line = req_str.lines().next().unwrap_or("");
        let parts: Vec<&str> = first_line.split_whitespace().collect();
        if parts.len() < 2 || !parts[0].eq_ignore_ascii_case("CONNECT") {
            let _ = stream
                .write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                .await;
            return Ok(());
        }
        let host_port = parts[1];
        let target_addr = tokio::net::lookup_host(host_port)
            .await?
            .find(|a| a.is_ipv4())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Host not found"))?;

        let remote = connect_protected_tcp(
            target_addr,
            ctx.cfg.upstream_net_handle,
            None,
            Duration::from_secs(12),
        )
        .await?;
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let (_tx, mut dummy_rx) = watch::channel(false);
        relay_bidirectional_tcp(ctx, stream, remote, &mut dummy_rx).await
    }
}
