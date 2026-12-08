use crate::ip_packet::{
    build_ipv4_udp_packet, inspect_ipv4_protocol, parse_ipv4_udp, try_build_icmp_echo_reply,
    IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP,
};
use crate::net_bind::{bind_protected_udp, connect_protected_tcp, SocketProtector};
use crate::protocol::{
    read_udp_frame_over_tcp, write_tcp_connect_req, write_udp_frame_over_tcp,
    write_udp_over_tcp_init, UdpTunnelFrame, STATUS_OK, UDP_FRAME_DATA, UDP_FRAME_PONG,
};
use crate::stats::EngineStats;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch, Notify};

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub host_ip: Ipv4Addr,
    pub host_tcp_port: u16,
    pub host_udp_port: u16,
    pub wifi_net_handle: u64,
    pub virtual_client_ip: Ipv4Addr,
    pub mtu: usize,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            host_ip: Ipv4Addr::new(192, 168, 49, 1),
            host_tcp_port: crate::protocol::DEFAULT_TCP_TUNNEL_PORT,
            host_udp_port: crate::protocol::DEFAULT_UDP_TUNNEL_PORT,
            wifi_net_handle: 0,
            virtual_client_ip: Ipv4Addr::new(10, 88, 0, 2),
            mtu: 1380,
        }
    }
}

// ============================================================================
// Virtual smoltcp TUN Device (Medium::Ip, AnyIP Transparent TCP Stack)
// ============================================================================

struct VirtualTunDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl VirtualTunDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(256),
            tx_queue: VecDeque::with_capacity(256),
        }
    }
}

struct VecRxToken(Vec<u8>);

impl RxToken for VecRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct QueueTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for QueueTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for VirtualTunDevice {
    type RxToken<'a> = VecRxToken where Self: 'a;
    type TxToken<'a> = QueueTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VecRxToken(pkt), QueueTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(QueueTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

// ============================================================================
// Per-Connection TCP Bridge State
// ============================================================================

enum RemoteTcpEvent {
    Data(Vec<u8>),
    Eof,
    Failed,
}

struct ActiveTcpBridge {
    to_remote_tx: Option<mpsc::Sender<Vec<u8>>>,
    from_remote_rx: mpsc::Receiver<RemoteTcpEvent>,
    pending_down: VecDeque<u8>,
    remote_eof: bool,
    remote_failed: bool,
    local_eof_sent: bool,
    last_activity: Instant,
}

// ============================================================================
// Android POSIX TUN FD Bridge (`poll` + `read`/`write` dedicated threads)
// ============================================================================

#[cfg(unix)]
pub fn run_client_on_tun_fd(
    tun_fd: i32,
    cfg: ClientConfig,
    protector: Arc<dyn SocketProtector>,
    stats: Arc<EngineStats>,
    shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    // Duplicate the FD for independent concurrent reader & writer threads
    let read_fd = unsafe { libc::dup(tun_fd) };
    if read_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let write_fd = unsafe { libc::dup(tun_fd) };
    if write_fd < 0 {
        unsafe { libc::close(read_fd) };
        return Err(io::Error::last_os_error());
    }

    // Ensure non-blocking mode on read_fd for clean poll() shutdown
    unsafe {
        let flags = libc::fcntl(read_fd, libc::F_GETFL, 0);
        if flags >= 0 {
            libc::fcntl(read_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }

    let (tun_in_tx, tun_in_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (tun_out_tx, mut tun_out_rx) = mpsc::channel::<Vec<u8>>(1024);

    // Spawn dedicated TUN Reader OS thread
    let read_shutdown = shutdown_rx.clone();
    std::thread::Builder::new()
        .name("mpw-tun-reader".into())
        .spawn(move || {
            let mut buf = vec![0u8; 4096];
            while !*read_shutdown.borrow() {
                let mut pfd = libc::pollfd {
                    fd: read_fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let rc = unsafe { libc::poll(&mut pfd, 1, 150) };
                if rc <= 0 {
                    continue;
                }
                if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                    break;
                }
                if (pfd.revents & libc::POLLIN) != 0 {
                    loop {
                        let n = unsafe {
                            libc::read(read_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                        };
                        if n > 0 {
                            let pkt = buf[..n as usize].to_vec();
                            if tun_in_tx.blocking_send(pkt).is_err() {
                                unsafe { libc::close(read_fd) };
                                return;
                            }
                        } else {
                            break;
                        }
                    }
                }
            }
            unsafe { libc::close(read_fd) };
        })?;

    // Spawn dedicated TUN Writer OS thread
    std::thread::Builder::new()
        .name("mpw-tun-writer".into())
        .spawn(move || {
            while let Some(pkt) = tun_out_rx.blocking_recv() {
                let _ = unsafe {
                    libc::write(
                        write_fd,
                        pkt.as_ptr() as *const libc::c_void,
                        pkt.len(),
                    )
                };
            }
            unsafe { libc::close(write_fd) };
        })?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    rt.block_on(run_client_packet_engine(
        cfg,
        protector,
        stats,
        tun_in_rx,
        tun_out_tx,
        shutdown_rx,
    ))
}

/// Core async Client Packet Engine:
/// - Multiplexes TCP via `smoltcp` (`Medium::Ip`, `any_ip = true`) over Host TCP `:9050`
/// - Relays all UDP (WhatsApp/Telegram VoIP STUN/TURN/RTP, QUIC, & DNS) via Fast-Path Wi-Fi UDP `:9051`
///   with instant automatic fallback to TCP-framed UDP (`:9050`) so zero packets are ever lost.
pub async fn run_client_packet_engine(
    cfg: ClientConfig,
    protector: Arc<dyn SocketProtector>,
    stats: Arc<EngineStats>,
    mut tun_in_rx: mpsc::Receiver<Vec<u8>>,
    tun_out_tx: mpsc::Sender<Vec<u8>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    stats.reset_counters();
    stats.client_running.store(true, Ordering::Relaxed);
    stats.log(format!(
        "بدء محرك العميل Rust -> المضيف {}:{} / UDP:{}",
        cfg.host_ip, cfg.host_tcp_port, cfg.host_udp_port
    ));

    let host_udp_target = SocketAddr::V4(SocketAddrV4::new(cfg.host_ip, cfg.host_udp_port));
    let host_tcp_target = SocketAddr::V4(SocketAddrV4::new(cfg.host_ip, cfg.host_tcp_port));

    // 1. Bind protected Fast-Path Wi-Fi UDP socket to Host :9051
    let direct_udp_sock = Arc::new(bind_protected_udp(
        SocketAddr::from(([0, 0, 0, 0], 0)),
        cfg.wifi_net_handle,
        Some(&protector),
    )?);

    // Send immediate UDP PING probe to verify direct Wi-Fi UDP reachability
    let initial_ping = UdpTunnelFrame::encode_ping(1);
    let _ = direct_udp_sock.send_to(&initial_ping, host_udp_target).await;

    // 2. Spawn TCP-framed UDP fallback channel so even t=0ms DNS packets succeed if UDP :9051 hasn't PONGed yet
    let (tcp_udp_tx, mut tcp_udp_rx) = mpsc::channel::<(u16, Ipv4Addr, u16, Vec<u8>)>(512);
    let (inbound_udp_tx, mut inbound_udp_rx) = mpsc::channel::<UdpTunnelFrame>(1024);

    // Fast-Path UDP Receiver & Keepalive task
    let udp_rx_sock = direct_udp_sock.clone();
    let udp_in_tx = inbound_udp_tx.clone();
    let udp_stats = stats.clone();
    let mut udp_shutdown = shutdown_rx.clone();
    let last_pong_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let boot_instant = Instant::now();
    let last_pong_clone = last_pong_ms.clone();

    let fast_udp_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        let mut ping_interval = tokio::time::interval(Duration::from_secs(4));
        let mut nonce: u16 = 2;
        loop {
            tokio::select! {
                _ = udp_shutdown.changed() => {
                    if *udp_shutdown.borrow() { break; }
                }
                _ = ping_interval.tick() => {
                    let ping = UdpTunnelFrame::encode_ping(nonce);
                    nonce = nonce.wrapping_add(1);
                    let _ = udp_rx_sock.send_to(&ping, host_udp_target).await;
                    let now_ms = boot_instant.elapsed().as_millis() as u64;
                    let pong_ms = last_pong_clone.load(Ordering::Relaxed);
                    if pong_ms > 0 && now_ms.saturating_sub(pong_ms) > 12_000 {
                        udp_stats.udp_fast_path_ready.store(false, Ordering::Relaxed);
                    }
                }
                res = udp_rx_sock.recv_from(&mut buf) => {
                    let Ok((n, _)) = res else { continue; };
                    let Some(frame) = UdpTunnelFrame::decode(&buf[..n]) else { continue; };
                    if frame.frame_type == UDP_FRAME_PONG {
                        let now_ms = boot_instant.elapsed().as_millis() as u64;
                        last_pong_clone.store(now_ms.max(1), Ordering::Relaxed);
                        if !udp_stats.udp_fast_path_ready.swap(true, Ordering::Relaxed) {
                            udp_stats.log("مسار UDP المباشر جاهز (مثالي لمكالمات واتساب وتليجرام)");
                        }
                    } else if frame.frame_type == UDP_FRAME_DATA {
                        let _ = udp_in_tx.try_send(frame);
                    }
                }
            }
        }
    });

    // TCP-Framed UDP Fallback Maintainer Task
    let fb_protector = protector.clone();
    let fb_in_tx = inbound_udp_tx;
    let mut fb_shutdown = shutdown_rx.clone();
    let fb_net_handle = cfg.wifi_net_handle;
    let fallback_udp_task = tokio::spawn(async move {
        while !*fb_shutdown.borrow() {
            let Ok(mut stream) = connect_protected_tcp(
                host_tcp_target,
                fb_net_handle,
                Some(&fb_protector),
                Duration::from_secs(6),
            )
            .await
            else {
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            };
            if write_udp_over_tcp_init(&mut stream).await.is_err() {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            let (mut r, mut w) = stream.into_split();
            let tx_clone = fb_in_tx.clone();
            let reader_handle = tokio::spawn(async move {
                while let Ok(frame) = read_udp_frame_over_tcp(&mut r).await {
                    if frame.frame_type == UDP_FRAME_DATA {
                        let _ = tx_clone.send(frame).await;
                    }
                }
            });

            loop {
                tokio::select! {
                    _ = fb_shutdown.changed() => {
                        reader_handle.abort();
                        return;
                    }
                    item = tcp_udp_rx.recv() => {
                        let Some((sport, dst_ip, dport, payload)) = item else {
                            reader_handle.abort();
                            return;
                        };
                        if write_udp_frame_over_tcp(&mut w, sport, dst_ip, dport, &payload).await.is_err() {
                            break;
                        }
                    }
                }
            }
            reader_handle.abort();
        }
    });

    // 3. Setup smoltcp AnyIP User-Space TCP Stack
    let mut device = VirtualTunDevice::new(cfg.mtu);
    let mut iface = Interface::new(
        Config::new(HardwareAddress::Ip),
        &mut device,
        smol_now(boot_instant),
    );
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 88, 0, 1), 24));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(10, 88, 0, 1));

    let mut sockets = SocketSet::new(vec![]);
    let mut listeners_by_target: HashMap<(Ipv4Addr, u16), SocketHandle> = HashMap::new();
    let mut pending_listeners: Vec<(SocketHandle, Ipv4Addr, u16)> = Vec::new();
    let mut active_bridges: HashMap<SocketHandle, ActiveTcpBridge> = HashMap::new();
    let bridge_wakeup = Arc::new(Notify::new());

    let mut observed_client_ip = cfg.virtual_client_ip;
    let mut poll_tick = tokio::time::interval(Duration::from_millis(15));

    loop {
        // Determine optimal smoltcp timer delay
        let now_smol = smol_now(boot_instant);
        let poll_delay = iface
            .poll_delay(now_smol, &sockets)
            .map(|d| Duration::from_micros(d.total_micros() as u64).min(Duration::from_millis(20)))
            .unwrap_or(Duration::from_millis(20));

        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = bridge_wakeup.notified() => {}
            _ = poll_tick.tick() => {}
            _ = tokio::time::sleep(poll_delay) => {}

            // Outbound raw IP packet from Android tun0
            maybe_pkt = tun_in_rx.recv() => {
                let Some(pkt) = maybe_pkt else { break; };
                process_outbound_tun_packet(
                    &pkt,
                    &mut observed_client_ip,
                    &cfg,
                    &stats,
                    &direct_udp_sock,
                    host_udp_target,
                    &tcp_udp_tx,
                    &tun_out_tx,
                    &mut device,
                    &mut sockets,
                    &mut listeners_by_target,
                    &mut pending_listeners,
                ).await;
            }

            // Inbound UDP reply frame from Host (:9051 direct or :9050 fallback)
            maybe_udp = inbound_udp_rx.recv() => {
                if let Some(frame) = maybe_udp {
                    stats.udp_packets_rx.fetch_add(1, Ordering::Relaxed);
                    stats.bytes_down.fetch_add(frame.payload.len() as u64, Ordering::Relaxed);
                    let ip_pkt = build_ipv4_udp_packet(
                        frame.peer_ip,
                        frame.peer_port,
                        observed_client_ip,
                        frame.client_src_port,
                        &frame.payload,
                    );
                    let _ = tun_out_tx.send(ip_pkt).await;
                }
            }
        }

        // Poll smoltcp state machine & promote any newly SYN-matched listeners immediately
        promote_and_poll_smoltcp(
            boot_instant,
            host_tcp_target,
            cfg.wifi_net_handle,
            &protector,
            &stats,
            &bridge_wakeup,
            &mut iface,
            &mut device,
            &mut sockets,
            &mut listeners_by_target,
            &mut pending_listeners,
            &mut active_bridges,
        );

        // Drain up to 32 additional queued TUN packets for burst throughput, polling after each TCP SYN
        for _ in 0..32 {
            let Ok(pkt) = tun_in_rx.try_recv() else { break };
            let was_syn = is_ipv4_tcp_syn(&pkt);
            process_outbound_tun_packet(
                &pkt,
                &mut observed_client_ip,
                &cfg,
                &stats,
                &direct_udp_sock,
                host_udp_target,
                &tcp_udp_tx,
                &tun_out_tx,
                &mut device,
                &mut sockets,
                &mut listeners_by_target,
                &mut pending_listeners,
            )
            .await;
            if was_syn {
                promote_and_poll_smoltcp(
                    boot_instant,
                    host_tcp_target,
                    cfg.wifi_net_handle,
                    &protector,
                    &stats,
                    &bridge_wakeup,
                    &mut iface,
                    &mut device,
                    &mut sockets,
                    &mut listeners_by_target,
                    &mut pending_listeners,
                    &mut active_bridges,
                );
            }
        }

        // Pump bidirectional bytes between smoltcp TCP sockets and Host TCP streams
        let now_inst = Instant::now();
        let mut closed_handles = Vec::new();

        for (&handle, bridge) in active_bridges.iter_mut() {
            let sock = sockets.get_mut::<tcp::Socket>(handle);

            // 1. Drain events arriving from Host TCP stream
            while bridge.pending_down.len() < 65536 {
                match bridge.from_remote_rx.try_recv() {
                    Ok(RemoteTcpEvent::Data(chunk)) => {
                        bridge.last_activity = now_inst;
                        bridge.pending_down.extend(chunk);
                    }
                    Ok(RemoteTcpEvent::Eof) => {
                        bridge.remote_eof = true;
                        break;
                    }
                    Ok(RemoteTcpEvent::Failed) => {
                        bridge.remote_failed = true;
                        break;
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        bridge.remote_eof = true;
                        break;
                    }
                }
            }

            if bridge.remote_failed {
                sock.abort();
                closed_handles.push(handle);
                continue;
            }

            // 2. Write buffered download bytes into smoltcp TX window -> tun0
            if !bridge.pending_down.is_empty() && sock.can_send() {
                let (slice_a, _) = bridge.pending_down.as_slices();
                if !slice_a.is_empty() {
                    if let Ok(sent) = sock.send_slice(slice_a) {
                        if sent > 0 {
                            bridge.pending_down.drain(..sent);
                            bridge.last_activity = now_inst;
                        }
                    }
                }
            }

            // If remote closed and all download bytes were queued into smoltcp, send FIN to tun0
            if bridge.remote_eof && bridge.pending_down.is_empty() {
                match sock.state() {
                    tcp::State::Established | tcp::State::CloseWait => {
                        sock.close();
                    }
                    _ => {}
                }
            }

            // 3. Read upload bytes from smoltcp RX buffer -> Host TCP stream (respecting channel capacity!)
            while sock.can_recv() {
                let Some(ref tx) = bridge.to_remote_tx else {
                    break;
                };
                let Ok(permit) = tx.try_reserve() else {
                    // Host upload channel full -> leave bytes in smoltcp RX buffer so TCP rwnd throttles cleanly!
                    break;
                };
                let mut tmp = vec![0u8; 16384];
                match sock.recv_slice(&mut tmp) {
                    Ok(n) if n > 0 => {
                        tmp.truncate(n);
                        stats.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
                        permit.send(tmp);
                        bridge.last_activity = now_inst;
                    }
                    _ => break,
                }
            }

            // Detect client half-close (FIN from tun0 -> CloseWait / LastAck / TimeWait / FinWait2)
            if !bridge.local_eof_sent && !sock.may_recv() {
                if !matches!(sock.state(), tcp::State::SynReceived | tcp::State::Listen) {
                    bridge.local_eof_sent = true;
                    bridge.to_remote_tx = None; // Drops sender -> triggers shutdown() on Host TCP write half
                }
            }

            // Reap finished or stale sockets
            if sock.state() == tcp::State::Closed
                || (sock.state() == tcp::State::TimeWait
                    && now_inst.duration_since(bridge.last_activity) > Duration::from_secs(5))
                || now_inst.duration_since(bridge.last_activity) > Duration::from_secs(300)
            {
                sock.abort();
                closed_handles.push(handle);
            }
        }

        if !closed_handles.is_empty() {
            for h in closed_handles {
                active_bridges.remove(&h);
                sockets.remove(h);
            }
            stats
                .tcp_active
                .store(active_bridges.len() as u64, Ordering::Relaxed);
        }

        // Poll once more after socket writes/closes so generated TCP segments exit immediately
        let _ = iface.poll(smol_now(boot_instant), &mut device, &mut sockets);

        // Flush all generated IPv4 TCP packets back to tun0
        while let Some(tx_pkt) = device.tx_queue.pop_front() {
            let _ = tun_out_tx.send(tx_pkt).await;
        }
    }

    fast_udp_task.abort();
    fallback_udp_task.abort();
    stats.client_running.store(false, Ordering::Relaxed);
    stats.log("تم إيقاف محرك العميل Rust");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn process_outbound_tun_packet(
    pkt: &[u8],
    observed_client_ip: &mut Ipv4Addr,
    _cfg: &ClientConfig,
    stats: &Arc<EngineStats>,
    direct_udp_sock: &Arc<tokio::net::UdpSocket>,
    host_udp_target: SocketAddr,
    tcp_udp_tx: &mpsc::Sender<(u16, Ipv4Addr, u16, Vec<u8>)>,
    tun_out_tx: &mpsc::Sender<Vec<u8>>,
    device: &mut VirtualTunDevice,
    sockets: &mut SocketSet<'_>,
    listeners_by_target: &mut HashMap<(Ipv4Addr, u16), SocketHandle>,
    pending_listeners: &mut Vec<(SocketHandle, Ipv4Addr, u16)>,
) {
    let Some((proto, ihl, end)) = inspect_ipv4_protocol(pkt) else {
        return;
    };
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    if !src_ip.is_unspecified() && !src_ip.is_loopback() {
        *observed_client_ip = src_ip;
    }

    match proto {
        IPPROTO_UDP => {
            let Some(udp_view) = parse_ipv4_udp(pkt) else {
                return;
            };
            if udp_view.dst_ip.is_multicast() || udp_view.dst_ip.is_broadcast() {
                return;
            }
            if udp_view.dst_port == 53 {
                stats.dns_queries.fetch_add(1, Ordering::Relaxed);
            }
            stats.udp_packets_tx.fetch_add(1, Ordering::Relaxed);
            stats
                .bytes_up
                .fetch_add(udp_view.payload.len() as u64, Ordering::Relaxed);

            if stats.udp_fast_path_ready.load(Ordering::Relaxed) {
                let frame = UdpTunnelFrame::encode_data(
                    udp_view.src_port,
                    udp_view.dst_ip,
                    udp_view.dst_port,
                    udp_view.payload,
                );
                if direct_udp_sock.send_to(&frame, host_udp_target).await.is_ok() {
                    return;
                }
            }
            // Instant fallback to TCP-framed UDP before PONG or on transient Wi-Fi UDP error
            let _ = tcp_udp_tx.try_send((
                udp_view.src_port,
                udp_view.dst_ip,
                udp_view.dst_port,
                udp_view.payload.to_vec(),
            ));
        }
        IPPROTO_TCP => {
            if end < ihl + 20 {
                return;
            }
            let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            if dst_ip.is_multicast() || dst_ip.is_broadcast() {
                return;
            }
            let tcp_hdr = &pkt[ihl..end];
            let dst_port = u16::from_be_bytes([tcp_hdr[2], tcp_hdr[3]]);
            let flags = tcp_hdr[13];
            let is_syn_only = (flags & 0x12) == 0x02;

            if is_syn_only && !listeners_by_target.contains_key(&(dst_ip, dst_port)) {
                let rx_buf = tcp::SocketBuffer::new(vec![0u8; 65536]);
                let tx_buf = tcp::SocketBuffer::new(vec![0u8; 65536]);
                let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                sock.set_nagle_enabled(false);
                sock.set_ack_delay(None);
                if sock
                    .listen((IpAddress::Ipv4(dst_ip), dst_port))
                    .is_ok()
                {
                    let handle = sockets.add(sock);
                    listeners_by_target.insert((dst_ip, dst_port), handle);
                    pending_listeners.push((handle, dst_ip, dst_port));
                }
            }
            device.rx_queue.push_back(pkt[..end].to_vec());
        }
        IPPROTO_ICMP => {
            if let Some(reply) = try_build_icmp_echo_reply(pkt) {
                let _ = tun_out_tx.try_send(reply);
            }
        }
        _ => {}
    }
}

fn spawn_host_tcp_bridge(
    host_tcp_target: SocketAddr,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    wifi_net_handle: u64,
    protector: Arc<dyn SocketProtector>,
    stats: Arc<EngineStats>,
    wakeup: Arc<Notify>,
) -> ActiveTcpBridge {
    let (to_remote_tx, mut to_remote_rx) = mpsc::channel::<Vec<u8>>(32);
    let (from_remote_tx, from_remote_rx) = mpsc::channel::<RemoteTcpEvent>(32);

    tokio::spawn(async move {
        let mut stream = match connect_protected_tcp(
            host_tcp_target,
            wifi_net_handle,
            Some(&protector),
            Duration::from_secs(10),
        )
        .await
        {
            Ok(s) => s,
            Err(_) => {
                let _ = from_remote_tx.send(RemoteTcpEvent::Failed).await;
                wakeup.notify_one();
                return;
            }
        };

        if write_tcp_connect_req(&mut stream, dst_ip, dst_port)
            .await
            .is_err()
        {
            let _ = from_remote_tx.send(RemoteTcpEvent::Failed).await;
            wakeup.notify_one();
            return;
        }

        let mut status = [0u8; 1];
        if tokio::time::timeout(Duration::from_secs(12), stream.read_exact(&mut status))
            .await
            .is_err()
            || status[0] != STATUS_OK
        {
            let _ = from_remote_tx.send(RemoteTcpEvent::Failed).await;
            wakeup.notify_one();
            return;
        }

        let (mut r, mut w) = stream.into_split();
        let writer_task = tokio::spawn(async move {
            while let Some(chunk) = to_remote_rx.recv().await {
                if w.write_all(&chunk).await.is_err() {
                    return;
                }
            }
            let _ = w.shutdown().await;
        });

        let mut buf = vec![0u8; 16384];
        loop {
            match r.read(&mut buf).await {
                Ok(0) => {
                    let _ = from_remote_tx.send(RemoteTcpEvent::Eof).await;
                    wakeup.notify_one();
                    break;
                }
                Ok(n) => {
                    stats.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
                    if from_remote_tx
                        .send(RemoteTcpEvent::Data(buf[..n].to_vec()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    wakeup.notify_one();
                }
                Err(_) => {
                    let _ = from_remote_tx.send(RemoteTcpEvent::Failed).await;
                    wakeup.notify_one();
                    break;
                }
            }
        }

        let _ = writer_task.await;
    });

    ActiveTcpBridge {
        to_remote_tx: Some(to_remote_tx),
        from_remote_rx,
        pending_down: VecDeque::with_capacity(32768),
        remote_eof: false,
        remote_failed: false,
        local_eof_sent: false,
        last_activity: Instant::now(),
    }
}

#[inline]
fn is_ipv4_tcp_syn(pkt: &[u8]) -> bool {
    let Some((proto, ihl, end)) = inspect_ipv4_protocol(pkt) else {
        return false;
    };
    if proto != IPPROTO_TCP || end < ihl + 20 {
        return false;
    }
    (pkt[ihl + 13] & 0x12) == 0x02
}

#[allow(clippy::too_many_arguments)]
fn promote_and_poll_smoltcp(
    boot_instant: Instant,
    host_tcp_target: SocketAddr,
    wifi_net_handle: u64,
    protector: &Arc<dyn SocketProtector>,
    stats: &Arc<EngineStats>,
    bridge_wakeup: &Arc<Notify>,
    iface: &mut Interface,
    device: &mut VirtualTunDevice,
    sockets: &mut SocketSet<'_>,
    listeners_by_target: &mut HashMap<(Ipv4Addr, u16), SocketHandle>,
    pending_listeners: &mut Vec<(SocketHandle, Ipv4Addr, u16)>,
    active_bridges: &mut HashMap<SocketHandle, ActiveTcpBridge>,
) {
    let now_smol = smol_now(boot_instant);
    let _ = iface.poll(now_smol, device, sockets);

    let mut still_listening = Vec::with_capacity(pending_listeners.len());
    for (handle, dst_ip, dst_port) in pending_listeners.drain(..) {
        let state = sockets.get::<tcp::Socket>(handle).state();
        if state == tcp::State::Listen {
            still_listening.push((handle, dst_ip, dst_port));
        } else {
            if listeners_by_target.get(&(dst_ip, dst_port)) == Some(&handle) {
                listeners_by_target.remove(&(dst_ip, dst_port));
            }
            if state == tcp::State::Closed {
                sockets.remove(handle);
            } else {
                let bridge = spawn_host_tcp_bridge(
                    host_tcp_target,
                    dst_ip,
                    dst_port,
                    wifi_net_handle,
                    protector.clone(),
                    stats.clone(),
                    bridge_wakeup.clone(),
                );
                active_bridges.insert(handle, bridge);
                stats
                    .tcp_active
                    .store(active_bridges.len() as u64, Ordering::Relaxed);
                stats.tcp_total.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    *pending_listeners = still_listening;
}

#[inline]
fn smol_now(boot: Instant) -> SmolInstant {
    SmolInstant::from_micros(boot.elapsed().as_micros() as i64)
}
