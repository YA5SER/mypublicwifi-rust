pub mod client;
pub mod host;
pub mod ip_packet;
pub mod net_bind;
pub mod policy;
pub mod protocol;
pub mod stats;

use crate::client::ClientConfig;
use crate::host::{run_host_server, HostConfig};
use crate::net_bind::SocketProtector;
use crate::policy::PolicyEngine;
use crate::stats::EngineStats;
use jni::objects::{GlobalRef, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jlong, jstring, JNI_FALSE, JNI_TRUE};
use jni::{JNIEnv, JavaVM};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::watch;

struct GlobalEngine {
    stats: Arc<EngineStats>,
    policy: Arc<PolicyEngine>,
    host_shutdown: Mutex<Option<watch::Sender<bool>>>,
    client_shutdown: Mutex<Option<watch::Sender<bool>>>,
}

impl GlobalEngine {
    fn instance() -> &'static GlobalEngine {
        static ENGINE: OnceLock<GlobalEngine> = OnceLock::new();
        ENGINE.get_or_init(|| GlobalEngine {
            stats: Arc::new(EngineStats::new()),
            policy: Arc::new(PolicyEngine::new()),
            host_shutdown: Mutex::new(None),
            client_shutdown: Mutex::new(None),
        })
    }

    fn stop_host(&self) {
        if let Ok(mut guard) = self.host_shutdown.lock() {
            if let Some(tx) = guard.take() {
                let _ = tx.send(true);
            }
        }
    }

    fn stop_client(&self) {
        if let Ok(mut guard) = self.client_shutdown.lock() {
            if let Some(tx) = guard.take() {
                let _ = tx.send(true);
            }
        }
    }
}

// ============================================================================
// Thread-Safe Android VpnService.protect(fd) JNI Bridge
// ============================================================================

struct JniVpnProtector {
    jvm: JavaVM,
    vpn_service: GlobalRef,
}

impl SocketProtector for JniVpnProtector {
    fn protect_socket_fd(&self, fd: i32) -> bool {
        let Ok(mut env) = self.jvm.attach_current_thread() else {
            return false;
        };
        match env.call_method(
            &self.vpn_service,
            "protect",
            "(I)Z",
            &[JValue::Int(fd)],
        ) {
            Ok(val) => val.z().unwrap_or(false),
            Err(_) => {
                let _ = env.exception_clear();
                false
            }
        }
    }
}

fn jstring_to_rust(env: &mut JNIEnv<'_>, s: &JString<'_>) -> String {
    if s.is_null() {
        return String::new();
    }
    env.get_string(s)
        .map(|js| js.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn parse_dns_csv(csv: &str) -> Vec<SocketAddr> {
    let mut list = Vec::new();
    for raw in csv.split(',') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
            list.push(SocketAddr::new(IpAddr::V4(ip), 53));
        } else if let Ok(sa) = trimmed.parse::<SocketAddr>() {
            if sa.is_ipv4() {
                list.push(sa);
            }
        }
    }
    if list.is_empty() {
        list.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53));
        list.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
    }
    list
}

// ============================================================================
// JNI Exports for `com.mypublicwifi.rust.RustBridge`
// ============================================================================

#[no_mangle]
pub extern "system" fn Java_com_mypublicwifi_rust_RustBridge_nativeInit(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    let eng = GlobalEngine::instance();
    eng.stats.log("محرك MyPublicWiFi Rust جاهز للعمل (No-Root)");
}

#[no_mangle]
pub extern "system" fn Java_com_mypublicwifi_rust_RustBridge_nativeStartHost(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    tcp_port: jint,
    udp_port: jint,
    proxy_port: jint,
    upstream_net_handle: jlong,
    dns_csv: JString<'_>,
) -> jboolean {
    let eng = GlobalEngine::instance();
    eng.stop_host();

    let dns_str = jstring_to_rust(&mut env, &dns_csv);
    let cfg = HostConfig {
        tcp_port: tcp_port as u16,
        udp_port: udp_port as u16,
        proxy_port: proxy_port.max(0) as u16,
        upstream_net_handle: upstream_net_handle as u64,
        upstream_dns: parse_dns_csv(&dns_str),
    };

    let (tx, rx) = watch::channel(false);
    if let Ok(mut guard) = eng.host_shutdown.lock() {
        *guard = Some(tx);
    }

    let stats = eng.stats.clone();
    let policy = eng.policy.clone();

    let spawned = std::thread::Builder::new()
        .name("mpw-rust-host".into())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(3)
                .enable_all()
                .build()
            else {
                stats.log("خطأ: تعذر إنشاء Tokio Runtime للمضيف");
                return;
            };
            if let Err(e) = rt.block_on(run_host_server(cfg, stats.clone(), policy, rx)) {
                stats.log(format!("توقف محرك المضيف بخطأ: {}", e));
            }
        });

    match spawned {
        Ok(_) => JNI_TRUE,
        Err(e) => {
            eng.stats.log(format!("فشل تشغيل خيط المضيف: {}", e));
            JNI_FALSE
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_mypublicwifi_rust_RustBridge_nativeStopHost(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    GlobalEngine::instance().stop_host();
}

#[no_mangle]
pub extern "system" fn Java_com_mypublicwifi_rust_RustBridge_nativeStartClient(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    tun_fd: jint,
    host_ip_jstr: JString<'_>,
    tcp_port: jint,
    udp_port: jint,
    wifi_net_handle: jlong,
    vpn_service_obj: JObject<'_>,
) -> jboolean {
    let eng = GlobalEngine::instance();
    eng.stop_client();

    let host_ip_str = jstring_to_rust(&mut env, &host_ip_jstr);
    let Ok(host_ip) = host_ip_str.trim().parse::<Ipv4Addr>() else {
        eng.stats
            .log(format!("عنوان IP المضيف غير صالح: {}", host_ip_str));
        return JNI_FALSE;
    };

    let Ok(jvm) = env.get_java_vm() else {
        return JNI_FALSE;
    };
    let Ok(vpn_global) = env.new_global_ref(vpn_service_obj) else {
        return JNI_FALSE;
    };

    let protector: Arc<dyn SocketProtector> = Arc::new(JniVpnProtector {
        jvm,
        vpn_service: vpn_global,
    });

    let cfg = ClientConfig {
        host_ip,
        host_tcp_port: tcp_port as u16,
        host_udp_port: udp_port as u16,
        wifi_net_handle: wifi_net_handle as u64,
        virtual_client_ip: Ipv4Addr::new(10, 88, 0, 2),
        mtu: 1380,
    };

    let (tx, rx) = watch::channel(false);
    if let Ok(mut guard) = eng.client_shutdown.lock() {
        *guard = Some(tx);
    }

    #[cfg(unix)]
    {
        let stats = eng.stats.clone();
        let res = std::thread::Builder::new()
            .name("mpw-rust-client".into())
            .spawn(move || {
                if let Err(e) =
                    crate::client::run_client_on_tun_fd(tun_fd, cfg, protector, stats.clone(), rx)
                {
                    stats.log(format!("توقف محرك العميل بخطأ: {}", e));
                }
            });
        match res {
            Ok(_) => JNI_TRUE,
            Err(_) => JNI_FALSE,
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (tun_fd, cfg, protector, rx);
        JNI_FALSE
    }
}

#[no_mangle]
pub extern "system" fn Java_com_mypublicwifi_rust_RustBridge_nativeStopClient(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    GlobalEngine::instance().stop_client();
}

#[no_mangle]
pub extern "system" fn Java_com_mypublicwifi_rust_RustBridge_nativeSetBlockedDomains(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    domains_csv: JString<'_>,
) {
    let csv = jstring_to_rust(&mut env, &domains_csv);
    let domains: Vec<String> = csv
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    GlobalEngine::instance().policy.set_blocked_domains(domains);
}

#[no_mangle]
pub extern "system" fn Java_com_mypublicwifi_rust_RustBridge_nativeGetStatsJson(
    env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jstring {
    let snap = GlobalEngine::instance().stats.snapshot();
    let json = serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string());
    env.new_string(json)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

// ============================================================================
// Automated End-to-End Integration Tests (TCP AnyIP + VoIP Full-Cone UDP + Smart DNS)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{run_client_packet_engine, ClientConfig};
    use crate::ip_packet::{
        build_ipv4_udp_packet, extract_dns_qname, parse_ipv4_udp, try_build_icmp_echo_reply,
    };
    use crate::net_bind::NoopProtector;
    use smoltcp::iface::{Config, Interface, SocketSet};
    use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
    use smoltcp::socket::tcp;
    use smoltcp::time::Instant as SmolInstant;
    use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
    use std::collections::VecDeque;
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};
    use tokio::sync::mpsc;

    #[test]
    fn test_packet_parsers_checksums_and_dns_qname() {
        // 1. Round-trip IPv4 + UDP packet construction & parsing
        let payload = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x08whatsapp\x03net\x00\x00\x01\x00\x01";
        let raw = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 88, 0, 2),
            53111,
            Ipv4Addr::new(10, 88, 0, 1),
            53,
            payload,
        );
        let parsed = parse_ipv4_udp(&raw).expect("valid IPv4 UDP packet");
        assert_eq!(parsed.src_ip, Ipv4Addr::new(10, 88, 0, 2));
        assert_eq!(parsed.dst_ip, Ipv4Addr::new(10, 88, 0, 1));
        assert_eq!(parsed.src_port, 53111);
        assert_eq!(parsed.dst_port, 53);
        assert_eq!(parsed.payload, payload);

        // Verify DNS QNAME extractor
        let qname = extract_dns_qname(parsed.payload).expect("valid DNS QNAME");
        assert_eq!(qname, "whatsapp.net");

        // 2. Verify ICMP Echo Request -> Echo Reply builder
        let mut icmp_req = vec![0u8; 28];
        icmp_req[0] = 0x45;
        icmp_req[2..4].copy_from_slice(&28u16.to_be_bytes());
        icmp_req[8] = 64;
        icmp_req[9] = 1; // ICMP
        icmp_req[12..16].copy_from_slice(&[10, 88, 0, 2]);
        icmp_req[16..20].copy_from_slice(&[8, 8, 8, 8]);
        icmp_req[20] = 8; // Echo Request
        let reply = try_build_icmp_echo_reply(&icmp_req).expect("ICMP reply");
        assert_eq!(&reply[12..16], &[8, 8, 8, 8]);
        assert_eq!(&reply[16..20], &[10, 88, 0, 2]);
        assert_eq!(reply[20], 0); // Echo Reply
    }

    #[tokio::test]
    async fn test_end_to_end_voip_udp_full_cone_and_voucher_dns() {
        // 1. Mock Voucher Router DNS Server (simulating MikroTik internal DNS on ephemeral port)
        let mock_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_dns_addr = mock_dns.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = mock_dns.recv_from(&mut buf).await {
                let mut resp = buf[..n].to_vec();
                resp[2] = 0x81;
                resp[3] = 0x80;
                // Append dummy A record bytes
                resp.extend_from_slice(&[157, 240, 1, 55]);
                let _ = mock_dns.send_to(&resp, peer).await;
            }
        });

        // 2. Two Mock VoIP Peers (STUN Server #1 + RTP Audio Relay #2) to prove Full-Cone UDP NAT!
        let stun_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun_port = stun_peer.local_addr().unwrap().port();
        let rtp_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rtp_port = rtp_peer.local_addr().unwrap().port();

        let (seen_ports_tx, mut seen_ports_rx) = mpsc::channel::<u16>(2);
        let sp_tx1 = seen_ports_tx.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, client_nat_addr) = stun_peer.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"STUN_BINDING_REQ");
            let _ = sp_tx1.send(client_nat_addr.port()).await;
            stun_peer
                .send_to(b"STUN_BINDING_OK", client_nat_addr)
                .await
                .unwrap();
        });
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, client_nat_addr) = rtp_peer.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"WHATSAPP_OPUS_VOICE_FRAME_1");
            let _ = seen_ports_tx.send(client_nat_addr.port()).await;
            rtp_peer
                .send_to(b"WHATSAPP_OPUS_VOICE_REPLY_1", client_nat_addr)
                .await
                .unwrap();
        });

        // 3. Pick ephemeral Host ports & start Host Engine
        let host_tcp_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host_tcp_port = host_tcp_probe.local_addr().unwrap().port();
        drop(host_tcp_probe);
        let host_udp_probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let host_udp_port = host_udp_probe.local_addr().unwrap().port();
        drop(host_udp_probe);

        let host_stats = Arc::new(EngineStats::new());
        let host_policy = Arc::new(PolicyEngine::new());
        let (h_stop_tx, h_stop_rx) = watch::channel(false);

        let h_cfg = HostConfig {
            tcp_port: host_tcp_port,
            udp_port: host_udp_port,
            proxy_port: 0,
            upstream_net_handle: 0,
            upstream_dns: vec![mock_dns_addr],
        };
        tokio::spawn(run_host_server(h_cfg, host_stats.clone(), host_policy, h_stop_rx));
        tokio::time::sleep(Duration::from_millis(60)).await;

        // 4. Start Client Engine connected to Host
        let (tun_in_tx, tun_in_rx) = mpsc::channel::<Vec<u8>>(128);
        let (tun_out_tx, mut tun_out_rx) = mpsc::channel::<Vec<u8>>(128);
        let client_stats = Arc::new(EngineStats::new());
        let (c_stop_tx, c_stop_rx) = watch::channel(false);

        let c_cfg = ClientConfig {
            host_ip: Ipv4Addr::new(127, 0, 0, 1),
            host_tcp_port,
            host_udp_port,
            wifi_net_handle: 0,
            virtual_client_ip: Ipv4Addr::new(10, 88, 0, 2),
            mtu: 1380,
        };
        tokio::spawn(run_client_packet_engine(
            c_cfg,
            Arc::new(NoopProtector),
            client_stats.clone(),
            tun_in_rx,
            tun_out_tx,
            c_stop_rx,
        ));
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(client_stats.udp_fast_path_ready.load(std::sync::atomic::Ordering::Relaxed));

        // 5. Inject DNS Query into tun0 (to virtual 10.88.0.1:53 -> routed to mock_dns_addr!)
        let dns_query = b"\xAA\xBB\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x08telegram\x03org\x00\x00\x01\x00\x01";
        tun_in_tx
            .send(build_ipv4_udp_packet(
                Ipv4Addr::new(10, 88, 0, 2),
                40123,
                Ipv4Addr::new(10, 88, 0, 1),
                53,
                dns_query,
            ))
            .await
            .unwrap();

        let dns_reply_raw = tokio::time::timeout(Duration::from_secs(2), tun_out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let dns_reply = parse_ipv4_udp(&dns_reply_raw).unwrap();
        assert_eq!(dns_reply.src_ip, Ipv4Addr::new(10, 88, 0, 1));
        assert_eq!(dns_reply.src_port, 53);
        assert_eq!(dns_reply.dst_port, 40123);
        assert!(dns_reply.payload.ends_with(&[157, 240, 1, 55]));

        // 6. Inject STUN + RTP VoIP UDP packets from SAME client port 51234 to TWO distinct servers!
        tun_in_tx
            .send(build_ipv4_udp_packet(
                Ipv4Addr::new(10, 88, 0, 2),
                51234,
                Ipv4Addr::new(127, 0, 0, 1),
                stun_port,
                b"STUN_BINDING_REQ",
            ))
            .await
            .unwrap();
        let stun_resp_raw = tokio::time::timeout(Duration::from_secs(2), tun_out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let stun_resp = parse_ipv4_udp(&stun_resp_raw).unwrap();
        assert_eq!(stun_resp.src_port, stun_port);
        assert_eq!(stun_resp.dst_port, 51234);
        assert_eq!(stun_resp.payload, b"STUN_BINDING_OK");

        tun_in_tx
            .send(build_ipv4_udp_packet(
                Ipv4Addr::new(10, 88, 0, 2),
                51234,
                Ipv4Addr::new(127, 0, 0, 1),
                rtp_port,
                b"WHATSAPP_OPUS_VOICE_FRAME_1",
            ))
            .await
            .unwrap();
        let rtp_resp_raw = tokio::time::timeout(Duration::from_secs(2), tun_out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let rtp_resp = parse_ipv4_udp(&rtp_resp_raw).unwrap();
        assert_eq!(rtp_resp.src_port, rtp_port);
        assert_eq!(rtp_resp.dst_port, 51234);
        assert_eq!(rtp_resp.payload, b"WHATSAPP_OPUS_VOICE_REPLY_1");

        // Confirm Endpoint-Independent Mapping (Full-Cone NAT): BOTH servers saw the EXACT SAME external UDP port!
        let nat_port_1 = seen_ports_rx.recv().await.unwrap();
        let nat_port_2 = seen_ports_rx.recv().await.unwrap();
        assert_eq!(nat_port_1, nat_port_2);

        let _ = c_stop_tx.send(true);
        let _ = h_stop_tx.send(true);
    }

    // Minimal test smoltcp device simulating Android kernel TCP app on Phone 2
    struct SimAppDevice {
        rx: VecDeque<Vec<u8>>,
        tx: VecDeque<Vec<u8>>,
    }
    struct SimRx(Vec<u8>);
    impl RxToken for SimRx {
        fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
            f(&self.0)
        }
    }
    struct SimTx<'a>(&'a mut VecDeque<Vec<u8>>);
    impl<'a> TxToken for SimTx<'a> {
        fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
            let mut b = vec![0u8; len];
            let r = f(&mut b);
            self.0.push_back(b);
            r
        }
    }
    impl Device for SimAppDevice {
        type RxToken<'a> = SimRx where Self: 'a;
        type TxToken<'a> = SimTx<'a> where Self: 'a;
        fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
            Some((SimRx(self.rx.pop_front()?), SimTx(&mut self.tx)))
        }
        fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
            Some(SimTx(&mut self.tx))
        }
        fn capabilities(&self) -> DeviceCapabilities {
            let mut c = DeviceCapabilities::default();
            c.medium = Medium::Ip;
            c.max_transmission_unit = 1380;
            c
        }
    }

    #[tokio::test]
    async fn test_end_to_end_parallel_tcp_streams_via_smoltcp_any_ip() {
        // 1. Mock Upstream HTTPS / Telegram Server
        let upstream_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_srv.local_addr().unwrap().port();
        tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = upstream_srv.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut req = [0u8; 12];
                    sock.read_exact(&mut req).await.unwrap();
                    let mut reply = b"ECHO_OK:".to_vec();
                    reply.extend_from_slice(&req);
                    // Also append a 32KB payload to test windowing & multi-segment assembly!
                    reply.extend(vec![0x5Au8; 32 * 1024]);
                    sock.write_all(&reply).await.unwrap();
                    let _ = sock.shutdown().await;
                });
            }
        });

        // 2. Start Host + Client Rust Engines
        let hp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host_tcp_port = hp.local_addr().unwrap().port();
        drop(hp);
        let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let host_udp_port = up.local_addr().unwrap().port();
        drop(up);

        let (h_stop_tx, h_stop_rx) = watch::channel(false);
        tokio::spawn(run_host_server(
            HostConfig {
                tcp_port: host_tcp_port,
                udp_port: host_udp_port,
                proxy_port: 0,
                upstream_net_handle: 0,
                upstream_dns: vec![],
            },
            Arc::new(EngineStats::new()),
            Arc::new(PolicyEngine::new()),
            h_stop_rx,
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;

        let (tun_in_tx, tun_in_rx) = mpsc::channel::<Vec<u8>>(512);
        let (tun_out_tx, mut tun_out_rx) = mpsc::channel::<Vec<u8>>(512);
        let (c_stop_tx, c_stop_rx) = watch::channel(false);
        tokio::spawn(run_client_packet_engine(
            ClientConfig {
                host_ip: Ipv4Addr::new(127, 0, 0, 1),
                host_tcp_port,
                host_udp_port,
                wifi_net_handle: 0,
                virtual_client_ip: Ipv4Addr::new(10, 88, 0, 2),
                mtu: 1380,
            },
            Arc::new(NoopProtector),
            Arc::new(EngineStats::new()),
            tun_in_rx,
            tun_out_tx,
            c_stop_rx,
        ));

        // 3. Simulate TWO simultaneous TCP connections from Phone 2 (`10.88.0.2`) to `127.0.0.1:upstream_port`
        let boot = Instant::now();
        let mut app_dev = SimAppDevice {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut app_iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut app_dev,
            SmolInstant::from_micros(0),
        );
        app_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(10, 88, 0, 2), 24));
        });
        let _ = app_iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 88, 0, 1));

        let mut app_sockets = SocketSet::new(vec![]);
        let mut s1 = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 65536]),
            tcp::SocketBuffer::new(vec![0; 65536]),
        );
        let mut s2 = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 65536]),
            tcp::SocketBuffer::new(vec![0; 65536]),
        );
        s1.connect(
            app_iface.context(),
            (IpAddress::v4(127, 0, 0, 1), upstream_port),
            (IpAddress::v4(10, 88, 0, 2), 49001),
        )
        .unwrap();
        s2.connect(
            app_iface.context(),
            (IpAddress::v4(127, 0, 0, 1), upstream_port),
            (IpAddress::v4(10, 88, 0, 2), 49002),
        )
        .unwrap();
        let h1 = app_sockets.add(s1);
        let h2 = app_sockets.add(s2);

        let mut sent1 = false;
        let mut sent2 = false;
        let mut recv1 = Vec::new();
        let mut recv2 = Vec::new();
        let expected_len = 8 + 12 + 32 * 1024;

        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline && (recv1.len() < expected_len || recv2.len() < expected_len)
        {
            let now = SmolInstant::from_micros(boot.elapsed().as_micros() as i64);
            let _ = app_iface.poll(now, &mut app_dev, &mut app_sockets);

            while let Some(pkt) = app_dev.tx.pop_front() {
                tun_in_tx.send(pkt).await.unwrap();
            }

            {
                let sock1 = app_sockets.get_mut::<tcp::Socket>(h1);
                if !sent1 && sock1.can_send() {
                    sock1.send_slice(b"HELLO_CONN_1").unwrap();
                    sent1 = true;
                }
                while sock1.can_recv() {
                    let mut tmp = [0u8; 8192];
                    let n = sock1.recv_slice(&mut tmp).unwrap();
                    recv1.extend_from_slice(&tmp[..n]);
                }
            }
            {
                let sock2 = app_sockets.get_mut::<tcp::Socket>(h2);
                if !sent2 && sock2.can_send() {
                    sock2.send_slice(b"HELLO_CONN_2").unwrap();
                    sent2 = true;
                }
                while sock2.can_recv() {
                    let mut tmp = [0u8; 8192];
                    let n = sock2.recv_slice(&mut tmp).unwrap();
                    recv2.extend_from_slice(&tmp[..n]);
                }
            }

            // Pump packets returning from Client TUN engine
            while let Ok(pkt) = tun_out_rx.try_recv() {
                app_dev.rx.push_back(pkt);
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        assert_eq!(recv1.len(), expected_len);
        assert_eq!(recv2.len(), expected_len);
        assert_eq!(&recv1[..20], b"ECHO_OK:HELLO_CONN_1");
        assert_eq!(&recv2[..20], b"ECHO_OK:HELLO_CONN_2");
        assert!(recv1[20..].iter().all(|&b| b == 0x5A));

        let _ = c_stop_tx.send(true);
        let _ = h_stop_tx.send(true);
    }
}
