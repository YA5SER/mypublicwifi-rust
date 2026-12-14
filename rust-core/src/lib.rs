pub mod client;
pub mod host;
pub mod ip_packet;
pub mod net_bind;
pub mod policy;
pub mod protocol;
pub mod stats;

use crate::client::{ClientConfig, LiveClientNet};
use crate::host::{run_host_server, HostConfig, LiveUpstreamNet};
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
    host_live_net: Arc<LiveUpstreamNet>,
    client_live_net: Arc<LiveClientNet>,
    host_shutdown: Mutex<Option<watch::Sender<bool>>>,
    client_shutdown: Mutex<Option<watch::Sender<bool>>>,
}

impl GlobalEngine {
    fn instance() -> &'static GlobalEngine {
        static ENGINE: OnceLock<GlobalEngine> = OnceLock::new();
        ENGINE.get_or_init(|| GlobalEngine {
            stats: Arc::new(EngineStats::new()),
            policy: Arc::new(PolicyEngine::new()),
            host_live_net: Arc::new(LiveUpstreamNet::new(0, Vec::new())),
            client_live_net: Arc::new(LiveClientNet::new(0, Ipv4Addr::new(192, 168, 49, 1))),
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
    eng.host_live_net
        .update(upstream_net_handle as u64, parse_dns_csv(&dns_str));

    let cfg = HostConfig {
        tcp_port: tcp_port as u16,
        udp_port: udp_port as u16,
        proxy_port: proxy_port.max(0) as u16,
    };

    let (tx, rx) = watch::channel(false);
    if let Ok(mut guard) = eng.host_shutdown.lock() {
        *guard = Some(tx);
    }

    let live_net = eng.host_live_net.clone();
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
            if let Err(e) = rt.block_on(run_host_server(cfg, live_net, stats.clone(), policy, rx))
            {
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
pub extern "system" fn Java_com_mypublicwifi_rust_RustBridge_nativeUpdateUpstreamNetwork(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    upstream_net_handle: jlong,
    dns_csv: JString<'_>,
) {
    let eng = GlobalEngine::instance();
    let dns_str = jstring_to_rust(&mut env, &dns_csv);
    let handle_u64 = upstream_net_handle as u64;
    if eng
        .host_live_net
        .update(handle_u64, parse_dns_csv(&dns_str))
    {
        eng.stats.log(format!(
            "تحديث شبكة المضيف (Handle:{} | DNS:{:?})",
            handle_u64,
            eng.host_live_net.dns_list()
        ));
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

    eng.client_live_net
        .update(wifi_net_handle as u64, Some(host_ip));

    let cfg = ClientConfig {
        host_tcp_port: tcp_port as u16,
        host_udp_port: udp_port as u16,
        virtual_client_ip: Ipv4Addr::new(10, 88, 0, 2),
        mtu: 1500,
    };

    let (tx, rx) = watch::channel(false);
    if let Ok(mut guard) = eng.client_shutdown.lock() {
        *guard = Some(tx);
    }

    #[cfg(unix)]
    {
        let live_net = eng.client_live_net.clone();
        let stats = eng.stats.clone();
        let res = std::thread::Builder::new()
            .name("mpw-rust-client".into())
            .spawn(move || {
                if let Err(e) = crate::client::run_client_on_tun_fd(
                    tun_fd,
                    cfg,
                    live_net,
                    protector,
                    stats.clone(),
                    rx,
                ) {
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
pub extern "system" fn Java_com_mypublicwifi_rust_RustBridge_nativeUpdateClientNetwork(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    wifi_net_handle: jlong,
    host_ip_jstr: JString<'_>,
) {
    let eng = GlobalEngine::instance();
    let host_ip_str = jstring_to_rust(&mut env, &host_ip_jstr);
    let parsed_ip = host_ip_str.trim().parse::<Ipv4Addr>().ok();
    eng.client_live_net
        .update(wifi_net_handle as u64, parsed_ip);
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
// Automated End-to-End Integration Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{run_client_packet_engine, ClientConfig, LiveClientNet};
    use crate::ip_packet::{
        build_dns_a_query, build_ipv4_udp_packet, build_ipv4_udp_packets_mtu_safe,
        extract_dns_qname, parse_dns_first_ipv4, parse_ipv4_udp, try_build_icmp_echo_reply,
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
    fn test_dns_query_builder_cname_parser_and_mtu_1500_jumbo_udp() {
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
        assert_eq!(parsed.src_port, 53111);
        assert_eq!(parsed.dst_port, 53);
        assert_eq!(extract_dns_qname(parsed.payload).unwrap(), "whatsapp.net");

        // 2. Large QUIC UDP payload (1450B payload = 1478B IPv4) fits cleanly in single MTU-1500 packet
        let quic_1450 = vec![0xABu8; 1450];
        let pkts_1450 = build_ipv4_udp_packets_mtu_safe(
            Ipv4Addr::new(142, 250, 1, 1),
            443,
            Ipv4Addr::new(10, 88, 0, 2),
            55000,
            &quic_1450,
            1500,
        );
        assert_eq!(pkts_1450.len(), 1);
        assert_eq!(pkts_1450[0].len(), 1478);
        assert_eq!(parse_ipv4_udp(&pkts_1450[0]).unwrap().payload.len(), 1450);

        // 3. Jumbo 2200B UDP datagram splits into 2 valid RFC-791 IPv4 fragments within MTU 1500
        let jumbo = vec![0xCDu8; 2200];
        let frags = build_ipv4_udp_packets_mtu_safe(
            Ipv4Addr::new(142, 250, 1, 1),
            443,
            Ipv4Addr::new(10, 88, 0, 2),
            55000,
            &jumbo,
            1500,
        );
        assert_eq!(frags.len(), 2);
        assert!(frags[0].len() <= 1500 && frags[1].len() <= 1500);
        // First fragment has MF bit set (0x2000), offset 0; second has MF=0 and offset=1480/8=185
        assert_eq!(u16::from_be_bytes([frags[0][6], frags[0][7]]), 0x2000);
        assert_eq!(u16::from_be_bytes([frags[1][6], frags[1][7]]), 185);
        assert_eq!(&frags[0][4..6], &frags[1][4..6]); // Same IP ID

        // 4. DNS A query builder + CNAME -> A answer parser
        let dns_q = build_dns_a_query("gemini.google.com", 0x1357).expect("DNS A query");
        assert_eq!(extract_dns_qname(&dns_q).unwrap(), "gemini.google.com");

        // Construct mock DNS response with 1 CNAME RR followed by 1 A RR (142.250.74.142)
        let mut dns_resp = dns_q.clone();
        dns_resp[2] = 0x81;
        dns_resp[3] = 0x80;
        dns_resp[6..8].copy_from_slice(&2u16.to_be_bytes()); // ANCOUNT = 2
        // RR1: pointer 0xC00C, TYPE=5 (CNAME), CLASS=1, TTL=60, RDLEN=2 (pointer 0xC00C)
        dns_resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0, 0, 0, 60, 0, 2, 0xC0, 0x0C]);
        // RR2: pointer 0xC00C, TYPE=1 (A), CLASS=1, TTL=60, RDLEN=4, 142.250.74.142
        dns_resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 142, 250, 74, 142]);
        assert_eq!(parse_dns_first_ipv4(&dns_resp), Some(Ipv4Addr::new(142, 250, 74, 142)));

        // 5. ICMP Echo Request -> Echo Reply builder
        let mut icmp_req = vec![0u8; 28];
        icmp_req[0] = 0x45;
        icmp_req[2..4].copy_from_slice(&28u16.to_be_bytes());
        icmp_req[8] = 64;
        icmp_req[9] = 1;
        icmp_req[12..16].copy_from_slice(&[10, 88, 0, 2]);
        icmp_req[16..20].copy_from_slice(&[8, 8, 8, 8]);
        icmp_req[20] = 8;
        let reply = try_build_icmp_echo_reply(&icmp_req).expect("ICMP reply");
        assert_eq!(&reply[12..16], &[8, 8, 8, 8]);
        assert_eq!(reply[20], 0);
    }

    #[tokio::test]
    async fn test_end_to_end_voip_udp_full_cone_quic_1450_and_voucher_dns() {
        let mock_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_dns_addr = mock_dns.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = mock_dns.recv_from(&mut buf).await {
                let mut resp = buf[..n].to_vec();
                resp[2] = 0x81;
                resp[3] = 0x80;
                resp.extend_from_slice(&[157, 240, 1, 55]);
                let _ = mock_dns.send_to(&resp, peer).await;
            }
        });

        let stun_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun_port = stun_peer.local_addr().unwrap().port();
        let rtp_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rtp_port = rtp_peer.local_addr().unwrap().port();
        let quic_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let quic_port = quic_peer.local_addr().unwrap().port();

        let (seen_ports_tx, mut seen_ports_rx) = mpsc::channel::<u16>(2);
        let sp_tx1 = seen_ports_tx.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, client_nat_addr) = stun_peer.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"STUN_BINDING_REQ");
            let _ = sp_tx1.send(client_nat_addr.port()).await;
            stun_peer.send_to(b"STUN_BINDING_OK", client_nat_addr).await.unwrap();
        });
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, client_nat_addr) = rtp_peer.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"WHATSAPP_OPUS_VOICE_FRAME_1");
            let _ = seen_ports_tx.send(client_nat_addr.port()).await;
            rtp_peer.send_to(b"WHATSAPP_OPUS_VOICE_REPLY_1", client_nat_addr).await.unwrap();
        });
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, client_nat_addr) = quic_peer.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, 12);
            // Reply with a 1450-byte QUIC HTTP/3 Gemini image payload!
            let big_quic = vec![0x77u8; 1450];
            quic_peer.send_to(&big_quic, client_nat_addr).await.unwrap();
        });

        let host_tcp_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host_tcp_port = host_tcp_probe.local_addr().unwrap().port();
        drop(host_tcp_probe);
        let host_udp_probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let host_udp_port = host_udp_probe.local_addr().unwrap().port();
        drop(host_udp_probe);

        let host_stats = Arc::new(EngineStats::new());
        let host_policy = Arc::new(PolicyEngine::new());
        let host_live_net = Arc::new(LiveUpstreamNet::new(0, vec![mock_dns_addr]));
        let (h_stop_tx, h_stop_rx) = watch::channel(false);

        tokio::spawn(run_host_server(
            HostConfig {
                tcp_port: host_tcp_port,
                udp_port: host_udp_port,
                proxy_port: 0,
            },
            host_live_net,
            host_stats.clone(),
            host_policy,
            h_stop_rx,
        ));
        tokio::time::sleep(Duration::from_millis(60)).await;

        let (tun_in_tx, tun_in_rx) = mpsc::channel::<Vec<u8>>(128);
        let (tun_out_tx, mut tun_out_rx) = mpsc::channel::<Vec<u8>>(128);
        let client_stats = Arc::new(EngineStats::new());
        let client_live_net = Arc::new(LiveClientNet::new(0, Ipv4Addr::new(127, 0, 0, 1)));
        let (c_stop_tx, c_stop_rx) = watch::channel(false);

        tokio::spawn(run_client_packet_engine(
            ClientConfig {
                host_tcp_port,
                host_udp_port,
                virtual_client_ip: Ipv4Addr::new(10, 88, 0, 2),
                mtu: 1500,
            },
            client_live_net,
            Arc::new(NoopProtector),
            client_stats.clone(),
            tun_in_rx,
            tun_out_tx,
            c_stop_rx,
        ));
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(client_stats.udp_fast_path_ready.load(std::sync::atomic::Ordering::Relaxed));

        // Inject DNS Query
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
        assert!(dns_reply.payload.ends_with(&[157, 240, 1, 55]));

        // Inject STUN + RTP VoIP UDP packets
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
        assert_eq!(parse_ipv4_udp(&stun_resp_raw).unwrap().payload, b"STUN_BINDING_OK");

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
        assert_eq!(
            parse_ipv4_udp(&rtp_resp_raw).unwrap().payload,
            b"WHATSAPP_OPUS_VOICE_REPLY_1"
        );

        assert_eq!(seen_ports_rx.recv().await.unwrap(), seen_ports_rx.recv().await.unwrap());

        // Inject 1450-byte QUIC packet test (simulating Gemini image download over UDP:443!)
        tun_in_tx
            .send(build_ipv4_udp_packet(
                Ipv4Addr::new(10, 88, 0, 2),
                52000,
                Ipv4Addr::new(127, 0, 0, 1),
                quic_port,
                b"QUIC_GET_IMG",
            ))
            .await
            .unwrap();
        let quic_resp_raw = tokio::time::timeout(Duration::from_secs(2), tun_out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let quic_resp = parse_ipv4_udp(&quic_resp_raw).unwrap();
        assert_eq!(quic_resp.payload.len(), 1450);
        assert!(quic_resp.payload.iter().all(|&b| b == 0x77));

        let _ = c_stop_tx.send(true);
        let _ = h_stop_tx.send(true);
    }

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
            c.max_transmission_unit = 1500;
            c
        }
    }

    #[tokio::test]
    async fn test_end_to_end_parallel_tcp_streams_via_smoltcp_any_ip() {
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
                    reply.extend(vec![0x5Au8; 128 * 1024]);
                    sock.write_all(&reply).await.unwrap();
                    let _ = sock.shutdown().await;
                });
            }
        });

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
            },
            Arc::new(LiveUpstreamNet::new(0, vec![])),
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
                host_tcp_port,
                host_udp_port,
                virtual_client_ip: Ipv4Addr::new(10, 88, 0, 2),
                mtu: 1500,
            },
            Arc::new(LiveClientNet::new(0, Ipv4Addr::new(127, 0, 0, 1))),
            Arc::new(NoopProtector),
            Arc::new(EngineStats::new()),
            tun_in_rx,
            tun_out_tx,
            c_stop_rx,
        ));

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
            tcp::SocketBuffer::new(vec![0; 262_144]),
            tcp::SocketBuffer::new(vec![0; 262_144]),
        );
        let mut s2 = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 262_144]),
            tcp::SocketBuffer::new(vec![0; 262_144]),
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
        let expected_len = 8 + 12 + 128 * 1024;

        let deadline = Instant::now() + Duration::from_secs(8);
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
                    let mut tmp = [0u8; 16384];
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
                    let mut tmp = [0u8; 16384];
                    let n = sock2.recv_slice(&mut tmp).unwrap();
                    recv2.extend_from_slice(&tmp[..n]);
                }
            }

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

    #[tokio::test]
    async fn test_proxy_8282_plain_http_pac_and_socks5_ipv6_fallback() {
        // 1. Mock plain HTTP origin server (like Windows NCSI or OCSP responder)
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = origin.accept().await {
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(req.starts_with("GET /connecttest.txt HTTP/1.1\r\n"));
                let body = b"Microsoft Connect Test";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                s.write_all(resp.as_bytes()).await.unwrap();
                s.write_all(body).await.unwrap();
                let _ = s.shutdown().await;
            }
        });

        let hp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host_tcp_port = hp.local_addr().unwrap().port();
        drop(hp);
        let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let host_udp_port = up.local_addr().unwrap().port();
        drop(up);
        let pp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = pp.local_addr().unwrap().port();
        drop(pp);

        let (h_stop_tx, h_stop_rx) = watch::channel(false);
        tokio::spawn(run_host_server(
            HostConfig {
                tcp_port: host_tcp_port,
                udp_port: host_udp_port,
                proxy_port,
            },
            Arc::new(LiveUpstreamNet::new(0, vec![])),
            Arc::new(EngineStats::new()),
            Arc::new(PolicyEngine::new()),
            h_stop_rx,
        ));
        tokio::time::sleep(Duration::from_millis(60)).await;

        let proxy_addr = format!("127.0.0.1:{}", proxy_port);

        // Test A: /pac endpoint
        {
            let mut s = tokio::net::TcpStream::connect(&proxy_addr).await.unwrap();
            s.write_all(
                format!("GET /pac HTTP/1.1\r\nHost: 192.168.49.1:{}\r\n\r\n", proxy_port).as_bytes(),
            )
            .await
            .unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            assert!(out.contains("200 OK"));
            assert!(out.contains("FindProxyForURL"));
            assert!(out.contains(&format!("PROXY 192.168.49.1:{}", proxy_port)));
            // Regression guard: PAC must never call isInNet() (stalls Edge DNS on Wi-Fi Direct)
            assert!(!out.contains("isInNet"));
            assert!(!out.contains("; DIRECT"));
        }

        // Test B: Plain HTTP proxy GET http://127.0.0.1:<origin_port>/connecttest.txt
        {
            let mut s = tokio::net::TcpStream::connect(&proxy_addr).await.unwrap();
            let req = format!(
                "GET http://127.0.0.1:{}/connecttest.txt HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Connection: keep-alive\r\n\r\n",
                origin_port, origin_port
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            assert!(out.contains("200 OK"));
            assert!(out.ends_with("Microsoft Connect Test"));
        }

        // Test C: SOCKS5 IPv6 ATYP=0x04 replies 0x08 (Address type not supported) for fast IPv4 fallback
        {
            let mut s = tokio::net::TcpStream::connect(&proxy_addr).await.unwrap();
            s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut method_resp = [0u8; 2];
            s.read_exact(&mut method_resp).await.unwrap();
            assert_eq!(method_resp, [0x05, 0x00]);

            // CONNECT to [::1]:443 (ATYP = 0x04)
            let mut req = vec![0x05, 0x01, 0x00, 0x04];
            req.extend_from_slice(&[0u8; 15]);
            req.push(1);
            req.extend_from_slice(&443u16.to_be_bytes());
            s.write_all(&req).await.unwrap();

            let mut resp = [0u8; 10];
            s.read_exact(&mut resp).await.unwrap();
            assert_eq!(resp[0], 0x05);
            assert_eq!(resp[1], 0x08);
        }

        // Test D: SOCKS5 UDP ASSOCIATE (CMD = 0x03) round-trip echo (Telegram Desktop VoIP)
        {
            let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let echo_port = udp_echo.local_addr().unwrap().port();
            tokio::spawn(async move {
                let mut b = [0u8; 256];
                if let Ok((n, src)) = udp_echo.recv_from(&mut b).await {
                    let _ = udp_echo.send_to(&b[..n], src).await;
                }
            });

            let mut ctrl = tokio::net::TcpStream::connect(&proxy_addr).await.unwrap();
            ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut m = [0u8; 2];
            ctrl.read_exact(&mut m).await.unwrap();
            assert_eq!(m, [0x05, 0x00]);

            // CMD=0x03 (UDP ASSOCIATE), ATYP=0x01, 0.0.0.0:0
            ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut rep = [0u8; 10];
            ctrl.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[0], 0x05);
            assert_eq!(rep[1], 0x00);
            let relay_ip = Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7]);
            let relay_port = u16::from_be_bytes([rep[8], rep[9]]);
            assert!(relay_port > 0);

            let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut pkt = vec![0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1];
            pkt.extend_from_slice(&echo_port.to_be_bytes());
            pkt.extend_from_slice(b"TG_UDP_OK");
            cli_udp.send_to(&pkt, (relay_ip, relay_port)).await.unwrap();

            let mut rbuf = [0u8; 256];
            let (rn, _) = tokio::time::timeout(Duration::from_secs(2), cli_udp.recv_from(&mut rbuf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&rbuf[10..rn], b"TG_UDP_OK");
        }

        let _ = h_stop_tx.send(true);
    }

    #[tokio::test]
    async fn test_host_rapid_restart_bind_retry_and_generation_guard() {
        use crate::protocol::{CMD_HEALTH_PING, MAGIC, STATUS_OK};

        let hp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host_tcp_port = hp.local_addr().unwrap().port();
        drop(hp);
        let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let host_udp_port = up.local_addr().unwrap().port();
        drop(up);
        let pp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = pp.local_addr().unwrap().port();
        drop(pp);

        let stats = Arc::new(EngineStats::new());
        let policy = Arc::new(PolicyEngine::new());
        let live_net = Arc::new(LiveUpstreamNet::new(0, vec![]));

        let (h1_stop_tx, h1_stop_rx) = watch::channel(false);
        tokio::spawn(run_host_server(
            HostConfig {
                tcp_port: host_tcp_port,
                udp_port: host_udp_port,
                proxy_port,
            },
            live_net.clone(),
            stats.clone(),
            policy.clone(),
            h1_stop_rx,
        ));
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(stats.host_running.load(std::sync::atomic::Ordering::SeqCst));

        // Rapid Pause -> Resume simulation: signal old host stop and immediately launch new host on same ports
        let _ = h1_stop_tx.send(true);
        let (h2_stop_tx, h2_stop_rx) = watch::channel(false);
        tokio::spawn(run_host_server(
            HostConfig {
                tcp_port: host_tcp_port,
                udp_port: host_udp_port,
                proxy_port,
            },
            live_net,
            stats.clone(),
            policy,
            h2_stop_rx,
        ));

        let mut health_ok = false;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Ok(mut sock) =
                tokio::net::TcpStream::connect(("127.0.0.1", host_tcp_port)).await
            {
                if sock
                    .write_all(&[MAGIC[0], MAGIC[1], CMD_HEALTH_PING])
                    .await
                    .is_ok()
                {
                    let mut reply = [0u8; 1];
                    if sock.read_exact(&mut reply).await.is_ok() && reply[0] == STATUS_OK {
                        health_ok = true;
                        break;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert!(health_ok, "restarted host failed health ping");

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(stats.host_generation.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(stats.host_running.load(std::sync::atomic::Ordering::SeqCst));

        let _ = h2_stop_tx.send(true);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(!stats.host_running.load(std::sync::atomic::Ordering::SeqCst));
    }
}
