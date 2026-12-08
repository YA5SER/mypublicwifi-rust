use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{SocketAddr, TcpStream as StdTcpStream, UdpSocket as StdUdpSocket};
use std::sync::Arc;
use tokio::net::{TcpStream, UdpSocket};

/// Callback used on Android to:
/// 1) On Host: pin outbound sockets to the authenticated Upstream Wi-Fi `net_handle_t` (`wlan0`).
/// 2) On Client: call `VpnService.protect(fd)` + pin tunnel sockets to the local Hotspot/Wi-Fi Direct `net_handle_t`.
pub trait SocketProtector: Send + Sync + 'static {
    fn protect_socket_fd(&self, fd: i32) -> bool;
}

pub struct NoopProtector;
impl SocketProtector for NoopProtector {
    fn protect_socket_fd(&self, _fd: i32) -> bool {
        true
    }
}

/// Bind an Android raw socket FD directly to a specific `android.net.Network.getNetworkHandle()`
/// using the official NDK `android_setsocknetwork` API (`<android/multinetwork.h>`, API 23+).
#[cfg(target_os = "android")]
pub fn bind_fd_to_android_network(net_handle: u64, fd: i32) -> bool {
    #[link(name = "android")]
    extern "C" {
        fn android_setsocknetwork(network: u64, fd: libc::c_int) -> libc::c_int;
    }
    if net_handle == 0 {
        return true;
    }
    // SAFETY: `android_setsocknetwork` is thread-safe and operates strictly on a valid open socket fd.
    let rc = unsafe { android_setsocknetwork(net_handle, fd) };
    rc == 0
}

#[cfg(not(target_os = "android"))]
pub fn bind_fd_to_android_network(_net_handle: u64, _fd: i32) -> bool {
    true
}

#[cfg(unix)]
fn extract_raw_fd(sock: &Socket) -> i32 {
    use std::os::fd::AsRawFd;
    sock.as_raw_fd()
}

#[cfg(windows)]
fn extract_raw_fd(_sock: &Socket) -> i32 {
    0
}

/// Open an async `tokio::net::TcpStream` whose underlying OS socket was protected & bound
/// BEFORE calling `connect()` (preventing VPN routing loops and Android unvalidated-Wi-Fi drops).
pub async fn connect_protected_tcp(
    target: SocketAddr,
    net_handle: u64,
    protector: Option<&Arc<dyn SocketProtector>>,
    timeout: std::time::Duration,
) -> io::Result<TcpStream> {
    let domain = match target {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    let _ = sock.set_nodelay(true);
    let _ = sock.set_keepalive(true);

    let fd = extract_raw_fd(&sock);
    if let Some(p) = protector {
        if !p.protect_socket_fd(fd) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "VpnService.protect(tcp_fd) returned false",
            ));
        }
    }
    let _ = bind_fd_to_android_network(net_handle, fd);

    sock.set_nonblocking(true)?;
    let std_stream: StdTcpStream = sock.into();
    let tcp_socket = tokio::net::TcpSocket::from_std_stream(std_stream);

    let stream = tokio::time::timeout(timeout, tcp_socket.connect(target))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP connect timed out"))??;

    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Create an async `tokio::net::UdpSocket` bound to `bind_addr` whose underlying OS socket
/// was protected & bound to `net_handle`.
pub fn bind_protected_udp(
    bind_addr: SocketAddr,
    net_handle: u64,
    protector: Option<&Arc<dyn SocketProtector>>,
) -> io::Result<UdpSocket> {
    let domain = match bind_addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_reuse_address(true);
    let _ = sock.set_recv_buffer_size(512 * 1024);
    let _ = sock.set_send_buffer_size(512 * 1024);

    let fd = extract_raw_fd(&sock);
    if let Some(p) = protector {
        if !p.protect_socket_fd(fd) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "VpnService.protect(udp_fd) returned false",
            ));
        }
    }
    let _ = bind_fd_to_android_network(net_handle, fd);

    sock.bind(&bind_addr.into())?;
    sock.set_nonblocking(true)?;
    let std_udp: StdUdpSocket = sock.into();
    UdpSocket::from_std(std_udp)
}
