use std::io;
use std::net::Ipv4Addr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Wire magic bytes ("MW" = MyPublicWiFi Rust Tunnel)
pub const MAGIC: [u8; 2] = [b'M', b'W'];

/// Default Host TCP Tunnel port (carries per-connection TCP streams & TCP-framed UDP fallback)
pub const DEFAULT_TCP_TUNNEL_PORT: u16 = 9050;
/// Default Host Fast-Path UDP Relay port (zero head-of-line blocking for WhatsApp/Telegram VoIP RTP/STUN)
pub const DEFAULT_UDP_TUNNEL_PORT: u16 = 9051;
/// Default Standard SOCKS5 + HTTP CONNECT port (for laptops/browsers without companion mode)
pub const DEFAULT_PROXY_PORT: u16 = 8282;

/// TCP Tunnel Stream Commands (sent immediately after opening a TCP stream to Host :9050)
pub const CMD_TCP_CONNECT: u8 = 0x01;
pub const CMD_UDP_OVER_TCP: u8 = 0x02;
pub const CMD_HEALTH_PING: u8 = 0x03;

pub const STATUS_OK: u8 = 0x00;
pub const STATUS_BLOCKED: u8 = 0x01;
pub const STATUS_CONNECT_ERR: u8 = 0x02;

/// UDP Fast-Path Packet Types (sent over local Wi-Fi UDP :9051)
pub const UDP_FRAME_DATA: u8 = 0x10;
pub const UDP_FRAME_PING: u8 = 0x11;
pub const UDP_FRAME_PONG: u8 = 0x12;

/// Decoded UDP relay datagram header:
/// `[MAGIC: 2B] [TYPE: 1B] [CLIENT_SRC_PORT: 2B] [PEER_IPV4: 4B] [PEER_PORT: 2B] [LEN: 2B] [PAYLOAD...]`
pub const UDP_HEADER_LEN: usize = 13;

#[derive(Debug, Clone)]
pub struct UdpTunnelFrame {
    pub frame_type: u8,
    pub client_src_port: u16,
    pub peer_ip: Ipv4Addr,
    pub peer_port: u16,
    pub payload: Vec<u8>,
}

impl UdpTunnelFrame {
    pub fn encode_data(
        client_src_port: u16,
        peer_ip: Ipv4Addr,
        peer_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let len = payload.len().min(u16::MAX as usize) as u16;
        let mut out = Vec::with_capacity(UDP_HEADER_LEN + len as usize);
        out.extend_from_slice(&MAGIC);
        out.push(UDP_FRAME_DATA);
        out.extend_from_slice(&client_src_port.to_be_bytes());
        out.extend_from_slice(&peer_ip.octets());
        out.extend_from_slice(&peer_port.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&payload[..len as usize]);
        out
    }

    pub fn encode_ping(nonce: u16) -> [u8; UDP_HEADER_LEN] {
        let mut out = [0u8; UDP_HEADER_LEN];
        out[0..2].copy_from_slice(&MAGIC);
        out[2] = UDP_FRAME_PING;
        out[3..5].copy_from_slice(&nonce.to_be_bytes());
        out
    }

    pub fn encode_pong(nonce: u16) -> [u8; UDP_HEADER_LEN] {
        let mut out = [0u8; UDP_HEADER_LEN];
        out[0..2].copy_from_slice(&MAGIC);
        out[2] = UDP_FRAME_PONG;
        out[3..5].copy_from_slice(&nonce.to_be_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < UDP_HEADER_LEN || buf[0..2] != MAGIC {
            return None;
        }
        let frame_type = buf[2];
        let client_src_port = u16::from_be_bytes([buf[3], buf[4]]);
        let peer_ip = Ipv4Addr::new(buf[5], buf[6], buf[7], buf[8]);
        let peer_port = u16::from_be_bytes([buf[9], buf[10]]);
        let len = u16::from_be_bytes([buf[11], buf[12]]) as usize;
        if buf.len() < UDP_HEADER_LEN + len {
            return None;
        }
        Some(Self {
            frame_type,
            client_src_port,
            peer_ip,
            peer_port,
            payload: buf[UDP_HEADER_LEN..UDP_HEADER_LEN + len].to_vec(),
        })
    }
}

/// Write a `CMD_TCP_CONNECT` handshake header:
/// `[MAGIC: 2B] [CMD_TCP_CONNECT: 1B] [DST_IPV4: 4B] [DST_PORT: 2B]` (9 bytes total)
pub async fn write_tcp_connect_req<W: AsyncWrite + Unpin>(
    writer: &mut W,
    dst_ip: Ipv4Addr,
    dst_port: u16,
) -> io::Result<()> {
    let mut hdr = [0u8; 9];
    hdr[0..2].copy_from_slice(&MAGIC);
    hdr[2] = CMD_TCP_CONNECT;
    hdr[3..7].copy_from_slice(&dst_ip.octets());
    hdr[7..9].copy_from_slice(&dst_port.to_be_bytes());
    writer.write_all(&hdr).await?;
    writer.flush().await
}

/// Write a `CMD_UDP_OVER_TCP` stream header:
/// `[MAGIC: 2B] [CMD_UDP_OVER_TCP: 1B]`
pub async fn write_udp_over_tcp_init<W: AsyncWrite + Unpin>(writer: &mut W) -> io::Result<()> {
    let hdr = [MAGIC[0], MAGIC[1], CMD_UDP_OVER_TCP];
    writer.write_all(&hdr).await?;
    writer.flush().await
}

/// Write one framed UDP datagram over a `CMD_UDP_OVER_TCP` stream
pub async fn write_udp_frame_over_tcp<W: AsyncWrite + Unpin>(
    writer: &mut W,
    client_src_port: u16,
    peer_ip: Ipv4Addr,
    peer_port: u16,
    payload: &[u8],
) -> io::Result<()> {
    let raw = UdpTunnelFrame::encode_data(client_src_port, peer_ip, peer_port, payload);
    writer.write_all(&raw).await
}

/// Write a `UDP_FRAME_PING` keepalive over a `CMD_UDP_OVER_TCP` stream
pub async fn write_udp_ping_over_tcp<W: AsyncWrite + Unpin>(
    writer: &mut W,
    nonce: u16,
) -> io::Result<()> {
    let raw = UdpTunnelFrame::encode_ping(nonce);
    writer.write_all(&raw).await?;
    writer.flush().await
}

/// Read one framed UDP datagram from a `CMD_UDP_OVER_TCP` stream
pub async fn read_udp_frame_over_tcp<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<UdpTunnelFrame> {
    let mut hdr = [0u8; UDP_HEADER_LEN];
    reader.read_exact(&mut hdr).await?;
    if hdr[0..2] != MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid UDP-over-TCP magic",
        ));
    }
    let frame_type = hdr[2];
    let client_src_port = u16::from_be_bytes([hdr[3], hdr[4]]);
    let peer_ip = Ipv4Addr::new(hdr[5], hdr[6], hdr[7], hdr[8]);
    let peer_port = u16::from_be_bytes([hdr[9], hdr[10]]);
    let len = u16::from_be_bytes([hdr[11], hdr[12]]) as usize;
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok(UdpTunnelFrame {
        frame_type,
        client_src_port,
        peer_ip,
        peer_port,
        payload,
    })
}
