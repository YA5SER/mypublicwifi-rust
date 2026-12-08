use std::net::Ipv4Addr;

pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

#[derive(Debug, Clone, Copy)]
pub struct Ipv4UdpView<'a> {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

/// Inspect the IP version & protocol of a raw TUN packet.
#[inline]
pub fn inspect_ipv4_protocol(pkt: &[u8]) -> Option<(u8, usize, usize)> {
    if pkt.len() < 20 {
        return None;
    }
    if (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return None;
    }
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let end = total_len.min(pkt.len());
    if end < ihl {
        return None;
    }
    Some((pkt[9], ihl, end))
}

/// Zero-copy parser for an IPv4 + UDP packet coming from `tun0`.
pub fn parse_ipv4_udp(pkt: &[u8]) -> Option<Ipv4UdpView<'_>> {
    let (proto, ihl, end) = inspect_ipv4_protocol(pkt)?;
    if proto != IPPROTO_UDP {
        return None;
    }
    // Ignore fragmented UDP packets (tun0 MTU 1380 prevents fragmentation)
    let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    if (flags_frag & 0x3FFF) != 0 {
        return None;
    }
    if end < ihl + 8 {
        return None;
    }
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let udp = &pkt[ihl..end];
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if udp_len < 8 || udp.len() < udp_len {
        return None;
    }
    Some(Ipv4UdpView {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        payload: &udp[8..udp_len],
    })
}

/// Build a complete RFC-791 IPv4 + RFC-768 UDP packet ready to be written into `tun0`.
pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = (20 + 8 + payload.len()) as u16;
    let mut pkt = vec![0u8; total_len as usize];

    // IPv4 Header (20 bytes)
    pkt[0] = 0x45; // Version 4, IHL 5
    pkt[1] = 0x00; // DSCP / ECN
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[4..6].copy_from_slice(&0u16.to_be_bytes()); // Identification
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
    pkt[8] = 64; // TTL
    pkt[9] = IPPROTO_UDP;
    // pkt[10..12] = checksum (filled below)
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());

    let ip_csum = ipv4_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // UDP Header (8 bytes)
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    // pkt[26..28] = UDP checksum
    pkt[28..].copy_from_slice(payload);

    let udp_csum = udp_ipv4_checksum(src_ip, dst_ip, &pkt[20..]);
    pkt[26..28].copy_from_slice(&udp_csum.to_be_bytes());

    pkt
}

/// Build an ICMP Echo Reply (`type = 0`) if `pkt` is an IPv4 ICMP Echo Request (`type = 8`).
pub fn try_build_icmp_echo_reply(pkt: &[u8]) -> Option<Vec<u8>> {
    let (proto, ihl, end) = inspect_ipv4_protocol(pkt)?;
    if proto != IPPROTO_ICMP || end < ihl + 8 {
        return None;
    }
    let icmp = &pkt[ihl..end];
    if icmp[0] != 8 || icmp[1] != 0 {
        return None;
    }
    let mut reply = pkt[..end].to_vec();
    // Swap src_ip and dst_ip
    let src = [pkt[12], pkt[13], pkt[14], pkt[15]];
    let dst = [pkt[16], pkt[17], pkt[18], pkt[19]];
    reply[12..16].copy_from_slice(&dst);
    reply[16..20].copy_from_slice(&src);
    reply[8] = 64; // Fresh TTL
    reply[10] = 0;
    reply[11] = 0;
    let ip_csum = ipv4_checksum(&reply[0..ihl]);
    reply[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // ICMP Echo Reply: type = 0
    reply[ihl] = 0;
    reply[ihl + 2] = 0;
    reply[ihl + 3] = 0;
    let icmp_csum = ones_complement_checksum(&reply[ihl..end]);
    reply[ihl + 2..ihl + 4].copy_from_slice(&icmp_csum.to_be_bytes());

    Some(reply)
}

pub fn ipv4_checksum(header: &[u8]) -> u16 {
    ones_complement_checksum(header)
}

fn ones_complement_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += ((rem as u16) << 8) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_ipv4_checksum(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, udp_packet: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let s = src_ip.octets();
    let d = dst_ip.octets();
    sum += u16::from_be_bytes([s[0], s[1]]) as u32;
    sum += u16::from_be_bytes([s[2], s[3]]) as u32;
    sum += u16::from_be_bytes([d[0], d[1]]) as u32;
    sum += u16::from_be_bytes([d[2], d[3]]) as u32;
    sum += IPPROTO_UDP as u32;
    sum += (udp_packet.len() as u16) as u32;

    let mut chunks = udp_packet.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += ((rem as u16) << 8) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let res = !(sum as u16);
    if res == 0 {
        0xFFFF
    } else {
        res
    }
}

/// Safely extract the queried domain name (QNAME) from a DNS UDP payload.
pub fn extract_dns_qname(dns: &[u8]) -> Option<String> {
    if dns.len() < 17 {
        return None;
    }
    let qdcount = u16::from_be_bytes([dns[4], dns[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    while pos < dns.len() {
        let len = dns[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        // Reject pointer compression in first QNAME or invalid label lengths
        if (len & 0xC0) != 0 || len > 63 || pos + len > dns.len() {
            return None;
        }
        let label = std::str::from_utf8(&dns[pos..pos + len]).ok()?;
        labels.push(label);
        pos += len;
        if labels.len() > 16 {
            return None;
        }
    }
    if labels.is_empty() {
        None
    } else {
        Some(labels.join(".").to_ascii_lowercase())
    }
}

/// Safely extract the TLS Server Name Indication (SNI) hostname from a TLS ClientHello record.
pub fn extract_tls_sni(buf: &[u8]) -> Option<String> {
    // TLS Record: ContentType == Handshake (0x16)
    if buf.len() < 43 || buf[0] != 0x16 {
        return None;
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let end = (5 + record_len).min(buf.len());
    let hs = &buf[5..end];
    // HandshakeType == ClientHello (0x01)
    if hs.len() < 38 || hs[0] != 0x01 {
        return None;
    }
    let mut pos = 4 + 2 + 32; // handshake hdr (4) + client_version (2) + random (32)
    if pos >= hs.len() {
        return None;
    }
    let session_id_len = hs[pos] as usize;
    pos += 1 + session_id_len;
    if pos + 2 > hs.len() {
        return None;
    }
    let cipher_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2 + cipher_len;
    if pos >= hs.len() {
        return None;
    }
    let comp_len = hs[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > hs.len() {
        return None;
    }
    let ext_total_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total_len).min(hs.len());
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            // server_name extension
            let sni = &hs[pos..pos + ext_len];
            let name_type = sni[2];
            let name_len = u16::from_be_bytes([sni[3], sni[4]]) as usize;
            if name_type == 0 && 5 + name_len <= sni.len() {
                if let Ok(host) = std::str::from_utf8(&sni[5..5 + name_len]) {
                    return Some(host.to_ascii_lowercase());
                }
            }
        }
        pos += ext_len;
    }
    None
}
