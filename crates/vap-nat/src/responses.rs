use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use crate::packet::{parse_ipv4, parse_l4, set_ttl, L4Info, NatProto, ParsedIpv4, TCP_FLAG_RST};

const RESPONSE_INTERVAL: Duration = Duration::from_millis(200);
const ICMP_DEST_UNREACHABLE: u8 = 3;
const ICMP_PORT_UNREACHABLE: u8 = 3;

/// خمس استجابات كحد أقصى في الثانية لكل خيط NAT.
/// غرضها تشخيص الفشل، وليس الرد على كل حزمة زائدة.
#[derive(Default)]
pub struct ResponseRateLimiter {
    next_allowed: Option<Instant>,
}

impl ResponseRateLimiter {
    pub fn allow(&mut self, now: Instant) -> bool {
        if self.next_allowed.is_some_and(|next| now < next) {
            return false;
        }

        self.next_allowed = Some(now + RESPONSE_INTERVAL);
        true
    }
}

/// يستبدل الحزمة الأصلية برفض TCP RST صالح، أو يعيد false إذا لم تكن TCP.
pub fn build_tcp_reset(packet: &mut Vec<u8>) -> bool {
    let Some(ip) = parse_ipv4(packet) else {
        return false;
    };
    let Some(L4Info::Tcp {
        src_port,
        dst_port,
        ..
    }) = parse_l4(packet, &ip)
    else {
        return false;
    };

    let original_ttl = packet[8];
    let mut response = header_only(packet, ip.ihl, 6);
    response.resize(ip.ihl + 20, 0);

    response[ip.ihl..ip.ihl + 2].copy_from_slice(&dst_port.to_be_bytes());
    response[ip.ihl + 2..ip.ihl + 4].copy_from_slice(&src_port.to_be_bytes());
    response[ip.ihl + 12] = 5 << 4;
    response[ip.ihl + 13] = TCP_FLAG_RST;
    response[ip.ihl + 16..ip.ihl + 18].copy_from_slice(&[0, 0]);

    let total_len = response.len() as u16;
    write_u16(&mut response, 2, total_len);
    response[4..8].fill(0);
    response[8] = original_ttl.clamp(1, 64);
    finish_l4_checksum(&mut response, 0, 6);
    finish_ipv4_checksum(&mut response, 0);
    *packet = response;
    true
}

/// يبني ICMP Type 3 Code 3 يحتوي ترويسة الحزمة المرفوضة.
pub fn build_icmp_port_unreachable(packet: &mut Vec<u8>) -> bool {
    let Some(ip) = parse_ipv4(packet) else {
        return false;
    };

    let original_header_end = ip.ihl;
    let original_ttl = packet[8];
    let original_l4 = packet[original_header_end..].to_vec();
    let l4_copy_len = icmp_embedded_transport_len(&original_l4, ip.protocol);
    if l4_copy_len == 0 {
        return false;
    }

    let mut response = header_only(packet, ip.ihl, 1);
    response[4..8].fill(0);
    response[8] = original_ttl.clamp(1, 64);

    response.resize(ip.ihl + 8, 0);
    let icmp_offset = ip.ihl;
    response[icmp_offset] = ICMP_DEST_UNREACHABLE;
    response[icmp_offset + 1] = ICMP_PORT_UNREACHABLE;

    // ترويسة IPv4 الأصلية وأول 8 بايت من بياناتها، وفق RFC 792.
    response.extend_from_slice(&packet[..original_header_end + l4_copy_len]);

    // تُحسب checksum للترويسة المضمّنة وطبقة النقل المضمّنة عند توفرها.
    let embedded_offset = icmp_offset + 8;
    finish_embedded_checksums(&mut response, embedded_offset);

    let total_len = response.len() as u16;
    write_u16(&mut response, 2, total_len);
    finish_icmp_checksum(&mut response, icmp_offset);
    finish_ipv4_checksum(&mut response, 0);
    *packet = response;
    true
}

/// يعكس أخطاء ICMP الصادرة لجلسة معروفة، بما فيها الترويسة المضمّنة.
///
/// القيمة المرجعة هي عدد بايتات الحزمة الجديدة. تعيد None إذا لم تكن الحزمة
/// خطأ ICMP صالحًا أو لم تطابق جلسة NAT موجودة.
pub fn rewrite_outbound_icmp_error<F>(
    packet: &mut Vec<u8>,
    gateway_ip: Ipv4Addr,
    upstream_ip: Ipv4Addr,
    ttl_fix: bool,
    lookup: F,
) -> Option<usize>
where
    F: FnOnce(NatProto, Ipv4Addr, u16, Ipv4Addr, u16) -> Option<u16>,
{
    let outer = parse_ipv4(packet)?;
    let L4Info::IcmpErrorEmbedded {
        inner_offset,
        inner_ihl,
        inner_proto,
        inner_src_port,
        inner_dst_ip,
        inner_dst_port,
    } = parse_l4(packet, &outer)?
    else {
        return None;
    };

    // مصدر الخطأ الخارجي هو الجهة التي استلمت الحزمة الأصلية.
    if outer.src_ip != inner_dst_ip {
        return None;
    }

    let octets: [u8; 4] = packet
        .get(inner_offset + 12..inner_offset + 16)?
        .try_into()
        .ok()?;
    let client_ip = Ipv4Addr::from(octets);
    );
    if client_ip != outer.dst_ip {
        return None;
    }

    let mapped_port = lookup(
        inner_proto,
        client_ip,
        inner_src_port,
        inner_dst_ip,
        inner_dst_port,
    )?;

    // يجب تثبيت checksum الترويسة المضمّنة الأصلية قبل تعديلها.
    // بعض مصادر ICMP تترك checksum داخل الرسالة المضمّنة غير مكتملة.
    finish_embedded_checksums(packet, inner_offset);

    // تحديث عنوان المصدر المضمّن أولاً ليُحسب ضمن L4 pseudo-header.
    packet[inner_offset + 12..inner_offset + 16].copy_from_slice(&upstream_ip.octets());

    match inner_proto {
        NatProto::Tcp | NatProto::Udp => {
            write_u16(packet, inner_offset + inner_ihl, mapped_port);
            finish_l4_checksum(packet, inner_offset, protocol_number(inner_proto));
        }
        NatProto::Icmp => {
            write_u16(packet, inner_offset + inner_ihl + 4, mapped_port);
            finish_icmp_checksum(packet, inner_offset + inner_ihl);
        }
    }

    finish_ipv4_checksum(packet, inner_offset);

    packet[12..16].copy_from_slice(&gateway_ip.octets());
    packet[16..20].copy_from_slice(&inner_dst_ip.octets());
    if ttl_fix {
        set_ttl(packet, 64);
    }

    finish_icmp_checksum(packet, outer.ihl);
    finish_ipv4_checksum(packet, 0);
    Some(packet.len())
}

fn header_only(packet: &[u8], ihl: usize, protocol: u8) -> Vec<u8> {
    let mut result = packet[..ihl].to_vec();
    result[2..4].fill(0);
    result[6..8].fill(0);
    result[9] = protocol;
    result[10..12].fill(0);
    // عكس عنوان المصدر والوجهة لإعادة الرد إلى العميل.
    result[12..16].copy_from_slice(&packet[16..20]);
    result[16..20].copy_from_slice(&packet[12..16]);
    result
}

fn icmp_embedded_transport_len(l4: &[u8], protocol: u8) -> usize {
    match protocol {
        6 if l4.len() >= 20 => {
            // يحتاج حساب TCP Checksum إلى الترويسة الكاملة، حتى لو كانت أكبر من 8 بايت.
            let data_offset = ((l4[12] >> 4) as usize) * 4;
            (20..=l4.len())
                .contains(&data_offset)
                .then_some(data_offset)
                .unwrap_or(20)
        }
        17 if l4.len() >= 8 => 8,
        1 if l4.len() >= 8 => 8,
        _ => l4.len().min(8),
    }
    .min(l4.len())
}

fn finish_embedded_checksums(packet: &mut [u8], ip_offset: usize) {
    let Some(inner) = parse_ipv4(&packet[ip_offset..]) else {
        return;
    };

    match inner.protocol {
        6 | 17 => finish_l4_checksum(packet, ip_offset, inner.protocol),
        1 => finish_icmp_checksum(packet, ip_offset + inner.ihl),
        _ => {}
    }
    finish_ipv4_checksum(packet, ip_offset);
}

fn finish_ipv4_checksum(packet: &mut [u8], offset: usize) {
    if packet.len() < offset + 20 {
        return;
    }
    let ihl = ((packet[offset] & 0x0f) as usize) * 4;
    if ihl < 20 || packet.len() < offset + ihl {
        return;
    }

    packet[offset + 10..offset + 12].fill(0);
    let sum = internet_checksum(&packet[offset..offset + ihl]);
    write_u16(packet, offset + 10, sum);
}

fn finish_icmp_checksum(packet: &mut [u8], offset: usize) {
    if packet.len() < offset + 8 {
        return;
    }
    packet[offset + 2..offset + 4].fill(0);
    let sum = internet_checksum(&packet[offset..]);
    write_u16(packet, offset + 2, sum);
}

fn finish_l4_checksum(packet: &mut [u8], ip_offset: usize, protocol: u8) {
    let Some(ip) = parse_ipv4(&packet[ip_offset..]) else {
        return;
    };
    if packet.len() < ip_offset + ip.ihl + 8 {
        return;
    }

    let checksum_offset = match protocol {
        6 if packet.len() >= ip_offset + ip.ihl + 20 => ip_offset + ip.ihl + 16,
        17 => ip_offset + ip.ihl + 6,
        _ => return,
    };
    packet[checksum_offset..checksum_offset + 2].fill(0);

    let transport = &packet[ip_offset + ip.ihl..];
    let mut sum = pseudo_header_sum(ip, transport.len() as u32);

    let mut chunks = transport.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u32) << 8;
    }

    let mut checksum = fold_checksum(sum);
    if protocol == 17 && checksum == 0 {
        checksum = 0xffff;
    }
    write_u16(packet, checksum_offset, checksum);
}

fn pseudo_header_sum(ip: ParsedIpv4, transport_len: u32) -> u32 {
    let src = ip.src_ip.octets();
    let dst = ip.dst_ip.octets();
    u16::from_be_bytes([src[0], src[1]]) as u32
        + u16::from_be_bytes([src[2], src[3]]) as u32
        + u16::from_be_bytes([dst[0], dst[1]]) as u32
        + u16::from_be_bytes([dst[2], dst[3]]) as u32
        + ip.protocol as u32
        + transport_len
}

fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = bytes.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u32) << 8;
    }
    fold_checksum(sum)
}

fn fold_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn protocol_number(proto: NatProto) -> u8 {
    match proto {
        NatProto::Tcp => 6,
        NatProto::Udp => 17,
        NatProto::Icmp => 1,
    }
}

fn write_u16(buffer: &mut [u8], offset: usize, value: u16) {
    buffer[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp_packet() -> Vec<u8> {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&[192, 168, 42, 20]);
        packet[16..20].copy_from_slice(&[93, 184, 216, 34]);
        packet[20..22].copy_from_slice(&51_000u16.to_be_bytes());
        packet[22..24].copy_from_slice(&443u16.to_be_bytes());
        packet[32] = 5 << 4;
        packet[33] = 0x02;
        packet
    }

    #[test]
    fn limiter_allows_five_responses_per_second() {
        let start = Instant::now();
        let mut limiter = ResponseRateLimiter::default();

        assert!(limiter.allow(start));
        assert!(!limiter.allow(start + Duration::from_millis(100)));
        assert!(limiter.allow(start + Duration::from_millis(200)));
    }

    #[test]
    fn reset_reverses_ports_and_removes_payload() {
        let mut packet = tcp_packet();
        packet.extend_from_slice(b"payload");

        assert!(build_tcp_reset(&mut packet));
        let ip = parse_ipv4(&packet).unwrap();
        let l4 = parse_l4(&packet, &ip).unwrap();

        assert_eq!(packet.len(), 40);
        assert_eq!(ip.src_ip, Ipv4Addr::new(93, 184, 216, 34));
        assert_eq!(ip.dst_ip, Ipv4Addr::new(192, 168, 42, 20));
        assert!(matches!(
            l4,
            L4Info::Tcp {
                src_port: 443,
                dst_port: 51_000,
                flags: TCP_FLAG_RST,
                ..
            }
        ));
        assert_eq!(internet_checksum(&packet[..20]), 0);

        let mut tcp_sum = pseudo_header_sum(ip, (packet.len() - ip.ihl) as u32);
        for chunk in packet[ip.ihl..].chunks_exact(2) {
            tcp_sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        assert_eq!(fold_checksum(tcp_sum), 0);
    }

    #[test]
    fn udp_exhaustion_generates_valid_icmp() {
        let mut packet = vec![0u8; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[192, 168, 42, 20]);
        packet[16..20].copy_from_slice(&[8, 8, 8, 8]);
        packet[20..22].copy_from_slice(&51_000u16.to_be_bytes());
        packet[22..24].copy_from_slice(&53u16.to_be_bytes());

        assert!(build_icmp_port_unreachable(&mut packet));
        assert_eq!(packet.len(), 56);
        assert_eq!(&packet[12..16], &[8, 8, 8, 8]);
        assert_eq!(&packet[16..20], &[192, 168, 42, 20]);
        assert_eq!(packet[20], 3);
        assert_eq!(packet[21], 3);
        assert_eq!(packet[28], 0x45);
        assert_eq!(&packet[40..44], &[192, 168, 42, 20]);
        assert_eq!(&packet[44..48], &[8, 8, 8, 8]);
        assert_eq!(internet_checksum(&packet[28..48]), 0);
        assert_eq!(internet_checksum(&packet[20..]), 0);
        assert_eq!(internet_checksum(&packet[..20]), 0);
    }
}
