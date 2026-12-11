use std::net::Ipv4Addr;

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NatProto {
    Tcp,
    Udp,
    Icmp,
}

#[derive(Debug, Clone, Copy)]
pub struct ParsedIpv4 {
    pub ihl: usize,
    pub protocol: u8,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
}

#[derive(Debug, Clone, Copy)]
pub enum L4Info {
    Tcp {
        src_port: u16,
        dst_port: u16,
        flags: u8,
    },
    Udp {
        src_port: u16,
        dst_port: u16,
    },
    IcmpEcho {
        icmp_type: u8, // 8 = Request, 0 = Reply
        echo_id: u16,
    },
    /// رسائل خطأ ICMP (مثل Fragmentation Needed Type 3 أو Time Exceeded Type 11)
    /// تحتوي بداخلها على ترويسة الحزمة الأصلية لعكس الـ NAT وتمكين PMTUD
    IcmpErrorEmbedded {
        inner_offset: usize,
        inner_ihl: usize,
        inner_proto: NatProto,
        inner_src_port: u16,
        inner_dst_ip: Ipv4Addr,
        inner_dst_port: u16,
    },
}

pub fn parse_ipv4(buf: &[u8]) -> Option<ParsedIpv4> {
    if buf.len() < 20 {
        return None;
    }
    if (buf[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((buf[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ihl > buf.len() {
        return None;
    }
    Some(ParsedIpv4 {
        ihl,
        protocol: buf[9],
        src_ip: Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]),
        dst_ip: Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]),
    })
}

pub fn parse_l4(buf: &[u8], ip: &ParsedIpv4) -> Option<L4Info> {
    let ihl = ip.ihl;
    match ip.protocol {
        PROTO_TCP => {
            if buf.len() < ihl + 20 {
                return None;
            }
            Some(L4Info::Tcp {
                src_port: u16::from_be_bytes([buf[ihl], buf[ihl + 1]]),
                dst_port: u16::from_be_bytes([buf[ihl + 2], buf[ihl + 3]]),
                flags: buf[ihl + 13],
            })
        }
        PROTO_UDP => {
            if buf.len() < ihl + 8 {
                return None;
            }
            Some(L4Info::Udp {
                src_port: u16::from_be_bytes([buf[ihl], buf[ihl + 1]]),
                dst_port: u16::from_be_bytes([buf[ihl + 2], buf[ihl + 3]]),
            })
        }
        PROTO_ICMP => {
            if buf.len() < ihl + 8 {
                return None;
            }
            let icmp_type = buf[ihl];
            match icmp_type {
                8 | 0 => {
                    let echo_id = u16::from_be_bytes([buf[ihl + 4], buf[ihl + 5]]);
                    Some(L4Info::IcmpEcho { icmp_type, echo_id })
                }
                3 | 11 => {
                    // الحزمة الأصلية تبدأ بعد 8 بايت من ترويسة ICMP
                    let inner_offset = ihl + 8;
                    if buf.len() < inner_offset + 28 {
                        return None;
                    }
                    let inner_slice = &buf[inner_offset..];
                    let inner_ip = parse_ipv4(inner_slice)?;
                    let l4_off = inner_offset + inner_ip.ihl;
                    if buf.len() < l4_off + 8 {
                        return None;
                    }
                    let (inner_proto, inner_src_port, inner_dst_port) = match inner_ip.protocol {
                        PROTO_TCP => (
                            NatProto::Tcp,
                            u16::from_be_bytes([buf[l4_off], buf[l4_off + 1]]),
                            u16::from_be_bytes([buf[l4_off + 2], buf[l4_off + 3]]),
                        ),
                        PROTO_UDP => (
                            NatProto::Udp,
                            u16::from_be_bytes([buf[l4_off], buf[l4_off + 1]]),
                            u16::from_be_bytes([buf[l4_off + 2], buf[l4_off + 3]]),
                        ),
                        PROTO_ICMP => (
                            NatProto::Icmp,
                            u16::from_be_bytes([buf[l4_off + 4], buf[l4_off + 5]]),
                            0,
                        ),
                        _ => return None,
                    };
                    Some(L4Info::IcmpErrorEmbedded {
                        inner_offset,
                        inner_ihl: inner_ip.ihl,
                        inner_proto,
                        inner_src_port,
                        inner_dst_ip: inner_ip.dst_ip,
                        inner_dst_port,
                    })
                }
                _ => None,
            }
        }
        _ => None,
    }
}

#[inline]
pub fn set_src_ip(buf: &mut [u8], ip: Ipv4Addr) {
    buf[12..16].copy_from_slice(&ip.octets());
}

#[inline]
pub fn set_dst_ip(buf: &mut [u8], ip: Ipv4Addr) {
    buf[16..20].copy_from_slice(&ip.octets());
}

#[inline]
pub fn set_ttl(buf: &mut [u8], ttl: u8) {
    buf[8] = ttl;
}

#[inline]
pub fn set_src_port(buf: &mut [u8], ihl: usize, port: u16) {
    buf[ihl..ihl + 2].copy_from_slice(&port.to_be_bytes());
}

#[inline]
pub fn set_dst_port(buf: &mut [u8], ihl: usize, port: u16) {
    buf[ihl + 2..ihl + 4].copy_from_slice(&port.to_be_bytes());
}

#[inline]
pub fn set_icmp_echo_id(buf: &mut [u8], ihl: usize, id: u16) {
    buf[ihl + 4..ihl + 6].copy_from_slice(&id.to_be_bytes());
}

/// تعديل حزمة ICMP Error الداخلية وإعادة حساب Checksum الترويسة الداخلية
pub fn rewrite_icmp_error_inner(
    buf: &mut [u8],
    inner_offset: usize,
    inner_ihl: usize,
    inner_proto: NatProto,
    client_ip: Ipv4Addr,
    client_port: u16,
) {
    // تعديل IP المصدر في الحزمة الأصلية المضمّنة
    buf[inner_offset + 12..inner_offset + 16].copy_from_slice(&client_ip.octets());

    // تعديل منفذ المصدر (أو معرف ICMP) في الترويسة الداخلية
    let l4_off = inner_offset + inner_ihl;
    match inner_proto {
        NatProto::Tcp | NatProto::Udp => {
            buf[l4_off..l4_off + 2].copy_from_slice(&client_port.to_be_bytes());
        }
        NatProto::Icmp => {
            buf[l4_off + 4..l4_off + 6].copy_from_slice(&client_port.to_be_bytes());
        }
    }

    // إعادة حساب IPv4 header checksum للترويسة الداخلية
    buf[inner_offset + 10] = 0;
    buf[inner_offset + 11] = 0;
    let csum = ipv4_checksum(&buf[inner_offset..inner_offset + inner_ihl]);
    buf[inner_offset + 10..inner_offset + 12].copy_from_slice(&csum.to_be_bytes());
}

/// ضبط TCP MSS Clamping في حزم SYN / SYN-ACK لضمان عدم تجمّد التصفح عبر WireGuard و WinTun
pub fn clamp_tcp_mss(buf: &mut [u8], ihl: usize, max_mss: u16) -> bool {
    if buf.len() < ihl + 20 {
        return false;
    }
    let flags = buf[ihl + 13];
    if (flags & TCP_FLAG_SYN) == 0 {
        return false;
    }
    let data_offset = ((buf[ihl + 12] >> 4) as usize) * 4;
    if data_offset <= 20 || ihl + data_offset > buf.len() {
        return false;
    }

    let end = ihl + data_offset;
    let mut i = ihl + 20;
    let mut modified = false;

    while i < end {
        let kind = buf[i];
        if kind == 0 {
            break; // End of Option List
        }
        if kind == 1 {
            i += 1; // NOP
            continue;
        }
        if i + 1 >= end {
            break;
        }
        let opt_len = buf[i + 1] as usize;
        if opt_len < 2 || i + opt_len > end {
            break;
        }
        if kind == 2 && opt_len == 4 {
            let current_mss = u16::from_be_bytes([buf[i + 2], buf[i + 3]]);
            if current_mss > max_mss {
                buf[i + 2..i + 4].copy_from_slice(&max_mss.to_be_bytes());
                modified = true;
            }
            break;
        }
        i += opt_len;
    }

    modified
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < header.len() {
        sum += u16::from_be_bytes([header[i], header[i + 1]]) as u32;
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamps_tcp_syn_mss_for_wireguard() {
        // حزمة IPv4 (20) + TCP SYN (24 بايت مع خيار MSS=1460)
        let mut pkt = vec![0u8; 44];
        pkt[0] = 0x45; // IPv4, IHL=20
        pkt[9] = PROTO_TCP;
        pkt[20 + 12] = 6 << 4; // TCP data offset = 24
        pkt[20 + 13] = TCP_FLAG_SYN;
        // MSS Option: Kind=2, Len=4, MSS=1460 (0x05B4)
        pkt[40] = 2;
        pkt[41] = 4;
        pkt[42..44].copy_from_slice(&1460u16.to_be_bytes());

        assert!(clamp_tcp_mss(&mut pkt, 20, 1380));
        assert_eq!(u16::from_be_bytes([pkt[42], pkt[43]]), 1380);
        // لا يخفض قيمة أصغر مسبقاً
        assert!(!clamp_tcp_mss(&mut pkt, 20, 1400));
    }
}
