use std::net::Ipv4Addr;
use vap_core::maclist::MacAddr;

pub const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
pub const BOOTREQUEST: u8 = 1;
pub const BOOTREPLY: u8 = 2;
pub const FLAG_BROADCAST: u16 = 0x8000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    Discover = 1,
    Offer = 2,
    Request = 3,
    Decline = 4,
    Ack = 5,
    Nak = 6,
    Release = 7,
    Inform = 8,
}

impl MessageType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Discover),
            2 => Some(Self::Offer),
            3 => Some(Self::Request),
            4 => Some(Self::Decline),
            5 => Some(Self::Ack),
            6 => Some(Self::Nak),
            7 => Some(Self::Release),
            8 => Some(Self::Inform),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DhcpRequest {
    pub xid: u32,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub chaddr: MacAddr,
    pub msg_type: MessageType,
    pub requested_ip: Option<Ipv4Addr>,
    pub server_id: Option<Ipv4Addr>,
    pub hostname: Option<String>,
}

impl DhcpRequest {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        // الترويسة الثابتة 236 بايت + 4 بايت Magic Cookie
        if buf.len() < 240 {
            return None;
        }
        if buf[0] != BOOTREQUEST || buf[1] != 1 || buf[2] != 6 {
            return None;
        }
        if buf[236..240] != DHCP_MAGIC_COOKIE {
            return None;
        }

        let xid = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let flags = u16::from_be_bytes([buf[10], buf[11]]);
        let ciaddr = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&buf[28..34]);
        let chaddr = MacAddr::from_bytes_unchecked(mac);

        let mut msg_type = None;
        let mut requested_ip = None;
        let mut server_id = None;
        let mut hostname = None;

        let mut i = 240;
        while i < buf.len() {
            let code = buf[i];
            i += 1;
            if code == 0 {
                continue; // Pad
            }
            if code == 255 {
                break; // End
            }
            if i >= buf.len() {
                break;
            }
            let len = buf[i] as usize;
            i += 1;
            if i + len > buf.len() {
                break;
            }
            let data = &buf[i..i + len];
            i += len;

            match code {
                53 if len == 1 => msg_type = MessageType::from_u8(data[0]),
                50 if len == 4 => {
                    requested_ip = Some(Ipv4Addr::new(data[0], data[1], data[2], data[3]))
                }
                54 if len == 4 => {
                    server_id = Some(Ipv4Addr::new(data[0], data[1], data[2], data[3]))
                }
                12 if len > 0 => {
                    let raw = String::from_utf8_lossy(data);
                    let cleaned: String = raw
                        .trim()
                        .chars()
                        .filter(|c| c.is_ascii_graphic() && !c.is_whitespace())
                        .take(63)
                        .collect();
                    if !cleaned.is_empty() {
                        hostname = Some(cleaned);
                    }
                }
                _ => {}
            }
        }

        Some(Self {
            xid,
            flags,
            ciaddr,
            chaddr,
            msg_type: msg_type?,
            requested_ip,
            server_id,
            hostname,
        })
    }

    pub fn wants_broadcast(&self) -> bool {
        (self.flags & FLAG_BROADCAST) != 0 || self.ciaddr.is_unspecified()
    }
}

pub struct DhcpReplyParams<'a> {
    pub msg_type: MessageType,
    pub xid: u32,
    pub flags: u16,
    pub yiaddr: Ipv4Addr,
    pub gateway: Ipv4Addr,
    pub chaddr: MacAddr,
    pub lease_secs: u32,
    pub dns_servers: &'a [Ipv4Addr],
}

/// بناء حزمة رد DHCP (Offer / Ack / Nak) جاهزة للإرسال
pub fn build_reply(p: &DhcpReplyParams<'_>) -> Vec<u8> {
    let mut pkt = vec![0u8; 240];
    pkt[0] = BOOTREPLY;
    pkt[1] = 1; // Ethernet
    pkt[2] = 6; // MAC length
    pkt[4..8].copy_from_slice(&p.xid.to_be_bytes());
    pkt[10..12].copy_from_slice(&p.flags.to_be_bytes());
    pkt[16..20].copy_from_slice(&p.yiaddr.octets());
    pkt[20..24].copy_from_slice(&p.gateway.octets()); // siaddr
    pkt[28..34].copy_from_slice(&p.chaddr.0);
    pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

    // Option 53: DHCP Message Type
    push_opt(&mut pkt, 53, &[p.msg_type as u8]);
    // Option 54: Server Identifier
    push_opt(&mut pkt, 54, &p.gateway.octets());

    if p.msg_type != MessageType::Nak {
        let [a, b, c, _] = p.gateway.octets();
        let broadcast = [a, b, c, 255];

        if p.lease_secs > 0 {
            // Option 51: Lease Time
            push_opt(&mut pkt, 51, &p.lease_secs.to_be_bytes());
            // Option 58 (T1 Renewal) & 59 (T2 Rebinding)
            push_opt(&mut pkt, 58, &(p.lease_secs / 2).to_be_bytes());
            push_opt(&mut pkt, 59, &((p.lease_secs * 7) / 8).to_be_bytes());
        }
        // Option 1: Subnet Mask (/24)
        push_opt(&mut pkt, 1, &[255, 255, 255, 0]);
        // Option 3: Default Gateway (Static Gateway المخصص)
        push_opt(&mut pkt, 3, &p.gateway.octets());
        // Option 28: Broadcast Address
        push_opt(&mut pkt, 28, &broadcast);
        // Option 6: DNS Servers
        if !p.dns_servers.is_empty() {
            let mut dns_bytes = Vec::with_capacity(p.dns_servers.len() * 4);
            for ip in p.dns_servers {
                dns_bytes.extend_from_slice(&ip.octets());
            }
            push_opt(&mut pkt, 6, &dns_bytes);
        }
    }

    // Option 255: End
    pkt.push(255);

    // الحشو الأدنى لـ BOOTP/DHCP (300 بايت لضمان قبول جميع الأجهزة والهواتف)
    if pkt.len() < 300 {
        pkt.resize(300, 0);
    }
    pkt
}

fn push_opt(pkt: &mut Vec<u8>, code: u8, data: &[u8]) {
    pkt.push(code);
    pkt.push(data.len() as u8);
    pkt.extend_from_slice(data);
}
