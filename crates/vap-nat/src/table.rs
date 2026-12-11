use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;

use crate::packet::NatProto;

pub const NAT_PORT_START: u16 = 40_000;
pub const NAT_PORT_END: u16 = 59_999;
const NAT_PORT_SPAN: u16 = NAT_PORT_END - NAT_PORT_START + 1;

const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const TCP_CLOSING_TIMEOUT: Duration = Duration::from_secs(30);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const ICMP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OutboundKey {
    pub proto: NatProto,
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InboundKey {
    pub proto: NatProto,
    pub mapped_port: u16,
}

#[derive(Debug, Clone)]
pub struct NatEntry {
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
    pub mapped_port: u16,
    pub upstream_ip: Ipv4Addr,
    pub proto: NatProto,
    pub last_seen: Instant,
    pub closing: bool,
}

#[derive(Debug, Default)]
struct AtomicTraffic {
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
}

#[derive(Debug, Clone, Copy)]
pub struct ClientTrafficSnapshot {
    pub ip: Ipv4Addr,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

pub struct NatTable {
    outbound: DashMap<OutboundKey, u16>,
    inbound: DashMap<InboundKey, NatEntry>,
    next_port_offset: AtomicU16,
    traffic: DashMap<Ipv4Addr, AtomicTraffic>,
}

impl Default for NatTable {
    fn default() -> Self {
        Self::new()
    }
}

impl NatTable {
    pub fn new() -> Self {
        Self {
            outbound: DashMap::new(),
            inbound: DashMap::new(),
            next_port_offset: AtomicU16::new(0),
            traffic: DashMap::new(),
        }
    }

    /// ترجمة حزمة صادرة من العميل إلى منفذ مخصّص على الـ Upstream
    pub fn translate_outbound(
        &self,
        key: OutboundKey,
        upstream_ip: Ipv4Addr,
        is_closing_tcp: bool,
        pkt_bytes: usize,
    ) -> Option<u16> {
        self.record_tx(key.client_ip, pkt_bytes as u64);

        // المسار السريع: الاتصال موجود مسبقاً على نفس الـ Upstream
        if let Some(port_ref) = self.outbound.get(&key) {
            let mapped_port = *port_ref;
            let in_key = InboundKey {
                proto: key.proto,
                mapped_port,
            };
            if let Some(mut entry) = self.inbound.get_mut(&in_key) {
                if entry.upstream_ip == upstream_ip {
                    entry.last_seen = Instant::now();
                    if is_closing_tcp {
                        entry.closing = true;
                    }
                    return Some(mapped_port);
                }
            }
        }

        // تخصيص منفذ جديد شاغر ضمن 40000..=59999
        for _ in 0..NAT_PORT_SPAN {
            let offset = self.next_port_offset.fetch_add(1, Ordering::Relaxed) % NAT_PORT_SPAN;
            let candidate = NAT_PORT_START + offset;
            let in_key = InboundKey {
                proto: key.proto,
                mapped_port: candidate,
            };

            if !self.inbound.contains_key(&in_key) {
                let entry = NatEntry {
                    client_ip: key.client_ip,
                    client_port: key.client_port,
                    remote_ip: key.remote_ip,
                    remote_port: key.remote_port,
                    mapped_port: candidate,
                    upstream_ip,
                    proto: key.proto,
                    last_seen: Instant::now(),
                    closing: is_closing_tcp,
                };
                self.inbound.insert(in_key, entry);
                self.outbound.insert(key, candidate);
                return Some(candidate);
            }
        }

        None
    }

    /// ترجمة حزمة واردة من الإنترنت وإرجاع (ClientIP, ClientPort)
    pub fn translate_inbound(
        &self,
        proto: NatProto,
        mapped_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
        is_closing_tcp: bool,
        pkt_bytes: usize,
    ) -> Option<(Ipv4Addr, u16)> {
        let in_key = InboundKey { proto, mapped_port };
        let mut entry = self.inbound.get_mut(&in_key)?;

        // التحقق الصارم لـ TCP؛ وتخفيف التحقق لـ UDP لدعم Cone NAT والألعاب ومكالمات الصوت
        if proto == NatProto::Tcp
            && (entry.remote_ip != remote_ip || entry.remote_port != remote_port)
        {
            return None;
        }

        entry.last_seen = Instant::now();
        if is_closing_tcp {
            entry.closing = true;
        }
        let target = (entry.client_ip, entry.client_port);
        drop(entry);

        self.record_rx(target.0, pkt_bytes as u64);
        Some(target)
    }

    /// مطابقة حزمة خطأ ICMP مضمّنة دون التحقق من IP المرسِل (لأن الراوتر الوسيط هو المرسِل)
    pub fn lookup_embedded(
        &self,
        proto: NatProto,
        mapped_port: u16,
        inner_dst_ip: Ipv4Addr,
        inner_dst_port: u16,
    ) -> Option<(Ipv4Addr, u16)> {
        let in_key = InboundKey { proto, mapped_port };
        let entry = self.inbound.get(&in_key)?;
        if entry.remote_ip == inner_dst_ip && (proto == NatProto::Icmp || entry.remote_port == inner_dst_port) {
            Some((entry.client_ip, entry.client_port))
        } else {
            None
        }
    }

    /// مسح الجلسات عند تبديل محول الـ Upstream/VPN حياً
    pub fn clear_sessions(&self) {
        self.outbound.clear();
        self.inbound.clear();
    }

    /// إزالة الجلسات المرتبطة بجهاز تم حظره فوراً
    pub fn evict_client(&self, client_ip: Ipv4Addr) {
        let to_remove: Vec<(InboundKey, OutboundKey)> = self
            .inbound
            .iter()
            .filter(|e| e.value().client_ip == client_ip)
            .map(|e| {
                let v = e.value();
                (
                    *e.key(),
                    OutboundKey {
                        proto: v.proto,
                        client_ip: v.client_ip,
                        client_port: v.client_port,
                        remote_ip: v.remote_ip,
                        remote_port: v.remote_port,
                    },
                )
            })
            .collect();

        for (ik, ok) in to_remove {
            self.inbound.remove(&ik);
            self.outbound.remove(&ok);
        }
    }

    /// تنظيف السجلات الخاملة دورياً
    pub fn reap_expired(&self) {
        let now = Instant::now();
        let expired: Vec<(InboundKey, OutboundKey)> = self
            .inbound
            .iter()
            .filter(|e| {
                let v = e.value();
                let limit = match v.proto {
                    NatProto::Tcp if v.closing => TCP_CLOSING_TIMEOUT,
                    NatProto::Tcp => TCP_IDLE_TIMEOUT,
                    NatProto::Udp => UDP_IDLE_TIMEOUT,
                    NatProto::Icmp => ICMP_IDLE_TIMEOUT,
                };
                now.duration_since(v.last_seen) > limit
            })
            .map(|e| {
                let v = e.value();
                (
                    *e.key(),
                    OutboundKey {
                        proto: v.proto,
                        client_ip: v.client_ip,
                        client_port: v.client_port,
                        remote_ip: v.remote_ip,
                        remote_port: v.remote_port,
                    },
                )
            })
            .collect();

        for (ik, ok) in expired {
            self.inbound.remove(&ik);
            self.outbound.remove(&ok);
        }
    }

    pub fn traffic_snapshot(&self) -> Vec<ClientTrafficSnapshot> {
        self.traffic
            .iter()
            .map(|e| ClientTrafficSnapshot {
                ip: *e.key(),
                tx_bytes: e.value().tx_bytes.load(Ordering::Relaxed),
                rx_bytes: e.value().rx_bytes.load(Ordering::Relaxed),
            })
            .collect()
    }

    fn record_tx(&self, ip: Ipv4Addr, bytes: u64) {
        self.traffic
            .entry(ip)
            .or_default()
            .tx_bytes
            .fetch_add(bytes, Ordering::Relaxed);
    }

    fn record_rx(&self, ip: Ipv4Addr, bytes: u64) {
        self.traffic
            .entry(ip)
            .or_default()
            .rx_bytes
            .fetch_add(bytes, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snat_and_dnat_roundtrip() {
        let table = NatTable::new();
        let client_ip = Ipv4Addr::new(192, 168, 42, 15);
        let remote_ip = Ipv4Addr::new(1, 1, 1, 1);
        let upstream_ip = Ipv4Addr::new(10, 64, 0, 2);

        let key = OutboundKey {
            proto: NatProto::Tcp,
            client_ip,
            client_port: 51234,
            remote_ip,
            remote_port: 443,
        };

        let mapped = table
            .translate_outbound(key, upstream_ip, false, 64)
            .expect("should allocate port");
        assert!((NAT_PORT_START..=NAT_PORT_END).contains(&mapped));

        let restored = table
            .translate_inbound(NatProto::Tcp, mapped, remote_ip, 443, false, 120)
            .expect("should match DNAT");
        assert_eq!(restored, (client_ip, 51234));
    }
}
