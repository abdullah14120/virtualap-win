use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dashmap::mapref::entry::Entry;
use dashmap::DashMap;

use crate::packet::NatProto;

pub const NAT_PORT_START: u16 = 40_000;
pub const NAT_PORT_END: u16 = 59_999;
const NAT_PORT_SPAN: u16 = NAT_PORT_END - NAT_PORT_START + 1;

const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const TCP_CLOSING_TIMEOUT: Duration = Duration::from_secs(30);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const ICMP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

// يمنح واجهة المستخدم وقتاً لعرض آخر إحصاءات الجهاز بعد انتهاء جلساته.
const TRAFFIC_RETENTION_AFTER_LAST_SESSION: Duration = Duration::from_secs(15 * 60);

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

    /// ترجمة حزمة صادرة وإرجاع المنفذ المخصص على Upstream.
    pub fn translate_outbound(
        &self,
        key: OutboundKey,
        upstream_ip: Ipv4Addr,
        is_closing_tcp: bool,
        pkt_bytes: usize,
    ) -> Option<u16> {
        self.record_tx(key.client_ip, pkt_bytes as u64);

        // المسار السريع: الجلسة موجودة على نفس Upstream.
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

        // DashMap::entry يجعل فحص شغور المنفذ وحجزه عملية واحدة لكل Shard.
        for _ in 0..NAT_PORT_SPAN {
            let offset = self.next_port_offset.fetch_add(1, Ordering::Relaxed) % NAT_PORT_SPAN;
            let candidate = NAT_PORT_START + offset;
            let in_key = InboundKey {
                proto: key.proto,
                mapped_port: candidate,
            };

            let Entry::Vacant(slot) = self.inbound.entry(in_key) else {
                continue;
            };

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

            slot.insert(entry);
            self.outbound.insert(key, candidate);
            return Some(candidate);
        }

        None
    }

    /// ترجمة رد TCP/UDP/ICMP Echo وارد إلى العميل الأصلي.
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

    /// مطابقة خطأ ICMP وارد يحتوي الحزمة الصادرة بعد SNAT.
    pub fn lookup_embedded(
        &self,
        proto: NatProto,
        mapped_port: u16,
        inner_dst_ip: Ipv4Addr,
        inner_dst_port: u16,
    ) -> Option<(Ipv4Addr, u16)> {
        let in_key = InboundKey { proto, mapped_port };
        let entry = self.inbound.get(&in_key)?;

        if entry.remote_ip == inner_dst_ip
            && (proto == NatProto::Icmp || entry.remote_port == inner_dst_port)
        {
            Some((entry.client_ip, entry.client_port))
        } else {
            None
        }
    }

    /// مطابقة خطأ ICMP صادر يحتوي الحزمة الأصلية قبل SNAT.
    ///
    /// لا يُنشئ هذا الاستدعاء جلسة جديدة؛ لا تُترجم الرسالة إلا إذا كانت
    /// جلسة العميل موجودة بالفعل على Upstream الحالي.
    pub fn lookup_outbound_embedded(
        &self,
        proto: NatProto,
        client_ip: Ipv4Addr,
        client_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
    ) -> Option<u16> {
        let key = OutboundKey {
            proto,
            client_ip,
            client_port,
            remote_ip,
            remote_port,
        };
        self.outbound.get(&key).map(|port| *port)
    }

    pub fn clear_sessions(&self) {
        self.outbound.clear();
        self.inbound.clear();
    }

    pub fn evict_client(&self, client_ip: Ipv4Addr) {
        self.remove_client_sessions(client_ip);
        // لا تحذف العدّادات هنا؛ يجب أن تظل الإحصاءات متاحة للواجهة بعد الحظر.
    }

    fn remove_client_sessions(&self, client_ip: Ipv4Addr) {
        let to_remove: Vec<(InboundKey, OutboundKey)> = self
            .inbound
            .iter()
            .filter(|entry| entry.value().client_ip == client_ip)
            .map(|entry| {
                let value = entry.value();
                (
                    *entry.key(),
                    OutboundKey {
                        proto: value.proto,
                        client_ip: value.client_ip,
                        client_port: value.client_port,
                        remote_ip: value.remote_ip,
                        remote_port: value.remote_port,
                    },
                )
            })
            .collect();

        for (in_key, out_key) in to_remove {
            self.inbound.remove(&in_key);
            self.outbound.remove(&out_key);
        }
    }

    /// ينظف الجلسات الخاملة والعدّادات الخاصة بعملاء لم يعودوا موجودين.
    ///
    /// `active_leases` يجب أن يحتوي عناوين IPv4 لأصحاب الإيجارات النشطة فقط.
    pub fn reap_expired(&self, active_leases: &HashSet<Ipv4Addr>) {
        let now = Instant::now();
        let expired: Vec<(InboundKey, OutboundKey)> = self
            .inbound
            .iter()
            .filter(|entry| {
                let value = entry.value();
                let limit = match value.proto {
                    NatProto::Tcp if value.closing => TCP_CLOSING_TIMEOUT,
                    NatProto::Tcp => TCP_IDLE_TIMEOUT,
                    NatProto::Udp => UDP_IDLE_TIMEOUT,
                    NatProto::Icmp => ICMP_IDLE_TIMEOUT,
                };
                now.duration_since(value.last_seen) > limit
            })
            .map(|entry| {
                let value = entry.value();
                (
                    *entry.key(),
                    OutboundKey {
                        proto: value.proto,
                        client_ip: value.client_ip,
                        client_port: value.client_port,
                        remote_ip: value.remote_ip,
                        remote_port: value.remote_port,
                    },
                )
            })
            .collect();

        for (in_key, out_key) in expired {
            self.inbound.remove(&in_key);
            self.outbound.remove(&out_key);
        }

        // بناء المجموعة مرة واحدة يمنع بحث O(clients × sessions) لكل عدّاد.
        let session_clients: HashSet<Ipv4Addr> = self
            .inbound
            .iter()
            .map(|entry| entry.value().client_ip)
            .collect();

        let cutoff = now
            .checked_sub(TRAFFIC_RETENTION_AFTER_LAST_SESSION)
            .unwrap_or(now);

        self.traffic.retain(|client_ip, _| {
            if active_leases.contains(client_ip) || session_clients.contains(client_ip) {
                return true;
            }

            self.inbound.iter().any(|entry| {
                entry.value().client_ip == *client_ip && entry.value().last_seen >= cutoff
            })
        });
    }

    pub fn traffic_snapshot(&self) -> Vec<ClientTrafficSnapshot> {
        self.traffic
            .iter()
            .map(|entry| ClientTrafficSnapshot {
                ip: *entry.key(),
                tx_bytes: entry.value().tx_bytes.load(Ordering::Relaxed),
                rx_bytes: entry.value().rx_bytes.load(Ordering::Relaxed),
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

    fn tcp_key(client_ip: Ipv4Addr) -> OutboundKey {
        OutboundKey {
            proto: NatProto::Tcp,
            client_ip,
            client_port: 51_234,
            remote_ip: Ipv4Addr::new(1, 1, 1, 1),
            remote_port: 443,
        }
    }

    #[test]
    fn snat_and_dnat_roundtrip() {
        let table = NatTable::new();
        let client_ip = Ipv4Addr::new(192, 168, 42, 15);
        let remote_ip = Ipv4Addr::new(1, 1, 1, 1);
        let upstream_ip = Ipv4Addr::new(10, 64, 0, 2);
        let key = tcp_key(client_ip);

        let mapped = table
            .translate_outbound(key, upstream_ip, false, 64)
            .expect("should allocate port");

        assert!((NAT_PORT_START..=NAT_PORT_END).contains(&mapped));
        assert_eq!(
            table.translate_inbound(NatProto::Tcp, mapped, remote_ip, 443, false, 120),
            Some((client_ip, 51_234))
        );
    }

    #[test]
    fn traffic_is_kept_for_active_lease_without_sessions() {
        let table = NatTable::new();
        let client_ip = Ipv4Addr::new(192, 168, 42, 15);
        let upstream_ip = Ipv4Addr::new(10, 64, 0, 2);

        table
            .translate_outbound(tcp_key(client_ip), upstream_ip, false, 64)
            .unwrap();
        table.clear_sessions();

        let active_leases = HashSet::from([client_ip]);
        table.reap_expired(&active_leases);

        let stats = table.traffic_snapshot();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].ip, client_ip);
        assert_eq!(stats[0].tx_bytes, 64);
    }

    #[test]
    fn traffic_is_removed_for_departed_client_without_sessions() {
        let table = NatTable::new();
        let client_ip = Ipv4Addr::new(192, 168, 42, 15);
        let upstream_ip = Ipv4Addr::new(10, 64, 0, 2);

        table
            .translate_outbound(tcp_key(client_ip), upstream_ip, false, 64)
            .unwrap();
        table.clear_sessions();
        table.reap_expired(&HashSet::new());

        assert!(table.traffic_snapshot().is_empty());
    }

    #[test]
    fn traffic_is_kept_while_client_has_live_session() {
        let table = NatTable::new();
        let client_ip = Ipv4Addr::new(192, 168, 42, 15);
        let upstream_ip = Ipv4Addr::new(10, 64, 0, 2);

        table
            .translate_outbound(tcp_key(client_ip), upstream_ip, false, 64)
            .unwrap();
        table.reap_expired(&HashSet::new());

        assert_eq!(table.traffic_snapshot().len(), 1);
    }

    #[test]
    fn outbound_icmp_error_uses_existing_session_only() {
        let table = NatTable::new();
        let client_ip = Ipv4Addr::new(192, 168, 42, 15);
        let upstream_ip = Ipv4Addr::new(10, 64, 0, 2);
        let key = tcp_key(client_ip);

        assert_eq!(
            table.lookup_outbound_embedded(
                NatProto::Tcp,
                client_ip,
                key.client_port,
                key.remote_ip,
                key.remote_port,
            ),
            None
        );

        let mapped = table
            .translate_outbound(key, upstream_ip, false, 64)
            .unwrap();

        assert_eq!(
            table.lookup_outbound_embedded(
                NatProto::Tcp,
                client_ip,
                key.client_port,
                key.remote_ip,
                key.remote_port,
            ),
            Some(mapped)
        );
    }

    #[test]
    fn blocking_client_drops_sessions_but_keeps_statistics() {
        let table = NatTable::new();
        let client_ip = Ipv4Addr::new(192, 168, 42, 15);
        let upstream_ip = Ipv4Addr::new(10, 64, 0, 2);
        let key = tcp_key(client_ip);

        table
            .translate_outbound(key, upstream_ip, false, 64)
            .unwrap();
        table.evict_client(client_ip);

        assert_eq!(table.translate_inbound(
            NatProto::Tcp,
            NAT_PORT_START,
            key.remote_ip,
            key.remote_port,
            false,
            64,
        ), None);
        assert_eq!(table.traffic_snapshot().len(), 1);
    }
}
