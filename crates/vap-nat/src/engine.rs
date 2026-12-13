use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use vap_core::maclist::MacAddr;
use vap_dhcp_dns::dns::{DnsUpstreamBind, SharedDnsUpstream};
use vap_dhcp_dns::leases::{SharedLeaseTable, SharedMacPolicy};
use windows::Win32::Foundation::NO_ERROR;
use windows::Win32::NetworkManagement::IpHelper::{GetIpInterfaceEntry, MIB_IPINTERFACE_ROW};
use windows::Win32::Networking::WinSock::AF_INET;

use crate::ffi::{
    WinDivertAddress, WinDivertHandle, WinDivertLib, WINDIVERT_LAYER_NETWORK,
    WINDIVERT_LAYER_NETWORK_FORWARD,
};
use crate::responses::{
    build_icmp_port_unreachable, build_tcp_reset, rewrite_outbound_icmp_error,
    ResponseRateLimiter,
};
use crate::table::{
    ClientTrafficSnapshot, NatTable, OutboundKey, NAT_PORT_END, NAT_PORT_START,
};
use crate::{ActiveUpstream, NatConfig, Result};

const MAX_PACKET_SIZE: usize = 65_535;
const ERROR_NO_DATA: u32 = 232;

pub type SharedUpstream = Arc<RwLock<Option<ActiveUpstream>>>;
type SharedArpCache = Arc<DashMap<Ipv4Addr, MacAddr>>;

pub struct NatEngine {
    stop_flag: Arc<AtomicBool>,
    upstream: SharedUpstream,
    dns_upstream: SharedDnsUpstream,
    table: Arc<NatTable>,
    fwd_handle: Arc<WinDivertHandle>,
    net_handle: Arc<WinDivertHandle>,
    threads: Vec<JoinHandle<()>>,
}

impl NatEngine {
    pub fn start(
        cfg: NatConfig,
        initial_upstream: Option<ActiveUpstream>,
        leases: SharedLeaseTable,
        policy: SharedMacPolicy,
        dns_upstream: SharedDnsUpstream,
    ) -> Result<Self> {
        let lib = WinDivertLib::load(cfg.windivert_dll_path.as_deref())?;

        // نطاق البوابة /24 (مثلاً 192.168.42.1..192.168.42.254)
        let [a, b, c, _] = cfg.gateway.octets();
        let net_start = Ipv4Addr::new(a, b, c, 1);
        let net_end = Ipv4Addr::new(a, b, c, 254);

        // فلتر 1: التقاط حزم المتصلين المتجهة لخارج نطاق البوابة فقط
        let fwd_filter = format!(
            "ip and !loopback and ip.SrcAddr >= {net_start} and ip.SrcAddr <= {net_end} and (ip.DstAddr < {net_start} or ip.DstAddr > {net_end})"
        );
        let fwd_handle = Arc::new(lib.open(
            &fwd_filter,
            WINDIVERT_LAYER_NETWORK_FORWARD,
            100,
            0,
        )?);

        // فلتر 2: التقاط الردود الواردة لنطاق منافذ الـ NAT والـ ICMP فقط (أثر صفري على حركة الحاسوب المحلية)
        let net_filter = format!(
            "inbound and ip and !loopback and ((tcp.DstPort >= {NAT_PORT_START} and tcp.DstPort <= {NAT_PORT_END}) or (udp.DstPort >= {NAT_PORT_START} and udp.DstPort <= {NAT_PORT_END}) or icmp.Type == 0 or icmp.Type == 3 or icmp.Type == 11)"
        );
        let net_handle = Arc::new(lib.open(
            &net_filter,
            WINDIVERT_LAYER_NETWORK,
            100,
            0,
        )?);

        let upstream = Arc::new(RwLock::new(initial_upstream.clone()));
        sync_dns_upstream(&dns_upstream, initial_upstream.as_ref());

        let table = Arc::new(NatTable::new());
        let arp_cache: SharedArpCache = Arc::new(DashMap::new());
        refresh_arp_cache(cfg.ap_if_index, cfg.gateway, &arp_cache);

        let stop_flag = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::with_capacity(3);

        // خيط 1: المسار الصادر (SNAT + TTL + MSS Clamping + حظر MAC + Kill-Switch)
        {
            let lib_c = Arc::clone(&lib);
            let fwd_c = Arc::clone(&fwd_handle);
            let net_c = Arc::clone(&net_handle);
            let up_c = Arc::clone(&upstream);
            let table_c = Arc::clone(&table);
            let leases_c = Arc::clone(&leases);
            let policy_c = Arc::clone(&policy);
            let arp_c = Arc::clone(&arp_cache);
            let stop_c = Arc::clone(&stop_flag);
            let cfg_c = cfg.clone();

            threads.push(
                thread::Builder::new()
                    .name("vap-nat-outbound".into())
                    .spawn(move || {
                        run_outbound_loop(
                            lib_c, fwd_c, net_c, cfg_c, up_c, table_c, leases_c, policy_c, arp_c,
                            stop_c,
                        );
                    })?,
            );
        }

        // خيط 2: المسار الوارد (DNAT + MSS Clamping لـ SYN-ACK + PMTUD ICMP)
        {
            let lib_c = Arc::clone(&lib);
            let net_c = Arc::clone(&net_handle);
            let up_c = Arc::clone(&upstream);
            let table_c = Arc::clone(&table);
            let leases_c = Arc::clone(&leases);
            let policy_c = Arc::clone(&policy);
            let arp_c = Arc::clone(&arp_cache);
            let stop_c = Arc::clone(&stop_flag);
            let ap_if_index = cfg.ap_if_index;

            threads.push(
                thread::Builder::new()
                    .name("vap-nat-inbound".into())
                    .spawn(move || {
                        run_inbound_loop(
                            lib_c, net_c, ap_if_index, up_c, table_c, leases_c, policy_c, arp_c,
                            stop_c,
                        );
                    })?,
            );
        }

        // خيط 3: الصيانة الدورية (تحديث ذاكرة ARP وتنظيف جلسات الـ NAT الخاملة)
// خيط 3: الصيانة الدورية (تحديث ذاكرة ARP وتنظيف جلسات الـ NAT الخاملة)
{
    let table_c = Arc::clone(&table);
    let arp_c = Arc::clone(&arp_cache);
    let leases_c = Arc::clone(&leases);
    let stop_c = Arc::clone(&stop_flag);
    let ap_if_index = cfg.ap_if_index;
    let gateway = cfg.gateway;

    threads.push(
        thread::Builder::new()
            .name("vap-nat-maint".into())
            .spawn(move || {
                let mut last_reap = Instant::now();
                while !stop_c.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_secs(2));
                    if stop_c.load(Ordering::Relaxed) {
                        break;
                    }
                    refresh_arp_cache(ap_if_index, gateway, &arp_c);
                    if last_reap.elapsed() >= Duration::from_secs(15) {
                        let active_leases: std::collections::HashSet<Ipv4Addr> = leases_c
                            .read()
                            .map(|leases| {
                                leases
                                    .active_clients()
                                    .into_iter()
                                    .filter_map(|client| client.ip)
                                    .collect()
                            })
                            .unwrap_or_default();

                        table_c.reap_expired(&active_leases);
                        last_reap = Instant::now();
                    }
                }
            })?,
    );
}

        Ok(Self {
            stop_flag,
            upstream,
            dns_upstream,
            table,
            fwd_handle,
            net_handle,
            threads,
        })
    }

    /// تبديل محول الـ Upstream أو الـ VPN حياً بدون إسقاط نقطة الاتصال (أو تفعيل Kill-Switch عند تمرير None)
    pub fn set_upstream(&self, next: Option<ActiveUpstream>) {
        let mut changed = false;
        if let Ok(mut guard) = self.upstream.write() {
            if *guard != next {
                *guard = next.clone();
                changed = true;
            }
        }
        if changed {
            sync_dns_upstream(&self.dns_upstream, next.as_ref());
            self.table.clear_sessions();
        }
    }

    pub fn current_upstream(&self) -> Option<ActiveUpstream> {
        self.upstream.read().ok().and_then(|g| g.clone())
    }

    /// إسقاط جميع الجلسات النشطة لعميل محظور فوراً
    pub fn evict_client_ip(&self, ip: Ipv4Addr) {
        self.table.evict_client(ip);
    }

    pub fn traffic_stats(&self) -> Vec<ClientTrafficSnapshot> {
        self.table.traffic_snapshot()
    }

    pub fn stop(&mut self) {
        if self.stop_flag.swap(true, Ordering::SeqCst) {
            return;
        }
        // فك تعليق WinDivertRecv فوراً قبل انتظار انتهاء الخيوط
        self.fwd_handle.shutdown();
        self.net_handle.shutdown();
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for NatEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

/// قراءة الـ MTU الفعلي لمحول الـ Upstream من نواة ويندوز (لضبط WireGuard/VPN تلقائياً)
pub fn query_interface_mtu(if_index: u32) -> u32 {
    unsafe {
        let mut row = MIB_IPINTERFACE_ROW {
            Family: AF_INET,
            InterfaceIndex: if_index,
            ..Default::default()
        };
        if GetIpInterfaceEntry(&mut row) == NO_ERROR && row.NlMtu >= 576 && row.NlMtu <= 9000 {
            row.NlMtu
        } else {
            // افتراضي آمن متوافق مع أغلب أنفاق VPN عند تعذّر القراءة
            1420
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_outbound_loop(
    lib: Arc<WinDivertLib>,
    fwd_handle: Arc<WinDivertHandle>,
    net_handle: Arc<WinDivertHandle>,
    cfg: NatConfig,
    upstream: SharedUpstream,
    table: Arc<NatTable>,
    leases: SharedLeaseTable,
    policy: SharedMacPolicy,
    arp_cache: SharedArpCache,
    stop_flag: Arc<AtomicBool>,
) {
    let mut buf = vec![0u8; MAX_PACKET_SIZE];
    let mut addr = WinDivertAddress::default();
    let mut response_limiter = ResponseRateLimiter::default();

    while !stop_flag.load(Ordering::Relaxed) {
        let len = match fwd_handle.recv(&mut buf, &mut addr) {
            Ok(n) => n,
            Err(code) if code == ERROR_NO_DATA => break,
            Err(_) => continue,
        };

        let pkt = &mut buf[..len];
        let Some(ip) = parse_ipv4(pkt) else {
            continue;
        };

        if !is_client_ip_permitted(ip.src_ip, &leases, &policy, &arp_cache) {
            continue;
        }

        let Some(up) = upstream.read().ok().and_then(|g| g.clone()) else {
            continue;
        };

        let Some(l4) = parse_l4(pkt, &ip) else {
            continue;
        };

        match l4 {
            L4Info::Tcp {
                src_port,
                dst_port,
                flags,
            } => {
                let closing = (flags & (TCP_FLAG_FIN | TCP_FLAG_RST)) != 0;
                let key = OutboundKey {
                    proto: NatProto::Tcp,
                    client_ip: ip.src_ip,
                    client_port: src_port,
                    remote_ip: ip.dst_ip,
                    remote_port: dst_port,
                };
                let Some(mapped_port) = table.translate_outbound(key, up.ipv4, closing, len) else {
                    handle_translation_failure(
                        &net_handle,
                        pkt,
                        &l4,
                        &mut response_limiter,
                        "NAT TCP port range exhausted",
                    );
                    continue;
                };
                set_src_ip(pkt, up.ipv4);
                set_src_port(pkt, ip.ihl, mapped_port);
                clamp_tcp_mss(pkt, ip.ihl, up.target_mss());
            }
            L4Info::Udp { src_port, dst_port } => {
                let key = OutboundKey {
                    proto: NatProto::Udp,
                    client_ip: ip.src_ip,
                    client_port: src_port,
                    remote_ip: ip.dst_ip,
                    remote_port: dst_port,
                };
                let Some(mapped_port) = table.translate_outbound(key, up.ipv4, false, len) else {
                    handle_translation_failure(
                        &net_handle,
                        pkt,
                        &l4,
                        &mut response_limiter,
                        "NAT UDP port range exhausted",
                    );
                    continue;
                };
                set_src_ip(pkt, up.ipv4);
                set_src_port(pkt, ip.ihl, mapped_port);
            }
            L4Info::IcmpEcho {
                icmp_type: 8,
                echo_id,
            } => {
                let key = OutboundKey {
                    proto: NatProto::Icmp,
                    client_ip: ip.src_ip,
                    client_port: echo_id,
                    remote_ip: ip.dst_ip,
                    remote_port: 0,
                };
                let Some(mapped_id) = table.translate_outbound(key, up.ipv4, false, len) else {
                    handle_translation_failure(
                        &net_handle,
                        pkt,
                        &l4,
                        &mut response_limiter,
                        "NAT ICMP identifier range exhausted",
                    );
                    continue;
                };
                set_src_ip(pkt, up.ipv4);
                set_icmp_echo_id(pkt, ip.ihl, mapped_id);
            }
            L4Info::IcmpErrorEmbedded { .. } => {
                let mut response = pkt.to_vec();
                let gateway_ip = ip.dst_ip;

                let Some(response_len) = rewrite_outbound_icmp_error(
                    &mut response,
                    gateway_ip,
                    up.ipv4,
                    cfg.ttl_fix,
                    |proto, client_ip, client_port, remote_ip, remote_port| {
                        table.lookup_outbound_embedded(
                            proto,
                            client_ip,
                            client_port,
                            remote_ip,
                            remote_port,
                        )
                    },
                ) else {
                    continue;
                };

                let mut response_addr = WinDivertAddress::default();
                response_addr.layer = WINDIVERT_LAYER_NETWORK as u8;
                set_inbound_address(&mut response_addr);

                if net_handle
                    .send(&response[..response_len], &response_addr)
                    .is_err()
                {
                    continue;
                }
                continue;
            }
            _ => continue,
        }

        if cfg.ttl_fix {
            set_ttl(pkt, cfg.ttl_value);
        }

        let mut out_addr = WinDivertAddress::new_outbound(up.if_index);
        lib.calc_checksums(pkt, &mut out_addr);
        let _ = net_handle.send(pkt, &out_addr);
    }
}

#[allow(clippy::too_many_arguments)]
fn run_inbound_loop(
    lib: Arc<WinDivertLib>,
    net_handle: Arc<WinDivertHandle>,
    ap_if_index: u32,
    upstream: SharedUpstream,
    table: Arc<NatTable>,
    leases: SharedLeaseTable,
    policy: SharedMacPolicy,
    arp_cache: SharedArpCache,
    stop_flag: Arc<AtomicBool>,
) {
    let mut buf = vec![0u8; MAX_PACKET_SIZE];
    let mut addr = WinDivertAddress::default();

    while !stop_flag.load(Ordering::Relaxed) {
        let len = match net_handle.recv(&mut buf, &mut addr) {
            Ok(n) => n,
            Err(code) if code == ERROR_NO_DATA => break,
            Err(_) => continue,
        };

        let pkt = &mut buf[..len];

        let Some(up) = upstream.read().ok().and_then(|g| g.clone()) else {
            let _ = net_handle.send(pkt, &addr);
            continue;
        };

        // إذا لم تكن الحزمة واردة على محول الـ Upstream النشط، نُعيدها فوراً لنظام التشغيل دون مساس
        if addr.if_idx != up.if_index {
            let _ = net_handle.send(pkt, &addr);
            continue;
        }

        let Some(ip) = parse_ipv4(pkt) else {
            let _ = net_handle.send(pkt, &addr);
            continue;
        };
        if ip.dst_ip != up.ipv4 {
            let _ = net_handle.send(pkt, &addr);
            continue;
        }

        let Some(l4) = parse_l4(pkt, &ip) else {
            let _ = net_handle.send(pkt, &addr);
            continue;
        };

        let matched = match l4 {
            L4Info::Tcp {
                src_port,
                dst_port,
                flags,
            } => {
                let closing = (flags & (TCP_FLAG_FIN | TCP_FLAG_RST)) != 0;
                table
                    .translate_inbound(NatProto::Tcp, dst_port, ip.src_ip, src_port, closing, len)
                    .map(|(cip, cport)| {
                        set_dst_ip(pkt, cip);
                        set_dst_port(pkt, ip.ihl, cport);
                        clamp_tcp_mss(pkt, ip.ihl, up.target_mss());
                        cip
                    })
            }
            L4Info::Udp { src_port, dst_port } => table
                .translate_inbound(NatProto::Udp, dst_port, ip.src_ip, src_port, false, len)
                .map(|(cip, cport)| {
                    set_dst_ip(pkt, cip);
                    set_dst_port(pkt, ip.ihl, cport);
                    cip
                }),
            L4Info::IcmpEcho {
                icmp_type: 0,
                echo_id,
            } => table
                .translate_inbound(NatProto::Icmp, echo_id, ip.src_ip, 0, false, len)
                .map(|(cip, orig_id)| {
                    set_dst_ip(pkt, cip);
                    set_icmp_echo_id(pkt, ip.ihl, orig_id);
                    cip
                }),
            L4Info::IcmpErrorEmbedded {
                inner_offset,
                inner_ihl,
                inner_proto,
                inner_src_port,
                inner_dst_ip,
                inner_dst_port,
            } => table
                .lookup_embedded(inner_proto, inner_src_port, inner_dst_ip, inner_dst_port)
                .map(|(cip, cport)| {
                    set_dst_ip(pkt, cip);
                    rewrite_icmp_error_inner(
                        pkt,
                        inner_offset,
                        inner_ihl,
                        inner_proto,
                        cip,
                        cport,
                    );
                    cip
                }),
            _ => None,
        };

        match matched {
            Some(client_ip) => {
                // إذا تم حظر العميل للتو نسقط الرد ونبتلع الحزمة
                if !is_client_ip_permitted(client_ip, &leases, &policy, &arp_cache) {
                    continue;
                }
                let mut out_addr = WinDivertAddress::new_outbound(ap_if_index);
                lib.calc_checksums(pkt, &mut out_addr);
                let _ = net_handle.send(pkt, &out_addr);
            }
            None => {
                // الحزمة تخص جهاز الويندوز نفسه (وليست من عملاء النقطة) -> نعيد حقنها كما هي
                let _ = net_handle.send(pkt, &addr);
            }
        }
    }
}

fn is_client_ip_permitted(
    client_ip: Ipv4Addr,
    leases: &SharedLeaseTable,
    policy: &SharedMacPolicy,
    arp_cache: &SharedArpCache,
) -> bool {
    let mac = leases
        .read()
        .ok()
        .and_then(|t| t.mac_for_ip(client_ip))
        .or_else(|| arp_cache.get(&client_ip).map(|m| *m));

    match mac {
        Some(m) => policy.read().map(|p| p.is_permitted(m)).unwrap_or(true),
        None => {
            // عند تفعيل allow-only يُرفض أي IP مجهول الـ MAC حتى يثبت هويته
            policy.read().map(|p| !p.allow_only).unwrap_or(true)
        }
    }
}

fn refresh_arp_cache(ap_if_index: u32, gateway: Ipv4Addr, cache: &SharedArpCache) {
    if let Ok(entries) = vap_net::read_arp_entries(ap_if_index, gateway) {
        for e in entries {
            cache.insert(e.ip, e.mac);
        }
    }
}

fn sync_dns_upstream(dns_upstream: &SharedDnsUpstream, active: Option<&ActiveUpstream>) {
    if let Ok(mut guard) = dns_upstream.write() {
        *guard = match active {
            Some(up) => DnsUpstreamBind::Active(Some(up.ipv4)),
            None => DnsUpstreamBind::Disconnected,
        };
    }
}

/// في WinDivert 2.2، الحزمة التي يرسلها مضيف NAT إلى العميل تغادر عبر
/// محول نقطة الاتصال فتكون Outbound على طبقة NETWORK، حتى لو كانت استجابة
/// لاتصال بدأه العميل. لا نستخدم WINDIVERT_LAYER_NETWORK_FORWARD هنا لأن
/// الحزمة منشأة محليًا (مضيف NAT) وليست معاد توجيهها.
fn set_inbound_address(address: &mut WinDivertAddress) {
    address.flags |= crate::ffi::FLAG_OUTBOUND;
}

fn handle_translation_failure(
    handle: &WinDivertHandle,
    packet: &[u8],
    original_l4: &L4Info,
    limiter: &mut ResponseRateLimiter,
    reason: &str,
) {
    if !limiter.allow(Instant::now()) {
        return;
    }

    eprintln!("[WARN] {reason}; sending rate-limited rejection to client");

    let mut response = packet.to_vec();
    let valid = match original_l4 {
        L4Info::Tcp { .. } => build_tcp_reset(&mut response),
        L4Info::Udp { .. } | L4Info::IcmpEcho { icmp_type: 8, .. } => {
            build_icmp_port_unreachable(&mut response)
        }
        _ => false,
    };
    if !valid {
        return;
    }

    let mut response_addr = WinDivertAddress::default();
    response_addr.layer = WINDIVERT_LAYER_NETWORK as u8;
    set_inbound_address(&mut response_addr);
    match handle.send(&response, &response_addr) {
        Ok(sent) if sent == response.len() => {}
        _ => {}
    }
}
