use std::collections::HashSet;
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
use crate::packet::{
    clamp_tcp_mss, parse_ipv4, parse_l4, rewrite_icmp_error_inner, set_dst_ip, set_dst_port,
    set_icmp_echo_id, set_src_ip, set_src_port, set_ttl, L4Info, NatProto, TCP_FLAG_FIN,
    TCP_FLAG_RST,
};
use crate::responses::{
    build_icmp_port_unreachable, build_tcp_reset, ResponseRateLimiter,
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

        // نطاق البوابة /24 (مثلاً 192.168.42.1..192.168.42.254).
        let [a, b, c, _] = cfg.gateway.octets();
        let net_start = Ipv4Addr::new(a, b, c, 1);
        let net_end = Ipv4Addr::new(a, b, c, 254);

        // التقاط حزم العملاء المتجهة إلى خارج نطاق البوابة فقط.
        let fwd_filter = format!(
            "ip and !loopback and ip.SrcAddr >= {net_start} and ip.SrcAddr <= {net_end} \
             and (ip.DstAddr < {net_start} or ip.DstAddr > {net_end})"
        );

        let fwd_handle = Arc::new(lib.open(
            &fwd_filter,
            WINDIVERT_LAYER_NETWORK_FORWARD,
            100,
            0,
        )?);

        // التقاط الردود الواردة إلى منافذ NAT وأخطاء ICMP وردود Echo فقط.
        let net_filter = format!(
            "inbound and ip and !loopback and \
             ((tcp.DstPort >= {NAT_PORT_START} and tcp.DstPort <= {NAT_PORT_END}) \
             or (udp.DstPort >= {NAT_PORT_START} and udp.DstPort <= {NAT_PORT_END}) \
             or icmp.Type == 0 or icmp.Type == 3 or icmp.Type == 11)"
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

        // المسار الصادر: الحظر، Kill-Switch، SNAT، MSS وTTL.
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
                            lib_c,
                            fwd_c,
                            net_c,
                            cfg_c,
                            up_c,
                            table_c,
                            leases_c,
                            policy_c,
                            arp_c,
                            stop_c,
                        );
                    })?,
            );
        }

        // المسار الوارد: DNAT وMSS وأخطاء PMTUD.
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
                            lib_c,
                            net_c,
                            ap_if_index,
                            up_c,
                            table_c,
                            leases_c,
                            policy_c,
                            arp_c,
                            stop_c,
                        );
                    })?,
            );
        }

        // الصيانة الدورية: ARP وتنظيف الجلسات والإحصاءات غير المستخدمة.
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
                                let active_leases: HashSet<Ipv4Addr> = leases_c
                                    .read()
                                    .map(|lease_table| {
                                        lease_table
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

    /// تبديل Upstream أثناء التشغيل دون إسقاط نقطة الاتصال.
    ///
    /// تمرير None يفعّل Kill-Switch ويمنع مرور حزم العملاء.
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
        self.upstream.read().ok().and_then(|guard| guard.clone())
    }

    /// إسقاط جلسات عميل محظور فورًا مع الاحتفاظ بإحصاءاته للواجهة.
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

        // إيقاف انتظار WinDivertRecv قبل join حتى لا يتجمد الإغلاق.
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

/// قراءة MTU الحقيقي للمحول لتجنب التجزئة داخل أنفاق VPN.
pub fn query_interface_mtu(if_index: u32) -> u32 {
    unsafe {
        let mut row = MIB_IPINTERFACE_ROW {
            Family: AF_INET,
            InterfaceIndex: if_index,
            ..Default::default()
        };

        if GetIpInterfaceEntry(&mut row) == NO_ERROR && (576..=9000).contains(&row.NlMtu) {
            row.NlMtu
        } else {
            // قيمة محافظة عند تعذر القراءة أو عندما يكون المحول نفق VPN.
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
            Ok(length) => length,
            Err(code) if code == ERROR_NO_DATA => break,
            Err(_) => continue,
        };

        let pkt = &mut buf[..len];

        let Some(ip) = parse_ipv4(pkt) else {
            continue;
        };

        // منع الجهاز المحظور قبل إنشاء أو تجديد جلسات NAT.
        if !is_client_ip_permitted(ip.src_ip, &leases, &policy, &arp_cache) {
            continue;
        }

        // None يعني عدم وجود Upstream صالح، ولذلك لا تمرر الحزمة إلى شبكة أخرى.
        let Some(up) = upstream.read().ok().and_then(|guard| guard.clone()) else {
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

                let Some(mapped_port) =
                    table.translate_outbound(key, up.ipv4, closing, len)
                else {
                    handle_translation_failure(
                        &lib,
                        &net_handle,
                        cfg.ap_if_index,
                        pkt,
                        NatProto::Tcp,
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

                let Some(mapped_port) =
                    table.translate_outbound(key, up.ipv4, false, len)
                else {
                    handle_translation_failure(
                        &lib,
                        &net_handle,
                        cfg.ap_if_index,
                        pkt,
                        NatProto::Udp,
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

                let Some(mapped_id) =
                    table.translate_outbound(key, up.ipv4, false, len)
                else {
                    handle_translation_failure(
                        &lib,
                        &net_handle,
                        cfg.ap_if_index,
                        pkt,
                        NatProto::Icmp,
                        &mut response_limiter,
                        "NAT ICMP identifier range exhausted",
                    );
                    continue;
                };

                set_src_ip(pkt, up.ipv4);
                set_icmp_echo_id(pkt, ip.ihl, mapped_id);
            }

            L4Info::IcmpErrorEmbedded {
                inner_offset,
                inner_ihl,
                inner_proto,
                inner_src_port,
                inner_dst_ip,
                inner_dst_port,
            } => {
                // رسالة الخطأ الصادرة من عميل تقتبس عادةً حزمة واردة إليه:
                // Remote -> Client. يجب إعادة وجهة الترويسة المضمّنة إلى
                // عنوان Upstream والمنفذ المترجم الذي كان ظاهرًا على الشبكة.
                if inner_dst_ip != ip.src_ip {
                    continue;
                }

                let Some(mapped_port) = table.lookup_outbound_embedded(
                    inner_proto,
                    ip.src_ip,
                    inner_dst_port,
                    ip.dst_ip,
                    inner_src_port,
                ) else {
                    // لا تنشئ جلسة NAT لمجرد رسالة خطأ غير مرتبطة بجلسة معروفة.
                    continue;
                };

                if !rewrite_client_icmp_error(
                    pkt,
                    up.ipv4,
                    inner_offset,
                    inner_ihl,
                    inner_proto,
                    ip.src_ip,
                    inner_dst_port,
                    mapped_port,
                ) {
                    continue;
                }

                set_src_ip(pkt, up.ipv4);

                if cfg.ttl_fix {
                    set_ttl(pkt, cfg.ttl_value);
                }

                let mut out_addr = WinDivertAddress::new_outbound(up.if_index);
                if !lib.calc_checksums(pkt, &mut out_addr) {
    continue;
}
                let _ = net_handle.send(pkt, &out_addr);

                // عولجت الحزمة كاملة، فلا تمر على معالجة Echo/TCP العامة.
                continue;
            }

            _ => continue,
        }

        if cfg.ttl_fix {
            set_ttl(pkt, cfg.ttl_value);
        }

        let mut out_addr = WinDivertAddress::new_outbound(up.if_index);
        if !lib.calc_checksums(pkt, &mut out_addr) {
    continue;
}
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
            Ok(length) => length,
            Err(code) if code == ERROR_NO_DATA => break,
            Err(_) => continue,
        };

        let pkt = &mut buf[..len];

        let Some(up) = upstream.read().ok().and_then(|guard| guard.clone()) else {
            let _ = net_handle.send(pkt, &addr);
            continue;
        };

        // لا تلمس حركة مرور الحاسوب الواردة على محولات أخرى.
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
                    .translate_inbound(
                        NatProto::Tcp,
                        dst_port,
                        ip.src_ip,
                        src_port,
                        closing,
                        len,
                    )
                    .map(|(client_ip, client_port)| {
                        set_dst_ip(pkt, client_ip);
                        set_dst_port(pkt, ip.ihl, client_port);
                        clamp_tcp_mss(pkt, ip.ihl, up.target_mss());
                        client_ip
                    })
            }

            L4Info::Udp { src_port, dst_port } => table
                .translate_inbound(
                    NatProto::Udp,
                    dst_port,
                    ip.src_ip,
                    src_port,
                    false,
                    len,
                )
                .map(|(client_ip, client_port)| {
                    set_dst_ip(pkt, client_ip);
                    set_dst_port(pkt, ip.ihl, client_port);
                    client_ip
                }),

            L4Info::IcmpEcho {
                icmp_type: 0,
                echo_id,
            } => table
                .translate_inbound(
                    NatProto::Icmp,
                    echo_id,
                    ip.src_ip,
                    0,
                    false,
                    len,
                )
                .map(|(client_ip, original_id)| {
                    set_dst_ip(pkt, client_ip);
                    set_icmp_echo_id(pkt, ip.ihl, original_id);
                    client_ip
                }),

            L4Info::IcmpErrorEmbedded {
                inner_offset,
                inner_ihl,
                inner_proto,
                inner_src_port,
                inner_dst_ip,
                inner_dst_port,
            } => table
                .lookup_embedded(
                    inner_proto,
                    inner_src_port,
                    inner_dst_ip,
                    inner_dst_port,
                )
                .map(|(client_ip, client_port)| {
                    set_dst_ip(pkt, client_ip);
                    rewrite_icmp_error_inner(
                        pkt,
                        inner_offset,
                        inner_ihl,
                        inner_proto,
                        client_ip,
                        client_port,
                    );
                    client_ip
                }),

            _ => None,
        };

        match matched {
            Some(client_ip) => {
                // إذا حُظر العميل بعد إنشاء الجلسة، لا يصله الرد.
                if !is_client_ip_permitted(client_ip, &leases, &policy, &arp_cache) {
                    continue;
                }

                let mut out_addr = WinDivertAddress::new_outbound(ap_if_index);
                if !lib.calc_checksums(pkt, &mut out_addr) {
    continue;
}
                let _ = net_handle.send(pkt, &out_addr);
            }

            None => {
                // قد تكون الحزمة لنظام Windows نفسه؛ أعدها دون تعديل.
                let _ = net_handle.send(pkt, &addr);
            }
        }
    }
}

/// إرسال رفض محدود المعدل عند امتلاء نطاق NAT بدل إسقاط كل الاتصالات بصمت.
fn handle_translation_failure(
    lib: &WinDivertLib,
    net_handle: &WinDivertHandle,
    ap_if_index: u32,
    original_packet: &[u8],
    proto: NatProto,
    response_limiter: &mut ResponseRateLimiter,
    reason: &str,
) {
    if !response_limiter.allow(Instant::now()) {
        return;
    }

    eprintln!("[WARN] {reason}; sending a rate-limited rejection to the client");

    let mut response = original_packet.to_vec();

    let response_created = match proto {
        NatProto::Tcp => build_tcp_reset(&mut response),
        NatProto::Udp | NatProto::Icmp => build_icmp_port_unreachable(&mut response),
    };

    if !response_created {
        return;
    }

    // الاستجابة منشأة محليًا وتغادر مباشرة عبر محول نقطة الاتصال إلى العميل.
    let mut out_addr = WinDivertAddress::new_outbound(ap_if_index);
    lib.calc_checksums(&mut response, &mut out_addr);
    let _ = net_handle.send(&response, &out_addr);
}

/// ترجمة الحزمة المضمّنة داخل خطأ ICMP صادر من عميل.
///
/// الترويسة المضمّنة تمثل الحزمة الواردة التي استلمها العميل بعد DNAT:
///
///     Remote:remote_port -> Client:client_port
///
/// ويلزم تحويلها إلى الشكل الذي كان موجودًا على Upstream:
///
///     Remote:remote_port -> Upstream:mapped_port
///
/// لا تعدّل هذه الدالة عنوان المصدر في الترويسة المضمّنة.
#[allow(clippy::too_many_arguments)]
fn rewrite_client_icmp_error(
    packet: &mut [u8],
    upstream_ip: Ipv4Addr,
    inner_offset: usize,
    inner_ihl: usize,
    inner_proto: NatProto,
    client_ip: Ipv4Addr,
    client_port: u16,
    mapped_port: u16,
) -> bool {
    if inner_ihl < 20 || inner_offset.checked_add(inner_ihl).is_none() {
        return false;
    }

    let Some(inner_l4_offset) = inner_offset.checked_add(inner_ihl) else {
        return false;
    };

    if inner_l4_offset > packet.len() {
        return false;
    }

    let old_ip = client_ip.octets();
    let new_ip = upstream_ip.octets();

    let old_ip_high = u16::from_be_bytes([old_ip[0], old_ip[1]]);
    let old_ip_low = u16::from_be_bytes([old_ip[2], old_ip[3]]);
    let new_ip_high = u16::from_be_bytes([new_ip[0], new_ip[1]]);
    let new_ip_low = u16::from_be_bytes([new_ip[2], new_ip[3]]);

    match inner_proto {
        NatProto::Tcp => {
            const TCP_CHECKSUM_OFFSET: usize = 16;
            const MIN_TCP_HEADER_LEN: usize = 20;

            if packet.len() < inner_l4_offset + MIN_TCP_HEADER_LEN {
                return false;
            }

            let checksum_offset = inner_l4_offset + TCP_CHECKSUM_OFFSET;
            let previous_checksum = read_u16(packet, checksum_offset);
            let updated_checksum = update_transport_checksum(
                previous_checksum,
                old_ip_high,
                old_ip_low,
                new_ip_high,
                new_ip_low,
                client_port,
                mapped_port,
                false,
            );

            write_u16(packet, checksum_offset, updated_checksum);
            write_u16(packet, inner_l4_offset + 2, mapped_port);
        }

        NatProto::Udp => {
            const UDP_CHECKSUM_OFFSET: usize = 6;
            const UDP_HEADER_LEN: usize = 8;

            if packet.len() < inner_l4_offset + UDP_HEADER_LEN {
                return false;
            }

            let checksum_offset = inner_l4_offset + UDP_CHECKSUM_OFFSET;
            let previous_checksum = read_u16(packet, checksum_offset);

            // الصفر في UDP يعني أن Checksum غير مستخدم، ويجب أن يبقى صفرًا.
            if previous_checksum != 0 {
                let updated_checksum = update_transport_checksum(
                    previous_checksum,
                    old_ip_high,
                    old_ip_low,
                    new_ip_high,
                    new_ip_low,
                    client_port,
                    mapped_port,
                    true,
                );

                write_u16(packet, checksum_offset, updated_checksum);
            }

            write_u16(packet, inner_l4_offset + 2, mapped_port);
        }

        NatProto::Icmp => {
            const ICMP_HEADER_LEN: usize = 8;
            const ICMP_CHECKSUM_OFFSET: usize = 2;
            const ICMP_ECHO_ID_OFFSET: usize = 4;

            if packet.len() < inner_l4_offset + ICMP_HEADER_LEN {
                return false;
            }

            let checksum_offset = inner_l4_offset + ICMP_CHECKSUM_OFFSET;
            let previous_checksum = read_u16(packet, checksum_offset);

            // Checksum الخاص بـ ICMP Echo لا يستخدم IPv4 pseudo-header؛
            // لذلك يتغير فقط عند تعديل Echo Identifier.
            let updated_checksum =
                update_checksum_words(previous_checksum, &[(client_port, mapped_port)], false);

            write_u16(packet, checksum_offset, updated_checksum);
            write_u16(packet, inner_l4_offset + ICMP_ECHO_ID_OFFSET, mapped_port);
        }
    }

    // تعديل وجهة الحزمة المضمّنة من عنوان العميل إلى عنوان Upstream.
    packet[inner_offset + 16..inner_offset + 20].copy_from_slice(&new_ip);

    // إعادة حساب Checksum لترويسة IPv4 المضمّنة فقط.
    packet[inner_offset + 10..inner_offset + 12].fill(0);

    let inner_ip_checksum =
        internet_checksum(&packet[inner_offset..inner_offset + inner_ihl]);

    write_u16(packet, inner_offset + 10, inner_ip_checksum);

    // Checksum الخارجي لـ ICMP وIPv4 يعاد حسابه بواسطة calc_checksums قبل الإرسال.
    true
}

#[allow(clippy::too_many_arguments)]
fn update_transport_checksum(
    previous_checksum: u16,
    old_ip_high: u16,
    old_ip_low: u16,
    new_ip_high: u16,
    new_ip_low: u16,
    old_port: u16,
    new_port: u16,
    udp_zero_as_all_ones: bool,
) -> u16 {
    update_checksum_words(
        previous_checksum,
        &[
            (old_ip_high, new_ip_high),
            (old_ip_low, new_ip_low),
            (old_port, new_port),
        ],
        udp_zero_as_all_ones,
    )
}

/// تحديث Checksum تدريجيًا، وهو ضروري لأن رسالة ICMP لا تحتوي عادةً إلا
/// على ترويسة الحزمة الأصلية وأول 8 بايت منها، وليس الحمولة كاملة.
fn update_checksum_words(
    previous_checksum: u16,
    changed_words: &[(u16, u16)],
    zero_as_all_ones: bool,
) -> u16 {
    // RFC 1624:
    // HC' = ~(~HC + ~old_value + new_value)
    let mut sum = (!previous_checksum) as u32;

    for (old_value, new_value) in changed_words {
        sum += (!*old_value) as u32;
        sum += *new_value as u32;
    }

    let mut checksum = !fold_checksum_sum(sum);

    if zero_as_all_ones && checksum == 0 {
        // في UDP، القيمة المحسوبة 0x0000 تُرسل بصيغة 0xffff حتى لا تختلط
        // بالقيمة الصفرية التي تعني تعطيل Checksum.
        checksum = 0xffff;
    }

    checksum
}

fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = bytes.chunks_exact(2);

    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }

    if let Some(last_byte) = chunks.remainder().first() {
        sum += (*last_byte as u32) << 8;
    }

    !fold_checksum_sum(sum)
}

fn fold_checksum_sum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }

    sum as u16
}

fn read_u16(packet: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([packet[offset], packet[offset + 1]])
}

fn write_u16(packet: &mut [u8], offset: usize, value: u16) {
    packet[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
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
        .and_then(|table| table.mac_for_ip(client_ip))
        .or_else(|| arp_cache.get(&client_ip).map(|entry| *entry));

    match mac {
        Some(address) => policy
            .read()
            .map(|mac_policy| mac_policy.is_permitted(address))
            .unwrap_or(true),

        None => {
            // في allow-only لا يسمح لعنوان مجهول الهوية بالمرور.
            policy
                .read()
                .map(|mac_policy| !mac_policy.allow_only)
                .unwrap_or(true)
        }
    }
}

fn refresh_arp_cache(ap_if_index: u32, gateway: Ipv4Addr, cache: &SharedArpCache) {
    if let Ok(entries) = vap_net::read_arp_entries(ap_if_index, gateway) {
        for entry in entries {
            cache.insert(entry.ip, entry.mac);
        }
    }
}

fn sync_dns_upstream(dns_upstream: &SharedDnsUpstream, active: Option<&ActiveUpstream>) {
    if let Ok(mut guard) = dns_upstream.write() {
        *guard = match active {
            Some(upstream) => DnsUpstreamBind::Active(Some(upstream.ipv4)),
            None => DnsUpstreamBind::Disconnected,
        };
    }
}
