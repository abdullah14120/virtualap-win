use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::timeout;

use crate::leases::{SharedLeaseTable, SharedMacPolicy};
use crate::Result;

/// حالة مصدر الإنترنت لخادم DNS: تدعم التبديل الحي ووضع Kill-Switch
#[derive(Debug, Clone)]
pub enum DnsUpstreamBind {
    /// استخدام المسار الافتراضي للنظام أو عنوان محول معيّن
    Active(Option<Ipv4Addr>),
    /// وضع Kill-Switch عند سقوط المحول المثبّت في -o: إرجاع SERVFAIL دون تسريب
    Disconnected,
}

pub type SharedDnsUpstream = Arc<RwLock<DnsUpstreamBind>>;
pub type SharedDomainBlocklist = Arc<RwLock<HashSet<String>>>;

#[derive(Debug, Clone)]
pub struct DnsConfig {
    pub gateway: Ipv4Addr,
    pub upstream_servers: Vec<Ipv4Addr>,
}

pub struct DnsServerHandle {
    shutdown_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl DnsServerHandle {
    pub async fn start(
        cfg: DnsConfig,
        upstream_bind: SharedDnsUpstream,
        leases: SharedLeaseTable,
        policy: SharedMacPolicy,
        blocked_domains: SharedDomainBlocklist,
    ) -> Result<Self> {
        let bind_addr = SocketAddr::V4(SocketAddrV4::new(cfg.gateway, 53));
        let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    res = socket.recv_from(&mut buf) => {
                        let Ok((len, peer)) = res else { continue };
                        if len < 12 {
                            continue;
                        }

                        // رفض استعلامات الأجهزة المحظورة فوراً
                        if let SocketAddr::V4(v4) = peer {
                            let client_ip = *v4.ip();
                            let allowed = leases
                                .read()
                                .ok()
                                .and_then(|t| t.mac_for_ip(client_ip))
                                .map(|mac| policy.read().map(|p| p.is_permitted(mac)).unwrap_or(true))
                                .unwrap_or(true);
                            if !allowed {
                                continue;
                            }
                        }

                        let query = buf[..len].to_vec();
                        let sock_c = Arc::clone(&socket);
                        let servers = cfg.upstream_servers.clone();
                        let up_bind = Arc::clone(&upstream_bind);
                        let blocklist = Arc::clone(&blocked_domains);

                        tokio::spawn(async move {
                            // 1. فحص قائمة حظر النطاقات (AdBlock)
                            if let Some(qname) = extract_qname(&query) {
                                let is_blocked = blocklist
                                    .read()
                                    .map(|set| set.contains(&qname))
                                    .unwrap_or(false);
                                if is_blocked {
                                    let reply = build_error_reply(&query, 3); // NXDOMAIN
                                    let _ = sock_c.send_to(&reply, peer).await;
                                    return;
                                }
                            }

// 2. قراءة حالة محول الـ Upstream/VPN الحالي (إسقاط القفل قبل أي await)
                            let upstream_state = up_bind.read().ok().map(|g| g.clone());
                            let bind_ip = match upstream_state {
                                Some(DnsUpstreamBind::Active(ip)) => ip,
                                Some(DnsUpstreamBind::Disconnected) => {
                                    let reply = build_error_reply(&query, 2); // SERVFAIL
                                    let _ = sock_c.send_to(&reply, peer).await;
                                    return;
                                }
                                None => None,
                            };

                            // 3. تمرير الاستعلام إلى خوادم -d بالتتابع مع مهلة 2 ثانية
                            if let Some(resp) = forward_udp_dns(&query, &servers, bind_ip).await {
                                let _ = sock_c.send_to(&resp, peer).await;
                            } else {
                                let reply = build_error_reply(&query, 2); // SERVFAIL
                                let _ = sock_c.send_to(&reply, peer).await;
                            }
                        });
                    }
                }
            }
        });

        Ok(Self {
            shutdown_tx,
            task: Some(task),
        })
    }

    pub async fn stop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            let _ = handle.await;
        }
    }
}

async fn forward_udp_dns(
    query: &[u8],
    servers: &[Ipv4Addr],
    source_bind_ip: Option<Ipv4Addr>,
) -> Option<Vec<u8>> {
    let local_ip = source_bind_ip.unwrap_or(Ipv4Addr::UNSPECIFIED);
    let local_addr = SocketAddr::V4(SocketAddrV4::new(local_ip, 0));

    let mut resp_buf = [0u8; 4096];
    for &server in servers {
        let Ok(up_sock) = UdpSocket::bind(local_addr).await else {
            continue;
        };
        let target = SocketAddr::V4(SocketAddrV4::new(server, 53));
        if up_sock.send_to(query, target).await.is_err() {
            continue;
        }
        if let Ok(Ok((n, _))) = timeout(Duration::from_secs(2), up_sock.recv_from(&mut resp_buf)).await {
            if n >= 12 && resp_buf[0..2] == query[0..2] {
                return Some(resp_buf[..n].to_vec());
            }
        }
    }
    None
}

/// استخراج اسم النطاق المستعلَم عنه (QNAME) من أول سؤال DNS
fn extract_qname(pkt: &[u8]) -> Option<String> {
    if pkt.len() <= 12 {
        return None;
    }
    let mut labels = Vec::new();
    let mut i = 12;
    while i < pkt.len() {
        let len = pkt[i] as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || i + len > pkt.len() {
            return None;
        }
        let part = std::str::from_utf8(&pkt[i..i + len]).ok()?;
        labels.push(part.to_ascii_lowercase());
        i += len;
    }
    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

/// بناء رد خطأ DNS قياسي (RCODE 2 = SERVFAIL، RCODE 3 = NXDOMAIN)
fn build_error_reply(query: &[u8], rcode: u8) -> Vec<u8> {
    let mut resp = query.to_vec();
    if resp.len() >= 12 {
        // QR = 1 (Response), الحفاظ على Opcode و RD
        resp[2] = (query[2] & 0x79) | 0x80;
        // RA = 1, RCODE = rcode
        resp[3] = 0x80 | (rcode & 0x0F);
        // ANCOUNT = NSCOUNT = ARCOUNT = 0
        resp[6..12].fill(0);
    }
    resp
}
