use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use vap_core::maclist::{MacAddr, MacListStore};
use vap_core::paths::VapPaths;
use vap_net::ArpEntry;

use crate::Result;

/// مدة الإيجار 12 ساعة (مطابقة لإعداد dnsmasq في VirtualAP)
pub const DEFAULT_LEASE_SECS: u32 = 43_200;

#[derive(Debug, Clone)]
pub struct LeaseRecord {
    pub mac: MacAddr,
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
    pub expires_at: Instant,
}

#[derive(Debug, Clone)]
pub struct ClientInfo {
    pub mac: MacAddr,
    pub ip: Option<Ipv4Addr>,
    pub hostname: Option<String>,
}

impl ClientInfo {
    /// تنسيق سطر واحد مطابق لأمر `virtualap clients`: "mac ip name"
    pub fn format_line(&self) -> String {
        let ip_s = self
            .ip
            .map(|i| i.to_string())
            .unwrap_or_else(|| "-".to_string());
        let name_s = self.hostname.as_deref().unwrap_or("-");
        format!("{} {} {}", self.mac, ip_s, name_s)
    }
}

/// سياسة التحكم بالوصول الحية في الذاكرة (تُحدَّث فوراً عند block/allow/allow-only)
#[derive(Debug, Default, Clone)]
pub struct MacPolicy {
    pub allow_only: bool,
    pub blocked: HashSet<MacAddr>,
    pub allowed: HashSet<MacAddr>,
}

impl MacPolicy {
    pub fn load_from_store(paths: &VapPaths) -> Result<Self> {
        let store = MacListStore::new(paths);
        let blocked = store
            .list_blocked()?
            .into_iter()
            .map(|e| e.mac)
            .collect();
        let allowed = store
            .list_allowed()?
            .into_iter()
            .map(|e| e.mac)
            .collect();
        Ok(Self {
            allow_only: store.is_allow_only(),
            blocked,
            allowed,
        })
    }

    pub fn is_permitted(&self, mac: MacAddr) -> bool {
        if self.allow_only {
            self.allowed.contains(&mac)
        } else {
            !self.blocked.contains(&mac)
        }
    }
}

pub type SharedMacPolicy = Arc<RwLock<MacPolicy>>;
pub type SharedLeaseTable = Arc<RwLock<LeaseTable>>;

#[derive(Debug)]
pub struct LeaseTable {
    gateway: Ipv4Addr,
    by_mac: HashMap<MacAddr, LeaseRecord>,
    by_ip: HashMap<Ipv4Addr, MacAddr>,
    next_host_octet: u8,
}

impl LeaseTable {
    pub fn new(gateway: Ipv4Addr) -> Self {
        Self {
            gateway,
            by_mac: HashMap::new(),
            by_ip: HashMap::new(),
            next_host_octet: 10,
        }
    }

    pub fn gateway(&self) -> Ipv4Addr {
        self.gateway
    }

    fn purge_expired(&mut self) {
        let now = Instant::now();
        let expired: Vec<MacAddr> = self
            .by_mac
            .iter()
            .filter(|(_, r)| r.expires_at <= now)
            .map(|(&m, _)| m)
            .collect();
        for mac in expired {
            if let Some(rec) = self.by_mac.remove(&mac) {
                self.by_ip.remove(&rec.ip);
            }
        }
    }

    fn in_subnet_pool(&self, ip: Ipv4Addr) -> bool {
        let gw = self.gateway.octets();
        let o = ip.octets();
        o[0] == gw[0] && o[1] == gw[1] && o[2] == gw[2] && o[3] >= 2 && o[3] <= 254 && ip != self.gateway
    }

    /// اختيار أو تجديد IP لجهاز معيّن مع احترام الطلب المفضّل إن كان متاحاً
    pub fn allocate(
        &mut self,
        mac: MacAddr,
        requested: Option<Ipv4Addr>,
        hostname: Option<String>,
        commit: bool,
    ) -> Option<Ipv4Addr> {
        self.purge_expired();

        // 1. إذا كان للجهاز إيجار قائم صالح
        if let Some(existing) = self.by_mac.get_mut(&mac) {
            if let Some(h) = hostname {
                existing.hostname = Some(h);
            }
            if commit {
                existing.expires_at = Instant::now() + Duration::from_secs(DEFAULT_LEASE_SECS as u64);
            }
            return Some(existing.ip);
        }

        // 2. إذا طلب الجهاز عنواناً محدداً متاحاً داخل نطاق البوابة
        if let Some(req_ip) = requested {
            if self.in_subnet_pool(req_ip) && !self.by_ip.contains_key(&req_ip) {
                return Some(self.insert_lease(mac, req_ip, hostname, commit));
            }
        }

        // 3. تخصيص أول عنوان شاغر بين .10 و .250
        let [a, b, c, gw_last] = self.gateway.octets();
        for _ in 0..241 {
            let oct = self.next_host_octet;
            self.next_host_octet = if oct >= 250 { 10 } else { oct + 1 };
            if oct == gw_last {
                continue;
            }
            let candidate = Ipv4Addr::new(a, b, c, oct);
            if !self.by_ip.contains_key(&candidate) {
                return Some(self.insert_lease(mac, candidate, hostname, commit));
            }
        }
        None
    }

    fn insert_lease(
        &mut self,
        mac: MacAddr,
        ip: Ipv4Addr,
        hostname: Option<String>,
        commit: bool,
    ) -> Ipv4Addr {
        // للعرض المؤقت (DHCPOFFER) نمنح حجزاً قصيراً 60 ثانية حتى يصل DHCPREQUEST
        let ttl = if commit {
            Duration::from_secs(DEFAULT_LEASE_SECS as u64)
        } else {
            Duration::from_secs(60)
        };
        let rec = LeaseRecord {
            mac,
            ip,
            hostname,
            expires_at: Instant::now() + ttl,
        };
        self.by_mac.insert(mac, rec);
        self.by_ip.insert(ip, mac);
        ip
    }

    pub fn release(&mut self, mac: MacAddr) {
        if let Some(rec) = self.by_mac.remove(&mac) {
            self.by_ip.remove(&rec.ip);
        }
    }

    pub fn mac_for_ip(&self, ip: Ipv4Addr) -> Option<MacAddr> {
        self.by_ip.get(&ip).copied()
    }

    /// إرجاع قائمة العملاء ذوي الإيجارات النشطة (غير المنتهية) حالياً
    pub fn active_clients(&self) -> Vec<ClientInfo> {
        let now = Instant::now();
        self.by_mac
            .values()
            .filter(|rec| rec.expires_at > now)
            .map(|rec| ClientInfo {
                mac: rec.mac,
                ip: Some(rec.ip),
                hostname: rec.hostname.clone(),
            })
            .collect()
    }

    /// دمج جدول الإيجار مع جدول ARP الحي لإخراج قائمة `clients` بدقة (بما في ذلك الأجهزة بـ Static IP)
    pub fn export_clients(&self, arp_entries: &[ArpEntry], policy: &MacPolicy) -> Vec<ClientInfo> {
        let mut by_mac: HashMap<MacAddr, ClientInfo> = HashMap::new();

        for (mac, rec) in &self.by_mac {
            if !policy.is_permitted(*mac) {
                continue;
            }
            by_mac.insert(
                *mac,
                ClientInfo {
                    mac: *mac,
                    ip: Some(rec.ip),
                    hostname: rec.hostname.clone(),
                },
            );
        }

        // تصحيح العنوان من ARP أو إضافة جهاز يعمل بـ Static IP لم يطلب DHCP
        for arp in arp_entries {
            if !policy.is_permitted(arp.mac) {
                continue;
            }
            by_mac
                .entry(arp.mac)
                .and_modify(|c| c.ip = Some(arp.ip))
                .or_insert(ClientInfo {
                    mac: arp.mac,
                    ip: Some(arp.ip),
                    hostname: None,
                });
        }

        let mut list: Vec<ClientInfo> = by_mac.into_values().collect();
        list.sort_by_key(|c| c.mac);
        list
    }
}
