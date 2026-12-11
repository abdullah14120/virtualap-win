use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use serde::{Deserialize, Serialize};
use crate::{CoreError, Result, OPT_MAX_LEN};

pub const DEFAULT_GATEWAY: &str = "192.168.42.1";
pub const DEFAULT_DNS: &str = "1.1.1.1,8.8.8.8";

/// الإعدادات الخام كنصوص قبل التحقق، مطابقة لـ struct vap_opts في cli.h
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VapOpts {
    pub phy_iface: String,
    pub upstream: String,
    pub ssid: String,
    pub password: String,
    pub band: String,
    pub channel: String,
    pub width: String,
    pub ip_gw: String,
    pub dns_servers: String,
    pub hidden: String,
    pub security: String,
    pub pmf: String,
    pub ttl_fix: String,
    pub ipv6: String,
    pub wifi_awake: String,
}

impl Default for VapOpts {
    fn default() -> Self {
        Self {
            phy_iface: String::new(), // auto-detect on Windows
            upstream: "auto".to_string(),
            ssid: String::new(),
            password: String::new(),
            band: "2".to_string(),
            channel: String::new(),
            width: "auto".to_string(),
            ip_gw: DEFAULT_GATEWAY.to_string(),
            dns_servers: DEFAULT_DNS.to_string(),
            hidden: "0".to_string(),
            security: "wpa2".to_string(),
            pmf: "0".to_string(),
            ttl_fix: "0".to_string(),
            ipv6: "1".to_string(),
            wifi_awake: "0".to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Band {
    Ghz24,
    Ghz5,
}

impl Band {
    pub fn as_str(&self) -> &'static str {
        match self {
            Band::Ghz24 => "2",
            Band::Ghz5 => "5",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecurityMode {
    Open,
    Wpa2,
    Wpa2Wpa3,
    Wpa3,
}

impl SecurityMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            SecurityMode::Open => "open",
            SecurityMode::Wpa2 => "wpa2",
            SecurityMode::Wpa2Wpa3 => "wpa2wpa3",
            SecurityMode::Wpa3 => "wpa3",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamPolicy {
    Auto,
    Pinned(Vec<String>), // Kill-Switch: يشارك هذه المحولات فقط بالترتيب
}

/// الإعدادات بعد التحقق الكامل وجاهزة للتنفيذ في الطبقات الشبكية
#[derive(Debug, Clone)]
pub struct ValidatedConfig {
    pub ssid: String,
    pub password: String,
    pub upstream: UpstreamPolicy,
    pub upstream_raw: String,
    pub band: Band,
    pub channel: Option<u8>,
    pub width: String,
    pub gateway: Ipv4Addr,
    pub dns_servers: Vec<Ipv4Addr>,
    pub hidden: bool,
    pub security: SecurityMode,
    pub pmf: bool,
    pub ttl_fix: bool,
    pub ipv6: bool,
    pub warnings: Vec<String>,
}

impl ValidatedConfig {
    /// نطاق الشبكة /24 المشتق من البوابة (مثلاً 192.168.42.0)
    pub fn subnet_network(&self) -> Ipv4Addr {
        let [a, b, c, _] = self.gateway.octets();
        Ipv4Addr::new(a, b, c, 0)
    }
}

impl VapOpts {
    /// تحميل ملف ap.conf بصيغة KEY='value'؛ تجاهل المفاتيح المجهولة وعدم الفشل إن لم يوجد الملف
    pub fn load_conf(&mut self, path: &Path) -> Result<()> {
        if !path.exists() {
            return Ok(());
        }
        let content = fs::read_to_string(path)?;
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, raw_val)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let val = unquote_shell_value(raw_val.trim());
            self.apply_key(key, val);
        }
        Ok(())
    }

    pub fn save_conf(&self, path: &Path) -> Result<()> {
        let pairs = [
            ("PHY_IFACE", &self.phy_iface),
            ("UPSTREAM", &self.upstream),
            ("SSID", &self.ssid),
            ("PASSWORD", &self.password),
            ("BAND", &self.band),
            ("CHANNEL", &self.channel),
            ("WIDTH", &self.width),
            ("IP_GW", &self.ip_gw),
            ("DNS_SERVERS", &self.dns_servers),
            ("HIDDEN", &self.hidden),
            ("SECURITY", &self.security),
            ("PMF", &self.pmf),
            ("TTL_FIX", &self.ttl_fix),
            ("IPV6", &self.ipv6),
            ("WIFI_AWAKE", &self.wifi_awake),
        ];

        let mut out = String::new();
        for (k, v) in pairs {
            out.push_str(&format!("{k}={}\n", quote_shell_value(v)));
        }
        let tmp = path.with_extension("conf.tmp");
        fs::write(&tmp, out)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn apply_key(&mut self, key: &str, val: String) {
        match key {
            "PHY_IFACE" => self.phy_iface = val,
            "UPSTREAM" => self.upstream = if val.is_empty() { "auto".into() } else { val },
            "SSID" => self.ssid = val,
            "PASSWORD" => self.password = val,
            "BAND" => self.band = if val.is_empty() { "2".into() } else { val },
            "CHANNEL" => self.channel = val,
            "WIDTH" => self.width = if val.is_empty() { "auto".into() } else { val },
            "IP_GW" => self.ip_gw = if val.is_empty() { DEFAULT_GATEWAY.into() } else { val },
            "DNS_SERVERS" => self.dns_servers = if val.is_empty() { DEFAULT_DNS.into() } else { val },
            "HIDDEN" => self.hidden = val,
            "SECURITY" => self.security = if val.is_empty() { "wpa2".into() } else { val },
            "PMF" => self.pmf = val,
            "TTL_FIX" => self.ttl_fix = val,
            "IPV6" => self.ipv6 = val,
            "WIFI_AWAKE" => self.wifi_awake = val,
            _ => {} // Unknown keys skipped intentionally
        }
    }

    /// فحص صارم لجميع الإعدادات قبل التشغيل
    pub fn validate(&self) -> Result<ValidatedConfig> {
        let mut warnings = Vec::new();

        for (name, val) in [
            ("SSID", &self.ssid),
            ("PASSWORD", &self.password),
            ("UPSTREAM", &self.upstream),
            ("IP_GW", &self.ip_gw),
            ("DNS_SERVERS", &self.dns_servers),
        ] {
            if val.len() > OPT_MAX_LEN {
                return Err(CoreError::Validation(format!(
                    "{name} exceeds {OPT_MAX_LEN} bytes"
                )));
            }
            if val.contains('\n') || val.contains('\r') {
                return Err(CoreError::Validation(format!(
                    "{name} must not contain line breaks"
                )));
            }
        }

        // 1. SSID (1..=32 bytes per 802.11)
        if self.ssid.is_empty() {
            return Err(CoreError::Validation("SSID is required (-s)".into()));
        }
        if self.ssid.len() > 32 {
            return Err(CoreError::Validation(
                "SSID must be at most 32 bytes".into(),
            ));
        }

        // 2. Security & Password
        let security = match self.security.as_str() {
            "open" => SecurityMode::Open,
            "wpa2" | "" => SecurityMode::Wpa2,
            "wpa2wpa3" => SecurityMode::Wpa2Wpa3,
            "wpa3" => SecurityMode::Wpa3,
            other => {
                return Err(CoreError::Validation(format!(
                    "Invalid security mode '{other}' (expected: open, wpa2, wpa2wpa3, wpa3)"
                )))
            }
        };

        if security != SecurityMode::Open {
            let len = self.password.len();
            if !(8..=63).contains(&len) {
                return Err(CoreError::Validation(
                    "PASSWORD must be 8 to 63 characters (unless -A open)".into(),
                ));
            }
        }

        // 3. Band & Channel
        let band = match self.band.as_str() {
            "2" | "" => Band::Ghz24,
            "5" => Band::Ghz5,
            other => {
                return Err(CoreError::Validation(format!(
                    "Invalid band '{other}' (expected 2 or 5)"
                )))
            }
        };

        let mut channel = None;
        if !self.channel.is_empty() {
            match self.channel.parse::<u8>() {
                Ok(ch) => {
                    let valid = match band {
                        Band::Ghz24 => (1..=14).contains(&ch),
                        Band::Ghz5 => ch >= 36,
                    };
                    if valid {
                        channel = Some(ch);
                    } else {
                        warnings.push(format!(
                            "Channel {ch} does not fit {} GHz band; falling back to auto",
                            band.as_str()
                        ));
                    }
                }
                Err(_) => {
                    warnings.push(format!(
                        "Invalid channel '{}'; falling back to auto",
                        self.channel
                    ));
                }
            }
        }

        // 4. Gateway IPv4 (رفض .0 و .255 والعناوين غير الخاصة/البث)
        let gw_str = if self.ip_gw.is_empty() {
            DEFAULT_GATEWAY
        } else {
            &self.ip_gw
        };
        let gateway: Ipv4Addr = gw_str.parse().map_err(|_| {
            CoreError::Validation(format!("Invalid IPv4 gateway '{gw_str}'"))
        })?;
        let oct = gateway.octets();
        if oct[3] == 0 || oct[3] == 255 {
            return Err(CoreError::Validation(format!(
                "Gateway '{gateway}' cannot end in .0 or .255"
            )));
        }
        if gateway.is_loopback() || gateway.is_multicast() || gateway.is_unspecified() {
            return Err(CoreError::Validation(format!(
                "Gateway '{gateway}' must be a valid unicast IPv4 address"
            )));
        }

        // 5. DNS servers
        let dns_str = if self.dns_servers.is_empty() {
            DEFAULT_DNS
        } else {
            &self.dns_servers
        };
        let mut dns_servers = Vec::new();
        for item in dns_str.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let ip: Ipv4Addr = item.parse().map_err(|_| {
                CoreError::Validation(format!("Invalid IPv4 DNS server '{item}'"))
            })?;
            dns_servers.push(ip);
        }
        if dns_servers.is_empty() {
            return Err(CoreError::Validation(
                "At least one valid DNS server is required".into(),
            ));
        }

        // 6. Upstream policy
        let up_raw = if self.upstream.is_empty() {
            "auto".to_string()
        } else {
            self.upstream.clone()
        };
        let upstream = if up_raw.eq_ignore_ascii_case("auto") {
            UpstreamPolicy::Auto
        } else {
            let list: Vec<String> = up_raw
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if list.is_empty() {
                UpstreamPolicy::Auto
            } else {
                UpstreamPolicy::Pinned(list)
            }
        };

        Ok(ValidatedConfig {
            ssid: self.ssid.clone(),
            password: self.password.clone(),
            upstream,
            upstream_raw: up_raw,
            band,
            channel,
            width: self.width.clone(),
            gateway,
            dns_servers,
            hidden: parse_bool_flag(&self.hidden),
            security,
            pmf: parse_bool_flag(&self.pmf),
            ttl_fix: parse_bool_flag(&self.ttl_fix),
            ipv6: parse_bool_flag(&self.ipv6),
            warnings,
        })
    }
}

fn parse_bool_flag(s: &str) -> bool {
    matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes")
}

fn quote_shell_value(s: &str) -> String {
    let escaped = s.replace('\'', r"'\''");
    format!("'{escaped}'")
}

fn unquote_shell_value(s: &str) -> String {
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        let inner = &s[1..s.len() - 1];
        inner.replace(r"'\''", "'")
    } else if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}
