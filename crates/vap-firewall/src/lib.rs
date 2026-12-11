use std::net::Ipv4Addr;

use thiserror::Error;
use windows::core::BSTR;
use windows::Win32::Foundation::VARIANT_TRUE;
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, NetFwPolicy2, NetFwRule, NET_FW_ACTION_ALLOW,
    NET_FW_IP_PROTOCOL_TCP, NET_FW_IP_PROTOCOL_UDP, NET_FW_PROFILE2_ALL, NET_FW_RULE_DIR_IN,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
};

const RULE_GROUP: &str = "VirtualAP";
const RULE_DHCP_UDP: &str = "VirtualAP-DHCP-In";
const RULE_DNS_UDP: &str = "VirtualAP-DNS-UDP-In";
const RULE_DNS_TCP: &str = "VirtualAP-DNS-TCP-In";

const ALL_RULES: [&str; 3] = [RULE_DHCP_UDP, RULE_DNS_UDP, RULE_DNS_TCP];

#[derive(Debug, Error)]
pub enum FirewallError {
    #[error("[ERROR] Windows Firewall COM error: {0}")]
    Com(#[from] windows::core::Error),
}

pub type Result<T> = std::result::Result<T, FirewallError>;

/// حارس قواعد الجدار الناري: يفتح المنافذ عند الإنشاء ويحذفها تلقائياً عند التوقف أو Panic
pub struct FirewallGuard {
    active: bool,
}

impl FirewallGuard {
    pub fn install(gateway: Ipv4Addr) -> Result<Self> {
        ensure_com_mta();
        let gw_str = gateway.to_string();

        // تنظيف أي بقايا من تشغيل غير نظيف سابقاً
        let _ = cleanup_all_rules();

        unsafe {
            let policy: INetFwPolicy2 =
                CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)?;
            let rules = policy.Rules()?;

            // 1. السماح بطلبات DHCP (بما فيها بث 255.255.255.255:67)
            let dhcp_rule = build_inbound_rule(
                RULE_DHCP_UDP,
                NET_FW_IP_PROTOCOL_UDP.0,
                "67",
                None,
            )?;
            rules.Add(&dhcp_rule)?;

            // 2. السماح بطلبات DNS على عنوان البوابة المخصص فقط (UDP + TCP)
            let dns_udp = build_inbound_rule(
                RULE_DNS_UDP,
                NET_FW_IP_PROTOCOL_UDP.0,
                "53",
                Some(&gw_str),
            )?;
            rules.Add(&dns_udp)?;

            let dns_tcp = build_inbound_rule(
                RULE_DNS_TCP,
                NET_FW_IP_PROTOCOL_TCP.0,
                "53",
                Some(&gw_str),
            )?;
            rules.Add(&dns_tcp)?;
        }

        Ok(Self { active: true })
    }

    pub fn remove(&mut self) {
        if self.active {
            let _ = cleanup_all_rules();
            self.active = false;
        }
    }
}

impl Drop for FirewallGuard {
    fn drop(&mut self) {
        self.remove();
    }
}

/// إزالة جميع قواعد VirtualAP من جدار حماية ويندوز (يُستدعى أيضاً في virtualap stop)
pub fn cleanup_all_rules() -> Result<()> {
    ensure_com_mta();
    unsafe {
        let policy: INetFwPolicy2 =
            CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)?;
        let rules = policy.Rules()?;
        for name in ALL_RULES {
            let _ = rules.Remove(&BSTR::from(name));
        }
    }
    Ok(())
}

unsafe fn build_inbound_rule(
    name: &str,
    protocol: i32,
    local_port: &str,
    local_address: Option<&str>,
) -> Result<INetFwRule> {
    let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)?;
    rule.SetName(&BSTR::from(name))?;
    rule.SetDescription(&BSTR::from("Temporary rule managed by VirtualAP"))?;
    rule.SetGrouping(&BSTR::from(RULE_GROUP))?;
    rule.SetProtocol(protocol)?;
    rule.SetLocalPorts(&BSTR::from(local_port))?;
    if let Some(addr) = local_address {
        rule.SetLocalAddresses(&BSTR::from(addr))?;
    }
    rule.SetDirection(NET_FW_RULE_DIR_IN)?;
    rule.SetAction(NET_FW_ACTION_ALLOW)?;
    rule.SetProfiles(NET_FW_PROFILE2_ALL.0)?;
    rule.SetEnabled(VARIANT_TRUE)?;
    Ok(rule)
}

fn ensure_com_mta() {
    unsafe {
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
    }
}
