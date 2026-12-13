use std::collections::HashSet;
use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use thiserror::Error;
use vap_core::maclist::MacAddr;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    BOOLEAN, ERROR_BUFFER_OVERFLOW, ERROR_OBJECT_ALREADY_EXISTS, ERROR_SUCCESS, HANDLE, NO_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, CreateUnicastIpAddressEntry, DeleteUnicastIpAddressEntry, FreeMibTable,
    GetAdaptersAddresses, GetIpForwardTable2, GetIpInterfaceEntry, GetIpNetTable2,
    GetUnicastIpAddressTable, InitializeUnicastIpAddressEntry, NotifyIpInterfaceChange,
    SetIpInterfaceEntry, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX,
    IF_TYPE_IEEE80211, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, IP_ADAPTER_ADDRESSES_LH,
    MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_IPNET_TABLE2, MIB_NOTIFICATION_TYPE,
    MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
};
use windows::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_UNSPEC, IN_ADDR, IN_ADDR_0, NL_NEIGHBOR_STATE, NlnsDelay, NlnsPermanent,
    NlnsProbe, NlnsReachable, NlnsStale, SOCKADDR_IN,
};

#[derive(Debug, Error)]
pub enum NetError {
    #[error("[ERROR] Win32 IpHelper error code: {0}")]
    Win32(u32),

    #[error("[ERROR] Subnet collision: gateway {gateway}/24 conflicts with adapter '{adapter}' ({existing_ip})")]
    SubnetCollision {
        gateway: Ipv4Addr,
        adapter: String,
        existing_ip: Ipv4Addr,
    },

    #[error("[ERROR] Timed out waiting for Microsoft Wi-Fi Direct Virtual Adapter to come up")]
    VirtualAdapterTimeout,
}

pub type Result<T> = std::result::Result<T, NetError>;

#[derive(Debug, Clone)]
pub struct NetAdapter {
    pub if_index: u32,
    pub luid_value: u64,
    pub friendly_name: String,
    pub description: String,
    pub if_type: u32,
    pub is_up: bool,
    pub mac: Option<MacAddr>,
    pub ipv4_addrs: Vec<Ipv4Addr>,
}

#[derive(Debug, Clone)]
pub struct UpstreamInterface {
    pub if_index: u32,
    pub name: String,
    pub ipv4: Option<Ipv4Addr>,
}

#[derive(Debug, Clone)]
pub struct ArpEntry {
    pub mac: MacAddr,
    pub ip: Ipv4Addr,
}

/// التحقق هل المحول هو بطاقة Wi-Fi Direct الافتراضية الخاصة بنقطة الاتصال
pub fn is_virtual_ap_adapter(adapter: &NetAdapter) -> bool {
    let desc = adapter.description.to_ascii_lowercase();
    desc.contains("wi-fi direct virtual adapter") || desc.contains("hosted network virtual adapter")
}

/// قراءة جميع محولات الشبكة في ويندوز عبر GetAdaptersAddresses
pub fn list_all_adapters() -> Result<Vec<NetAdapter>> {
    let flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;
    let mut buf_len = 16 * 1024u32;
    let mut buf: Vec<u8> = vec![0; buf_len as usize];

    let ret = unsafe {
        let r = GetAdaptersAddresses(
            AF_UNSPEC.0 as u32,
            flags,
            None,
            Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
            &mut buf_len,
        );
        if r == ERROR_BUFFER_OVERFLOW.0 {
            buf.resize(buf_len as usize, 0);
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut buf_len,
            )
        } else {
            r
        }
    };

    if ret != ERROR_SUCCESS.0 {
        return Err(NetError::Win32(ret));
    }

    let mut adapters = Vec::new();
    let mut ptr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;

    unsafe {
        while !ptr.is_null() {
            let a = &*ptr;
            let if_index = a.Anonymous1.Anonymous.IfIndex;
            let luid_value = a.Luid.Value;
            let friendly_name = pwstr_to_string(a.FriendlyName);
            let description = pwstr_to_string(a.Description);
            let is_up = a.OperStatus == IfOperStatusUp;

            let mac = if a.PhysicalAddressLength == 6 {
                let mut m = [0u8; 6];
                m.copy_from_slice(&a.PhysicalAddress[..6]);
                if m != [0; 6] && (m[0] & 0x01) == 0 {
                    Some(MacAddr::from_bytes_unchecked(m))
                } else {
                    None
                }
            } else {
                None
            };

            let mut ipv4_addrs = Vec::new();
            let mut u_ptr = a.FirstUnicastAddress;
            while !u_ptr.is_null() {
                let sockaddr = (*u_ptr).Address.lpSockaddr;
                if !sockaddr.is_null() && (*sockaddr).sa_family == AF_INET {
                    let sin = &*(sockaddr as *const SOCKADDR_IN);
                    let ip = Ipv4Addr::from(sin.sin_addr.S_un.S_addr.to_ne_bytes());
                    ipv4_addrs.push(ip);
                }
                u_ptr = (*u_ptr).Next;
            }

            adapters.push(NetAdapter {
                if_index,
                luid_value,
                friendly_name,
                description,
                if_type: a.IfType,
                is_up,
                mac,
                ipv4_addrs,
            });

            ptr = a.Next;
        }
    }

    Ok(adapters)
}

/// جلب عنوان MAC الفيزيائي لكرت الواي فاي الحقيقي (لاستخدامه في أمر caps)
pub fn physical_wifi_mac() -> Option<MacAddr> {
    list_all_adapters()
        .ok()?
        .into_iter()
        .find(|a| a.if_type == IF_TYPE_IEEE80211 && !is_virtual_ap_adapter(a))
        .and_then(|a| a.mac)
}

/// تنفيذ أمر `virtualap interfaces`: المحولات التي تملك مسار إنترنت (بما فيها أنفاق VPN)
pub fn list_upstream_interfaces() -> Result<Vec<UpstreamInterface>> {
    let default_route_ifs = interfaces_with_default_ipv4_route()?;
    let adapters = list_all_adapters()?;

    let mut out: Vec<UpstreamInterface> = adapters
        .into_iter()
        .filter(|a| {
            let has_valid_v4 = a.ipv4_addrs.iter().any(|ip| !ip.is_link_local());
            a.is_up
                && a.if_type != IF_TYPE_SOFTWARE_LOOPBACK
                && !is_virtual_ap_adapter(a)
                && default_route_ifs.contains(&a.if_index)
                && (a.if_type != IF_TYPE_TUNNEL || has_valid_v4)
        })
        .map(|a| {
            let ipv4 = a
                .ipv4_addrs
                .iter()
                .copied()
                .find(|ip| !ip.is_link_local())
                .or_else(|| a.ipv4_addrs.first().copied());
            UpstreamInterface {
                if_index: a.if_index,
                name: a.friendly_name,
                ipv4,
            }
        })
        .collect();

    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    Ok(out)
}

/// يفصل التعارض القاتل على محول نشط عن التعارض المحتمل على محول متوقف.
pub fn inspect_subnet_collision(
    gateway: Ipv4Addr,
    ignore_if_index: Option<u32>,
) -> Result<Vec<String>> {
    let adapters = list_all_adapters()?;
    inspect_subnet_collision_in(&adapters, gateway, ignore_if_index)
}

fn inspect_subnet_collision_in(
    adapters: &[NetAdapter],
    gateway: Ipv4Addr,
    ignore_if_index: Option<u32>,
) -> Result<Vec<String>> {
    let target_prefix = &gateway.octets()[..3];
    let mut warnings = Vec::new();

    for adapter in adapters {
        if is_virtual_ap_adapter(adapter) || Some(adapter.if_index) == ignore_if_index {
            continue;
        }

        for ip in &adapter.ipv4_addrs {
            if &ip.octets()[..3] != target_prefix {
                continue;
            }

            if adapter.is_up {
                return Err(NetError::SubnetCollision {
                    gateway,
                    adapter: adapter.friendly_name.clone(),
                    existing_ip: *ip,
                });
            }

            warnings.push(format!(
                "Gateway {gateway}/24 also exists on inactive adapter '{}' ({existing_ip}); routing may conflict if that adapter reconnects",
                adapter.friendly_name,
                existing_ip = ip
            ));
        }
    }

    Ok(warnings)
}

/// واجهة التوافق للاستدعاءات القديمة؛ تتجاهل التحذيرات غير القاتلة.
pub fn check_subnet_collision(gateway: Ipv4Addr, ignore_if_index: Option<u32>) -> Result<()> {
    inspect_subnet_collision(gateway, ignore_if_index).map(|_| ())
}

/// انتظار ظهور وتفعيل محول Microsoft Wi-Fi Direct Virtual Adapter باستخدام NotifyIpInterfaceChange
pub fn wait_for_virtual_ap_adapter(timeout: Duration) -> Result<NetAdapter> {
    if let Some(found) = find_active_virtual_ap()? {
        return Ok(found);
    }

    let wake = Arc::new((Mutex::new(false), Condvar::new()));
    let wake_ptr = Arc::into_raw(Arc::clone(&wake)) as *const c_void;

    unsafe extern "system" fn on_iface_change(
        caller_context: *const c_void,
        _row: *const MIB_IPINTERFACE_ROW,
        _notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        if !caller_context.is_null() {
            let pair = &*(caller_context as *const (Mutex<bool>, Condvar));
            if let Ok(mut flag) = pair.0.lock() {
                *flag = true;
                pair.1.notify_all();
            }
        }
    }

    let mut notify_handle = HANDLE::default();
    let reg_err = unsafe {
        NotifyIpInterfaceChange(
            AF_INET,
            Some(on_iface_change),
            Some(wake_ptr),
            false,
            &mut notify_handle,
        )
    };

    let deadline = Instant::now() + timeout;
    let result = loop {
        if let Some(found) = find_active_virtual_ap()? {
            break Ok(found);
        }
        let now = Instant::now();
        if now >= deadline {
            break Err(NetError::VirtualAdapterTimeout);
        }
        let wait_slice = (deadline - now).min(Duration::from_millis(250));
        let mut guard = wake.0.lock().unwrap();
        *guard = false;
        let _ = wake.1.wait_timeout(guard, wait_slice).unwrap();
    };

    unsafe {
        if reg_err == NO_ERROR && !notify_handle.is_invalid() {
            let _ = CancelMibChangeNotify2(notify_handle);
        }
        let _ = Arc::from_raw(wake_ptr as *const (Mutex<bool>, Condvar));
    }

    result
}

/// تثبيت عنوان Static Gateway/24 على المحول الافتراضي وتفعيل IPv4 Forwarding
pub fn configure_static_gateway(adapter: &NetAdapter, gateway: Ipv4Addr) -> Result<()> {
    let luid = NET_LUID_LH {
        Value: adapter.luid_value,
    };

    // 1. مسح العناوين القديمة على المحول (خاصة 169.254.x.x التلقائية)
    clear_ipv4_addresses(adapter.if_index, gateway)?;

    // 2. إضافة عنوان البوابة الثابت /24
    unsafe {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        InitializeUnicastIpAddressEntry(&mut row);
        row.InterfaceLuid = luid;
        row.InterfaceIndex = adapter.if_index;
        row.Address.Ipv4.sin_family = AF_INET;
        row.Address.Ipv4.sin_addr = IN_ADDR {
            S_un: IN_ADDR_0 {
                S_addr: u32::from_ne_bytes(gateway.octets()),
            },
        };
        row.OnLinkPrefixLength = 24;
        row.DadState = windows::Win32::Networking::WinSock::IpDadStatePreferred;

        let err = CreateUnicastIpAddressEntry(&row);
        if err != NO_ERROR && err != ERROR_OBJECT_ALREADY_EXISTS {
            return Err(NetError::Win32(err.0));
        }
    }

    // 3. تفعيل IP Forwarding على واجهة نقطة الاتصال
    unsafe {
        let mut if_row = MIB_IPINTERFACE_ROW {
            Family: AF_INET,
            InterfaceLuid: luid,
            ..Default::default()
        };
        let get_err = GetIpInterfaceEntry(&mut if_row);
        if get_err != NO_ERROR {
            return Err(NetError::Win32(get_err.0));
        }
        if_row.ForwardingEnabled = BOOLEAN(1);
        if_row.SitePrefixLength = 0;

        let set_err = SetIpInterfaceEntry(&mut if_row);
        if set_err != NO_ERROR {
            return Err(NetError::Win32(set_err.0));
        }
    }

    Ok(())
}

/// قراءة جدول ARP لمحول نقطة الاتصال داخل نطاق البوابة /24
pub fn read_arp_entries(ap_if_index: u32, gateway: Ipv4Addr) -> Result<Vec<ArpEntry>> {
    let mut table_ptr: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
    let err = unsafe { GetIpNetTable2(AF_INET, &mut table_ptr) };
    if err != NO_ERROR {
        return Err(NetError::Win32(err.0));
    }

    let target_prefix = &gateway.octets()[..3];
    let mut out = Vec::new();

    unsafe {
        let rows = std::slice::from_raw_parts(
            (*table_ptr).Table.as_ptr(),
            (*table_ptr).NumEntries as usize,
        );

        for row in rows {
            if row.InterfaceIndex != ap_if_index {
                continue;
            }
            if !is_valid_arp_state(row.State) || row.PhysicalAddressLength != 6 {
                continue;
            }
            let ip = Ipv4Addr::from(row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
            if &ip.octets()[..3] != target_prefix || ip == gateway || ip.octets()[3] == 255 {
                continue;
            }
            let mut mac_bytes = [0u8; 6];
            mac_bytes.copy_from_slice(&row.PhysicalAddress[..6]);
            if mac_bytes == [0; 6] || (mac_bytes[0] & 0x01) != 0 {
                continue;
            }
            out.push(ArpEntry {
                mac: MacAddr::from_bytes_unchecked(mac_bytes),
                ip,
            });
        }

        FreeMibTable(table_ptr as *const c_void);
    }

    Ok(out)
}

fn find_active_virtual_ap() -> Result<Option<NetAdapter>> {
    Ok(list_all_adapters()?
        .into_iter()
        .find(|a| is_virtual_ap_adapter(a) && a.is_up))
}

fn clear_ipv4_addresses(if_index: u32, keep_ip: Ipv4Addr) -> Result<()> {
    let mut table_ptr: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    let err = unsafe { GetUnicastIpAddressTable(AF_INET, &mut table_ptr) };
    if err != NO_ERROR {
        return Err(NetError::Win32(err.0));
    }

    unsafe {
        let rows = std::slice::from_raw_parts(
            (*table_ptr).Table.as_ptr(),
            (*table_ptr).NumEntries as usize,
        );
        for row in rows {
            if row.InterfaceIndex == if_index {
                let ip = Ipv4Addr::from(row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
                if ip != keep_ip {
                    let _ = DeleteUnicastIpAddressEntry(row);
                }
            }
        }
        FreeMibTable(table_ptr as *const c_void);
    }

    Ok(())
}

fn interfaces_with_default_ipv4_route() -> Result<HashSet<u32>> {
    let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let err = unsafe { GetIpForwardTable2(AF_INET, &mut table_ptr) };
    if err != NO_ERROR {
        return Err(NetError::Win32(err.0));
    }

    let mut set = HashSet::new();
    unsafe {
        let rows = std::slice::from_raw_parts(
            (*table_ptr).Table.as_ptr(),
            (*table_ptr).NumEntries as usize,
        );
        for row in rows {
            // يدعم المسار الافتراضي 0.0.0.0/0 ومسارات الـ VPN النصفية (0.0.0.0/1 و 128.0.0.0/1)
            if row.DestinationPrefix.PrefixLength <= 1 {
                set.insert(row.InterfaceIndex);
            }
        }
        FreeMibTable(table_ptr as *const c_void);
    }

    Ok(set)
}

#[allow(non_upper_case_globals)]
fn is_valid_arp_state(state: NL_NEIGHBOR_STATE) -> bool {
    matches!(
        state,
        NlnsReachable | NlnsStale | NlnsDelay | NlnsProbe | NlnsPermanent
    )
}

unsafe fn pwstr_to_string(ptr: PWSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    PCWSTR(ptr.0).to_string().unwrap_or_default()
}

#[cfg(test)]
mod subnet_tests {
    use super::*;

    fn adapter(name: &str, ip: Ipv4Addr, is_up: bool) -> NetAdapter {
        NetAdapter {
            if_index: 10,
            luid_value: 0,
            friendly_name: name.to_string(),
            description: "Test Ethernet Adapter".to_string(),
            if_type: 6,
            is_up,
            mac: None,
            ipv4_addrs: vec![ip],
        }
    }

    #[test]
    fn inactive_collision_produces_warning_not_error() {
        let adapters = vec![adapter(
            "Docker NAT",
            Ipv4Addr::new(192, 168, 42, 2),
            false,
        )];

        let warnings = inspect_subnet_collision_in(
            &adapters,
            Ipv4Addr::new(192, 168, 42, 1),
            None,
        )
        .unwrap();

        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("Docker NAT"));
    }

    #[test]
    fn active_collision_remains_fatal() {
        let adapters = vec![adapter(
            "Docker NAT",
            Ipv4Addr::new(192, 168, 42, 2),
            true,
        )];

        assert!(matches!(
            inspect_subnet_collision_in(
                &adapters,
                Ipv4Addr::new(192, 168, 42, 1),
                None,
            ),
            Err(NetError::SubnetCollision { .. })
        ));
    }

    #[test]
    fn different_subnet_is_accepted() {
        let adapters = vec![adapter(
            "Ethernet",
            Ipv4Addr::new(192, 168, 1, 10),
            true,
        )];

        assert!(inspect_subnet_collision_in(
            &adapters,
            Ipv4Addr::new(192, 168, 42, 1),
            None,
        )
        .unwrap()
        .is_empty());
    }
}
