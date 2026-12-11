use std::collections::HashMap;
use std::net::Ipv4Addr;

use vap_core::config::UpstreamPolicy;
use vap_nat::engine::query_interface_mtu;
use vap_nat::ActiveUpstream;
use vap_net::{is_virtual_ap_adapter, list_all_adapters, list_upstream_interfaces};
use windows::Win32::Foundation::NO_ERROR;
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_TABLE2,
};
use windows::Win32::Networking::WinSock::AF_INET;

/// اختيار محول الـ Upstream/VPN الأنسب حالياً حسب سياسة `-o`
/// - `Auto`: يختار المحول ذو الأولوية الأعلى (أقل Metric) بين المحولات ذات مسار إنترنت نشط
/// - `Pinned(list)`: يعمل كـ Kill-Switch صارم ويختار أول محول نشط من القائمة بالترتيب فقط، وإلا None
pub fn resolve_upstream(policy: &UpstreamPolicy, ap_if_index: u32) -> Option<ActiveUpstream> {
    match policy {
        UpstreamPolicy::Auto => resolve_auto(ap_if_index),
        UpstreamPolicy::Pinned(names) => resolve_pinned(names, ap_if_index),
    }
}

fn resolve_auto(ap_if_index: u32) -> Option<ActiveUpstream> {
    let candidates = list_upstream_interfaces().ok()?;
    let metrics = default_route_metrics();

    let mut scored: Vec<(u32, ActiveUpstream)> = candidates
        .into_iter()
        .filter(|u| u.if_index != ap_if_index)
        .filter_map(|u| {
            let ipv4 = u.ipv4.filter(|ip| !ip.is_link_local() && !ip.is_unspecified())?;
            let metric = metrics.get(&u.if_index).copied().unwrap_or(u32::MAX);
            let mtu = query_interface_mtu(u.if_index);
            Some((
                metric,
                ActiveUpstream {
                    if_index: u.if_index,
                    name: u.name,
                    ipv4,
                    mtu,
                },
            ))
        })
        .collect();

    // المسار الأقل Metric هو الذي يفضّله ويندوز فعلياً (بما في ذلك محولات VPN النشطة)
    scored.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.name.cmp(&b.1.name)));
    scored.into_iter().next().map(|(_, up)| up)
}

fn resolve_pinned(names: &[String], ap_if_index: u32) -> Option<ActiveUpstream> {
    let adapters = list_all_adapters().ok()?;

    // البحث حسب ترتيب الأولوية الذي حدده المستخدم في -o name1,name2
    for target in names {
        let target_lc = target.to_ascii_lowercase();
        let found = adapters.iter().find(|a| {
            a.is_up
                && a.if_index != ap_if_index
                && !is_virtual_ap_adapter(a)
                && a.friendly_name.to_ascii_lowercase() == target_lc
        });

        if let Some(a) = found {
            let ipv4 = a
                .ipv4_addrs
                .iter()
                .copied()
                .find(|ip| !ip.is_link_local() && !ip.is_unspecified());
            if let Some(ip) = ipv4 {
                return Some(ActiveUpstream {
                    if_index: a.if_index,
                    name: a.friendly_name.clone(),
                    ipv4: ip,
                    mtu: query_interface_mtu(a.if_index),
                });
            }
        }
    }

    // Kill-Switch: لا يوجد أي محول من القائمة متصلاً الآن -> إيقاف التمرير دون تسريب
    None
}

fn default_route_metrics() -> HashMap<u32, u32> {
    let mut map = HashMap::new();
    let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let err = unsafe { GetIpForwardTable2(AF_INET, &mut table_ptr) };
    if err != NO_ERROR {
        return map;
    }

    unsafe {
        let rows = std::slice::from_raw_parts(
            (*table_ptr).Table.as_ptr(),
            (*table_ptr).NumEntries as usize,
        );
        for row in rows {
            if row.DestinationPrefix.PrefixLength <= 1 {
                let effective = row.Metric;
                map.entry(row.InterfaceIndex)
                    .and_modify(|m: &mut u32| {
                        if effective < *m {
                            *m = effective;
                        }
                    })
                    .or_insert(effective);
            }
        }
        FreeMibTable(table_ptr as *const _);
    }

    map
}

pub fn format_ipv4_list(ips: &[Ipv4Addr]) -> String {
    ips.iter()
        .map(Ipv4Addr::to_string)
        .collect::<Vec<_>>()
        .join(",")
}
