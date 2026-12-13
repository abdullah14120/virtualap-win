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

/// Auto يختار أقل Metric؛ Pinned لا يسمح بأي بديل خارج القائمة.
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
        .filter(|candidate| candidate.if_index != ap_if_index)
        .filter_map(|candidate| {
            let ipv4 = candidate.ipv4?;
            let metric = metrics.get(&candidate.if_index).copied().unwrap_or(u32::MAX);
            let active = ActiveUpstream {
                if_index: candidate.if_index,
                name: candidate.name,
                ipv4,
                mtu: query_interface_mtu(candidate.if_index),
            };
            Some((metric, active))
        })
        .collect();

    scored.sort_by(|(metric_a, upstream_a), (metric_b, upstream_b)| {
        metric_a
            .cmp(metric_b)
            .then_with(|| upstream_a.name.to_lowercase().cmp(&upstream_b.name.to_lowercase()))
    });
    scored.into_iter().next().map(|(_, upstream)| upstream)
}

fn resolve_pinned(names: &[String], ap_if_index: u32) -> Option<ActiveUpstream> {
    let candidates = match list_upstream_interfaces() {
        Ok(candidates) => candidates,
        Err(error) => {
            eprintln!("[WARN] Could not enumerate upstream interfaces: {error}");
            return None;
        }
    };

    for requested in names {
        let matches = matching_interfaces(requested, &candidates)
            .into_iter()
            .filter(|candidate| candidate.if_index != ap_if_index)
            .collect::<Vec<_>>();

        if matches.len() > 1 {
            eprintln!(
                "[WARN] Upstream name '{requested}' is ambiguous: {}. Kill-Switch remains active",
                matches
                    .iter()
                    .map(|candidate| candidate.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            print_upstream_suggestions();
            continue;
        }

        let Some(candidate) = matches.into_iter().next() else {
            continue;
        };

        let Some(ipv4) = candidate.ipv4 else {
            eprintln!(
                "[WARN] Upstream '{}' has no usable IPv4 address",
                candidate.name
            );
            continue;
        };

        return Some(ActiveUpstream {
            if_index: candidate.if_index,
            name: candidate.name.clone(),
            ipv4,
            mtu: query_interface_mtu(candidate.if_index),
        });
    }

    eprintln!(
        "[WARN] No active upstream matched '{}'; AP remains isolated (Kill-Switch)",
        names.join(", ")
    );
    print_upstream_suggestions();
    None
}

fn matching_interfaces<'a>(
    requested: &str,
    candidates: &'a [vap_net::UpstreamInterface],
) -> Vec<&'a vap_net::UpstreamInterface> {
    let requested = normalize_name(requested);
    if requested.is_empty() {
        return Vec::new();
    }

    // التطابق الكامل له الأولوية ولا يدخل في منافسة مع الاسم الجزئي.
    let exact = candidates
        .iter()
        .filter(|candidate| normalize_name(&candidate.name) == requested)
        .collect::<Vec<_>>();
    if !exact.is_empty() {
        return exact;
    }

    candidates
        .iter()
        .filter(|candidate| normalize_name(&candidate.name).contains(&requested))
        .collect()
}

fn normalize_name(name: &str) -> String {
    name.trim().to_lowercase()
}

fn print_upstream_suggestions() {
    let Ok(adapters) = list_all_adapters() else {
        return;
    };

    let mut suggestions = adapters
        .into_iter()
        .filter(|adapter| !is_virtual_ap_adapter(adapter))
        .map(|adapter| {
            let state = if adapter.is_up { "up" } else { "down" };
            let address = adapter
                .ipv4_addrs
                .first()
                .map(ToString::to_string)
                .unwrap_or_else(|| "no-ipv4".to_string());
            format!("{} [{state}, {address}]", adapter.friendly_name)
        })
        .collect::<Vec<_>>();

    suggestions.sort_by_key(|name| name.to_lowercase());
    suggestions.dedup();

    if !suggestions.is_empty() {
        eprintln!("[INFO] Available adapters: {}", suggestions.join(", "));
        eprintln!("[INFO] Run 'virtualap interfaces' to list routable upstreams");
    }
}

fn default_route_metrics() -> HashMap<u32, u32> {
    let mut metrics = HashMap::new();
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();

    let status = unsafe { GetIpForwardTable2(AF_INET, &mut table) };
    if status != NO_ERROR || table.is_null() {
        return metrics;
    }

    unsafe {
        let rows = std::slice::from_raw_parts(
            (*table).Table.as_ptr(),
            (*table).NumEntries as usize,
        );

        for row in rows {
            let destination = &row.DestinationPrefix;
            if destination.PrefixLength != 0 || destination.Prefix.si_family != AF_INET {
                continue;
            }

            let if_index = row.InterfaceIndex;
            let metric = row.Metric;
            metrics
                .entry(if_index)
                .and_modify(|current| *current = (*current).min(metric))
                .or_insert(metric);
        }

        FreeMibTable(table.cast());
    }

    metrics
}

#[cfg(test)]
mod tests {
    use super::*;
    use vap_net::UpstreamInterface;

    fn candidate(name: &str, index: u32) -> UpstreamInterface {
        UpstreamInterface {
            if_index: index,
            name: name.to_string(),
            ipv4: Some(Ipv4Addr::new(10, 0, 0, index as u8)),
        }
    }

    #[test]
    fn exact_match_wins_case_insensitively() {
        let candidates = vec![candidate("WireGuard Tunnel", 2)];
        let matches = matching_interfaces("wireguard tunnel", &candidates);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].if_index, 2);
    }

    #[test]
    fn unique_partial_match_is_accepted() {
        let candidates = vec![
            candidate("Ethernet", 1),
            candidate("WireGuard Tunnel", 2),
        ];
        let matches = matching_interfaces("WireGuard", &candidates);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].name, "WireGuard Tunnel");
    }

    #[test]
    fn ambiguous_partial_match_returns_all_for_rejection() {
        let candidates = vec![
            candidate("WireGuard Work", 2),
            candidate("WireGuard Home", 3),
            candidate("Ethernet", 1),
        ];
        assert_eq!(matching_interfaces("WireGuard", &candidates).len(), 2);
    }

    #[test]
    fn whitespace_and_empty_names_are_safe() {
        let candidates = vec![candidate(" Ethernet ", 1)];
        assert_eq!(matching_interfaces(" ethernet ", &candidates).len(), 1);
        assert!(matching_interfaces("   ", &candidates).is_empty());
    }
}
