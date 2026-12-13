use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use chrono::Local;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::time::interval;

use vap_core::config::{ValidatedConfig, VapOpts};
use vap_core::paths::VapPaths;
use vap_core::state::RunState;
use vap_dhcp_dns::dhcp::{DhcpConfig, DhcpServerHandle};
use vap_dhcp_dns::dns::{
    DnsConfig, DnsServerHandle, DnsUpstreamBind, SharedDnsUpstream, SharedDomainBlocklist,
};
use vap_dhcp_dns::leases::{LeaseTable, MacPolicy, SharedLeaseTable, SharedMacPolicy};
use vap_firewall::FirewallGuard;
use vap_nat::{NatConfig, NatEngine};
use vap_net::{
    configure_static_gateway, inspect_subnet_collision, read_arp_entries,
    wait_for_virtual_ap_adapter,
};
use vap_radio::RadioAp;

use crate::ipc::{
    self, ClientRow, IpcRequest, IpcResponse, StatusSnapshot,
};
use crate::upstream::{format_ipv4_list, resolve_upstream};

#[derive(Debug, Serialize, Deserialize)]
pub struct StartResultFile {
    pub ok: bool,
    pub lines: Vec<String>,
    pub error: Option<String>,
}

pub fn start_req_path(paths: &VapPaths) -> PathBuf {
    paths.run_dir.join("start.req.json")
}

pub fn start_result_path(paths: &VapPaths) -> PathBuf {
    paths.run_dir.join("start.result.json")
}

struct BootLogger {
    log_path: PathBuf,
    foreground: bool,
    lines: Vec<String>,
}

impl BootLogger {
    fn new(paths: &VapPaths, foreground: bool) -> Self {
    rotate_log_files(&paths.ap_log, 3);

    Self {
        log_path: paths.ap_log.clone(),
        foreground,
        lines: Vec::new(),
    }
}

    fn log(&mut self, line: impl Into<String>) {
        let s = line.into();
        if self.foreground {
            println!("{s}");
        }
        self.lines.push(s.clone());
        self.append_file(&s);
    }

    fn warn(&mut self, msg: &str) {
        self.log(format!("[WARN] {msg}"));
    }

    fn error(&mut self, msg: &str) {
        self.log(format!("[ERROR] {msg}"));
    }

    fn append_file(&self, line: &str) {
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)
        {
            let ts = Local::now().format("%Y-%m-%d %H:%M:%S");
            let _ = writeln!(f, "[{ts}] {line}");
        }
    }
}

/// تدوير ملف السجل بأفضل جهد (best-effort): يحتفظ بـ `keep` نسخ سابقة.
/// لا يمنع فشل التدوير (مثلًا بسبب ملف مقفل على Windows) تشغيل النقطة.
fn rotate_log_files(path: &std::path::Path, keep: usize) {
    if keep == 0
        || !path.exists()
            && (1..=keep).all(|index| !rotated_log_path(path, index).exists())
    {
        return;
    }

    // يُحذف الأقدم أولاً لأن rename على Windows لا يستبدل ملفًا موجودًا باعتمادية.
    let oldest = rotated_log_path(path, keep);
    let _ = fs::remove_file(oldest);

    for index in (1..keep).rev() {
        let source = rotated_log_path(path, index);
        if source.exists() {
            let destination = rotated_log_path(path, index + 1);
            let _ = fs::remove_file(&destination);
            let _ = fs::rename(source, destination);
        }
    }

    if path.exists() {
        let first_backup = rotated_log_path(path, 1);
        let _ = fs::remove_file(&first_backup);
        let _ = fs::rename(path, first_backup);
    }
}

fn rotated_log_path(path: &std::path::Path, index: usize) -> PathBuf {
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "ap.log".to_string());

    path.with_file_name(format!("{file_name}.{index}"))
}


/// تشغيل العملية الخلفية الكاملة (تُستدعى إما في `--foreground` أو عبر `__daemon`)
pub async fn run_daemon(
    paths: VapPaths,
    opts: VapOpts,
    foreground: bool,
) -> Result<(), String> {
    paths.ensure_dirs().map_err(|e| e.to_string())?;
    let mut logger = BootLogger::new(&paths, foreground);

    let cfg = match opts.validate() {
        Ok(c) => c,
        Err(e) => {
            let msg = e.to_string();
            logger.error(&msg);
            write_start_result(&paths, foreground, false, logger.lines, Some(msg.clone()));
            return Err(msg);
        }
    };

    for w in &cfg.warnings {
        logger.warn(w);
    }
    if cfg.ipv6 {
        logger.warn("IPv6 client routing is not yet enabled on Windows; continuing in IPv4-only mode");
    }

    // 1. حجز قفل الأنبوب الأحادي أولاً لمنع تشغيل نسختين متزامنتين
    let first_pipe = match ipc::create_first_pipe() {
        Ok(p) => p,
        Err(e) => {
            let msg = format!("Another VirtualAP instance appears to be running ({e})");
            logger.error(&msg);
            write_start_result(&paths, foreground, false, logger.lines, Some(msg.clone()));
            return Err(msg);
        }
    };

// 2. فحص تعارض الشبكات الفرعية (/24)
logger.log(format!("Checking subnet collision for gateway {}/24...", cfg.gateway));
match inspect_subnet_collision(cfg.gateway, None) {
    Ok(warnings) => {
        for warning in warnings {
            logger.warn(&warning);
        }
    }
    Err(error) => {
        let msg = error.to_string();
        logger.error(&msg);
        write_start_result(&paths, foreground, false, logger.lines, Some(msg.clone()));
        return Err(msg);
    }
}

    // 3. تشغيل بث Wi-Fi Direct SoftAP
    logger.log(format!("Starting Wi-Fi Direct AP '{}'...", cfg.ssid));
    let (mut radio_ap, radio_warns) = match RadioAp::start(&cfg, Duration::from_secs(15)) {
        Ok(res) => res,
        Err(e) => {
            let msg = e.to_string();
            logger.error(&msg);
            write_start_result(&paths, foreground, false, logger.lines, Some(msg.clone()));
            return Err(msg);
        }
    };
    for w in radio_warns {
        logger.warn(&w);
    }

    // 4. انتظار ظهور المحول الافتراضي وتثبيت الـ Static Gateway
    logger.log("Waiting for Microsoft Wi-Fi Direct Virtual Adapter...");
    let ap_adapter = match wait_for_virtual_ap_adapter(Duration::from_secs(12)) {
        Ok(a) => a,
        Err(e) => {
            radio_ap.stop();
            let msg = e.to_string();
            logger.error(&msg);
            write_start_result(&paths, foreground, false, logger.lines, Some(msg.clone()));
            return Err(msg);
        }
    };

    logger.log(format!(
        "Configuring static gateway {}/24 on '{}' (if_index={})...",
        cfg.gateway, ap_adapter.friendly_name, ap_adapter.if_index
    ));
    if let Err(e) = configure_static_gateway(&ap_adapter, cfg.gateway) {
        radio_ap.stop();
        let msg = e.to_string();
        logger.error(&msg);
        write_start_result(&paths, foreground, false, logger.lines, Some(msg.clone()));
        return Err(msg);
    }

    // 5. تثبيت قواعد جدار حماية ويندوز المؤقتة (RAII)
    let mut fw_guard = match FirewallGuard::install(cfg.gateway) {
        Ok(g) => g,
        Err(e) => {
            radio_ap.stop();
            let msg = e.to_string();
            logger.error(&msg);
            write_start_result(&paths, foreground, false, logger.lines, Some(msg.clone()));
            return Err(msg);
        }
    };

    // 6. تهيئة جداول الإيجار والـ MAC Policy
    let initial_policy = MacPolicy::load_from_store(&paths).unwrap_or_default();
    let shared_policy: SharedMacPolicy = Arc::new(RwLock::new(initial_policy));
    let shared_leases: SharedLeaseTable = Arc::new(RwLock::new(LeaseTable::new(cfg.gateway)));
    let shared_dns_upstream: SharedDnsUpstream =
        Arc::new(RwLock::new(DnsUpstreamBind::Disconnected));
    let blocked_domains: SharedDomainBlocklist = Arc::new(RwLock::new(HashSet::new()));

    // 7. تشغيل خادم DHCPv4 (يوزع البوابة المخصصة ويجعل البوابة نفسها خادم DNS لمنع التسريب)
    logger.log(format!("Starting DHCPv4 server on {} (if_index={})...", cfg.gateway, ap_adapter.if_index));
    let mut dhcp_server = match DhcpServerHandle::start(
        DhcpConfig {
            ap_if_index: ap_adapter.if_index,
            gateway: cfg.gateway,
            advertised_dns: vec![cfg.gateway],
        },
        Arc::clone(&shared_leases),
        Arc::clone(&shared_policy),
    ) {
        Ok(h) => h,
        Err(e) => {
            fw_guard.remove();
            radio_ap.stop();
            let msg = e.to_string();
            logger.error(&msg);
            write_start_result(&paths, foreground, false, logger.lines, Some(msg.clone()));
            return Err(msg);
        }
    };

    // 8. تشغيل مُمرّر DNS على gateway:53
    logger.log(format!(
        "Starting DNS forwarder on {}:53 -> {}...",
        cfg.gateway,
        format_ipv4_list(&cfg.dns_servers)
    ));
    let mut dns_server = match DnsServerHandle::start(
        DnsConfig {
            gateway: cfg.gateway,
            upstream_servers: cfg.dns_servers.clone(),
        },
        Arc::clone(&shared_dns_upstream),
        Arc::clone(&shared_leases),
        Arc::clone(&shared_policy),
        Arc::clone(&blocked_domains),
    )
    .await
    {
        Ok(h) => h,
        Err(e) => {
            dhcp_server.stop();
            fw_guard.remove();
            radio_ap.stop();
            let msg = e.to_string();
            logger.error(&msg);
            write_start_result(&paths, foreground, false, logger.lines, Some(msg.clone()));
            return Err(msg);
        }
    };

    // 9. اختيار الـ Upstream الأولي وتشغيل محرك WinDivert NAT
    let initial_up = resolve_upstream(&cfg.upstream, ap_adapter.if_index);
    match &initial_up {
        Some(up) => logger.log(format!(
            "Selected upstream '{}' ({}, if_index={}, mtu={})",
            up.name, up.ipv4, up.if_index, up.mtu
        )),
        None => logger.warn(
            "No matching upstream interface is currently active; AP will stay up and wait (Kill-Switch active)",
        ),
    }

    let nat_engine = match NatEngine::start(
        NatConfig::new(ap_adapter.if_index, cfg.gateway, cfg.ttl_fix),
        initial_up.clone(),
        Arc::clone(&shared_leases),
        Arc::clone(&shared_policy),
        Arc::clone(&shared_dns_upstream),
    ) {
        Ok(engine) => Arc::new(std::sync::Mutex::new(engine)),
        Err(e) => {
            dns_server.stop().await;
            dhcp_server.stop();
            fw_guard.remove();
            radio_ap.stop();
            let msg = e.to_string();
            logger.error(&msg);
            write_start_result(&paths, foreground, false, logger.lines, Some(msg.clone()));
            return Err(msg);
        }
    };

    // 10. حفظ run.state وإبلاغ عملية `start` الأم بالنجاح
    let started_at = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    save_runtime_state(&paths, &cfg, &started_at, initial_up.as_ref());

    logger.log(format!(
        "VirtualAP is up: SSID='{}', Gateway={}/24, TTL_Fix={}",
        cfg.ssid,
        cfg.gateway,
        if cfg.ttl_fix { "on(64)" } else { "off" }
    ));
    write_start_result(&paths, foreground, true, logger.lines.clone(), None);

    // 11. تشغيل حلقة المراقبة (Upstream Monitor + Named Pipe IPC + Ctrl-C)
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    // مهمة مراقبة الـ Upstream الحية كل 2 ثانية
    let monitor_task = {
        let mut rx = shutdown_tx.subscribe();
        let policy_up = cfg.upstream.clone();
        let cfg_clone = cfg.clone();
        let paths_clone = paths.clone();
        let started_clone = started_at.clone();
        let nat_clone = Arc::clone(&nat_engine);
        let ap_idx = ap_adapter.if_index;
        let log_path = paths.ap_log.clone();

        tokio::spawn(async move {
            let mut ticker = interval(Duration::from_secs(2));
            ticker.tick().await; // تخطي النبضة الفورية
            loop {
                tokio::select! {
                    _ = rx.changed() => break,
                    _ = ticker.tick() => {
                        let next_up = resolve_upstream(&policy_up, ap_idx);
                        let changed = if let Ok(eng) = nat_clone.lock() {
                            if eng.current_upstream() != next_up {
                                eng.set_upstream(next_up.clone());
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        };

                        if changed {
                            save_runtime_state(&paths_clone, &cfg_clone, &started_clone, next_up.as_ref());
                            let note = match &next_up {
                                Some(u) => format!("Upstream switched -> '{}' ({}, mtu={})", u.name, u.ipv4, u.mtu),
                                None => "[WARN] Upstream lost; clients isolated until upstream returns".to_string(),
                            };
                            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&log_path) {
                                let ts = Local::now().format("%Y-%m-%d %H:%M:%S");
                                let _ = writeln!(f, "[{ts}] {note}");
                            }
                        }
                    }
                }
            }
        })
    };

    // دعم Ctrl+C في وضع --foreground
    let ctrlc_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = ctrlc_tx.send(true);
        }
    });

    // حلقة خادم Named Pipe IPC
    let mut server = first_pipe;
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            conn = server.connect() => {
                if conn.is_err() {
                    continue;
                }
                let mut stream = server;
                server = match ipc::create_next_pipe() {
                    Ok(s) => s,
                    Err(_) => break,
                };

                let Some(req) = ipc::read_request(&mut stream).await else {
                    continue;
                };

                let resp = handle_ipc_request(
                    req,
                    &paths,
                    &cfg,
                    &started_at,
                    ap_adapter.if_index,
                    &shared_leases,
                    &shared_policy,
                    &nat_engine,
                    &shutdown_tx,
                );
                ipc::write_response(&mut stream, &resp).await;
            }
        }
    }

    // 12. الإيقاف النظيف والتراجع الكامل عن كل تعديلات النظام (Rollback)
    let _ = shutdown_tx.send(true);
    let _ = monitor_task.await;

    if let Ok(mut eng) = nat_engine.lock() {
        eng.stop();
    }
    dns_server.stop().await;
    dhcp_server.stop();
    fw_guard.remove();
    radio_ap.stop();
    let _ = RunState::remove(&paths.run_state);

    if foreground {
        println!("VirtualAP stopped cleanly.");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_ipc_request(
    req: IpcRequest,
    paths: &VapPaths,
    cfg: &ValidatedConfig,
    started_at: &str,
    ap_if_index: u32,
    leases: &SharedLeaseTable,
    policy: &SharedMacPolicy,
    nat_engine: &Arc<std::sync::Mutex<NatEngine>>,
    shutdown_tx: &watch::Sender<bool>,
) -> IpcResponse {
    match req {
        IpcRequest::Ping => IpcResponse::Ok,

        IpcRequest::Stop => {
            let _ = shutdown_tx.send(true);
            IpcResponse::Ok
        }

        IpcRequest::Clients => {
            let rows = collect_clients(ap_if_index, cfg.gateway, leases, policy);
            IpcResponse::Clients(rows)
        }

        IpcRequest::Status => {
            let clients_count = collect_clients(ap_if_index, cfg.gateway, leases, policy).len();
            let active_up = nat_engine
                .lock()
                .ok()
                .and_then(|e| e.current_upstream());

            IpcResponse::Status(StatusSnapshot {
                clients: clients_count,
                width: cfg.width.clone(),
                security: "wpa2".to_string(),
                ssid: cfg.ssid.clone(),
                band: cfg.band.as_str().to_string(),
                channel: cfg
                    .channel
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "auto".to_string()),
                gateway: cfg.gateway.to_string(),
                started: started_at.to_string(),
                upstream: cfg.upstream_raw.clone(),
                upstream_iface: active_up.as_ref().map(|u| u.name.clone()).unwrap_or_default(),
                upstream_table: active_up.as_ref().map(|u| u.if_index).unwrap_or(0),
                dns_servers: format_ipv4_list(&cfg.dns_servers),
            })
        }

        IpcRequest::ReloadPolicy => {
            let new_policy = match MacPolicy::load_from_store(paths) {
                Ok(p) => p,
                Err(e) => return IpcResponse::Error(e.to_string()),
            };

            // تحديث السياسة الحية في الذاكرة
            if let Ok(mut guard) = policy.write() {
                *guard = new_policy.clone();
            }

            // طرد فوري لأي جهاز أصبح محظوراً من جلسات WinDivert وجدول DHCP
            let arp = read_arp_entries(ap_if_index, cfg.gateway).unwrap_or_default();
            let mut to_evict_ips = Vec::new();
            let mut to_evict_macs = Vec::new();

            for a in &arp {
                if !new_policy.is_permitted(a.mac) {
                    to_evict_ips.push(a.ip);
                    to_evict_macs.push(a.mac);
                }
            }
            if let Ok(mut table) = leases.write() {
                for mac in to_evict_macs {
                    table.release(mac);
                }
            }
            if let Ok(eng) = nat_engine.lock() {
                for ip in to_evict_ips {
                    eng.evict_client_ip(ip);
                }
            }

            IpcResponse::Ok
        }
    }
}

fn collect_clients(
    ap_if_index: u32,
    gateway: std::net::Ipv4Addr,
    leases: &SharedLeaseTable,
    policy: &SharedMacPolicy,
) -> Vec<ClientRow> {
    let arp = read_arp_entries(ap_if_index, gateway).unwrap_or_default();
    let pol = policy.read().map(|p| p.clone()).unwrap_or_default();
    let list = leases
        .read()
        .map(|t| t.export_clients(&arp, &pol))
        .unwrap_or_default();

    list.into_iter()
        .map(|c| ClientRow {
            mac: c.mac.to_string(),
            ip: c.ip.map(|i| i.to_string()).unwrap_or_else(|| "-".into()),
            hostname: c.hostname.unwrap_or_else(|| "-".into()),
        })
        .collect()
}

fn save_runtime_state(
    paths: &VapPaths,
    cfg: &ValidatedConfig,
    started_at: &str,
    up: Option<&vap_nat::ActiveUpstream>,
) {
    let mut st = RunState::new();
    st.set("mode", "routed");
    st.set("ssid", &cfg.ssid);
    st.set("band", cfg.band.as_str());
    st.set(
        "channel",
        cfg.channel
            .map(|c| c.to_string())
            .unwrap_or_else(|| "auto".to_string()),
    );
    st.set("width", &cfg.width);
    st.set("security", "wpa2");
    st.set("gateway", cfg.gateway.to_string());
    st.set("upstream", &cfg.upstream_raw);
    st.set(
        "upstream_iface",
        up.map(|u| u.name.clone()).unwrap_or_default(),
    );
    st.set(
        "upstream_table",
        up.map(|u| u.if_index.to_string())
            .unwrap_or_else(|| "0".into()),
    );
    st.set("dns_servers", format_ipv4_list(&cfg.dns_servers));
    st.set("started", started_at);
    let _ = st.save(&paths.run_state);
}

fn write_start_result(
    paths: &VapPaths,
    foreground: bool,
    ok: bool,
    lines: Vec<String>,
    error: Option<String>,
) {
    if foreground {
        return;
    }
    let payload = StartResultFile { ok, lines, error };
    if let Ok(json) = serde_json::to_string(&payload) {
        let p = start_result_path(paths);
        let tmp = p.with_extension("tmp");
        if fs::write(&tmp, json).is_ok() {
            let _ = fs::rename(&tmp, &p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_paths() -> VapPaths {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        VapPaths::from_base(std::env::temp_dir().join(format!(
            "virtualap-log-test-{}-{nonce}",
            std::process::id()
        )))
    }

    #[test]
    fn logger_preserves_three_previous_boots() {
        let paths = test_paths();
        paths.ensure_dirs().unwrap();

        for boot in 0..5 {
            let mut logger = BootLogger::new(&paths, false);
            logger.log(format!("boot-{boot}"));
        }

        assert!(fs::read_to_string(&paths.ap_log)
            .unwrap()
            .contains("boot-4"));
        assert!(fs::read_to_string(rotated_log_path(&paths.ap_log, 1))
            .unwrap()
            .contains("boot-3"));
        assert!(fs::read_to_string(rotated_log_path(&paths.ap_log, 2))
            .unwrap()
            .contains("boot-2"));
        assert!(fs::read_to_string(rotated_log_path(&paths.ap_log, 3))
            .unwrap()
            .contains("boot-1"));
        assert!(!rotated_log_path(&paths.ap_log, 4).exists());

        let _ = fs::remove_dir_all(paths.base_dir);
    }
}
