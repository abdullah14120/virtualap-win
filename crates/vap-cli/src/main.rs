mod args;
mod daemon;
mod ipc;
mod upstream;

use std::fs;
use std::mem::size_of;
use std::os::windows::process::CommandExt;
use std::process::{Command as ProcessCommand, ExitCode};
use std::time::{Duration, Instant};

use tokio::time::sleep;
use vap_core::config::VapOpts;
use vap_core::maclist::{MacAddr, MacListStore};
use vap_core::paths::VapPaths;
use vap_core::state::RunState;
use vap_core::{log_error, log_warn};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::args::{apply_overrides, parse_args, print_usage, Command};
use crate::daemon::{run_daemon, start_req_path, start_result_path, StartResultFile};
use crate::ipc::{send_request, IpcRequest, IpcResponse};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const DETACHED_PROCESS: u32 = 0x0000_0008;

#[tokio::main]
async fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = match parse_args(&raw_args) {
        Ok(c) => c,
        Err(msg) => {
            log_error(&msg);
            return ExitCode::from(1);
        }
    };

    if matches!(cmd, Command::Help) {
        print_usage();
        return ExitCode::SUCCESS;
    }

    // جميع الأوامر عدا help تتطلب صلاحيات Administrator
    if !is_elevated_admin() {
        log_error("Administrator privileges are required. Run this terminal as Administrator.");
        return ExitCode::from(1);
    }

    let paths = VapPaths::default_system();
    if let Err(e) = paths.ensure_dirs() {
        println!("{e}");
        return ExitCode::from(1);
    }

    let code = match cmd {
        Command::Help => 0,
        Command::InternalDaemon => cmd_internal_daemon(paths).await,
        Command::Start {
            overrides,
            foreground,
            save_conf,
        } => cmd_start(paths, overrides, foreground, save_conf).await,
        Command::Stop => cmd_stop(&paths).await,
        Command::Status => cmd_status(&paths).await,
        Command::Clients => cmd_clients().await,
        Command::Interfaces => cmd_interfaces(),
        Command::Caps => cmd_caps(),
        Command::Block { mac, name } => cmd_block(&paths, &mac, name.as_deref()).await,
        Command::Unblock { mac } => cmd_unblock(&paths, &mac).await,
        Command::Blocked => cmd_list_macs(&paths, true),
        Command::Allow { mac, name } => cmd_allow(&paths, &mac, name.as_deref()).await,
        Command::Disallow { mac } => cmd_disallow(&paths, &mac).await,
        Command::Allowed => cmd_list_macs(&paths, false),
        Command::AllowOnly { mode } => cmd_allow_only(&paths, mode).await,
    };

    ExitCode::from(code)
}

async fn cmd_internal_daemon(paths: VapPaths) -> u8 {
    let req_file = start_req_path(&paths);
    let Ok(raw) = fs::read_to_string(&req_file) else {
        return 1;
    };
    let _ = fs::remove_file(&req_file);
    let Ok(opts) = serde_json::from_str::<VapOpts>(&raw) else {
        return 1;
    };
    match run_daemon(paths, opts, false).await {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

async fn cmd_start(
    paths: VapPaths,
    overrides: Vec<(String, String)>,
    foreground: bool,
    save_conf: bool,
) -> u8 {
    // 1. تحميل ap.conf ثم تطبيق الأعلام المؤقتة فوقه
    let mut opts = VapOpts::default();
    if let Err(e) = opts.load_conf(&paths.ap_conf) {
        println!("{e}");
        return 1;
    }
    apply_overrides(&mut opts, &overrides);

    // فحص مبكر قبل إيقاف أي نقطة حالية
    if let Err(e) = opts.validate() {
        println!("{e}");
        return 1;
    }

    if save_conf {
        if let Err(e) = opts.save_conf(&paths.ap_conf) {
            println!("{e}");
            return 1;
        }
    }

    // 2. إيقاف أي نقطة اتصال تعمل حالياً (إعادة تشغيل نظيفة)
    if let Err(msg) = stop_existing_daemon(&paths).await {
        log_error(&msg);
        return 1;
    }

    // 3. التشغيل الأمامي المباشر
    if foreground {
        return match run_daemon(paths, opts, true).await {
            Ok(()) => 0,
            Err(_) => 1,
        };
    }

    // 4. التشغيل الخلفي المنفصل وانتظار تقرير الجاهزية حتى 30 ثانية
    let req_file = start_req_path(&paths);
    let res_file = start_result_path(&paths);
    let _ = fs::remove_file(&res_file);

    let json = match serde_json::to_string(&opts) {
        Ok(j) => j,
        Err(e) => {
            log_error(&format!("Failed to serialize start options: {e}"));
            return 1;
        }
    };
    if let Err(e) = fs::write(&req_file, json) {
        log_error(&format!("Failed to write startup handoff file: {e}"));
        return 1;
    }

    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            log_error(&format!("Cannot locate virtualap.exe: {e}"));
            return 1;
        }
    };

    let spawn_res = ProcessCommand::new(exe)
        .arg("__daemon")
        .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
        .spawn();

    if let Err(e) = spawn_res {
        let _ = fs::remove_file(&req_file);
        log_error(&format!("Failed to spawn background monitor: {e}"));
        return 1;
    }

    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if res_file.exists() {
            if let Ok(raw) = fs::read_to_string(&res_file) {
                let _ = fs::remove_file(&res_file);
                if let Ok(report) = serde_json::from_str::<StartResultFile>(&raw) {
                    for line in report.lines {
                        println!("{line}");
                    }
                    return if report.ok { 0 } else { 1 };
                }
            }
        }
        sleep(Duration::from_millis(120)).await;
    }

    log_error("Timed out after 30s waiting for VirtualAP daemon to start. Check logs\\ap.log");
    1
}

async fn cmd_stop(paths: &VapPaths) -> u8 {
    match stop_existing_daemon(paths).await {
        Ok(()) => 0,
        Err(msg) => {
            log_error(&msg);
            1
        }
    }
}

async fn stop_existing_daemon(paths: &VapPaths) -> Result<(), String> {
    match send_request(&IpcRequest::Stop).await? {
        Some(IpcResponse::Ok) => {
            // انتظار اختفاء الأنبوب لتأكيد انتهاء التراجع الكامل (Rollback)
            let deadline = Instant::now() + Duration::from_secs(15);
            while Instant::now() < deadline {
                if matches!(send_request(&IpcRequest::Ping).await, Ok(None)) {
                    break;
                }
                sleep(Duration::from_millis(150)).await;
            }
        }
        Some(IpcResponse::Error(e)) => return Err(e),
        _ => {}
    }

    // تنظيف احتياطي في حال توقف سابق غير نظيف
    let _ = vap_firewall::cleanup_all_rules();
    let _ = RunState::remove(&paths.run_state);
    Ok(())
}

async fn cmd_status(paths: &VapPaths) -> u8 {
    match send_request(&IpcRequest::Status).await {
        Ok(Some(IpcResponse::Status(status))) => {
            println!("running=1");
            println!("mode=routed");
            println!("dnsmasq=running");
            println!("clients={}", status.clients);
            println!("width={}", status.width);
            println!("security={}", status.security);
            println!("ssid={}", status.ssid);
            println!("band={}", status.band);
            println!("channel={}", status.channel);
            println!("gateway={}", status.gateway);
            println!("started={}", status.started);
            println!("upstream={}", status.upstream);
            println!("upstream_iface={}", status.upstream_iface);
            println!("upstream_table={}", status.upstream_table);
            println!("dns_servers={}", status.dns_servers);
            0
        }
        Ok(Some(IpcResponse::Error(message))) => {
            log_error(&format!("Could not retrieve VirtualAP status: {message}"));
            1
        }
        Ok(Some(_)) => {
            log_error("VirtualAP daemon returned an unexpected response to 'status'");
            1
        }
        Ok(None) => {
            // التوقف الصحيح حالة معلوماتية ناجحة، وليس فشل IPC.
            let mut opts = VapOpts::default();
            let _ = opts.load_conf(&paths.ap_conf);
            println!("running=0");
            println!("mode=routed");
            println!("dnsmasq=dead");
            println!("clients=0");
            println!("gateway={}", opts.ip_gw);
            0
        }
        Err(message) => {
            log_error(&format!("Could not query VirtualAP daemon: {message}"));
            1
        }
    }
}


async fn cmd_clients() -> u8 {
    match send_request(&IpcRequest::Clients).await {
        Ok(Some(IpcResponse::Clients(rows))) => {
            for row in rows {
                println!("{} {} {}", row.mac, row.ip, row.hostname);
            }
            0
        }
        Ok(Some(IpcResponse::Error(message))) => {
            log_error(&format!("Could not retrieve clients: {message}"));
            1
        }
        Ok(Some(_)) => {
            log_error("VirtualAP daemon returned an unexpected response to 'clients'");
            1
        }
        Ok(None) => {
            log_error("VirtualAP daemon is not running; cannot retrieve clients");
            1
        }
        Err(message) => {
            log_error(&format!("Could not retrieve clients: {message}"));
            1
        }
    }
}

fn cmd_interfaces() -> u8 {
    match vap_net::list_upstream_interfaces() {
        Ok(list) => {
            for iface in list {
                let ip = iface
                    .ipv4
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "no-ip".to_string());
                println!("{}:{}", iface.name, ip);
            }
            0
        }
        Err(e) => {
            println!("{e}");
            1
        }
    }
}

fn cmd_caps() -> u8 {
    let mac = vap_net::physical_wifi_mac();
    let caps = vap_radio::probe_caps(mac);
    println!("ht40={}", if caps.ht40 { 1 } else { 0 });
    println!("vht={}", if caps.vht { 1 } else { 0 });
    println!("ttl={}", if caps.ttl { 1 } else { 0 });
    println!(
        "mac={}",
        caps.mac.map(|m| m.to_string()).unwrap_or_default()
    );
    0
}

async fn cmd_block(paths: &VapPaths, mac_str: &str, name: Option<&str>) -> u8 {
    let mac = match MacAddr::parse(mac_str) {
        Ok(m) => m,
        Err(e) => {
            println!("{e}");
            return 1;
        }
    };
    let store = MacListStore::new(paths);
    if let Err(e) = store.block(mac, name) {
        println!("{e}");
        return 1;
    }
    notify_policy_reload().await
}

async fn cmd_unblock(paths: &VapPaths, mac_str: &str) -> u8 {
    let mac = match MacAddr::parse(mac_str) {
        Ok(m) => m,
        Err(e) => {
            println!("{e}");
            return 1;
        }
    };
    let store = MacListStore::new(paths);
    if let Err(e) = store.unblock(mac) {
        println!("{e}");
        return 1;
    }
    notify_policy_reload().await
}

async fn cmd_allow(paths: &VapPaths, mac_str: &str, name: Option<&str>) -> u8 {
    let mac = match MacAddr::parse(mac_str) {
        Ok(m) => m,
        Err(e) => {
            println!("{e}");
            return 1;
        }
    };
    let store = MacListStore::new(paths);
    if let Err(e) = store.allow(mac, name) {
        println!("{e}");
        return 1;
    }
    notify_policy_reload().await
}

async fn cmd_disallow(paths: &VapPaths, mac_str: &str) -> u8 {
    let mac = match MacAddr::parse(mac_str) {
        Ok(m) => m,
        Err(e) => {
            println!("{e}");
            return 1;
        }
    };
    let store = MacListStore::new(paths);
    match store.disallow(mac) {
        Ok(auto_disabled) => {
            if auto_disabled {
                log_warn("Allowlist is now empty; allow-only turned off automatically");
            }
        }
        Err(e) => {
            println!("{e}");
            return 1;
        }
    }
    notify_policy_reload().await
}

fn cmd_list_macs(paths: &VapPaths, blocked: bool) -> u8 {
    let store = MacListStore::new(paths);
    let res = if blocked {
        store.list_blocked()
    } else {
        store.list_allowed()
    };
    match res {
        Ok(entries) => {
            for e in entries {
                let label = e.name.as_deref().unwrap_or("-");
                println!("{} {}", e.mac, label);
            }
            0
        }
        Err(e) => {
            println!("{e}");
            1
        }
    }
}

async fn cmd_allow_only(paths: &VapPaths, mode: Option<bool>) -> u8 {
    let store = MacListStore::new(paths);
    match mode {
        None => {
            println!("{}", if store.is_allow_only() { "on" } else { "off" });
            0
        }
        Some(on) => {
            if let Err(e) = store.set_allow_only(on) {
                println!("{e}");
                return 1;
            }
            notify_policy_reload().await
        }
    }
}

async fn notify_policy_reload() -> u8 {
    match send_request(&IpcRequest::ReloadPolicy).await {
        Ok(None) | Ok(Some(IpcResponse::Ok)) => 0,
        Ok(Some(IpcResponse::Error(e))) => {
            log_error(&format!("Running hotspot rejected policy reload: {e}"));
            1
        }
        Ok(Some(_)) => 0,
        Err(e) => {
            log_error(&format!("Failed to notify running hotspot: {e}"));
            1
        }
    }
}

/// التحقق الفعلي من صلاحيات Administrator عبر TOKEN_ELEVATION
fn is_elevated_admin() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}
