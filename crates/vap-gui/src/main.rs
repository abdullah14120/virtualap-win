#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::HashMap;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use qrcode::render::svg;
use qrcode::QrCode;
use serde::Serialize;
use vap_core::config::VapOpts;
use vap_core::maclist::MacListStore;
use vap_core::paths::VapPaths;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Serialize)]
struct InterfaceItem {
    name: String,
    ip: String,
}

#[derive(Debug, Serialize)]
struct ClientItem {
    mac: String,
    ip: String,
    hostname: String,
}

#[derive(Debug, Serialize)]
struct MacItem {
    mac: String,
    name: String,
}

#[derive(Debug, Serialize)]
struct MacListsPayload {
    allow_only: bool,
    blocked: Vec<MacItem>,
    allowed: Vec<MacItem>,
}

#[derive(Debug, Serialize)]
struct CommandOutput {
    ok: bool,
    lines: Vec<String>,
}

/// تحديد مسار virtualap.exe الموجود بجوار virtualap-gui.exe
fn locate_cli_exe() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("Cannot locate executable: {e}"))?;
    let dir = exe
        .parent()
        .ok_or_else(|| "Cannot determine executable directory".to_string())?;
    let cli = dir.join("virtualap.exe");
    if cli.exists() {
        Ok(cli)
    } else {
        Err(format!(
            "لم يتم العثور على virtualap.exe بجانب الواجهة في: {}",
            dir.display()
        ))
    }
}

fn run_cli_sync(args: &[&str]) -> Result<CommandOutput, String> {
    let cli = locate_cli_exe()?;
    let output = Command::new(&cli)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("فشل تشغيل المحرك: {e}"))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let mut lines: Vec<String> = stdout
        .lines()
        .chain(stderr.lines())
        .map(|s| s.trim_end().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    if lines.is_empty() && !output.status.success() {
        lines.push(format!(
            "[ERROR] Exited with code {:?}",
            output.status.code()
        ));
    }

    Ok(CommandOutput {
        ok: output.status.success(),
        lines,
    })
}

async fn run_cli(args: Vec<String>) -> Result<CommandOutput, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        run_cli_sync(&refs)
    })
    .await
    .map_err(|e| format!("Task join error: {e}"))?
}

#[tauri::command]
fn get_config() -> Result<VapOpts, String> {
    let paths = VapPaths::default_system();
    let _ = paths.ensure_dirs();
    let mut opts = VapOpts::default();
    opts.load_conf(&paths.ap_conf).map_err(|e| e.to_string())?;
    Ok(opts)
}

#[tauri::command]
fn save_config(opts: VapOpts) -> Result<(), String> {
    opts.validate().map_err(|e| e.to_string())?;
    let paths = VapPaths::default_system();
    paths.ensure_dirs().map_err(|e| e.to_string())?;
    opts.save_conf(&paths.ap_conf).map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
async fn start_ap(opts: VapOpts) -> Result<CommandOutput, String> {
    opts.validate().map_err(|e| e.to_string())?;
    let paths = VapPaths::default_system();
    paths.ensure_dirs().map_err(|e| e.to_string())?;
    opts.save_conf(&paths.ap_conf).map_err(|e| e.to_string())?;
    run_cli(vec!["start".into()]).await
}

#[tauri::command]
async fn stop_ap() -> Result<CommandOutput, String> {
    run_cli(vec!["stop".into()]).await
}

#[tauri::command]
async fn get_status() -> Result<HashMap<String, String>, String> {
    let out = run_cli(vec!["status".into()]).await?;
    let mut map = HashMap::new();
    for line in out.lines {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    Ok(map)
}

#[tauri::command]
async fn list_interfaces() -> Result<Vec<InterfaceItem>, String> {
    let out = run_cli(vec!["interfaces".into()]).await?;
    let mut list = Vec::new();
    for line in out.lines {
        if let Some((name, ip)) = line.rsplit_once(':') {
            list.push(InterfaceItem {
                name: name.trim().to_string(),
                ip: ip.trim().to_string(),
            });
        }
    }
    Ok(list)
}

#[tauri::command]
async fn list_clients() -> Result<Vec<ClientItem>, String> {
    let out = run_cli(vec!["clients".into()]).await?;
    let mut list = Vec::new();
    for line in out.lines {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 {
            list.push(ClientItem {
                mac: parts[0].to_string(),
                ip: parts[1].to_string(),
                hostname: parts[2..].join(" "),
            });
        }
    }
    Ok(list)
}

#[tauri::command]
fn get_mac_lists() -> Result<MacListsPayload, String> {
    let paths = VapPaths::default_system();
    let store = MacListStore::new(&paths);
    let blocked = store
        .list_blocked()
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|e| MacItem {
            mac: e.mac.to_string(),
            name: e.name.unwrap_or_else(|| "-".into()),
        })
        .collect();
    let allowed = store
        .list_allowed()
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|e| MacItem {
            mac: e.mac.to_string(),
            name: e.name.unwrap_or_else(|| "-".into()),
        })
        .collect();

    Ok(MacListsPayload {
        allow_only: store.is_allow_only(),
        blocked,
        allowed,
    })
}

#[tauri::command]
async fn mac_action(
    action: String,
    mac: String,
    name: Option<String>,
) -> Result<CommandOutput, String> {
    let allowed_cmds = ["block", "unblock", "allow", "disallow"];
    if !allowed_cmds.contains(&action.as_str()) {
        return Err("Invalid MAC action".into());
    }
    let mut args = vec![action, mac];
    if let Some(n) = name {
        let trimmed = n.trim();
        if !trimmed.is_empty() && trimmed != "-" {
            args.push(trimmed.to_string());
        }
    }
    run_cli(args).await
}

#[tauri::command]
async fn set_allow_only(on: bool) -> Result<CommandOutput, String> {
    run_cli(vec![
        "allow-only".into(),
        if on { "on".into() } else { "off".into() },
    ])
    .await
}

#[tauri::command]
fn get_logs() -> Result<Vec<String>, String> {
    let paths = VapPaths::default_system();
    if !paths.ap_log.exists() {
        return Ok(Vec::new());
    }
    let content = fs::read_to_string(&paths.ap_log).map_err(|e| e.to_string())?;
    let all: Vec<String> = content.lines().map(ToString::to_string).collect();
    let start = all.len().saturating_sub(350);
    Ok(all[start..].to_vec())
}

#[tauri::command]
fn clear_logs() -> Result<(), String> {
    let paths = VapPaths::default_system();
    if paths.ap_log.exists() {
        fs::write(&paths.ap_log, "").map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
fn generate_wifi_qr(ssid: String, password: String, hidden: bool) -> Result<String, String> {
    if ssid.trim().is_empty() {
        return Err("SSID فارغ".into());
    }
    let esc_s = escape_wifi_qr(&ssid);
    let esc_p = escape_wifi_qr(&password);
    let h = if hidden { "H:true;" } else { "" };
    let payload = format!("WIFI:T:WPA;S:{esc_s};P:{esc_p};{h};");

    let code = QrCode::new(payload.as_bytes()).map_err(|e| format!("QR error: {e}"))?;
    let svg_markup = code
        .render::<svg::Color>()
        .min_dimensions(220, 220)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .build();
    Ok(svg_markup)
}

fn escape_wifi_qr(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(ch, '\\' | ';' | ',' | ':' | '"') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_config,
            save_config,
            start_ap,
            stop_ap,
            get_status,
            list_interfaces,
            list_clients,
            get_mac_lists,
            mac_action,
            set_allow_only,
            get_logs,
            clear_logs,
            generate_wifi_qr
        ])
        .run(tauri::generate_context!())
        .expect("error while running VirtualAP GUI");
}
