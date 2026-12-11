use std::io::ErrorKind;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions};
use tokio::time::{sleep, timeout};

pub const PIPE_NAME: &str = r"\\.\pipe\VirtualAP-IPC";

#[derive(Debug, Serialize, Deserialize)]
pub enum IpcRequest {
    Ping,
    Stop,
    Status,
    Clients,
    ReloadPolicy,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct StatusSnapshot {
    pub clients: usize,
    pub width: String,
    pub security: String,
    pub ssid: String,
    pub band: String,
    pub channel: String,
    pub gateway: String,
    pub started: String,
    pub upstream: String,
    pub upstream_iface: String,
    pub upstream_table: u32,
    pub dns_servers: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ClientRow {
    pub mac: String,
    pub ip: String,
    pub hostname: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum IpcResponse {
    Ok,
    Error(String),
    Status(StatusSnapshot),
    Clients(Vec<ClientRow>),
}

/// إرسال طلب إلى الخدمة الخلفية عبر Named Pipe؛ يعيد Ok(None) إذا لم تكن الخدمة تعمل
pub async fn send_request(req: &IpcRequest) -> Result<Option<IpcResponse>, String> {
    let mut attempts = 0;
    let client = loop {
        match ClientOptions::new().open(PIPE_NAME) {
            Ok(c) => break c,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) if e.raw_os_error() == Some(231) && attempts < 80 => {
                // ERROR_PIPE_BUSY: إعادة محاولة سريعة
                attempts += 1;
                sleep(Duration::from_millis(25)).await;
            }
            Err(e) => return Err(format!("IPC connect failed: {e}")),
        }
    };

    let mut payload =
        serde_json::to_string(req).map_err(|e| format!("IPC serialize error: {e}"))?;
    payload.push('\n');

    let (reader_half, mut writer_half) = tokio::io::split(client);
    timeout(Duration::from_secs(5), async {
        writer_half
            .write_all(payload.as_bytes())
            .await
            .map_err(|e| format!("IPC write failed: {e}"))?;
        writer_half
            .flush()
            .await
            .map_err(|e| format!("IPC flush failed: {e}"))?;

        let mut line = String::new();
        let mut reader = BufReader::new(reader_half);
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("IPC read failed: {e}"))?;
        if n == 0 {
            return Err("IPC server closed connection without response".to_string());
        }
        let resp: IpcResponse =
            serde_json::from_str(&line).map_err(|e| format!("IPC parse response error: {e}"))?;
        Ok(Some(resp))
    })
    .await
    .map_err(|_| "IPC request timed out".to_string())?
}

/// إنشاء أول مثيل للأنبوب (يعمل أيضاً كقفل نظامي يمنع تشغيل نسختين)
pub fn create_first_pipe() -> std::io::Result<NamedPipeServer> {
    ServerOptions::new()
        .first_pipe_instance(true)
        .create(PIPE_NAME)
}

pub fn create_next_pipe() -> std::io::Result<NamedPipeServer> {
    ServerOptions::new().create(PIPE_NAME)
}

pub async fn read_request(stream: &mut NamedPipeServer) -> Option<IpcRequest> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    match timeout(Duration::from_secs(3), reader.read_line(&mut line)).await {
        Ok(Ok(n)) if n > 0 => serde_json::from_str(&line).ok(),
        _ => None,
    }
}

pub async fn write_response(stream: &mut NamedPipeServer, resp: &IpcResponse) {
    if let Ok(mut json) = serde_json::to_string(resp) {
        json.push('\n');
        let _ = stream.write_all(json.as_bytes()).await;
        let _ = stream.flush().await;
    }
}
