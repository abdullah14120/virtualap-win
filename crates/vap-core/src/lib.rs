pub mod config;
pub mod maclist;
pub mod paths;
pub mod state;

use thiserror::Error;

pub const OPT_MAX_LEN: usize = 255;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("[ERROR] I/O failure: {0}")]
    Io(#[from] std::io::Error),

    #[error("[ERROR] Validation failed: {0}")]
    Validation(String),

    #[error("[ERROR] Invalid MAC address: {0}")]
    InvalidMac(String),

    #[error("[ERROR] State capacity exceeded (max 32 keys)")]
    StateFull,

    #[error("[ERROR] {0}")]
    Rule(String),
}

pub type Result<T> = std::result::Result<T, CoreError>;

/// مخرجات نصية صافية بدون أكواد ألوان ANSI (مطابقة لتصميم VirtualAP)
pub fn log_info(msg: &str) {
    println!("{msg}");
}

pub fn log_warn(msg: &str) {
    println!("[WARN] {msg}");
}

pub fn log_error(msg: &str) {
    println!("[ERROR] {msg}");
}
