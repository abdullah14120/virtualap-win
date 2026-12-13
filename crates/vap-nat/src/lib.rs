pub mod engine;
pub mod ffi;
pub mod packet;
pub mod responses;
pub mod table;

use std::net::Ipv4Addr;
use std::path::PathBuf;
use thiserror::Error;

pub use engine::NatEngine;
pub use table::ClientTrafficSnapshot;

#[derive(Debug, Error)]
pub enum NatError {
    #[error("[ERROR] Failed to load WinDivert.dll from '{path}' (Win32 code {code}). Place WinDivert.dll and WinDivert64.sys beside virtualap.exe")]
    DllLoadFailed { path: String, code: u32 },

    #[error("[ERROR] Missing symbol '{0}' in WinDivert.dll (requires WinDivert 2.2+)")]
    MissingSymbol(&'static str),

    #[error("[ERROR] WinDivertOpen failed (Win32 code {code}). Ensure Administrator privileges and signed WinDivert64.sys")]
    OpenFailed { code: u32 },

    #[error("[ERROR] Invalid WinDivert filter string")]
    InvalidFilter,

    #[error("[ERROR] I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, NatError>;

/// تمثيل محول الإنترنت أو الـ VPN النشط حالياً للتوجيه
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveUpstream {
    pub if_index: u32,
    pub name: String,
    pub ipv4: Ipv4Addr,
    /// قيمة الـ MTU الفعلية للمحول (مثلاً 1420 لـ WireGuard أو 1500 للـ Ethernet)
    pub mtu: u32,
}

impl ActiveUpstream {
    /// حساب الحد الأقصى الآمن لـ TCP MSS بناءً على الـ MTU الفعلي (IPv4=20 + TCP=20)
    pub fn target_mss(&self) -> u16 {
        self.mtu.saturating_sub(40).clamp(536, 1460) as u16
    }
}

#[derive(Debug, Clone)]
pub struct NatConfig {
    pub ap_if_index: u32,
    pub gateway: Ipv4Addr,
    /// تفعيل تعديل الـ TTL إلى 64 (علم -T 1) لإخفاء المشاركة
    pub ttl_fix: bool,
    /// قيمة الـ TTL المفروضة عند تفعيل ttl_fix (افتراضياً 64 مثل VirtualAP)
    pub ttl_value: u8,
    /// مسار اختياري لملف WinDivert.dll (افتراضياً بجانب الملف التنفيذي)
    pub windivert_dll_path: Option<PathBuf>,
}

impl NatConfig {
    pub fn new(ap_if_index: u32, gateway: Ipv4Addr, ttl_fix: bool) -> Self {
        Self {
            ap_if_index,
            gateway,
            ttl_fix,
            ttl_value: 64,
            windivert_dll_path: None,
        }
    }
}
