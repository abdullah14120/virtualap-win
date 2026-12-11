use std::ffi::{c_char, c_void, CString};
use std::path::Path;
use std::sync::Arc;

use windows::core::{HSTRING, PCSTR, PCWSTR};
use windows::Win32::Foundation::{
    BOOL, FreeLibrary, GetLastError, HANDLE, HMODULE, INVALID_HANDLE_VALUE,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

use crate::{NatError, Result};

pub const WINDIVERT_LAYER_NETWORK: u32 = 0;
pub const WINDIVERT_LAYER_NETWORK_FORWARD: u32 = 1;

pub const WINDIVERT_SHUTDOWN_BOTH: u32 = 3;

pub const FLAG_OUTBOUND: u8 = 0x02;
pub const FLAG_IP_CHECKSUM: u8 = 0x20;
pub const FLAG_TCP_CHECKSUM: u8 = 0x40;
pub const FLAG_UDP_CHECKSUM: u8 = 0x80;

/// هيكل WINDIVERT_ADDRESS مطابق ثنائياً لإصدار WinDivert 2.2 (حجمه الثابت 80 بايت)
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WinDivertAddress {
    pub timestamp: i64,
    pub layer: u8,
    pub event: u8,
    pub flags: u8,
    pub reserved1: u8,
    pub reserved2: u32,
    pub if_idx: u32,
    pub sub_if_idx: u32,
    pub reserved3: [u8; 56],
}

// فحص صارم وقت التجميع لضمان تطابق الـ ABI بنسبة 100%
const _: () = assert!(std::mem::size_of::<WinDivertAddress>() == 80);

impl Default for WinDivertAddress {
    fn default() -> Self {
        Self {
            timestamp: 0,
            layer: WINDIVERT_LAYER_NETWORK as u8,
            event: 0,
            flags: 0,
            reserved1: 0,
            reserved2: 0,
            if_idx: 0,
            sub_if_idx: 0,
            reserved3: [0u8; 56],
        }
    }
}

impl WinDivertAddress {
    #[inline]
    pub fn new_outbound(if_idx: u32) -> Self {
        Self {
            layer: WINDIVERT_LAYER_NETWORK as u8,
            flags: FLAG_OUTBOUND,
            if_idx,
            ..Self::default()
        }
    }

    #[inline]
    pub fn set_outbound(&mut self, outbound: bool) {
        if outbound {
            self.flags |= FLAG_OUTBOUND;
        } else {
            self.flags &= !FLAG_OUTBOUND;
        }
    }

    #[inline]
    pub fn clear_checksum_flags(&mut self) {
        self.flags &= !(FLAG_IP_CHECKSUM | FLAG_TCP_CHECKSUM | FLAG_UDP_CHECKSUM);
    }
}

type FnWinDivertOpen = unsafe extern "C" fn(*const c_char, u32, i16, u64) -> HANDLE;
type FnWinDivertRecv =
    unsafe extern "C" fn(HANDLE, *mut c_void, u32, *mut u32, *mut WinDivertAddress) -> BOOL;
type FnWinDivertSend =
    unsafe extern "C" fn(HANDLE, *const c_void, u32, *mut u32, *const WinDivertAddress) -> BOOL;
type FnWinDivertShutdown = unsafe extern "C" fn(HANDLE, u32) -> BOOL;
type FnWinDivertClose = unsafe extern "C" fn(HANDLE) -> BOOL;
type FnWinDivertHelperCalcChecksums =
    unsafe extern "C" fn(*mut c_void, u32, *mut WinDivertAddress, u64) -> u32;

pub struct WinDivertLib {
    module: HMODULE,
    open_fn: FnWinDivertOpen,
    recv_fn: FnWinDivertRecv,
    send_fn: FnWinDivertSend,
    shutdown_fn: FnWinDivertShutdown,
    close_fn: FnWinDivertClose,
    calc_checksums_fn: FnWinDivertHelperCalcChecksums,
}

unsafe impl Send for WinDivertLib {}
unsafe impl Sync for WinDivertLib {}

impl WinDivertLib {
    pub fn load(dll_path: Option<&Path>) -> Result<Arc<Self>> {
        let target_path = match dll_path {
            Some(p) => p.to_path_buf(),
            None => std::env::current_exe()
                .ok()
                .and_then(|e| e.parent().map(|dir| dir.join("WinDivert.dll")))
                .filter(|p| p.exists())
                .unwrap_or_else(|| Path::new("WinDivert.dll").to_path_buf()),
        };

        let wide = HSTRING::from(target_path.as_os_str());
        let module = unsafe { LoadLibraryW(PCWSTR(wide.as_ptr())) }.map_err(|_| {
            NatError::DllLoadFailed {
                path: target_path.display().to_string(),
                code: unsafe { GetLastError().0 },
            }
        })?;

        unsafe {
            let open_fn = load_sym::<FnWinDivertOpen>(module, b"WinDivertOpen\0", "WinDivertOpen")?;
            let recv_fn = load_sym::<FnWinDivertRecv>(module, b"WinDivertRecv\0", "WinDivertRecv")?;
            let send_fn = load_sym::<FnWinDivertSend>(module, b"WinDivertSend\0", "WinDivertSend")?;
            let shutdown_fn =
                load_sym::<FnWinDivertShutdown>(module, b"WinDivertShutdown\0", "WinDivertShutdown")?;
            let close_fn =
                load_sym::<FnWinDivertClose>(module, b"WinDivertClose\0", "WinDivertClose")?;
            let calc_checksums_fn = load_sym::<FnWinDivertHelperCalcChecksums>(
                module,
                b"WinDivertHelperCalcChecksums\0",
                "WinDivertHelperCalcChecksums",
            )?;

            Ok(Arc::new(Self {
                module,
                open_fn,
                recv_fn,
                send_fn,
                shutdown_fn,
                close_fn,
                calc_checksums_fn,
            }))
        }
    }

    pub fn open(
        self: &Arc<Self>,
        filter: &str,
        layer: u32,
        priority: i16,
        flags: u64,
    ) -> Result<WinDivertHandle> {
        let c_filter = CString::new(filter).map_err(|_| NatError::InvalidFilter)?;
        let raw = unsafe { (self.open_fn)(c_filter.as_ptr(), layer, priority, flags) };
        if raw == INVALID_HANDLE_VALUE || raw.is_invalid() {
            return Err(NatError::OpenFailed {
                code: unsafe { GetLastError().0 },
            });
        }
        Ok(WinDivertHandle {
            lib: Arc::clone(self),
            raw,
        })
    }

    #[inline]
    pub fn calc_checksums(&self, packet: &mut [u8], addr: &mut WinDivertAddress) {
        addr.clear_checksum_flags();
        unsafe {
            (self.calc_checksums_fn)(
                packet.as_mut_ptr() as *mut c_void,
                packet.len() as u32,
                addr as *mut WinDivertAddress,
                0,
            );
        }
    }
}

impl Drop for WinDivertLib {
    fn drop(&mut self) {
        unsafe {
            let _ = FreeLibrary(self.module);
        }
    }
}

pub struct WinDivertHandle {
    lib: Arc<WinDivertLib>,
    raw: HANDLE,
}

unsafe impl Send for WinDivertHandle {}
unsafe impl Sync for WinDivertHandle {}

impl WinDivertHandle {
    #[inline]
    pub fn recv(&self, buf: &mut [u8], addr: &mut WinDivertAddress) -> std::result::Result<usize, u32> {
        let mut recv_len: u32 = 0;
        let ok = unsafe {
            (self.lib.recv_fn)(
                self.raw,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut recv_len,
                addr as *mut WinDivertAddress,
            )
        };
        if ok.as_bool() {
            Ok(recv_len as usize)
        } else {
            Err(unsafe { GetLastError().0 })
        }
    }

    #[inline]
    pub fn send(&self, packet: &[u8], addr: &WinDivertAddress) -> bool {
        let mut send_len: u32 = 0;
        let ok = unsafe {
            (self.lib.send_fn)(
                self.raw,
                packet.as_ptr() as *const c_void,
                packet.len() as u32,
                &mut send_len,
                addr as *const WinDivertAddress,
            )
        };
        ok.as_bool()
    }

    pub fn shutdown(&self) {
        unsafe {
            let _ = (self.lib.shutdown_fn)(self.raw, WINDIVERT_SHUTDOWN_BOTH);
        }
    }
}

impl Drop for WinDivertHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = (self.lib.close_fn)(self.raw);
        }
    }
}

unsafe fn load_sym<T>(module: HMODULE, c_name: &[u8], label: &'static str) -> Result<T> {
    let proc = GetProcAddress(module, PCSTR(c_name.as_ptr()))
        .ok_or(NatError::MissingSymbol(label))?;
    Ok(std::mem::transmute_copy(&proc))
}
