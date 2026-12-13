use std::ffi::{c_char, c_void, CString};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use windows::core::{HSTRING, PCSTR, PCWSTR};
use windows::Win32::Foundation::{
    FreeLibrary, GetLastError, BOOL, HANDLE, HMODULE, INVALID_HANDLE_VALUE,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

use crate::{NatError, Result};

pub const WINDIVERT_LAYER_NETWORK: u32 = 0;
pub const WINDIVERT_LAYER_NETWORK_FORWARD: u32 = 1;

pub const WINDIVERT_SHUTDOWN_BOTH: u32 = 3;

pub const FLAG_SNIFFED: u8 = 0x01;
pub const FLAG_OUTBOUND: u8 = 0x02;
pub const FLAG_LOOPBACK: u8 = 0x04;
pub const FLAG_IMPOSTOR: u8 = 0x08;
pub const FLAG_IPV6: u8 = 0x10;
pub const FLAG_IP_CHECKSUM: u8 = 0x20;
pub const FLAG_TCP_CHECKSUM: u8 = 0x40;
pub const FLAG_UDP_CHECKSUM: u8 = 0x80;

/// خطأ Win32 الناتج عن إغلاق عمليات الاستقبال بواسطة WinDivertShutdown.
pub const ERROR_NO_DATA: u32 = 232;

const ALL_CHECKSUM_FLAGS: u8 =
    FLAG_IP_CHECKSUM | FLAG_TCP_CHECKSUM | FLAG_UDP_CHECKSUM;

/// تمثيل C متوافق مع WINDIVERT_ADDRESS في WinDivert 2.2.
///
/// الحقول flags وif_idx وsub_if_idx تستخدم في NETWORK وNETWORK_FORWARD.
/// أما الحقول الخاصة بالطبقات الأخرى فتبقى محفوظة دون تفسير في reserved3.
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

// حماية ABI عند أي تعديل مستقبلي على الحقول.
const _: () = assert!(std::mem::size_of::<WinDivertAddress>() == 80);
const _: () = assert!(std::mem::align_of::<WinDivertAddress>() == 8);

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
            reserved3: [0; 56],
        }
    }
}

impl WinDivertAddress {
    /// عنوان لحزمة منشأة محليًا ستُرسل عبر محول محدد.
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
    pub fn is_outbound(&self) -> bool {
        self.flags & FLAG_OUTBOUND != 0
    }

    #[inline]
    pub fn is_loopback(&self) -> bool {
        self.flags & FLAG_LOOPBACK != 0
    }

    #[inline]
    pub fn clear_checksum_flags(&mut self) {
        self.flags &= !ALL_CHECKSUM_FLAGS;
    }
}

type FnWinDivertOpen =
    unsafe extern "C" fn(*const c_char, u32, i16, u64) -> HANDLE;

type FnWinDivertRecv = unsafe extern "C" fn(
    HANDLE,
    *mut c_void,
    u32,
    *mut u32,
    *mut WinDivertAddress,
) -> BOOL;

type FnWinDivertSend = unsafe extern "C" fn(
    HANDLE,
    *const c_void,
    u32,
    *mut u32,
    *const WinDivertAddress,
) -> BOOL;

type FnWinDivertShutdown = unsafe extern "C" fn(HANDLE, u32) -> BOOL;
type FnWinDivertClose = unsafe extern "C" fn(HANDLE) -> BOOL;

type FnWinDivertHelperCalcChecksums = unsafe extern "C" fn(
    *mut c_void,
    u32,
    *mut WinDivertAddress,
    u64,
) -> u32;

/// مكتبة WinDivert المحملة ديناميكيًا وجميع الدوال المطلوبة منها.
///
/// لا يُنشأ هذا الكائن إلا بعد نجاح تحميل جميع الرموز، ولذلك تكون مؤشرات
/// الدوال صالحة طوال عمره. المقابض تحتفظ بـ Arc للمكتبة فلا يمكن تفريغ
/// DLL أثناء وجود مقبض يستخدمها.
pub struct WinDivertLib {
    // لا يُقرأ مباشرة، لكنه يبقي HMODULE محمّلًا حتى Drop.
    _module: OwnedModule,
    open_fn: FnWinDivertOpen,
    recv_fn: FnWinDivertRecv,
    send_fn: FnWinDivertSend,
    shutdown_fn: FnWinDivertShutdown,
    close_fn: FnWinDivertClose,
    calc_checksums_fn: FnWinDivertHelperCalcChecksums,
}

// HMODULE مؤشر إلى وحدة تظل محمّلة طوال عمر WinDivertLib.
// الدوال المصدرة من WinDivert مصممة للاستدعاء من عدة خيوط.
unsafe impl Send for WinDivertLib {}
unsafe impl Sync for WinDivertLib {}

impl WinDivertLib {
    pub fn load(dll_path: Option<&Path>) -> Result<Arc<Self>> {
        let target_path = resolve_dll_path(dll_path)?;
        let wide = HSTRING::from(target_path.as_os_str());

        // OwnedModule يضمن FreeLibrary عند فشل تحميل أي رمز لاحقًا.
        let module = unsafe { LoadLibraryW(PCWSTR(wide.as_ptr())) }
            .map_err(|_| NatError::DllLoadFailed {
                path: target_path.display().to_string(),
                code: unsafe { GetLastError().0 },
            })
            .map(OwnedModule::new)?;

        // لا نحرّك module إلى struct إلا بعد نجاح جميع load_sym.
        let lib = unsafe {
            let raw = module.raw();

            Self {
                open_fn: load_sym::<FnWinDivertOpen>(
                    raw,
                    b"WinDivertOpen\0",
                    "WinDivertOpen",
                )?,
                recv_fn: load_sym::<FnWinDivertRecv>(
                    raw,
                    b"WinDivertRecv\0",
                    "WinDivertRecv",
                )?,
                send_fn: load_sym::<FnWinDivertSend>(
                    raw,
                    b"WinDivertSend\0",
                    "WinDivertSend",
                )?,
                shutdown_fn: load_sym::<FnWinDivertShutdown>(
                    raw,
                    b"WinDivertShutdown\0",
                    "WinDivertShutdown",
                )?,
                close_fn: load_sym::<FnWinDivertClose>(
                    raw,
                    b"WinDivertClose\0",
                    "WinDivertClose",
                )?,
                calc_checksums_fn: load_sym::<FnWinDivertHelperCalcChecksums>(
                    raw,
                    b"WinDivertHelperCalcChecksums\0",
                    "WinDivertHelperCalcChecksums",
                )?,
                _module: module,
            }
        };

        Ok(Arc::new(lib))
    }

    pub fn open(
        self: &Arc<Self>,
        filter: &str,
        layer: u32,
        priority: i16,
        flags: u64,
    ) -> Result<WinDivertHandle> {
        if filter.trim().is_empty() {
            return Err(NatError::InvalidFilter);
        }

        let c_filter =
            CString::new(filter).map_err(|_| NatError::InvalidFilter)?;

        let raw = unsafe {
            (self.open_fn)(c_filter.as_ptr(), layer, priority, flags)
        };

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

    /// إعادة حساب checksums قبل إعادة حقن حزمة معدلة.
    ///
    /// نمرر flags = 0 إلى WinDivertHelperCalcChecksums، ثم نمسح رايات
    /// checksum في العنوان حتى لا يحاول مسار الإرسال تفويض حسابها مرة أخرى.
    pub fn calc_checksums(
        &self,
        packet: &mut [u8],
        addr: &mut WinDivertAddress,
    ) -> bool {
        let Ok(packet_len) = u32::try_from(packet.len()) else {
            return false;
        };

        if packet.is_empty() {
            return false;
        }

        let modified = unsafe {
            (self.calc_checksums_fn)(
                packet.as_mut_ptr().cast::<c_void>(),
                packet_len,
                addr,
                0,
            )
        };

        addr.clear_checksum_flags();
        modified != 0
    }
}

/// يحدد مسار DLL دون الرجوع إلى بحث Windows في مسارات غير مقصودة.
fn resolve_dll_path(dll_path: Option<&Path>) -> Result<PathBuf> {
    let path = match dll_path {
        Some(path) if path.is_absolute() => path.to_path_buf(),
        Some(path) => std::env::current_dir()
            .map(|directory| directory.join(path))
            .map_err(|_| NatError::DllLoadFailed {
                path: path.display().to_string(),
                code: 0,
            })?,

        None => {
            if let Some(path) = std::env::current_exe()
                .ok()
                .and_then(|executable| {
                    executable
                        .parent()
                        .map(|directory| directory.join("WinDivert.dll"))
                })
                .filter(|path| path.is_file())
            {
                path
            } else {
                std::env::current_dir()
                    .map(|directory| directory.join("WinDivert.dll"))
                    .map_err(|_| NatError::DllLoadFailed {
                        path: "WinDivert.dll".to_string(),
                        code: 0,
                    })?
            }
        }
    };

    Ok(path)
}

/// حارس RAII يمنع تسريب HMODULE عند فشل GetProcAddress.
struct OwnedModule(HMODULE);

impl OwnedModule {
    fn new(raw: HMODULE) -> Self {
        Self(raw)
    }

    fn raw(&self) -> HMODULE {
        self.0
    }
}

impl Drop for OwnedModule {
    fn drop(&mut self) {
        unsafe {
            let _ = FreeLibrary(self.0);
        }
    }
}

pub struct WinDivertHandle {
    lib: Arc<WinDivertLib>,
    raw: HANDLE,
}

// WinDivert يسمح بالاستقبال والإرسال من خيوط متعددة على المقبض نفسه.
// دورة الحياة تبقى آمنة لأن Drop لا يحدث إلا بعد اختفاء جميع المراجع.
unsafe impl Send for WinDivertHandle {}
unsafe impl Sync for WinDivertHandle {}

impl WinDivertHandle {
    #[inline]
    pub fn recv(
        &self,
        buf: &mut [u8],
        addr: &mut WinDivertAddress,
    ) -> std::result::Result<usize, u32> {
        let Ok(buffer_len) = u32::try_from(buf.len()) else {
            return Err(8); // ERROR_NOT_ENOUGH_MEMORY؛ لا نسمح بقص usize.
        };

        let mut recv_len = 0u32;

        let ok = unsafe {
            (self.lib.recv_fn)(
                self.raw,
                buf.as_mut_ptr().cast::<c_void>(),
                buffer_len,
                &mut recv_len,
                addr,
            )
        };

        if ok.as_bool() {
            Ok(recv_len as usize)
        } else {
            Err(unsafe { GetLastError().0 })
        }
    }

    /// يعيد true فقط عند نجاح WinDivertSend وإرسال كامل الحزمة.
    #[inline]
    pub fn send(
        &self,
        packet: &[u8],
        addr: &WinDivertAddress,
    ) -> bool {
        let Ok(packet_len) = u32::try_from(packet.len()) else {
            return false;
        };

        if packet.is_empty() {
            return false;
        }

        let mut send_len = 0u32;

        let ok = unsafe {
            (self.lib.send_fn)(
                self.raw,
                packet.as_ptr().cast::<c_void>(),
                packet_len,
                &mut send_len,
                addr,
            )
        };

        ok.as_bool() && send_len == packet_len
    }

    /// نسخة تشخيصية تعيد آخر خطأ Win32 عند فشل الإرسال.
    ///
    /// لا تستخدم في المسار السريع ما لم تحتاج إلى تسجيل سبب الفشل.
    #[inline]
    pub fn send_with_error(
        &self,
        packet: &[u8],
        addr: &WinDivertAddress,
    ) -> std::result::Result<usize, u32> {
        let Ok(packet_len) = u32::try_from(packet.len()) else {
            return Err(8);
        };

        if packet.is_empty() {
            return Err(87); // ERROR_INVALID_PARAMETER
        }

        let mut send_len = 0u32;

        let ok = unsafe {
            (self.lib.send_fn)(
                self.raw,
                packet.as_ptr().cast::<c_void>(),
                packet_len,
                &mut send_len,
                addr,
            )
        };

        if !ok.as_bool() {
            return Err(unsafe { GetLastError().0 });
        }

        let sent = send_len as usize;
        if sent != packet.len() {
            return Err(122); // ERROR_INSUFFICIENT_BUFFER: إرسال غير مكتمل.
        }

        Ok(sent)
    }

    /// يوقف عمليات recv/send العالقة.
    ///
    /// لا يغلق المقبض؛ الإغلاق الفعلي يتم مرة واحدة في Drop.
    pub fn shutdown(&self) {
        unsafe {
            let _ = (self.lib.shutdown_fn)(self.raw, WINDIVERT_SHUTDOWN_BOTH);
        }
    }
}

impl Drop for WinDivertHandle {
    fn drop(&mut self) {
        if self.raw.is_invalid() {
            return;
        }

        unsafe {
            let _ = (self.lib.close_fn)(self.raw);
        }
    }
}

/// تحميل رمز C وتحويله إلى نوع مؤشر الدالة المطلوب.
///
/// # Safety
///
/// يجب أن يكون T مطابقًا تمامًا لتوقيع الدالة المصدرة من DLL، وأن يبقى
/// module محمّلًا طوال فترة استخدام المؤشر الناتج.
unsafe fn load_sym<T>(
    module: HMODULE,
    c_name: &'static [u8],
    label: &'static str,
) -> Result<T> {
    // جميع مؤشرات الدوال المستخدمة هنا بحجم FARPROC. هذا الفحص يمنع
    // transmute_copy إلى نوع بحجم مختلف عند تعديل الملف مستقبلًا.
    if std::mem::size_of::<T>()
        != std::mem::size_of::<unsafe extern "system" fn() -> isize>()
    {
        return Err(NatError::MissingSymbol(label));
    }

    let proc = GetProcAddress(module, PCSTR(c_name.as_ptr()))
        .ok_or(NatError::MissingSymbol(label))?;

    Ok(unsafe { std::mem::transmute_copy::<_, T>(&proc) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outbound_address_has_network_layer_and_interface() {
        let address = WinDivertAddress::new_outbound(42);

        assert_eq!(address.layer, WINDIVERT_LAYER_NETWORK as u8);
        assert_eq!(address.if_idx, 42);
        assert!(address.is_outbound());
        assert!(!address.is_loopback());
    }

    #[test]
    fn checksum_flags_can_be_cleared_without_changing_direction() {
        let mut address = WinDivertAddress::new_outbound(7);
        address.flags |= ALL_CHECKSUM_FLAGS;

        address.clear_checksum_flags();

        assert!(address.is_outbound());
        assert_eq!(address.flags & ALL_CHECKSUM_FLAGS, 0);
    }

    #[test]
    fn changing_direction_does_not_touch_other_flags() {
        let mut address = WinDivertAddress::new_outbound(1);
        address.flags |= FLAG_LOOPBACK | FLAG_IPV6;

        address.set_outbound(false);

        assert!(!address.is_outbound());
        assert!(address.is_loopback());
        assert_eq!(address.flags & FLAG_IPV6, FLAG_IPV6);
    }
}
