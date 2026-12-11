use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use thiserror::Error;
use vap_core::config::{SecurityMode, ValidatedConfig};
use vap_core::maclist::MacAddr;
use windows::core::HSTRING;
use windows::Devices::WiFiDirect::{
    WiFiDirectAdvertisementListenStateDiscoverability, WiFiDirectAdvertisementPublisher,
    WiFiDirectAdvertisementPublisherStatus, WiFiDirectAdvertisementPublisherStatusChangedEventArgs,
    WiFiDirectError,
};
use windows::Foundation::{EventRegistrationToken, TypedEventHandler};
use windows::Security::Credentials::PasswordCredential;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WiFi::{
    WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory, WlanOpenHandle, WLAN_INTERFACE_INFO_LIST,
};
use windows::Win32::System::Com::{CoInitializeEx, COINIT_MULTITHREADED};

#[derive(Debug, Error)]
pub enum RadioError {
    #[error("[ERROR] WinRT/Win32 radio error: {0}")]
    Windows(#[from] windows::core::Error),

    #[error("[ERROR] Wi-Fi Direct SoftAP aborted: {0}")]
    Aborted(String),

    #[error("[ERROR] Timed out waiting for SoftAP radio to start")]
    Timeout,

    #[error("[ERROR] {0}")]
    Unsupported(String),
}

pub type Result<T> = std::result::Result<T, RadioError>;

#[derive(Debug, Clone)]
pub struct RadioCaps {
    pub has_wifi_adapter: bool,
    pub adapter_description: String,
    pub ht40: bool,
    pub vht: bool,
    pub ttl: bool, // WinDivert يدعم دائماً تعديل TTL على ويندوز
    pub mac: Option<MacAddr>,
}

/// كائن يمثّل نقطة الاتصال النشطة؛ إتلافه (Drop) يوقف البث تلقائياً
pub struct RadioAp {
    publisher: WiFiDirectAdvertisementPublisher,
    status_token: EventRegistrationToken,
    active: bool,
}

impl RadioAp {
    /// تشغيل بث Wi-Fi Direct Legacy SoftAP بدون ICS
    pub fn start(cfg: &ValidatedConfig, timeout: Duration) -> Result<(Self, Vec<String>)> {
        ensure_com_mta();
        let mut warnings = Vec::new();

        // تحذيرات المواءمة مع قيود تعريفات ويندوز SoftAP
        if cfg.security == SecurityMode::Open {
            return Err(RadioError::Unsupported(
                "Windows Wi-Fi Direct Legacy AP requires WPA2-Personal password (open mode is not supported by WinRT LegacySettings)".into(),
            ));
        }
        if cfg.hidden {
            warnings.push("Hidden SSID (-H 1) is not exposed by Windows WiFiDirect API; broadcasting visible SSID".into());
        }
        if cfg.channel.is_some() {
            warnings.push("Manual Wi-Fi channel (-c) is managed automatically by the Windows WLAN driver".into());
        }
        if cfg.width != "auto" && !cfg.width.is_empty() {
            warnings.push("Channel width (-W) is selected automatically by the Windows WLAN driver".into());
        }
        if cfg.security == SecurityMode::Wpa3 || cfg.security == SecurityMode::Wpa2Wpa3 {
            warnings.push("Windows WiFiDirect Legacy AP uses WPA2-Personal".into());
        }

        let publisher = WiFiDirectAdvertisementPublisher::new()?;
        let adv = publisher.Advertisement()?;

        // تفعيل وضع Autonomous Group Owner وإعدادات Legacy AP للأجهزة القياسية (هواتف/حواسيب)
        adv.SetIsAutonomousGroupOwnerEnabled(true)?;
        adv.SetListenStateDiscoverability(
            WiFiDirectAdvertisementListenStateDiscoverability::Normal,
        )?;

        let legacy = adv.LegacySettings()?;
        legacy.SetIsEnabled(true)?;
        legacy.SetSsid(&HSTRING::from(&cfg.ssid))?;

        let cred = PasswordCredential::new()?;
        cred.SetPassword(&HSTRING::from(&cfg.password))?;
        legacy.SetPassphrase(&cred)?;

        // انتظار حالة التشغيل الفعلية عبر Condvar
        let state = Arc::new((
            Mutex::new((
                WiFiDirectAdvertisementPublisherStatus::Created,
                WiFiDirectError::Success,
            )),
            Condvar::new(),
        ));
        let state_cb = Arc::clone(&state);

        let handler = TypedEventHandler::<
            WiFiDirectAdvertisementPublisher,
            WiFiDirectAdvertisementPublisherStatusChangedEventArgs,
        >::new(move |_sender, args| {
            if let Some(a) = args {
                let st = a.Status()?;
                let err = a.Error()?;
                let (lock, cvar) = &*state_cb;
                if let Ok(mut guard) = lock.lock() {
                    *guard = (st, err);
                    cvar.notify_all();
                }
            }
            Ok(())
        });

        let status_token = publisher.StatusChanged(&handler)?;
        publisher.Start()?;

        let deadline = Instant::now() + timeout;
        let (lock, cvar) = &*state;
        let mut guard = lock.lock().unwrap();

        loop {
            match guard.0 {
                WiFiDirectAdvertisementPublisherStatus::Started => break,
                WiFiDirectAdvertisementPublisherStatus::Aborted => {
                    let err_desc = format_wfd_error(guard.1);
                    let _ = publisher.RemoveStatusChanged(status_token);
                    let _ = publisher.Stop();
                    return Err(RadioError::Aborted(err_desc));
                }
                _ => {
                    let now = Instant::now();
                    if now >= deadline {
                        let _ = publisher.RemoveStatusChanged(status_token);
                        let _ = publisher.Stop();
                        return Err(RadioError::Timeout);
                    }
                    let (new_guard, _) = cvar.wait_timeout(guard, deadline - now).unwrap();
                    guard = new_guard;
                }
            }
        }

        Ok((
            Self {
                publisher,
                status_token,
                active: true,
            },
            warnings,
        ))
    }

    pub fn stop(&mut self) {
        if self.active {
            let _ = self.publisher.RemoveStatusChanged(self.status_token);
            let _ = self.publisher.Stop();
            self.active = false;
        }
    }
}

impl Drop for RadioAp {
    fn drop(&mut self) {
        self.stop();
    }
}

/// فحص قدرات كرت الواي فاي في النظام (أمر virtualap caps)
pub fn probe_caps(physical_wifi_mac: Option<MacAddr>) -> RadioCaps {
    let mut has_wifi = false;
    let mut description = String::new();

    unsafe {
        let mut negotiated_version = 0u32;
        let mut client_handle = HANDLE::default();
        if WlanOpenHandle(2, None, &mut negotiated_version, &mut client_handle) == 0 {
            let mut list_ptr: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
            if WlanEnumInterfaces(client_handle, None, &mut list_ptr) == 0 && !list_ptr.is_null() {
                let count = (*list_ptr).dwNumberOfItems as usize;
                if count > 0 {
                    has_wifi = true;
                    let info = &(*list_ptr).InterfaceInfo[0];
                    let end = info
                        .strInterfaceDescription
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(info.strInterfaceDescription.len());
                    description = String::from_utf16_lossy(&info.strInterfaceDescription[..end]);
                }
                WlanFreeMemory(list_ptr as *const _);
            }
            let _ = WlanCloseHandle(client_handle, None);
        }
    }

    RadioCaps {
        has_wifi_adapter: has_wifi,
        adapter_description: description,
        ht40: has_wifi,
        vht: has_wifi,
        ttl: true,
        mac: physical_wifi_mac,
    }
}

fn ensure_com_mta() {
    unsafe {
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
    }
}

fn format_wfd_error(err: WiFiDirectError) -> String {
    match err {
        WiFiDirectError::RadioNotAvailable => {
            "Wi-Fi radio is turned off or unavailable".to_string()
        }
        WiFiDirectError::ResourceInUse => {
            "Wi-Fi Direct SoftAP resource is already in use (stop Windows Mobile Hotspot first)"
                .to_string()
        }
        _ => format!("WiFiDirectError({})", err.0),
    }
}
