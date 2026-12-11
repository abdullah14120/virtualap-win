use std::fmt;
use std::fs;
use std::path::Path;
use crate::paths::VapPaths;
use crate::{CoreError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    /// فحص وصياغة MAC بصيغة aa:bb:cc:dd:ee:ff مع رفض الأصفار وعناوين الـ Multicast/Group
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() != 6 {
            return Err(CoreError::InvalidMac(format!(
                "'{trimmed}' must be 6 colon-separated hex pairs"
            )));
        }
        let mut bytes = [0u8; 6];
        for (i, part) in parts.iter().enumerate() {
            if part.len() != 2 {
                return Err(CoreError::InvalidMac(format!("bad octet '{part}'")));
            }
            bytes[i] = u8::from_str_radix(part, 16)
                .map_err(|_| CoreError::InvalidMac(format!("non-hex octet '{part}'")))?;
        }

        if bytes == [0; 6] {
            return Err(CoreError::InvalidMac("all-zero MAC is not allowed".into()));
        }
        // بت الـ Multicast/Group هو البت الأقل أهمية في البايت الأول
        if (bytes[0] & 0x01) != 0 {
            return Err(CoreError::InvalidMac(
                "multicast/group MAC address is not allowed".into(),
            ));
        }

        Ok(Self(bytes))
    }

    pub fn from_bytes_unchecked(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacEntry {
    pub mac: MacAddr,
    pub name: Option<String>,
}

/// تنقية الاسم: كلمة واحدة حتى 63 محرفاً قابلاً للطباعة بدون مسافات
pub fn sanitize_device_name(name: Option<&str>) -> Option<String> {
    let raw = name?.trim();
    if raw.is_empty() || raw.len() > 63 {
        return None;
    }
    if raw
        .chars()
        .all(|c| c.is_ascii_graphic() && !c.is_whitespace())
    {
        Some(raw.to_string())
    } else {
        None
    }
}

pub struct MacListStore<'a> {
    paths: &'a VapPaths,
}

impl<'a> MacListStore<'a> {
    pub fn new(paths: &'a VapPaths) -> Self {
        Self { paths }
    }

    pub fn list_blocked(&self) -> Result<Vec<MacEntry>> {
        read_list(&self.paths.blocklist)
    }

    pub fn list_allowed(&self) -> Result<Vec<MacEntry>> {
        read_list(&self.paths.allowlist)
    }

    pub fn is_allow_only(&self) -> bool {
        self.paths.allow_only.exists()
    }

    /// حظر جهاز يزيله تلقائياً من قائمة السماح (ويطفئ allow-only إن أصبحت فارغة)
    pub fn block(&self, mac: MacAddr, name: Option<&str>) -> Result<()> {
        self.paths.ensure_dirs()?;
        upsert_entry(&self.paths.blocklist, mac, sanitize_device_name(name))?;
        let remaining_allowed = remove_entry(&self.paths.allowlist, mac)?;
        if remaining_allowed == 0 && self.is_allow_only() {
            let _ = fs::remove_file(&self.paths.allow_only);
        }
        Ok(())
    }

    pub fn unblock(&self, mac: MacAddr) -> Result<()> {
        let _ = remove_entry(&self.paths.blocklist, mac)?;
        Ok(())
    }

    /// السماح لجهاز يزيله تلقائياً من قائمة الحظر
    pub fn allow(&self, mac: MacAddr, name: Option<&str>) -> Result<()> {
        self.paths.ensure_dirs()?;
        upsert_entry(&self.paths.allowlist, mac, sanitize_device_name(name))?;
        let _ = remove_entry(&self.paths.blocklist, mac)?;
        Ok(())
    }

    /// إزالة جهاز من قائمة السماح؛ إذا أصبحت فارغة يُغلق allow-only تلقائياً
    pub fn disallow(&self, mac: MacAddr) -> Result<bool> {
        let remaining = remove_entry(&self.paths.allowlist, mac)?;
        let mut auto_disabled = false;
        if remaining == 0 && self.is_allow_only() {
            fs::remove_file(&self.paths.allow_only)?;
            auto_disabled = true;
        }
        Ok(auto_disabled)
    }

    pub fn set_allow_only(&self, on: bool) -> Result<()> {
        self.paths.ensure_dirs()?;
        if on {
            let allowed = self.list_allowed()?;
            if allowed.is_empty() {
                return Err(CoreError::Rule(
                    "Cannot enable allow-only while the allowlist is empty".into(),
                ));
            }
            fs::write(&self.paths.allow_only, "1\n")?;
        } else if self.paths.allow_only.exists() {
            fs::remove_file(&self.paths.allow_only)?;
        }
        Ok(())
    }

    /// دالة القرار السريعة للـ DHCP و WinDivert: هل يُسمح لهذا الـ MAC بالمرور؟
    pub fn is_mac_permitted(&self, mac: MacAddr) -> Result<bool> {
        if self.is_allow_only() {
            Ok(self.list_allowed()?.iter().any(|e| e.mac == mac))
        } else {
            Ok(!self.list_blocked()?.iter().any(|e| e.mac == mac))
        }
    }
}

fn read_list(path: &Path) -> Result<Vec<MacEntry>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let content = fs::read_to_string(path)?;
    let mut entries = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // صيغة الملف المتوافقة مع hostapd: "aa:bb:cc:dd:ee:ff # name"
        let (mac_part, comment_part) = match line.split_once('#') {
            Some((m, c)) => (m.trim(), Some(c.trim())),
            None => (line, None),
        };
        if let Ok(mac) = MacAddr::parse(mac_part) {
            entries.push(MacEntry {
                mac,
                name: sanitize_device_name(comment_part),
            });
        }
    }
    Ok(entries)
}

fn write_list(path: &Path, entries: &[MacEntry]) -> Result<()> {
    let mut out = String::new();
    for e in entries {
        match &e.name {
            Some(n) => out.push_str(&format!("{} # {n}\n", e.mac)),
            None => out.push_str(&format!("{}\n", e.mac)),
        }
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, out)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn upsert_entry(path: &Path, mac: MacAddr, name: Option<String>) -> Result<()> {
    let mut entries = read_list(path)?;
    if let Some(existing) = entries.iter_mut().find(|e| e.mac == mac) {
        existing.name = name;
    } else {
        entries.push(MacEntry { mac, name });
    }
    write_list(path, &entries)
}

fn remove_entry(path: &Path, mac: MacAddr) -> Result<usize> {
    if !path.exists() {
        return Ok(0);
    }
    let mut entries = read_list(path)?;
    entries.retain(|e| e.mac != mac);
    let len = entries.len();
    write_list(path, &entries)?;
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_macs() {
        assert!(MacAddr::parse("00:00:00:00:00:00").is_err());
        assert!(MacAddr::parse("01:11:22:33:44:55").is_err()); // multicast bit set
        assert!(MacAddr::parse("AA:BB:CC:DD:EE:01").is_ok());
    }
}
