use std::fs;
use std::path::Path;
use crate::{CoreError, Result};

pub const STATE_MAX: usize = 32;

/// تمثيل run.state: يحافظ على ترتيب المفاتيح كما في VirtualAP لإجراء Rollback آمن عند التوقف
#[derive(Debug, Default, Clone)]
pub struct RunState {
    entries: Vec<(String, String)>,
    full: bool,
}

impl RunState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&mut self, key: impl Into<String>, val: impl Into<String>) {
        let key = key.into();
        let val = val.into();
        if let Some((_, existing)) = self.entries.iter_mut().find(|(k, _)| k == &key) {
            *existing = val;
            return;
        }
        if self.entries.len() >= STATE_MAX {
            self.full = true;
            return;
        }
        self.entries.push((key, val));
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    pub fn load(path: &Path) -> Result<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        let content = fs::read_to_string(path)?;
        let mut st = Self::new();
        for line in content.lines() {
            if let Some((k, v)) = line.split_once('=') {
                let k = k.trim();
                if !k.is_empty() {
                    st.set(k, v.trim());
                }
            }
        }
        Ok(Some(st))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if self.full {
            return Err(CoreError::StateFull);
        }
        let mut out = String::new();
        for (k, v) in &self.entries {
            out.push_str(&format!("{k}={v}\n"));
        }
        let tmp = path.with_extension("state.tmp");
        fs::write(&tmp, out)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn remove(path: &Path) -> Result<()> {
        if path.exists() {
            fs::remove_file(path)?;
        }
        Ok(())
    }
}
