use std::fs;
use std::path::{Path, PathBuf};
use crate::Result;

/// مسارات العمل الافتراضية تحت %ProgramData%\VirtualAP
#[derive(Debug, Clone)]
pub struct VapPaths {
    pub base_dir: PathBuf,
    pub run_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub ap_conf: PathBuf,
    pub run_state: PathBuf,
    pub blocklist: PathBuf,
    pub allowlist: PathBuf,
    pub allow_only: PathBuf,
    pub ap_log: PathBuf,
}

impl VapPaths {
    pub fn default_system() -> Self {
        let base = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("VirtualAP");
        Self::from_base(base)
    }

    pub fn from_base(base_dir: impl AsRef<Path>) -> Self {
        let base_dir = base_dir.as_ref().to_path_buf();
        let run_dir = base_dir.join("run");
        let logs_dir = base_dir.join("logs");

        Self {
            ap_conf: base_dir.join("ap.conf"),
            run_state: run_dir.join("run.state"),
            blocklist: base_dir.join("blocklist"),
            allowlist: base_dir.join("allowlist"),
            allow_only: base_dir.join("allow_only"),
            ap_log: logs_dir.join("ap.log"),
            base_dir,
            run_dir,
            logs_dir,
        }
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        fs::create_dir_all(&self.base_dir)?;
        fs::create_dir_all(&self.run_dir)?;
        fs::create_dir_all(&self.logs_dir)?;
        Ok(())
    }
}
