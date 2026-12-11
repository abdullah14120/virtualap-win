pub mod dhcp;
pub mod dns;
pub mod leases;
pub mod packet;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum DhcpDnsError {
    #[error("[ERROR] Socket/IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("[ERROR] Winsock error code: {0}")]
    Winsock(i32),

    #[error("[ERROR] Core error: {0}")]
    Core(#[from] vap_core::CoreError),

    #[error("[ERROR] {0}")]
    Protocol(String),
}

pub type Result<T> = std::result::Result<T, DhcpDnsError>;
