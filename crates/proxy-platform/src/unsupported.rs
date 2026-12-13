//! Placeholder implementation for platforms that have no backend yet.
//!
//! It exists so the workspace builds and the tests run on a developer machine
//! that is not Windows. Every call fails loudly; nothing pretends to work.

use std::net::IpAddr;

use crate::{
    InterfaceInfo, LockdownPolicy, LockdownState, PlatformError, PlatformNetwork, Result,
};

#[derive(Debug, Default)]
pub struct UnsupportedPlatform;

impl UnsupportedPlatform {
    pub fn new() -> Self {
        Self
    }
}

impl PlatformNetwork for UnsupportedPlatform {
    fn engage_lockdown(&self, _policy: &LockdownPolicy) -> Result<()> {
        Err(PlatformError::Unsupported("блокировка трафика"))
    }
    fn validate_lockdown(&self, _policy: &LockdownPolicy) -> Result<()> {
        Err(PlatformError::Unsupported("проверка правил блокировки"))
    }
    fn release_lockdown(&self) -> Result<()> {
        Err(PlatformError::Unsupported("снятие блокировки"))
    }
    fn lockdown_state(&self) -> Result<LockdownState> {
        Err(PlatformError::Unsupported("состояние блокировки"))
    }
    fn find_interface(&self, _alias: &str) -> Result<Option<InterfaceInfo>> {
        Err(PlatformError::Unsupported("поиск интерфейса"))
    }
    fn set_interface_dns(&self, _iface: &InterfaceInfo, _servers: &[IpAddr]) -> Result<()> {
        Err(PlatformError::Unsupported("настройка DNS"))
    }
    fn flush_dns_cache(&self) -> Result<()> {
        Err(PlatformError::Unsupported("сброс кеша DNS"))
    }
    fn system_dns_servers(&self) -> Result<Vec<IpAddr>> {
        Err(PlatformError::Unsupported("опрос DNS-серверов"))
    }
    fn is_elevated(&self) -> bool {
        false
    }
    fn interface_counters(&self, _iface: &InterfaceInfo) -> Result<(u64, u64)> {
        Err(PlatformError::Unsupported("счётчики интерфейса"))
    }
}
