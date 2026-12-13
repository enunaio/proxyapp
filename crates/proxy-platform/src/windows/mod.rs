//! Windows implementation of [`crate::PlatformNetwork`].

use std::net::IpAddr;

use crate::{
    InterfaceInfo, LockdownPolicy, LockdownState, PlatformNetwork, Result,
};

pub mod iface;
pub mod wfp;

#[derive(Debug, Default)]
pub struct WindowsPlatform;

impl WindowsPlatform {
    pub fn new() -> Self {
        Self
    }
}

impl PlatformNetwork for WindowsPlatform {
    fn engage_lockdown(&self, policy: &LockdownPolicy) -> Result<()> {
        wfp::engage(policy)
    }

    fn validate_lockdown(&self, policy: &LockdownPolicy) -> Result<()> {
        wfp::validate(policy)
    }

    fn release_lockdown(&self) -> Result<()> {
        wfp::release()
    }

    fn lockdown_state(&self) -> Result<LockdownState> {
        wfp::state()
    }

    fn find_interface(&self, alias: &str) -> Result<Option<InterfaceInfo>> {
        iface::find_by_alias(alias)
    }

    fn set_interface_dns(&self, iface: &InterfaceInfo, servers: &[IpAddr]) -> Result<()> {
        iface::set_dns(iface.luid, servers)
    }

    fn flush_dns_cache(&self) -> Result<()> {
        iface::flush_dns_cache()
    }

    fn system_dns_servers(&self) -> Result<Vec<IpAddr>> {
        iface::system_dns_servers()
    }

    fn is_elevated(&self) -> bool {
        iface::is_elevated()
    }

    fn interface_counters(&self, iface: &InterfaceInfo) -> Result<(u64, u64)> {
        iface::counters(iface.luid)
    }
}
