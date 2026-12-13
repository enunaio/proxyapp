//! The boundary between proxyapp and the operating system.
//!
//! Everything that needs a driver, a privileged API or a platform quirk lives
//! behind [`PlatformNetwork`]. The service, the state machine and the UI are
//! written against this trait only, which is what makes a macOS port a matter
//! of adding one implementation rather than rewriting the product.

use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod secrets;

#[cfg(windows)]
pub mod watchdog;
#[cfg(windows)]
pub mod windows;

#[cfg(windows)]
pub use crate::windows::WindowsPlatform as NativePlatform;

#[cfg(not(windows))]
pub mod unsupported;
#[cfg(not(windows))]
pub use crate::unsupported::UnsupportedPlatform as NativePlatform;

pub type Result<T> = std::result::Result<T, PlatformError>;

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("{operation} не выполнена: код {code} ({message})")]
    Os {
        operation: &'static str,
        code: u32,
        message: String,
    },

    #[error("нужны права администратора: {0}")]
    AccessDenied(&'static str),

    #[error("сетевой интерфейс туннеля не найден")]
    TunnelInterfaceMissing,

    #[error("возможность «{0}» на этой платформе пока не реализована")]
    Unsupported(&'static str),

    #[error("ошибка ввода-вывода: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Any,
}

/// A hole that must stay open in the lockdown, because without it the tunnel
/// could never be established in the first place.
///
/// Every entry here is traffic that genuinely leaves the machine outside the
/// tunnel, so the set is kept as small as the protocol allows and is listed
/// verbatim on the diagnostics page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapAllow {
    /// Only this executable may use the hole.
    pub app_path: PathBuf,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub protocol: Protocol,
}

/// Everything the OS needs in order to build the lockdown.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct LockdownPolicy {
    /// Interface the tunnel runs on. `None` during the first moments of a
    /// connection, when the adapter does not exist yet — the lockdown is
    /// still applied, it simply has nothing to permit yet.
    pub tunnel_interface_luid: Option<u64>,
    pub bootstrap: Vec<BootstrapAllow>,
    pub allow_lan: bool,
    pub allow_dhcp: bool,
    /// Block IPv6 wholesale. Off only when the engine tunnels IPv6 itself.
    pub block_ipv6: bool,
    /// Refuse DNS that does not go through the tunnel, including DNS to the
    /// local router, which the local-network exception would otherwise allow.
    pub block_plain_dns: bool,
    /// Also install filters that apply before the filtering service starts at
    /// boot. Strict mode only: it closes the window between power-on and the
    /// moment our service gets a chance to run.
    pub boot_time: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockdownState {
    pub active: bool,
    pub filter_count: u32,
    /// True when the filters survive a reboot, which is what makes the kill
    /// switch independent of this program staying alive.
    pub persistent: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceInfo {
    pub luid: u64,
    pub index: u32,
    pub alias: String,
}

pub trait PlatformNetwork: Send + Sync {
    /// Applies the lockdown. Must be atomic: there may be no instant in which
    /// the old rules are gone and the new ones are not yet in place.
    fn engage_lockdown(&self, policy: &LockdownPolicy) -> Result<()>;

    /// Offers the rule set to the operating system and discards it, to learn
    /// whether it would be accepted without enforcing anything.
    fn validate_lockdown(&self, policy: &LockdownPolicy) -> Result<()>;

    /// Removes every rule this program owns and nothing else.
    fn release_lockdown(&self) -> Result<()>;

    fn lockdown_state(&self) -> Result<LockdownState>;

    /// Finds the tunnel adapter by its alias, if the engine has created it.
    fn find_interface(&self, alias: &str) -> Result<Option<InterfaceInfo>>;

    /// Points the interface at the given resolvers.
    fn set_interface_dns(&self, iface: &InterfaceInfo, servers: &[IpAddr]) -> Result<()>;

    /// Flushes the resolver cache so that answers obtained before the tunnel
    /// came up are not reused afterwards.
    fn flush_dns_cache(&self) -> Result<()>;

    /// Resolvers currently configured on every interface. Used by diagnostics
    /// to notice a resolver that would bypass the tunnel.
    fn system_dns_servers(&self) -> Result<Vec<IpAddr>>;

    fn is_elevated(&self) -> bool;

    /// Bytes in and out on the given interface, for the dashboard counters.
    fn interface_counters(&self, iface: &InterfaceInfo) -> Result<(u64, u64)>;
}
