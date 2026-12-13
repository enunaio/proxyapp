//! Platform-independent domain model of proxyapp:
//! profiles, settings, the connection state machine and diagnostics.
//!
//! This crate must stay free of OS-specific code so that the Windows service,
//! a future macOS service and the mobile ports can all share it.

pub mod diagnostics;
pub mod error;
pub mod profile;
pub mod settings;
pub mod state;

pub use error::{CoreError, Result};
pub use profile::{parse_proxy_url, ParsedProxyUrl, ProxyKind, ProxyProfile, Secret};
pub use settings::{Ipv6Mode, Settings, Theme};
pub use state::{ConnectionState, StateMachine, Transition};
