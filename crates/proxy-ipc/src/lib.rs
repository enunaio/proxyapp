//! The channel between the interface and the privileged service.
//!
//! Kept in its own crate so that both ends compile against exactly the same
//! message definitions: a mismatch here would be a security bug, not just a
//! parsing one.

pub mod protocol;
pub mod transport;

pub use protocol::{
    ConnectionStateDto, Request, Response, StatusSnapshot, MAX_MESSAGE_BYTES, PROTOCOL_VERSION,
};
pub use transport::{IpcError, PIPE_NAME};
