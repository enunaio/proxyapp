//! Carrying the protocol over a Windows named pipe.
//!
//! Messages are one JSON document per line. A line-oriented frame was chosen
//! over a length prefix because the traffic is tiny, the content is text, and
//! a log of the channel is then readable without a decoder.
//!
//! The pipe's access control is the real security boundary of this program.
//! The service runs as LocalSystem; anything that can talk to it can ask for
//! a connection, change settings and lift the lockdown. The descriptor below
//! is what keeps that list down to the machine's own administrators and the
//! person sitting at the console.

use std::io;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

use crate::protocol::MAX_MESSAGE_BYTES;

/// Address of the channel. One per machine; the service is a singleton.
pub const PIPE_NAME: &str = r"\\.\pipe\proxyapp";

/// Who may talk to the service, in SDDL.
///
/// * `SY`  — LocalSystem: the service's own tooling.
/// * `BA`  — the Administrators group: a person who can already change
///   firewall rules by other means, so granting it here adds nothing.
/// * `IU`  — the user logged in at this machine's console, who is the one the
///   interface runs as.
///
/// Deliberately absent: `WD` (everyone), `AN` (anonymous) and `NU` (network),
/// so the channel cannot be reached from another machine at all.
const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error("служба недоступна: {0}")]
    Unavailable(String),

    #[error("канал связи: {0}")]
    Io(#[from] io::Error),

    #[error("непонятный ответ службы: {0}")]
    Protocol(String),

    #[error("служба говорит на версии протокола {theirs}, интерфейс — на {ours}")]
    VersionMismatch { ours: u32, theirs: u32 },
}

pub type Result<T> = std::result::Result<T, IpcError>;

/// Reads one message. `Ok(None)` means the peer hung up normally.
pub async fn read_message<R>(reader: &mut BufReader<R>) -> Result<Option<String>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut line = String::new();
    // `take` caps how much a single message may be, so a peer that never
    // sends a newline cannot make us allocate without limit.
    let mut limited = (&mut *reader).take(MAX_MESSAGE_BYTES as u64);
    let read = limited.read_line(&mut line).await?;
    if read == 0 {
        return Ok(None);
    }
    if read >= MAX_MESSAGE_BYTES && !line.ends_with('\n') {
        return Err(IpcError::Protocol("сообщение слишком длинное".into()));
    }
    Ok(Some(line.trim_end().to_string()))
}

pub async fn write_message<W>(writer: &mut W, message: &str) -> Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    if message.len() > MAX_MESSAGE_BYTES {
        return Err(IpcError::Protocol("ответ слишком длинный".into()));
    }
    writer.write_all(message.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use std::ffi::c_void;
    use std::ptr;

    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

    /// Owns a security descriptor built from SDDL, and frees it on drop.
    pub struct PipeSecurity {
        descriptor: PSECURITY_DESCRIPTOR,
        attributes: SECURITY_ATTRIBUTES,
    }

    impl PipeSecurity {
        pub fn new() -> Result<Self> {
            let sddl: Vec<u16> = PIPE_SDDL
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();

            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(IpcError::Io(io::Error::last_os_error()));
            }

            let attributes = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            };
            Ok(Self {
                descriptor,
                attributes,
            })
        }

        fn as_ptr(&mut self) -> *mut c_void {
            &mut self.attributes as *mut SECURITY_ATTRIBUTES as *mut c_void
        }
    }

    impl Drop for PipeSecurity {
        fn drop(&mut self) {
            if !self.descriptor.is_null() {
                unsafe { LocalFree(self.descriptor) };
                self.descriptor = ptr::null_mut();
            }
        }
    }

    /// Creates the next server instance of the pipe.
    ///
    /// `first` must be true exactly once per service lifetime: it sets
    /// `FILE_FLAG_FIRST_PIPE_INSTANCE`, which makes a second service refuse
    /// to start rather than quietly stealing the name from the first.
    pub fn create_server(name: &str, first: bool) -> Result<NamedPipeServer> {
        let mut security = PipeSecurity::new()?;
        let mut options = ServerOptions::new();
        options
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .in_buffer_size(64 * 1024)
            .out_buffer_size(64 * 1024);

        let server = unsafe { options.create_with_security_attributes_raw(name, security.as_ptr()) }
            .map_err(|e| {
                if e.kind() == io::ErrorKind::PermissionDenied && first {
                    IpcError::Unavailable("служба уже запущена".into())
                } else {
                    IpcError::Io(e)
                }
            })?;
        Ok(server)
    }

    /// Connects to the service, waiting briefly if it is busy.
    pub async fn connect(name: &str) -> Result<NamedPipeClient> {
        // All instances of a named pipe can be momentarily busy between one
        // client leaving and the service creating the next instance; a short
        // retry turns that race into a non-event.
        for _ in 0..20 {
            match ClientOptions::new().open(name) {
                Ok(client) => return Ok(client),
                Err(e) if e.raw_os_error() == Some(231) => {
                    // ERROR_PIPE_BUSY
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Err(IpcError::Unavailable(
                        "служба proxyapp не запущена".into(),
                    ))
                }
                Err(e) => return Err(IpcError::Io(e)),
            }
        }
        Err(IpcError::Unavailable("служба не отвечает".into()))
    }
}

#[cfg(windows)]
pub use windows_impl::{connect, create_server, PipeSecurity};

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    #[tokio::test]
    async fn messages_survive_a_round_trip() {
        let (client, server) = tokio::io::duplex(8192);
        let (read_half, _write_half) = tokio::io::split(server);
        let mut reader = BufReader::new(read_half);
        let (_cr, mut cw) = tokio::io::split(client);

        write_message(&mut cw, r#"{"op":"status"}"#).await.unwrap();
        let got = read_message(&mut reader).await.unwrap();
        assert_eq!(got.as_deref(), Some(r#"{"op":"status"}"#));
    }

    #[tokio::test]
    async fn closed_peer_reads_as_end_of_stream() {
        let (client, server) = tokio::io::duplex(64);
        drop(client);
        let (read_half, _w) = tokio::io::split(server);
        let mut reader = BufReader::new(read_half);
        assert!(read_message(&mut reader).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn an_oversized_message_is_refused_not_buffered() {
        let (client, server) = tokio::io::duplex(1024 * 1024);
        let (read_half, _w) = tokio::io::split(server);
        let mut reader = BufReader::new(read_half);
        let (_cr, mut cw) = tokio::io::split(client);

        // No newline anywhere: a peer trying to make the service allocate
        // until it falls over.
        let flood = "x".repeat(MAX_MESSAGE_BYTES + 1024);
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let _ = cw.write_all(flood.as_bytes()).await;
        });

        let result = read_message(&mut reader).await;
        assert!(result.is_err(), "слишком длинное сообщение было принято");
    }

    #[tokio::test]
    async fn writing_an_oversized_message_is_refused() {
        let (client, _server) = tokio::io::duplex(64);
        let (_r, mut w) = tokio::io::split(client);
        let huge = "y".repeat(MAX_MESSAGE_BYTES + 1);
        assert!(write_message(&mut w, &huge).await.is_err());
    }

    /// The descriptor must parse; a typo in the SDDL would otherwise only
    /// show up when the service tries to start.
    #[cfg(windows)]
    #[test]
    fn pipe_security_descriptor_is_valid() {
        PipeSecurity::new().expect("SDDL не разобран");
    }

    #[cfg(windows)]
    #[test]
    fn descriptor_grants_nothing_to_everyone() {
        // A sanity check on the constant itself: `WD` is "Everyone", and its
        // presence here would open the service to any process on the machine.
        assert!(!PIPE_SDDL.contains(";WD)"));
        assert!(!PIPE_SDDL.contains(";AN)"));
    }
}
