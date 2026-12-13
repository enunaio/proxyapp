//! Talking to the privileged service.
//!
//! One connection per request. A long-lived connection would be marginally
//! faster, but it would also have to be re-established after every service
//! restart, and a stale handle is the kind of thing that makes an interface
//! show "connected" for a service that is no longer running. Opening a pipe
//! costs well under a millisecond, and a failure to open one is itself the
//! honest answer to "is the service there?".

use proxy_ipc::protocol::{Request, Response, PROTOCOL_VERSION};
use proxy_ipc::transport::{self, PIPE_NAME};
use tokio::io::BufReader;

/// Sends one request and returns the answer.
///
/// Errors come back as plain Russian text, because every one of them ends up
/// in front of a person. None of them ever carries a credential: the request
/// is not echoed back on failure.
pub async fn call(request: Request) -> Result<Response, String> {
    let client = transport::connect(PIPE_NAME).await.map_err(|e| {
        format!(
            "{e}\n\nСлужба proxyapp не отвечает. Проверьте, запущена ли она: \
             «Службы» → proxyapp."
        )
    })?;

    let (read_half, mut write_half) = tokio::io::split(client);
    let mut reader = BufReader::new(read_half);

    send(&mut write_half, &Request::Hello {
        version: PROTOCOL_VERSION,
    })
    .await?;

    match receive(&mut reader).await? {
        Response::Hello { version, .. } if version == PROTOCOL_VERSION => {}
        Response::Hello { version, .. } => {
            return Err(format!(
                "Служба говорит на версии протокола {version}, интерфейс — на \
                 {PROTOCOL_VERSION}. Обновите программу целиком."
            ))
        }
        Response::Error { message } => return Err(message),
        _ => return Err("Служба ответила не тем на приветствие.".into()),
    }

    send(&mut write_half, &request).await?;
    receive(&mut reader).await
}

/// Opens a connection purely to read the service's greeting.
///
/// Returns the service and engine versions, which the interface shows on the
/// diagnostics page and uses to tell "no service" apart from "wrong version".
pub async fn handshake() -> Result<(String, Option<String>), String> {
    let client = transport::connect(PIPE_NAME)
        .await
        .map_err(|e| e.to_string())?;
    let (read_half, mut write_half) = tokio::io::split(client);
    let mut reader = BufReader::new(read_half);

    send(&mut write_half, &Request::Hello {
        version: PROTOCOL_VERSION,
    })
    .await?;

    match receive(&mut reader).await? {
        Response::Hello {
            version,
            service_version,
            engine_version,
        } => {
            if version != PROTOCOL_VERSION {
                return Err(format!(
                    "Служба говорит на версии протокола {version}, интерфейс — на \
                     {PROTOCOL_VERSION}. Обновите программу целиком."
                ));
            }
            Ok((service_version, engine_version))
        }
        Response::Error { message } => Err(message),
        _ => Err("Служба ответила не тем на приветствие.".into()),
    }
}

/// Like [`call`], but turns an error response into an `Err` as well, so the
/// caller only has to deal with one failure path.
pub async fn call_ok(request: Request) -> Result<Response, String> {
    match call(request).await? {
        Response::Error { message } => Err(message),
        other => Ok(other),
    }
}

async fn send<W>(writer: &mut W, request: &Request) -> Result<(), String>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let text = serde_json::to_string(request).map_err(|e| e.to_string())?;
    transport::write_message(writer, &text)
        .await
        .map_err(|e| e.to_string())
}

async fn receive<R>(reader: &mut BufReader<R>) -> Result<Response, String>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let line = transport::read_message(reader)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Служба закрыла соединение.".to_string())?;
    serde_json::from_str(&line).map_err(|e| format!("Ответ службы не разобран: {e}"))
}
