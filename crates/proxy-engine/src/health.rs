//! Does the proxy actually work?
//!
//! The probe deliberately talks to the proxy server directly rather than
//! through the tunnel. Two reasons. A check that runs through the tunnel
//! cannot tell "the proxy is down" from "the tunnel is misrouted", and it is
//! needed before the tunnel exists at all — the connection sequence refuses
//! to open the tunnel to traffic until the proxy has answered once.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use proxy_core::{ProxyKind, ProxyProfile, Secret};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::{EngineError, Result};

/// Host the probe asks the proxy to reach. Port 443 on a public resolver:
/// it answers from anywhere and is not blocked by the kind of VPS provider
/// that blocks, say, port 25.
pub const DEFAULT_PROBE_TARGET: (&str, u16) = ("1.1.1.1", 443);

/// Opens a connection through the proxy and reports how long it took.
///
/// Success means the server accepted the credentials and agreed to reach the
/// target. That is a much stronger statement than "the port is open", which
/// is all a plain TCP connect would prove.
pub async fn probe(
    profile: &ProxyProfile,
    password: Option<&Secret>,
    timeout: Duration,
) -> Result<Duration> {
    let started = Instant::now();
    let work = async {
        let mut stream = TcpStream::connect(profile.endpoint())
            .await
            .map_err(|e| EngineError::Probe(format!("сервер не отвечает: {e}")))?;
        stream
            .set_nodelay(true)
            .map_err(|e| EngineError::Probe(e.to_string()))?;

        match profile.kind {
            ProxyKind::Socks5 => {
                socks5_connect(
                    &mut stream,
                    profile.username.as_deref(),
                    password,
                    DEFAULT_PROBE_TARGET.0,
                    DEFAULT_PROBE_TARGET.1,
                )
                .await
            }
            ProxyKind::Http => {
                http_connect(
                    &mut stream,
                    profile.username.as_deref(),
                    password,
                    DEFAULT_PROBE_TARGET.0,
                    DEFAULT_PROBE_TARGET.1,
                )
                .await
            }
        }
    };

    match tokio::time::timeout(timeout, work).await {
        Ok(Ok(())) => Ok(started.elapsed()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(EngineError::Probe(format!(
            "сервер не ответил за {} с",
            timeout.as_secs()
        ))),
    }
}

/// SOCKS5 handshake and CONNECT, per RFC 1928 and RFC 1929.
///
/// Written by hand rather than pulled in as a dependency: it is fifty lines,
/// it is the one place where authentication failure has to be told apart
/// from every other failure, and the error messages have to be ones a person
/// can act on.
async fn socks5_connect(
    stream: &mut TcpStream,
    username: Option<&str>,
    password: Option<&Secret>,
    host: &str,
    port: u16,
) -> Result<()> {
    let authenticating = username.is_some();

    // Greeting: announce "no auth" and "username/password".
    let methods: &[u8] = if authenticating { &[0x00, 0x02] } else { &[0x00] };
    let mut greeting = vec![0x05u8, methods.len() as u8];
    greeting.extend_from_slice(methods);
    write_all(stream, &greeting).await?;

    let mut reply = [0u8; 2];
    read_exact(stream, &mut reply).await?;
    if reply[0] != 0x05 {
        return Err(EngineError::Probe(
            "сервер ответил не по протоколу SOCKS5".into(),
        ));
    }

    match reply[1] {
        0x00 => {}
        0x02 => {
            let user = username.unwrap_or("");
            let pass = password.map(Secret::expose).unwrap_or("");
            if user.len() > 255 || pass.len() > 255 {
                return Err(EngineError::Probe(
                    "имя пользователя или пароль длиннее 255 байт".into(),
                ));
            }
            let mut auth = vec![0x01u8, user.len() as u8];
            auth.extend_from_slice(user.as_bytes());
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass.as_bytes());
            write_all(stream, &auth).await?;

            let mut auth_reply = [0u8; 2];
            read_exact(stream, &mut auth_reply).await?;
            if auth_reply[1] != 0x00 {
                return Err(EngineError::Auth);
            }
        }
        0xFF => {
            return Err(if authenticating {
                EngineError::Probe("сервер отверг предложенный способ авторизации".into())
            } else {
                EngineError::Auth
            })
        }
        other => {
            return Err(EngineError::Probe(format!(
                "сервер выбрал неизвестный способ авторизации: {other}"
            )))
        }
    }

    // CONNECT request.
    let mut request = vec![0x05u8, 0x01, 0x00];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            request.push(0x01);
            request.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            request.push(0x04);
            request.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            request.push(0x03);
            request.push(host.len() as u8);
            request.extend_from_slice(host.as_bytes());
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    write_all(stream, &request).await?;

    let mut head = [0u8; 4];
    read_exact(stream, &mut head).await?;
    if head[1] != 0x00 {
        return Err(EngineError::Probe(socks5_reply_text(head[1]).to_string()));
    }

    // Drain the bound address so the connection is left in a sane state.
    let remaining = match head[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut len = [0u8; 1];
            read_exact(stream, &mut len).await?;
            len[0] as usize + 2
        }
        other => {
            return Err(EngineError::Probe(format!(
                "сервер вернул неизвестный тип адреса: {other}"
            )))
        }
    };
    let mut rest = vec![0u8; remaining];
    read_exact(stream, &mut rest).await?;

    Ok(())
}

fn socks5_reply_text(code: u8) -> &'static str {
    match code {
        0x01 => "сбой на стороне сервера SOCKS5",
        0x02 => "сервер запретил это соединение правилами",
        0x03 => "сеть недоступна со стороны сервера",
        0x04 => "узел недоступен со стороны сервера",
        0x05 => "адресат отказал в соединении",
        0x06 => "истекло время жизни пакета",
        0x07 => "сервер не поддерживает команду CONNECT",
        0x08 => "сервер не поддерживает такой тип адреса",
        _ => "сервер отказал без объяснения",
    }
}

/// HTTP `CONNECT`, for the case where the VPS serves an HTTP proxy.
async fn http_connect(
    stream: &mut TcpStream,
    username: Option<&str>,
    password: Option<&Secret>,
    host: &str,
    port: u16,
) -> Result<()> {
    let mut request = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
    if let Some(user) = username {
        let pass = password.map(Secret::expose).unwrap_or("");
        let token = base64_encode(format!("{user}:{pass}").as_bytes());
        request.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    request.push_str("\r\n");
    write_all(stream, request.as_bytes()).await?;

    let mut buffer = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    // Read until the end of the header block, with a cap so a hostile or
    // broken server cannot make us read forever.
    while buffer.len() < 8192 {
        read_exact(stream, &mut byte).await?;
        buffer.push(byte[0]);
        if buffer.ends_with(b"\r\n\r\n") {
            break;
        }
    }

    let head = String::from_utf8_lossy(&buffer);
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("");

    match status {
        "200" => Ok(()),
        "407" | "401" => Err(EngineError::Auth),
        other => Err(EngineError::Probe(format!(
            "прокси ответил кодом {}",
            if other.is_empty() { "без кода" } else { other }
        ))),
    }
}

fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

async fn write_all(stream: &mut TcpStream, data: &[u8]) -> Result<()> {
    stream
        .write_all(data)
        .await
        .map_err(|e| EngineError::Probe(format!("обрыв при отправке: {e}")))
}

async fn read_exact(stream: &mut TcpStream, buffer: &mut [u8]) -> Result<()> {
    stream
        .read_exact(buffer)
        .await
        .map(|_| ())
        .map_err(|e| EngineError::Probe(format!("обрыв при чтении: {e}")))
}

/// Address the world sees, asked through the proxy.
///
/// Used by diagnostics to answer the question a person actually cares about:
/// is what the internet sees my VPS, or my home connection?
pub async fn public_ip_through_proxy(
    profile: &ProxyProfile,
    password: Option<&Secret>,
    timeout: Duration,
) -> Result<IpAddr> {
    let mut url = format!("{}://", profile.kind.scheme());
    if let Some(user) = &profile.username {
        url.push_str(&urlencode(user));
        if let Some(pass) = password {
            url.push(':');
            url.push_str(&urlencode(pass.expose()));
        }
        url.push('@');
    }
    url.push_str(&profile.endpoint());

    let proxy = reqwest::Proxy::all(&url)
        .map_err(|e| EngineError::Probe(format!("адрес прокси не принят: {e}")))?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(timeout)
        // No redirects: an IP echo service has no business redirecting, and
        // following one would be a way to send the request somewhere else.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| EngineError::Probe(e.to_string()))?;

    let text = client
        .get("https://api.ipify.org")
        .send()
        .await
        .map_err(|e| EngineError::Probe(format!("не удалось узнать внешний адрес: {e}")))?
        .text()
        .await
        .map_err(|e| EngineError::Probe(e.to_string()))?;

    text.trim()
        .parse()
        .map_err(|_| EngineError::Probe(format!("получен не адрес: {}", text.trim())))
}

/// Address the world sees without the proxy, for comparison.
pub async fn public_ip_direct(timeout: Duration) -> Result<IpAddr> {
    let client = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .map_err(|e| EngineError::Probe(e.to_string()))?;
    let text = client
        .get("https://api.ipify.org")
        .send()
        .await
        .map_err(|e| EngineError::Probe(e.to_string()))?
        .text()
        .await
        .map_err(|e| EngineError::Probe(e.to_string()))?;
    text.trim()
        .parse()
        .map_err(|_| EngineError::Probe(format!("получен не адрес: {}", text.trim())))
}

fn urlencode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// An address from the TEST-NET-1 block, reserved for documentation (RFC
/// 5737). Nothing is ever deployed there, so a DNS answer from it can only
/// mean the query was intercepted on the way.
pub const DNS_TRAP_ADDRESS: &str = "192.0.2.1:53";

/// Cloudflare's public resolver over IPv6, used to see whether IPv6 traffic
/// can leave the machine at all.
pub const IPV6_PROBE_ADDRESS: &str = "[2606:4700:4700::1111]:443";

/// Builds a minimal DNS query for `example.com` type A.
///
/// Hand-assembled rather than pulled from a resolver crate: it is twenty
/// bytes of header and name, and a dependency for it would be larger than the
/// code.
fn dns_query(id: u16) -> Vec<u8> {
    let mut packet = Vec::with_capacity(29);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&[0x01, 0x00]); // standard query, recursion desired
    packet.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // one question
    for label in ["example", "com"] {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&[0, 1, 0, 1]); // type A, class IN
    packet
}

/// Whether `reply` answers the query with this id.
fn is_dns_reply(reply: &[u8], id: u16) -> bool {
    reply.len() >= 12 && reply[0..2] == id.to_be_bytes() && reply[2] & 0x80 != 0
}

/// Sends a DNS query to `target` and reports whether anything answered.
async fn dns_answer_from(target: SocketAddr, timeout: Duration) -> bool {
    let Ok(socket) = tokio::net::UdpSocket::bind("0.0.0.0:0").await else {
        return false;
    };
    // The id only has to differ between runs, so the clock will do.
    let id = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(1)
        & 0xFFFF) as u16;
    if socket.send_to(&dns_query(id), target).await.is_err() {
        return false;
    }
    let mut buffer = [0u8; 512];
    match tokio::time::timeout(timeout, socket.recv_from(&mut buffer)).await {
        Ok(Ok((len, _))) => is_dns_reply(&buffer[..len], id),
        _ => false,
    }
}

/// A real DNS-leak measurement.
///
/// Asks a resolver that cannot exist. If the tunnel intercepts DNS, the
/// engine answers the query itself, so a reply arrives even though no such
/// server is there; that proves queries to *any* address are caught, which is
/// exactly what stops a program with a hardcoded resolver from going around
/// the tunnel. No reply means the query went somewhere real, or nowhere.
pub async fn dns_is_intercepted(timeout: Duration) -> bool {
    dns_answer_from(DNS_TRAP_ADDRESS.parse().expect("постоянный адрес"), timeout).await
}

/// A real IPv6 leak measurement: can a connection leave over IPv6 right now?
pub async fn ipv6_can_leave(timeout: Duration) -> bool {
    tcp_reachable(IPV6_PROBE_ADDRESS.parse().expect("постоянный адрес"), timeout).await
}

/// Can this address be reached at all, ignoring the proxy? Used to tell
/// "the network is down" apart from "the proxy is down".
pub async fn tcp_reachable(addr: SocketAddr, timeout: Duration) -> bool {
    tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn profile(port: u16, with_auth: bool) -> ProxyProfile {
        ProxyProfile {
            id: "t".into(),
            name: "t".into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port,
            username: with_auth.then(|| "alice".to_string()),
            has_password: with_auth,
        }
    }

    /// A minimal SOCKS5 server that plays along, so the probe can be tested
    /// without a real proxy anywhere in sight.
    async fn fake_socks5(listener: TcpListener, accept_auth: bool, reply_code: u8) {
        let (mut stream, _) = listener.accept().await.unwrap();

        let mut head = [0u8; 2];
        stream.read_exact(&mut head).await.unwrap();
        let mut methods = vec![0u8; head[1] as usize];
        stream.read_exact(&mut methods).await.unwrap();

        if methods.contains(&0x02) {
            stream.write_all(&[0x05, 0x02]).await.unwrap();
            let mut ulen = [0u8; 2];
            stream.read_exact(&mut ulen).await.unwrap();
            let mut user = vec![0u8; ulen[1] as usize];
            stream.read_exact(&mut user).await.unwrap();
            let mut plen = [0u8; 1];
            stream.read_exact(&mut plen).await.unwrap();
            let mut pass = vec![0u8; plen[0] as usize];
            stream.read_exact(&mut pass).await.unwrap();
            stream
                .write_all(&[0x01, if accept_auth { 0x00 } else { 0x01 }])
                .await
                .unwrap();
            if !accept_auth {
                return;
            }
        } else {
            stream.write_all(&[0x05, 0x00]).await.unwrap();
        }

        let mut request = [0u8; 4];
        stream.read_exact(&mut request).await.unwrap();
        let mut addr = vec![0u8; 4 + 2];
        stream.read_exact(&mut addr).await.unwrap();

        stream
            .write_all(&[0x05, reply_code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn successful_probe() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(fake_socks5(listener, true, 0x00));

        let elapsed = probe(
            &profile(port, true),
            Some(&Secret::new("pw")),
            Duration::from_secs(5),
        )
        .await
        .expect("проба должна пройти");
        assert!(elapsed < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn wrong_password_is_reported_as_such() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(fake_socks5(listener, false, 0x00));

        let err = probe(
            &profile(port, true),
            Some(&Secret::new("неверный")),
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, EngineError::Auth), "получено: {err}");
    }

    #[tokio::test]
    async fn server_refusal_is_explained() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // 0x02: connection not allowed by ruleset.
        tokio::spawn(fake_socks5(listener, true, 0x02));

        let err = probe(
            &profile(port, true),
            Some(&Secret::new("pw")),
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("правилами"), "получено: {err}");
    }

    #[tokio::test]
    async fn unreachable_server_times_out_quickly() {
        // Port 1 on loopback: nothing listens, so the connection is refused
        // at once rather than hanging.
        let err = probe(&profile(1, false), None, Duration::from_secs(3))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("не отвечает"), "получено: {err}");
    }

    #[tokio::test]
    async fn probe_respects_its_deadline() {
        // A listener that accepts and then says nothing at all.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(60)).await;
        });

        let started = Instant::now();
        let err = probe(&profile(port, false), None, Duration::from_millis(600))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("не ответил"));
        assert!(started.elapsed() < Duration::from_secs(3), "проба зависла");
    }

    #[test]
    fn the_dns_query_is_well_formed() {
        let q = dns_query(0xABCD);
        assert_eq!(&q[0..2], &[0xAB, 0xCD]);
        assert_eq!(q[2] & 0x80, 0, "запрос помечен как ответ");
        assert_eq!(&q[4..6], &[0, 1], "ровно один вопрос");
        // 7 "example" 3 "com" 0, then type A and class IN.
        assert_eq!(&q[12..], &[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
    }

    #[test]
    fn only_a_matching_response_counts_as_an_answer() {
        let mut reply = dns_query(0x1234);
        assert!(!is_dns_reply(&reply, 0x1234), "сам запрос принят за ответ");
        reply[2] |= 0x80;
        assert!(is_dns_reply(&reply, 0x1234));
        assert!(!is_dns_reply(&reply, 0x4321), "чужой идентификатор принят");
        assert!(!is_dns_reply(&[0u8; 4], 0), "обрывок принят за ответ");
    }

    #[tokio::test]
    async fn an_answering_server_is_detected() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            if let Ok((len, from)) = server.recv_from(&mut buffer).await {
                let mut reply = buffer[..len].to_vec();
                reply[2] |= 0x80;
                let _ = server.send_to(&reply, from).await;
            }
        });
        assert!(dns_answer_from(addr, Duration::from_secs(2)).await);
    }

    #[tokio::test]
    async fn silence_is_not_an_answer() {
        // Bound but never replying.
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let started = Instant::now();
        assert!(!dns_answer_from(addr, Duration::from_millis(400)).await);
        assert!(started.elapsed() < Duration::from_secs(2), "ожидание не уложилось в срок");
        drop(server);
    }

    #[test]
    fn the_trap_address_is_reserved_documentation_space() {
        // 192.0.2.0/24 is TEST-NET-1: nothing real answers there.
        let addr: SocketAddr = DNS_TRAP_ADDRESS.parse().unwrap();
        match addr.ip() {
            std::net::IpAddr::V4(v4) => assert_eq!(v4.octets()[..3], [192, 0, 2]),
            _ => panic!("ловушка должна быть IPv4"),
        }
    }

    #[test]
    fn base64_matches_known_values() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
    }

    #[test]
    fn urlencoding_escapes_what_matters() {
        assert_eq!(urlencode("abc-123_~."), "abc-123_~.");
        assert_eq!(urlencode("p@ss:word/"), "p%40ss%3Aword%2F");
    }
}
