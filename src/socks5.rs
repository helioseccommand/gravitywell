use std::fmt;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocksError(pub String);

impl fmt::Display for SocksError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SocksError {}

fn reply_reason(code: u8) -> String {
    match code {
        0x01 => "general SOCKS server failure".to_owned(),
        0x02 => "connection not allowed by ruleset".to_owned(),
        0x03 => "network unreachable".to_owned(),
        0x04 => "host unreachable (hidden service descriptor could not be fetched)".to_owned(),
        0x05 => "connection refused by the destination".to_owned(),
        0x06 => "TTL expired".to_owned(),
        0x07 => "command not supported".to_owned(),
        0x08 => "address type not supported".to_owned(),
        other => format!("SOCKS reply {other:#04x}"),
    }
}

/// Opens a tunnel to `host:port` through a SOCKS5 gateway using `ATYP=3` (domain name)
/// so the name is never resolved locally. `username`/`password` key Tor's `IsolateSOCKSAuth`.
pub fn socks5_connect(
    host: &str,
    port: u16,
    socks_host: &str,
    socks_port: u16,
    username: &str,
    password: &str,
    timeout: Duration,
) -> Result<TcpStream, SocksError> {
    let mut addrs =
        (socks_host, socks_port).to_socket_addrs().map_err(|e| SocksError(format!("tor gateway unreachable: {e}")))?;
    let mut last_err = None;
    let mut stream_opt = None;
    for addr in &mut addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                stream_opt = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let Some(mut stream) = stream_opt else {
        let msg = last_err.map_or_else(|| "no addresses returned".to_owned(), |e| e.to_string());
        return Err(SocksError(format!("tor gateway unreachable: {msg}")));
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    socks5_handshake(&mut stream, host, port, username, password)?;
    let _ = stream.set_read_timeout(None);
    let _ = stream.set_write_timeout(None);
    Ok(stream)
}

fn socks5_handshake(
    stream: &mut TcpStream,
    host: &str,
    port: u16,
    username: &str,
    password: &str,
) -> Result<(), SocksError> {
    let use_auth = !username.is_empty() || !password.is_empty();
    let greeting: &[u8] = if use_auth { &[0x05, 0x02, 0x00, 0x02] } else { &[0x05, 0x01, 0x00] };
    write_and_flush(stream, greeting)?;

    let mut resp = [0u8; 2];
    read_exact_socks(stream, &mut resp)?;
    let [version, method] = resp;
    if version != 0x05 {
        return Err(SocksError(format!("unexpected SOCKS version {version} in greeting")));
    }
    if method == 0xff {
        return Err(SocksError("tor gateway rejected every offered auth method".to_owned()));
    }
    if method == 0x02 {
        if !use_auth {
            return Err(SocksError("tor gateway demanded auth we did not offer".to_owned()));
        }
        let user_bytes = username.as_bytes();
        let pass_bytes = password.as_bytes();
        let Ok(ulen) = u8::try_from(user_bytes.len()) else {
            return Err(SocksError("SOCKS auth credential too long".to_owned()));
        };
        let Ok(plen) = u8::try_from(pass_bytes.len()) else {
            return Err(SocksError("SOCKS auth credential too long".to_owned()));
        };
        let mut auth_msg = Vec::with_capacity(user_bytes.len().saturating_add(pass_bytes.len()).saturating_add(3));
        auth_msg.push(0x01);
        auth_msg.push(ulen);
        auth_msg.extend_from_slice(user_bytes);
        auth_msg.push(plen);
        auth_msg.extend_from_slice(pass_bytes);
        write_and_flush(stream, &auth_msg)?;

        let mut auth_resp = [0u8; 2];
        read_exact_socks(stream, &mut auth_resp)?;
        let [_auth_ver, status] = auth_resp;
        if status != 0x00 {
            return Err(SocksError("tor gateway rejected the run's SOCKS auth".to_owned()));
        }
    } else if method != 0x00 {
        return Err(SocksError(format!("unsupported SOCKS auth method {method}")));
    }

    if !host.is_ascii() {
        return Err(SocksError(format!("cannot encode hostname {host:?}: non-ASCII")));
    }
    let name = host.as_bytes();
    let Ok(nlen) = u8::try_from(name.len()) else {
        return Err(SocksError(format!("hostname {host:?} is not addressable over SOCKS")));
    };
    if nlen == 0 {
        return Err(SocksError(format!("hostname {host:?} is not addressable over SOCKS")));
    }

    let mut req = Vec::with_capacity(name.len().saturating_add(7));
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, nlen]);
    req.extend_from_slice(name);
    req.extend_from_slice(&port.to_be_bytes());
    write_and_flush(stream, &req)?;

    let mut header = [0u8; 4];
    read_exact_socks(stream, &mut header)?;
    let [rver, reply, _rsv, atyp] = header;
    if rver != 0x05 {
        return Err(SocksError(format!("unexpected SOCKS version {rver} in reply")));
    }
    if reply != 0x00 {
        return Err(SocksError(reply_reason(reply)));
    }

    match atyp {
        0x01 => {
            let mut buf = [0u8; 4];
            read_exact_socks(stream, &mut buf)?;
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            read_exact_socks(stream, &mut len_buf)?;
            let mut buf = vec![0u8; usize::from(len_buf[0])];
            read_exact_socks(stream, &mut buf)?;
        }
        0x04 => {
            let mut buf = [0u8; 16];
            read_exact_socks(stream, &mut buf)?;
        }
        other => return Err(SocksError(format!("unsupported address type {other} in reply"))),
    }
    let mut bnd_port = [0u8; 2];
    read_exact_socks(stream, &mut bnd_port)?;
    Ok(())
}

fn write_and_flush(stream: &mut TcpStream, data: &[u8]) -> Result<(), SocksError> {
    stream.write_all(data).map_err(|e| SocksError(format!("tor handshake failed: {e}")))?;
    stream.flush().map_err(|e| SocksError(format!("tor handshake failed: {e}")))
}

fn read_exact_socks(stream: &mut TcpStream, buf: &mut [u8]) -> Result<(), SocksError> {
    stream.read_exact(buf).map_err(|e| SocksError(format!("tor handshake failed: {e}")))
}
