//! Minimal, allocation-bounded inspection of the initial client bytes on an allowlisted
//! `CONNECT` tunnel before forwarding them upstream.
//!
//! Verifies:
//! - TLS `ClientHello` `server_name` (SNI) extension (including across TCP splits and
//!   fragmented TLS handshake records).
//! - Plain-HTTP `Host` header when a client sends an unencrypted HTTP request inside `CONNECT`.
//!
//! Encrypted inner HTTP `Host` headers (and other application-layer payloads inside TLS)
//! cannot be inspected without TLS-terminating MITM, which is outside `gravitywell`'s design.

use mesosphere::normalize_host;

const TLS_HANDSHAKE_TYPE: u8 = 0x16;
const TLS_MAJOR_VERSION: u8 = 0x03;
const TLS_MAX_MINOR_VERSION: u8 = 0x04;
const TLS_HS_CLIENT_HELLO: u8 = 0x01;
const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const TLS_SNI_HOST_NAME: u8 = 0x00;

const MAX_HANDSHAKE_BYTES: usize = 16_384;
const MAX_RAW_INSPECT_BYTES: usize = 20_480;

const HTTP_METHODS: [&[u8]; 9] =
    [b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"PATCH ", b"OPTIONS ", b"TRACE ", b"CONNECT "];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InspectDecision {
    NeedMore,
    Allow,
    Reject(&'static str),
}

#[derive(Debug)]
pub struct TunnelInspector {
    expected_host: String,
    buf: Vec<u8>,
}

impl TunnelInspector {
    #[must_use]
    pub fn new(connect_host: &str) -> Self {
        Self { expected_host: normalize_host(connect_host), buf: Vec::new() }
    }

    /// Feeds newly received client bytes and returns whether inspection needs more data,
    /// allows pass-through, or rejects the tunnel.
    pub fn feed(&mut self, chunk: &[u8]) -> InspectDecision {
        if self.buf.len().saturating_add(chunk.len()) > MAX_RAW_INSPECT_BYTES {
            // If this isn't TLS or HTTP, a large initial chunk (e.g. raw protocol) should pass.
            let combined_prefix_len = 16usize.saturating_sub(self.buf.len()).min(chunk.len());
            if let Some(prefix) = chunk.get(0..combined_prefix_len) {
                self.buf.extend_from_slice(prefix);
            }
            if is_tls_or_prefix(&self.buf) {
                return InspectDecision::Reject("TLS ClientHello exceeds inspection limit");
            }
            if is_http_or_prefix(&self.buf) {
                return InspectDecision::Reject("HTTP header inside CONNECT exceeds inspection limit");
            }
            if let Some(rest) = chunk.get(combined_prefix_len..) {
                self.buf.extend_from_slice(rest);
            }
            return InspectDecision::Allow;
        }
        self.buf.extend_from_slice(chunk);
        if self.buf.is_empty() {
            return InspectDecision::NeedMore;
        }
        if is_tls_or_prefix(&self.buf) {
            return inspect_tls(&self.buf, &self.expected_host);
        }
        if is_http_or_prefix(&self.buf) {
            return inspect_http(&self.buf, &self.expected_host);
        }
        InspectDecision::Allow
    }

    /// Takes all buffered raw wire bytes for verbatim forwarding once [`InspectDecision::Allow`] is returned.
    #[must_use]
    pub fn take_buffer(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }
}

fn is_tls_or_prefix(buf: &[u8]) -> bool {
    match buf.first() {
        Some(&TLS_HANDSHAKE_TYPE) => match buf.get(1) {
            None => true,
            Some(&TLS_MAJOR_VERSION) => match buf.get(2) {
                None => true,
                Some(&minor) => minor <= TLS_MAX_MINOR_VERSION,
            },
            Some(_) => false,
        },
        _ => false,
    }
}

fn is_http_or_prefix(buf: &[u8]) -> bool {
    HTTP_METHODS.iter().any(|m| buf.starts_with(m) || m.starts_with(buf))
}

fn inspect_tls(buf: &[u8], expected_host: &str) -> InspectDecision {
    let mut offset = 0usize;
    let mut handshake = Vec::new();
    let mut target_hs_total: Option<usize> = None;

    loop {
        let Some(rem) = buf.get(offset..) else {
            return InspectDecision::Reject("malformed TLS ClientHello");
        };
        if rem.len() < 5 {
            return InspectDecision::NeedMore;
        }
        let Some(&content_type) = rem.first() else {
            return InspectDecision::NeedMore;
        };
        let Some(&major) = rem.get(1) else {
            return InspectDecision::NeedMore;
        };
        let Some(&minor) = rem.get(2) else {
            return InspectDecision::NeedMore;
        };
        if content_type != TLS_HANDSHAKE_TYPE || major != TLS_MAJOR_VERSION || minor > TLS_MAX_MINOR_VERSION {
            return if offset == 0 {
                InspectDecision::Allow
            } else {
                InspectDecision::Reject("malformed TLS ClientHello")
            };
        }
        let Some(rec_len) = read_u16_be(rem, 3) else {
            return InspectDecision::NeedMore;
        };
        let rec_len = usize::from(rec_len);
        let rec_end = offset.saturating_add(5).saturating_add(rec_len);
        if rec_end > MAX_RAW_INSPECT_BYTES {
            return InspectDecision::Reject("TLS ClientHello exceeds inspection limit");
        }
        if buf.len() < rec_end {
            return InspectDecision::NeedMore;
        }
        let Some(payload) = buf.get(offset.saturating_add(5)..rec_end) else {
            return InspectDecision::Reject("malformed TLS ClientHello");
        };
        handshake.extend_from_slice(payload);
        offset = rec_end;

        if target_hs_total.is_none() && handshake.len() >= 4 {
            let Some(&hs_type) = handshake.first() else {
                return InspectDecision::Reject("malformed TLS ClientHello");
            };
            if hs_type != TLS_HS_CLIENT_HELLO {
                return InspectDecision::Allow;
            }
            let (Some(&b1), Some(&b2), Some(&b3)) = (handshake.get(1), handshake.get(2), handshake.get(3)) else {
                return InspectDecision::Reject("malformed TLS ClientHello");
            };
            let hs_len = (usize::from(b1) << 16) | (usize::from(b2) << 8) | usize::from(b3);
            let total = 4usize.saturating_add(hs_len);
            if total > MAX_HANDSHAKE_BYTES {
                return InspectDecision::Reject("TLS ClientHello exceeds inspection limit");
            }
            target_hs_total = Some(total);
        }

        if let Some(total) = target_hs_total
            && handshake.len() >= total
        {
            let Some(body) = handshake.get(4..total) else {
                return InspectDecision::Reject("malformed TLS ClientHello");
            };
            return check_client_hello_sni(body, expected_host);
        }
        if handshake.len() > MAX_HANDSHAKE_BYTES {
            return InspectDecision::Reject("TLS ClientHello exceeds inspection limit");
        }
    }
}

fn check_client_hello_sni(body: &[u8], expected_host: &str) -> InspectDecision {
    // client_version (2) + random (32)
    let mut pos = 34usize;
    // session_id
    let Some(&sid_len) = body.get(pos) else {
        return InspectDecision::Reject("malformed TLS ClientHello");
    };
    pos = pos.saturating_add(1).saturating_add(usize::from(sid_len));
    // cipher_suites
    let Some(cipher_len) = read_u16_be(body, pos) else {
        return InspectDecision::Reject("malformed TLS ClientHello");
    };
    pos = pos.saturating_add(2).saturating_add(usize::from(cipher_len));
    // compression_methods
    let Some(&comp_len) = body.get(pos) else {
        return InspectDecision::Reject("malformed TLS ClientHello");
    };
    pos = pos.saturating_add(1).saturating_add(usize::from(comp_len));
    if pos > body.len() {
        return InspectDecision::Reject("malformed TLS ClientHello");
    }
    if pos == body.len() {
        return InspectDecision::Allow;
    }
    // extensions
    let Some(ext_total) = read_u16_be(body, pos) else {
        return InspectDecision::Reject("malformed TLS ClientHello");
    };
    pos = pos.saturating_add(2);
    let ext_end = pos.saturating_add(usize::from(ext_total));
    if ext_end > body.len() {
        return InspectDecision::Reject("malformed TLS ClientHello");
    }
    while pos < ext_end {
        let Some(ext_type) = read_u16_be(body, pos) else {
            return InspectDecision::Reject("malformed TLS ClientHello");
        };
        let Some(ext_len) = read_u16_be(body, pos.saturating_add(2)) else {
            return InspectDecision::Reject("malformed TLS ClientHello");
        };
        let data_start = pos.saturating_add(4);
        let data_end = data_start.saturating_add(usize::from(ext_len));
        if data_end > ext_end {
            return InspectDecision::Reject("malformed TLS ClientHello");
        }
        if ext_type == TLS_EXT_SERVER_NAME {
            let Some(ext_data) = body.get(data_start..data_end) else {
                return InspectDecision::Reject("malformed TLS ClientHello");
            };
            if let Some(reason) = check_sni_extension(ext_data, expected_host) {
                return InspectDecision::Reject(reason);
            }
        }
        pos = data_end;
    }
    InspectDecision::Allow
}

fn check_sni_extension(data: &[u8], expected_host: &str) -> Option<&'static str> {
    let Some(list_len) = read_u16_be(data, 0) else {
        return Some("malformed TLS ClientHello");
    };
    let list_end = 2usize.saturating_add(usize::from(list_len));
    if list_end > data.len() {
        return Some("malformed TLS ClientHello");
    }
    let mut pos = 2usize;
    while pos < list_end {
        let Some(&name_type) = data.get(pos) else {
            return Some("malformed TLS ClientHello");
        };
        let Some(name_len) = read_u16_be(data, pos.saturating_add(1)) else {
            return Some("malformed TLS ClientHello");
        };
        let name_start = pos.saturating_add(3);
        let name_end = name_start.saturating_add(usize::from(name_len));
        if name_end > list_end {
            return Some("malformed TLS ClientHello");
        }
        if name_type == TLS_SNI_HOST_NAME {
            let Some(name_bytes) = data.get(name_start..name_end) else {
                return Some("malformed TLS ClientHello");
            };
            let Ok(name) = std::str::from_utf8(name_bytes) else {
                return Some("malformed TLS SNI host");
            };
            if normalize_host(name) != expected_host {
                return Some("TLS SNI does not match CONNECT host");
            }
        }
        pos = name_end;
    }
    None
}

fn inspect_http(buf: &[u8], expected_host: &str) -> InspectDecision {
    if !HTTP_METHODS.iter().any(|m| buf.starts_with(m)) {
        return InspectDecision::NeedMore;
    }
    let head_end = find_subslice(buf, b"\r\n\r\n")
        .map(|i| i.saturating_add(4))
        .or_else(|| find_subslice(buf, b"\n\n").map(|i| i.saturating_add(2)));
    let Some(end) = head_end else {
        return if buf.len() >= MAX_HANDSHAKE_BYTES {
            InspectDecision::Reject("HTTP header inside CONNECT exceeds inspection limit")
        } else {
            InspectDecision::NeedMore
        };
    };
    let Some(head) = buf.get(0..end) else {
        return InspectDecision::Reject("malformed HTTP header inside CONNECT");
    };
    let text = String::from_utf8_lossy(head);
    let mut host_count = 0usize;
    for line in text.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("host") {
            continue;
        }
        host_count = host_count.saturating_add(1);
        if host_count > 1 {
            return InspectDecision::Reject("multiple HTTP Host headers inside CONNECT");
        }
        let host = strip_optional_port(value.trim());
        if !host.is_empty() && normalize_host(host) != expected_host {
            return InspectDecision::Reject("HTTP Host header does not match CONNECT host");
        }
    }
    InspectDecision::Allow
}

fn strip_optional_port(authority: &str) -> &str {
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split_once(']').map_or(authority, |(h, _)| h);
    }
    match authority.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => authority,
    }
}

fn read_u16_be(buf: &[u8], offset: usize) -> Option<u16> {
    let b0 = *buf.get(offset)?;
    let b1 = *buf.get(offset.saturating_add(1))?;
    Some(u16::from_be_bytes([b0, b1]))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}
