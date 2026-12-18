use std::collections::BTreeMap;
use std::fmt::Write as _;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::{LogLevel, MAX_RUN_ID_BYTES, log_line};
use crate::policy::{PolicyBlob, escape_host_for_log_bounded};
use crate::redis::RedisStore;

/// Validates `Proxy-Authorization: Basic <base64(run-<id>:<token>)>` against Redis.
#[must_use]
pub fn authenticate(headers: &BTreeMap<String, String>, store: &dyn RedisStore) -> Option<(String, PolicyBlob)> {
    let auth = headers.get("proxy-authorization")?.trim();
    let (scheme, payload) = auth.split_once(char::is_whitespace)?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded_bytes = base64_decode(payload.trim())?;
    let decoded = String::from_utf8_lossy(&decoded_bytes);
    let (username, token) = decoded.split_once(':')?;
    let run_id = username.strip_prefix("run-")?;
    if run_id.is_empty()
        || run_id.len() > MAX_RUN_ID_BYTES
        || run_id.chars().any(|c| c.is_control() || c.is_whitespace())
        || token.is_empty()
    {
        return None;
    }
    let raw_blob = match store.get_policy(run_id) {
        Ok(Some(blob)) => blob,
        Ok(None) => return None,
        Err(err) => {
            let safe_id = escape_host_for_log_bounded(run_id, MAX_RUN_ID_BYTES);
            log_line(LogLevel::Warn, &format!("failed to load policy for run {safe_id}: {err}"));
            return None;
        }
    };
    let blob = PolicyBlob::from_json(&raw_blob).ok()?;
    let provided_hash = sha256_hex(token.as_bytes());
    if !bool::from(provided_hash.as_bytes().ct_eq(blob.token_hash.as_bytes())) {
        return None;
    }
    Some((run_id.to_owned(), blob))
}

#[must_use]
pub fn sha256_hex(input: &[u8]) -> String {
    let digest = Sha256::digest(input);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut cleaned = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if !b.is_ascii_whitespace() {
            cleaned.push(b);
        }
    }
    if cleaned.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity((cleaned.len() / 4).saturating_mul(3));
    let mut chunks = cleaned.chunks_exact(4).peekable();
    while let Some(chunk) = chunks.next() {
        let is_last = chunks.peek().is_none();
        let [c0, c1, c2, c3] = [*chunk.first()?, *chunk.get(1)?, *chunk.get(2)?, *chunk.get(3)?];
        let v0 = b64_val(c0)?;
        let v1 = b64_val(c1)?;
        out.push((v0 << 2) | (v1 >> 4));
        if c2 == b'=' {
            if c3 != b'=' || !is_last {
                return None;
            }
        } else {
            let v2 = b64_val(c2)?;
            out.push((v1 << 4) | (v2 >> 2));
            if c3 == b'=' {
                if !is_last {
                    return None;
                }
            } else {
                let v3 = b64_val(c3)?;
                out.push((v2 << 6) | v3);
            }
        }
    }
    Some(out)
}

const fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b.wrapping_sub(b'A')),
        b'a'..=b'z' => Some(b.wrapping_sub(b'a').wrapping_add(26)),
        b'0'..=b'9' => Some(b.wrapping_sub(b'0').wrapping_add(52)),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}
