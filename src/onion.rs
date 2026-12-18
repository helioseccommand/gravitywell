use mesosphere::normalize_host;
use subtle::ConstantTimeEq;

use crate::policy::EgressPolicy;

const ONION_SUFFIX: &str = ".onion";
const ONION_V3_VERSION: u8 = 3;
const ONION_CHECKSUM_SALT: &[u8] = b".onion checksum";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnionClass {
    NotOnion,
    V3,
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnionAccess {
    #[default]
    None,
    Read,
    Authenticated,
}

impl OnionAccess {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read" => Self::Read,
            "authenticated" => Self::Authenticated,
            _ => Self::None,
        }
    }
}

/// Classifies `host` as a valid v3 onion address, an invalid `.onion` address, or not onion.
#[must_use]
pub fn onion_class(host: &str) -> OnionClass {
    let norm = normalize_host(host);
    if norm.is_empty() || !norm.ends_with(ONION_SUFFIX) {
        return OnionClass::NotOnion;
    }
    if onion_identity(&norm).is_some() { OnionClass::V3 } else { OnionClass::Invalid }
}

/// Returns the 56-character lowercase v3 onion service identity when `host` is a valid v3 onion.
#[must_use]
pub fn onion_identity(host: &str) -> Option<String> {
    let norm = normalize_host(host);
    let prefix = norm.strip_suffix(ONION_SUFFIX)?;
    let (id, subdomains) = match prefix.rsplit_once('.') {
        Some((subs, last)) => (last, Some(subs)),
        None => (prefix, None),
    };
    if id.len() != 56 || !id.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7')) {
        return None;
    }
    if let Some(subs) = subdomains {
        for label in subs.split('.') {
            if label.is_empty()
                || label.len() > 63
                || !label.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
            {
                return None;
            }
        }
    }
    if !v3_checksum_ok(id) {
        return None;
    }
    Some(id.to_owned())
}

fn v3_checksum_ok(label: &str) -> bool {
    let Some(raw) = base32_decode_56(label) else {
        return false;
    };
    let Some(&version) = raw.get(34) else {
        return false;
    };
    if version != ONION_V3_VERSION {
        return false;
    }
    let Some(pubkey) = raw.get(0..32) else {
        return false;
    };
    let Some(checksum) = raw.get(32..34) else {
        return false;
    };

    let mut payload = [0u8; 48];
    if let Some(dst) = payload.get_mut(0..15) {
        dst.copy_from_slice(ONION_CHECKSUM_SALT);
    }
    if let Some(dst) = payload.get_mut(15..47) {
        dst.copy_from_slice(pubkey);
    }
    if let Some(slot) = payload.get_mut(47) {
        *slot = version;
    }
    let digest = sha3_256(&payload);
    let Some(expected) = digest.get(0..2) else {
        return false;
    };
    bool::from(checksum.ct_eq(expected))
}

#[must_use]
pub fn onion_permitted(policy: &EgressPolicy, host: &str, tor_enabled: bool) -> bool {
    if !tor_enabled || policy.onion_access == OnionAccess::None {
        return false;
    }
    let Some(identity) = onion_identity(host) else {
        return false;
    };
    if policy.onion_follow_links {
        return true;
    }
    policy.onion_hosts.iter().any(|entry| onion_identity(entry).as_deref() == Some(identity.as_str()))
}

#[must_use]
pub fn tor_clearnet_permitted(policy: &EgressPolicy, host: &str, port: u16, tor_enabled: bool) -> bool {
    if !tor_enabled || port != 443 {
        return false;
    }
    let norm = normalize_host(host);
    if norm.is_empty() {
        return false;
    }
    policy.tor_clearnet_hosts.iter().any(|entry| normalize_host(entry) == norm)
}

#[must_use]
pub fn routes_over_tor(policy: &EgressPolicy, host: &str, port: u16, tor_enabled: bool) -> bool {
    onion_permitted(policy, host, tor_enabled) || tor_clearnet_permitted(policy, host, port, tor_enabled)
}

#[must_use]
pub fn onion_port_exempt(policy: &EgressPolicy, host: &str, port: u16, tor_enabled: bool) -> bool {
    (port == 80 || port == 443) && onion_permitted(policy, host, tor_enabled)
}

fn base32_decode_56(input: &str) -> Option<[u8; 35]> {
    if input.len() != 56 {
        return None;
    }
    let mut out = [0u8; 35];
    let mut out_idx = 0usize;
    let bytes = input.as_bytes();
    for chunk in bytes.chunks_exact(8) {
        let mut vals = [0u8; 8];
        for (slot, &b) in vals.iter_mut().zip(chunk.iter()) {
            *slot = match b {
                b'a'..=b'z' => b.wrapping_sub(b'a'),
                b'A'..=b'Z' => b.wrapping_sub(b'A'),
                b'2'..=b'7' => b.wrapping_sub(b'2').wrapping_add(26),
                _ => return None,
            };
        }
        let [v0, v1, v2, v3, v4, v5, v6, v7] = vals;
        let b0 = (v0 << 3) | (v1 >> 2);
        let b1 = (v1 << 6) | (v2 << 1) | (v3 >> 4);
        let b2 = (v3 << 4) | (v4 >> 1);
        let b3 = (v4 << 7) | (v5 << 2) | (v6 >> 3);
        let b4 = (v6 << 5) | v7;
        for byte in [b0, b1, b2, b3, b4] {
            let slot = out.get_mut(out_idx)?;
            *slot = byte;
            out_idx = out_idx.wrapping_add(1);
        }
    }
    Some(out)
}

/// Pure-Rust FIPS 202 SHA3-256 (rate = 136 bytes, capacity = 64 bytes).
#[must_use]
pub fn sha3_256(input: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut state = [0u64; 25];

    let mut offset = 0usize;
    while input.len().saturating_sub(offset) >= RATE {
        if let Some(block) = input.get(offset..offset.wrapping_add(RATE)) {
            absorb_block(&mut state, block);
            keccak_f1600(&mut state);
        }
        offset = offset.wrapping_add(RATE);
    }

    let mut pad = [0u8; RATE];
    let rem = input.len().saturating_sub(offset);
    if let (Some(dst), Some(src)) = (pad.get_mut(0..rem), input.get(offset..)) {
        dst.copy_from_slice(src);
    }
    if let Some(slot) = pad.get_mut(rem) {
        *slot ^= 0x06;
    }
    if let Some(slot) = pad.get_mut(RATE.wrapping_sub(1)) {
        *slot ^= 0x80;
    }
    absorb_block(&mut state, &pad);
    keccak_f1600(&mut state);

    let mut out = [0u8; 32];
    for (i, lane) in state.iter().take(4).enumerate() {
        let start = i.wrapping_mul(8);
        if let Some(dst) = out.get_mut(start..start.wrapping_add(8)) {
            dst.copy_from_slice(&lane.to_le_bytes());
        }
    }
    out
}

fn absorb_block(state: &mut [u64; 25], block: &[u8]) {
    for (lane, chunk) in state.iter_mut().zip(block.chunks_exact(8)) {
        if let Ok(arr) = <[u8; 8]>::try_from(chunk) {
            *lane ^= u64::from_le_bytes(arr);
        }
    }
}

fn keccak_f1600(a: &mut [u64; 25]) {
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001,
        0x0000_0000_0000_8082,
        0x8000_0000_0000_808A,
        0x8000_0000_8000_8000,
        0x0000_0000_0000_808B,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8009,
        0x0000_0000_0000_008A,
        0x0000_0000_0000_0088,
        0x0000_0000_8000_8009,
        0x0000_0000_8000_000A,
        0x0000_0000_8000_808B,
        0x8000_0000_0000_008B,
        0x8000_0000_0000_8089,
        0x8000_0000_0000_8003,
        0x8000_0000_0000_8002,
        0x8000_0000_0000_0080,
        0x0000_0000_0000_800A,
        0x8000_0000_8000_000A,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8080,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8008,
    ];
    const RHO: [u32; 24] = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
    const PI: [usize; 24] = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];

    for rc in RC {
        let mut c = [0u64; 5];
        for (x, cx) in c.iter_mut().enumerate() {
            let mut v = 0u64;
            for y in 0..5usize {
                v ^= get_u64(a, x.wrapping_add(y.wrapping_mul(5)));
            }
            *cx = v;
        }
        let mut d = [0u64; 5];
        for (x, dx) in d.iter_mut().enumerate() {
            let prev = get_u64(&c, x.wrapping_add(4) % 5);
            let next = get_u64(&c, x.wrapping_add(1) % 5);
            *dx = prev ^ next.rotate_left(1);
        }
        for (i, lane) in a.iter_mut().enumerate() {
            *lane ^= get_u64(&d, i % 5);
        }

        let mut current = get_u64(a, 1);
        for (&idx, &rot) in PI.iter().zip(RHO.iter()) {
            let next = get_u64(a, idx);
            set_u64(a, idx, current.rotate_left(rot));
            current = next;
        }

        for row in 0..5usize {
            let base = row.wrapping_mul(5);
            let t = [
                get_u64(a, base),
                get_u64(a, base.wrapping_add(1)),
                get_u64(a, base.wrapping_add(2)),
                get_u64(a, base.wrapping_add(3)),
                get_u64(a, base.wrapping_add(4)),
            ];
            for x in 0..5usize {
                let a0 = get_u64(&t, x);
                let a1 = get_u64(&t, x.wrapping_add(1) % 5);
                let a2 = get_u64(&t, x.wrapping_add(2) % 5);
                set_u64(a, base.wrapping_add(x), a0 ^ (!a1 & a2));
            }
        }

        let lane0 = get_u64(a, 0) ^ rc;
        set_u64(a, 0, lane0);
    }
}

fn get_u64(slice: &[u64], idx: usize) -> u64 {
    slice.get(idx).copied().unwrap_or(0)
}

fn set_u64(slice: &mut [u64], idx: usize, val: u64) {
    if let Some(slot) = slice.get_mut(idx) {
        *slot = val;
    }
}
