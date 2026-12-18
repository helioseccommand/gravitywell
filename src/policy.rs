use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};

use mesosphere::{embedded_ipv4, hard_denied, match_domain_pattern, normalize_host};
use serde_json::Value;

use crate::config::{Config, LogLevel, log_line};
use crate::onion::{OnionAccess, OnionClass, onion_class, routes_over_tor};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4 { net: u32, prefix: u8 },
    V6 { net: u128, prefix: u8 },
}

impl IpCidr {
    /// Parses a CIDR (or bare IP, treated as `/32` or `/128`) with host bits masked off (`strict=false`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        let (addr_str, prefix_opt) = match s.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim())),
            None => (s, None),
        };
        let ip: IpAddr = addr_str.parse().ok()?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix = match prefix_opt {
                    Some(p) => p.parse::<u8>().ok()?,
                    None => 32,
                };
                if prefix > 32 {
                    return None;
                }
                let mask = v4_mask(prefix);
                Some(Self::V4 { net: u32::from(v4) & mask, prefix })
            }
            IpAddr::V6(v6) => {
                let prefix = match prefix_opt {
                    Some(p) => p.parse::<u8>().ok()?,
                    None => 128,
                };
                if prefix > 128 {
                    return None;
                }
                let mask = v6_mask(prefix);
                Some(Self::V6 { net: u128::from(v6) & mask, prefix })
            }
        }
    }

    #[must_use]
    pub fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { net, prefix }, IpAddr::V4(v4)) => (u32::from(v4) & v4_mask(prefix)) == net,
            (Self::V6 { net, prefix }, IpAddr::V6(v6)) => (u128::from(v6) & v6_mask(prefix)) == net,
            _ => false,
        }
    }
}

const fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 { 0 } else { u32::MAX.wrapping_shl(32u32.wrapping_sub(prefix as u32)) }
}

const fn v6_mask(prefix: u8) -> u128 {
    if prefix == 0 { 0 } else { u128::MAX.wrapping_shl(128u32.wrapping_sub(prefix as u32)) }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PolicyMode {
    #[default]
    Allowlist,
    PublicOnly,
    DenyAll,
}

impl PolicyMode {
    fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "public_only" => Self::PublicOnly,
            "deny_all" => Self::DenyAll,
            _ => Self::Allowlist,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InternalAllow {
    pub host: String,
    pub port: u16,
    pub cidrs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct EgressPolicy {
    pub mode: PolicyMode,
    pub allowed_domains: Vec<String>,
    pub allowed_cidrs: Vec<String>,
    pub denied_cidrs: Vec<String>,
    pub allowed_schemes: Vec<String>,
    pub schemes_restricted: bool,
    pub allowed_ports: Vec<u16>,
    pub ports_restricted: bool,
    pub block_private_ips: bool,
    pub internal_allow: Vec<InternalAllow>,
    pub onion_access: OnionAccess,
    pub onion_hosts: Vec<String>,
    pub onion_follow_links: bool,
    pub tor_clearnet_hosts: Vec<String>,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            mode: PolicyMode::Allowlist,
            allowed_domains: Vec::new(),
            allowed_cidrs: Vec::new(),
            denied_cidrs: Vec::new(),
            allowed_schemes: Vec::new(),
            schemes_restricted: false,
            allowed_ports: Vec::new(),
            ports_restricted: false,
            block_private_ips: true,
            internal_allow: Vec::new(),
            onion_access: OnionAccess::None,
            onion_hosts: Vec::new(),
            onion_follow_links: false,
            tor_clearnet_hosts: Vec::new(),
        }
    }
}

impl EgressPolicy {
    #[must_use]
    pub fn allows_scheme(&self, scheme: &str) -> bool {
        if !self.schemes_restricted && self.allowed_schemes.is_empty() {
            return true;
        }
        self.allowed_schemes.iter().any(|s| s.eq_ignore_ascii_case(scheme))
    }

    #[must_use]
    pub fn allows_port(&self, port: u16) -> bool {
        if !self.ports_restricted && self.allowed_ports.is_empty() {
            return true;
        }
        self.allowed_ports.contains(&port)
    }

    #[must_use]
    pub fn from_value(value: &Value) -> Self {
        let Some(obj) = value.as_object() else {
            return Self::default();
        };
        let mode = obj.get("mode").and_then(Value::as_str).map_or(PolicyMode::Allowlist, PolicyMode::parse);
        let allowed_domains = string_array(obj.get("allowed_domains"));
        let allowed_cidrs = string_array(obj.get("allowed_cidrs"));
        let denied_cidrs = string_array(obj.get("denied_cidrs"));
        let raw_schemes = obj.get("allowed_schemes").and_then(Value::as_array);
        let schemes_restricted = raw_schemes.is_some_and(|arr| !arr.is_empty());
        let allowed_schemes = string_array(obj.get("allowed_schemes"));
        let raw_ports = obj.get("allowed_ports").and_then(Value::as_array);
        let ports_restricted = raw_ports.is_some_and(|arr| !arr.is_empty());
        let allowed_ports = raw_ports.map(|arr| arr.iter().filter_map(value_to_u16).collect()).unwrap_or_default();
        let block_private_ips = obj.get("block_private_ips").and_then(Value::as_bool).unwrap_or(true);
        let internal_allow = obj
            .get("internal_allow")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(parse_internal_allow_entry).collect())
            .unwrap_or_default();
        let onion_access =
            obj.get("onion_access").and_then(Value::as_str).map_or(OnionAccess::None, OnionAccess::parse);
        let onion_hosts = string_array(obj.get("onion_hosts"))
            .into_iter()
            .map(|h| normalize_host(&h))
            .filter(|h| onion_class(h) == OnionClass::V3)
            .collect();
        let onion_follow_links = obj.get("onion_follow_links").and_then(Value::as_bool).unwrap_or(false);
        let tor_clearnet_hosts = string_array(obj.get("tor_clearnet_hosts"));

        Self {
            mode,
            allowed_domains,
            allowed_cidrs,
            denied_cidrs,
            allowed_schemes,
            schemes_restricted,
            allowed_ports,
            ports_restricted,
            block_private_ips,
            internal_allow,
            onion_access,
            onion_hosts,
            onion_follow_links,
            tor_clearnet_hosts,
        }
    }
}

fn string_array(value: Option<&Value>) -> Vec<String> {
    let Some(arr) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|v| match v {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .collect()
}

fn value_to_u16(value: &Value) -> Option<u16> {
    if let Some(n) = value.as_u64() {
        return u16::try_from(n).ok();
    }
    value.as_str().and_then(|s| s.trim().parse::<u16>().ok())
}

fn parse_internal_allow_entry(value: &Value) -> Option<InternalAllow> {
    let obj = value.as_object()?;
    let host = obj.get("host").and_then(Value::as_str).unwrap_or("").to_owned();
    let port = obj.get("port").and_then(Value::as_u64).and_then(|n| u16::try_from(n).ok())?;
    let cidrs = string_array(obj.get("cidrs"));
    Some(InternalAllow { host, port, cidrs })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyBlob {
    pub token_hash: String,
    pub max_egress_bytes: Option<u64>,
    pub policy: EgressPolicy,
}

impl PolicyBlob {
    pub fn from_json(raw: &str) -> Result<Self, String> {
        let val: Value = serde_json::from_str(raw).map_err(|e| format!("invalid policy JSON: {e}"))?;
        let obj = val.as_object().ok_or_else(|| "policy blob is not a JSON object".to_owned())?;
        let token_hash = obj.get("token_hash").and_then(Value::as_str).unwrap_or("").to_owned();
        let max_egress_bytes = obj.get("max_egress_bytes").and_then(|v| {
            if let Some(n) = v.as_u64() {
                Some(n)
            } else if v.as_i64().is_some_and(|n| n < 0) {
                Some(0)
            } else {
                None
            }
        });
        let policy = obj.get("policy").map(EgressPolicy::from_value).unwrap_or_default();
        Ok(Self { token_hash, max_egress_bytes, policy })
    }
}

const MAX_DNS_NAME_BYTES: usize = 253;
const MAX_DNS_LABEL_BYTES: usize = 63;

/// Validates that `host` is either a dot-separated ASCII hostname (optional trailing dot,
/// RFC 1035/1123 length limits) or an IP literal without zone indices, NUL bytes, or control characters.
#[must_use]
pub fn valid_target_host(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if !trimmed.is_empty()
        && trimmed.len() <= MAX_DNS_NAME_BYTES
        && trimmed.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= MAX_DNS_LABEL_BYTES
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
    {
        return true;
    }
    if host.len() > 45 || !host.bytes().all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.') {
        return false;
    }
    host.parse::<IpAddr>().is_ok()
}

/// Escapes control and non-ASCII bytes in Python `unicode_escape` style for safe audit logging.
#[must_use]
pub fn escape_host_for_log(host: &str) -> String {
    escape_host_for_log_bounded(host, usize::MAX)
}

/// Escapes control and non-ASCII bytes in Python `unicode_escape` style, capping output at
/// `max_bytes` (with a trailing `...` when truncated) without allocating proportional to unbounded input.
#[must_use]
pub fn escape_host_for_log_bounded(host: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(host.len().min(max_bytes));
    let mut token = String::with_capacity(10);
    for ch in host.chars() {
        token.clear();
        match ch {
            '\\' => token.push_str("\\\\"),
            '\t' => token.push_str("\\t"),
            '\n' => token.push_str("\\n"),
            '\r' => token.push_str("\\r"),
            ' '..='~' => token.push(ch),
            c if u32::from(c) <= 0xff => {
                let _ = write!(token, "\\x{:02x}", u32::from(c));
            }
            c if u32::from(c) <= 0xffff => {
                let _ = write!(token, "\\u{:04x}", u32::from(c));
            }
            c => {
                let _ = write!(token, "\\U{:08x}", u32::from(c));
            }
        }
        if out.len().saturating_add(token.len()) > max_bytes {
            let suffix = "...";
            if max_bytes >= suffix.len() {
                let keep = out.floor_char_boundary(max_bytes.saturating_sub(suffix.len()));
                out.truncate(keep);
                out.push_str(suffix);
            } else {
                out.clear();
            }
            break;
        }
        out.push_str(&token);
    }
    out
}

/// Returns the literal address plus any embedded IPv4 address (IPv4-mapped, compatible,
/// 6to4, NAT64, or Teredo client address).
#[must_use]
pub fn canonical_addresses(ip: IpAddr) -> ([IpAddr; 2], usize) {
    match ip {
        IpAddr::V4(_) => ([ip, ip], 1),
        IpAddr::V6(v6) => {
            if let Some(v4) = embedded_ipv4(v6).or_else(|| teredo_client_v4(v6)) {
                ([ip, IpAddr::V4(v4)], 2)
            } else {
                ([ip, ip], 1)
            }
        }
    }
}

fn teredo_client_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let [s0, s1, _, _, _, _, s6, s7] = v6.segments();
    if s0 == 0x2001 && s1 == 0x0000 {
        let raw = (u32::from(s6) << 16) | u32::from(s7);
        return Some(Ipv4Addr::from(!raw));
    }
    None
}

#[must_use]
pub fn is_hard_denied(ip: IpAddr) -> bool {
    let (addrs, len) = canonical_addresses(ip);
    for candidate in addrs.iter().take(len) {
        if hard_denied(&candidate.to_string()) {
            return true;
        }
    }
    false
}

#[must_use]
pub fn platform_reserved_address(ip: IpAddr, deny_cidrs: &[IpCidr]) -> bool {
    if deny_cidrs.is_empty() {
        return false;
    }
    let (addrs, len) = canonical_addresses(ip);
    addrs.iter().take(len).any(|candidate| deny_cidrs.iter().any(|cidr| cidr.contains(*candidate)))
}

/// Matches Python 3.13 `ipaddress.is_global` (plus rejecting multicast/unspecified/reserved).
#[must_use]
pub fn is_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_global_v4(v4),
        IpAddr::V6(v6) => is_global_v6(v6),
    }
}

fn is_global_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, d] = v4.octets();
    // 0.0.0.0/8 ("this network")
    if a == 0 {
        return false;
    }
    // 10.0.0.0/8, 127.0.0.0/8
    if a == 10 || a == 127 {
        return false;
    }
    // 100.64.0.0/10 (CGNAT / shared address space)
    if a == 100 && (b & 0xc0) == 64 {
        return false;
    }
    // 169.254.0.0/16 (link-local)
    if a == 169 && b == 254 {
        return false;
    }
    // 172.16.0.0/12 (private)
    if a == 172 && (b & 0xf0) == 16 {
        return false;
    }
    // 192.0.0.0/24 (IETF protocol assignments; 192.0.0.9 and .10 are globally reachable)
    if a == 192 && b == 0 && c == 0 {
        return d == 9 || d == 10;
    }
    // 192.0.2.0/24 (TEST-NET-1), 192.168.0.0/16 (private)
    if (a == 192 && b == 0 && c == 2) || (a == 192 && b == 168) {
        return false;
    }
    // 198.18.0.0/15 (benchmarking), 198.51.100.0/24 (TEST-NET-2)
    if (a == 198 && (b == 18 || b == 19)) || (a == 198 && b == 51 && c == 100) {
        return false;
    }
    // 203.0.113.0/24 (TEST-NET-3)
    if a == 203 && b == 0 && c == 113 {
        return false;
    }
    // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved + broadcast)
    a < 224
}

fn is_global_v6(v6: Ipv6Addr) -> bool {
    let [s0, s1, s2, s3, s4, s5, s6, s7] = v6.segments();
    // ::/128, ::1/128
    if v6.is_unspecified() || v6.is_loopback() {
        return false;
    }
    // ::ffff:0:0/96 (IPv4-mapped)
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0xffff {
        return false;
    }
    // 64:ff9b:1::/48 (NAT64 local-use)
    if s0 == 0x0064 && s1 == 0xff9b && s2 == 0x0001 {
        return false;
    }
    // 100::/64 (discard-only)
    if s0 == 0x0100 && s1 == 0 && s2 == 0 && s3 == 0 {
        return false;
    }
    // 2001::/23 (IETF protocol assignments) with globally-reachable exceptions
    if s0 == 0x2001 && s1 < 0x0200 {
        // 2001:1::1/128, 2001:1::2/128
        if s1 == 1 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 && s6 == 0 && (s7 == 1 || s7 == 2) {
            return true;
        }
        // 2001:3::/32 (AMT), 2001:4:112::/48 (AS112-v6)
        if s1 == 3 || (s1 == 4 && s2 == 0x0112) {
            return true;
        }
        // 2001:20::/28, 2001:30::/28 (ORCHIDv2 / Drone Remote ID)
        if (s1 & 0xfff0) == 0x0020 || (s1 & 0xfff0) == 0x0030 {
            return true;
        }
        return false;
    }
    // 2001:db8::/32 (documentation), 2002::/16 (6to4), 5f00::/16 (SRv6)
    if (s0 == 0x2001 && s1 == 0x0db8) || s0 == 0x2002 || s0 == 0x5f00 {
        return false;
    }
    // fc00::/7 (ULA), fe80::/10 (link-local), ff00::/8 (multicast)
    if (s0 & 0xfe00) == 0xfc00 || (s0 & 0xffc0) == 0xfe80 || (s0 & 0xff00) == 0xff00 {
        return false;
    }
    true
}

#[must_use]
pub fn match_domain(policy: &EgressPolicy, host: &str) -> bool {
    match policy.mode {
        PolicyMode::PublicOnly => true,
        PolicyMode::DenyAll => false,
        PolicyMode::Allowlist => policy.allowed_domains.iter().any(|entry| match_domain_pattern(entry, host)),
    }
}

#[must_use]
pub fn check_ip(policy: &EgressPolicy, raw_ip: &str, domain_matched: bool, platform_deny: &[IpCidr]) -> bool {
    let Ok(ip) = raw_ip.trim().parse::<IpAddr>() else {
        return false;
    };
    check_ip_addr(policy, ip, domain_matched, platform_deny)
}

#[must_use]
pub fn check_ip_addr(policy: &EgressPolicy, ip: IpAddr, domain_matched: bool, platform_deny: &[IpCidr]) -> bool {
    if is_hard_denied(ip) || platform_reserved_address(ip, platform_deny) {
        return false;
    }
    let (addrs, len) = canonical_addresses(ip);
    let candidates = addrs.get(0..len).unwrap_or(&[]);

    for cidr in &policy.allowed_cidrs {
        if let Some(net) = IpCidr::parse(cidr)
            && candidates.iter().any(|c| net.contains(*c))
        {
            return true;
        }
    }
    for cidr in &policy.denied_cidrs {
        if let Some(net) = IpCidr::parse(cidr)
            && candidates.iter().any(|c| net.contains(*c))
        {
            return false;
        }
    }
    if policy.block_private_ips {
        let non_global = match ip {
            IpAddr::V6(v6) => {
                if let Some(v4) = ipv4_mapped(v6) {
                    !is_global_v4(v4)
                } else {
                    candidates.iter().any(|c| !is_global_ip(*c))
                }
            }
            IpAddr::V4(v4) => !is_global_v4(v4),
        };
        if non_global {
            return false;
        }
    }
    domain_matched || policy.mode == PolicyMode::PublicOnly
}

fn ipv4_mapped(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let [s0, s1, s2, s3, s4, s5, s6, s7] = v6.segments();
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0xffff {
        Some(Ipv4Addr::from((u32::from(s6) << 16) | u32::from(s7)))
    } else {
        None
    }
}

#[must_use]
pub fn match_internal_allow<'a>(policy: &'a EgressPolicy, host: &str, port: u16) -> Option<&'a InternalAllow> {
    let norm = normalize_host(host);
    if norm.is_empty() {
        return None;
    }
    policy.internal_allow.iter().find(|entry| normalize_host(&entry.host) == norm && entry.port == port)
}

pub trait Resolver: Send + Sync {
    fn resolve(&self, host: &str, port: u16) -> Vec<IpAddr>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve(&self, host: &str, port: u16) -> Vec<IpAddr> {
        if onion_class(host) != OnionClass::NotOnion {
            log_line(LogLevel::Error, &format!("refusing to resolve onion name {host:?}"));
            return Vec::new();
        }
        if !valid_target_host(host) {
            log_line(LogLevel::Error, &format!("refusing to resolve malformed host {host:?}"));
            return Vec::new();
        }
        let Ok(iter) = (host, port).to_socket_addrs() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for addr in iter {
            let ip = addr.ip();
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedTarget {
    Direct(IpAddr),
    Tor,
}

/// Resolves an internal platform grant; every record must land inside the grant's CIDRs
/// and outside the hard-deny floor (exempt from `AGENT_PLATFORM_DENY_CIDRS`).
pub fn resolve_internal(
    grant: &InternalAllow,
    host: &str,
    port: u16,
    resolver: &dyn Resolver,
) -> Result<(IpAddr, &'static str), String> {
    if grant.cidrs.is_empty() {
        return Err("internal grant carries no CIDR bound".to_owned());
    }
    let networks: Vec<IpCidr> = grant.cidrs.iter().filter_map(|c| IpCidr::parse(c)).collect();
    if networks.is_empty() {
        return Err("internal grant carries no valid CIDR bound".to_owned());
    }
    let ips = resolver.resolve(host, port);
    let Some(&first) = ips.first() else {
        return Err(format!("cannot resolve '{host}'"));
    };
    for ip in ips {
        if is_hard_denied(ip) {
            return Err(format!("'{host}' resolved to hard-denied address {ip}"));
        }
        if !networks.iter().any(|net| net.contains(ip)) {
            return Err(format!("'{host}' resolved to {ip}, outside the internal grant"));
        }
    }
    Ok((first, "internal grant"))
}

/// Resolves and validates every record for an ordinary (non-internal-grant) target.
pub fn resolve_pinned(
    policy: &EgressPolicy,
    host: &str,
    port: u16,
    cfg: &Config,
    resolver: &dyn Resolver,
) -> Result<(ResolvedTarget, &'static str), String> {
    let onion = onion_class(host);
    if onion == OnionClass::Invalid {
        return Err(format!("'{host}' is not a valid v3 onion address; never routed or resolved"));
    }
    if routes_over_tor(policy, host, port, cfg.tor_enabled) {
        if cfg.tor_socks_host.is_empty() {
            return Err("tor upstream is not configured".to_owned());
        }
        return Ok((ResolvedTarget::Tor, "allowed over tor"));
    }
    if onion == OnionClass::V3 {
        return Err(format!("onion service '{host}' is not in this run's approved resources"));
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        if check_ip_addr(policy, ip, false, &cfg.platform_deny_cidrs) {
            return Ok((ResolvedTarget::Direct(ip), "ip-literal allowed"));
        }
        return Err(format!("ip literal {host} denied"));
    }

    if policy.mode == PolicyMode::DenyAll {
        return Err("deny_all policy".to_owned());
    }
    let domain_matched = match_domain(policy, host);
    if !domain_matched && policy.mode != PolicyMode::PublicOnly {
        return Err(format!("domain '{host}' not in allowlist"));
    }

    let ips = resolver.resolve(host, port);
    let Some(&first) = ips.first() else {
        return Err(format!("cannot resolve '{host}'"));
    };
    for ip in ips {
        if !check_ip_addr(policy, ip, domain_matched, &cfg.platform_deny_cidrs) {
            return Err(format!("'{host}' resolved to denied address {ip}"));
        }
    }
    Ok((ResolvedTarget::Direct(first), "allowed"))
}
