#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::field_reassign_with_default
)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use gravitywell::auth::{authenticate, sha256_hex};
use gravitywell::config::{
    Config, MAX_RUN_ID_BYTES, parse_bool_flag, parse_cidr_list, parse_model_grants, sanitize_log_msg,
};
use gravitywell::onion::{
    OnionAccess, OnionClass, onion_class, onion_identity, onion_permitted, onion_port_exempt, sha3_256,
    tor_clearnet_permitted,
};
use gravitywell::policy::{
    EgressPolicy, InternalAllow, IpCidr, PolicyBlob, PolicyMode, ResolvedTarget, Resolver, SystemResolver, check_ip,
    escape_host_for_log, escape_host_for_log_bounded, is_global_ip, is_hard_denied, match_domain, match_internal_allow,
    resolve_internal, resolve_pinned, valid_target_host,
};
use gravitywell::redis::{EgressEvent, RedisStore, RedisUrl};
use gravitywell::{MeterClass, meter_class};

const TORPROJECT: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
const DUCKDUCKGO: &str = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
const V2_ADDRESS: &str = "expyuzz4wqqyqhjn.onion";

struct StaticResolver {
    ips: Vec<IpAddr>,
    calls: AtomicUsize,
}

impl StaticResolver {
    fn new(raw: &[&str]) -> Self {
        Self { ips: raw.iter().map(|s| s.parse().unwrap()).collect(), calls: AtomicUsize::new(0) }
    }
}

impl Resolver for StaticResolver {
    fn resolve(&self, _host: &str, _port: u16) -> Vec<IpAddr> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.ips.clone()
    }
}

fn base_policy() -> EgressPolicy {
    EgressPolicy {
        mode: PolicyMode::Allowlist,
        allowed_domains: vec!["api.anthropic.com".to_owned()],
        allowed_cidrs: vec![],
        denied_cidrs: vec![
            "10.0.0.0/8".to_owned(),
            "172.16.0.0/12".to_owned(),
            "127.0.0.0/8".to_owned(),
            "169.254.0.0/16".to_owned(),
        ],
        allowed_schemes: vec!["https".to_owned()],
        allowed_ports: vec![443],
        block_private_ips: true,
        internal_allow: vec![],
        onion_access: OnionAccess::None,
        onion_hosts: vec![],
        onion_follow_links: false,
        tor_clearnet_hosts: vec![],
        ..EgressPolicy::default()
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[test]
fn sha3_256_matches_nist_vectors() {
    assert_eq!(hex(&sha3_256(b"")), "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
    assert_eq!(hex(&sha3_256(b"abc")), "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
}

#[test]
fn onion_classification_and_subdomains() {
    assert_eq!(onion_class(TORPROJECT), OnionClass::V3);
    assert_eq!(onion_class(DUCKDUCKGO), OnionClass::V3);
    assert_eq!(onion_class(&format!("www.sub.{TORPROJECT}")), OnionClass::V3);
    assert_eq!(onion_identity(&format!("WWW.{TORPROJECT}")), onion_identity(TORPROJECT));

    // v2 and bad checksum are Invalid (never NotOnion).
    assert_eq!(onion_class(V2_ADDRESS), OnionClass::Invalid);
    assert_eq!(onion_class("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"), OnionClass::Invalid);
    assert_eq!(onion_class(".onion"), OnionClass::Invalid);
    assert_eq!(onion_class("x.onion.evil.com"), OnionClass::NotOnion);
    assert_eq!(onion_class("example.com"), OnionClass::NotOnion);
}

#[test]
fn domain_matching_and_ip_precedence() {
    let policy = base_policy();
    assert!(match_domain(&policy, "api.anthropic.com"));
    assert!(match_domain(&policy, "API.Anthropic.COM"));
    assert!(!match_domain(&policy, "evil.com"));
    assert!(!match_domain(&policy, "api.anthropic.com.evil.com"));
    assert!(!match_domain(&policy, ""));

    assert!(check_ip(&policy, "160.79.104.10", true, &[]));
    assert!(!check_ip(&policy, "10.0.0.5", true, &[]));
    assert!(!check_ip(&policy, "172.17.0.3", true, &[]));
    assert!(!check_ip(&policy, "127.0.0.1", true, &[]));
    assert!(!check_ip(&policy, "169.254.169.254", true, &[]));
    assert!(!check_ip(&policy, "not-an-ip", true, &[]));

    // Explicit allowed_cidrs beats denied_cidrs.
    let mut with_allow = base_policy();
    with_allow.allowed_cidrs = vec!["10.0.0.0/8".to_owned()];
    assert!(check_ip(&with_allow, "10.0.0.5", true, &[]));

    // Platform floor beats allowed_cidrs.
    let mut permissive = base_policy();
    permissive.allowed_cidrs = vec!["10.0.0.0/8".to_owned()];
    permissive.denied_cidrs.clear();
    permissive.block_private_ips = false;
    let floor = parse_cidr_list("10.250.0.0/24");
    assert!(!check_ip(&permissive, "10.250.0.1", false, &floor));
    assert!(check_ip(&permissive, "10.1.2.3", false, &floor));

    // Hard deny beats 0.0.0.0/0, including IPv4-in-IPv6 and Teredo.
    permissive.allowed_cidrs = vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()];
    assert!(!check_ip(&permissive, "169.254.169.254", false, &[]));
    assert!(!check_ip(&permissive, "::ffff:169.254.169.254", false, &[]));
    assert!(is_hard_denied("2001:0000:4136:e378:8000:63bf:5601:5601".parse().unwrap())); // ~169.254.169.254 = 0x56015601
}

#[test]
fn is_global_ip_checks() {
    assert!(is_global_ip("93.184.216.34".parse().unwrap()));
    assert!(is_global_ip("1.1.1.1".parse().unwrap()));
    assert!(is_global_ip("2606:4700:4700::1111".parse().unwrap()));
    for private in [
        "0.0.0.0",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.168.1.1",
        "192.0.2.1",
        "224.0.0.1",
        "255.255.255.255",
        "::1",
        "::",
        "fc00::1",
        "fe80::1",
        "2001:db8::1",
        "::ffff:93.184.216.34",
    ] {
        assert!(!is_global_ip(private.parse().unwrap()), "expected {private} non-global");
    }
}

#[test]
fn valid_target_host_and_escaping() {
    for ok in [
        "api.allowed.example.com",
        "API.Allowed.Example.COM",
        "api.allowed.example.com.",
        "my_host.allowed.example.com",
        "xn--bcher-kva.example",
        "93.184.216.34",
        "2001:db8::1",
        "::ffff:93.184.216.34",
    ] {
        assert!(valid_target_host(ok), "expected valid: {ok}");
    }
    for bad in [
        "evil.com\x00.allowed.example.com",
        "allowed.example.com\x00",
        "\x00",
        "",
        "evil.com\x01.allowed.example.com",
        "b\u{00fc}cher.example",
        "2001:db8::1%\x00",
        "fe80::1%eth0",
        "allowed..example.com",
    ] {
        assert!(!valid_target_host(bad), "expected invalid: {bad:?}");
    }
    assert_eq!(escape_host_for_log("evil.com\x00.allowed.example.com"), "evil.com\\x00.allowed.example.com");
    assert_eq!(escape_host_for_log("a\tb\nc\rd\\e"), "a\\tb\\nc\\rd\\\\e");

    // F5: RFC 1035/1123 length limits (<=253 total, <=63 per label) and bounded escaping.
    let label63 = "a".repeat(63);
    let label64 = "a".repeat(64);
    assert!(valid_target_host(&format!("{label63}.example")));
    assert!(!valid_target_host(&format!("{label64}.example")));
    let max253 = format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61));
    assert_eq!(max253.len(), 253);
    assert!(valid_target_host(&max253));
    assert!(valid_target_host(&format!("{max253}.")));
    let over254 = format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(62));
    assert_eq!(over254.len(), 254);
    assert!(!valid_target_host(&over254));

    let huge_ctrl = "\x01".repeat(65_536);
    let bounded = escape_host_for_log_bounded(&huge_ctrl, 64);
    assert!(bounded.len() <= 64);
    assert!(bounded.ends_with("..."));
    assert_eq!(escape_host_for_log_bounded("short", 64), "short");
}

#[test]
fn internal_allow_matching_and_resolution() {
    let mut policy = base_policy();
    let grant = InternalAllow { host: "memory-broker".to_owned(), port: 8765, cidrs: vec!["172.16.0.0/12".to_owned()] };
    policy.internal_allow.push(grant.clone());

    assert!(match_internal_allow(&policy, "memory-broker", 8765).is_some());
    assert!(match_internal_allow(&policy, "Memory-Broker.", 8765).is_some());
    assert!(match_internal_allow(&policy, "memory-broker", 8766).is_none());
    assert!(match_internal_allow(&policy, "evil.memory-broker", 8765).is_none());

    let ok_res = StaticResolver::new(&["172.18.0.4"]);
    assert_eq!(
        resolve_internal(&grant, "memory-broker", 8765, &ok_res).unwrap().0,
        "172.18.0.4".parse::<IpAddr>().unwrap()
    );

    let rebind = StaticResolver::new(&["172.18.0.4", "8.8.8.8"]);
    assert!(resolve_internal(&grant, "memory-broker", 8765, &rebind).unwrap_err().contains("8.8.8.8"));

    let wide = InternalAllow { host: "memory-broker".to_owned(), port: 8765, cidrs: vec!["0.0.0.0/0".to_owned()] };
    let meta = StaticResolver::new(&["169.254.169.254"]);
    assert!(resolve_internal(&wide, "memory-broker", 8765, &meta).unwrap_err().contains("hard-denied"));

    let empty_grant = InternalAllow { host: "memory-broker".to_owned(), port: 8765, cidrs: vec![] };
    assert!(resolve_internal(&empty_grant, "memory-broker", 8765, &ok_res).is_err());
}

#[test]
fn tor_routing_decisions_and_resolver_isolation() {
    let mut cfg = Config::default();
    cfg.tor_enabled = true;
    cfg.tor_socks_host = "127.0.0.1".to_owned();

    let mut policy = base_policy();
    policy.onion_access = OnionAccess::Read;
    policy.onion_hosts = vec![TORPROJECT.to_owned()];
    policy.tor_clearnet_hosts = vec!["leaks.example.com".to_owned()];
    policy.allowed_domains = vec!["leaks.example.com".to_owned(), "example.com".to_owned()];

    let spy = StaticResolver::new(&["1.2.3.4"]);
    let (target, reason) = resolve_pinned(&policy, TORPROJECT, 80, &cfg, &spy).unwrap();
    assert_eq!(target, ResolvedTarget::Tor);
    assert!(reason.contains("tor"));
    assert_eq!(spy.calls.load(Ordering::SeqCst), 0, "onion must never reach resolver");

    assert!(resolve_pinned(&policy, DUCKDUCKGO, 80, &cfg, &spy).is_err());
    assert!(resolve_pinned(&policy, V2_ADDRESS, 80, &cfg, &spy).is_err());

    // Clearnet-over-Tor on 443 only.
    assert_eq!(resolve_pinned(&policy, "leaks.example.com", 443, &cfg, &spy).unwrap().0, ResolvedTarget::Tor);
    assert!(!tor_clearnet_permitted(&policy, "leaks.example.com", 80, true));

    // Unconfigured TOR_SOCKS_HOST fails closed (no direct fallback).
    cfg.tor_socks_host.clear();
    assert!(resolve_pinned(&policy, "leaks.example.com", 443, &cfg, &spy).unwrap_err().contains("not configured"));

    // HELIOSPHERE_TOR_ENABLED=false blocks everything Tor.
    cfg.tor_socks_host = "127.0.0.1".to_owned();
    cfg.tor_enabled = false;
    assert!(!onion_permitted(&policy, TORPROJECT, false));
    assert!(!tor_clearnet_permitted(&policy, "leaks.example.com", 443, false));
    assert!(resolve_pinned(&policy, TORPROJECT, 80, &cfg, &spy).is_err());

    // Port exemption only for permitted onion on 80/443.
    assert!(onion_port_exempt(&policy, TORPROJECT, 80, true));
    assert!(!onion_port_exempt(&policy, TORPROJECT, 8333, true));
    assert!(!onion_port_exempt(&policy, "example.com", 80, true));

    // SystemResolver refuses onion names and malformed hosts.
    let sys = SystemResolver;
    assert!(sys.resolve(TORPROJECT, 80).is_empty());
    assert!(sys.resolve("evil.com\x00.allowed.example.com", 443).is_empty());
}

#[test]
fn config_env_and_model_grant_parsing() {
    let defaults = Config::from_env_with(|_| None);
    assert_eq!(defaults.proxy_port, 3128);
    assert_eq!(defaults.metrics_bind, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(defaults.metrics_port, 9109);
    assert!(defaults.metrics_allow_cidrs.is_empty());
    assert_eq!(defaults.max_connections, 200);
    assert_eq!(defaults.max_pre_auth_connections, 64);
    assert_eq!(defaults.max_connections_per_ip, 32);
    assert_eq!(defaults.max_connections_per_run, 24);
    assert_eq!(defaults.header_read_timeout, Duration::from_secs(10));
    assert_eq!(defaults.max_model_bytes, 8 * 1024 * 1024 * 1024);
    assert_eq!(defaults.model_idle_timeout, Duration::from_secs(900));
    assert!(defaults.model_grants.contains(&("model-gateway".to_owned(), 8810)));
    assert!(!defaults.tor_enabled);

    // Set-but-empty PROXY_MODEL_GRANTS disables model class.
    let mut env = BTreeMap::new();
    env.insert("PROXY_MODEL_GRANTS", "");
    env.insert("PROXY_MAX_MODEL_BYTES", "0");
    env.insert("HELIOSPHERE_TOR_ENABLED", "true");
    env.insert("METRICS_BIND", "0.0.0.0");
    env.insert("METRICS_ALLOW_CIDRS", "10.0.0.0/8, 127.0.0.1");
    env.insert("PROXY_MAX_PRE_AUTH_CONNECTIONS", "16");
    env.insert("PROXY_MAX_CONNECTIONS_PER_IP", "8");
    env.insert("PROXY_HEADER_READ_TIMEOUT", "4");
    let custom = Config::from_env_with(|k| env.get(k).map(|s| (*s).to_owned()));
    assert!(custom.model_grants.is_empty());
    assert_eq!(custom.max_model_bytes, 0);
    assert!(custom.tor_enabled);
    assert_eq!(custom.metrics_bind, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    assert_eq!(custom.metrics_allow_cidrs.len(), 2);
    assert_eq!(custom.max_pre_auth_connections, 16);
    assert_eq!(custom.max_connections_per_ip, 8);
    assert_eq!(custom.header_read_timeout, Duration::from_secs(4));

    // Legacy AEGIS_TOR_ENABLED alias still works when HELIOSPHERE_TOR_ENABLED is unset/empty,
    // while an explicit HELIOSPHERE_TOR_ENABLED=false overrides it.
    let mut legacy = BTreeMap::new();
    legacy.insert("AEGIS_TOR_ENABLED", "true");
    assert!(Config::from_env_with(|k| legacy.get(k).map(|s| (*s).to_owned())).tor_enabled);
    legacy.insert("HELIOSPHERE_TOR_ENABLED", "");
    assert!(Config::from_env_with(|k| legacy.get(k).map(|s| (*s).to_owned())).tor_enabled);
    legacy.insert("HELIOSPHERE_TOR_ENABLED", "false");
    assert!(!Config::from_env_with(|k| legacy.get(k).map(|s| (*s).to_owned())).tor_enabled);

    // Junk model grants are dropped.
    for junk in [
        "model-gateway",
        "model-gateway:",
        ":8810",
        "model-gateway:http",
        "model-gateway:0",
        "model-gateway:65536",
        "model-gateway:-8810",
        "http://model-gateway:8810",
        "model-gateway:8810/v1",
        "model-gateway:8810@172.16.0.0/12",
        "*:8810",
        "*.internal:8810",
        "model gateway:8810",
    ] {
        assert!(parse_model_grants(junk).is_empty(), "expected junk ignored: {junk}");
    }
    let mixed = parse_model_grants("  model-gateway:8810 ;\n llm-gateway : 9000 , ;");
    assert_eq!(mixed.len(), 2);
    assert_eq!(meter_class(true, "Model-Gateway.", 8810, &mixed), MeterClass::Model);
    assert_eq!(meter_class(false, "model-gateway", 8810, &mixed), MeterClass::Egress);
    assert_eq!(meter_class(true, "memory-broker", 8765, &mixed), MeterClass::Internal);

    for truthy in ["1", "true", "TRUE", "yes", "on"] {
        assert!(parse_bool_flag(truthy));
    }
    for falsy in ["", "0", "false", "no", "off", "maybe"] {
        assert!(!parse_bool_flag(falsy));
    }
}

#[test]
fn redis_url_parsing_and_cidr_masking() {
    let u = RedisUrl::parse("redis://user:p%40ss@redis.internal:6380/2").unwrap();
    assert_eq!(u.host, "redis.internal");
    assert_eq!(u.port, 6380);
    assert_eq!(u.username.as_deref(), Some("user"));
    assert_eq!(u.password.as_deref(), Some("p@ss"));
    assert_eq!(u.db, 2);

    let pass_only = RedisUrl::parse("redis://:secret@redis:6379/0").unwrap();
    assert_eq!(pass_only.username, None);
    assert_eq!(pass_only.password.as_deref(), Some("secret"));

    let v6 = RedisUrl::parse("redis://[::1]:6379").unwrap();
    assert_eq!(v6.host, "::1");
    assert_eq!(v6.port, 6379);

    assert!(RedisUrl::parse("rediss://redis:6379/0").unwrap_err().contains("not supported"));
    assert!(RedisUrl::parse("http://redis:6379").is_err());

    let c = IpCidr::parse("10.250.0.99/24").unwrap();
    assert!(c.contains("10.250.0.1".parse().unwrap()));
    assert!(!c.contains("10.250.1.1".parse().unwrap()));
    let all = IpCidr::parse("0.0.0.0/0").unwrap();
    assert!(all.contains("8.8.8.8".parse().unwrap()));
}

#[test]
fn public_only_deny_all_and_ipv4_in_ipv6_parity() {
    let cfg = Config::default();
    let resolver = StaticResolver::new(&["93.184.216.34"]);

    let mut pub_only = EgressPolicy::default();
    pub_only.mode = PolicyMode::PublicOnly;
    assert!(match_domain(&pub_only, "anything.example.org"));
    assert!(check_ip(&pub_only, "93.184.216.34", false, &[]));
    assert!(!check_ip(&pub_only, "10.0.0.1", false, &[]));
    assert!(resolve_pinned(&pub_only, "anything.example.org", 443, &cfg, &resolver).is_ok());

    let mut deny_all = EgressPolicy::default();
    deny_all.mode = PolicyMode::DenyAll;
    deny_all.allowed_domains = vec!["example.com".to_owned()];
    assert!(!match_domain(&deny_all, "example.com"));
    assert!(!check_ip(&deny_all, "93.184.216.34", false, &[]));
    assert!(resolve_pinned(&deny_all, "example.com", 443, &cfg, &resolver).unwrap_err().contains("deny_all"));

    // Mapped public IPv4-in-IPv6 is allowed when embedded IPv4 is global (matches core/egress_policy.py).
    let mut mapped_policy = EgressPolicy::default();
    mapped_policy.block_private_ips = true;
    assert!(check_ip(&mapped_policy, "::ffff:8.8.8.8", true, &[]));
    assert!(!check_ip(&mapped_policy, "::ffff:10.1.2.3", true, &[]));

    mapped_policy.allowed_cidrs = vec!["10.0.0.0/8".to_owned()];
    assert!(check_ip(&mapped_policy, "::ffff:10.1.2.3", true, &[]));

    mapped_policy.block_private_ips = false;
    mapped_policy.denied_cidrs = vec!["203.0.113.0/24".to_owned()];
    assert!(!check_ip(&mapped_policy, "::ffff:203.0.113.9", true, &[]));

    // Embedded forms still obey hard-deny and platform-deny floors.
    let floor = parse_cidr_list("172.28.0.0/16");
    let mut wide = EgressPolicy::default();
    wide.block_private_ips = false;
    wide.allowed_cidrs = vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()];
    for denied in [
        "::ffff:169.254.169.254",
        "::ffff:127.0.0.1",
        "2002:a9fe:a9fe::",
        "64:ff9b::7f00:1",
        "64:ff9b:1::a9fe:a9fe",
        "::ffff:172.28.0.5",
    ] {
        assert!(!check_ip(&wide, denied, false, &floor), "expected {denied} denied");
    }
}

#[test]
fn resolve_pinned_rebinding_and_internal_floor_exemption() {
    let mut cfg = Config::default();
    cfg.platform_deny_cidrs = parse_cidr_list("10.250.0.0/24");

    let policy = base_policy();
    let rebind = StaticResolver::new(&["93.184.216.34", "10.0.0.5"]);
    assert!(resolve_pinned(&policy, "api.anthropic.com", 443, &cfg, &rebind).unwrap_err().contains("10.0.0.5"));

    let empty = StaticResolver::new(&[]);
    assert!(resolve_pinned(&policy, "api.anthropic.com", 443, &cfg, &empty).unwrap_err().contains("cannot resolve"));

    // Internal hub /32 pin stays reachable even when 10.250.0.0/24 is in platform_deny_cidrs.
    let grant = InternalAllow {
        host: "memory-broker".to_owned(),
        port: 8765,
        cidrs: vec!["not-a-cidr".to_owned(), "10.250.0.1/32".to_owned()],
    };
    let hub = StaticResolver::new(&["10.250.0.1"]);
    assert_eq!(
        resolve_internal(&grant, "memory-broker", 8765, &hub).unwrap().0,
        "10.250.0.1".parse::<IpAddr>().unwrap()
    );
    let off_hub = StaticResolver::new(&["10.250.0.2"]);
    assert!(resolve_internal(&grant, "memory-broker", 8765, &off_hub).is_err());
}

#[test]
fn policy_blob_invalid_restrictions_and_negative_cap_fail_closed() {
    let hash = sha256_hex(b"tok");
    let raw = format!(
        r#"{{"token_hash":"{hash}","max_egress_bytes":-5,"policy":{{"allowed_schemes":[true],"allowed_ports":["bad",99999]}}}}"#
    );
    let blob = PolicyBlob::from_json(&raw).unwrap();
    assert_eq!(blob.max_egress_bytes, Some(0));
    assert!(blob.policy.schemes_restricted);
    assert!(!blob.policy.allows_scheme("https"));
    assert!(blob.policy.ports_restricted);
    assert!(!blob.policy.allows_port(443));

    // Empty arrays remain unrestricted.
    let open = PolicyBlob::from_json(&format!(
        r#"{{"token_hash":"{hash}","policy":{{"allowed_schemes":[],"allowed_ports":[]}}}}"#
    ))
    .unwrap();
    assert!(open.policy.allows_scheme("https"));
    assert!(open.policy.allows_port(443));
}

struct StubAuthStore {
    result: Result<Option<String>, String>,
    calls: AtomicUsize,
}

impl StubAuthStore {
    fn new(result: Result<Option<String>, String>) -> Self {
        Self { result, calls: AtomicUsize::new(0) }
    }
}

impl RedisStore for StubAuthStore {
    fn get_policy(&self, _run_id: &str) -> Result<Option<String>, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.result.clone()
    }
    fn record_event(&self, _event: &EgressEvent) {}
    fn incr_bytes(&self, _run_id: &str, _meter: MeterClass, _delta: u64) -> Result<u64, String> {
        Ok(0)
    }
    fn bytes_used(&self, _run_id: &str, _meter: MeterClass) -> u64 {
        0
    }
    fn trip_byte_cap(&self, _run_id: &str) {}
}

#[test]
fn auth_rejects_non_final_base64_padding_and_redis_error() {
    let hash = sha256_hex(b"x");
    let ok_store = StubAuthStore::new(Ok(Some(format!(r#"{{"token_hash":"{hash}","policy":{{}}}}"#))));
    let mut headers = BTreeMap::new();
    // "cnVuLTE6eA==" is "run-1:x"; "cnVuLTE6eA==AA==" has non-final padding.
    headers.insert("proxy-authorization".to_owned(), "Basic cnVuLTE6eA==".to_owned());
    assert!(authenticate(&headers, &ok_store).is_some());

    headers.insert("proxy-authorization".to_owned(), "Basic cnVuLTE6eA==AA==".to_owned());
    assert!(authenticate(&headers, &ok_store).is_none());

    let err_store = StubAuthStore::new(Err("connection refused".to_owned()));
    headers.insert("proxy-authorization".to_owned(), "Basic cnVuLTE6eA==".to_owned());
    assert!(authenticate(&headers, &err_store).is_none());
    assert_eq!(err_store.calls.load(Ordering::SeqCst), 1);

    // F8: run_id with control chars, whitespace, or excessive length is rejected before Redis lookup.
    let bad_store = StubAuthStore::new(Err("should not be queried".to_owned()));
    for bad_b64 in [
        // "run-a\nb:x"
        "cnVuLWEKYjp4",
        // "run-a\rb:x"
        "cnVuLWENYjp4",
        // "run-a b:x"
        "cnVuLWEgYjp4",
        // "run-a\x1b[31mb:x"
        "cnVuLWESCzMxbTp4",
    ] {
        headers.insert("proxy-authorization".to_owned(), format!("Basic {bad_b64}"));
        assert!(authenticate(&headers, &bad_store).is_none());
    }
    let long_run = format!("run-{}:x", "a".repeat(MAX_RUN_ID_BYTES.saturating_add(1)));
    let long_b64 = encode_b64_test(long_run.as_bytes());
    headers.insert("proxy-authorization".to_owned(), format!("Basic {long_b64}"));
    assert!(authenticate(&headers, &bad_store).is_none());
    assert_eq!(bad_store.calls.load(Ordering::SeqCst), 0);

    assert_eq!(sanitize_log_msg("ok\r\nforged\x1b[0m\x00"), "ok\\r\\nforged\\x1b[0m\\x00");
}

#[allow(clippy::arithmetic_side_effects)]
fn encode_b64_test(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(b2 & 0x3f) as usize] as char } else { '=' });
    }
    out
}
