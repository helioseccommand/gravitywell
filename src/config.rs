use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use mesosphere::normalize_host;

use crate::policy::{IpCidr, valid_target_host};

pub const POLICY_PREFIX: &str = "agent:egress:policy:";
pub const EVENTS_PREFIX: &str = "agent:egress:events:";
pub const DENIALS_PREFIX: &str = "agent:egress:denied:";
pub const CANCEL_PREFIX: &str = "agent:run:cancel:";
pub const COUNTER_PREFIX: &str = "agent:egress:";
pub const EGRESS_CAP_MARKER: &str = "egress_cap";
pub const TOR_ISOLATION_REALM: &str = "heliosphere-run";

pub const STREAM_TTL_SECS: u64 = 7200;
pub const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
pub const UPSTREAM_HEADER_WRITE_TIMEOUT: Duration = Duration::from_secs(20);
pub const MAX_HEADER_LINE_BYTES: usize = 65_536;
pub const MAX_HEADER_BYTES: usize = 65_536;
pub const MAX_HEADERS: usize = 256;
pub const MAX_EVENT_HOST_BYTES: usize = 255;
pub const MAX_EVENT_REASON_BYTES: usize = 512;
pub const MAX_RUN_ID_BYTES: usize = 128;
pub const MAX_SCHEME_BYTES: usize = 32;

const DEFAULT_REDIS_URL: &str = "redis://redis:6379/0";
const DEFAULT_MODEL_GRANTS: &str = "model-gateway:8810";
const DEFAULT_MAX_INTERNAL_BYTES: u64 = 512 * 1024 * 1024;
const DEFAULT_MAX_MODEL_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const DEFAULT_METER_FLUSH_BYTES: u64 = 1024 * 1024;
pub const DEFAULT_EGRESS_OVERRUN_PERCENT: u8 = 10;
pub const MAX_EGRESS_OVERRUN_PERCENT: u8 = 25;

/// Computes the hard byte ceiling for an in-flight egress transfer given a soft cap
/// and an overrun grace percentage (clamped to `0..=MAX_EGRESS_OVERRUN_PERCENT`).
#[must_use]
pub fn egress_hard_cap(soft_cap: u64, overrun_percent: u8) -> u64 {
    let pct = overrun_percent.min(MAX_EGRESS_OVERRUN_PERCENT);
    let extra = u128::from(soft_cap).saturating_mul(u128::from(pct)).checked_div(100).unwrap_or(0);
    u64::try_from(u128::from(soft_cap).saturating_add(extra)).unwrap_or(u64::MAX)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum LogLevel {
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3,
}

impl LogLevel {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_uppercase().as_str() {
            "ERROR" | "CRITICAL" => Self::Error,
            "WARN" | "WARNING" => Self::Warn,
            "DEBUG" => Self::Debug,
            _ => Self::Info,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "ERROR",
            Self::Warn => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
        }
    }
}

static LOG_LEVEL: AtomicU8 = AtomicU8::new(LogLevel::Info as u8);

pub fn set_log_level(level: LogLevel) {
    LOG_LEVEL.store(level as u8, Ordering::Relaxed);
}

#[must_use]
pub fn log_enabled(level: LogLevel) -> bool {
    (level as u8) <= LOG_LEVEL.load(Ordering::Relaxed)
}

pub fn log_line(level: LogLevel, msg: &str) {
    if log_enabled(level) {
        if msg.bytes().any(|b| b < 0x20 || b == 0x7f) {
            let escaped = sanitize_log_msg(msg);
            eprintln!("{} egress-proxy: {escaped}", level.as_str());
        } else {
            eprintln!("{} egress-proxy: {msg}", level.as_str());
        }
    }
}

/// Escapes ASCII control characters so untrusted input cannot forge log lines or inject terminal escapes.
#[must_use]
pub fn sanitize_log_msg(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    for ch in msg.chars() {
        match ch {
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii_control() => {
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub redis_url: String,
    pub proxy_port: u16,
    pub metrics_bind: IpAddr,
    pub metrics_port: u16,
    pub metrics_allow_cidrs: Vec<IpCidr>,
    pub max_connections: usize,
    pub max_pre_auth_connections: usize,
    pub max_connections_per_ip: usize,
    pub max_connections_per_run: usize,
    pub run_slot_wait: Duration,
    pub header_read_timeout: Duration,
    pub idle_timeout: Duration,
    pub idle_poll: Duration,
    pub events_maxlen: usize,
    pub denials_maxlen: usize,
    pub meter_flush_bytes: u64,
    pub egress_overrun_percent: u8,
    pub max_internal_bytes: u64,
    pub model_grants: BTreeSet<(String, u16)>,
    pub max_model_bytes: u64,
    pub model_idle_timeout: Duration,
    pub tor_socks_host: String,
    pub tor_socks_port: u16,
    pub tor_connect_timeout: Duration,
    pub platform_deny_cidrs: Vec<IpCidr>,
    pub tor_enabled: bool,
    pub log_level: LogLevel,
}

impl Default for Config {
    fn default() -> Self {
        let idle_timeout = Duration::from_secs(300);
        Self {
            redis_url: DEFAULT_REDIS_URL.to_owned(),
            proxy_port: 3128,
            metrics_bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            metrics_port: 9109,
            metrics_allow_cidrs: Vec::new(),
            max_connections: 200,
            max_pre_auth_connections: 64,
            max_connections_per_ip: 32,
            max_connections_per_run: 24,
            run_slot_wait: Duration::from_secs(5),
            header_read_timeout: HEADER_READ_TIMEOUT,
            idle_timeout,
            idle_poll: Duration::from_secs(5).min(idle_timeout),
            events_maxlen: 2000,
            denials_maxlen: 5000,
            meter_flush_bytes: DEFAULT_METER_FLUSH_BYTES,
            egress_overrun_percent: DEFAULT_EGRESS_OVERRUN_PERCENT,
            max_internal_bytes: DEFAULT_MAX_INTERNAL_BYTES,
            model_grants: parse_model_grants(DEFAULT_MODEL_GRANTS),
            max_model_bytes: DEFAULT_MAX_MODEL_BYTES,
            model_idle_timeout: Duration::from_secs(900),
            tor_socks_host: String::new(),
            tor_socks_port: 9050,
            tor_connect_timeout: Duration::from_secs(120),
            platform_deny_cidrs: Vec::new(),
            tor_enabled: false,
            log_level: LogLevel::Info,
        }
    }
}

impl Config {
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    #[must_use]
    pub fn from_env_with<F>(get: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let defaults = Self::default();
        let log_level = get("LOG_LEVEL").map_or(defaults.log_level, |v| LogLevel::parse(&v));
        set_log_level(log_level);

        let idle_secs = parse_u64(get("PROXY_IDLE_TIMEOUT").as_deref(), 300).max(1);
        let idle_timeout = Duration::from_secs(idle_secs);
        let idle_poll = Duration::from_secs(5).min(idle_timeout).max(Duration::from_millis(10));

        // Only unset defaults to `model-gateway:8810`; set-but-empty switches model metering off.
        let model_grants_spec = get("PROXY_MODEL_GRANTS").unwrap_or_else(|| DEFAULT_MODEL_GRANTS.to_owned());

        Self {
            redis_url: get("REDIS_URL").filter(|v| !v.is_empty()).unwrap_or(defaults.redis_url),
            proxy_port: parse_u16(get("PROXY_PORT").as_deref(), defaults.proxy_port),
            metrics_bind: parse_ip(get("METRICS_BIND").as_deref(), defaults.metrics_bind),
            metrics_port: parse_u16(get("METRICS_PORT").as_deref(), defaults.metrics_port),
            metrics_allow_cidrs: parse_cidr_list(get("METRICS_ALLOW_CIDRS").as_deref().unwrap_or("")),
            max_connections: parse_usize(get("PROXY_MAX_CONNECTIONS").as_deref(), defaults.max_connections).max(1),
            max_pre_auth_connections: parse_usize(
                get("PROXY_MAX_PRE_AUTH_CONNECTIONS").as_deref(),
                defaults.max_pre_auth_connections,
            )
            .max(1),
            max_connections_per_ip: parse_usize(
                get("PROXY_MAX_CONNECTIONS_PER_IP").as_deref(),
                defaults.max_connections_per_ip,
            )
            .max(1),
            max_connections_per_run: parse_usize(
                get("PROXY_MAX_CONNECTIONS_PER_RUN").as_deref(),
                defaults.max_connections_per_run,
            )
            .max(1),
            run_slot_wait: parse_duration_secs(get("PROXY_RUN_SLOT_WAIT_SECONDS").as_deref(), defaults.run_slot_wait),
            header_read_timeout: parse_duration_secs(
                get("PROXY_HEADER_READ_TIMEOUT").as_deref(),
                defaults.header_read_timeout,
            )
            .max(Duration::from_millis(100)),
            idle_timeout,
            idle_poll,
            events_maxlen: parse_usize(get("PROXY_EVENTS_MAXLEN").as_deref(), defaults.events_maxlen),
            denials_maxlen: parse_usize(get("PROXY_DENIALS_MAXLEN").as_deref(), defaults.denials_maxlen),
            meter_flush_bytes: parse_u64(get("PROXY_METER_FLUSH_BYTES").as_deref(), defaults.meter_flush_bytes).max(1),
            egress_overrun_percent: parse_u8(
                get("PROXY_EGRESS_OVERRUN_PERCENT").as_deref(),
                defaults.egress_overrun_percent,
            )
            .min(MAX_EGRESS_OVERRUN_PERCENT),
            max_internal_bytes: parse_u64(get("PROXY_MAX_INTERNAL_BYTES").as_deref(), defaults.max_internal_bytes),
            model_grants: parse_model_grants(&model_grants_spec),
            max_model_bytes: parse_u64(get("PROXY_MAX_MODEL_BYTES").as_deref(), defaults.max_model_bytes),
            model_idle_timeout: Duration::from_secs(parse_u64(get("PROXY_MODEL_IDLE_TIMEOUT").as_deref(), 900).max(1)),
            tor_socks_host: get("TOR_SOCKS_HOST").unwrap_or_default(),
            tor_socks_port: parse_u16(get("TOR_SOCKS_PORT").as_deref(), defaults.tor_socks_port),
            tor_connect_timeout: Duration::from_secs(parse_u64(get("TOR_CONNECT_TIMEOUT").as_deref(), 120).max(1)),
            platform_deny_cidrs: parse_cidr_list(get("AGENT_PLATFORM_DENY_CIDRS").as_deref().unwrap_or("")),
            tor_enabled: get("HELIOSPHERE_TOR_ENABLED")
                .filter(|v| !v.trim().is_empty())
                .or_else(|| get("AEGIS_TOR_ENABLED"))
                .is_some_and(|v| parse_bool_flag(&v)),
            log_level,
        }
    }
}

#[must_use]
pub fn parse_bool_flag(raw: &str) -> bool {
    matches!(raw.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
}

#[must_use]
pub fn parse_cidr_list(spec: &str) -> Vec<IpCidr> {
    spec.split([',', ';']).map(str::trim).filter(|s| !s.is_empty()).filter_map(IpCidr::parse).collect()
}

/// Parses exact `host:port` pairs, `,`- or `;`-separated. Malformed entries are ignored.
#[must_use]
pub fn parse_model_grants(spec: &str) -> BTreeSet<(String, u16)> {
    let mut out = BTreeSet::new();
    for raw in spec.split([',', ';']) {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        let Some((host, port_str)) = entry.rsplit_once(':') else {
            log_line(LogLevel::Warn, &format!("ignoring invalid PROXY_MODEL_GRANTS entry {entry:?}"));
            continue;
        };
        let norm = normalize_host(host);
        let port = port_str.trim().parse::<u16>().unwrap_or(0);
        if !valid_target_host(&norm) || port == 0 {
            log_line(LogLevel::Warn, &format!("ignoring invalid PROXY_MODEL_GRANTS entry {entry:?}"));
            continue;
        }
        out.insert((norm, port));
    }
    out
}

fn parse_ip(raw: Option<&str>, default: IpAddr) -> IpAddr {
    raw.and_then(|v| v.trim().parse::<IpAddr>().ok()).unwrap_or(default)
}

fn parse_u8(raw: Option<&str>, default: u8) -> u8 {
    raw.and_then(|v| v.trim().parse::<u8>().ok()).unwrap_or(default)
}

fn parse_u16(raw: Option<&str>, default: u16) -> u16 {
    raw.and_then(|v| v.trim().parse::<u16>().ok()).unwrap_or(default)
}

fn parse_u64(raw: Option<&str>, default: u64) -> u64 {
    raw.and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(default)
}

fn parse_usize(raw: Option<&str>, default: usize) -> usize {
    raw.and_then(|v| v.trim().parse::<usize>().ok()).unwrap_or(default)
}

fn parse_duration_secs(raw: Option<&str>, default: Duration) -> Duration {
    let Some(val) = raw.and_then(|v| v.trim().parse::<f64>().ok()) else {
        return default;
    };
    if !val.is_finite() || val < 0.0 {
        return default;
    }
    Duration::try_from_secs_f64(val).unwrap_or(default)
}
