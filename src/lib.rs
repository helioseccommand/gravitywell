pub mod auth;
pub mod config;
pub mod metrics;
pub mod onion;
pub mod policy;
pub mod proxy;
pub mod redis;
pub mod slots;
pub mod sni;
pub mod socks5;

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read as _;
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

use mesosphere::normalize_host;

pub use config::parse_model_grants;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MeterClass {
    Egress,
    Internal,
    Model,
}

impl MeterClass {
    #[must_use]
    pub const fn redis_suffix(self) -> &'static str {
        match self {
            Self::Egress => "bytes",
            Self::Internal => "internal_bytes",
            Self::Model => "model_bytes",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Egress => "egress",
            Self::Internal => "internal",
            Self::Model => "model",
        }
    }
}

#[must_use]
pub fn counter_suffix(decision: &str) -> &'static str {
    if decision.starts_with("allowed") { "allowed" } else { "blocked" }
}

#[must_use]
pub fn meter_class(
    has_internal_grant: bool,
    host: &str,
    port: u16,
    model_grants: &BTreeSet<(String, u16)>,
) -> MeterClass {
    if !has_internal_grant {
        return MeterClass::Egress;
    }
    if model_grants.contains(&(normalize_host(host), port)) { MeterClass::Model } else { MeterClass::Internal }
}

pub fn check_resolv_conf(path: &Path) -> Result<(), String> {
    let content = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if content.contains("NO EXTERNAL NAMESERVERS") {
        return Err("container started before host DNS was ready (NO EXTERNAL NAMESERVERS)".into());
    }
    Ok(())
}

pub fn run_healthcheck(port: u16, resolv_path: &Path) -> Result<(), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|e| format!("proxy port {port} unreachable: {e}"))?;
    check_resolv_conf(resolv_path)
}

const MAX_CA_BUNDLE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CheckCaOptions {
    pub require: bool,
    pub print_sha256: bool,
}

pub fn run_check_ca(ssl_cert_file: Option<&str>) -> Result<(), String> {
    run_check_ca_with(ssl_cert_file, CheckCaOptions::default()).map(|_| ())
}

pub fn run_check_ca_with(ssl_cert_file: Option<&str>, opts: CheckCaOptions) -> Result<Option<String>, String> {
    let Some(path) = ssl_cert_file.filter(|s| !s.trim().is_empty()) else {
        if opts.require {
            return Err("SSL_CERT_FILE is unset or empty".into());
        }
        return Ok(None);
    };
    let meta = std::fs::metadata(path).map_err(|e| format!("SSL_CERT_FILE unreadable ({path}): {e}"))?;
    if !meta.is_file() || meta.len() == 0 {
        return Err(format!("SSL_CERT_FILE is empty or not a regular file: {path}"));
    }
    if meta.len() > MAX_CA_BUNDLE_BYTES {
        return Err(format!("SSL_CERT_FILE exceeds 16 MiB limit: {path}"));
    }
    let mut file = File::open(path).map_err(|e| format!("SSL_CERT_FILE cannot be opened ({path}): {e}"))?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(MAX_CA_BUNDLE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("SSL_CERT_FILE cannot be read ({path}): {e}"))?;
    if bytes.is_empty() {
        return Err(format!("SSL_CERT_FILE is empty: {path}"));
    }
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CA_BUNDLE_BYTES {
        return Err(format!("SSL_CERT_FILE exceeds 16 MiB limit: {path}"));
    }
    let text = String::from_utf8_lossy(&bytes);
    if text.contains("PRIVATE KEY-----") {
        return Err(format!("SSL_CERT_FILE carries a PRIVATE KEY: {path}"));
    }
    if !text.contains("-----BEGIN CERTIFICATE-----") && !text.contains("-----BEGIN TRUSTED CERTIFICATE-----") {
        return Err(format!("SSL_CERT_FILE carries no PEM certificate: {path}"));
    }
    if opts.print_sha256 { Ok(Some(auth::sha256_hex(&bytes))) } else { Ok(None) }
}
