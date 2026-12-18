use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use gravitywell::config::{Config, LogLevel, log_line};
use gravitywell::metrics::{Metrics, spawn_metrics_server_with_cidrs};
use gravitywell::policy::SystemResolver;
use gravitywell::proxy::{ProxyState, SystemDialer, run_proxy_server};
use gravitywell::redis::RespClient;
use gravitywell::{CheckCaOptions, run_check_ca_with, run_healthcheck};

fn main() -> ExitCode {
    let cmd = std::env::args().nth(1);
    match cmd.as_deref() {
        Some("healthcheck") => {
            let port: u16 = std::env::var("PROXY_PORT").ok().and_then(|v| v.parse().ok()).unwrap_or(3128);
            match run_healthcheck(port, Path::new("/etc/resolv.conf")) {
                Ok(()) => ExitCode::SUCCESS,
                Err(msg) => {
                    eprintln!("gravitywell healthcheck failed: {msg}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("check-ca") => {
            let mut opts = CheckCaOptions::default();
            for flag in std::env::args().skip(2) {
                match flag.as_str() {
                    "--require" => opts.require = true,
                    "--sha256" => opts.print_sha256 = true,
                    other => {
                        eprintln!("unknown check-ca flag '{other}'; expected: --require | --sha256");
                        return ExitCode::from(2);
                    }
                }
            }
            let val = std::env::var("SSL_CERT_FILE").ok();
            match run_check_ca_with(val.as_deref(), opts) {
                Ok(digest) => {
                    if let Some(hex) = digest {
                        println!("{hex}");
                    }
                    ExitCode::SUCCESS
                }
                Err(msg) => {
                    eprintln!("gravitywell check-ca failed: {msg}");
                    ExitCode::FAILURE
                }
            }
        }
        None => run_daemon(),
        Some(other) => {
            eprintln!("unknown subcommand '{other}'; expected: healthcheck | check-ca");
            ExitCode::from(2)
        }
    }
}

fn run_daemon() -> ExitCode {
    let config = Config::from_env();
    let store = match RespClient::new(&config.redis_url, config.events_maxlen, config.denials_maxlen) {
        Ok(client) => Arc::new(client),
        Err(msg) => {
            eprintln!("gravitywell configuration error: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let metrics = Arc::new(Metrics::new());
    let metrics_addr = SocketAddr::new(config.metrics_bind, config.metrics_port);
    match spawn_metrics_server_with_cidrs(metrics_addr, Arc::clone(&metrics), config.metrics_allow_cidrs.clone()) {
        Ok((bound, _handle)) => log_line(LogLevel::Info, &format!("metrics on {bound}")),
        Err(err) => {
            eprintln!("gravitywell failed to bind metrics listener on {metrics_addr}: {err}");
            return ExitCode::FAILURE;
        }
    }

    let proxy_addr = SocketAddr::from(([0, 0, 0, 0], config.proxy_port));
    let state = Arc::new(ProxyState::new(config, store, Arc::new(SystemResolver), Arc::new(SystemDialer), metrics));
    log_line(LogLevel::Info, &format!("egress proxy listening on :{port}", port = proxy_addr.port()));
    match run_proxy_server(proxy_addr, &state) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("gravitywell failed to bind proxy listener on {proxy_addr}: {err}");
            ExitCode::FAILURE
        }
    }
}
