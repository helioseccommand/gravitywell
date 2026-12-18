use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::auth::authenticate;
use crate::config::{
    Config, DIRECT_CONNECT_TIMEOUT, LogLevel, MAX_EVENT_HOST_BYTES, MAX_HEADER_BYTES, MAX_HEADER_LINE_BYTES,
    MAX_HEADERS, MAX_SCHEME_BYTES, RESPONSE_WRITE_TIMEOUT, TOR_ISOLATION_REALM, UPSTREAM_HEADER_WRITE_TIMEOUT,
    egress_hard_cap, log_line,
};
use crate::metrics::Metrics;
use crate::onion::{OnionClass, onion_class, onion_permitted, onion_port_exempt};
use crate::policy::{
    EgressPolicy, PolicyMode, ResolvedTarget, Resolver, escape_host_for_log_bounded, match_internal_allow,
    resolve_internal, resolve_pinned, valid_target_host,
};
use crate::redis::{EgressEvent, RedisStore};
use crate::slots::{
    CapLimits, ReserveOutcome, RunMeterGuard, RunMeterMap, RunSlotMap, Semaphore, SemaphoreGuard, SlotMap,
};
use crate::sni::{InspectDecision, TunnelInspector};
use crate::socks5::socks5_connect;
use crate::{MeterClass, counter_suffix, meter_class};

const WORKER_STACK_BYTES: usize = 512 * 1024;
const RELAY_BUF_SIZE: usize = 65_536;

pub trait Dialer: Send + Sync {
    fn connect_direct(&self, ip: IpAddr, port: u16, timeout: Duration) -> Result<TcpStream, String>;

    #[allow(clippy::too_many_arguments)]
    fn connect_socks5(
        &self,
        host: &str,
        port: u16,
        socks_host: &str,
        socks_port: u16,
        username: &str,
        password: &str,
        timeout: Duration,
    ) -> Result<TcpStream, String>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemDialer;

impl Dialer for SystemDialer {
    fn connect_direct(&self, ip: IpAddr, port: u16, timeout: Duration) -> Result<TcpStream, String> {
        TcpStream::connect_timeout(&SocketAddr::new(ip, port), timeout).map_err(|e| e.to_string())
    }

    fn connect_socks5(
        &self,
        host: &str,
        port: u16,
        socks_host: &str,
        socks_port: u16,
        username: &str,
        password: &str,
        timeout: Duration,
    ) -> Result<TcpStream, String> {
        socks5_connect(host, port, socks_host, socks_port, username, password, timeout).map_err(|e| e.to_string())
    }
}

pub struct ProxyState {
    pub config: Config,
    pub store: Arc<dyn RedisStore>,
    pub resolver: Arc<dyn Resolver>,
    pub dialer: Arc<dyn Dialer>,
    pub metrics: Arc<Metrics>,
    pub global_slots: Arc<Semaphore>,
    pub pre_auth_slots: Arc<Semaphore>,
    pub ip_slots: Arc<SlotMap<IpAddr>>,
    pub run_slots: Arc<RunSlotMap>,
    pub run_meters: Arc<RunMeterMap>,
}

impl std::fmt::Debug for ProxyState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyState")
            .field("config", &self.config)
            .field("metrics", &self.metrics)
            .finish_non_exhaustive()
    }
}

impl ProxyState {
    #[must_use]
    pub fn new(
        config: Config,
        store: Arc<dyn RedisStore>,
        resolver: Arc<dyn Resolver>,
        dialer: Arc<dyn Dialer>,
        metrics: Arc<Metrics>,
    ) -> Self {
        let global_slots = Arc::new(Semaphore::new(config.max_connections));
        let pre_auth_slots = Arc::new(Semaphore::new(config.max_pre_auth_connections));
        let ip_slots = Arc::new(SlotMap::new(config.max_connections_per_ip));
        let run_slots = Arc::new(RunSlotMap::new(config.max_connections_per_run));
        let run_meters = Arc::new(RunMeterMap::new());
        Self { config, store, resolver, dialer, metrics, global_slots, pre_auth_slots, ip_slots, run_slots, run_meters }
    }

    fn record_event(&self, event: &EgressEvent) {
        self.store.record_event(event);
        self.metrics.inc_request(counter_suffix(&event.decision), &event.component);
    }
}

pub fn run_proxy_server(addr: SocketAddr, state: &Arc<ProxyState>) -> Result<(), std::io::Error> {
    let listener = TcpListener::bind(addr)?;
    serve_listener(&listener, state);
    Ok(())
}

pub fn spawn_proxy_server(
    addr: SocketAddr,
    state: Arc<ProxyState>,
) -> Result<(SocketAddr, thread::JoinHandle<()>), std::io::Error> {
    let listener = TcpListener::bind(addr)?;
    let local = listener.local_addr()?;
    let handle = thread::Builder::new().name("proxy-accept".to_owned()).spawn(move || {
        serve_listener(&listener, &state);
    })?;
    Ok((local, handle))
}

fn serve_listener(listener: &TcpListener, state: &Arc<ProxyState>) {
    for stream in listener.incoming().flatten() {
        let Ok(peer) = stream.peer_addr() else {
            continue;
        };
        let Some(ip_guard) = state.ip_slots.try_acquire(&peer.ip()) else {
            continue;
        };
        let Some(pre_auth_guard) = SemaphoreGuard::try_acquire(Arc::clone(&state.pre_auth_slots)) else {
            continue;
        };
        let state_clone = Arc::clone(state);
        let spawned = thread::Builder::new().stack_size(WORKER_STACK_BYTES).spawn(move || {
            let _ip_guard = ip_guard;
            handle_client_with_pre_auth(stream, &state_clone, Some(pre_auth_guard));
        });
        if let Err(err) = spawned {
            log_line(LogLevel::Error, &format!("failed to spawn worker thread: {err}"));
        }
    }
}

pub fn handle_client(stream: TcpStream, state: &ProxyState) {
    handle_client_with_pre_auth(stream, state, None);
}

fn handle_client_with_pre_auth(stream: TcpStream, state: &ProxyState, pre_auth_guard: Option<SemaphoreGuard>) {
    let _ = stream.set_read_timeout(Some(state.config.header_read_timeout));
    let _ = stream.set_write_timeout(Some(RESPONSE_WRITE_TIMEOUT));
    let _ = stream.set_nodelay(true);
    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    if let Err(err) = handle_inner(&mut reader, &mut writer, state, pre_auth_guard) {
        log_line(LogLevel::Debug, &format!("connection handler error: {err}"));
    }
    let _ = writer.shutdown(Shutdown::Both);
}

fn handle_inner(
    reader: &mut BufReader<TcpStream>,
    writer: &mut TcpStream,
    state: &ProxyState,
    pre_auth_guard: Option<SemaphoreGuard>,
) -> Result<(), std::io::Error> {
    let (request_line, headers) = match read_headers(reader, state.config.header_read_timeout) {
        Ok(Some(head)) => head,
        Ok(None) => return Ok(()),
        Err(HeaderReadError::TooManyHeaders | HeaderReadError::LineTooLong) => {
            return respond(writer, 431, "Request Header Fields Too Large");
        }
        Err(HeaderReadError::Malformed) => return respond(writer, 400, "Bad Request"),
        Err(HeaderReadError::Io(err)) => return Err(err),
    };
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    let [method, target, _version] = parts.as_slice() else {
        return respond(writer, 400, "Bad Request");
    };

    let Some((run_id, blob)) = authenticate(&headers, state.store.as_ref()) else {
        writer.write_all(
            b"HTTP/1.1 407 Proxy Authentication Required\r\n\
              Proxy-Authenticate: Basic realm=\"gravitywell\"\r\n\
              Connection: close\r\nContent-Length: 0\r\n\r\n",
        )?;
        writer.flush()?;
        state.metrics.inc_request("unauthorized", "http");
        return Ok(());
    };

    let Some(_global_guard) =
        SemaphoreGuard::acquire_timeout(Arc::clone(&state.global_slots), state.config.run_slot_wait)
    else {
        return respond(writer, 503, "Service Unavailable");
    };
    drop(pre_auth_guard);

    let Some(_slot) = state.run_slots.acquire_timeout(&run_id, state.config.run_slot_wait) else {
        state.record_event(&EgressEvent {
            run_id,
            decision: "blocked".to_owned(),
            host: "-".to_owned(),
            port: 0,
            reason: format!("run is at its connection ceiling ({})", state.config.max_connections_per_run),
            sent: 0,
            received: 0,
            internal: false,
            component: "http".to_owned(),
        });
        return respond(writer, 503, "Service Unavailable");
    };

    handle_authenticated(reader, writer, method, target, &run_id, &headers, &blob.policy, blob.max_egress_bytes, state)
}

struct ParsedUri {
    scheme: String,
    host: String,
    port: u16,
    origin_path: String,
}

fn parse_absolute_uri(target: &str) -> Option<ParsedUri> {
    let (scheme_raw, rest) = target.split_once("://")?;
    if scheme_raw.is_empty()
        || scheme_raw.len() > MAX_SCHEME_BYTES
        || !scheme_raw.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let scheme = scheme_raw.to_ascii_lowercase();
    let (authority, after) = match rest.find(['/', '?', '#']) {
        Some(idx) => rest.split_at(idx),
        None => (rest, ""),
    };
    let no_frag = after.split_once('#').map_or(after, |(a, _)| a);
    let origin_path =
        if no_frag.is_empty() || no_frag.starts_with('?') { format!("/{no_frag}") } else { no_frag.to_owned() };

    let hostport = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let default_port: u16 = if scheme == "https" { 443 } else { 80 };
    let (host, port) = if let Some(bracketed) = hostport.strip_prefix('[') {
        let (h, tail) = bracketed.split_once(']')?;
        let port = if tail.is_empty() {
            default_port
        } else {
            let p = tail.strip_prefix(':')?.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            p
        };
        (h.to_ascii_lowercase(), port)
    } else if let Some((h, p_str)) = hostport.rsplit_once(':') {
        let p = p_str.parse::<u16>().ok()?;
        if p == 0 {
            return None;
        }
        (h.to_ascii_lowercase(), p)
    } else {
        (hostport.to_ascii_lowercase(), default_port)
    };

    if host.is_empty() {
        return None;
    }
    Some(ParsedUri { scheme, host, port, origin_path })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn handle_authenticated(
    reader: &mut BufReader<TcpStream>,
    writer: &mut TcpStream,
    method: &str,
    target: &str,
    run_id: &str,
    headers: &BTreeMap<String, String>,
    policy: &EgressPolicy,
    max_bytes: Option<u64>,
    state: &ProxyState,
) -> Result<(), std::io::Error> {
    let is_connect = method.eq_ignore_ascii_case("CONNECT");
    let (scheme, host, port, origin_path) = if is_connect {
        let Some((raw_host, port_text)) = target.rsplit_once(':') else {
            return respond(writer, 400, "Bad Request");
        };
        let Ok(port) = port_text.parse::<u16>() else {
            return respond(writer, 400, "Bad Request");
        };
        if port == 0 {
            return respond(writer, 400, "Bad Request");
        }
        let host = raw_host.trim_matches(|c| c == '[' || c == ']').to_owned();
        let scheme = if port == 443 { "https" } else { "tcp" }.to_owned();
        (scheme, host, port, String::new())
    } else {
        let Some(parsed) = parse_absolute_uri(target) else {
            return respond(writer, 400, "Bad Request");
        };
        (parsed.scheme, parsed.host, parsed.port, parsed.origin_path)
    };

    if !valid_target_host(&host) {
        state.record_event(&EgressEvent {
            run_id: run_id.to_owned(),
            decision: "blocked".to_owned(),
            host: escape_host_for_log_bounded(&host, MAX_EVENT_HOST_BYTES),
            port,
            reason: "malformed host in request target".to_owned(),
            sent: 0,
            received: 0,
            internal: false,
            component: "http".to_owned(),
        });
        return respond(writer, 400, "Bad Request");
    }

    let grant = match_internal_allow(policy, &host, port);
    let internal = grant.is_some();
    let meter = meter_class(internal, &host, port, &state.config.model_grants);
    let decision = if internal { "allowed_internal" } else { "allowed" };
    let mut component = if meter == MeterClass::Model { "model" } else { "http" }.to_owned();

    let cap = match meter {
        MeterClass::Model => (state.config.max_model_bytes > 0).then_some(state.config.max_model_bytes),
        MeterClass::Internal => Some(state.config.max_internal_bytes),
        MeterClass::Egress => {
            let onion = onion_class(&host);
            if onion == OnionClass::Invalid {
                state.record_event(&EgressEvent {
                    run_id: run_id.to_owned(),
                    decision: "blocked".to_owned(),
                    host,
                    port,
                    reason: "not a valid v3 onion address (v2 is unsupported); never routed or resolved".to_owned(),
                    sent: 0,
                    received: 0,
                    internal: false,
                    component: "onion".to_owned(),
                });
                return respond(writer, 403, "Forbidden");
            }
            if onion == OnionClass::V3 && !onion_permitted(policy, &host, state.config.tor_enabled) {
                state.record_event(&EgressEvent {
                    run_id: run_id.to_owned(),
                    decision: "blocked".to_owned(),
                    host,
                    port,
                    reason: "onion service is not in this run's approved resources".to_owned(),
                    sent: 0,
                    received: 0,
                    internal: false,
                    component: "onion".to_owned(),
                });
                return respond(writer, 403, "Forbidden");
            }

            let onion_exempt = onion_port_exempt(policy, &host, port, state.config.tor_enabled);
            if !policy.allows_scheme(&scheme)
                && scheme != "tcp"
                && !(onion_exempt && (scheme == "http" || scheme == "https"))
            {
                state.record_event(&EgressEvent {
                    run_id: run_id.to_owned(),
                    decision: "blocked".to_owned(),
                    host,
                    port,
                    reason: format!("scheme '{scheme}' not allowed"),
                    sent: 0,
                    received: 0,
                    internal: false,
                    component,
                });
                return respond(writer, 403, "Forbidden");
            }
            if !policy.allows_port(port) && !onion_exempt {
                state.record_event(&EgressEvent {
                    run_id: run_id.to_owned(),
                    decision: "blocked".to_owned(),
                    host,
                    port,
                    reason: format!("port {port} not allowed"),
                    sent: 0,
                    received: 0,
                    internal: false,
                    component,
                });
                return respond(writer, 403, "Forbidden");
            }
            max_bytes
        }
    };

    let limits = cap.map(|soft| {
        if meter == MeterClass::Egress {
            CapLimits::with_grace(soft, egress_hard_cap(soft, state.config.egress_overrun_percent))
        } else {
            CapLimits::strict(soft)
        }
    });

    let initial_used = limits.map_or(0, |_| state.store.bytes_used(run_id, meter));
    if let Some(lim) = limits
        && (state.run_meters.current_total(run_id, meter, initial_used) >= lim.soft
            || (meter == MeterClass::Egress && state.store.is_cap_tripped(run_id)))
    {
        state.record_event(&EgressEvent {
            run_id: run_id.to_owned(),
            decision: "blocked".to_owned(),
            host,
            port,
            reason: format!("{} byte cap exhausted", meter.label()),
            sent: 0,
            received: 0,
            internal,
            component,
        });
        return respond(writer, 403, "Forbidden");
    }

    let (resolved, reason) = match grant {
        Some(g) => match resolve_internal(g, &host, port, state.resolver.as_ref()) {
            Ok((ip, r)) => (ResolvedTarget::Direct(ip), r),
            Err(r) => {
                state.record_event(&EgressEvent {
                    run_id: run_id.to_owned(),
                    decision: "blocked".to_owned(),
                    host,
                    port,
                    reason: r,
                    sent: 0,
                    received: 0,
                    internal,
                    component,
                });
                return respond(writer, 403, "Forbidden");
            }
        },
        None => match resolve_pinned(policy, &host, port, &state.config, state.resolver.as_ref()) {
            Ok(pair) => pair,
            Err(r) => {
                state.record_event(&EgressEvent {
                    run_id: run_id.to_owned(),
                    decision: "blocked".to_owned(),
                    host,
                    port,
                    reason: r,
                    sent: 0,
                    received: 0,
                    internal,
                    component,
                });
                return respond(writer, 403, "Forbidden");
            }
        },
    };

    let mut upstream = match resolved {
        ResolvedTarget::Tor => {
            let route = if onion_class(&host) == OnionClass::V3 { "onion" } else { "tor_exit" };
            route.clone_into(&mut component);
            match state.dialer.connect_socks5(
                &host,
                port,
                &state.config.tor_socks_host,
                state.config.tor_socks_port,
                run_id,
                TOR_ISOLATION_REALM,
                state.config.tor_connect_timeout,
            ) {
                Ok(s) => s,
                Err(err) => {
                    state.record_event(&EgressEvent {
                        run_id: run_id.to_owned(),
                        decision: "blocked".to_owned(),
                        host,
                        port,
                        reason: format!("tor connect failed: {err}"),
                        sent: 0,
                        received: 0,
                        internal,
                        component,
                    });
                    return respond(writer, 502, "Bad Gateway");
                }
            }
        }
        ResolvedTarget::Direct(ip) => match state.dialer.connect_direct(ip, port, DIRECT_CONNECT_TIMEOUT) {
            Ok(s) => s,
            Err(err) => {
                state.record_event(&EgressEvent {
                    run_id: run_id.to_owned(),
                    decision: "blocked".to_owned(),
                    host,
                    port,
                    reason: format!("connect failed: {err}"),
                    sent: 0,
                    received: 0,
                    internal,
                    component,
                });
                return respond(writer, 502, "Bad Gateway");
            }
        },
    };

    let _ = upstream.set_nodelay(true);
    if is_connect {
        writer.write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: gravitywell\r\n\r\n")?;
        writer.flush()?;
    } else {
        let host_header = if host.contains(':') { format!("[{host}]") } else { host.clone() };
        let mut head_buf = Vec::with_capacity(512);
        append_latin1(&mut head_buf, &format!("{method} {origin_path} HTTP/1.1\r\nHost: {host_header}\r\n"));
        for (name, value) in headers {
            if matches!(name.as_str(), "proxy-authorization" | "proxy-connection" | "host" | "connection") {
                continue;
            }
            append_latin1(&mut head_buf, &format!("{name}: {value}\r\n"));
        }
        head_buf.extend_from_slice(b"Connection: close\r\n\r\n");
        write_all_with_deadline(&mut upstream, &head_buf, UPSTREAM_HEADER_WRITE_TIMEOUT)?;
    }

    let leftover = reader.buffer().to_vec();
    reader.consume(leftover.len());
    let client_read = reader.get_ref().try_clone()?;
    let client_write = writer.try_clone()?;
    let upstream_read = upstream.try_clone()?;
    let run_meter = state.run_meters.acquire(run_id, meter, initial_used);
    let inspector =
        (is_connect && !internal && policy.mode == PolicyMode::Allowlist && host.parse::<IpAddr>().is_err())
            .then(|| TunnelInspector::new(&host));
    let rejected_reason = relay_streams(
        state,
        run_id,
        meter,
        limits,
        &run_meter,
        inspector,
        &leftover,
        client_read,
        client_write,
        upstream_read,
        upstream,
    );

    flush_run_meter(state, run_id, meter, limits, &run_meter);

    if let Some(reject_reason) = rejected_reason {
        state.record_event(&EgressEvent {
            run_id: run_id.to_owned(),
            decision: "blocked".to_owned(),
            host,
            port,
            reason: reject_reason.to_owned(),
            sent: 0,
            received: 0,
            internal,
            component,
        });
        return Ok(());
    }

    if meter == MeterClass::Model {
        state.metrics.inc_request("allowed", &component);
        return Ok(());
    }

    state.record_event(&EgressEvent {
        run_id: run_id.to_owned(),
        decision: decision.to_owned(),
        host,
        port,
        reason: reason.to_owned(),
        sent: 0,
        received: 0,
        internal,
        component,
    });
    Ok(())
}

struct RelayShared {
    started: Instant,
    last_activity_ms: AtomicU64,
    stop: AtomicBool,
    rejected: Mutex<Option<&'static str>>,
}

impl RelayShared {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            last_activity_ms: AtomicU64::new(0),
            stop: AtomicBool::new(false),
            rejected: Mutex::new(None),
        }
    }

    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn touch(&self) {
        self.last_activity_ms.store(self.elapsed_ms(), Ordering::Release);
    }

    fn is_idle(&self, idle_timeout_ms: u64) -> bool {
        let now = self.elapsed_ms();
        let last = self.last_activity_ms.load(Ordering::Acquire);
        now.saturating_sub(last) >= idle_timeout_ms
    }

    fn set_rejected(&self, reason: &'static str) {
        let mut guard = self.rejected.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(reason);
    }
}

#[allow(clippy::too_many_arguments)]
fn relay_streams(
    state: &ProxyState,
    run_id: &str,
    meter: MeterClass,
    limits: Option<CapLimits>,
    run_meter: &RunMeterGuard,
    inspector: Option<TunnelInspector>,
    initial_a2b: &[u8],
    client_read: TcpStream,
    client_write: TcpStream,
    upstream_read: TcpStream,
    upstream_write: TcpStream,
) -> Option<&'static str> {
    let idle_timeout =
        if meter == MeterClass::Model { state.config.model_idle_timeout } else { state.config.idle_timeout };
    let idle_timeout_ms = u64::try_from(idle_timeout.as_millis()).unwrap_or(u64::MAX);
    let idle_poll = state.config.idle_poll.min(idle_timeout).max(Duration::from_millis(10));
    let shared = RelayShared::new();

    thread::scope(|s| {
        s.spawn(|| {
            pump_direction(
                &shared,
                state,
                run_id,
                meter,
                limits,
                run_meter,
                inspector,
                true,
                idle_timeout_ms,
                idle_poll,
                initial_a2b,
                client_read,
                upstream_write,
            );
        });
        pump_direction(
            &shared,
            state,
            run_id,
            meter,
            limits,
            run_meter,
            None,
            false,
            idle_timeout_ms,
            idle_poll,
            &[],
            upstream_read,
            client_write,
        );
    });

    *shared.rejected.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[allow(clippy::too_many_arguments)]
fn pump_direction(
    shared: &RelayShared,
    state: &ProxyState,
    run_id: &str,
    meter: MeterClass,
    limits: Option<CapLimits>,
    run_meter: &RunMeterGuard,
    mut inspector: Option<TunnelInspector>,
    is_a2b: bool,
    idle_timeout_ms: u64,
    idle_poll: Duration,
    initial: &[u8],
    mut src: TcpStream,
    mut dst: TcpStream,
) {
    let _ = src.set_read_timeout(Some(idle_poll));
    let _ = dst.set_write_timeout(Some(Duration::from_millis(idle_timeout_ms).max(idle_poll)));
    let direction = if is_a2b { "up" } else { "down" };

    if !initial.is_empty() {
        shared.touch();
        if !forward_chunk(shared, state, run_id, meter, limits, run_meter, &mut inspector, direction, &mut dst, initial)
        {
            close_both(shared, &src, &dst);
            return;
        }
    }

    let mut buf = vec![0u8; RELAY_BUF_SIZE];
    while !shared.stop.load(Ordering::Acquire) {
        match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                shared.touch();
                let Some(chunk) = buf.get(0..n) else {
                    break;
                };
                if !forward_chunk(
                    shared,
                    state,
                    run_id,
                    meter,
                    limits,
                    run_meter,
                    &mut inspector,
                    direction,
                    &mut dst,
                    chunk,
                ) {
                    break;
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if shared.is_idle(idle_timeout_ms) {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    close_both(shared, &src, &dst);
}

#[allow(clippy::too_many_arguments)]
fn forward_chunk(
    shared: &RelayShared,
    state: &ProxyState,
    run_id: &str,
    meter: MeterClass,
    limits: Option<CapLimits>,
    run_meter: &RunMeterGuard,
    inspector: &mut Option<TunnelInspector>,
    direction: &str,
    dst: &mut TcpStream,
    chunk: &[u8],
) -> bool {
    if let Some(insp) = inspector.as_mut() {
        match insp.feed(chunk) {
            InspectDecision::NeedMore => return true,
            InspectDecision::Reject(reason) => {
                shared.set_rejected(reason);
                return false;
            }
            InspectDecision::Allow => {
                let buffered = insp.take_buffer();
                *inspector = None;
                return write_metered(state, run_id, meter, limits, run_meter, direction, dst, &buffered);
            }
        }
    }
    write_metered(state, run_id, meter, limits, run_meter, direction, dst, chunk)
}

#[allow(clippy::too_many_arguments)]
fn write_metered(
    state: &ProxyState,
    run_id: &str,
    meter: MeterClass,
    limits: Option<CapLimits>,
    run_meter: &RunMeterGuard,
    direction: &str,
    dst: &mut TcpStream,
    data: &[u8],
) -> bool {
    let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
    if !account_chunk(state, run_id, meter, limits, run_meter, len) {
        return false;
    }
    if dst.write_all(data).is_err() {
        return false;
    }
    state.metrics.inc_bytes(direction, len);
    true
}

fn close_both(shared: &RelayShared, src: &TcpStream, dst: &TcpStream) {
    shared.stop.store(true, Ordering::Release);
    let _ = dst.shutdown(Shutdown::Both);
    let _ = src.shutdown(Shutdown::Both);
}

fn account_chunk(
    state: &ProxyState,
    run_id: &str,
    meter: MeterClass,
    limits: Option<CapLimits>,
    run_meter: &RunMeterGuard,
    len: u64,
) -> bool {
    match run_meter.reserve(len, limits, state.config.meter_flush_bytes) {
        ReserveOutcome::Allowed => true,
        ReserveOutcome::Exceeded => {
            if meter == MeterClass::Egress {
                state.store.trip_byte_cap(run_id);
            }
            false
        }
        ReserveOutcome::Flush { delta, entered_grace } => {
            if entered_grace && let Some(lim) = limits {
                let safe_id = escape_host_for_log_bounded(run_id, 128);
                log_line(
                    LogLevel::Warn,
                    &format!(
                        "run {safe_id} reached egress soft cap ({} B); allowing up to {} B for in-flight transfer",
                        lim.soft, lim.hard
                    ),
                );
            }
            if let Ok(total) = state.store.incr_bytes(run_id, meter, delta) {
                let observed = run_meter.finish_flush(delta, total);
                if limits.is_some_and(|lim| observed > lim.hard) {
                    if meter == MeterClass::Egress {
                        state.store.trip_byte_cap(run_id);
                    }
                    return false;
                }
                true
            } else {
                run_meter.fail_flush(delta);
                // Fail closed when a cap is enforced and Redis cannot confirm cumulative spend.
                limits.is_none()
            }
        }
    }
}

fn flush_run_meter(
    state: &ProxyState,
    run_id: &str,
    meter: MeterClass,
    limits: Option<CapLimits>,
    run_meter: &RunMeterGuard,
) {
    let delta = run_meter.take_unflushed();
    if delta == 0 {
        return;
    }
    match state.store.incr_bytes(run_id, meter, delta) {
        Ok(total) => {
            let observed = run_meter.finish_flush(delta, total);
            if meter == MeterClass::Egress && limits.is_some_and(|lim| observed > lim.hard) {
                state.store.trip_byte_cap(run_id);
            }
        }
        Err(_) => {
            run_meter.fail_flush(delta);
        }
    }
}

type ParsedRequestHead = (String, BTreeMap<String, String>);

enum HeaderReadError {
    Io(std::io::Error),
    TooManyHeaders,
    Malformed,
    LineTooLong,
}

fn read_headers(
    reader: &mut BufReader<TcpStream>,
    timeout: Duration,
) -> Result<Option<ParsedRequestHead>, HeaderReadError> {
    let deadline = Instant::now().checked_add(timeout);
    let mut remaining = MAX_HEADER_BYTES;
    let Some(first_raw) = read_bounded_line(reader, remaining.min(MAX_HEADER_LINE_BYTES), deadline)? else {
        return Ok(None);
    };
    remaining = remaining.saturating_sub(first_raw.len());
    let first_trimmed = strip_line_ending(&first_raw);
    if first_trimmed.contains(&b'\r') {
        return Err(HeaderReadError::Malformed);
    }
    let request_line = decode_latin1(first_trimmed).trim().to_owned();
    if request_line.is_empty() {
        return Ok(None);
    }
    let mut headers = BTreeMap::new();
    let mut seen_end = false;
    for _ in 0..=MAX_HEADERS {
        let Some(raw) = read_bounded_line(reader, remaining.min(MAX_HEADER_LINE_BYTES), deadline)? else {
            return Ok(None);
        };
        remaining = remaining.saturating_sub(raw.len());
        if raw == b"\r\n" || raw == b"\n" || raw.is_empty() {
            seen_end = true;
            break;
        }
        if headers.len() >= MAX_HEADERS {
            return Err(HeaderReadError::TooManyHeaders);
        }
        let body = strip_line_ending(&raw);
        if body.contains(&b'\r') || body.contains(&b'\0') {
            return Err(HeaderReadError::Malformed);
        }
        let line = decode_latin1(body);
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        } else {
            headers.insert(line.trim().to_ascii_lowercase(), String::new());
        }
    }
    if !seen_end {
        return Err(HeaderReadError::TooManyHeaders);
    }
    Ok(Some((request_line, headers)))
}

fn strip_line_ending(raw: &[u8]) -> &[u8] {
    let without_lf = raw.strip_suffix(b"\n").unwrap_or(raw);
    without_lf.strip_suffix(b"\r").unwrap_or(without_lf)
}

fn read_bounded_line(
    reader: &mut BufReader<TcpStream>,
    limit: usize,
    deadline: Option<Instant>,
) -> Result<Option<Vec<u8>>, HeaderReadError> {
    let mut out = Vec::new();
    loop {
        if let Some(dl) = deadline {
            let now = Instant::now();
            if now >= dl {
                return Err(HeaderReadError::Io(std::io::Error::new(ErrorKind::TimedOut, "header read timed out")));
            }
            let remaining = dl.saturating_duration_since(now).max(Duration::from_millis(1));
            let _ = reader.get_ref().set_read_timeout(Some(remaining));
        }
        let avail = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(HeaderReadError::Io(err)),
        };
        if avail.is_empty() {
            return if out.is_empty() { Ok(None) } else { Err(HeaderReadError::Malformed) };
        }
        let (take, done) = match avail.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos.saturating_add(1), true),
            None => (avail.len(), false),
        };
        if out.len().saturating_add(take) > limit {
            return Err(HeaderReadError::LineTooLong);
        }
        if let Some(slice) = avail.get(0..take) {
            out.extend_from_slice(slice);
        }
        reader.consume(take);
        if done {
            return Ok(Some(out));
        }
    }
}

fn decode_latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| char::from(b)).collect()
}

fn append_latin1(out: &mut Vec<u8>, text: &str) {
    out.extend(text.chars().map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?')));
}

fn write_all_with_deadline(dst: &mut TcpStream, mut data: &[u8], timeout: Duration) -> Result<(), std::io::Error> {
    let deadline = Instant::now().checked_add(timeout);
    while !data.is_empty() {
        if let Some(dl) = deadline {
            let now = Instant::now();
            if now >= dl {
                return Err(std::io::Error::new(ErrorKind::TimedOut, "upstream header write timed out"));
            }
            let remaining = dl.saturating_duration_since(now).max(Duration::from_millis(1));
            let _ = dst.set_write_timeout(Some(remaining));
        }
        match dst.write(data) {
            Ok(0) => return Err(std::io::Error::new(ErrorKind::WriteZero, "upstream closed during header write")),
            Ok(n) => {
                data = data.get(n..).unwrap_or(&[]);
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    dst.flush()
}

fn respond(writer: &mut TcpStream, code: u16, text: &str) -> Result<(), std::io::Error> {
    let body = text.as_bytes();
    write!(
        writer,
        "HTTP/1.1 {code} {text}\r\nContent-Length: {}\r\nProxy-Agent: gravitywell\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    writer.write_all(body)?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_all_with_deadline_times_out_and_sets_socket_timeout() {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else { return };
        let Ok(addr) = listener.local_addr() else { return };
        let Ok(mut client) = TcpStream::connect(addr) else { return };
        let Ok((_server, _)) = listener.accept() else { return };

        let err = write_all_with_deadline(&mut client, b"GET / HTTP/1.1\r\n\r\n", Duration::ZERO);
        assert!(err.is_err_and(|e| e.kind() == ErrorKind::TimedOut));

        assert!(write_all_with_deadline(&mut client, b"ok", Duration::from_secs(2)).is_ok());
        assert!(client.write_timeout().ok().flatten().is_some_and(|t| t <= Duration::from_secs(2)));
    }
}
