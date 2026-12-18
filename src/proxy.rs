use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::auth::authenticate;
use crate::config::{
    Config, DIRECT_CONNECT_TIMEOUT, LogLevel, MAX_HEADER_LINE_BYTES, MAX_HEADERS, TOR_ISOLATION_REALM, log_line,
};
use crate::metrics::Metrics;
use crate::onion::{OnionClass, onion_class, onion_permitted, onion_port_exempt};
use crate::policy::{
    EgressPolicy, ResolvedTarget, Resolver, escape_host_for_log, match_internal_allow, resolve_internal,
    resolve_pinned, valid_target_host,
};
use crate::redis::{EgressEvent, RedisStore};
use crate::slots::{RunSlotMap, Semaphore, SemaphoreGuard};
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
    pub run_slots: Arc<RunSlotMap>,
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
        let run_slots = Arc::new(RunSlotMap::new(config.max_connections_per_run));
        Self { config, store, resolver, dialer, metrics, global_slots, run_slots }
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
        let guard = SemaphoreGuard::acquire(Arc::clone(&state.global_slots));
        let state_clone = Arc::clone(state);
        let spawned = thread::Builder::new().stack_size(WORKER_STACK_BYTES).spawn(move || {
            let _guard = guard;
            handle_client(stream, &state_clone);
        });
        if let Err(err) = spawned {
            log_line(LogLevel::Error, &format!("failed to spawn worker thread: {err}"));
        }
    }
}

pub fn handle_client(stream: TcpStream, state: &ProxyState) {
    let _ = stream.set_read_timeout(Some(state.config.header_read_timeout));
    let _ = stream.set_write_timeout(Some(state.config.header_read_timeout));
    let _ = stream.set_nodelay(true);
    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    if let Err(err) = handle_inner(&mut reader, &mut writer, state) {
        log_line(LogLevel::Debug, &format!("connection handler error: {err}"));
    }
    let _ = writer.shutdown(Shutdown::Both);
}

fn handle_inner(
    reader: &mut BufReader<TcpStream>,
    writer: &mut TcpStream,
    state: &ProxyState,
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
    if scheme_raw.is_empty() {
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
            host: escape_host_for_log(&host),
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

    if let Some(limit) = cap
        && state.store.bytes_used(run_id, meter) >= limit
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
        write_latin1(&mut upstream, &format!("{method} {origin_path} HTTP/1.1\r\nHost: {host_header}\r\n"))?;
        for (name, value) in headers {
            if matches!(name.as_str(), "proxy-authorization" | "proxy-connection" | "host" | "connection") {
                continue;
            }
            write_latin1(&mut upstream, &format!("{name}: {value}\r\n"))?;
        }
        upstream.write_all(b"Connection: close\r\n\r\n")?;
        upstream.flush()?;
    }

    let leftover = reader.buffer().to_vec();
    reader.consume(leftover.len());
    let client_read = reader.get_ref().try_clone()?;
    let client_write = writer.try_clone()?;
    let upstream_read = upstream.try_clone()?;
    let (sent, received) =
        relay_streams(state, run_id, meter, cap, &leftover, client_read, client_write, upstream_read, upstream);

    if meter == MeterClass::Model {
        let total = sent.saturating_add(received);
        if total > 0 {
            let _ = state.store.incr_bytes(run_id, meter, total);
        }
        state.metrics.inc_request("allowed", &component);
        return Ok(());
    }

    state.record_event(&EgressEvent {
        run_id: run_id.to_owned(),
        decision: decision.to_owned(),
        host,
        port,
        reason: reason.to_owned(),
        sent,
        received,
        internal,
        component,
    });
    Ok(())
}

struct RelayCounts {
    a2b: u64,
    b2a: u64,
    published: u64,
}

struct RelayShared {
    started: Instant,
    last_activity_ms: AtomicU64,
    stop: AtomicBool,
    counts: Mutex<RelayCounts>,
}

impl RelayShared {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            last_activity_ms: AtomicU64::new(0),
            stop: AtomicBool::new(false),
            counts: Mutex::new(RelayCounts { a2b: 0, b2a: 0, published: 0 }),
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
}

#[allow(clippy::too_many_arguments)]
fn relay_streams(
    state: &ProxyState,
    run_id: &str,
    meter: MeterClass,
    cap: Option<u64>,
    initial_a2b: &[u8],
    client_read: TcpStream,
    client_write: TcpStream,
    upstream_read: TcpStream,
    upstream_write: TcpStream,
) -> (u64, u64) {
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
                cap,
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
            cap,
            false,
            idle_timeout_ms,
            idle_poll,
            &[],
            upstream_read,
            client_write,
        );
    });

    let (sent, received, published) = {
        let c = shared.counts.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        (c.a2b, c.b2a, c.published)
    };
    let owing = sent.saturating_add(received).saturating_sub(published);
    if owing == 0 {
        (0, 0)
    } else if received >= owing {
        (0, owing)
    } else {
        (owing.saturating_sub(received), received)
    }
}

#[allow(clippy::too_many_arguments)]
fn pump_direction(
    shared: &RelayShared,
    state: &ProxyState,
    run_id: &str,
    meter: MeterClass,
    cap: Option<u64>,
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
        let len = u64::try_from(initial.len()).unwrap_or(u64::MAX);
        if !account_chunk(shared, state, run_id, meter, cap, is_a2b, len) {
            close_both(shared, &src, &dst);
            return;
        }
        if dst.write_all(initial).is_err() {
            close_both(shared, &src, &dst);
            return;
        }
        state.metrics.inc_bytes(direction, len);
    }

    let mut buf = vec![0u8; RELAY_BUF_SIZE];
    while !shared.stop.load(Ordering::Acquire) {
        match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                shared.touch();
                let len = u64::try_from(n).unwrap_or(u64::MAX);
                if !account_chunk(shared, state, run_id, meter, cap, is_a2b, len) {
                    break;
                }
                let Some(chunk) = buf.get(0..n) else {
                    break;
                };
                if dst.write_all(chunk).is_err() {
                    break;
                }
                state.metrics.inc_bytes(direction, len);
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

fn close_both(shared: &RelayShared, src: &TcpStream, dst: &TcpStream) {
    shared.stop.store(true, Ordering::Release);
    let _ = dst.shutdown(Shutdown::Both);
    let _ = src.shutdown(Shutdown::Both);
}

fn account_chunk(
    shared: &RelayShared,
    state: &ProxyState,
    run_id: &str,
    meter: MeterClass,
    cap: Option<u64>,
    is_a2b: bool,
    len: u64,
) -> bool {
    let (flush_delta, moved) = {
        let mut counts = shared.counts.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if is_a2b {
            counts.a2b = counts.a2b.saturating_add(len);
        } else {
            counts.b2a = counts.b2a.saturating_add(len);
        }
        let moved = counts.a2b.saturating_add(counts.b2a);
        let unflushed = moved.saturating_sub(counts.published);
        if unflushed >= state.config.meter_flush_bytes {
            counts.published = moved;
            (Some(unflushed), moved)
        } else {
            (None, moved)
        }
    };

    if let Some(delta) = flush_delta {
        let total = state.store.incr_bytes(run_id, meter, delta);
        if cap.is_some_and(|limit| total > limit) {
            if meter == MeterClass::Egress {
                state.store.trip_byte_cap(run_id);
            }
            return false;
        }
    } else if cap.is_some_and(|limit| moved > limit) {
        if meter == MeterClass::Egress {
            state.store.trip_byte_cap(run_id);
        }
        return false;
    }
    true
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
    let Some(first_raw) = read_bounded_line(reader, MAX_HEADER_LINE_BYTES, deadline)? else {
        return Ok(None);
    };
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
        let Some(raw) = read_bounded_line(reader, MAX_HEADER_LINE_BYTES, deadline)? else {
            return Ok(None);
        };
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

fn write_latin1(dst: &mut TcpStream, text: &str) -> Result<(), std::io::Error> {
    let bytes: Vec<u8> = text.chars().map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?')).collect();
    dst.write_all(&bytes)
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
