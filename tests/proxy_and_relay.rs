#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::field_reassign_with_default,
    clippy::too_many_lines
)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use gravitywell::auth::sha256_hex;
use gravitywell::config::{Config, MAX_EVENT_HOST_BYTES, MAX_EVENT_REASON_BYTES};
use gravitywell::metrics::{Metrics, spawn_metrics_server, spawn_metrics_server_with_cidrs};
use gravitywell::policy::{IpCidr, Resolver};
use gravitywell::proxy::{Dialer, ProxyState, spawn_proxy_server};
use gravitywell::redis::{EgressEvent, RedisStore, RespClient};
use gravitywell::slots::RunSlotMap;
use gravitywell::sni::{InspectDecision, TunnelInspector};
use gravitywell::socks5::socks5_connect;
use gravitywell::{MeterClass, counter_suffix, run_healthcheck};

const TORPROJECT: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
const V2_ADDRESS: &str = "expyuzz4wqqyqhjn.onion";

#[derive(Default)]
struct FakeRedis {
    policies: Mutex<HashMap<String, String>>,
    counters: Mutex<HashMap<String, u64>>,
    allows: Mutex<Vec<EgressEvent>>,
    denials: Mutex<Vec<EgressEvent>>,
    cancels: Mutex<HashMap<String, String>>,
}

impl FakeRedis {
    fn set_policy(&self, run_id: &str, token: &str, max_bytes: Option<u64>, policy_json: &str) {
        let hash = sha256_hex(token.as_bytes());
        let max_part = max_bytes.map_or_else(|| "null".to_owned(), |n| n.to_string());
        let blob = format!(r#"{{"token_hash":"{hash}","max_egress_bytes":{max_part},"policy":{policy_json}}}"#);
        self.policies.lock().unwrap().insert(run_id.to_owned(), blob);
    }

    fn set_counter(&self, key: &str, val: u64) {
        self.counters.lock().unwrap().insert(key.to_owned(), val);
    }

    fn counter(&self, key: &str) -> u64 {
        self.counters.lock().unwrap().get(key).copied().unwrap_or(0)
    }

    fn has_counter(&self, key: &str) -> bool {
        self.counters.lock().unwrap().contains_key(key)
    }
}

impl RedisStore for FakeRedis {
    fn get_policy(&self, run_id: &str) -> Result<Option<String>, String> {
        Ok(self.policies.lock().unwrap().get(run_id).cloned())
    }

    fn record_event(&self, event: &EgressEvent) {
        let suffix = counter_suffix(&event.decision);
        if suffix == "blocked" {
            self.denials.lock().unwrap().push(event.clone());
        } else {
            self.allows.lock().unwrap().push(event.clone());
        }
        let mut c = self.counters.lock().unwrap();
        *c.entry(format!("{}:{suffix}", event.run_id)).or_insert(0) += 1;
        let total = event.sent + event.received;
        if total > 0 {
            let bkey = if event.internal { "internal_bytes" } else { "bytes" };
            *c.entry(format!("{}:{bkey}", event.run_id)).or_insert(0) += total;
        }
    }

    fn incr_bytes(&self, run_id: &str, meter: MeterClass, delta: u64) -> Result<u64, String> {
        let mut c = self.counters.lock().unwrap();
        let entry = c.entry(format!("{run_id}:{}", meter.redis_suffix())).or_insert(0);
        *entry += delta;
        Ok(*entry)
    }

    fn bytes_used(&self, run_id: &str, meter: MeterClass) -> u64 {
        self.counter(&format!("{run_id}:{}", meter.redis_suffix()))
    }

    fn trip_byte_cap(&self, run_id: &str) {
        self.cancels.lock().unwrap().insert(run_id.to_owned(), "egress_cap".to_owned());
    }

    fn is_cap_tripped(&self, run_id: &str) -> bool {
        self.cancels.lock().unwrap().get(run_id).is_some_and(|v| v == "egress_cap")
    }
}

struct FixedResolver(Vec<IpAddr>);

impl Resolver for FixedResolver {
    fn resolve(&self, _host: &str, _port: u16) -> Vec<IpAddr> {
        self.0.clone()
    }
}

struct RedirectDialer {
    target: Option<SocketAddr>,
    dialed: Mutex<Vec<(IpAddr, u16)>>,
    fail_msg: Option<String>,
}

impl Dialer for RedirectDialer {
    fn connect_direct(&self, ip: IpAddr, port: u16, timeout: Duration) -> Result<TcpStream, String> {
        self.dialed.lock().unwrap().push((ip, port));
        if let Some(msg) = &self.fail_msg {
            return Err(msg.clone());
        }
        let dest = self.target.unwrap();
        TcpStream::connect_timeout(&dest, timeout).map_err(|e| e.to_string())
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

fn b64(input: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = input.as_bytes();
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[usize::from(b0 >> 2)] as char);
        out.push(TABLE[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))] as char);
        if chunk.len() > 1 {
            out.push(TABLE[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[usize::from(b2 & 0x3f)] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn basic_auth(run_id: &str, token: &str) -> String {
    format!("Basic {}", b64(&format!("run-{run_id}:{token}")))
}

fn spawn_test_proxy(
    cfg: Config,
    redis: Arc<FakeRedis>,
    ips: &[&str],
    upstream: Option<SocketAddr>,
    fail_msg: Option<&str>,
) -> (SocketAddr, Arc<RedirectDialer>, Arc<Metrics>) {
    let dialer = Arc::new(RedirectDialer {
        target: upstream,
        dialed: Mutex::new(Vec::new()),
        fail_msg: fail_msg.map(str::to_owned),
    });
    let metrics = Arc::new(Metrics::new());
    let resolver = Arc::new(FixedResolver(ips.iter().map(|s| s.parse().unwrap()).collect()));
    let state =
        Arc::new(ProxyState::new(cfg, redis, resolver, Arc::clone(&dialer) as Arc<dyn Dialer>, Arc::clone(&metrics)));
    let (addr, _handle) = spawn_proxy_server("127.0.0.1:0".parse().unwrap(), state).unwrap();
    (addr, dialer, metrics)
}

fn read_all_str(mut stream: TcpStream) -> String {
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

fn read_until_double_crlf(stream: &mut TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while stream.read_exact(&mut byte).is_ok() {
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    buf
}

#[test]
fn auth_rejects_missing_or_wrong_token_and_metrics_render() {
    let redis = Arc::new(FakeRedis::default());
    redis.set_policy("r1", "good-token", None, r#"{"mode":"deny_all"}"#);
    let (addr, _, metrics) = spawn_test_proxy(Config::default(), redis, &["93.184.216.34"], None, None);

    // Missing header -> 407.
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n").unwrap();
    let resp = read_all_str(s);
    assert!(resp.starts_with("HTTP/1.1 407 Proxy Authentication Required"));
    assert!(resp.contains("Proxy-Authenticate: Basic realm=\"gravitywell\""));

    // Wrong token -> 407.
    let mut s = TcpStream::connect(addr).unwrap();
    write!(s, "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "bad")).unwrap();
    assert!(read_all_str(s).starts_with("HTTP/1.1 407 "));
    assert_eq!(metrics.request_count("unauthorized", "http"), 2);

    // Metrics HTTP endpoint serves Prometheus text.
    let (m_addr, _) = spawn_metrics_server("127.0.0.1:0".parse().unwrap(), metrics).unwrap();
    let mut ms = TcpStream::connect(m_addr).unwrap();
    ms.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
    let body = read_all_str(ms);
    assert!(body.contains("HTTP/1.1 200 OK"));
    assert!(body.contains(r#"agent_egress_requests_total{decision="unauthorized",component="http"} 2"#));
}

#[test]
fn connect_and_plain_http_forward_and_strip_proxy_headers() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = upstream.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);
    thread::spawn(move || {
        // 1. CONNECT echo
        let (mut s1, _) = upstream.accept().unwrap();
        let mut buf = [0u8; 5];
        s1.read_exact(&mut buf).unwrap();
        s1.write_all(&buf).unwrap();
        let _ = s1.shutdown(Shutdown::Both);

        // 2. Plain HTTP
        let (mut s2, _) = upstream.accept().unwrap();
        let head = read_until_double_crlf(&mut s2);
        let mut body = [0u8; 4];
        s2.read_exact(&mut body).unwrap();
        let mut combined = head;
        combined.extend_from_slice(&body);
        *cap_clone.lock().unwrap() = combined;
        s2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").unwrap();
        let _ = s2.shutdown(Shutdown::Both);
    });

    let redis = Arc::new(FakeRedis::default());
    redis.set_policy(
        "r1",
        "tok",
        None,
        r#"{"mode":"allowlist","allowed_domains":["example.com"],"allowed_schemes":["http","https"],"allowed_ports":[80,443]}"#,
    );
    let (addr, dialer, _) =
        spawn_test_proxy(Config::default(), Arc::clone(&redis), &["93.184.216.34"], Some(up_addr), None);

    // CONNECT
    let mut c1 = TcpStream::connect(addr).unwrap();
    write!(c1, "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok")).unwrap();
    let head = String::from_utf8_lossy(&read_until_double_crlf(&mut c1)).into_owned();
    assert!(head.starts_with("HTTP/1.1 200 Connection Established"));
    c1.write_all(b"hello").unwrap();
    let mut echoed = [0u8; 5];
    c1.read_exact(&mut echoed).unwrap();
    assert_eq!(&echoed, b"hello");
    drop(c1);
    thread::sleep(Duration::from_millis(50));
    assert_eq!(*dialer.dialed.lock().unwrap(), vec![("93.184.216.34".parse().unwrap(), 443)]);

    // Plain HTTP with pipelined body and hop-by-hop headers.
    let mut c2 = TcpStream::connect(addr).unwrap();
    write!(
        c2,
        "POST http://example.com:80/v1/test?x=1 HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: {}\r\nProxy-Connection: keep-alive\r\nX-Custom: yes\r\nContent-Length: 4\r\n\r\nbody",
        basic_auth("r1", "tok")
    )
    .unwrap();
    let resp = read_all_str(c2);
    assert!(resp.ends_with("ok"));
    let seen = String::from_utf8_lossy(&captured.lock().unwrap()).into_owned();
    assert!(seen.starts_with("POST /v1/test?x=1 HTTP/1.1\r\nHost: example.com\r\n"));
    assert!(seen.contains("x-custom: yes\r\n"));
    assert!(seen.contains("Connection: close\r\n"));
    assert!(!seen.to_ascii_lowercase().contains("proxy-authorization"));
    assert!(!seen.to_ascii_lowercase().contains("proxy-connection"));
    assert!(seen.ends_with("body"));
}

#[test]
fn malformed_host_and_onion_gates_and_denial_stream() {
    let redis = Arc::new(FakeRedis::default());
    redis.set_policy(
        "r1",
        "tok",
        None,
        r#"{"mode":"allowlist","allowed_domains":["*.allowed.example.com"],"allowed_schemes":["https"],"allowed_ports":[443]}"#,
    );
    let (addr, dialer, _) = spawn_test_proxy(Config::default(), Arc::clone(&redis), &["93.184.216.34"], None, None);

    // NUL-smuggled host -> 400 + escaped denial.
    let mut c = TcpStream::connect(addr).unwrap();
    let mut req = Vec::new();
    req.extend_from_slice(b"CONNECT evil.com\x00.allowed.example.com:443 HTTP/1.1\r\nProxy-Authorization: ");
    req.extend_from_slice(basic_auth("r1", "tok").as_bytes());
    req.extend_from_slice(b"\r\n\r\n");
    c.write_all(&req).unwrap();
    assert!(read_all_str(c).starts_with("HTTP/1.1 400 "));

    // Invalid v2 onion -> 403 component="onion".
    let mut c2 = TcpStream::connect(addr).unwrap();
    write!(c2, "CONNECT {V2_ADDRESS}:80 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok")).unwrap();
    assert!(read_all_str(c2).starts_with("HTTP/1.1 403 "));

    assert!(dialer.dialed.lock().unwrap().is_empty());
    let denials = redis.denials.lock().unwrap();
    assert_eq!(denials.len(), 2);
    assert_eq!(denials[0].host, "evil.com\\x00.allowed.example.com");
    assert_eq!(denials[0].reason, "malformed host in request target");
    assert_eq!(denials[1].component, "onion");
    assert!(denials[1].reason.contains("v2 is unsupported"));
    assert!(redis.allows.lock().unwrap().is_empty());
}

#[test]
fn model_meter_independent_caps_and_trace_suppression() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = upstream.local_addr().unwrap();
    thread::spawn(move || {
        for stream in upstream.incoming().take(3).flatten() {
            thread::spawn(move || {
                let mut s = stream;
                let mut buf = [0u8; 40];
                if s.read_exact(&mut buf).is_ok() {
                    let _ = s.write_all(&[b'a'; 60]);
                }
                let _ = s.shutdown(Shutdown::Both);
            });
        }
    });

    let mut cfg = Config::default();
    cfg.max_internal_bytes = 500;
    cfg.max_model_bytes = 150;
    cfg.meter_flush_bytes = 8;
    let redis = Arc::new(FakeRedis::default());
    let policy = r#"{"mode":"allowlist","allowed_schemes":["https"],"allowed_ports":[443],"internal_allow":[{"host":"model-gateway","port":8810,"cidrs":["172.16.0.0/12"]},{"host":"memory-broker","port":8765,"cidrs":["172.16.0.0/12"]}]}"#;
    redis.set_policy("r1", "tok", Some(50), policy);
    redis.set_counter("r1:internal_bytes", 500); // internal cap exhausted

    let (addr, _, metrics) = spawn_test_proxy(cfg, Arc::clone(&redis), &["172.18.0.9"], Some(up_addr), None);

    // 1. Model gateway still succeeds despite exhausted internal cap; 40+60=100 bytes on model_bytes only.
    let mut c = TcpStream::connect(addr).unwrap();
    write!(c, "CONNECT model-gateway:8810 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok"))
        .unwrap();
    assert!(String::from_utf8_lossy(&read_until_double_crlf(&mut c)).starts_with("HTTP/1.1 200 "));
    c.write_all(&[b'q'; 40]).unwrap();
    let body = read_all_str(c);
    assert_eq!(body.len(), 60);
    thread::sleep(Duration::from_millis(50));

    assert_eq!(redis.counter("r1:model_bytes"), 100);
    assert!(!redis.has_counter("r1:bytes"));
    assert!(!redis.has_counter("r1:allowed"));
    assert!(redis.allows.lock().unwrap().is_empty());
    assert_eq!(metrics.request_count("allowed", "model"), 1);

    // 2. Memory broker is refused with internal byte cap exhausted.
    let mut c2 = TcpStream::connect(addr).unwrap();
    write!(c2, "CONNECT memory-broker:8765 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok"))
        .unwrap();
    assert!(read_all_str(c2).starts_with("HTTP/1.1 403 "));
    thread::sleep(Duration::from_millis(30));

    // 3. Model overrun mid-tunnel closes without cancelling run.
    let mut c3 = TcpStream::connect(addr).unwrap();
    write!(c3, "CONNECT model-gateway:8810 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok"))
        .unwrap();
    assert!(String::from_utf8_lossy(&read_until_double_crlf(&mut c3)).starts_with("HTTP/1.1 200 "));
    c3.write_all(&[b'x'; 200]).unwrap();
    let _ = read_all_str(c3);
    thread::sleep(Duration::from_millis(50));
    assert!(redis.cancels.lock().unwrap().is_empty(), "model overrun must not cancel run");
}

#[test]
fn egress_shared_byte_cap_trips_cancel_flag() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = upstream.local_addr().unwrap();
    let received_upstream = Arc::new(Mutex::new(0usize));
    let rec_clone = Arc::clone(&received_upstream);
    thread::spawn(move || {
        let (mut s, _) = upstream.accept().unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf);
        *rec_clone.lock().unwrap() = buf.len();
    });

    let mut cfg = Config::default();
    cfg.meter_flush_bytes = 8;
    let redis = Arc::new(FakeRedis::default());
    redis.set_policy(
        "r1",
        "tok",
        Some(1000),
        r#"{"mode":"allowlist","allowed_domains":["example.com"],"allowed_ports":[443]}"#,
    );
    redis.set_counter("r1:bytes", 900);

    let (addr, _, _) = spawn_test_proxy(cfg, Arc::clone(&redis), &["93.184.216.34"], Some(up_addr), None);
    let mut c = TcpStream::connect(addr).unwrap();
    write!(c, "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok")).unwrap();
    assert!(String::from_utf8_lossy(&read_until_double_crlf(&mut c)).starts_with("HTTP/1.1 200 "));
    c.write_all(&[b'x'; 400]).unwrap();
    let _ = read_all_str(c);
    thread::sleep(Duration::from_millis(50));

    assert_eq!(redis.cancels.lock().unwrap().get("r1").map(String::as_str), Some("egress_cap"));
    assert!(*received_upstream.lock().unwrap() < 400);
}

#[test]
fn relay_idle_semantics_and_model_timeout() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = upstream.local_addr().unwrap();
    thread::spawn(move || {
        // 1. Streaming response (6 x 80ms = 480ms > 200ms idle timeout).
        let (mut s1, _) = upstream.accept().unwrap();
        for _ in 0..6 {
            thread::sleep(Duration::from_millis(80));
            if s1.write_all(b"chunk").is_err() {
                return;
            }
        }
        let _ = s1.shutdown(Shutdown::Both);

        // 2. Genuinely idle tunnel (never writes).
        let (_s2, _) = upstream.accept().unwrap();
        thread::sleep(Duration::from_secs(2));
    });

    let mut cfg = Config::default();
    cfg.idle_timeout = Duration::from_millis(200);
    cfg.idle_poll = Duration::from_millis(30);
    let redis = Arc::new(FakeRedis::default());
    redis.set_policy(
        "r1",
        "tok",
        None,
        r#"{"mode":"allowlist","allowed_domains":["example.com"],"allowed_ports":[443]}"#,
    );
    let (addr, _, _) = spawn_test_proxy(cfg, redis, &["93.184.216.34"], Some(up_addr), None);

    // Streaming survives silent client.
    let mut c1 = TcpStream::connect(addr).unwrap();
    write!(c1, "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok")).unwrap();
    assert!(String::from_utf8_lossy(&read_until_double_crlf(&mut c1)).starts_with("HTTP/1.1 200 "));
    let body = read_all_str(c1);
    assert_eq!(body, "chunk".repeat(6));

    // Completely idle tunnel is reaped promptly.
    let started = Instant::now();
    let mut c2 = TcpStream::connect(addr).unwrap();
    write!(c2, "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok")).unwrap();
    assert!(String::from_utf8_lossy(&read_until_double_crlf(&mut c2)).starts_with("HTTP/1.1 200 "));
    let _ = read_all_str(c2);
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn socks5_client_uses_atyp3_and_isolation_credentials() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let recorded = Arc::new(Mutex::new((String::new(), String::new(), 0u8, String::new(), 0u16)));
    let rec_clone = Arc::clone(&recorded);

    thread::spawn(move || {
        // 1. Success
        let (mut s, _) = listener.accept().unwrap();
        let mut g = [0u8; 2];
        s.read_exact(&mut g).unwrap();
        let mut methods = vec![0u8; usize::from(g[1])];
        s.read_exact(&mut methods).unwrap();
        s.write_all(&[0x05, 0x02]).unwrap();
        let mut ver = [0u8; 1];
        s.read_exact(&mut ver).unwrap();
        let mut ulen = [0u8; 1];
        s.read_exact(&mut ulen).unwrap();
        let mut user = vec![0u8; usize::from(ulen[0])];
        s.read_exact(&mut user).unwrap();
        let mut plen = [0u8; 1];
        s.read_exact(&mut plen).unwrap();
        let mut pass = vec![0u8; usize::from(plen[0])];
        s.read_exact(&mut pass).unwrap();
        s.write_all(&[0x01, 0x00]).unwrap();
        let mut req = [0u8; 4];
        s.read_exact(&mut req).unwrap();
        let mut nlen = [0u8; 1];
        s.read_exact(&mut nlen).unwrap();
        let mut name = vec![0u8; usize::from(nlen[0])];
        s.read_exact(&mut name).unwrap();
        let mut pbuf = [0u8; 2];
        s.read_exact(&mut pbuf).unwrap();
        *rec_clone.lock().unwrap() = (
            String::from_utf8(user).unwrap(),
            String::from_utf8(pass).unwrap(),
            req[3],
            String::from_utf8(name).unwrap(),
            u16::from_be_bytes(pbuf),
        );
        s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).unwrap();

        // 2. Host unreachable (0x04)
        let (mut s2, _) = listener.accept().unwrap();
        let mut g2 = [0u8; 2];
        s2.read_exact(&mut g2).unwrap();
        let mut m2 = vec![0u8; usize::from(g2[1])];
        s2.read_exact(&mut m2).unwrap();
        s2.write_all(&[0x05, 0x00]).unwrap();
        let mut r2 = [0u8; 4];
        s2.read_exact(&mut r2).unwrap();
        let mut nl2 = [0u8; 1];
        s2.read_exact(&mut nl2).unwrap();
        let mut nm2 = vec![0u8; usize::from(nl2[0])];
        s2.read_exact(&mut nm2).unwrap();
        let mut pb2 = [0u8; 2];
        s2.read_exact(&mut pb2).unwrap();
        s2.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).unwrap();
    });

    let _stream =
        socks5_connect(TORPROJECT, 80, "127.0.0.1", port, "run-abc", "heliosphere-run", Duration::from_secs(2))
            .unwrap();
    let rec = recorded.lock().unwrap();
    assert_eq!(rec.0, "run-abc");
    assert_eq!(rec.1, "heliosphere-run");
    assert_eq!(rec.2, 0x03);
    assert_eq!(rec.3, TORPROJECT);
    assert_eq!(rec.4, 80);

    let err = socks5_connect(TORPROJECT, 80, "127.0.0.1", port, "", "", Duration::from_secs(2)).unwrap_err();
    assert!(err.0.contains("unreachable"));
}

#[test]
fn run_slot_map_bounds_and_prunes_idle_entries() {
    let map = Arc::new(RunSlotMap::new(2));
    let g1 = map.acquire_timeout("r1", Duration::from_millis(50)).unwrap();
    let g2 = map.acquire_timeout("r1", Duration::from_millis(50)).unwrap();
    assert!(map.acquire_timeout("r1", Duration::from_millis(30)).is_none());
    // Separate run has its own ceiling.
    let g_other = map.acquire_timeout("r2", Duration::from_millis(50)).unwrap();
    assert!(map.contains("r1"));
    drop(g1);
    assert!(map.contains("r1"));
    drop(g2);
    assert!(!map.contains("r1"));
    drop(g_other);
    assert!(!map.contains("r2"));
}

#[test]
fn resp_client_executes_auth_select_and_commands() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen_cmds = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let seen_clone = Arc::clone(&seen_cmds);

    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let count: usize = line.trim().trim_start_matches('*').parse().unwrap();
            let mut args = Vec::with_capacity(count);
            for _ in 0..count {
                let mut len_line = String::new();
                reader.read_line(&mut len_line).unwrap();
                let len: usize = len_line.trim().trim_start_matches('$').parse().unwrap();
                let mut buf = vec![0u8; len];
                reader.read_exact(&mut buf).unwrap();
                let mut crlf = [0u8; 2];
                reader.read_exact(&mut crlf).unwrap();
                args.push(String::from_utf8_lossy(&buf).into_owned());
            }
            let cmd = args[0].clone();
            seen_clone.lock().unwrap().push(args);
            let reply: &[u8] = match cmd.as_str() {
                "AUTH" | "SELECT" | "SETEX" => b"+OK\r\n",
                "GET" => b"$11\r\nhello-world\r\n",
                "INCRBY" => b":42\r\n",
                "EXPIRE" | "INCR" => b":1\r\n",
                "XADD" => b"$3\r\n1-0\r\n",
                _ => b"-ERR unknown\r\n",
            };
            writer.write_all(reply).unwrap();
            writer.flush().unwrap();
        }
    });

    let client = RespClient::new(&format!("redis://user:pw@127.0.0.1:{port}/3"), 2000, 5000).unwrap();
    assert_eq!(client.get_policy("r1").unwrap().as_deref(), Some("hello-world"));
    assert_eq!(client.incr_bytes("r1", MeterClass::Model, 42).unwrap(), 42);
    client.trip_byte_cap("r1");
    client.record_event(&EgressEvent {
        run_id: "r1".to_owned(),
        decision: "blocked".to_owned(),
        host: "evil.example".to_owned(),
        port: 443,
        reason: "denied".to_owned(),
        sent: 0,
        received: 0,
        internal: false,
        component: "http".to_owned(),
    });

    let cmds = seen_cmds.lock().unwrap();
    assert_eq!(cmds[0], vec!["AUTH", "user", "pw"]);
    assert_eq!(cmds[1], vec!["SELECT", "3"]);
    assert_eq!(cmds[2], vec!["GET", "agent:egress:policy:r1"]);
    assert_eq!(cmds[3], vec!["INCRBY", "agent:egress:r1:model_bytes", "42"]);
    assert_eq!(cmds[4], vec!["SETEX", "agent:run:cancel:r1", "7200", "egress_cap"]);
    assert_eq!(cmds[5][0], "XADD");
    assert_eq!(cmds[5][1], "agent:egress:denied:r1");
    assert_eq!(cmds[6], vec!["EXPIRE", "agent:egress:denied:r1", "7200"]);
    assert_eq!(cmds[7], vec!["INCR", "agent:egress:r1:blocked"]);
}

#[test]
fn healthcheck_and_dial_failure_502() {
    let redis = Arc::new(FakeRedis::default());
    redis.set_policy(
        "r1",
        "tok",
        None,
        r#"{"mode":"allowlist","internal_allow":[{"host":"model-gateway","port":8810,"cidrs":["172.16.0.0/12"]}]}"#,
    );
    let (addr, _, _) =
        spawn_test_proxy(Config::default(), Arc::clone(&redis), &["172.18.0.9"], None, Some("gateway is down"));

    let mut c = TcpStream::connect(addr).unwrap();
    write!(c, "CONNECT model-gateway:8810 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok"))
        .unwrap();
    assert!(read_all_str(c).starts_with("HTTP/1.1 502 "));
    thread::sleep(Duration::from_millis(30));
    let denials = redis.denials.lock().unwrap();
    assert_eq!(denials[0].reason, "connect failed: gateway is down");
    assert_eq!(denials[0].component, "model");
    assert!(denials[0].internal);

    // Healthcheck succeeds against live listener.
    let tmp = std::env::temp_dir().join(format!("gw-resolv-{}.conf", std::process::id()));
    std::fs::write(&tmp, "nameserver 1.1.1.1\n").unwrap();
    assert!(run_healthcheck(addr.port(), &tmp).is_ok());
    std::fs::write(&tmp, "# NO EXTERNAL NAMESERVERS\n").unwrap();
    assert!(run_healthcheck(addr.port(), &tmp).is_err());
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn header_hardening_limits_eof_control_chars_and_slowloris() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = upstream.local_addr().unwrap();
    let mut cfg = Config::default();
    cfg.header_read_timeout = Duration::from_millis(200);
    let redis = Arc::new(FakeRedis::default());
    redis.set_policy("r1", "tok", None, r#"{"mode":"public_only"}"#);
    let (addr, dialer, _) = spawn_test_proxy(cfg, redis, &["93.184.216.34"], Some(up_addr), None);

    // 1. > MAX_HEADERS -> 431, nothing dialed.
    let mut c1 = TcpStream::connect(addr).unwrap();
    let mut req = format!("GET http://example.com/ HTTP/1.1\r\nProxy-Authorization: {}\r\n", basic_auth("r1", "tok"));
    for i in 0..260 {
        let _ = write!(req, "X-H-{i}: v\r\n");
    }
    req.push_str("\r\n");
    c1.write_all(req.as_bytes()).unwrap();
    assert!(read_all_str(c1).starts_with("HTTP/1.1 431 "));

    // 2. EOF mid-header -> closed cleanly without dialing.
    let mut c2 = TcpStream::connect(addr).unwrap();
    write!(c2, "GET http://example.com/ HTTP/1.1\r\nProxy-Authorization: {}\r\n", basic_auth("r1", "tok")).unwrap();
    let _ = c2.shutdown(Shutdown::Write);
    assert!(read_all_str(c2).is_empty());

    // 3. Embedded CR or NUL in header value -> 400.
    for bad in [b"X-Bad: a\rb\r\n".as_slice(), b"X-Bad: a\x00b\r\n".as_slice()] {
        let mut c = TcpStream::connect(addr).unwrap();
        let mut buf = b"GET http://example.com/ HTTP/1.1\r\n".to_vec();
        buf.extend_from_slice(bad);
        buf.extend_from_slice(b"\r\n");
        c.write_all(&buf).unwrap();
        assert!(read_all_str(c).starts_with("HTTP/1.1 400 "));
    }

    // 4. Slowloris trickle exceeds total header_read_timeout (200ms).
    let started = Instant::now();
    let mut c4 = TcpStream::connect(addr).unwrap();
    c4.write_all(b"GET http://example.com/ HTTP/1.1\r\n").unwrap();
    for _ in 0..20 {
        thread::sleep(Duration::from_millis(25));
        if c4.write_all(b"X").is_err() {
            break;
        }
    }
    let _ = read_all_str(c4);
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(dialer.dialed.lock().unwrap().is_empty());
}

#[test]
fn plain_http_preserves_latin1_brackets_ipv6_and_blocks_nul_uri() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = upstream.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let seen_clone = Arc::clone(&seen);
    thread::spawn(move || {
        for stream in upstream.incoming().take(2).flatten() {
            let mut s = stream;
            let head = read_until_double_crlf(&mut s);
            seen_clone.lock().unwrap().push(head);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            let _ = s.shutdown(Shutdown::Both);
        }
    });

    let redis = Arc::new(FakeRedis::default());
    redis.set_policy(
        "r1",
        "tok",
        None,
        r#"{"mode":"allowlist","allowed_domains":["*.allowed.example.com"],"allowed_cidrs":["2606:4700::/32"],"allowed_schemes":["http"],"allowed_ports":[80]}"#,
    );
    let (addr, _, _) = spawn_test_proxy(Config::default(), Arc::clone(&redis), &["93.184.216.34"], Some(up_addr), None);

    // 1. Latin-1 header value 0xFF is preserved verbatim (not UTF-8 0xC3 0xBF).
    let mut c1 = TcpStream::connect(addr).unwrap();
    let mut req = format!(
        "GET http://api.allowed.example.com/ HTTP/1.1\r\nProxy-Authorization: {}\r\nX-Latin1: ",
        basic_auth("r1", "tok")
    )
    .into_bytes();
    req.push(0xff);
    req.extend_from_slice(b"\r\n\r\n");
    c1.write_all(&req).unwrap();
    assert!(read_all_str(c1).ends_with("ok"));

    // 2. IPv6 literal Host header is bracketed.
    let mut c2 = TcpStream::connect(addr).unwrap();
    write!(c2, "GET http://[2606:4700::1]:80/v1 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok"))
        .unwrap();
    assert!(read_all_str(c2).ends_with("ok"));

    // 3. Absolute-URI with NUL-smuggled host -> 400 + escaped denial.
    let mut c3 = TcpStream::connect(addr).unwrap();
    let mut nul_req = b"GET http://evil.com\x00.allowed.example.com/ HTTP/1.1\r\nProxy-Authorization: ".to_vec();
    nul_req.extend_from_slice(basic_auth("r1", "tok").as_bytes());
    nul_req.extend_from_slice(b"\r\n\r\n");
    c3.write_all(&nul_req).unwrap();
    assert!(read_all_str(c3).starts_with("HTTP/1.1 400 "));

    let captured = seen.lock().unwrap();
    assert!(captured[0].windows(11).any(|w| w == b"x-latin1: \xff"));
    assert!(!captured[0].windows(2).any(|w| w == [0xc3, 0xbf]));
    assert!(String::from_utf8_lossy(&captured[1]).contains("Host: [2606:4700::1]\r\n"));
    let denials = redis.denials.lock().unwrap();
    assert_eq!(denials.len(), 1);
    assert_eq!(denials[0].host, "evil.com\\x00.allowed.example.com");
}

#[test]
fn relay_eof_closes_promptly_and_cap_edge_cases() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = upstream.local_addr().unwrap();
    thread::spawn(move || {
        // 1. Upstream sends short payload and closes immediately.
        let (mut s1, _) = upstream.accept().unwrap();
        let _ = s1.write_all(b"hi");
        let _ = s1.shutdown(Shutdown::Both);

        // 2. Internal grant overrun.
        let (mut s2, _) = upstream.accept().unwrap();
        let mut buf = Vec::new();
        let _ = s2.read_to_end(&mut buf);

        // 3. Egress cap below meter_flush_bytes.
        let (mut s3, _) = upstream.accept().unwrap();
        let mut buf = Vec::new();
        let _ = s3.read_to_end(&mut buf);
    });

    let mut cfg = Config::default();
    cfg.idle_timeout = Duration::from_secs(5);
    cfg.idle_poll = Duration::from_millis(25);
    cfg.max_internal_bytes = 50;
    cfg.meter_flush_bytes = 1024 * 1024;
    let redis = Arc::new(FakeRedis::default());
    redis.set_policy(
        "r1",
        "tok",
        Some(12),
        r#"{"mode":"allowlist","allowed_domains":["example.com"],"allowed_ports":[443],"internal_allow":[{"host":"memory-broker","port":8765,"cidrs":["172.16.0.0/12"]}]}"#,
    );
    let (addr, _, _) = spawn_test_proxy(cfg, Arc::clone(&redis), &["93.184.216.34"], Some(up_addr), None);

    // 1. Upstream EOF ends tunnel promptly without waiting 5s idle_timeout.
    let started = Instant::now();
    let mut c1 = TcpStream::connect(addr).unwrap();
    write!(c1, "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok")).unwrap();
    assert!(String::from_utf8_lossy(&read_until_double_crlf(&mut c1)).starts_with("HTTP/1.1 200 "));
    assert_eq!(read_all_str(c1), "hi");
    assert!(started.elapsed() < Duration::from_secs(1));

    // 2. Internal grant overrun closes without tripping egress_cap (separate proxy resolving 172.18.0.4).
    let mut cfg_int = Config::default();
    cfg_int.max_internal_bytes = 50;
    cfg_int.meter_flush_bytes = 8;
    let (addr_int, _, _) = spawn_test_proxy(cfg_int, Arc::clone(&redis), &["172.18.0.4"], Some(up_addr), None);
    let mut c2 = TcpStream::connect(addr_int).unwrap();
    write!(c2, "CONNECT memory-broker:8765 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok"))
        .unwrap();
    assert!(String::from_utf8_lossy(&read_until_double_crlf(&mut c2)).starts_with("HTTP/1.1 200 "));
    let _ = c2.write_all(&[b'z'; 200]);
    let _ = read_all_str(c2);
    thread::sleep(Duration::from_millis(40));
    assert!(redis.cancels.lock().unwrap().is_empty());

    // 3. Egress cap (12 bytes) below meter_flush_bytes (1 MiB) still trips cancel flag.
    let mut c3 = TcpStream::connect(addr).unwrap();
    write!(c3, "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok")).unwrap();
    assert!(String::from_utf8_lossy(&read_until_double_crlf(&mut c3)).starts_with("HTTP/1.1 200 "));
    let _ = c3.write_all(&[b'x'; 30]);
    let _ = read_all_str(c3);
    thread::sleep(Duration::from_millis(40));
    assert_eq!(redis.cancels.lock().unwrap().get("r1").map(String::as_str), Some("egress_cap"));
}

#[test]
fn run_slot_ceiling_returns_503_and_unauth_does_not_consume_slot() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = upstream.local_addr().unwrap();
    thread::spawn(move || {
        let (_s, _) = upstream.accept().unwrap();
        thread::sleep(Duration::from_secs(2));
    });

    let mut cfg = Config::default();
    cfg.max_connections_per_run = 1;
    cfg.run_slot_wait = Duration::from_millis(50);
    let redis = Arc::new(FakeRedis::default());
    redis.set_policy(
        "r1",
        "tok",
        None,
        r#"{"mode":"allowlist","allowed_domains":["example.com"],"allowed_ports":[443]}"#,
    );
    let (addr, _, _) = spawn_test_proxy(cfg, Arc::clone(&redis), &["93.184.216.34"], Some(up_addr), None);

    // Unauthenticated call returns 407 and consumes no slot.
    let mut unauth = TcpStream::connect(addr).unwrap();
    unauth.write_all(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n").unwrap();
    assert!(read_all_str(unauth).starts_with("HTTP/1.1 407 "));

    // First authenticated tunnel holds the sole slot.
    let mut held = TcpStream::connect(addr).unwrap();
    write!(held, "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok"))
        .unwrap();
    assert!(String::from_utf8_lossy(&read_until_double_crlf(&mut held)).starts_with("HTTP/1.1 200 "));

    // Second authenticated request gets 503 + denial row.
    let mut overflow = TcpStream::connect(addr).unwrap();
    write!(overflow, "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok"))
        .unwrap();
    assert!(read_all_str(overflow).starts_with("HTTP/1.1 503 "));
    drop(held);
    thread::sleep(Duration::from_millis(30));

    let denials = redis.denials.lock().unwrap();
    assert_eq!(denials.len(), 1);
    assert_eq!(denials[0].host, "-");
    assert_eq!(denials[0].port, 0);
    assert!(denials[0].reason.contains("connection ceiling"));
}

#[test]
fn model_meter_full_parity_and_timeout_isolation() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = upstream.local_addr().unwrap();
    thread::spawn(move || {
        // 1. Plain HTTP POST model call
        let (mut s1, _) = upstream.accept().unwrap();
        let _ = read_until_double_crlf(&mut s1);
        let mut body = [0u8; 40];
        let _ = s1.read_exact(&mut body);
        let _ = s1.write_all(&[b'a'; 60]);
        let _ = s1.shutdown(Shutdown::Both);

        // 2. Slow model response (300ms > idle_timeout 120ms, < model_idle_timeout 2s)
        let (mut s2, _) = upstream.accept().unwrap();
        thread::sleep(Duration::from_millis(300));
        let _ = s2.write_all(b"done");
        let _ = s2.shutdown(Shutdown::Both);

        // 3. Ordinary internal grant (slow 300ms > idle_timeout 120ms -> reaped)
        let (mut s3, _) = upstream.accept().unwrap();
        thread::sleep(Duration::from_millis(350));
        let _ = s3.write_all(b"late");
        let _ = s3.shutdown(Shutdown::Both);

        // 4. MAX_MODEL_BYTES=0 (never refuses, still counts)
        let (mut s4, _) = upstream.accept().unwrap();
        let _ = s4.write_all(b"ok");
        let _ = s4.shutdown(Shutdown::Both);

        // 5. Blob attempting to escalate ordinary grant to model meter
        let (mut s5, _) = upstream.accept().unwrap();
        let _ = s5.write_all(b"12345");
        let _ = s5.shutdown(Shutdown::Both);
    });

    let mut cfg = Config::default();
    cfg.idle_timeout = Duration::from_millis(120);
    cfg.idle_poll = Duration::from_millis(20);
    cfg.model_idle_timeout = Duration::from_secs(2);
    cfg.meter_flush_bytes = 1024 * 1024; // settled-at-close
    let redis = Arc::new(FakeRedis::default());
    let policy = r#"{"mode":"allowlist","allowed_schemes":["https"],"allowed_ports":[443],"internal_allow":[{"host":"model-gateway","port":8810,"cidrs":["172.16.0.0/12"]},{"host":"memory-broker","port":8765,"cidrs":["172.16.0.0/12"],"meter":"model","model":true}],"model_grants":["memory-broker:8765"]}"#;
    redis.set_policy("r1", "tok", None, policy);
    let (addr, _, _) = spawn_test_proxy(cfg, Arc::clone(&redis), &["172.18.0.9"], Some(up_addr), None);

    // 1. Plain HTTP POST settled at close.
    let mut c1 = TcpStream::connect(addr).unwrap();
    write!(
        c1,
        "POST http://model-gateway:8810/anthropic/v1/messages HTTP/1.1\r\nProxy-Authorization: {}\r\nContent-Length: 40\r\n\r\n{}",
        basic_auth("r1", "tok"),
        "q".repeat(40)
    )
    .unwrap();
    assert_eq!(read_all_str(c1).len(), 60);
    thread::sleep(Duration::from_millis(40));
    assert_eq!(redis.counter("r1:model_bytes"), 100);
    assert!(redis.allows.lock().unwrap().is_empty());

    // 2. Model tunnel outlives idle_timeout (120ms).
    let mut c2 = TcpStream::connect(addr).unwrap();
    write!(c2, "CONNECT model-gateway:8810 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok"))
        .unwrap();
    assert!(String::from_utf8_lossy(&read_until_double_crlf(&mut c2)).starts_with("HTTP/1.1 200 "));
    assert_eq!(read_all_str(c2), "done");

    // 3. Ordinary internal grant is reaped at idle_timeout (120ms).
    let mut c3 = TcpStream::connect(addr).unwrap();
    write!(c3, "CONNECT memory-broker:8765 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok"))
        .unwrap();
    assert!(String::from_utf8_lossy(&read_until_double_crlf(&mut c3)).starts_with("HTTP/1.1 200 "));
    assert!(read_all_str(c3).is_empty());

    // 4. MAX_MODEL_BYTES=0 disables backstop even at huge spend, still increments.
    let mut cfg0 = Config::default();
    cfg0.max_model_bytes = 0;
    let redis0 = Arc::new(FakeRedis::default());
    redis0.set_policy("r1", "tok", None, policy);
    redis0.set_counter("r1:model_bytes", 10_000_000_000_000);
    let (addr0, _, _) = spawn_test_proxy(cfg0, Arc::clone(&redis0), &["172.18.0.9"], Some(up_addr), None);
    let mut c4 = TcpStream::connect(addr0).unwrap();
    write!(c4, "CONNECT model-gateway:8810 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok"))
        .unwrap();
    assert!(String::from_utf8_lossy(&read_until_double_crlf(&mut c4)).starts_with("HTTP/1.1 200 "));
    assert_eq!(read_all_str(c4), "ok");
    thread::sleep(Duration::from_millis(40));
    assert_eq!(redis0.counter("r1:model_bytes"), 10_000_000_000_002);

    // 5. Blob cannot escalate memory-broker to model meter.
    let mut c5 = TcpStream::connect(addr0).unwrap();
    write!(c5, "CONNECT memory-broker:8765 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok"))
        .unwrap();
    assert!(String::from_utf8_lossy(&read_until_double_crlf(&mut c5)).starts_with("HTTP/1.1 200 "));
    assert_eq!(read_all_str(c5), "12345");
    thread::sleep(Duration::from_millis(40));
    assert_eq!(redis0.counter("r1:internal_bytes"), 5);

    // 6. Poisoned model DNS -> 403 with component="model", internal=true.
    let (addr_bad, _, _) = spawn_test_proxy(Config::default(), Arc::clone(&redis0), &["8.8.8.8"], None, None);
    let mut c6 = TcpStream::connect(addr_bad).unwrap();
    write!(c6, "CONNECT model-gateway:8810 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok"))
        .unwrap();
    assert!(read_all_str(c6).starts_with("HTTP/1.1 403 "));
    thread::sleep(Duration::from_millis(30));
    let denials = redis0.denials.lock().unwrap();
    assert_eq!(denials[0].component, "model");
    assert!(denials[0].internal);
}

#[test]
fn resp_client_retries_trip_byte_cap_evicts_idle_and_caps_line() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepts = Arc::new(AtomicUsize::new(0));
    let setex_count = Arc::new(AtomicUsize::new(0));
    let acc_clone = Arc::clone(&accepts);
    let setex_clone = Arc::clone(&setex_count);

    thread::spawn(move || {
        // Conn 1: answers GET, then closes (simulating idle server drop before trip_byte_cap).
        let (mut s1, _) = listener.accept().unwrap();
        acc_clone.fetch_add(1, Ordering::SeqCst);
        let mut buf = [0u8; 256];
        let _ = s1.read(&mut buf);
        let _ = s1.write_all(b"$2\r\nok\r\n");
        let _ = s1.shutdown(Shutdown::Both);

        // Conn 2: receives retried SETEX and answers +OK.
        let (mut s2, _) = listener.accept().unwrap();
        acc_clone.fetch_add(1, Ordering::SeqCst);
        let n = s2.read(&mut buf).unwrap_or(0);
        if String::from_utf8_lossy(&buf[..n]).contains("SETEX") {
            setex_clone.fetch_add(1, Ordering::SeqCst);
        }
        let _ = s2.write_all(b"+OK\r\n");
        let _ = s2.shutdown(Shutdown::Both);

        // Conn 3: fresh connection after max_idle_age eviction; returns oversized RESP line (>64 KiB).
        let (mut s3, _) = listener.accept().unwrap();
        acc_clone.fetch_add(1, Ordering::SeqCst);
        let _ = s3.read(&mut buf);
        let mut huge = vec![b'A'; 70_000];
        huge[0] = b'+';
        huge.extend_from_slice(b"\r\n");
        let _ = s3.write_all(&huge);
    });

    let client = RespClient::new(&format!("redis://127.0.0.1:{port}/0"), 2000, 5000)
        .unwrap()
        .with_max_idle_age(Duration::from_millis(40));
    assert_eq!(client.get_policy("r1").unwrap().as_deref(), Some("ok"));
    thread::sleep(Duration::from_millis(10));
    // trip_byte_cap retries on fresh conn 2 after conn 1 closed.
    client.trip_byte_cap("r1");
    assert_eq!(setex_count.load(Ordering::SeqCst), 1);

    // Wait past max_idle_age so conn 2 is evicted; conn 3 returns oversized line -> error.
    thread::sleep(Duration::from_millis(60));
    let err = client.get_policy("r1").unwrap_err();
    assert!(err.contains("64 KiB"));
    assert_eq!(accepts.load(Ordering::SeqCst), 3);
}

#[test]
fn metrics_server_serves_concurrent_requests_without_blocking() {
    let metrics = Arc::new(Metrics::new());
    metrics.inc_request("allowed", "http");
    let (m_addr, _) = spawn_metrics_server("127.0.0.1:0".parse().unwrap(), metrics).unwrap();

    // Hold one slow client open without sending a request.
    let _slow = TcpStream::connect(m_addr).unwrap();
    thread::sleep(Duration::from_millis(20));

    // A second client still gets scraped immediately (does not block for 2s).
    let started = Instant::now();
    let mut fast = TcpStream::connect(m_addr).unwrap();
    fast.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
    let body = read_all_str(fast);
    assert!(body.contains("HTTP/1.1 200 OK"));
    assert!(body.contains(r#"agent_egress_requests_total{decision="allowed",component="http"} 1"#));
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn f1_per_ip_and_pre_auth_slots_prevent_global_lockout() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = upstream.local_addr().unwrap();
    thread::spawn(move || {
        for stream in upstream.incoming().flatten() {
            thread::spawn(move || {
                let mut s = stream;
                let mut buf = [0u8; 16];
                let _ = s.read(&mut buf);
                thread::sleep(Duration::from_millis(500));
            });
        }
    });

    // Per-IP cap drops excess idle connections without blocking accept or consuming global slots.
    let mut cfg = Config::default();
    cfg.max_connections = 4;
    cfg.max_pre_auth_connections = 4;
    cfg.max_connections_per_ip = 2;
    cfg.header_read_timeout = Duration::from_secs(5);
    let redis = Arc::new(FakeRedis::default());
    redis.set_policy("r1", "tok", None, r#"{"mode":"public_only"}"#);
    let dialer = Arc::new(RedirectDialer { target: Some(up_addr), dialed: Mutex::new(Vec::new()), fail_msg: None });
    let state = Arc::new(ProxyState::new(
        cfg,
        Arc::clone(&redis) as Arc<dyn RedisStore>,
        Arc::new(FixedResolver(vec!["93.184.216.34".parse().unwrap()])),
        dialer,
        Arc::new(Metrics::new()),
    ));
    let (addr, _) = spawn_proxy_server("127.0.0.1:0".parse().unwrap(), Arc::clone(&state)).unwrap();

    let idle1 = TcpStream::connect(addr).unwrap();
    let idle2 = TcpStream::connect(addr).unwrap();
    thread::sleep(Duration::from_millis(30));
    assert_eq!(state.global_slots.available(), 4, "unauth connections must not hold global slots");
    assert_eq!(state.pre_auth_slots.available(), 2);

    // 3rd connection from the same IP is dropped promptly.
    let mut extra = TcpStream::connect(addr).unwrap();
    extra.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    let mut buf = [0u8; 16];
    assert_eq!(extra.read(&mut buf).unwrap_or(0), 0);
    drop((idle1, idle2));
    thread::sleep(Duration::from_millis(30));

    // Exhausting global_slots returns 503 to the next authenticated client without stalling accept.
    let mut cfg2 = Config::default();
    cfg2.max_connections = 1;
    cfg2.max_pre_auth_connections = 4;
    cfg2.max_connections_per_ip = 8;
    cfg2.run_slot_wait = Duration::from_millis(50);
    let (addr2, _, _) = spawn_test_proxy(cfg2, Arc::clone(&redis), &["93.184.216.34"], Some(up_addr), None);
    let mut held = TcpStream::connect(addr2).unwrap();
    write!(held, "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok"))
        .unwrap();
    assert!(String::from_utf8_lossy(&read_until_double_crlf(&mut held)).starts_with("HTTP/1.1 200 "));
    let mut overflow = TcpStream::connect(addr2).unwrap();
    write!(overflow, "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok"))
        .unwrap();
    assert!(read_all_str(overflow).starts_with("HTTP/1.1 503 "));
}

#[test]
fn f2_concurrent_tunnels_share_byte_cap_and_trip_cancel() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = upstream.local_addr().unwrap();
    let total_rx = Arc::new(AtomicUsize::new(0));
    let rx_clone = Arc::clone(&total_rx);
    thread::spawn(move || {
        for stream in upstream.incoming().flatten() {
            let rx = Arc::clone(&rx_clone);
            thread::spawn(move || {
                let mut s = stream;
                let mut buf = [0u8; 256];
                loop {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            rx.fetch_add(n, Ordering::SeqCst);
                        }
                    }
                }
            });
        }
    });

    let mut cfg = Config::default();
    cfg.meter_flush_bytes = 1024 * 1024;
    cfg.egress_overrun_percent = 0;
    cfg.max_connections_per_run = 24;
    cfg.max_connections_per_ip = 32;
    let redis = Arc::new(FakeRedis::default());
    redis.set_policy(
        "r1",
        "tok",
        Some(100),
        r#"{"mode":"allowlist","allowed_domains":["example.com"],"allowed_ports":[443]}"#,
    );
    let (addr, _, _) = spawn_test_proxy(cfg, Arc::clone(&redis), &["93.184.216.34"], Some(up_addr), None);

    // Open 16 concurrent tunnels; each sends 10 bytes (well below 100-byte cap and 1 MiB flush).
    let mut clients = Vec::new();
    for _ in 0..16 {
        let mut c = TcpStream::connect(addr).unwrap();
        write!(c, "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok"))
            .unwrap();
        assert!(String::from_utf8_lossy(&read_until_double_crlf(&mut c)).starts_with("HTTP/1.1 200 "));
        clients.push(c);
    }
    for mut c in clients {
        let _ = c.write_all(&[b'x'; 10]);
        let _ = c.shutdown(Shutdown::Write);
        let _ = read_all_str(c);
    }
    thread::sleep(Duration::from_millis(80));

    assert!(total_rx.load(Ordering::SeqCst) <= 100, "received {} > 100", total_rx.load(Ordering::SeqCst));
    assert_eq!(redis.cancels.lock().unwrap().get("r1").map(String::as_str), Some("egress_cap"));
    assert_eq!(redis.counter("r1:bytes"), 100);
}

#[test]
fn f3_total_header_bytes_limit_returns_431() {
    let redis = Arc::new(FakeRedis::default());
    redis.set_policy("r1", "tok", None, r#"{"mode":"public_only"}"#);
    let (addr, dialer, _) = spawn_test_proxy(Config::default(), redis, &["93.184.216.34"], None, None);

    let mut c = TcpStream::connect(addr).unwrap();
    c.write_all(b"GET http://example.com/ HTTP/1.1\r\n").unwrap();
    let val = "v".repeat(20_000);
    for i in 0..4 {
        let _ = write!(c, "X-Big-{i}: {val}\r\n");
    }
    let _ = c.write_all(b"\r\n");
    assert!(read_all_str(c).starts_with("HTTP/1.1 431 "));
    assert!(dialer.dialed.lock().unwrap().is_empty());
}

#[test]
fn f5_redis_event_truncates_oversized_host_and_reason_and_rejects_long_scheme() {
    // Wire truncation in RespClient::record_event.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let seen_clone = Arc::clone(&seen);
    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let count: usize = line.trim().trim_start_matches('*').parse().unwrap();
        for _ in 0..count {
            let mut len_line = String::new();
            reader.read_line(&mut len_line).unwrap();
            let len: usize = len_line.trim().trim_start_matches('$').parse().unwrap();
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf).unwrap();
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).unwrap();
            seen_clone.lock().unwrap().push(buf);
        }
        let _ = writer.write_all(b"$3\r\n1-0\r\n:1\r\n:1\r\n");
    });

    let client = RespClient::new(&format!("redis://127.0.0.1:{port}/0"), 2000, 5000).unwrap();
    client.record_event(&EgressEvent {
        run_id: "r1".to_owned(),
        decision: "blocked".to_owned(),
        host: "h".repeat(10_000),
        port: 443,
        reason: "r".repeat(10_000),
        sent: 0,
        received: 0,
        internal: false,
        component: "http".to_owned(),
    });
    let args = seen.lock().unwrap();
    let host_idx = args.iter().position(|a| a == b"host").unwrap() + 1;
    let reason_idx = args.iter().position(|a| a == b"reason").unwrap() + 1;
    assert_eq!(args[host_idx].len(), MAX_EVENT_HOST_BYTES);
    assert_eq!(args[reason_idx].len(), MAX_EVENT_REASON_BYTES);

    // Oversized scheme returns 400 and does not record a huge denial reason.
    let redis = Arc::new(FakeRedis::default());
    redis.set_policy("r1", "tok", None, r#"{"mode":"allowlist","allowed_schemes":["http"]}"#);
    let (addr, _, _) = spawn_test_proxy(Config::default(), Arc::clone(&redis), &["93.184.216.34"], None, None);
    let mut c = TcpStream::connect(addr).unwrap();
    write!(
        c,
        "GET {}://example.com/ HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n",
        "a".repeat(64),
        basic_auth("r1", "tok")
    )
    .unwrap();
    assert!(read_all_str(c).starts_with("HTTP/1.1 400 "));
    assert!(redis.denials.lock().unwrap().is_empty());
}

#[allow(clippy::cast_possible_truncation)]
fn build_client_hello(sni: &str) -> Vec<u8> {
    let name = sni.as_bytes();
    let mut sni_ext = Vec::new();
    let list_len = (3 + name.len()) as u16;
    sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
    sni_ext.extend_from_slice(&(2 + list_len).to_be_bytes());
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0x00);
    sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(name);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    body.extend_from_slice(&[0x11; 32]); // random
    body.push(0); // session id len
    body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
    body.extend_from_slice(&[0x13, 0x01]);
    body.extend_from_slice(&[1, 0]); // compression
    body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&sni_ext);

    let mut hs = Vec::new();
    hs.push(0x01); // ClientHello
    let hs_len = body.len() as u32;
    hs.extend_from_slice(&[(hs_len >> 16) as u8, (hs_len >> 8) as u8, hs_len as u8]);
    hs.extend_from_slice(&body);
    hs
}

#[allow(clippy::cast_possible_truncation)]
fn wrap_tls_record(payload: &[u8]) -> Vec<u8> {
    let mut rec = Vec::with_capacity(5 + payload.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    rec.extend_from_slice(payload);
    rec
}

#[test]
fn f6_connect_inspector_blocks_sni_and_host_mismatch_including_fragmented() {
    let hs_ok = build_client_hello("EXAMPLE.COM.");
    let mut insp = TunnelInspector::new("example.com");
    let rec_ok = wrap_tls_record(&hs_ok);
    assert_eq!(insp.feed(&rec_ok[..10]), InspectDecision::NeedMore);
    assert_eq!(insp.feed(&rec_ok[10..]), InspectDecision::Allow);
    assert_eq!(insp.take_buffer(), rec_ok);

    // Fragmented TLS records with mismatched SNI.
    let hs_bad = build_client_hello("evil.cdn.example");
    let mid = hs_bad.len() / 2;
    let mut frag = wrap_tls_record(&hs_bad[..mid]);
    frag.extend_from_slice(&wrap_tls_record(&hs_bad[mid..]));
    let mut insp_bad = TunnelInspector::new("example.com");
    assert_eq!(insp_bad.feed(&frag), InspectDecision::Reject("TLS SNI does not match CONNECT host"));

    // Duplicate Host header and truncated SNI extension are rejected.
    let mut insp_dup = TunnelInspector::new("example.com");
    assert_eq!(
        insp_dup.feed(b"GET / HTTP/1.1\r\nHost: example.com\r\nHost: evil.example\r\n\r\n"),
        InspectDecision::Reject("multiple HTTP Host headers inside CONNECT")
    );
    let mut insp_trunc = TunnelInspector::new("example.com");
    let mut trunc_body = vec![0x03, 0x03];
    trunc_body.extend_from_slice(&[0x11; 32]);
    trunc_body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0, 0, 4, 0, 0, 0, 0]);
    let mut trunc_hs = vec![0x01, 0, 0, u8::try_from(trunc_body.len()).unwrap()];
    trunc_hs.extend_from_slice(&trunc_body);
    assert_eq!(insp_trunc.feed(&wrap_tls_record(&trunc_hs)), InspectDecision::Reject("malformed TLS ClientHello"));

    // End-to-end: mismatched SNI and mismatched plain-HTTP Host forward 0 bytes and record denial.
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = upstream.local_addr().unwrap();
    let forwarded = Arc::new(AtomicUsize::new(0));
    let fwd_clone = Arc::clone(&forwarded);
    thread::spawn(move || {
        for stream in upstream.incoming().take(2).flatten() {
            let fwd = Arc::clone(&fwd_clone);
            thread::spawn(move || {
                let mut s = stream;
                let mut buf = Vec::new();
                let _ = s.read_to_end(&mut buf);
                fwd.fetch_add(buf.len(), Ordering::SeqCst);
            });
        }
    });
    let redis = Arc::new(FakeRedis::default());
    redis.set_policy(
        "r1",
        "tok",
        None,
        r#"{"mode":"allowlist","allowed_domains":["example.com"],"allowed_ports":[80,443]}"#,
    );
    let (addr, _, _) = spawn_test_proxy(Config::default(), Arc::clone(&redis), &["93.184.216.34"], Some(up_addr), None);

    let mut c1 = TcpStream::connect(addr).unwrap();
    write!(c1, "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok")).unwrap();
    assert!(String::from_utf8_lossy(&read_until_double_crlf(&mut c1)).starts_with("HTTP/1.1 200 "));
    c1.write_all(&frag).unwrap();
    assert!(read_all_str(c1).is_empty());

    let mut c2 = TcpStream::connect(addr).unwrap();
    write!(c2, "CONNECT example.com:80 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok")).unwrap();
    assert!(String::from_utf8_lossy(&read_until_double_crlf(&mut c2)).starts_with("HTTP/1.1 200 "));
    c2.write_all(b"GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n").unwrap();
    assert!(read_all_str(c2).is_empty());

    thread::sleep(Duration::from_millis(60));
    assert_eq!(forwarded.load(Ordering::SeqCst), 0);
    assert!(redis.allows.lock().unwrap().is_empty());
    let denials = redis.denials.lock().unwrap();
    assert_eq!(denials.len(), 2);
    assert!(denials[0].reason.contains("SNI"));
    assert!(denials[1].reason.contains("Host"));
}

#[test]
fn f7_f9_metrics_enforces_cidr_allowlist_and_per_ip_cap() {
    let metrics = Arc::new(Metrics::new());
    let denied_cidr = vec![IpCidr::parse("10.0.0.0/8").unwrap()];
    let (m_addr, _) =
        spawn_metrics_server_with_cidrs("127.0.0.1:0".parse().unwrap(), Arc::clone(&metrics), denied_cidr).unwrap();
    let mut c = TcpStream::connect(m_addr).unwrap();
    c.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    let mut buf = [0u8; 32];
    assert_eq!(c.read(&mut buf).unwrap_or(0), 0);

    // Per-IP cap of 2 drops the 3rd concurrent connection from loopback.
    let (m_addr2, _) = spawn_metrics_server("127.0.0.1:0".parse().unwrap(), metrics).unwrap();
    let _s1 = TcpStream::connect(m_addr2).unwrap();
    let _s2 = TcpStream::connect(m_addr2).unwrap();
    thread::sleep(Duration::from_millis(20));
    let mut s3 = TcpStream::connect(m_addr2).unwrap();
    s3.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    assert_eq!(s3.read(&mut buf).unwrap_or(0), 0);
}

#[test]
fn egress_overrun_grace_lets_inflight_finish_blocks_new_and_kills_past_hard_cap() {
    use gravitywell::config::{DEFAULT_EGRESS_OVERRUN_PERCENT, MAX_EGRESS_OVERRUN_PERCENT, egress_hard_cap};

    assert_eq!(DEFAULT_EGRESS_OVERRUN_PERCENT, 10);
    assert_eq!(egress_hard_cap(10_000_000, 10), 11_000_000);
    assert_eq!(egress_hard_cap(0, 10), 0);
    assert_eq!(egress_hard_cap(1000, 99), egress_hard_cap(1000, MAX_EGRESS_OVERRUN_PERCENT));

    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = upstream.local_addr().unwrap();
    let total_rx = Arc::new(AtomicUsize::new(0));
    let rx_clone = Arc::clone(&total_rx);
    thread::spawn(move || {
        for stream in upstream.incoming().flatten() {
            let rx = Arc::clone(&rx_clone);
            thread::spawn(move || {
                let mut s = stream;
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            rx.fetch_add(n, Ordering::SeqCst);
                        }
                    }
                }
            });
        }
    });

    // Soft cap = 1000 B, default 10% grace => hard cap = 1100 B.
    let mut cfg = Config::default();
    cfg.meter_flush_bytes = 1024 * 1024;
    let redis = Arc::new(FakeRedis::default());
    redis.set_policy(
        "r1",
        "tok",
        Some(1000),
        r#"{"mode":"allowlist","allowed_domains":["example.com"],"allowed_ports":[443]}"#,
    );
    let (addr, _, _) = spawn_test_proxy(cfg, Arc::clone(&redis), &["93.184.216.34"], Some(up_addr), None);

    // 1. In-flight transfer sends 1050 B (5% over 1000 B soft cap, within 1100 B hard cap).
    //    Must complete intact WITHOUT setting egress_cap cancel flag.
    let mut c1 = TcpStream::connect(addr).unwrap();
    write!(c1, "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok")).unwrap();
    assert!(String::from_utf8_lossy(&read_until_double_crlf(&mut c1)).starts_with("HTTP/1.1 200 "));
    c1.write_all(&[b'x'; 1050]).unwrap();
    let _ = c1.shutdown(Shutdown::Write);
    let _ = read_all_str(c1);
    thread::sleep(Duration::from_millis(50));

    assert_eq!(total_rx.load(Ordering::SeqCst), 1050);
    assert_eq!(redis.counter("r1:bytes"), 1050);
    assert!(redis.cancels.lock().unwrap().is_empty(), "soft-cap grace must not kill the run");

    // 2. Any new connection after soft cap is reached must immediately get 403.
    let mut c2 = TcpStream::connect(addr).unwrap();
    write!(c2, "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r1", "tok")).unwrap();
    assert!(read_all_str(c2).starts_with("HTTP/1.1 403 "));

    // 3. A fresh run whose in-flight transfer exceeds hard cap (1100 B) trips egress_cap
    //    AND blocks even tiny subsequent requests via is_cap_tripped.
    redis.set_policy(
        "r2",
        "tok",
        Some(1000),
        r#"{"mode":"allowlist","allowed_domains":["example.com"],"allowed_ports":[443]}"#,
    );
    let mut c3 = TcpStream::connect(addr).unwrap();
    write!(c3, "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r2", "tok")).unwrap();
    assert!(String::from_utf8_lossy(&read_until_double_crlf(&mut c3)).starts_with("HTTP/1.1 200 "));
    c3.write_all(&[b'y'; 2000]).unwrap();
    let _ = read_all_str(c3);
    thread::sleep(Duration::from_millis(50));

    assert_eq!(redis.cancels.lock().unwrap().get("r2").map(String::as_str), Some("egress_cap"));
    let mut c4 = TcpStream::connect(addr).unwrap();
    write!(c4, "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic_auth("r2", "tok")).unwrap();
    assert!(read_all_str(c4).starts_with("HTTP/1.1 403 "));
}
