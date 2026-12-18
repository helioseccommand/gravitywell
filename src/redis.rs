use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::config::{
    CANCEL_PREFIX, COUNTER_PREFIX, DENIALS_PREFIX, EGRESS_CAP_MARKER, EVENTS_PREFIX, LogLevel, MAX_EVENT_HOST_BYTES,
    MAX_EVENT_REASON_BYTES, MAX_HEADER_LINE_BYTES, MAX_RUN_ID_BYTES, POLICY_PREFIX, STREAM_TTL_SECS, log_line,
};
use crate::policy::escape_host_for_log_bounded;
use crate::{MeterClass, counter_suffix};

const REDIS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REDIS_IO_TIMEOUT: Duration = Duration::from_secs(5);
const REDIS_MAX_IDLE_CONNS: usize = 16;
const REDIS_MAX_IDLE_AGE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedisUrl {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub db: u32,
}

impl RedisUrl {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.starts_with("rediss://") {
            return Err("TLS rediss:// URLs are not supported".to_owned());
        }
        let rest = trimmed.strip_prefix("redis://").ok_or_else(|| "REDIS_URL must start with redis://".to_owned())?;

        // Strip query string if present.
        let without_query = rest.split_once('?').map_or(rest, |(a, _)| a);
        let (authority, db) = match without_query.split_once('/') {
            Some((auth, path)) => {
                let db_str = path.trim();
                let db = if db_str.is_empty() {
                    0
                } else {
                    db_str.parse::<u32>().map_err(|_| format!("invalid Redis DB index '{db_str}'"))?
                };
                (auth, db)
            }
            None => (without_query, 0),
        };

        let (username, password, hostport) = match authority.rsplit_once('@') {
            Some((userinfo, hp)) => {
                let (u, p) = if let Some((u_raw, p_raw)) = userinfo.split_once(':') {
                    let u = if u_raw.is_empty() { None } else { Some(percent_decode(u_raw)) };
                    let p = Some(percent_decode(p_raw));
                    (u, p)
                } else {
                    let u = if userinfo.is_empty() { None } else { Some(percent_decode(userinfo)) };
                    (u, None)
                };
                (u, p, hp)
            }
            None => (None, None, authority),
        };

        let (host, port) = if let Some(bracketed) = hostport.strip_prefix('[') {
            let (h, after) =
                bracketed.split_once(']').ok_or_else(|| "unclosed IPv6 literal in REDIS_URL".to_owned())?;
            let port = if after.is_empty() {
                6379
            } else {
                let p_str = after.strip_prefix(':').ok_or_else(|| "invalid port separator in REDIS_URL".to_owned())?;
                p_str.parse::<u16>().map_err(|_| format!("invalid Redis port '{p_str}'"))?
            };
            (h.to_owned(), port)
        } else if let Some((h, p_str)) = hostport.rsplit_once(':') {
            let port = p_str.parse::<u16>().map_err(|_| format!("invalid Redis port '{p_str}'"))?;
            (h.to_owned(), port)
        } else {
            (hostport.to_owned(), 6379)
        };

        if host.is_empty() || port == 0 {
            return Err("REDIS_URL missing host or valid port".to_owned());
        }

        Ok(Self { host, port, username, password, db })
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'%'
            && let (Some(&h1), Some(&h2)) = (bytes.get(i.wrapping_add(1)), bytes.get(i.wrapping_add(2)))
            && let (Some(d1), Some(d2)) = (hex_val(h1), hex_val(h2))
        {
            out.push((d1 << 4) | d2);
            i = i.wrapping_add(3);
            continue;
        }
        out.push(b);
        i = i.wrapping_add(1);
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(b.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(b.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressEvent {
    pub run_id: String,
    pub decision: String,
    pub host: String,
    pub port: u16,
    pub reason: String,
    pub sent: u64,
    pub received: u64,
    pub internal: bool,
    pub component: String,
}

pub trait RedisStore: Send + Sync {
    fn get_policy(&self, run_id: &str) -> Result<Option<String>, String>;
    fn record_event(&self, event: &EgressEvent);
    fn incr_bytes(&self, run_id: &str, meter: MeterClass, delta: u64) -> Result<u64, String>;
    fn bytes_used(&self, run_id: &str, meter: MeterClass) -> u64;
    fn trip_byte_cap(&self, run_id: &str);
    fn is_cap_tripped(&self, _run_id: &str) -> bool {
        false
    }
}

#[derive(Debug)]
enum RespValue {
    Simple(String),
    Int(i64),
    Bulk(String),
    Null,
    Array,
}

#[derive(Debug)]
struct RespConn {
    reader: BufReader<TcpStream>,
    last_used: Instant,
}

impl RespConn {
    fn connect(url: &RedisUrl) -> Result<Self, String> {
        let mut addrs = (url.host.as_str(), url.port)
            .to_socket_addrs()
            .map_err(|e| format!("cannot resolve Redis host '{}': {e}", url.host))?;
        let mut last_err = None;
        let mut stream_opt = None;
        for addr in &mut addrs {
            match TcpStream::connect_timeout(&addr, REDIS_CONNECT_TIMEOUT) {
                Ok(s) => {
                    stream_opt = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let Some(stream) = stream_opt else {
            let err = last_err.map_or_else(|| "no addresses returned".to_owned(), |e| e.to_string());
            return Err(format!("Redis connect failed: {err}"));
        };
        let _ = stream.set_read_timeout(Some(REDIS_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(REDIS_IO_TIMEOUT));
        let _ = stream.set_nodelay(true);
        let mut conn = Self { reader: BufReader::new(stream), last_used: Instant::now() };

        if let Some(password) = &url.password {
            if let Some(username) = &url.username {
                conn.command(&[b"AUTH", username.as_bytes(), password.as_bytes()])?;
            } else {
                conn.command(&[b"AUTH", password.as_bytes()])?;
            }
        }
        if url.db != 0 {
            let db_str = url.db.to_string();
            conn.command(&[b"SELECT", db_str.as_bytes()])?;
        }
        Ok(conn)
    }

    fn command(&mut self, args: &[&[u8]]) -> Result<RespValue, String> {
        let mut buf = Vec::with_capacity(128);
        encode_cmd(args, &mut buf);
        self.write_all(&buf)?;
        self.read_reply()
    }

    fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        let stream = self.reader.get_mut();
        stream.write_all(data).map_err(|e| format!("Redis write error: {e}"))?;
        stream.flush().map_err(|e| format!("Redis flush error: {e}"))
    }

    fn read_line_trimmed(&mut self) -> Result<String, String> {
        let mut line = Vec::new();
        loop {
            let avail = match self.reader.fill_buf() {
                Ok(buf) => buf,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => return Err(format!("Redis read error: {err}")),
            };
            if avail.is_empty() {
                return Err("Redis closed connection".to_owned());
            }
            let (take, done) = match avail.iter().position(|&b| b == b'\n') {
                Some(pos) => (pos.saturating_add(1), true),
                None => (avail.len(), false),
            };
            if line.len().saturating_add(take) > MAX_HEADER_LINE_BYTES {
                return Err("RESP header line exceeds 64 KiB limit".to_owned());
            }
            if let Some(slice) = avail.get(0..take) {
                line.extend_from_slice(slice);
            }
            self.reader.consume(take);
            if done {
                break;
            }
        }
        if line.ends_with(b"\n") {
            let _ = line.pop();
        }
        if line.ends_with(b"\r") {
            let _ = line.pop();
        }
        Ok(String::from_utf8_lossy(&line).into_owned())
    }

    fn read_reply(&mut self) -> Result<RespValue, String> {
        self.read_reply_depth(0)
    }

    fn read_reply_depth(&mut self, depth: u8) -> Result<RespValue, String> {
        if depth > 8 {
            return Err("RESP nesting too deep".to_owned());
        }
        let line = self.read_line_trimmed()?;
        let mut chars = line.chars();
        let prefix = chars.next().ok_or_else(|| "empty RESP reply".to_owned())?;
        let rest = chars.as_str();
        match prefix {
            '+' => Ok(RespValue::Simple(rest.to_owned())),
            '-' => Err(format!("Redis error: {rest}")),
            ':' => rest.parse::<i64>().map(RespValue::Int).map_err(|_| format!("invalid RESP integer '{rest}'")),
            '$' => {
                let len = rest.parse::<isize>().map_err(|_| format!("invalid RESP bulk length '{rest}'"))?;
                if len < 0 {
                    return Ok(RespValue::Null);
                }
                let ulen = usize::try_from(len).map_err(|_| "negative RESP bulk length".to_owned())?;
                if ulen > 16 * 1024 * 1024 {
                    return Err("RESP bulk string exceeds 16 MiB limit".to_owned());
                }
                let mut data = vec![0u8; ulen];
                self.reader.read_exact(&mut data).map_err(|e| format!("Redis read bulk error: {e}"))?;
                let mut crlf = [0u8; 2];
                self.reader.read_exact(&mut crlf).map_err(|e| format!("Redis read CRLF error: {e}"))?;
                Ok(RespValue::Bulk(String::from_utf8_lossy(&data).into_owned()))
            }
            '*' => {
                let len = rest.parse::<isize>().map_err(|_| format!("invalid RESP array length '{rest}'"))?;
                if len < 0 {
                    return Ok(RespValue::Null);
                }
                let ulen = usize::try_from(len).map_err(|_| "negative RESP array length".to_owned())?;
                for _ in 0..ulen {
                    let _ = self.read_reply_depth(depth.saturating_add(1))?;
                }
                Ok(RespValue::Array)
            }
            other => Err(format!("unexpected RESP prefix '{other}'")),
        }
    }
}

fn encode_cmd(args: &[&[u8]], buf: &mut Vec<u8>) {
    buf.push(b'*');
    buf.extend_from_slice(args.len().to_string().as_bytes());
    buf.extend_from_slice(b"\r\n");
    for arg in args {
        buf.push(b'$');
        buf.extend_from_slice(arg.len().to_string().as_bytes());
        buf.extend_from_slice(b"\r\n");
        buf.extend_from_slice(arg);
        buf.extend_from_slice(b"\r\n");
    }
}

#[derive(Debug)]
pub struct RespClient {
    url: RedisUrl,
    events_maxlen: usize,
    denials_maxlen: usize,
    max_idle_age: Duration,
    pool: Mutex<Vec<RespConn>>,
}

impl RespClient {
    pub fn new(raw_url: &str, events_maxlen: usize, denials_maxlen: usize) -> Result<Self, String> {
        let url = RedisUrl::parse(raw_url)?;
        Ok(Self { url, events_maxlen, denials_maxlen, max_idle_age: REDIS_MAX_IDLE_AGE, pool: Mutex::new(Vec::new()) })
    }

    #[must_use]
    pub const fn with_max_idle_age(mut self, max_idle_age: Duration) -> Self {
        self.max_idle_age = max_idle_age;
        self
    }

    fn take_conn(&self) -> Option<RespConn> {
        let now = Instant::now();
        let mut guard = self.pool.lock().ok()?;
        while let Some(conn) = guard.pop() {
            if now.saturating_duration_since(conn.last_used) <= self.max_idle_age {
                return Some(conn);
            }
        }
        None
    }

    fn return_conn(&self, mut conn: RespConn) {
        conn.last_used = Instant::now();
        if let Ok(mut guard) = self.pool.lock()
            && guard.len() < REDIS_MAX_IDLE_CONNS
        {
            guard.push(conn);
        }
    }

    fn run_once<T, F>(&self, f: F) -> Result<T, String>
    where
        F: FnOnce(&mut RespConn) -> Result<T, String>,
    {
        let mut conn = match self.take_conn() {
            Some(c) => c,
            None => RespConn::connect(&self.url)?,
        };
        match f(&mut conn) {
            Ok(val) => {
                self.return_conn(conn);
                Ok(val)
            }
            Err(err) => Err(err),
        }
    }

    fn run_idempotent<T, F>(&self, mut f: F) -> Result<T, String>
    where
        F: FnMut(&mut RespConn) -> Result<T, String>,
    {
        if let Some(mut conn) = self.take_conn()
            && let Ok(val) = f(&mut conn)
        {
            self.return_conn(conn);
            return Ok(val);
        }
        let mut fresh = RespConn::connect(&self.url)?;
        let val = f(&mut fresh)?;
        self.return_conn(fresh);
        Ok(val)
    }
}

impl RedisStore for RespClient {
    fn get_policy(&self, run_id: &str) -> Result<Option<String>, String> {
        let key = format!("{POLICY_PREFIX}{run_id}");
        self.run_idempotent(|conn| match conn.command(&[b"GET", key.as_bytes()])? {
            RespValue::Bulk(s) | RespValue::Simple(s) => Ok(Some(s)),
            RespValue::Null => Ok(None),
            RespValue::Int(n) => Ok(Some(n.to_string())),
            RespValue::Array => Err("unexpected RESP array for GET".to_owned()),
        })
    }

    fn record_event(&self, event: &EgressEvent) {
        let suffix = counter_suffix(&event.decision);
        let blocked = suffix == "blocked";
        let prefix = if blocked { DENIALS_PREFIX } else { EVENTS_PREFIX };
        let stream = format!("{prefix}{}", event.run_id);
        let maxlen = (if blocked { self.denials_maxlen } else { self.events_maxlen }).to_string();
        let port_str = event.port.to_string();
        let sent_str = event.sent.to_string();
        let recv_str = event.received.to_string();
        let internal_str = if event.internal { "1" } else { "0" };
        let ttl_str = STREAM_TTL_SECS.to_string();
        let counter_key = format!("{COUNTER_PREFIX}{}:{suffix}", event.run_id);
        let total_bytes = event.sent.saturating_add(event.received);

        let host = truncate_utf8(&event.host, MAX_EVENT_HOST_BYTES);
        let reason = truncate_utf8(&event.reason, MAX_EVENT_REASON_BYTES);

        let mut buf = Vec::with_capacity(512);
        let mut count = 3usize;
        encode_cmd(
            &[
                b"XADD",
                stream.as_bytes(),
                b"MAXLEN",
                b"~",
                maxlen.as_bytes(),
                b"*",
                b"decision",
                event.decision.as_bytes(),
                b"host",
                host.as_bytes(),
                b"port",
                port_str.as_bytes(),
                b"reason",
                reason.as_bytes(),
                b"bytes_sent",
                sent_str.as_bytes(),
                b"bytes_received",
                recv_str.as_bytes(),
                b"internal",
                internal_str.as_bytes(),
                b"component",
                event.component.as_bytes(),
            ],
            &mut buf,
        );
        encode_cmd(&[b"EXPIRE", stream.as_bytes(), ttl_str.as_bytes()], &mut buf);
        encode_cmd(&[b"INCR", counter_key.as_bytes()], &mut buf);
        if total_bytes > 0 {
            let bytes_suffix = if event.internal { "internal_bytes" } else { "bytes" };
            let bytes_key = format!("{COUNTER_PREFIX}{}:{bytes_suffix}", event.run_id);
            let delta_str = total_bytes.to_string();
            encode_cmd(&[b"INCRBY", bytes_key.as_bytes(), delta_str.as_bytes()], &mut buf);
            count = count.saturating_add(1);
        }

        if let Err(err) = self.run_once(|conn| {
            conn.write_all(&buf)?;
            for _ in 0..count {
                let _ = conn.read_reply()?;
            }
            Ok(())
        }) {
            log_line(LogLevel::Debug, &format!("failed to record egress event: {err}"));
        }
    }

    fn incr_bytes(&self, run_id: &str, meter: MeterClass, delta: u64) -> Result<u64, String> {
        let key = format!("{COUNTER_PREFIX}{run_id}:{}", meter.redis_suffix());
        let delta_str = delta.to_string();
        match self.run_once(|conn| conn.command(&[b"INCRBY", key.as_bytes(), delta_str.as_bytes()])) {
            Ok(RespValue::Int(n)) => Ok(u64::try_from(n).unwrap_or(0)),
            Ok(RespValue::Bulk(s) | RespValue::Simple(s)) => Ok(s.parse::<u64>().unwrap_or(0)),
            Ok(RespValue::Null | RespValue::Array) => Err("unexpected RESP reply for INCRBY".to_owned()),
            Err(err) => {
                let safe_id = escape_host_for_log_bounded(run_id, MAX_RUN_ID_BYTES);
                log_line(LogLevel::Debug, &format!("failed to publish relayed bytes for run {safe_id}: {err}"));
                Err(err)
            }
        }
    }

    fn bytes_used(&self, run_id: &str, meter: MeterClass) -> u64 {
        let key = format!("{COUNTER_PREFIX}{run_id}:{}", meter.redis_suffix());
        match self.run_idempotent(|conn| conn.command(&[b"GET", key.as_bytes()])) {
            Ok(RespValue::Bulk(s) | RespValue::Simple(s)) => s.parse::<u64>().unwrap_or(0),
            Ok(RespValue::Int(n)) => u64::try_from(n).unwrap_or(0),
            Ok(RespValue::Null | RespValue::Array) | Err(_) => 0,
        }
    }

    fn trip_byte_cap(&self, run_id: &str) {
        let key = format!("{CANCEL_PREFIX}{run_id}");
        let ttl_str = STREAM_TTL_SECS.to_string();
        let _ = self.run_idempotent(|conn| {
            conn.command(&[b"SETEX", key.as_bytes(), ttl_str.as_bytes(), EGRESS_CAP_MARKER.as_bytes()])
        });
    }

    fn is_cap_tripped(&self, run_id: &str) -> bool {
        let key = format!("{CANCEL_PREFIX}{run_id}");
        matches!(
            self.run_idempotent(|conn| conn.command(&[b"GET", key.as_bytes()])),
            Ok(RespValue::Bulk(s) | RespValue::Simple(s)) if s == EGRESS_CAP_MARKER
        )
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let end = s.floor_char_boundary(max_bytes);
    s.get(0..end).unwrap_or("")
}
