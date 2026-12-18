use std::fmt::Write as _;
use std::io::{Read, Write as IoWrite};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use crate::policy::IpCidr;
use crate::slots::{Semaphore, SemaphoreGuard, SlotMap};

const MAX_METRICS_CONNS: usize = 8;
const MAX_METRICS_CONNS_PER_IP: usize = 2;
const METRICS_STACK_BYTES: usize = 256 * 1024;
const METRICS_IO_TIMEOUT: Duration = Duration::from_secs(1);

const DECISIONS: [&str; 3] = ["allowed", "blocked", "unauthorized"];
const COMPONENTS: [&str; 4] = ["http", "model", "onion", "tor_exit"];

#[derive(Debug, Default)]
pub struct Metrics {
    requests: [[AtomicU64; 4]; 3],
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
}

impl Metrics {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inc_request(&self, decision: &str, component: &str) {
        let d_idx = match decision {
            "allowed" => 0,
            "blocked" => 1,
            "unauthorized" => 2,
            _ => return,
        };
        let c_idx = match component {
            "model" => 1,
            "onion" => 2,
            "tor_exit" => 3,
            _ => 0,
        };
        if let Some(counter) = self.requests.get(d_idx).and_then(|row| row.get(c_idx)) {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn inc_bytes(&self, direction: &str, amount: u64) {
        match direction {
            "up" => {
                self.bytes_up.fetch_add(amount, Ordering::Relaxed);
            }
            "down" => {
                self.bytes_down.fetch_add(amount, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    #[must_use]
    pub fn request_count(&self, decision: &str, component: &str) -> u64 {
        let d_idx = match decision {
            "allowed" => 0,
            "blocked" => 1,
            "unauthorized" => 2,
            _ => return 0,
        };
        let c_idx = match component {
            "http" => 0,
            "model" => 1,
            "onion" => 2,
            "tor_exit" => 3,
            _ => return 0,
        };
        self.requests.get(d_idx).and_then(|row| row.get(c_idx)).map_or(0, |c| c.load(Ordering::Relaxed))
    }

    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1024);
        out.push_str("# HELP agent_egress_requests_total Egress proxy decisions\n");
        out.push_str("# TYPE agent_egress_requests_total counter\n");
        for (d_idx, decision) in DECISIONS.iter().enumerate() {
            for (c_idx, component) in COMPONENTS.iter().enumerate() {
                let val =
                    self.requests.get(d_idx).and_then(|row| row.get(c_idx)).map_or(0, |c| c.load(Ordering::Relaxed));
                let _ = writeln!(
                    out,
                    "agent_egress_requests_total{{decision=\"{decision}\",component=\"{component}\"}} {val}"
                );
            }
        }
        out.push_str("# HELP agent_egress_bytes_total Bytes relayed through the egress proxy\n");
        out.push_str("# TYPE agent_egress_bytes_total counter\n");
        let _ = writeln!(out, "agent_egress_bytes_total{{direction=\"up\"}} {}", self.bytes_up.load(Ordering::Relaxed));
        let _ =
            writeln!(out, "agent_egress_bytes_total{{direction=\"down\"}} {}", self.bytes_down.load(Ordering::Relaxed));
        out
    }
}

pub fn spawn_metrics_server(
    addr: SocketAddr,
    metrics: Arc<Metrics>,
) -> Result<(SocketAddr, thread::JoinHandle<()>), std::io::Error> {
    spawn_metrics_server_with_cidrs(addr, metrics, Vec::new())
}

pub fn spawn_metrics_server_with_cidrs(
    addr: SocketAddr,
    metrics: Arc<Metrics>,
    allow_cidrs: Vec<IpCidr>,
) -> Result<(SocketAddr, thread::JoinHandle<()>), std::io::Error> {
    let listener = TcpListener::bind(addr)?;
    let local = listener.local_addr()?;
    let slots = Arc::new(Semaphore::new(MAX_METRICS_CONNS));
    let ip_slots = Arc::new(SlotMap::<IpAddr>::new(MAX_METRICS_CONNS_PER_IP));
    let handle = thread::Builder::new().name("metrics".to_owned()).spawn(move || {
        for stream in listener.incoming().flatten() {
            let Ok(peer) = stream.peer_addr() else {
                continue;
            };
            let ip = peer.ip();
            if !allow_cidrs.is_empty() && !allow_cidrs.iter().any(|cidr| cidr.contains(ip)) {
                continue;
            }
            let Some(ip_guard) = ip_slots.try_acquire(&ip) else {
                continue;
            };
            let Some(guard) = SemaphoreGuard::try_acquire(Arc::clone(&slots)) else {
                continue;
            };
            let metrics_clone = Arc::clone(&metrics);
            let _ = thread::Builder::new().name("metrics-conn".to_owned()).stack_size(METRICS_STACK_BYTES).spawn(
                move || {
                    let _ip_guard = ip_guard;
                    let _guard = guard;
                    handle_metrics_conn(stream, &metrics_clone);
                },
            );
        }
    })?;
    Ok((local, handle))
}

fn handle_metrics_conn(mut stream: TcpStream, metrics: &Metrics) {
    let _ = stream.set_read_timeout(Some(METRICS_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(METRICS_IO_TIMEOUT));
    let mut buf = [0u8; 4096];
    let _ = stream.read(&mut buf);
    let body = metrics.render();
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}
