use std::collections::HashMap;
use std::hash::Hash;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::MeterClass;

#[derive(Debug)]
pub struct Semaphore {
    available: Mutex<usize>,
    cvar: Condvar,
}

impl Semaphore {
    #[must_use]
    pub const fn new(permits: usize) -> Self {
        Self { available: Mutex::new(permits), cvar: Condvar::new() }
    }

    pub fn acquire(&self) {
        let mut avail = self.available.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        while *avail == 0 {
            avail = self.cvar.wait(avail).unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        *avail = avail.saturating_sub(1);
    }

    #[must_use]
    pub fn acquire_timeout(&self, timeout: Duration) -> bool {
        let deadline = Instant::now().checked_add(timeout);
        let mut avail = self.available.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        while *avail == 0 {
            let remaining = match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return false;
                    }
                    dl.saturating_duration_since(now)
                }
                None => return false,
            };
            let (next, res) =
                self.cvar.wait_timeout(avail, remaining).unwrap_or_else(std::sync::PoisonError::into_inner);
            avail = next;
            if res.timed_out() && *avail == 0 {
                return false;
            }
        }
        *avail = avail.saturating_sub(1);
        true
    }

    #[must_use]
    pub fn try_acquire(&self) -> bool {
        let mut avail = self.available.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if *avail == 0 {
            return false;
        }
        *avail = avail.saturating_sub(1);
        true
    }

    pub fn release(&self) {
        let mut avail = self.available.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        *avail = avail.saturating_add(1);
        drop(avail);
        self.cvar.notify_one();
    }

    #[must_use]
    pub fn available(&self) -> usize {
        *self.available.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[derive(Debug)]
pub struct SemaphoreGuard {
    sem: Arc<Semaphore>,
}

impl SemaphoreGuard {
    #[must_use]
    pub fn acquire(sem: Arc<Semaphore>) -> Self {
        sem.acquire();
        Self { sem }
    }

    #[must_use]
    pub fn try_acquire(sem: Arc<Semaphore>) -> Option<Self> {
        sem.try_acquire().then_some(Self { sem })
    }

    #[must_use]
    pub fn acquire_timeout(sem: Arc<Semaphore>, timeout: Duration) -> Option<Self> {
        sem.acquire_timeout(timeout).then_some(Self { sem })
    }
}

impl Drop for SemaphoreGuard {
    fn drop(&mut self) {
        self.sem.release();
    }
}

#[derive(Debug)]
struct KeyGate {
    sem: Semaphore,
    /// Number of threads currently holding or waiting on a permit for this key.
    active: AtomicUsize,
}

#[derive(Debug)]
pub struct SlotMap<K: Eq + Hash + Clone> {
    max_per_key: usize,
    gates: Mutex<HashMap<K, Arc<KeyGate>>>,
}

impl<K: Eq + Hash + Clone> SlotMap<K> {
    #[must_use]
    pub fn new(max_per_key: usize) -> Self {
        Self { max_per_key: max_per_key.max(1), gates: Mutex::new(HashMap::new()) }
    }

    fn get_or_insert(&self, key: &K) -> Arc<KeyGate> {
        let mut map = self.gates.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = map.entry(key.clone()).or_insert_with(|| {
            Arc::new(KeyGate { sem: Semaphore::new(self.max_per_key), active: AtomicUsize::new(0) })
        });
        entry.active.fetch_add(1, Ordering::AcqRel);
        Arc::clone(entry)
    }

    #[must_use]
    pub fn try_acquire(self: &Arc<Self>, key: &K) -> Option<SlotGuard<K>> {
        let gate = self.get_or_insert(key);
        if !gate.sem.try_acquire() {
            self.decrement_and_prune(key, &gate);
            return None;
        }
        Some(SlotGuard { map: Arc::clone(self), key: key.clone(), gate })
    }

    #[must_use]
    pub fn acquire_timeout(self: &Arc<Self>, key: &K, timeout: Duration) -> Option<SlotGuard<K>> {
        let gate = self.get_or_insert(key);
        if !gate.sem.acquire_timeout(timeout) {
            self.decrement_and_prune(key, &gate);
            return None;
        }
        Some(SlotGuard { map: Arc::clone(self), key: key.clone(), gate })
    }

    fn decrement_and_prune(&self, key: &K, gate: &Arc<KeyGate>) {
        let mut map = self.gates.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if gate.active.fetch_sub(1, Ordering::AcqRel) == 1
            && map.get(key).is_some_and(|current| Arc::ptr_eq(current, gate))
        {
            map.remove(key);
        }
    }

    #[must_use]
    pub fn contains(&self, key: &K) -> bool {
        self.gates.lock().unwrap_or_else(std::sync::PoisonError::into_inner).contains_key(key)
    }

    #[must_use]
    pub fn available(&self, key: &K) -> usize {
        self.gates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(key)
            .map_or(self.max_per_key, |g| g.sem.available())
    }
}

#[derive(Debug)]
pub struct SlotGuard<K: Eq + Hash + Clone> {
    map: Arc<SlotMap<K>>,
    key: K,
    gate: Arc<KeyGate>,
}

impl<K: Eq + Hash + Clone> Drop for SlotGuard<K> {
    fn drop(&mut self) {
        self.gate.sem.release();
        self.map.decrement_and_prune(&self.key, &self.gate);
    }
}

#[derive(Debug)]
pub struct RunSlotMap {
    inner: Arc<SlotMap<String>>,
}

impl RunSlotMap {
    #[must_use]
    pub fn new(max_per_run: usize) -> Self {
        Self { inner: Arc::new(SlotMap::new(max_per_run)) }
    }

    #[must_use]
    pub fn acquire_timeout(&self, run_id: &str, timeout: Duration) -> Option<RunSlotGuard> {
        let key = run_id.to_owned();
        self.inner.acquire_timeout(&key, timeout).map(|guard| RunSlotGuard { _guard: guard })
    }

    #[must_use]
    pub fn contains(&self, run_id: &str) -> bool {
        let key = run_id.to_owned();
        self.inner.contains(&key)
    }

    #[must_use]
    pub fn available(&self, run_id: &str) -> usize {
        let key = run_id.to_owned();
        self.inner.available(&key)
    }
}

#[derive(Debug)]
pub struct RunSlotGuard {
    _guard: SlotGuard<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapLimits {
    /// Admission cap for new connections. Once cumulative bytes reach `soft`,
    /// new connections are blocked while in-flight transfers may finish up to `hard`.
    pub soft: u64,
    /// Hard relay cutoff (`hard >= soft`). Exceeding `hard` closes the transfer
    /// and trips `agent:run:cancel:<run_id>=egress_cap` for egress meters.
    pub hard: u64,
}

impl CapLimits {
    #[must_use]
    pub const fn strict(limit: u64) -> Self {
        Self { soft: limit, hard: limit }
    }

    #[must_use]
    pub const fn with_grace(soft: u64, hard: u64) -> Self {
        let clamped_hard = if hard < soft { soft } else { hard };
        Self { soft, hard: clamped_hard }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReserveOutcome {
    Allowed,
    Flush { delta: u64, entered_grace: bool },
    Exceeded,
}

#[derive(Debug)]
struct MeterState {
    known_total: u64,
    unflushed: u64,
    in_flight: u64,
    active: usize,
    soft_logged: bool,
}

#[derive(Debug)]
struct RunMeter {
    state: Mutex<MeterState>,
}

/// Process-local shared byte-cap accumulator keyed by `(run_id, MeterClass)`.
/// Lock ordering: always acquire `meters` before `RunMeter::state`.
#[derive(Debug, Default)]
pub struct RunMeterMap {
    meters: Mutex<HashMap<(String, MeterClass), Arc<RunMeter>>>,
}

impl RunMeterMap {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn current_total(&self, run_id: &str, meter: MeterClass, floor: u64) -> u64 {
        let key = (run_id.to_owned(), meter);
        let map = self.meters.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entry) = map.get(&key) else {
            return floor;
        };
        let mut st = entry.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        st.known_total = st.known_total.max(floor);
        st.known_total.saturating_add(st.in_flight).saturating_add(st.unflushed)
    }

    #[must_use]
    pub fn acquire(self: &Arc<Self>, run_id: &str, meter: MeterClass, seed_total: u64) -> RunMeterGuard {
        let key = (run_id.to_owned(), meter);
        let mut map = self.meters.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = Arc::clone(map.entry(key.clone()).or_insert_with(|| {
            Arc::new(RunMeter {
                state: Mutex::new(MeterState {
                    known_total: seed_total,
                    unflushed: 0,
                    in_flight: 0,
                    active: 0,
                    soft_logged: false,
                }),
            })
        }));
        {
            let mut st = entry.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            st.known_total = st.known_total.max(seed_total);
            st.active = st.active.saturating_add(1);
        }
        drop(map);
        RunMeterGuard { map: Arc::clone(self), key, meter: entry }
    }
}

#[derive(Debug)]
pub struct RunMeterGuard {
    map: Arc<RunMeterMap>,
    key: (String, MeterClass),
    meter: Arc<RunMeter>,
}

impl RunMeterGuard {
    #[must_use]
    pub fn reserve(&self, len: u64, limits: Option<CapLimits>, flush_bytes: u64) -> ReserveOutcome {
        let mut st = self.meter.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let projected = st.known_total.saturating_add(st.in_flight).saturating_add(st.unflushed).saturating_add(len);
        if limits.is_some_and(|lim| projected > lim.hard) {
            return ReserveOutcome::Exceeded;
        }
        st.unflushed = st.unflushed.saturating_add(len);
        let entered_grace = limits.is_some_and(|lim| lim.hard > lim.soft && projected > lim.soft && !st.soft_logged);
        if entered_grace {
            st.soft_logged = true;
        }
        let threshold = limits.map_or(flush_bytes, |lim| flush_bytes.min(lim.soft.max(1))).max(1);
        if entered_grace || st.unflushed >= threshold {
            let delta = st.unflushed;
            st.unflushed = 0;
            st.in_flight = st.in_flight.saturating_add(delta);
            ReserveOutcome::Flush { delta, entered_grace }
        } else {
            ReserveOutcome::Allowed
        }
    }

    #[must_use]
    pub fn take_unflushed(&self) -> u64 {
        let mut st = self.meter.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if st.unflushed == 0 {
            return 0;
        }
        let delta = st.unflushed;
        st.unflushed = 0;
        st.in_flight = st.in_flight.saturating_add(delta);
        delta
    }

    pub fn finish_flush(&self, delta: u64, new_total: u64) -> u64 {
        let mut st = self.meter.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        st.in_flight = st.in_flight.saturating_sub(delta);
        st.known_total = st.known_total.max(new_total);
        st.known_total.saturating_add(st.in_flight).saturating_add(st.unflushed)
    }

    pub fn fail_flush(&self, delta: u64) {
        let mut st = self.meter.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        st.in_flight = st.in_flight.saturating_sub(delta);
        st.unflushed = st.unflushed.saturating_add(delta);
    }
}

impl Drop for RunMeterGuard {
    fn drop(&mut self) {
        let mut map = self.map.meters.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let should_remove = {
            let mut st = self.meter.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            st.active = st.active.saturating_sub(1);
            st.active == 0 && st.unflushed == 0 && st.in_flight == 0
        };
        if should_remove && map.get(&self.key).is_some_and(|current| Arc::ptr_eq(current, &self.meter)) {
            map.remove(&self.key);
        }
    }
}
