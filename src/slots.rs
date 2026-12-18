use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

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
}

impl Drop for SemaphoreGuard {
    fn drop(&mut self) {
        self.sem.release();
    }
}

#[derive(Debug)]
struct RunGate {
    sem: Semaphore,
    /// Number of threads currently holding or waiting on a permit for this run.
    active: AtomicUsize,
}

#[derive(Debug)]
pub struct RunSlotMap {
    max_per_run: usize,
    gates: Mutex<HashMap<String, Arc<RunGate>>>,
}

impl RunSlotMap {
    #[must_use]
    pub fn new(max_per_run: usize) -> Self {
        Self { max_per_run: max_per_run.max(1), gates: Mutex::new(HashMap::new()) }
    }

    #[must_use]
    pub fn acquire_timeout(self: &Arc<Self>, run_id: &str, timeout: Duration) -> Option<RunSlotGuard> {
        let gate = {
            let mut map = self.gates.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = map.entry(run_id.to_owned()).or_insert_with(|| {
                Arc::new(RunGate { sem: Semaphore::new(self.max_per_run), active: AtomicUsize::new(0) })
            });
            entry.active.fetch_add(1, Ordering::AcqRel);
            Arc::clone(entry)
        };

        if !gate.sem.acquire_timeout(timeout) {
            self.decrement_and_prune(run_id, &gate);
            return None;
        }

        Some(RunSlotGuard { map: Arc::clone(self), run_id: run_id.to_owned(), gate })
    }

    fn decrement_and_prune(&self, run_id: &str, gate: &Arc<RunGate>) {
        let mut map = self.gates.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if gate.active.fetch_sub(1, Ordering::AcqRel) == 1
            && map.get(run_id).is_some_and(|current| Arc::ptr_eq(current, gate))
        {
            map.remove(run_id);
        }
    }

    #[must_use]
    pub fn contains(&self, run_id: &str) -> bool {
        self.gates.lock().unwrap_or_else(std::sync::PoisonError::into_inner).contains_key(run_id)
    }

    #[must_use]
    pub fn available(&self, run_id: &str) -> usize {
        self.gates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(run_id)
            .map_or(self.max_per_run, |g| g.sem.available())
    }
}

#[derive(Debug)]
pub struct RunSlotGuard {
    map: Arc<RunSlotMap>,
    run_id: String,
    gate: Arc<RunGate>,
}

impl Drop for RunSlotGuard {
    fn drop(&mut self) {
        self.gate.sem.release();
        self.map.decrement_and_prune(&self.run_id, &self.gate);
    }
}
