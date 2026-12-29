#![no_std]
//! Pure no_std Event Loop, Storage (localStorage/sessionStorage), Origin Security Policy & Fetch Queue.

extern crate alloc;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use abanto_kernel_hal::PlatformClock;

pub type TaskId = u64;

pub struct ScheduledTimer {
    pub id: TaskId,
    pub due_micros: u64,
}

pub struct EventLoop {
    pub macrotasks: VecDeque<TaskId>,
    pub microtasks: VecDeque<TaskId>,
    pub raf_callbacks: Vec<TaskId>,
    pub timers: Vec<ScheduledTimer>,
}

impl Default for EventLoop {
    fn default() -> Self {
        Self::new()
    }
}

pub const MAX_TIMERS: usize = 512;
pub const MAX_STORAGE_KEYS_PER_ORIGIN: usize = 512;

impl EventLoop {
    pub fn new() -> Self {
        Self {
            macrotasks: VecDeque::new(),
            microtasks: VecDeque::new(),
            raf_callbacks: Vec::new(),
            timers: Vec::new(),
        }
    }

    pub fn try_set_timeout<C: PlatformClock>(&mut self, clock: &C, id: TaskId, delay_ms: u64) -> Result<(), &'static str> {
        if self.timers.len() >= MAX_TIMERS {
            return Err("EventLoop timer budget exceeded");
        }
        let due_micros = clock.monotonic_micros().saturating_add(delay_ms * 1000);
        self.timers.push(ScheduledTimer { id, due_micros });
        Ok(())
    }

    pub fn set_timeout<C: PlatformClock>(&mut self, clock: &C, id: TaskId, delay_ms: u64) {
        let _ = self.try_set_timeout(clock, id, delay_ms);
    }

    pub fn clear_timeout(&mut self, id: TaskId) {
        self.timers.retain(|t| t.id != id);
    }

    pub fn queue_microtask(&mut self, id: TaskId) {
        self.microtasks.push_back(id);
    }

    pub fn request_animation_frame(&mut self, id: TaskId) {
        self.raf_callbacks.push(id);
    }

    pub fn turn<C: PlatformClock, F: FnMut(TaskId)>(&mut self, clock: &C, mut run: F) {
        let now = clock.monotonic_micros();
        let mut remaining = Vec::new();
        for t in self.timers.drain(..) {
            if t.due_micros <= now {
                self.macrotasks.push_back(t.id);
            } else {
                remaining.push(t);
            }
        }
        self.timers = remaining;

        if let Some(macro_id) = self.macrotasks.pop_front() {
            run(macro_id);
        }
        while let Some(micro_id) = self.microtasks.pop_front() {
            run(micro_id);
        }
        let raf_batch = core::mem::take(&mut self.raf_callbacks);
        for raf_id in raf_batch {
            run(raf_id);
        }
    }
}

/// Origin-partitioned key-value storage (`localStorage` / `sessionStorage`).
pub struct OriginStorage {
    buckets: BTreeMap<String, BTreeMap<String, String>>,
}

impl Default for OriginStorage {
    fn default() -> Self {
        Self::new()
    }
}

impl OriginStorage {
    pub fn new() -> Self {
        Self { buckets: BTreeMap::new() }
    }

    pub fn try_set_item(&mut self, origin: &str, key: &str, value: &str) -> Result<(), &'static str> {
        let bucket = self.buckets.entry(origin.to_string()).or_default();
        if !bucket.contains_key(key) && bucket.len() >= MAX_STORAGE_KEYS_PER_ORIGIN {
            return Err("OriginStorage key quota exceeded");
        }
        bucket.insert(key.to_string(), value.to_string());
        Ok(())
    }

    pub fn set_item(&mut self, origin: &str, key: &str, value: &str) {
        let _ = self.try_set_item(origin, key, value);
    }

    pub fn get_item(&self, origin: &str, key: &str) -> Option<&str> {
        self.buckets.get(origin)?.get(key).map(|s| s.as_str())
    }

    pub fn remove_item(&mut self, origin: &str, key: &str) {
        if let Some(bucket) = self.buckets.get_mut(origin) {
            bucket.remove(key);
        }
    }

    pub fn clear_origin(&mut self, origin: &str) {
        self.buckets.remove(origin);
    }
}

/// Minimal Same-Origin & CSP enforcement helper.
pub fn is_same_origin(origin_a: &str, origin_b: &str) -> bool {
    origin_a.trim().eq_ignore_ascii_case(origin_b.trim())
}

pub fn csp_allows_script(csp_header: Option<&str>, target_origin: &str) -> bool {
    let Some(csp) = csp_header else { return true };
    for directive in csp.split(';') {
        let t = directive.trim();
        if let Some(sources) = t.strip_prefix("script-src") {
            let srcs = sources.trim();
            if srcs.contains('*') || srcs.contains(target_origin) {
                return true;
            }
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeClock(u64);
    impl PlatformClock for FakeClock {
        fn monotonic_micros(&self) -> u64 { self.0 }
        fn sleep_micros(&self, _micros: u64) {}
    }

    #[test]
    fn microtasks_and_storage_isolation() {
        let mut loop_ = EventLoop::new();
        loop_.macrotasks.push_back(1);
        loop_.queue_microtask(2);
        loop_.request_animation_frame(3);
        let mut order = Vec::new();
        loop_.turn(&FakeClock(0), |id| order.push(id));
        assert_eq!(order, alloc::vec![1, 2, 3]);

        let mut st = OriginStorage::new();
        st.set_item("https://a.test", "k", "1");
        assert_eq!(st.get_item("https://b.test", "k"), None);
        assert_eq!(st.get_item("https://a.test", "k"), Some("1"));
        assert!(!csp_allows_script(Some("script-src 'self'"), "https://evil.test"));
    }
}
