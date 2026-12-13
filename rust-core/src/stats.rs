use serde::Serialize;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_LOG_LINES: usize = 80;

#[derive(Debug, Serialize, Clone)]
pub struct StatsSnapshot {
    pub host_running: bool,
    pub client_running: bool,
    pub udp_fast_path_ready: bool,
    pub tcp_active: u64,
    pub tcp_total: u64,
    pub udp_flows_active: u64,
    pub udp_packets_tx: u64,
    pub udp_packets_rx: u64,
    pub dns_queries: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub connected_clients: u64,
    pub blocked_requests: u64,
    pub recent_domains: Vec<String>,
    pub logs: Vec<String>,
}

pub struct EngineStats {
    pub host_running: AtomicBool,
    pub client_running: AtomicBool,
    pub udp_fast_path_ready: AtomicBool,
    pub host_generation: AtomicU64,
    pub client_generation: AtomicU64,
    pub tcp_active: AtomicU64,
    pub tcp_total: AtomicU64,
    pub udp_flows_active: AtomicU64,
    pub udp_packets_tx: AtomicU64,
    pub udp_packets_rx: AtomicU64,
    pub dns_queries: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
    pub connected_clients: AtomicU64,
    pub blocked_requests: AtomicU64,
    last_error_log_epoch_s: AtomicU64,
    recent_domains: Mutex<VecDeque<String>>,
    logs: Mutex<VecDeque<String>>,
}

impl Default for EngineStats {
    fn default() -> Self {
        Self::new()
    }
}

impl EngineStats {
    pub fn new() -> Self {
        Self {
            host_running: AtomicBool::new(false),
            client_running: AtomicBool::new(false),
            udp_fast_path_ready: AtomicBool::new(false),
            host_generation: AtomicU64::new(0),
            client_generation: AtomicU64::new(0),
            tcp_active: AtomicU64::new(0),
            tcp_total: AtomicU64::new(0),
            udp_flows_active: AtomicU64::new(0),
            udp_packets_tx: AtomicU64::new(0),
            udp_packets_rx: AtomicU64::new(0),
            dns_queries: AtomicU64::new(0),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
            connected_clients: AtomicU64::new(0),
            blocked_requests: AtomicU64::new(0),
            last_error_log_epoch_s: AtomicU64::new(0),
            recent_domains: Mutex::new(VecDeque::with_capacity(32)),
            logs: Mutex::new(VecDeque::with_capacity(MAX_LOG_LINES)),
        }
    }

    pub fn log(&self, msg: impl Into<String>) {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() % 86400)
            .unwrap_or(0);
        let hh = (secs / 3600) % 24;
        let mm = (secs % 3600) / 60;
        let ss = secs % 60;
        let formatted = format!("[{:02}:{:02}:{:02}] {}", hh, mm, ss, msg.into());
        if let Ok(mut guard) = self.logs.lock() {
            if guard.len() >= MAX_LOG_LINES {
                guard.pop_front();
            }
            guard.push_back(formatted);
        }
    }

    /// Log diagnostic events while rate-limiting repeats so hot packet loops never flood UI logs.
    pub fn log_throttled(&self, min_interval_secs: u64, msg: impl Into<String>) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let prev = self.last_error_log_epoch_s.load(Ordering::Relaxed);
        if now.saturating_sub(prev) >= min_interval_secs
            && self
                .last_error_log_epoch_s
                .compare_exchange(prev, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.log(msg);
        }
    }

    pub fn record_domain(&self, domain: &str) {
        if domain.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.recent_domains.lock() {
            if guard.back().map(|s| s.as_str()) == Some(domain) {
                return;
            }
            if guard.len() >= 25 {
                guard.pop_front();
            }
            guard.push_back(domain.to_string());
        }
    }

    pub fn reset_counters(&self) {
        self.udp_fast_path_ready.store(false, Ordering::Relaxed);
        self.tcp_active.store(0, Ordering::Relaxed);
        self.tcp_total.store(0, Ordering::Relaxed);
        self.udp_flows_active.store(0, Ordering::Relaxed);
        self.udp_packets_tx.store(0, Ordering::Relaxed);
        self.udp_packets_rx.store(0, Ordering::Relaxed);
        self.dns_queries.store(0, Ordering::Relaxed);
        self.bytes_up.store(0, Ordering::Relaxed);
        self.bytes_down.store(0, Ordering::Relaxed);
        self.connected_clients.store(0, Ordering::Relaxed);
        self.blocked_requests.store(0, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> StatsSnapshot {
        let logs = self
            .logs
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default();
        let recent_domains = self
            .recent_domains
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default();

        StatsSnapshot {
            host_running: self.host_running.load(Ordering::Relaxed),
            client_running: self.client_running.load(Ordering::Relaxed),
            udp_fast_path_ready: self.udp_fast_path_ready.load(Ordering::Relaxed),
            tcp_active: self.tcp_active.load(Ordering::Relaxed),
            tcp_total: self.tcp_total.load(Ordering::Relaxed),
            udp_flows_active: self.udp_flows_active.load(Ordering::Relaxed),
            udp_packets_tx: self.udp_packets_tx.load(Ordering::Relaxed),
            udp_packets_rx: self.udp_packets_rx.load(Ordering::Relaxed),
            dns_queries: self.dns_queries.load(Ordering::Relaxed),
            bytes_up: self.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.bytes_down.load(Ordering::Relaxed),
            connected_clients: self.connected_clients.load(Ordering::Relaxed),
            blocked_requests: self.blocked_requests.load(Ordering::Relaxed),
            recent_domains,
            logs,
        }
    }
}
