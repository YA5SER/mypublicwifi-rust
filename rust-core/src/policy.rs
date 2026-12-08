use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

/// Modular MyPublicWiFi Policy Engine (Firewall / Domain Filter & Bandwidth Limit hooks).
/// Kept zero-friction (allow-all by default) during Phase 1 voucher network validation,
/// ready for Phase 2 UI rules without touching the packet pipeline.
pub struct PolicyEngine {
    blocked_domains: RwLock<HashSet<String>>,
    /// Global bandwidth limit in bytes/sec (0 = unlimited)
    pub max_bytes_per_sec: AtomicU64,
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl PolicyEngine {
    pub fn new() -> Self {
        Self {
            blocked_domains: RwLock::new(HashSet::new()),
            max_bytes_per_sec: AtomicU64::new(0),
        }
    }

    pub fn set_blocked_domains(&self, domains: Vec<String>) {
        if let Ok(mut guard) = self.blocked_domains.write() {
            guard.clear();
            for d in domains {
                let clean = d.trim().trim_start_matches("*.").to_ascii_lowercase();
                if !clean.is_empty() {
                    guard.insert(clean);
                }
            }
        }
    }

    pub fn is_domain_blocked(&self, domain: &str) -> bool {
        let lower = domain.to_ascii_lowercase();
        let Ok(guard) = self.blocked_domains.read() else {
            return false;
        };
        if guard.is_empty() {
            return false;
        }
        if guard.contains(&lower) {
            return true;
        }
        // Check parent domain suffixes (e.g. "ads.example.com" matches "example.com")
        let mut rest = lower.as_str();
        while let Some(idx) = rest.find('.') {
            rest = &rest[idx + 1..];
            if guard.contains(rest) {
                return true;
            }
        }
        false
    }

    pub fn set_bandwidth_limit_kbps(&self, kbps: u64) {
        self.max_bytes_per_sec
            .store(kbps.saturating_mul(1024), Ordering::Relaxed);
    }
}
