use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

use oc_proto::DeviceId;

const MAX_BUCKETS: usize = 8192;

#[derive(Debug, Clone)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

#[derive(Debug, Clone, Copy)]
pub struct RateLimitConfig {
    /// Burst capacity for unauthenticated `/v1/enroll/claim` per source IP.
    pub enroll_burst: f64,
    /// Refill rate (requests/second) for `/v1/enroll/claim` per source IP.
    pub enroll_refill_per_sec: f64,
    /// Burst capacity for authenticated `/v1/*` requests per enrolled device.
    pub device_burst: f64,
    /// Refill rate (requests/second) for authenticated `/v1/*` requests per enrolled device.
    pub device_refill_per_sec: f64,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enroll_burst: 8.0,
            enroll_refill_per_sec: 0.25, // 15/min sustained per IP
            device_burst: 240.0,         // accommodates wake-from-sleep & 50-member group catch-up
            device_refill_per_sec: 15.0, // 900/min sustained per device
        }
    }
}

/// Bounded in-memory token-bucket rate limiter protecting public VPS deployments against
/// enrollment brute-force and request-rate floods without unbounded RAM growth.
pub struct RateLimiter {
    cfg: RateLimitConfig,
    enroll_buckets: Mutex<HashMap<IpAddr, Bucket>>,
    device_buckets: Mutex<HashMap<DeviceId, Bucket>>,
}

impl RateLimiter {
    pub fn new(cfg: RateLimitConfig) -> Self {
        Self {
            cfg,
            enroll_buckets: Mutex::new(HashMap::new()),
            device_buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn check_enroll_ip(&self, ip: IpAddr) -> bool {
        take_token(
            &self.enroll_buckets,
            ip,
            self.cfg.enroll_burst,
            self.cfg.enroll_refill_per_sec,
        )
    }

    pub fn check_device(&self, device_id: DeviceId) -> bool {
        take_token(
            &self.device_buckets,
            device_id,
            self.cfg.device_burst,
            self.cfg.device_refill_per_sec,
        )
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(RateLimitConfig::default())
    }
}

fn take_token<K: Eq + std::hash::Hash>(
    map_mutex: &Mutex<HashMap<K, Bucket>>,
    key: K,
    burst: f64,
    refill_per_sec: f64,
) -> bool {
    let now = Instant::now();
    let mut map = map_mutex.lock().unwrap_or_else(|e| e.into_inner());
    if map.len() >= MAX_BUCKETS && !map.contains_key(&key) {
        // Evict idle full buckets first so an IP-spray attacker cannot cause unbounded RAM growth.
        map.retain(|_, b| {
            let elapsed = now.saturating_duration_since(b.last_refill).as_secs_f64();
            b.tokens + elapsed * refill_per_sec < burst
        });
        if map.len() >= MAX_BUCKETS {
            map.clear();
        }
    }

    let entry = map.entry(key).or_insert(Bucket {
        tokens: burst,
        last_refill: now,
    });
    let elapsed = now.saturating_duration_since(entry.last_refill).as_secs_f64();
    entry.tokens = (entry.tokens + elapsed * refill_per_sec).min(burst);
    entry.last_refill = now;

    if entry.tokens >= 1.0 {
        entry.tokens -= 1.0;
        true
    } else {
        false
    }
}
