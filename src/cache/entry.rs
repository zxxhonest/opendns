use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CacheKey {
    pub domain: String,
    pub qtype: u16,
    pub qclass: u16,
}

impl CacheKey {
    pub fn new(domain: &str, qtype: u16, qclass: u16) -> Self {
        Self {
            domain: domain.trim().trim_end_matches('.').to_ascii_lowercase(),
            qtype,
            qclass,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheState {
    Fresh,
    Stale,
    Expired,
}

#[derive(Debug, Clone)]
pub struct CacheEntry {
    pub response_wire: Vec<u8>,
    pub rcode: u16,
    pub original_ttl: u32,
    pub inserted_at: u64,
    pub expires_at: u64,
    pub stale_until: u64,
    pub hit_count: u64,
    pub last_accessed: u64,
    pub route_tag: String,
    pub upstream: String,
    pub is_negative: bool,
    pub answer_summary: String,
}

impl CacheEntry {
    pub fn state_at(&self, now: u64) -> CacheState {
        if now < self.expires_at {
            CacheState::Fresh
        } else if now < self.stale_until {
            CacheState::Stale
        } else {
            CacheState::Expired
        }
    }

    pub fn remaining_ttl(&self, now: u64) -> i64 {
        self.expires_at as i64 - now as i64
    }

    pub fn stale_remaining_secs(&self, now: u64) -> i64 {
        self.stale_until as i64 - now as i64
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheEntryView {
    pub domain: String,
    pub qtype: u16,
    pub qtype_name: String,
    pub qclass: u16,
    pub state: CacheState,
    pub rcode: u16,
    pub original_ttl: u32,
    pub remaining_ttl: i64,
    pub stale_remaining_secs: i64,
    pub hit_count: u64,
    pub last_accessed: u64,
    pub inserted_at: u64,
    pub route_tag: String,
    pub upstream: String,
    pub is_negative: bool,
    pub answer_summary: String,
}
