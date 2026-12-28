pub mod parser;

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamStrategy {
    #[default]
    Fastest,
    RoundRobin,
    Fallback,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostRecord {
    pub names: Vec<String>,
    pub ipv4: Vec<std::net::Ipv4Addr>,
    pub ipv6: Vec<std::net::Ipv6Addr>,
    pub ttl: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum AddressAction {
    /// `#` -> 0.0.0.0 for A, :: for AAAA
    ZeroIp,
    /// Empty -> NXDOMAIN
    NxDomain,
    /// Specific IP address
    Ip(IpAddr),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressRule {
    /// Domain suffix or `geosite:<tag>`
    pub target: String,
    pub action: AddressAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum ForwardTarget {
    Group(String),
    Direct(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainServerRule {
    /// Domain suffix or `geosite:<tag>`
    pub target: String,
    pub forward: ForwardTarget,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum GeoSiteAction {
    Group(String),
    Block,
    Address(AddressAction),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoSiteRouteRule {
    pub tag: String,
    pub action: GeoSiteAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheConfig {
    pub cache_size: usize,
    pub min_cache_ttl: u32,
    pub max_cache_ttl: u32,
    pub neg_ttl: u32,
    pub optimistic_cache: bool,
    pub serve_stale_ttl: u64,
    pub serve_stale_answer_ttl: u32,
    pub serve_stale_negative: bool,
    pub prefetch: bool,
    pub prefetch_threshold_percent: u32,
    pub prefetch_min_ttl: u64,
    pub prefetch_min_hits: u64,
    pub prefetch_active_window: u64,
    pub prefetch_max_concurrency: usize,
    pub persist_file: Option<PathBuf>,
    pub persist_interval_secs: u64,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            cache_size: 65536,
            min_cache_ttl: 60,
            max_cache_ttl: 86400,
            neg_ttl: 120,
            optimistic_cache: true,
            serve_stale_ttl: 259200, // 3 days
            serve_stale_answer_ttl: 30,
            serve_stale_negative: false,
            prefetch: true,
            prefetch_threshold_percent: 15,
            prefetch_min_ttl: 15,
            prefetch_min_hits: 2,
            prefetch_active_window: 86400,
            prefetch_max_concurrency: 16,
            persist_file: Some(PathBuf::from("data/cache.json")),
            persist_interval_secs: 300,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebUiConfig {
    pub enabled: bool,
    pub listen: String,
    pub auth_token: Option<String>,
}

impl Default for WebUiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: "0.0.0.0:8080".to_string(),
            auth_token: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DhcpReservedConfig {
    pub ranges: Vec<String>,
    pub hosts: Vec<String>,
    pub options: Vec<String>,
    pub lease_file: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub port: u16,
    pub listen_addresses: Vec<String>,
    pub no_hosts: bool,
    pub addn_hosts: Vec<PathBuf>,
    pub host_records: Vec<HostRecord>,
    pub address_rules: Vec<AddressRule>,
    pub domain_servers: Vec<DomainServerRule>,
    pub default_upstreams: Vec<String>,
    pub upstream_groups: HashMap<String, Vec<String>>,
    pub upstream_strategy: UpstreamStrategy,
    pub upstream_timeout_ms: u64,
    pub cache: CacheConfig,
    pub geosite_file: Option<PathBuf>,
    pub geosite_text_files: HashMap<String, PathBuf>,
    pub geosite_rules: Vec<GeoSiteRouteRule>,
    pub blocklist_files: Vec<PathBuf>,
    pub bogus_priv: bool,
    pub domain_needed: bool,
    pub local_ttl: u32,
    pub log_queries: bool,
    pub query_log_size: usize,
    pub webui: WebUiConfig,
    pub dhcp_reserved: DhcpReservedConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            port: 53,
            listen_addresses: vec!["0.0.0.0".to_string()],
            no_hosts: false,
            addn_hosts: Vec::new(),
            host_records: Vec::new(),
            address_rules: Vec::new(),
            domain_servers: Vec::new(),
            default_upstreams: vec![
                "223.5.5.5".to_string(),
                "119.29.29.29".to_string(),
                "https://dns.alidns.com/dns-query".to_string(),
            ],
            upstream_groups: HashMap::new(),
            upstream_strategy: UpstreamStrategy::Fastest,
            upstream_timeout_ms: 3000,
            cache: CacheConfig::default(),
            geosite_file: None,
            geosite_text_files: HashMap::new(),
            geosite_rules: Vec::new(),
            blocklist_files: Vec::new(),
            bogus_priv: true,
            domain_needed: false,
            local_ttl: 60,
            log_queries: false,
            query_log_size: 5000,
            webui: WebUiConfig::default(),
            dhcp_reserved: DhcpReservedConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigError {
    pub file: Option<String>,
    pub line: usize,
    pub message: String,
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(file) = &self.file {
            write!(f, "{}:{}: {}", file, self.line, self.message)
        } else {
            write!(f, "line {}: {}", self.line, self.message)
        }
    }
}

impl Config {
    pub fn load_from_file(path: &Path) -> Result<(Self, Vec<String>), Vec<ConfigError>> {
        parser::parse_config_file(path)
    }

    pub fn validate_str(content: &str, base_dir: &Path) -> Result<(Self, Vec<String>), Vec<ConfigError>> {
        parser::validate_config_str(content, base_dir)
    }

    pub fn default_config_text() -> String {
        r#"# OpenDNS 默认配置（兼容 dnsmasq 语法风格）
port=53
listen-address=0.0.0.0

# 默认上游 DNS（支持 UDP / TCP / DoT / DoH）
server=223.5.5.5
server=119.29.29.29
server=https://dns.alidns.com/dns-query

upstream-strategy=fastest
upstream-timeout-ms=3000

# 乐观缓存（RFC 8767 Serve-Stale）+ 热点预取，提升家庭缓存命中率至 95%+
cache-size=65536
min-cache-ttl=60
max-cache-ttl=86400
neg-ttl=120
optimistic-cache=true
serve-stale-ttl=259200
serve-stale-answer-ttl=30
serve-stale-negative=false
prefetch=true
prefetch-threshold-percent=15
prefetch-min-ttl=15
prefetch-min-hits=2
prefetch-active-window=86400
prefetch-max-concurrency=16
cache-persist-file=data/cache.json
cache-persist-interval=300

# 安全与基础行为
bogus-priv
local-ttl=60
query-log-size=5000

# WebUI 管理界面
webui-enabled=true
webui-listen=0.0.0.0:8080
"#
        .to_string()
    }
}
