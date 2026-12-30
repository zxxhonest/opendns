pub mod parser;
pub mod writer;

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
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
    pub ipv4: Vec<Ipv4Addr>,
    pub ipv6: Vec<Ipv6Addr>,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Ipv6RangeMode {
    /// RA prefix announcement with A=1, L=1, M=0, O=0
    RaOnly,
    /// SLAAC + stateless DHCPv6 / RA RDNSS (A=1, L=1, M=0, O=1)
    #[default]
    Slaac,
    /// SLAAC (A=1, L=1) + stateless DHCPv6 / RA RDNSS (M=0, O=1)
    RaStateless,
    /// Stateful DHCPv6 only (A=0, L=1, M=1, O=1)
    Stateful,
    /// SLAAC + Stateful DHCPv6 (A=1, L=1, M=1, O=1)
    SlaacStateful,
}

impl Ipv6RangeMode {
    pub fn flag_m(self) -> bool {
        matches!(self, Self::Stateful | Self::SlaacStateful)
    }

    pub fn flag_o(self) -> bool {
        matches!(
            self,
            Self::Slaac | Self::RaStateless | Self::Stateful | Self::SlaacStateful
        )
    }

    pub fn flag_a(self) -> bool {
        matches!(
            self,
            Self::RaOnly | Self::Slaac | Self::RaStateless | Self::SlaacStateful
        )
    }

    pub fn is_stateful(self) -> bool {
        matches!(self, Self::Stateful | Self::SlaacStateful)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RaPreference {
    High,
    #[default]
    Medium,
    Low,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpV4Range {
    pub start: Ipv4Addr,
    pub end: Ipv4Addr,
    pub netmask: Option<Ipv4Addr>,
    pub lease_secs: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpV6Range {
    pub start: Ipv6Addr,
    pub end: Option<Ipv6Addr>,
    pub prefix_len: u8,
    pub mode: Ipv6RangeMode,
    pub ra_names: bool,
    pub lease_secs: u32,
    #[serde(default)]
    pub constructor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpStaticHost {
    pub mac: Option<[u8; 6]>,
    pub duid: Option<Vec<u8>>,
    pub hostname: Option<String>,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub lease_secs: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpConfig {
    pub v4_enabled: Option<bool>,
    pub v6_enabled: Option<bool>,
    pub v4_ranges: Vec<DhcpV4Range>,
    pub v6_ranges: Vec<DhcpV6Range>,
    pub static_hosts: Vec<DhcpStaticHost>,
    pub routers: Vec<Ipv4Addr>,
    pub dns_v4: Vec<Ipv4Addr>,
    pub netmask_override: Option<Ipv4Addr>,
    pub ntp_servers: Vec<Ipv4Addr>,
    pub mtu: Option<u16>,
    pub domain: Option<String>,
    pub dns_v6: Vec<Ipv6Addr>,
    pub domain_search_v6: Vec<String>,
    pub enable_ra: bool,
    pub ra_interval_secs: u64,
    pub ra_router_lifetime_secs: u16,
    pub ra_preference: RaPreference,
    pub lease_file: Option<PathBuf>,
    pub authoritative: bool,
    pub interface: Option<String>,
    pub server_ip: Option<Ipv4Addr>,
    pub v4_port: u16,
    pub v6_port: u16,
}

impl Default for DhcpConfig {
    fn default() -> Self {
        Self {
            v4_enabled: None,
            v6_enabled: None,
            v4_ranges: Vec::new(),
            v6_ranges: Vec::new(),
            static_hosts: Vec::new(),
            routers: Vec::new(),
            dns_v4: Vec::new(),
            netmask_override: None,
            ntp_servers: Vec::new(),
            mtu: None,
            domain: Some("lan".to_string()),
            dns_v6: Vec::new(),
            domain_search_v6: Vec::new(),
            enable_ra: false,
            ra_interval_secs: 600,
            ra_router_lifetime_secs: 1800,
            ra_preference: RaPreference::Medium,
            lease_file: Some(PathBuf::from("data/dhcp.leases")),
            authoritative: false,
            interface: None,
            server_ip: None,
            v4_port: 67,
            v6_port: 547,
        }
    }
}

impl DhcpConfig {
    pub fn v4_switch_on(&self) -> bool {
        self.v4_enabled.unwrap_or(!self.v4_ranges.is_empty())
    }

    pub fn v6_switch_on(&self) -> bool {
        self.v6_enabled.unwrap_or(!self.v6_ranges.is_empty())
    }

    pub fn is_v4_enabled(&self) -> bool {
        self.v4_switch_on() && !self.v4_ranges.is_empty()
    }

    pub fn is_v6_enabled(&self) -> bool {
        self.v6_switch_on() && !self.v6_ranges.is_empty()
    }

    pub fn is_ra_enabled(&self) -> bool {
        self.enable_ra && !self.v6_ranges.is_empty()
    }

    pub fn effective_v4_netmask(&self, range: &DhcpV4Range) -> Ipv4Addr {
        range
            .netmask
            .or(self.netmask_override)
            .unwrap_or(Ipv4Addr::new(255, 255, 255, 0))
    }

    pub fn effective_v4_server_ip(&self) -> Ipv4Addr {
        self.server_ip
            .or_else(|| self.routers.first().copied())
            .unwrap_or(Ipv4Addr::new(192, 168, 1, 1))
    }

    pub fn effective_v6_interface(&self) -> Option<&str> {
        self.interface
            .as_deref()
            .or_else(|| self.v6_ranges.iter().find_map(|r| r.constructor.as_deref()))
    }

    pub fn effective_ra_flags(&self) -> (bool, bool) {
        let m = self.v6_ranges.iter().any(|r| r.mode.flag_m());
        let o = self.v6_ranges.iter().any(|r| r.mode.flag_o())
            || !self.dns_v6.is_empty()
            || !self.domain_search_v6.is_empty();
        (m, o)
    }

    pub fn effective_v6_search_domains(&self) -> Vec<String> {
        if !self.domain_search_v6.is_empty() {
            self.domain_search_v6.clone()
        } else if let Some(ref d) = self.domain {
            vec![d.clone()]
        } else {
            Vec::new()
        }
    }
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
    pub local_domains: Vec<String>,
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
    pub dhcp: DhcpConfig,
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
            local_domains: Vec::new(),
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
            dhcp: DhcpConfig::default(),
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

    pub fn validate_str(
        content: &str,
        base_dir: &Path,
    ) -> Result<(Self, Vec<String>), Vec<ConfigError>> {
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

# 乐观缓存（RFC 8767 Serve-Stale）+ 热点预取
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
domain=lan

# WebUI 管理界面
webui-enabled=true
webui-listen=0.0.0.0:8080
"#
        .to_string()
    }
}
