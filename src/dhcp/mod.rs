use crate::config::DhcpReservedConfig;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpStatus {
    pub enabled: bool,
    pub phase: String,
    pub message: String,
    pub parsed_ranges: Vec<String>,
    pub parsed_hosts: Vec<String>,
    pub parsed_options: Vec<String>,
    pub lease_file: Option<String>,
}

impl DhcpStatus {
    pub fn from_reserved(cfg: &DhcpReservedConfig) -> Self {
        Self {
            enabled: false,
            phase: "Phase 2".to_string(),
            message: "DHCPv4 服务将在第二阶段启用；当前已支持解析并保留 dhcp-* 配置项。".to_string(),
            parsed_ranges: cfg.ranges.clone(),
            parsed_hosts: cfg.hosts.clone(),
            parsed_options: cfg.options.clone(),
            lease_file: cfg.lease_file.clone(),
        }
    }
}
