pub mod iface;
pub mod leases;
pub mod packet_v4;
pub mod packet_v6;
pub mod ra;
pub mod v4;
pub mod v6;

use crate::cache::entry::unix_now_secs;
use crate::config::{DhcpConfig, Ipv6RangeMode, RaPreference};
use leases::{format_hex, format_mac, DhcpStatsView, LeaseStore};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{watch, Notify};

pub struct DhcpService {
    pub leases: Arc<LeaseStore>,
    pub ra_trigger: Arc<Notify>,
    server_shutdown: Mutex<Option<watch::Sender<bool>>>,
}

impl Default for DhcpService {
    fn default() -> Self {
        Self::new()
    }
}

impl DhcpService {
    pub fn new() -> Self {
        Self {
            leases: Arc::new(LeaseStore::new()),
            ra_trigger: Arc::new(Notify::new()),
            server_shutdown: Mutex::new(None),
        }
    }

    pub fn trigger_ra_announce(&self) {
        self.ra_trigger.notify_one();
    }

    pub fn shutdown_services(&self) {
        if let Ok(mut guard) = self.server_shutdown.lock() {
            if let Some(tx) = guard.take() {
                let _ = tx.send(true);
            }
        }
    }

    /// Gracefully stops any running DHCPv4 / DHCPv6 / IPv6 RA tasks and restarts them
    /// using the latest `state.runtime` configuration.
    pub async fn restart_services(state: Arc<crate::dns::handler::AppState>) {
        let had_prev = {
            if let Ok(mut guard) = state.dhcp.server_shutdown.lock() {
                if let Some(tx) = guard.take() {
                    let _ = tx.send(true);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if had_prev {
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        let (tx, rx) = watch::channel(false);
        if let Ok(mut guard) = state.dhcp.server_shutdown.lock() {
            *guard = Some(tx);
        }
        v4::spawn_dhcpv4_server(state.clone(), rx.clone());
        v6::spawn_dhcpv6_server(state.clone(), rx.clone());
        ra::spawn_ra_service(state, rx);
    }

    pub fn status(&self, cfg: &DhcpConfig) -> DhcpStatus {
        let now = unix_now_secs();
        let (v4_status, v6_status, ra_status) = self.leases.get_statuses();
        let (ra_m, ra_o) = cfg.effective_ra_flags();

        let v4_pools = cfg
            .v4_ranges
            .iter()
            .map(|r| {
                let start = u32::from(r.start);
                let end = u32::from(r.end);
                let total = (end.saturating_sub(start) as usize).saturating_add(1);
                let used = self.leases.count_v4_in_range(r);
                DhcpV4PoolView {
                    start: r.start.to_string(),
                    end: r.end.to_string(),
                    netmask: cfg.effective_v4_netmask(r).to_string(),
                    lease_secs: r.lease_secs,
                    total,
                    used,
                }
            })
            .collect();

        let v6_prefixes = cfg
            .v6_ranges
            .iter()
            .map(|r| {
                let resolved_prefixes = iface::resolve_v6_ranges_from_addrs(
                    std::slice::from_ref(r),
                    iface::list_iface_ipv6_addrs,
                )
                .into_iter()
                .filter_map(|res| {
                    let pfx = ra::mask_ipv6_prefix(res.range.start, res.range.prefix_len);
                    if pfx.is_unspecified() {
                        return None;
                    }
                    if res.deprecated {
                        Some(format!("{pfx}/{} (deprecated)", res.range.prefix_len))
                    } else {
                        Some(format!("{pfx}/{}", res.range.prefix_len))
                    }
                })
                .collect();
                DhcpV6PrefixView {
                    start: r.start.to_string(),
                    end: r.end.map(|ip| ip.to_string()),
                    prefix_len: r.prefix_len,
                    mode: r.mode,
                    ra_names: r.ra_names,
                    lease_secs: r.lease_secs,
                    constructor: r.constructor.clone(),
                    resolved_prefixes,
                    flag_a: r.mode.flag_a(),
                    flag_l: true,
                    flag_m: r.mode.flag_m(),
                    flag_o: r.mode.flag_o(),
                }
            })
            .collect();

        let static_hosts = cfg
            .static_hosts
            .iter()
            .map(|h| DhcpStaticHostView {
                mac: h.mac.as_ref().map(format_mac),
                duid: h.duid.as_deref().map(format_hex),
                hostname: h.hostname.clone(),
                ipv4: h.ipv4.map(|ip| ip.to_string()),
                ipv6: h.ipv6.map(|ip| ip.to_string()),
                lease_secs: h.lease_secs,
            })
            .collect();

        let mut active_leases = Vec::new();
        for l in self.leases.active_v4_leases() {
            let remaining_secs = if l.expires_at == u64::MAX {
                -1
            } else {
                l.expires_at.saturating_sub(now) as i64
            };
            active_leases.push(DhcpLeaseView {
                family: "v4".to_string(),
                ip: l.ip.to_string(),
                identifier: format_mac(&l.mac),
                hostname: l.hostname,
                remaining_secs,
                is_static: l.is_static,
            });
        }
        for l in self.leases.active_v6_leases() {
            let remaining_secs = if l.expires_at == u64::MAX {
                -1
            } else {
                l.expires_at.saturating_sub(now) as i64
            };
            active_leases.push(DhcpLeaseView {
                family: "v6".to_string(),
                ip: l.ip.to_string(),
                identifier: l
                    .mac
                    .as_ref()
                    .map(format_mac)
                    .unwrap_or_else(|| format_hex(&l.duid)),
                hostname: l.hostname,
                remaining_secs,
                is_static: l.is_static,
            });
        }

        DhcpStatus {
            v4_switch_on: cfg.v4_switch_on(),
            v6_switch_on: cfg.v6_switch_on(),
            v4_enabled: cfg.is_v4_enabled(),
            v6_enabled: cfg.is_v6_enabled(),
            ra_enabled: cfg.is_ra_enabled(),
            v4_status,
            v6_status,
            ra_status,
            v4_port: cfg.v4_port,
            v6_port: cfg.v6_port,
            server_ip: cfg.server_ip.map(|ip| ip.to_string()),
            domain: cfg.domain.clone(),
            interface: cfg.interface.clone(),
            authoritative: cfg.authoritative,
            mtu: cfg.mtu,
            routers: cfg.routers.iter().map(|ip| ip.to_string()).collect(),
            dns_v4: cfg.dns_v4.iter().map(|ip| ip.to_string()).collect(),
            dns_v6: cfg.dns_v6.iter().map(|ip| ip.to_string()).collect(),
            domain_search_v6: cfg.effective_v6_search_domains(),
            ra_interval_secs: cfg.ra_interval_secs,
            ra_router_lifetime_secs: cfg.ra_router_lifetime_secs,
            ra_preference: cfg.ra_preference,
            ra_flag_m: ra_m,
            ra_flag_o: ra_o,
            lease_file: cfg.lease_file.as_ref().map(|p| p.display().to_string()),
            stats: self.leases.stats_view(),
            v4_pools,
            v6_prefixes,
            static_hosts,
            leases: active_leases,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpV4PoolView {
    pub start: String,
    pub end: String,
    pub netmask: String,
    pub lease_secs: u32,
    pub total: usize,
    pub used: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpV6PrefixView {
    pub start: String,
    pub end: Option<String>,
    pub prefix_len: u8,
    pub mode: Ipv6RangeMode,
    pub ra_names: bool,
    pub lease_secs: u32,
    pub constructor: Option<String>,
    pub resolved_prefixes: Vec<String>,
    pub flag_a: bool,
    pub flag_l: bool,
    pub flag_m: bool,
    pub flag_o: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpStaticHostView {
    pub mac: Option<String>,
    pub duid: Option<String>,
    pub hostname: Option<String>,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub lease_secs: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpLeaseView {
    pub family: String,
    pub ip: String,
    pub identifier: String,
    pub hostname: Option<String>,
    /// Remaining seconds; `-1` means infinite
    pub remaining_secs: i64,
    pub is_static: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpStatus {
    pub v4_switch_on: bool,
    pub v6_switch_on: bool,
    pub v4_enabled: bool,
    pub v6_enabled: bool,
    pub ra_enabled: bool,
    pub v4_status: String,
    pub v6_status: String,
    pub ra_status: String,
    pub v4_port: u16,
    pub v6_port: u16,
    pub server_ip: Option<String>,
    pub domain: Option<String>,
    pub interface: Option<String>,
    pub authoritative: bool,
    pub mtu: Option<u16>,
    pub routers: Vec<String>,
    pub dns_v4: Vec<String>,
    pub dns_v6: Vec<String>,
    pub domain_search_v6: Vec<String>,
    pub ra_interval_secs: u64,
    pub ra_router_lifetime_secs: u16,
    pub ra_preference: RaPreference,
    pub ra_flag_m: bool,
    pub ra_flag_o: bool,
    pub lease_file: Option<String>,
    pub stats: DhcpStatsView,
    pub v4_pools: Vec<DhcpV4PoolView>,
    pub v6_prefixes: Vec<DhcpV6PrefixView>,
    pub static_hosts: Vec<DhcpStaticHostView>,
    pub leases: Vec<DhcpLeaseView>,
}
