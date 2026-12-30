use super::packet::{
    build_address_override_response, build_local_ip_response, build_nxdomain_response,
    build_ptr_response, build_query_wire, build_servfail_response, extract_min_ttl_and_summary,
    max_udp_size_for_request, rewrite_cached_response, truncate_for_udp_if_needed,
};
use crate::cache::entry::CacheKey;
use crate::cache::{CacheLookup, OptimisticCache, SingleFlightRole};
use crate::config::{AddressAction, Config, ForwardTarget};
use crate::metrics::{Metrics, QueryStatus};
use crate::rules::domain_trie::normalize_domain;
use crate::rules::hosts::is_private_reverse_domain;
use crate::rules::{RuleDecision, RuleEngine};
use crate::upstream::UpstreamPool;
use arc_swap::ArcSwap;
use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Instant;

pub struct RuntimeState {
    pub config: Config,
    pub rules: RuleEngine,
    pub upstreams: UpstreamPool,
}

impl RuntimeState {
    pub fn build(config: Config) -> anyhow::Result<Self> {
        let rules = RuleEngine::from_config(&config);
        let upstreams = UpstreamPool::from_config(&config)?;
        Ok(Self {
            config,
            rules,
            upstreams,
        })
    }
}

pub struct AppState {
    pub runtime: ArcSwap<RuntimeState>,
    pub cache: Arc<OptimisticCache>,
    pub metrics: Arc<Metrics>,
    pub dhcp: Arc<crate::dhcp::DhcpService>,
    pub config_path: PathBuf,
    pub reload_lock: tokio::sync::Mutex<()>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestQueryResult {
    pub domain: String,
    pub qtype: String,
    pub decision: String,
    pub rule: String,
    pub route_tag: String,
    pub cache_state: String,
    pub upstream: Option<String>,
    pub answers: String,
    pub ttl: u32,
    pub latency_ms: f64,
    pub error: Option<String>,
}

impl AppState {
    pub fn new(config: Config, config_path: PathBuf) -> anyhow::Result<Self> {
        let metrics = Arc::new(Metrics::new(config.query_log_size));
        let runtime = RuntimeState::build(config)?;
        Ok(Self {
            runtime: ArcSwap::from_pointee(runtime),
            cache: Arc::new(OptimisticCache::new()),
            metrics,
            dhcp: Arc::new(crate::dhcp::DhcpService::new()),
            config_path,
            reload_lock: tokio::sync::Mutex::new(()),
        })
    }

    pub async fn reload_from_disk(&self) -> Result<Vec<String>, Vec<crate::config::ConfigError>> {
        let _guard = self.reload_lock.lock().await;
        let (cfg, warnings) = Config::load_from_file(&self.config_path)?;
        self.apply_config(cfg).map_err(|e| {
            vec![crate::config::ConfigError {
                file: Some(self.config_path.display().to_string()),
                line: 0,
                message: e.to_string(),
            }]
        })?;
        Ok(warnings)
    }

    pub fn apply_config(&self, cfg: Config) -> anyhow::Result<()> {
        self.metrics.set_max_logs(cfg.query_log_size);
        let rt = RuntimeState::build(cfg)?;
        self.runtime.store(Arc::new(rt));
        Ok(())
    }

    pub async fn handle_dns_bytes(
        self: &Arc<Self>,
        raw: &[u8],
        client_ip: String,
        is_tcp: bool,
    ) -> Option<Vec<u8>> {
        let started = Instant::now();
        let req = match Message::from_vec(raw) {
            Ok(m) => m,
            Err(e) => {
                tracing::debug!("Malformed DNS packet from {client_ip}: {e}");
                return None;
            }
        };

        let Some(query) = req.queries().first() else {
            return build_servfail_response(&req).ok();
        };

        let domain = normalize_domain(&query.name().to_string());
        let qtype_enum = query.query_type();
        let qtype_u16: u16 = qtype_enum.into();
        let qclass_u16: u16 = query.query_class().into();
        let qtype_name = qtype_enum.to_string();
        let max_udp = max_udp_size_for_request(&req);

        let rt = self.runtime.load_full();
        let log_queries = rt.config.log_queries;
        let local_ttl = rt.config.local_ttl;

        // Enforce domain-needed (do not forward bare hostnames without dots)
        if rt.config.domain_needed && !domain.contains('.') && !domain.is_empty() {
            let wire = build_nxdomain_response(&req).ok()?;
            let lat_us = started.elapsed().as_micros() as u64;
            self.metrics.record_query(
                client_ip,
                domain,
                qtype_name,
                QueryStatus::Local,
                "domain-needed".into(),
                None,
                "NXDOMAIN".into(),
                lat_us,
                local_ttl,
            );
            return Some(if is_tcp {
                wire
            } else {
                truncate_for_udp_if_needed(wire, max_udp)
            });
        }

        // Enforce bogus-priv for reverse lookups of private IPs not in hosts
        let is_ptr = qtype_enum == RecordType::PTR;
        let mut decision = rt.rules.evaluate(&domain, is_ptr);

        // Auto-registered DHCPv4 / DHCPv6 / SLAAC ra-names local DNS fallback
        if !matches!(decision, RuleDecision::LocalHost { .. } | RuleDecision::LocalPtr { .. }) {
            if is_ptr {
                if let Some((hostname, ttl)) =
                    self.dhcp.leases.lookup_dns_ptr(&domain, &rt.config.dhcp)
                {
                    decision = RuleDecision::LocalPtr { hostname, ttl };
                }
            } else if let Some((ipv4, ipv6, ttl, source)) =
                self.dhcp.leases.lookup_dns_host(&domain, &rt.config.dhcp)
            {
                decision = RuleDecision::LocalHost {
                    ipv4,
                    ipv6,
                    ttl,
                    source: source.to_string(),
                };
            }
        }

        let (resp_wire, status, rule_label, upstream_used, answers_str, ttl_out) = match decision {
            RuleDecision::LocalHost {
                ipv4,
                ipv6,
                ttl,
                source,
            } => match build_local_ip_response(&req, &ipv4, &ipv6, ttl) {
                Ok((wire, summary)) => (
                    wire,
                    QueryStatus::Local,
                    format!("hosts:{source}"),
                    None,
                    summary,
                    ttl,
                ),
                Err(_) => (
                    build_servfail_response(&req).ok()?,
                    QueryStatus::Error,
                    "hosts".into(),
                    None,
                    "SERVFAIL".into(),
                    0,
                ),
            },
            RuleDecision::LocalPtr { hostname, ttl } => match build_ptr_response(&req, &hostname, ttl)
            {
                Ok((wire, summary)) => (
                    wire,
                    QueryStatus::Local,
                    "hosts:ptr".into(),
                    None,
                    summary,
                    ttl,
                ),
                Err(_) => (
                    build_servfail_response(&req).ok()?,
                    QueryStatus::Error,
                    "hosts:ptr".into(),
                    None,
                    "SERVFAIL".into(),
                    0,
                ),
            },
            RuleDecision::AddressOverride { action, rule } => {
                match build_address_override_response(&req, &action, local_ttl) {
                    Ok((wire, summary)) => {
                        let st = if matches!(action, AddressAction::ZeroIp | AddressAction::NxDomain) {
                            QueryStatus::Blocked
                        } else {
                            QueryStatus::Local
                        };
                        (wire, st, rule, None, summary, local_ttl)
                    }
                    Err(_) => (
                        build_servfail_response(&req).ok()?,
                        QueryStatus::Error,
                        rule,
                        None,
                        "SERVFAIL".into(),
                        0,
                    ),
                }
            }
            RuleDecision::Blocked { rule } => {
                match build_address_override_response(&req, &AddressAction::ZeroIp, local_ttl) {
                    Ok((wire, summary)) => {
                        (wire, QueryStatus::Blocked, rule, None, summary, local_ttl)
                    }
                    Err(_) => (
                        build_servfail_response(&req).ok()?,
                        QueryStatus::Error,
                        rule,
                        None,
                        "SERVFAIL".into(),
                        0,
                    ),
                }
            }
            RuleDecision::LocalOnly { rule } => match build_nxdomain_response(&req) {
                Ok(wire) => (
                    wire,
                    QueryStatus::Local,
                    rule,
                    None,
                    "NXDOMAIN".into(),
                    local_ttl,
                ),
                Err(_) => (
                    build_servfail_response(&req).ok()?,
                    QueryStatus::Error,
                    rule,
                    None,
                    "SERVFAIL".into(),
                    0,
                ),
            },
            RuleDecision::Forward {
                target,
                route_tag,
                rule,
            } => {
                // Handle bogus-priv for all QTypes & subdomains under RFC 6303 private reverse zones
                if rt.config.bogus_priv && rule == "default" && is_private_reverse_domain(&domain) {
                    let wire = build_nxdomain_response(&req).ok()?;
                    let lat_us = started.elapsed().as_micros() as u64;
                    self.metrics.record_query(
                        client_ip,
                        domain,
                        qtype_name,
                        QueryStatus::Local,
                        "bogus-priv".into(),
                        None,
                        "NXDOMAIN".into(),
                        lat_us,
                        local_ttl,
                    );
                    return Some(if is_tcp {
                        wire
                    } else {
                        truncate_for_udp_if_needed(wire, max_udp)
                    });
                }

                let key = CacheKey::new(&domain, qtype_u16, qclass_u16);
                let lookup = self.cache.lookup(&key, &route_tag, &rt.config.cache);

                match lookup {
                    CacheLookup::Fresh {
                        entry,
                        remaining_ttl,
                        should_prefetch,
                    } => {
                        if should_prefetch && !self.cache.is_in_flight(&key) {
                            let st = self.clone();
                            let k = key.clone();
                            let tgt = target.clone();
                            let rtag = route_tag.clone();
                            tokio::spawn(async move {
                                if st.refresh_with_target(&k, &tgt, &rtag).await.is_ok() {
                                    st.metrics.record_prefetch_refresh();
                                }
                            });
                        }
                        match rewrite_cached_response(&entry.response_wire, &req, remaining_ttl) {
                            Ok(wire) => (
                                wire,
                                QueryStatus::FreshHit,
                                rule,
                                Some(entry.upstream),
                                entry.answer_summary,
                                remaining_ttl,
                            ),
                            Err(_) => (
                                build_servfail_response(&req).ok()?,
                                QueryStatus::Error,
                                rule,
                                None,
                                "CACHE_DECODE_ERR".into(),
                                0,
                            ),
                        }
                    }
                    CacheLookup::Stale { entry, serve_ttl } => {
                        // RFC 8767 Optimistic Cache: respond immediately and refresh asynchronously!
                        if !self.cache.is_in_flight(&key) {
                            let st = self.clone();
                            let k = key.clone();
                            let tgt = target.clone();
                            let rtag = route_tag.clone();
                            tokio::spawn(async move {
                                let _ = st.refresh_with_target(&k, &tgt, &rtag).await;
                            });
                        }
                        match rewrite_cached_response(&entry.response_wire, &req, serve_ttl) {
                            Ok(wire) => (
                                wire,
                                QueryStatus::StaleHit,
                                rule,
                                Some(entry.upstream),
                                entry.answer_summary,
                                serve_ttl,
                            ),
                            Err(_) => (
                                build_servfail_response(&req).ok()?,
                                QueryStatus::Error,
                                rule,
                                None,
                                "CACHE_DECODE_ERR".into(),
                                0,
                            ),
                        }
                    }
                    CacheLookup::Miss => {
                        match self.resolve_miss_singleflight(&key, &target, &route_tag, raw).await {
                            Ok((wire, upstream_addr, summary, ttl)) => {
                                let out_wire =
                                    rewrite_cached_response(&wire, &req, ttl).unwrap_or(wire);
                                (
                                    out_wire,
                                    QueryStatus::Upstream,
                                    rule,
                                    Some(upstream_addr),
                                    summary,
                                    ttl,
                                )
                            }
                            Err(e) => {
                                tracing::debug!("Upstream lookup failed for {domain}: {e}");
                                if is_timeout_error(&e) {
                                    (
                                        build_servfail_response(&req).ok()?,
                                        QueryStatus::Timeout,
                                        rule,
                                        None,
                                        format!("TIMEOUT: {e}"),
                                        0,
                                    )
                                } else {
                                    (
                                        build_servfail_response(&req).ok()?,
                                        QueryStatus::Error,
                                        rule,
                                        None,
                                        format!("ERR: {e}"),
                                        0,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        };

        let lat_us = started.elapsed().as_micros() as u64;
        if log_queries {
            tracing::info!(
                "DNS {} {} {} -> {:?} [{}] ({:.2}ms)",
                client_ip,
                domain,
                qtype_name,
                status,
                rule_label,
                lat_us as f64 / 1000.0
            );
        }
        self.metrics.record_query(
            client_ip,
            domain,
            qtype_name,
            status,
            rule_label,
            upstream_used,
            answers_str,
            lat_us,
            ttl_out,
        );

        Some(if is_tcp {
            resp_wire
        } else {
            truncate_for_udp_if_needed(resp_wire, max_udp)
        })
    }

    async fn resolve_miss_singleflight(
        &self,
        key: &CacheKey,
        target: &ForwardTarget,
        route_tag: &str,
        raw_query: &[u8],
    ) -> anyhow::Result<(Vec<u8>, String, String, u32)> {
        match self.cache.acquire_flight(key) {
            SingleFlightRole::Leader(guard) => {
                let rt = self.runtime.load_full();
                match rt.upstreams.query(target, raw_query).await {
                    Ok((resp_wire, upstream_addr, _lat_us)) => {
                        let parsed = Message::from_vec(&resp_wire)?;
                        let rcode_u16: u16 = parsed.response_code().into();
                        let (raw_min_ttl, is_negative, summary) =
                            extract_min_ttl_and_summary(&parsed);
                        let effective_ttl = if is_negative {
                            rt.config.cache.neg_ttl.max(5)
                        } else {
                            raw_min_ttl
                                .unwrap_or(rt.config.cache.min_cache_ttl)
                                .clamp(rt.config.cache.min_cache_ttl, rt.config.cache.max_cache_ttl)
                        };

                        self.cache.insert(
                            key.clone(),
                            resp_wire.clone(),
                            rcode_u16,
                            raw_min_ttl,
                            is_negative,
                            summary.clone(),
                            route_tag.to_string(),
                            upstream_addr.clone(),
                            &rt.config.cache,
                        );
                        guard.finish(Ok(resp_wire.clone()));
                        Ok((resp_wire, upstream_addr, summary, effective_ttl))
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        guard.finish(Err(msg));
                        Err(e)
                    }
                }
            }
            SingleFlightRole::Follower(mut rx) => {
                let wire = rx
                    .recv()
                    .await
                    .map_err(|e| anyhow::anyhow!("single-flight recv failed: {e}"))?
                    .map_err(|e| anyhow::anyhow!(e))?;
                let parsed = Message::from_vec(&wire)?;
                let (raw_min_ttl, is_negative, summary) = extract_min_ttl_and_summary(&parsed);
                let rt = self.runtime.load();
                let effective_ttl = if is_negative {
                    rt.config.cache.neg_ttl.max(5)
                } else {
                    raw_min_ttl
                        .unwrap_or(rt.config.cache.min_cache_ttl)
                        .clamp(rt.config.cache.min_cache_ttl, rt.config.cache.max_cache_ttl)
                };
                Ok((wire, "single-flight".to_string(), summary, effective_ttl))
            }
        }
    }

    pub async fn refresh_with_target(
        &self,
        key: &CacheKey,
        target: &ForwardTarget,
        route_tag: &str,
    ) -> anyhow::Result<()> {
        let guard = match self.cache.acquire_flight(key) {
            SingleFlightRole::Leader(g) => g,
            SingleFlightRole::Follower(_) => return Ok(()),
        };
        let wire_query = match build_query_wire(&key.domain, key.qtype, key.qclass) {
            Ok(w) => w,
            Err(e) => {
                guard.finish(Err(e.to_string()));
                return Err(e);
            }
        };

        let rt = self.runtime.load_full();
        match rt.upstreams.query(target, &wire_query).await {
            Ok((resp_wire, upstream_addr, _lat_us)) => {
                let parsed = Message::from_vec(&resp_wire)?;
                let rcode_u16: u16 = parsed.response_code().into();
                let (raw_min_ttl, is_negative, summary) = extract_min_ttl_and_summary(&parsed);

                self.cache.insert(
                    key.clone(),
                    resp_wire.clone(),
                    rcode_u16,
                    raw_min_ttl,
                    is_negative,
                    summary,
                    route_tag.to_string(),
                    upstream_addr,
                    &rt.config.cache,
                );
                guard.finish(Ok(resp_wire));
                Ok(())
            }
            Err(e) => {
                guard.finish(Err(e.to_string()));
                Err(e)
            }
        }
    }

    pub async fn refresh_key_background(&self, key: &CacheKey) -> anyhow::Result<()> {
        let rt = self.runtime.load_full();
        let is_ptr = RecordType::from(key.qtype) == RecordType::PTR;
        match rt.rules.evaluate(&key.domain, is_ptr) {
            RuleDecision::Forward {
                target, route_tag, ..
            } => self.refresh_with_target(key, &target, &route_tag).await,
            _ => Ok(()),
        }
    }

    pub async fn test_query(self: &Arc<Self>, domain: &str, qtype_str: &str) -> TestQueryResult {
        let started = Instant::now();
        let norm_domain = normalize_domain(domain);
        let qtype = RecordType::from_str(&qtype_str.trim().to_ascii_uppercase())
            .unwrap_or(RecordType::A);
        let qtype_u16: u16 = qtype.into();
        let rt = self.runtime.load_full();
        let mut decision = rt.rules.evaluate(&norm_domain, qtype == RecordType::PTR);
        if !matches!(decision, RuleDecision::LocalHost { .. } | RuleDecision::LocalPtr { .. }) {
            if qtype == RecordType::PTR {
                if let Some((hostname, ttl)) =
                    self.dhcp.leases.lookup_dns_ptr(&norm_domain, &rt.config.dhcp)
                {
                    decision = RuleDecision::LocalPtr { hostname, ttl };
                }
            } else if let Some((ipv4, ipv6, ttl, source)) =
                self.dhcp.leases.lookup_dns_host(&norm_domain, &rt.config.dhcp)
            {
                decision = RuleDecision::LocalHost {
                    ipv4,
                    ipv6,
                    ttl,
                    source: source.to_string(),
                };
            }
        }

        let key = CacheKey::new(&norm_domain, qtype_u16, 1);

        match decision {
            RuleDecision::LocalHost {
                ipv4,
                ipv6,
                ttl,
                source,
            } => {
                let mut parts = Vec::new();
                if qtype == RecordType::A || qtype == RecordType::ANY {
                    parts.extend(ipv4.iter().map(|ip| ip.to_string()));
                }
                if qtype == RecordType::AAAA || qtype == RecordType::ANY {
                    parts.extend(ipv6.iter().map(|ip| ip.to_string()));
                }
                TestQueryResult {
                    domain: norm_domain,
                    qtype: qtype.to_string(),
                    decision: "local_host".into(),
                    rule: format!("hosts:{source}"),
                    route_tag: "local".into(),
                    cache_state: "bypass".into(),
                    upstream: None,
                    answers: if parts.is_empty() {
                        "NODATA".into()
                    } else {
                        parts.join(", ")
                    },
                    ttl,
                    latency_ms: started.elapsed().as_secs_f64() * 1000.0,
                    error: None,
                }
            }
            RuleDecision::LocalPtr { hostname, ttl } => TestQueryResult {
                domain: norm_domain,
                qtype: qtype.to_string(),
                decision: "local_ptr".into(),
                rule: "hosts:ptr".into(),
                route_tag: "local".into(),
                cache_state: "bypass".into(),
                upstream: None,
                answers: hostname,
                ttl,
                latency_ms: started.elapsed().as_secs_f64() * 1000.0,
                error: None,
            },
            RuleDecision::AddressOverride { action, rule } => TestQueryResult {
                domain: norm_domain,
                qtype: qtype.to_string(),
                decision: "address_override".into(),
                rule,
                route_tag: "local".into(),
                cache_state: "bypass".into(),
                upstream: None,
                answers: format!("{action:?}"),
                ttl: rt.config.local_ttl,
                latency_ms: started.elapsed().as_secs_f64() * 1000.0,
                error: None,
            },
            RuleDecision::Blocked { rule } => TestQueryResult {
                domain: norm_domain,
                qtype: qtype.to_string(),
                decision: "blocked".into(),
                rule,
                route_tag: "blocked".into(),
                cache_state: "bypass".into(),
                upstream: None,
                answers: "0.0.0.0 / ::".into(),
                ttl: rt.config.local_ttl,
                latency_ms: started.elapsed().as_secs_f64() * 1000.0,
                error: None,
            },
            RuleDecision::LocalOnly { rule } => TestQueryResult {
                domain: norm_domain,
                qtype: qtype.to_string(),
                decision: "local_only".into(),
                rule,
                route_tag: "local".into(),
                cache_state: "bypass".into(),
                upstream: None,
                answers: "NXDOMAIN".into(),
                ttl: rt.config.local_ttl,
                latency_ms: started.elapsed().as_secs_f64() * 1000.0,
                error: None,
            },
            RuleDecision::Forward {
                target,
                route_tag,
                rule,
            } => {
                if rt.config.bogus_priv
                    && rule == "default"
                    && is_private_reverse_domain(&norm_domain)
                {
                    return TestQueryResult {
                        domain: norm_domain,
                        qtype: qtype.to_string(),
                        decision: "local_only".into(),
                        rule: "bogus-priv".into(),
                        route_tag: "local".into(),
                        cache_state: "bypass".into(),
                        upstream: None,
                        answers: "NXDOMAIN".into(),
                        ttl: rt.config.local_ttl,
                        latency_ms: started.elapsed().as_secs_f64() * 1000.0,
                        error: None,
                    };
                }

                let cache_state = match self.cache.lookup(&key, &route_tag, &rt.config.cache) {
                    CacheLookup::Fresh {
                        entry,
                        remaining_ttl,
                        ..
                    } => {
                        return TestQueryResult {
                            domain: norm_domain,
                            qtype: qtype.to_string(),
                            decision: "forward".into(),
                            rule,
                            route_tag,
                            cache_state: "fresh_hit".into(),
                            upstream: Some(entry.upstream),
                            answers: entry.answer_summary,
                            ttl: remaining_ttl,
                            latency_ms: started.elapsed().as_secs_f64() * 1000.0,
                            error: None,
                        };
                    }
                    CacheLookup::Stale { entry, serve_ttl } => {
                        return TestQueryResult {
                            domain: norm_domain,
                            qtype: qtype.to_string(),
                            decision: "forward".into(),
                            rule,
                            route_tag,
                            cache_state: "stale_hit".into(),
                            upstream: Some(entry.upstream),
                            answers: entry.answer_summary,
                            ttl: serve_ttl,
                            latency_ms: started.elapsed().as_secs_f64() * 1000.0,
                            error: None,
                        };
                    }
                    CacheLookup::Miss => "miss",
                };

                let wire = match build_query_wire(&norm_domain, qtype_u16, 1) {
                    Ok(w) => w,
                    Err(e) => {
                        return TestQueryResult {
                            domain: norm_domain,
                            qtype: qtype.to_string(),
                            decision: "error".into(),
                            rule,
                            route_tag,
                            cache_state: cache_state.into(),
                            upstream: None,
                            answers: String::new(),
                            ttl: 0,
                            latency_ms: started.elapsed().as_secs_f64() * 1000.0,
                            error: Some(e.to_string()),
                        };
                    }
                };

                match self
                    .resolve_miss_singleflight(&key, &target, &route_tag, &wire)
                    .await
                {
                    Ok((_w, upstream, answers, ttl)) => TestQueryResult {
                        domain: norm_domain,
                        qtype: qtype.to_string(),
                        decision: "forward".into(),
                        rule,
                        route_tag,
                        cache_state: cache_state.into(),
                        upstream: Some(upstream),
                        answers,
                        ttl,
                        latency_ms: started.elapsed().as_secs_f64() * 1000.0,
                        error: None,
                    },
                    Err(e) => TestQueryResult {
                        domain: norm_domain,
                        qtype: qtype.to_string(),
                        decision: "error".into(),
                        rule,
                        route_tag,
                        cache_state: cache_state.into(),
                        upstream: None,
                        answers: String::new(),
                        ttl: 0,
                        latency_ms: started.elapsed().as_secs_f64() * 1000.0,
                        error: Some(e.to_string()),
                    },
                }
            }
        }
    }
}

fn is_timeout_error(err: &anyhow::Error) -> bool {
    let lower = err.to_string().to_ascii_lowercase();
    lower.contains("timed out") || lower.contains("timeout")
}
