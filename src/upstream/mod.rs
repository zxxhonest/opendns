pub mod doh;
pub mod dot;
pub mod tcp;
pub mod udp;

use crate::config::{Config, ForwardTarget, UpstreamStrategy};
use anyhow::anyhow;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RecordType};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum UpstreamProtocol {
    Udp,
    Tcp,
    Dot,
    Doh,
}

#[derive(Debug, Clone)]
pub enum UpstreamEndpoint {
    Udp(SocketAddr),
    Tcp(SocketAddr),
    Dot {
        host: String,
        port: u16,
        sni: String,
    },
    Doh {
        url: String,
    },
}

impl UpstreamEndpoint {
    pub fn protocol(&self) -> UpstreamProtocol {
        match self {
            UpstreamEndpoint::Udp(_) => UpstreamProtocol::Udp,
            UpstreamEndpoint::Tcp(_) => UpstreamProtocol::Tcp,
            UpstreamEndpoint::Dot { .. } => UpstreamProtocol::Dot,
            UpstreamEndpoint::Doh { .. } => UpstreamProtocol::Doh,
        }
    }
}

pub struct UpstreamServer {
    pub id: String,
    pub raw: String,
    pub group: String,
    pub endpoint: UpstreamEndpoint,
    queries: AtomicU64,
    successes: AtomicU64,
    failures: AtomicU64,
    timeouts: AtomicU64,
    ewma_latency_us: AtomicU64,
    consecutive_failures: AtomicU64,
    last_error: RwLock<Option<String>>,
    last_success_ms: AtomicU64,
}

impl UpstreamServer {
    pub fn parse(raw: &str, group: &str) -> anyhow::Result<Arc<Self>> {
        let endpoint = parse_upstream_spec(raw)?;
        let id = format!("{group}:{raw}");
        Ok(Arc::new(Self {
            id,
            raw: raw.trim().to_string(),
            group: group.to_string(),
            endpoint,
            queries: AtomicU64::new(0),
            successes: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            timeouts: AtomicU64::new(0),
            ewma_latency_us: AtomicU64::new(0),
            consecutive_failures: AtomicU64::new(0),
            last_error: RwLock::new(None),
            last_success_ms: AtomicU64::new(0),
        }))
    }

    fn record_success(&self, latency_us: u64) {
        self.queries.fetch_add(1, Ordering::Relaxed);
        self.successes.fetch_add(1, Ordering::Relaxed);
        self.consecutive_failures.store(0, Ordering::Relaxed);
        let prev = self.ewma_latency_us.load(Ordering::Relaxed);
        let next = if prev == 0 {
            latency_us
        } else {
            // EWMA alpha = 0.25
            (prev * 3 + latency_us) / 4
        };
        self.ewma_latency_us.store(next.max(1), Ordering::Relaxed);
        if let Ok(mut e) = self.last_error.write() {
            *e = None;
        }
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        self.last_success_ms.store(now_ms, Ordering::Relaxed);
    }

    fn record_failure(&self, err: &str) {
        self.queries.fetch_add(1, Ordering::Relaxed);
        self.failures.fetch_add(1, Ordering::Relaxed);
        self.consecutive_failures.fetch_add(1, Ordering::Relaxed);
        if err.to_ascii_lowercase().contains("timed out") {
            self.timeouts.fetch_add(1, Ordering::Relaxed);
        }
        if let Ok(mut e) = self.last_error.write() {
            *e = Some(err.to_string());
        }
    }

    pub fn snapshot(&self) -> UpstreamServerSnapshot {
        let queries = self.queries.load(Ordering::Relaxed);
        let successes = self.successes.load(Ordering::Relaxed);
        let failures = self.failures.load(Ordering::Relaxed);
        let timeouts = self.timeouts.load(Ordering::Relaxed);
        let ewma_us = self.ewma_latency_us.load(Ordering::Relaxed);
        let consecutive_failures = self.consecutive_failures.load(Ordering::Relaxed);
        let success_rate = if queries == 0 {
            100.0
        } else {
            (successes as f64 / queries as f64) * 100.0
        };
        let last_error = self.last_error.read().ok().and_then(|e| e.clone());
        let healthy = consecutive_failures < 3;

        UpstreamServerSnapshot {
            id: self.id.clone(),
            raw: self.raw.clone(),
            group: self.group.clone(),
            protocol: self.endpoint.protocol(),
            queries,
            successes,
            failures,
            timeouts,
            ewma_latency_ms: (ewma_us as f64) / 1000.0,
            success_rate,
            consecutive_failures,
            healthy,
            last_error,
        }
    }

    fn score_for_fastest(&self) -> u64 {
        let fails = self.consecutive_failures.load(Ordering::Relaxed);
        let ewma = self.ewma_latency_us.load(Ordering::Relaxed);
        let penalty = fails.min(10) * 500_000;
        if ewma == 0 {
            // Slight initial bias so unprobed servers get tried
            50_000 + penalty
        } else {
            ewma + penalty
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamServerSnapshot {
    pub id: String,
    pub raw: String,
    pub group: String,
    pub protocol: UpstreamProtocol,
    pub queries: u64,
    pub successes: u64,
    pub failures: u64,
    pub timeouts: u64,
    pub ewma_latency_ms: f64,
    pub success_rate: f64,
    pub consecutive_failures: u64,
    pub healthy: bool,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamGroupSnapshot {
    pub name: String,
    pub servers: Vec<UpstreamServerSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamProbeResult {
    pub id: String,
    pub ok: bool,
    pub latency_ms: f64,
    pub rcode: Option<String>,
    pub answers: Vec<String>,
    pub error: Option<String>,
}

pub struct UpstreamPool {
    groups: HashMap<String, Vec<Arc<UpstreamServer>>>,
    rr_counters: HashMap<String, AtomicUsize>,
    strategy: UpstreamStrategy,
    timeout: Duration,
    doh_client: reqwest::Client,
    tls_config: Arc<rustls::ClientConfig>,
}

impl UpstreamPool {
    pub fn from_config(config: &Config) -> anyhow::Result<Self> {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_config = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(root_store)
            .with_no_client_auth(),
        );

        let doh_client = reqwest::Client::builder()
            .use_rustls_tls()
            .pool_max_idle_per_host(8)
            .timeout(Duration::from_millis(config.upstream_timeout_ms))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let mut groups: HashMap<String, Vec<Arc<UpstreamServer>>> = HashMap::new();
        let mut rr_counters: HashMap<String, AtomicUsize> = HashMap::new();

        let mut default_servers = Vec::new();
        for raw in &config.default_upstreams {
            match UpstreamServer::parse(raw, "default") {
                Ok(srv) => default_servers.push(srv),
                Err(e) => tracing::warn!("Skipping invalid default upstream '{raw}': {e}"),
            }
        }
        groups.insert("default".to_string(), default_servers);
        rr_counters.insert("default".to_string(), AtomicUsize::new(0));

        for (group_name, raw_list) in &config.upstream_groups {
            let norm = group_name.to_ascii_lowercase();
            let mut list = Vec::new();
            for raw in raw_list {
                match UpstreamServer::parse(raw, &norm) {
                    Ok(srv) => list.push(srv),
                    Err(e) => tracing::warn!(
                        "Skipping invalid upstream '{raw}' in group '{norm}': {e}"
                    ),
                }
            }
            if !list.is_empty() {
                groups.insert(norm.clone(), list);
                rr_counters.insert(norm, AtomicUsize::new(0));
            }
        }

        Ok(Self {
            groups,
            rr_counters,
            strategy: config.upstream_strategy,
            timeout: Duration::from_millis(config.upstream_timeout_ms),
            doh_client,
            tls_config,
        })
    }

    pub fn strategy(&self) -> UpstreamStrategy {
        self.strategy
    }

    pub async fn query(
        &self,
        target: &ForwardTarget,
        wire_query: &[u8],
    ) -> anyhow::Result<(Vec<u8>, String, u64)> {
        match target {
            ForwardTarget::Direct(spec) => {
                let srv = UpstreamServer::parse(spec, "direct")?;
                let started = Instant::now();
                let resp = self.send_to_server(&srv, wire_query).await?;
                let lat_us = started.elapsed().as_micros() as u64;
                Ok((resp, srv.raw.clone(), lat_us))
            }
            ForwardTarget::Group(name) => {
                let key = name.to_ascii_lowercase();
                let (servers, counter_key) = if let Some(s) = self.groups.get(&key) {
                    (s, key.as_str())
                } else if let Some(s) = self.groups.get("default") {
                    (s, "default")
                } else {
                    return Err(anyhow!("no upstream servers configured"));
                };

                if servers.is_empty() {
                    return Err(anyhow!("upstream group '{counter_key}' is empty"));
                }

                let ordered = self.order_servers(servers, counter_key);
                let mut last_err = None;

                for srv in ordered {
                    let started = Instant::now();
                    match self.send_to_server(&srv, wire_query).await {
                        Ok(resp) => {
                            let lat_us = started.elapsed().as_micros() as u64;
                            srv.record_success(lat_us);
                            return Ok((resp, srv.raw.clone(), lat_us));
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            tracing::debug!("Upstream {} failed: {}", srv.raw, msg);
                            srv.record_failure(&msg);
                            last_err = Some(e);
                        }
                    }
                }

                Err(last_err.unwrap_or_else(|| anyhow!("all upstream servers failed")))
            }
        }
    }

    fn order_servers(&self, servers: &[Arc<UpstreamServer>], group_key: &str) -> Vec<Arc<UpstreamServer>> {
        let mut out: Vec<Arc<UpstreamServer>> = servers.to_vec();
        match self.strategy {
            UpstreamStrategy::Fallback => out,
            UpstreamStrategy::RoundRobin => {
                if out.len() > 1 {
                    let idx = self
                        .rr_counters
                        .get(group_key)
                        .map(|c| c.fetch_add(1, Ordering::Relaxed))
                        .unwrap_or(0)
                        % out.len();
                    out.rotate_left(idx);
                }
                out
            }
            UpstreamStrategy::Fastest => {
                out.sort_by_key(|s| s.score_for_fastest());
                out
            }
        }
    }

    async fn send_to_server(&self, srv: &UpstreamServer, wire_query: &[u8]) -> anyhow::Result<Vec<u8>> {
        match &srv.endpoint {
            UpstreamEndpoint::Udp(addr) => udp::query_udp(*addr, wire_query, self.timeout).await,
            UpstreamEndpoint::Tcp(addr) => tcp::query_tcp(*addr, wire_query, self.timeout).await,
            UpstreamEndpoint::Dot { host, port, sni } => {
                dot::query_dot(host, *port, sni, wire_query, self.tls_config.clone(), self.timeout)
                    .await
            }
            UpstreamEndpoint::Doh { url } => {
                doh::query_doh(&self.doh_client, url, wire_query, self.timeout).await
            }
        }
    }

    pub fn snapshots(&self) -> Vec<UpstreamGroupSnapshot> {
        let mut names: Vec<String> = self.groups.keys().cloned().collect();
        names.sort_by(|a, b| match (a.as_str(), b.as_str()) {
            ("default", _) => std::cmp::Ordering::Less,
            (_, "default") => std::cmp::Ordering::Greater,
            _ => a.cmp(b),
        });
        names
            .into_iter()
            .filter_map(|name| {
                self.groups.get(&name).map(|srvs| UpstreamGroupSnapshot {
                    name,
                    servers: srvs.iter().map(|s| s.snapshot()).collect(),
                })
            })
            .collect()
    }

    pub async fn probe(&self, id: &str, domain: Option<&str>) -> anyhow::Result<UpstreamProbeResult> {
        let target = self
            .groups
            .values()
            .flatten()
            .find(|s| s.id == id || s.raw == id)
            .cloned()
            .ok_or_else(|| anyhow!("upstream server '{id}' not found"))?;

        let probe_domain = domain.unwrap_or("example.com");
        let name = Name::from_str(probe_domain)?;
        let mut msg = Message::new();
        msg.set_id(rand::random::<u16>());
        msg.set_message_type(MessageType::Query);
        msg.set_op_code(OpCode::Query);
        msg.set_recursion_desired(true);
        msg.add_query(Query::query(name, RecordType::A));
        let wire = msg.to_vec()?;

        let started = Instant::now();
        match self.send_to_server(&target, &wire).await {
            Ok(resp_bytes) => {
                let lat_us = started.elapsed().as_micros() as u64;
                target.record_success(lat_us);
                let parsed = Message::from_vec(&resp_bytes)?;
                let answers = parsed
                    .answers()
                    .iter()
                    .filter_map(|r| r.data().map(|d| d.to_string()))
                    .collect();
                Ok(UpstreamProbeResult {
                    id: target.id.clone(),
                    ok: true,
                    latency_ms: (lat_us as f64) / 1000.0,
                    rcode: Some(format!("{:?}", parsed.response_code())),
                    answers,
                    error: None,
                })
            }
            Err(e) => {
                let lat_ms = started.elapsed().as_secs_f64() * 1000.0;
                let msg = e.to_string();
                target.record_failure(&msg);
                Ok(UpstreamProbeResult {
                    id: target.id.clone(),
                    ok: false,
                    latency_ms: lat_ms,
                    rcode: None,
                    answers: Vec::new(),
                    error: Some(msg),
                })
            }
        }
    }
}

pub fn parse_upstream_spec(raw: &str) -> anyhow::Result<UpstreamEndpoint> {
    let s = raw.trim();
    if s.starts_with("https://") {
        return Ok(UpstreamEndpoint::Doh { url: s.to_string() });
    }
    if let Some(rest) = s.strip_prefix("tls://") {
        let (host_port, sni_opt) = match rest.split_once('#') {
            Some((hp, sni)) => (hp.trim(), Some(sni.trim())),
            None => (rest.trim(), None),
        };
        let (host, port) = split_host_port(host_port, 853)?;
        let sni = sni_opt
            .filter(|v| !v.is_empty())
            .unwrap_or(&host)
            .to_string();
        return Ok(UpstreamEndpoint::Dot { host, port, sni });
    }
    if let Some(rest) = s.strip_prefix("tcp://") {
        let addr = parse_socket_addr_with_default(rest.trim(), 53)?;
        return Ok(UpstreamEndpoint::Tcp(addr));
    }
    if let Some(rest) = s.strip_prefix("udp://") {
        let addr = parse_socket_addr_with_default(rest.trim(), 53)?;
        return Ok(UpstreamEndpoint::Udp(addr));
    }
    // dnsmasq style: 1.1.1.1#5353 or 1.1.1.1 or [::1]:53
    let normalized = if let Some((ip_part, port_part)) = s.split_once('#') {
        format!("{ip_part}:{port_part}")
    } else {
        s.to_string()
    };
    let addr = parse_socket_addr_with_default(&normalized, 53)?;
    Ok(UpstreamEndpoint::Udp(addr))
}

fn split_host_port(s: &str, default_port: u16) -> anyhow::Result<(String, u16)> {
    if let Some(bracket_end) = s.strip_prefix('[').and_then(|r| r.find(']')) {
        let host = s[1..=bracket_end].to_string();
        let tail = &s[bracket_end + 2..];
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()?
        } else {
            default_port
        };
        return Ok((host, port));
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok((ip.to_string(), default_port));
    }
    if let Some((host, port_str)) = s.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            return Ok((host.to_string(), port));
        }
    }
    if s.is_empty() {
        return Err(anyhow!("empty upstream host"));
    }
    Ok((s.to_string(), default_port))
}

fn parse_socket_addr_with_default(s: &str, default_port: u16) -> anyhow::Result<SocketAddr> {
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Ok(sa);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, default_port));
    }
    let (host, port) = split_host_port(s, default_port)?;
    let ip: IpAddr = host
        .parse()
        .map_err(|_| anyhow!("invalid upstream IP address: '{host}'"))?;
    Ok(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_upstream_specs() {
        assert!(matches!(
            parse_upstream_spec("223.5.5.5").unwrap(),
            UpstreamEndpoint::Udp(a) if a.port() == 53
        ));
        assert!(matches!(
            parse_upstream_spec("127.0.0.1#5353").unwrap(),
            UpstreamEndpoint::Udp(a) if a.port() == 5353
        ));
        assert!(matches!(
            parse_upstream_spec("tcp://8.8.8.8:53").unwrap(),
            UpstreamEndpoint::Tcp(a) if a.port() == 53
        ));
        assert!(matches!(
            parse_upstream_spec("tls://8.8.8.8:853#dns.google").unwrap(),
            UpstreamEndpoint::Dot { port: 853, ref sni, .. } if sni == "dns.google"
        ));
        assert!(matches!(
            parse_upstream_spec("https://dns.alidns.com/dns-query").unwrap(),
            UpstreamEndpoint::Doh { .. }
        ));
    }
}
