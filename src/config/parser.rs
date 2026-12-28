use super::{
    AddressAction, AddressRule, Config, ConfigError, DomainServerRule, ForwardTarget,
    GeoSiteAction, GeoSiteRouteRule, HostRecord, UpstreamStrategy,
};
use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

const MAX_INCLUDE_DEPTH: usize = 8;

pub fn parse_config_file(path: &Path) -> Result<(Config, Vec<String>), Vec<ConfigError>> {
    let content = fs::read_to_string(path).map_err(|e| {
        vec![ConfigError {
            file: Some(path.display().to_string()),
            line: 0,
            message: format!("failed to read config file: {e}"),
        }]
    })?;

    let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let mut cfg = Config::default();
    let mut default_servers_seen = false;
    let mut listen_addrs_seen = false;
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut visited = HashSet::new();
    if let Ok(canon) = fs::canonicalize(path) {
        visited.insert(canon);
    }

    parse_into(
        &content,
        Some(&path.display().to_string()),
        base_dir,
        0,
        &mut visited,
        &mut cfg,
        &mut default_servers_seen,
        &mut listen_addrs_seen,
        &mut errors,
        &mut warnings,
    );

    finalize_and_check(&cfg, &mut errors, &mut warnings);

    if errors.is_empty() {
        Ok((cfg, warnings))
    } else {
        Err(errors)
    }
}

pub fn validate_config_str(
    content: &str,
    base_dir: &Path,
) -> Result<(Config, Vec<String>), Vec<ConfigError>> {
    let mut cfg = Config::default();
    let mut default_servers_seen = false;
    let mut listen_addrs_seen = false;
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut visited = HashSet::new();

    parse_into(
        content,
        None,
        base_dir,
        0,
        &mut visited,
        &mut cfg,
        &mut default_servers_seen,
        &mut listen_addrs_seen,
        &mut errors,
        &mut warnings,
    );

    finalize_and_check(&cfg, &mut errors, &mut warnings);

    if errors.is_empty() {
        Ok((cfg, warnings))
    } else {
        Err(errors)
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_into(
    content: &str,
    file_label: Option<&str>,
    base_dir: &Path,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
    cfg: &mut Config,
    default_servers_seen: &mut bool,
    listen_addrs_seen: &mut bool,
    errors: &mut Vec<ConfigError>,
    warnings: &mut Vec<String>,
) {
    let push_err = |errors: &mut Vec<ConfigError>, line_no: usize, msg: String| {
        errors.push(ConfigError {
            file: file_label.map(str::to_string),
            line: line_no,
            message: msg,
        });
    };

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        // Split key and optional value at first '='
        let (key, val_opt) = match line.split_once('=') {
            Some((k, v)) => (k.trim().to_ascii_lowercase(), Some(v.trim())),
            None => (line.to_ascii_lowercase(), None),
        };

        let require_val = |errors: &mut Vec<ConfigError>| -> Option<String> {
            match val_opt {
                Some(v) if !v.is_empty() => Some(v.to_string()),
                _ => {
                    push_err(errors, line_no, format!("directive '{key}' requires a value"));
                    None
                }
            }
        };

        match key.as_str() {
            // Includes
            "conf-file" => {
                if let Some(v) = require_val(errors) {
                    if depth >= MAX_INCLUDE_DEPTH {
                        push_err(errors, line_no, "conf-file include depth limit exceeded".into());
                        continue;
                    }
                    let include_path = resolve_path(base_dir, &v);
                    include_file(
                        &include_path,
                        depth + 1,
                        visited,
                        cfg,
                        default_servers_seen,
                        listen_addrs_seen,
                        errors,
                        warnings,
                        file_label,
                        line_no,
                    );
                }
            }
            "conf-dir" => {
                if let Some(v) = require_val(errors) {
                    if depth >= MAX_INCLUDE_DEPTH {
                        push_err(errors, line_no, "conf-dir include depth limit exceeded".into());
                        continue;
                    }
                    // dnsmasq allows conf-dir=/path,.conf
                    let dir_part = v.split(',').next().unwrap_or(&v).trim();
                    let dir_path = resolve_path(base_dir, dir_part);
                    match fs::read_dir(&dir_path) {
                        Ok(entries) => {
                            let mut conf_files: Vec<PathBuf> = entries
                                .filter_map(|e| e.ok().map(|ent| ent.path()))
                                .filter(|p| {
                                    p.is_file()
                                        && p.extension()
                                            .and_then(|e| e.to_str())
                                            .is_some_and(|e| e.eq_ignore_ascii_case("conf"))
                                })
                                .collect();
                            conf_files.sort();
                            for f in conf_files {
                                include_file(
                                    &f,
                                    depth + 1,
                                    visited,
                                    cfg,
                                    default_servers_seen,
                                    listen_addrs_seen,
                                    errors,
                                    warnings,
                                    file_label,
                                    line_no,
                                );
                            }
                        }
                        Err(e) => {
                            push_err(
                                errors,
                                line_no,
                                format!("failed to read conf-dir '{}': {e}", dir_path.display()),
                            );
                        }
                    }
                }
            }

            // Network
            "port" => {
                if let Some(v) = require_val(errors) {
                    match v.parse::<u16>() {
                        Ok(p) => cfg.port = p,
                        Err(_) => push_err(errors, line_no, format!("invalid port: '{v}'")),
                    }
                }
            }
            "listen-address" => {
                if let Some(v) = require_val(errors) {
                    if !*listen_addrs_seen {
                        cfg.listen_addresses.clear();
                        *listen_addrs_seen = true;
                    }
                    for addr in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        if addr.parse::<IpAddr>().is_err() {
                            push_err(errors, line_no, format!("invalid listen-address IP: '{addr}'"));
                        } else {
                            cfg.listen_addresses.push(addr.to_string());
                        }
                    }
                }
            }

            // Hosts
            "no-hosts" => {
                if let Some(b) = parse_opt_bool(val_opt) {
                    cfg.no_hosts = b;
                } else {
                    push_err(errors, line_no, "invalid boolean for no-hosts".into());
                }
            }
            "addn-hosts" => {
                if let Some(v) = require_val(errors) {
                    cfg.addn_hosts.push(resolve_path(base_dir, &v));
                }
            }
            "host-record" => {
                if let Some(v) = require_val(errors) {
                    match parse_host_record(&v) {
                        Ok(rec) => cfg.host_records.push(rec),
                        Err(msg) => push_err(errors, line_no, msg),
                    }
                }
            }

            // Address overrides
            "address" => {
                if let Some(v) = require_val(errors) {
                    match parse_address_rule(&v) {
                        Ok(rule) => cfg.address_rules.push(rule),
                        Err(msg) => push_err(errors, line_no, msg),
                    }
                }
            }

            // Upstreams & domain routing
            "server" => {
                if let Some(v) = require_val(errors) {
                    if v.starts_with('/') {
                        match parse_domain_server(&v) {
                            Ok(rule) => cfg.domain_servers.push(rule),
                            Err(msg) => push_err(errors, line_no, msg),
                        }
                    } else if let Some((addr_part, group_part)) = split_server_group_suffix(&v) {
                        cfg.upstream_groups
                            .entry(group_part.to_string())
                            .or_default()
                            .push(addr_part.to_string());
                    } else {
                        if !*default_servers_seen {
                            cfg.default_upstreams.clear();
                            *default_servers_seen = true;
                        }
                        cfg.default_upstreams.push(v);
                    }
                }
            }
            "upstream-group" => {
                if let Some(v) = require_val(errors) {
                    let parts: Vec<&str> = v.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
                    if parts.len() < 2 {
                        push_err(
                            errors,
                            line_no,
                            "upstream-group format: upstream-group=<name>,<server1>[,<server2>...]".into(),
                        );
                    } else {
                        let group_name = parts[0].to_ascii_lowercase();
                        let entry = cfg.upstream_groups.entry(group_name).or_default();
                        for s in &parts[1..] {
                            entry.push((*s).to_string());
                        }
                    }
                }
            }
            "upstream-strategy" => {
                if let Some(v) = require_val(errors) {
                    match v.to_ascii_lowercase().as_str() {
                        "fastest" | "ewma" => cfg.upstream_strategy = UpstreamStrategy::Fastest,
                        "round-robin" | "round_robin" | "rr" => {
                            cfg.upstream_strategy = UpstreamStrategy::RoundRobin
                        }
                        "fallback" | "ordered" => cfg.upstream_strategy = UpstreamStrategy::Fallback,
                        _ => push_err(
                            errors,
                            line_no,
                            format!("invalid upstream-strategy '{v}' (expected fastest|round-robin|fallback)"),
                        ),
                    }
                }
            }
            "upstream-timeout-ms" => {
                parse_u64(val_opt, "upstream-timeout-ms", errors, file_label, line_no, |n| {
                    cfg.upstream_timeout_ms = n.max(100);
                });
            }

            // GeoSite & blocklist
            "geosite-file" => {
                if let Some(v) = require_val(errors) {
                    cfg.geosite_file = Some(resolve_path(base_dir, &v));
                }
            }
            "geosite-text" => {
                if let Some(v) = require_val(errors) {
                    match v.split_once(':') {
                        Some((tag, path_str)) if !tag.trim().is_empty() && !path_str.trim().is_empty() => {
                            cfg.geosite_text_files.insert(
                                tag.trim().to_ascii_lowercase(),
                                resolve_path(base_dir, path_str.trim()),
                            );
                        }
                        _ => push_err(
                            errors,
                            line_no,
                            "geosite-text format: geosite-text=<tag>:<path>".into(),
                        ),
                    }
                }
            }
            "geosite-rule" => {
                if let Some(v) = require_val(errors) {
                    match parse_geosite_rule(&v) {
                        Ok(rule) => cfg.geosite_rules.push(rule),
                        Err(msg) => push_err(errors, line_no, msg),
                    }
                }
            }
            "blocklist-file" => {
                if let Some(v) = require_val(errors) {
                    cfg.blocklist_files.push(resolve_path(base_dir, &v));
                }
            }

            // Cache & optimistic cache settings
            "cache-size" => {
                parse_usize(val_opt, "cache-size", errors, file_label, line_no, |n| {
                    cfg.cache.cache_size = n;
                });
            }
            "min-cache-ttl" => {
                parse_u32(val_opt, "min-cache-ttl", errors, file_label, line_no, |n| {
                    cfg.cache.min_cache_ttl = n;
                });
            }
            "max-cache-ttl" => {
                parse_u32(val_opt, "max-cache-ttl", errors, file_label, line_no, |n| {
                    cfg.cache.max_cache_ttl = n;
                });
            }
            "neg-ttl" => {
                parse_u32(val_opt, "neg-ttl", errors, file_label, line_no, |n| {
                    cfg.cache.neg_ttl = n;
                });
            }
            "optimistic-cache" => {
                if let Some(b) = parse_opt_bool(val_opt) {
                    cfg.cache.optimistic_cache = b;
                } else {
                    push_err(errors, line_no, "invalid boolean for optimistic-cache".into());
                }
            }
            "serve-stale-ttl" => {
                parse_u64(val_opt, "serve-stale-ttl", errors, file_label, line_no, |n| {
                    cfg.cache.serve_stale_ttl = n;
                });
            }
            "serve-stale-answer-ttl" => {
                parse_u32(val_opt, "serve-stale-answer-ttl", errors, file_label, line_no, |n| {
                    cfg.cache.serve_stale_answer_ttl = n;
                });
            }
            "serve-stale-negative" => {
                if let Some(b) = parse_opt_bool(val_opt) {
                    cfg.cache.serve_stale_negative = b;
                } else {
                    push_err(errors, line_no, "invalid boolean for serve-stale-negative".into());
                }
            }
            "prefetch" => {
                if let Some(b) = parse_opt_bool(val_opt) {
                    cfg.cache.prefetch = b;
                } else {
                    push_err(errors, line_no, "invalid boolean for prefetch".into());
                }
            }
            "prefetch-threshold-percent" => {
                parse_u32(val_opt, "prefetch-threshold-percent", errors, file_label, line_no, |n| {
                    cfg.cache.prefetch_threshold_percent = n.min(90);
                });
            }
            "prefetch-min-ttl" => {
                parse_u64(val_opt, "prefetch-min-ttl", errors, file_label, line_no, |n| {
                    cfg.cache.prefetch_min_ttl = n;
                });
            }
            "prefetch-min-hits" => {
                parse_u64(val_opt, "prefetch-min-hits", errors, file_label, line_no, |n| {
                    cfg.cache.prefetch_min_hits = n.max(1);
                });
            }
            "prefetch-active-window" => {
                parse_u64(val_opt, "prefetch-active-window", errors, file_label, line_no, |n| {
                    cfg.cache.prefetch_active_window = n;
                });
            }
            "prefetch-max-concurrency" => {
                parse_usize(val_opt, "prefetch-max-concurrency", errors, file_label, line_no, |n| {
                    cfg.cache.prefetch_max_concurrency = n.max(1);
                });
            }
            "cache-persist-file" => match val_opt {
                Some(v) if !v.is_empty() && !v.eq_ignore_ascii_case("none") => {
                    cfg.cache.persist_file = Some(resolve_path(base_dir, v));
                }
                _ => cfg.cache.persist_file = None,
            },
            "cache-persist-interval" => {
                parse_u64(val_opt, "cache-persist-interval", errors, file_label, line_no, |n| {
                    cfg.cache.persist_interval_secs = n;
                });
            }

            // General dnsmasq flags
            "bogus-priv" => {
                if let Some(b) = parse_opt_bool(val_opt) {
                    cfg.bogus_priv = b;
                } else {
                    push_err(errors, line_no, "invalid boolean for bogus-priv".into());
                }
            }
            "domain-needed" => {
                if let Some(b) = parse_opt_bool(val_opt) {
                    cfg.domain_needed = b;
                } else {
                    push_err(errors, line_no, "invalid boolean for domain-needed".into());
                }
            }
            "local-ttl" => {
                parse_u32(val_opt, "local-ttl", errors, file_label, line_no, |n| {
                    cfg.local_ttl = n;
                });
            }
            "log-queries" => {
                if let Some(b) = parse_opt_bool(val_opt) {
                    cfg.log_queries = b;
                } else {
                    push_err(errors, line_no, "invalid boolean for log-queries".into());
                }
            }
            "query-log-size" => {
                parse_usize(val_opt, "query-log-size", errors, file_label, line_no, |n| {
                    cfg.query_log_size = n.max(100);
                });
            }

            // WebUI
            "webui-enabled" => {
                if let Some(b) = parse_opt_bool(val_opt) {
                    cfg.webui.enabled = b;
                } else {
                    push_err(errors, line_no, "invalid boolean for webui-enabled".into());
                }
            }
            "webui-listen" => {
                if let Some(v) = require_val(errors) {
                    if v.parse::<std::net::SocketAddr>().is_err() {
                        push_err(errors, line_no, format!("invalid webui-listen socket addr: '{v}'"));
                    } else {
                        cfg.webui.listen = v;
                    }
                }
            }
            "webui-token" => {
                cfg.webui.auth_token = val_opt.filter(|s| !s.is_empty()).map(str::to_string);
            }

            // Reserved DHCP directives (Phase 2)
            "dhcp-range" => {
                if let Some(v) = require_val(errors) {
                    cfg.dhcp_reserved.ranges.push(v);
                }
            }
            "dhcp-host" => {
                if let Some(v) = require_val(errors) {
                    cfg.dhcp_reserved.hosts.push(v);
                }
            }
            "dhcp-option" => {
                if let Some(v) = require_val(errors) {
                    cfg.dhcp_reserved.options.push(v);
                }
            }
            "dhcp-leasefile" => {
                if let Some(v) = require_val(errors) {
                    cfg.dhcp_reserved.lease_file = Some(v);
                }
            }

            // Common benign dnsmasq directives kept as warnings for smooth migration
            "no-resolv" | "no-poll" | "expand-hosts" | "bind-interfaces" | "stop-dns-rebind" => {
                warnings.push(format!(
                    "line {line_no}: dnsmasq directive '{key}' recognized and safely ignored"
                ));
            }

            other => {
                push_err(errors, line_no, format!("unknown directive: '{other}'"));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn include_file(
    include_path: &Path,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
    cfg: &mut Config,
    default_servers_seen: &mut bool,
    listen_addrs_seen: &mut bool,
    errors: &mut Vec<ConfigError>,
    warnings: &mut Vec<String>,
    parent_file: Option<&str>,
    parent_line: usize,
) {
    let canon = fs::canonicalize(include_path).unwrap_or_else(|_| include_path.to_path_buf());
    if !visited.insert(canon) {
        warnings.push(format!(
            "line {parent_line}: skipping already-included file '{}'",
            include_path.display()
        ));
        return;
    }
    match fs::read_to_string(include_path) {
        Ok(content) => {
            let sub_base = include_path.parent().unwrap_or_else(|| Path::new("."));
            let label = include_path.display().to_string();
            parse_into(
                &content,
                Some(&label),
                sub_base,
                depth,
                visited,
                cfg,
                default_servers_seen,
                listen_addrs_seen,
                errors,
                warnings,
            );
        }
        Err(e) => {
            errors.push(ConfigError {
                file: parent_file.map(str::to_string),
                line: parent_line,
                message: format!("failed to include '{}': {e}", include_path.display()),
            });
        }
    }
}

fn finalize_and_check(cfg: &Config, errors: &mut Vec<ConfigError>, warnings: &mut Vec<String>) {
    if cfg.cache.min_cache_ttl > cfg.cache.max_cache_ttl {
        errors.push(ConfigError {
            file: None,
            line: 0,
            message: format!(
                "min-cache-ttl ({}) cannot exceed max-cache-ttl ({})",
                cfg.cache.min_cache_ttl, cfg.cache.max_cache_ttl
            ),
        });
    }
    if cfg.default_upstreams.is_empty() {
        errors.push(ConfigError {
            file: None,
            line: 0,
            message: "at least one default upstream server is required".into(),
        });
    }
    for rule in &cfg.domain_servers {
        if let ForwardTarget::Group(ref g) = rule.forward {
            if g != "default" && !cfg.upstream_groups.contains_key(g) {
                errors.push(ConfigError {
                    file: None,
                    line: 0,
                    message: format!(
                        "domain server rule '/{}' references unknown upstream group '@{g}'",
                        rule.target
                    ),
                });
            }
        }
    }
    for rule in &cfg.geosite_rules {
        if let GeoSiteAction::Group(ref g) = rule.action {
            if g != "default" && !cfg.upstream_groups.contains_key(g) {
                errors.push(ConfigError {
                    file: None,
                    line: 0,
                    message: format!(
                        "geosite-rule '{}' references unknown upstream group '@{g}'",
                        rule.tag
                    ),
                });
            }
        }
    }
    if !cfg.dhcp_reserved.ranges.is_empty() || !cfg.dhcp_reserved.hosts.is_empty() {
        warnings.push(
            "DHCP directives were parsed and stored; DHCPv4 service is scheduled for Phase 2".into(),
        );
    }
}

fn resolve_path(base_dir: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}

fn parse_opt_bool(val: Option<&str>) -> Option<bool> {
    match val {
        None => Some(true),
        Some(v) => match v.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Some(true),
            "false" | "0" | "no" | "off" => Some(false),
            _ => None,
        },
    }
}

fn parse_u32(
    val: Option<&str>,
    name: &str,
    errors: &mut Vec<ConfigError>,
    file_label: Option<&str>,
    line_no: usize,
    apply: impl FnOnce(u32),
) {
    match val.and_then(|v| v.parse::<u32>().ok()) {
        Some(n) => apply(n),
        None => errors.push(ConfigError {
            file: file_label.map(str::to_string),
            line: line_no,
            message: format!("invalid u32 value for '{name}'"),
        }),
    }
}

fn parse_u64(
    val: Option<&str>,
    name: &str,
    errors: &mut Vec<ConfigError>,
    file_label: Option<&str>,
    line_no: usize,
    apply: impl FnOnce(u64),
) {
    match val.and_then(|v| v.parse::<u64>().ok()) {
        Some(n) => apply(n),
        None => errors.push(ConfigError {
            file: file_label.map(str::to_string),
            line: line_no,
            message: format!("invalid u64 value for '{name}'"),
        }),
    }
}

fn parse_usize(
    val: Option<&str>,
    name: &str,
    errors: &mut Vec<ConfigError>,
    file_label: Option<&str>,
    line_no: usize,
    apply: impl FnOnce(usize),
) {
    match val.and_then(|v| v.parse::<usize>().ok()) {
        Some(n) => apply(n),
        None => errors.push(ConfigError {
            file: file_label.map(str::to_string),
            line: line_no,
            message: format!("invalid integer value for '{name}'"),
        }),
    }
}

fn parse_host_record(v: &str) -> Result<HostRecord, String> {
    let parts: Vec<&str> = v.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    if parts.len() < 2 {
        return Err("host-record format: host-record=<name>[,<name>...],<ip>[,<ip>][,<ttl>]".into());
    }
    let mut names = Vec::new();
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    let mut ttl = None;

    for (i, part) in parts.iter().enumerate() {
        if let Ok(ip4) = part.parse::<Ipv4Addr>() {
            ipv4.push(ip4);
        } else if let Ok(ip6) = part.parse::<Ipv6Addr>() {
            ipv6.push(ip6);
        } else if i == parts.len() - 1 && part.chars().all(|c| c.is_ascii_digit()) {
            ttl = part.parse::<u32>().ok();
        } else {
            names.push(part.trim_end_matches('.').to_ascii_lowercase());
        }
    }

    if names.is_empty() || (ipv4.is_empty() && ipv6.is_empty()) {
        return Err(format!("host-record '{v}' must contain at least one name and one IP"));
    }
    Ok(HostRecord {
        names,
        ipv4,
        ipv6,
        ttl,
    })
}

fn parse_address_action(raw: &str) -> Result<AddressAction, String> {
    let s = raw.trim();
    if s.is_empty() {
        Ok(AddressAction::NxDomain)
    } else if s == "#" {
        Ok(AddressAction::ZeroIp)
    } else if let Ok(ip) = s.parse::<IpAddr>() {
        Ok(AddressAction::Ip(ip))
    } else {
        Err(format!("invalid address target IP or token: '{s}'"))
    }
}

fn parse_address_rule(v: &str) -> Result<AddressRule, String> {
    if !v.starts_with('/') {
        return Err("address rule must start with '/': address=/domain/ip".into());
    }
    let rest = &v[1..];
    let (target, action_str) = rest
        .split_once('/')
        .ok_or_else(|| "address rule format: address=/domain/<ip|#|empty>".to_string())?;
    let target = target.trim().trim_end_matches('.').to_ascii_lowercase();
    if target.is_empty() {
        return Err("address rule target cannot be empty".into());
    }
    let action = parse_address_action(action_str)?;
    Ok(AddressRule { target, action })
}

fn parse_domain_server(v: &str) -> Result<DomainServerRule, String> {
    let rest = &v[1..];
    let (target, upstream_str) = rest
        .split_once('/')
        .ok_or_else(|| "server domain rule format: server=/domain/<upstream|@group>".to_string())?;
    let target = target.trim().trim_end_matches('.').to_ascii_lowercase();
    let upstream_str = upstream_str.trim();
    if target.is_empty() || upstream_str.is_empty() {
        return Err("server domain rule requires both domain and target".into());
    }
    let forward = if let Some(group) = upstream_str.strip_prefix('@') {
        ForwardTarget::Group(group.trim().to_ascii_lowercase())
    } else {
        ForwardTarget::Direct(upstream_str.to_string())
    };
    Ok(DomainServerRule { target, forward })
}

fn parse_geosite_rule(v: &str) -> Result<GeoSiteRouteRule, String> {
    let (tag, action_raw) = v
        .split_once(',')
        .ok_or_else(|| "geosite-rule format: geosite-rule=<tag>,<@group|block|ip|#>".to_string())?;
    let tag = tag.trim().to_ascii_lowercase();
    let action_raw = action_raw.trim();
    if tag.is_empty() || action_raw.is_empty() {
        return Err("geosite-rule requires both tag and action".into());
    }
    let action = if let Some(group) = action_raw.strip_prefix('@') {
        GeoSiteAction::Group(group.trim().to_ascii_lowercase())
    } else if action_raw.eq_ignore_ascii_case("block") || action_raw.eq_ignore_ascii_case("reject") {
        GeoSiteAction::Block
    } else if action_raw.eq_ignore_ascii_case("nxdomain") {
        GeoSiteAction::Address(AddressAction::NxDomain)
    } else {
        GeoSiteAction::Address(parse_address_action(action_raw)?)
    };
    Ok(GeoSiteRouteRule { tag, action })
}

/// Splits `223.5.5.5@cn` into `("223.5.5.5", "cn")`, without confusing URL userinfo or DoH paths.
fn split_server_group_suffix(v: &str) -> Option<(&str, &str)> {
    // Only apply when '@' appears after the last '/' so URLs like https://.../dns-query@cn still work
    // and avoid matching empty group names.
    let at_pos = v.rfind('@')?;
    if at_pos == 0 || at_pos + 1 >= v.len() {
        return None;
    }
    let group = &v[at_pos + 1..];
    if group.contains('/') || group.contains(':') || group.contains('.') {
        return None;
    }
    let addr = v[..at_pos].trim();
    if addr.is_empty() {
        return None;
    }
    Some((addr, group))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn test_parse_full_dnsmasq_config() {
        let dir = TempDir::new().unwrap();
        let extra = dir.path().join("extra.conf");
        fs::write(&extra, "host-record=nas.lan,192.168.1.10,600\n").unwrap();

        let conf = r#"
# Basic server config
port=5353
listen-address=127.0.0.1,::1
no-hosts
bogus-priv
domain-needed

upstream-group=cn,223.5.5.5,https://dns.alidns.com/dns-query
server=tls://8.8.8.8:853#dns.google@overseas
server=1.1.1.1#53
server=/internal.corp/192.168.1.2
server=/geosite:cn/@cn

address=/ads.example.com/#
address=/nx.example.com/
address=/home.lan/192.168.1.1

geosite-text=cn:./cn.txt
geosite-rule=cn,@cn
geosite-rule=ads,block

cache-size=10000
min-cache-ttl=30
max-cache-ttl=43200
optimistic-cache=true
serve-stale-ttl=86400
prefetch=true
prefetch-min-hits=3

dhcp-range=192.168.1.100,192.168.1.200,12h
dhcp-host=aa:bb:cc:dd:ee:ff,pc,192.168.1.50
"#;
        let (cfg, warnings) = validate_config_str(conf, dir.path()).unwrap();
        assert_eq!(cfg.port, 5353);
        assert_eq!(cfg.listen_addresses, vec!["127.0.0.1", "::1"]);
        assert!(cfg.no_hosts);
        assert!(cfg.bogus_priv);
        assert!(cfg.domain_needed);
        assert_eq!(cfg.default_upstreams, vec!["1.1.1.1#53"]);
        assert_eq!(cfg.upstream_groups.get("cn").unwrap().len(), 2);
        assert_eq!(cfg.upstream_groups.get("overseas").unwrap().len(), 1);
        assert_eq!(cfg.address_rules.len(), 3);
        assert_eq!(cfg.address_rules[0].action, AddressAction::ZeroIp);
        assert_eq!(cfg.address_rules[1].action, AddressAction::NxDomain);
        assert_eq!(cfg.geosite_rules.len(), 2);
        assert_eq!(cfg.cache.cache_size, 10000);
        assert_eq!(cfg.cache.prefetch_min_hits, 3);
        assert_eq!(cfg.dhcp_reserved.ranges.len(), 1);
        assert_eq!(cfg.dhcp_reserved.hosts.len(), 1);
        assert!(!warnings.is_empty());

        // Test conf-dir loading
        let main_conf = format!("conf-dir={}\nserver=1.1.1.1\n", dir.path().display());
        let (cfg2, _) = validate_config_str(&main_conf, dir.path()).unwrap();
        assert_eq!(cfg2.host_records.len(), 1);
        assert_eq!(cfg2.host_records[0].names, vec!["nas.lan"]);
        assert_eq!(cfg2.host_records[0].ttl, Some(600));
    }

    #[test]
    fn test_validation_errors() {
        let dir = TempDir::new().unwrap();
        let bad = r#"
port=notanumber
server=/example.com/@missing_group
unknown-option=123
min-cache-ttl=500
max-cache-ttl=100
"#;
        let errs = validate_config_str(bad, dir.path()).unwrap_err();
        assert!(errs.len() >= 4, "expected >=4 errors, got: {errs:?}");
    }
}
