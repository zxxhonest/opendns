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
            "local" => {
                if let Some(v) = require_val(errors) {
                    match parse_local_domains(&v) {
                        Ok(domains) => cfg.local_domains.extend(domains),
                        Err(msg) => push_err(errors, line_no, msg),
                    }
                }
            }
            "server" => {
                if let Some(v) = require_val(errors) {
                    if v.starts_with('/') {
                        if v.ends_with('/') && !v.contains("://") {
                            match parse_local_domains(&v) {
                                Ok(domains) => cfg.local_domains.extend(domains),
                                Err(msg) => push_err(errors, line_no, msg),
                            }
                        } else {
                            match parse_domain_server_rules(&v) {
                                Ok(rules) => cfg.domain_servers.extend(rules),
                                Err(msg) => push_err(errors, line_no, msg),
                            }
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

            // DHCPv4 / DHCPv6 / IPv6 RA directives
            "dhcp-enabled" => {
                if let Some(b) = parse_opt_bool(val_opt) {
                    cfg.dhcp.v4_enabled = Some(b);
                } else {
                    push_err(errors, line_no, "invalid boolean for dhcp-enabled".into());
                }
            }
            "dhcpv6-enabled" => {
                if let Some(b) = parse_opt_bool(val_opt) {
                    cfg.dhcp.v6_enabled = Some(b);
                } else {
                    push_err(errors, line_no, "invalid boolean for dhcpv6-enabled".into());
                }
            }
            "dhcp-range" => {
                if let Some(v) = require_val(errors) {
                    match parse_dhcp_range(&v) {
                        Ok(ParsedRange::V4(r)) => cfg.dhcp.v4_ranges.push(r),
                        Ok(ParsedRange::V6(r, warn_opt)) => {
                            if let Some(w) = warn_opt {
                                warnings.push(format!("line {line_no}: {w}"));
                            }
                            cfg.dhcp.v6_ranges.push(r);
                        }
                        Err(msg) => push_err(errors, line_no, msg),
                    }
                }
            }
            "dhcp-host" => {
                if let Some(v) = require_val(errors) {
                    match parse_dhcp_host(&v) {
                        Ok(h) => cfg.dhcp.static_hosts.push(h),
                        Err(msg) => push_err(errors, line_no, msg),
                    }
                }
            }
            "dhcp-option" => {
                if let Some(v) = require_val(errors) {
                    if let Err(msg) = apply_dhcp_option(&v, &mut cfg.dhcp) {
                        push_err(errors, line_no, msg);
                    }
                }
            }
            "dhcp-leasefile" => match val_opt {
                Some(v) if !v.is_empty() && !v.eq_ignore_ascii_case("none") => {
                    cfg.dhcp.lease_file = Some(resolve_path(base_dir, v));
                }
                _ => cfg.dhcp.lease_file = None,
            },
            "dhcp-authoritative" => {
                if let Some(b) = parse_opt_bool(val_opt) {
                    cfg.dhcp.authoritative = b;
                } else {
                    push_err(errors, line_no, "invalid boolean for dhcp-authoritative".into());
                }
            }
            "dhcp-interface" | "interface" => {
                if let Some(v) = require_val(errors) {
                    cfg.dhcp.interface = Some(v);
                }
            }
            "dhcp-server-ip" => {
                if let Some(v) = require_val(errors) {
                    match v.parse::<Ipv4Addr>() {
                        Ok(ip) => cfg.dhcp.server_ip = Some(ip),
                        Err(_) => push_err(errors, line_no, format!("invalid dhcp-server-ip: '{v}'")),
                    }
                }
            }
            "dhcp-port" => {
                if let Some(v) = require_val(errors) {
                    match v.parse::<u16>() {
                        Ok(p) => cfg.dhcp.v4_port = p,
                        Err(_) => push_err(errors, line_no, format!("invalid dhcp-port: '{v}'")),
                    }
                }
            }
            "dhcpv6-port" => {
                if let Some(v) = require_val(errors) {
                    match v.parse::<u16>() {
                        Ok(p) => cfg.dhcp.v6_port = p,
                        Err(_) => push_err(errors, line_no, format!("invalid dhcpv6-port: '{v}'")),
                    }
                }
            }
            "domain" => {
                if let Some(v) = require_val(errors) {
                    let dom = v.split(',').next().unwrap_or(&v).trim().trim_matches('.').to_ascii_lowercase();
                    if !dom.is_empty() {
                        cfg.dhcp.domain = Some(dom);
                    }
                }
            }
            "enable-ra" => {
                if let Some(b) = parse_opt_bool(val_opt) {
                    cfg.dhcp.enable_ra = b;
                } else {
                    push_err(errors, line_no, "invalid boolean for enable-ra".into());
                }
            }
            "ra-param" => {
                if let Some(v) = require_val(errors) {
                    if let Err(msg) = apply_ra_param(&v, &mut cfg.dhcp) {
                        push_err(errors, line_no, msg);
                    }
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
    for r in &cfg.dhcp.v4_ranges {
        if u32::from(r.start) > u32::from(r.end) {
            errors.push(ConfigError {
                file: None,
                line: 0,
                message: format!("dhcp-range start IP ({}) exceeds end IP ({})", r.start, r.end),
            });
        }
    }
    for r in &cfg.dhcp.v6_ranges {
        if r.prefix_len > 128 {
            errors.push(ConfigError {
                file: None,
                line: 0,
                message: format!("dhcp-range IPv6 prefix length ({}) cannot exceed 128", r.prefix_len),
            });
        }
        if let Some(end) = r.end {
            if u128::from(r.start) > u128::from(end) {
                errors.push(ConfigError {
                    file: None,
                    line: 0,
                    message: format!("dhcp-range IPv6 start ({}) exceeds end ({end})", r.start),
                });
            }
        }
    }
    if cfg.dhcp.enable_ra && cfg.dhcp.ra_interval_secs < 4 {
        errors.push(ConfigError {
            file: None,
            line: 0,
            message: format!(
                "ra-param interval ({}) must be at least 4 seconds",
                cfg.dhcp.ra_interval_secs
            ),
        });
    }
    if cfg.dhcp.enable_ra && cfg.dhcp.v6_ranges.is_empty() {
        warnings.push(
            "enable-ra is set without any IPv6 dhcp-range; RA announcements will remain idle until an IPv6 range is configured".into(),
        );
    }
}

enum ParsedRange {
    V4(super::DhcpV4Range),
    V6(super::DhcpV6Range, Option<String>),
}

fn parse_lease_secs(raw: &str) -> Option<u32> {
    let s = raw.trim().to_ascii_lowercase();
    if s == "infinite" {
        return Some(u32::MAX);
    }
    if let Ok(n) = s.parse::<u32>() {
        return Some(n.max(60));
    }
    if s.len() < 2 {
        return None;
    }
    let (num_part, unit) = s.split_at(s.len() - 1);
    let n = num_part.parse::<u64>().ok()?;
    let mult: u64 = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 604_800,
        _ => return None,
    };
    Some(n.saturating_mul(mult).clamp(60, u32::MAX as u64) as u32)
}

fn parse_dhcp_range(v: &str) -> Result<ParsedRange, String> {
    let parts: Vec<&str> = v.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Err("dhcp-range cannot be empty".into());
    }
    // Skip optional dnsmasq tag prefix like `set:lan,` or `tag:lan,`
    let start_idx = if parts[0].starts_with("set:") || parts[0].starts_with("tag:") {
        1
    } else {
        0
    };
    let rest = &parts[start_idx..];
    if rest.is_empty() {
        return Err(format!("dhcp-range '{v}' missing IP range"));
    }

    // Check IPv6 vs IPv4
    if rest[0].contains(':') || rest[0].eq_ignore_ascii_case("::") {
        let start = rest[0]
            .parse::<Ipv6Addr>()
            .map_err(|_| format!("invalid IPv6 dhcp-range start: '{}'", rest[0]))?;
        let mut end: Option<Ipv6Addr> = None;
        let mut prefix_len: u8 = 64;
        let mut ra_only = false;
        let mut slaac = false;
        let mut ra_stateless = false;
        let mut ra_names = false;
        let mut lease_secs: u32 = 43_200; // 12h default
        let mut constructor: Option<String> = None;
        #[cfg_attr(target_os = "linux", allow(unused_mut))]
        let mut warn: Option<String> = None;

        for tok in &rest[1..] {
            let lower = tok.to_ascii_lowercase();
            if let Ok(ip6) = tok.parse::<Ipv6Addr>() {
                end = Some(ip6);
            } else if lower == "ra-only" {
                ra_only = true;
            } else if lower == "slaac" {
                slaac = true;
            } else if lower == "ra-stateless" {
                ra_stateless = true;
            } else if lower == "ra-names" {
                ra_names = true;
            } else if lower.starts_with("constructor:") {
                let iface = tok[12..].trim();
                if iface.is_empty() {
                    return Err("constructor: requires an interface name".into());
                }
                constructor = Some(iface.to_string());
                #[cfg(not(target_os = "linux"))]
                {
                    warn = Some(format!(
                        "'{tok}' resolves interface prefixes dynamically on Linux only"
                    ));
                }
            } else if let Ok(p) = tok.parse::<u8>() {
                if p <= 128 && p > 0 && end.is_none() && tok.len() <= 3 {
                    prefix_len = p;
                } else {
                    lease_secs = p.max(1) as u32;
                }
            } else if let Some(secs) = parse_lease_secs(tok) {
                lease_secs = secs;
            } else {
                return Err(format!("unrecognized token '{tok}' in IPv6 dhcp-range '{v}'"));
            }
        }

        let mode = if ra_only {
            super::Ipv6RangeMode::RaOnly
        } else if slaac && end.is_some() {
            super::Ipv6RangeMode::SlaacStateful
        } else if ra_stateless {
            super::Ipv6RangeMode::RaStateless
        } else if slaac {
            super::Ipv6RangeMode::Slaac
        } else if end.is_some() {
            super::Ipv6RangeMode::Stateful
        } else {
            super::Ipv6RangeMode::Slaac
        };

        return Ok(ParsedRange::V6(
            super::DhcpV6Range {
                start,
                end,
                prefix_len,
                mode,
                ra_names,
                lease_secs,
                constructor,
            },
            warn,
        ));
    }

    // IPv4 range: start,end[,netmask[,lease]] or start,end[,lease]
    if rest.len() < 2 {
        return Err("IPv4 dhcp-range requires at least <start_ip>,<end_ip>".into());
    }
    let start = rest[0]
        .parse::<Ipv4Addr>()
        .map_err(|_| format!("invalid IPv4 dhcp-range start: '{}'", rest[0]))?;
    let end = rest[1]
        .parse::<Ipv4Addr>()
        .map_err(|_| format!("invalid IPv4 dhcp-range end: '{}'", rest[1]))?;
    let mut netmask = None;
    let mut lease_secs = 43_200u32; // 12h default

    for tok in &rest[2..] {
        if let Ok(mask) = tok.parse::<Ipv4Addr>() {
            netmask = Some(mask);
        } else if let Some(secs) = parse_lease_secs(tok) {
            lease_secs = secs;
        } else {
            return Err(format!("unrecognized token '{tok}' in IPv4 dhcp-range '{v}'"));
        }
    }

    Ok(ParsedRange::V4(super::DhcpV4Range {
        start,
        end,
        netmask,
        lease_secs,
    }))
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

fn parse_hex_bytes(s: &str) -> Option<Vec<u8>> {
    let clean: String = s.chars().filter(|c| *c != ':' && *c != '-').collect();
    if clean.is_empty() || !clean.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        out.push(u8::from_str_radix(&clean[i..i + 2], 16).ok()?);
    }
    Some(out)
}

fn parse_dhcp_host(v: &str) -> Result<super::DhcpStaticHost, String> {
    let parts: Vec<&str> = v.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Err("dhcp-host cannot be empty".into());
    }
    let mut mac = None;
    let mut duid = None;
    let mut hostname = None;
    let mut ipv4 = None;
    let mut ipv6 = None;
    let mut lease_secs = None;

    for tok in parts {
        if let Some(m) = parse_mac(tok) {
            mac = Some(m);
        } else if let Some(id_hex) = tok.strip_prefix("id:") {
            duid = Some(
                parse_hex_bytes(id_hex)
                    .ok_or_else(|| format!("invalid hex DUID in dhcp-host: '{tok}'"))?,
            );
        } else if let Some(bracketed) = tok.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            ipv6 = Some(
                bracketed
                    .parse::<Ipv6Addr>()
                    .map_err(|_| format!("invalid IPv6 in dhcp-host: '{tok}'"))?,
            );
        } else if let Ok(ip4) = tok.parse::<Ipv4Addr>() {
            ipv4 = Some(ip4);
        } else if let Ok(ip6) = tok.parse::<Ipv6Addr>() {
            ipv6 = Some(ip6);
        } else if let Some(secs) = parse_lease_secs(tok) {
            lease_secs = Some(secs);
        } else if !tok.starts_with("set:") && !tok.starts_with("tag:") && tok != "ignore" {
            hostname = Some(tok.trim_end_matches('.').to_ascii_lowercase());
        }
    }

    if mac.is_none() && duid.is_none() && hostname.is_none() {
        return Err(format!("dhcp-host '{v}' must specify a MAC, id:<duid>, or hostname"));
    }

    Ok(super::DhcpStaticHost {
        mac,
        duid,
        hostname,
        ipv4,
        ipv6,
        lease_secs,
    })
}

fn apply_dhcp_option(v: &str, dhcp: &mut super::DhcpConfig) -> Result<(), String> {
    let parts: Vec<&str> = v.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Err("dhcp-option cannot be empty".into());
    }
    let key = parts[0].to_ascii_lowercase();
    let vals = &parts[1..];

    match key.as_str() {
        "1" | "option:netmask" => {
            if let Some(s) = vals.first() {
                dhcp.netmask_override = Some(
                    s.parse::<Ipv4Addr>()
                        .map_err(|_| format!("invalid netmask in dhcp-option: '{s}'"))?,
                );
            }
        }
        "3" | "option:router" => {
            for s in vals {
                let ip = s
                    .parse::<Ipv4Addr>()
                    .map_err(|_| format!("invalid router IP in dhcp-option: '{s}'"))?;
                dhcp.routers.push(ip);
            }
        }
        "6" | "option:dns-server" => {
            for s in vals {
                let ip = s
                    .parse::<Ipv4Addr>()
                    .map_err(|_| format!("invalid DNS IP in dhcp-option: '{s}'"))?;
                dhcp.dns_v4.push(ip);
            }
        }
        "15" | "option:domain-name" => {
            if let Some(s) = vals.first() {
                dhcp.domain = Some(s.trim_matches('.').to_ascii_lowercase());
            }
        }
        "26" | "option:mtu" => {
            if let Some(s) = vals.first() {
                let mtu = s
                    .parse::<u16>()
                    .map_err(|_| format!("invalid MTU in dhcp-option: '{s}'"))?;
                dhcp.mtu = Some(mtu.clamp(576, 9216));
            }
        }
        "42" | "option:ntp-server" => {
            for s in vals {
                let ip = s
                    .parse::<Ipv4Addr>()
                    .map_err(|_| format!("invalid NTP IP in dhcp-option: '{s}'"))?;
                dhcp.ntp_servers.push(ip);
            }
        }
        "option6:dns-server" | "option6:23" => {
            for s in vals {
                let clean = s
                    .strip_prefix('[')
                    .and_then(|x| x.strip_suffix(']'))
                    .unwrap_or(s);
                let ip = clean
                    .parse::<Ipv6Addr>()
                    .map_err(|_| format!("invalid IPv6 DNS in dhcp-option: '{s}'"))?;
                dhcp.dns_v6.push(ip);
            }
        }
        "option6:domain-search" | "option6:24" => {
            for s in vals {
                let d = s.trim_matches('.').to_ascii_lowercase();
                if !d.is_empty() {
                    dhcp.domain_search_v6.push(d);
                }
            }
        }
        _ => return Err(format!("unsupported dhcp-option '{key}'")),
    }
    Ok(())
}

fn apply_ra_param(v: &str, dhcp: &mut super::DhcpConfig) -> Result<(), String> {
    let parts: Vec<&str> = v.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Err("ra-param cannot be empty".into());
    }
    let iface = parts[0];
    if iface != "*" && dhcp.interface.is_none() {
        dhcp.interface = Some(iface.to_string());
    }
    let mut nums = Vec::new();
    for tok in &parts[1..] {
        let lower = tok.to_ascii_lowercase();
        if lower == "high" {
            dhcp.ra_preference = super::RaPreference::High;
        } else if lower == "low" {
            dhcp.ra_preference = super::RaPreference::Low;
        } else if lower == "medium" || lower == "med" {
            dhcp.ra_preference = super::RaPreference::Medium;
        } else if let Some(mtu_str) = lower.strip_prefix("mtu:") {
            let mtu = mtu_str
                .parse::<u16>()
                .map_err(|_| format!("invalid MTU in ra-param: '{tok}'"))?;
            dhcp.mtu = Some(mtu.clamp(1280, 9216));
        } else if let Ok(n) = tok.parse::<u64>() {
            nums.push(n);
        } else {
            return Err(format!("unrecognized token '{tok}' in ra-param '{v}'"));
        }
    }
    if let Some(&interval) = nums.first() {
        dhcp.ra_interval_secs = interval;
    }
    if let Some(&lifetime) = nums.get(1) {
        dhcp.ra_router_lifetime_secs = lifetime.min(9000) as u16;
    }
    Ok(())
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

fn parse_local_domains(v: &str) -> Result<Vec<String>, String> {
    if !v.starts_with('/') || !v.ends_with('/') || v.len() <= 2 {
        return Err("local domain rule format: local=/domain/[domain/...]".into());
    }
    let inner = &v[1..v.len() - 1];
    let domains: Vec<String> = inner
        .split('/')
        .map(|s| s.trim().trim_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if domains.is_empty() {
        return Err("local domain rule requires at least one domain".into());
    }
    Ok(domains)
}

fn parse_domain_server_rules(v: &str) -> Result<Vec<DomainServerRule>, String> {
    let rest = &v[1..];
    let (domains_part, upstream_str) = if let Some(scheme_pos) = rest.find("://") {
        let prefix = &rest[..scheme_pos];
        let sep = prefix
            .rfind('/')
            .ok_or_else(|| "server domain rule format: server=/domain/<upstream|@group>".to_string())?;
        (&rest[..sep], rest[sep + 1..].trim())
    } else {
        let sep = rest
            .rfind('/')
            .ok_or_else(|| "server domain rule format: server=/domain/<upstream|@group>".to_string())?;
        (&rest[..sep], rest[sep + 1..].trim())
    };
    let targets: Vec<String> = domains_part
        .split('/')
        .map(|s| s.trim().trim_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if targets.is_empty() || upstream_str.is_empty() {
        return Err("server domain rule requires both domain and target".into());
    }
    let forward = if let Some(group) = upstream_str.strip_prefix('@') {
        ForwardTarget::Group(group.trim().to_ascii_lowercase())
    } else {
        ForwardTarget::Direct(upstream_str.to_string())
    };
    Ok(targets
        .into_iter()
        .map(|target| DomainServerRule {
            target,
            forward: forward.clone(),
        })
        .collect())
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
local=/lan/
local=/.home.arpa/internal/
server=/corp.local/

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
dhcp-range=fd00:1::,slaac,ra-names,64,12h
dhcp-host=aa:bb:cc:dd:ee:ff,pc,192.168.1.50
dhcp-host=id:00:01:00:01:aa:bb:cc:dd,laptop,[fd00:1::50],1h
dhcp-option=3,192.168.1.1
dhcp-option=6,192.168.1.1
dhcp-option=option6:dns-server,[fd00:1::1]
enable-ra
ra-param=eth0,high,mtu:1500,300,1800
domain=home.lan
"#;
        let (cfg, _warnings) = validate_config_str(conf, dir.path()).unwrap();
        assert_eq!(cfg.port, 5353);
        assert_eq!(cfg.listen_addresses, vec!["127.0.0.1", "::1"]);
        assert!(cfg.no_hosts);
        assert!(cfg.bogus_priv);
        assert!(cfg.domain_needed);
        assert_eq!(cfg.default_upstreams, vec!["1.1.1.1#53"]);
        assert_eq!(
            cfg.local_domains,
            vec!["lan", "home.arpa", "internal", "corp.local"]
        );
        assert_eq!(cfg.upstream_groups.get("cn").unwrap().len(), 2);
        assert_eq!(cfg.upstream_groups.get("overseas").unwrap().len(), 1);
        assert_eq!(cfg.address_rules.len(), 3);
        assert_eq!(cfg.address_rules[0].action, AddressAction::ZeroIp);
        assert_eq!(cfg.address_rules[1].action, AddressAction::NxDomain);
        assert_eq!(cfg.geosite_rules.len(), 2);
        assert_eq!(cfg.cache.cache_size, 10000);
        assert_eq!(cfg.cache.prefetch_min_hits, 3);
        assert_eq!(cfg.dhcp.v4_ranges.len(), 1);
        assert_eq!(cfg.dhcp.v6_ranges.len(), 1);
        assert_eq!(cfg.dhcp.v6_ranges[0].mode, super::super::Ipv6RangeMode::Slaac);
        assert!(cfg.dhcp.v6_ranges[0].ra_names);
        assert_eq!(cfg.dhcp.static_hosts.len(), 2);
        assert!(cfg.dhcp.enable_ra);
        assert_eq!(cfg.dhcp.ra_preference, super::super::RaPreference::High);
        assert_eq!(cfg.dhcp.ra_interval_secs, 300);
        assert_eq!(cfg.dhcp.ra_router_lifetime_secs, 1800);
        assert_eq!(cfg.dhcp.mtu, Some(1500));
        assert_eq!(cfg.dhcp.domain.as_deref(), Some("home.lan"));
        assert_eq!(cfg.dhcp.routers, vec![Ipv4Addr::new(192, 168, 1, 1)]);
        assert_eq!(cfg.dhcp.dns_v6.len(), 1);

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
