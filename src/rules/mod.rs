pub mod blocklist;
pub mod domain_trie;
pub mod geosite;
pub mod hosts;

use crate::config::{AddressAction, Config, ForwardTarget, GeoSiteAction, GeoSiteRouteRule};
use blocklist::Blocklist;
use domain_trie::{normalize_domain, DomainSuffixMap};
use geosite::GeoSiteDb;
use hosts::HostsTable;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone)]
pub enum RuleDecision {
    LocalHost {
        ipv4: Vec<Ipv4Addr>,
        ipv6: Vec<Ipv6Addr>,
        ttl: u32,
        source: String,
    },
    LocalPtr {
        hostname: String,
        ttl: u32,
    },
    AddressOverride {
        action: AddressAction,
        rule: String,
    },
    Blocked {
        rule: String,
    },
    LocalOnly {
        rule: String,
    },
    Forward {
        target: ForwardTarget,
        route_tag: String,
        rule: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoSiteSummaryItem {
    pub tag: String,
    pub rule_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSummary {
    pub hosts_count: usize,
    pub hosts_files: Vec<String>,
    pub address_rules_count: usize,
    pub domain_server_rules_count: usize,
    pub blocklist_blocked_count: usize,
    pub blocklist_allowed_count: usize,
    pub blocklist_files: Vec<String>,
    pub geosite_sources: Vec<String>,
    pub geosite_categories: Vec<GeoSiteSummaryItem>,
    pub geosite_route_rules: Vec<GeoSiteRouteRule>,
    pub address_rules: Vec<crate::config::AddressRule>,
    pub domain_server_rules: Vec<crate::config::DomainServerRule>,
    #[serde(default)]
    pub local_domains: Vec<String>,
}

pub struct RuleEngine {
    hosts: HostsTable,
    blocklist: Blocklist,
    geosite: GeoSiteDb,
    address_map: DomainSuffixMap<AddressAction>,
    geosite_address_rules: Vec<(String, AddressAction)>,
    domain_server_map: DomainSuffixMap<ForwardTarget>,
    local_domain_map: DomainSuffixMap<()>,
    geosite_server_rules: Vec<(String, ForwardTarget)>,
    geosite_rules: Vec<GeoSiteRouteRule>,
    summary: RuleSummary,
}

impl RuleEngine {
    pub fn from_config(config: &Config) -> Self {
        let hosts = HostsTable::load(
            config.no_hosts,
            &config.addn_hosts,
            &config.host_records,
            config.local_ttl,
        );
        let blocklist = Blocklist::load_files(&config.blocklist_files);

        let mut address_map = DomainSuffixMap::new();
        let mut geosite_address_rules = Vec::new();
        let mut needed_tags = HashSet::new();

        for rule in &config.address_rules {
            if let Some(tag) = rule.target.strip_prefix("geosite:") {
                let norm = tag.trim().to_ascii_lowercase();
                needed_tags.insert(norm.clone());
                geosite_address_rules.push((norm, rule.action.clone()));
            } else {
                address_map.insert(&rule.target, rule.action.clone());
            }
        }

        let mut local_domain_map = DomainSuffixMap::new();
        for dom in &config.local_domains {
            local_domain_map.insert(dom, ());
        }

        let mut domain_server_map = DomainSuffixMap::new();
        let mut geosite_server_rules = Vec::new();
        for rule in &config.domain_servers {
            if let Some(tag) = rule.target.strip_prefix("geosite:") {
                let norm = tag.trim().to_ascii_lowercase();
                needed_tags.insert(norm.clone());
                geosite_server_rules.push((norm, rule.forward.clone()));
            } else {
                domain_server_map.insert(&rule.target, rule.forward.clone());
            }
        }

        for r in &config.geosite_rules {
            needed_tags.insert(r.tag.trim().to_ascii_lowercase());
        }

        let geosite = GeoSiteDb::load(
            config.geosite_file.as_deref(),
            &config.geosite_text_files,
            &needed_tags,
        );

        let geosite_categories = geosite
            .summary()
            .into_iter()
            .map(|(tag, rule_count)| GeoSiteSummaryItem { tag, rule_count })
            .collect();

        let summary = RuleSummary {
            hosts_count: hosts.len(),
            hosts_files: hosts.loaded_files().to_vec(),
            address_rules_count: config.address_rules.len(),
            domain_server_rules_count: config.domain_servers.len(),
            blocklist_blocked_count: blocklist.blocked_count(),
            blocklist_allowed_count: blocklist.allowed_count(),
            blocklist_files: blocklist.loaded_files().to_vec(),
            geosite_sources: geosite.sources().to_vec(),
            geosite_categories,
            geosite_route_rules: config.geosite_rules.clone(),
            address_rules: config.address_rules.clone(),
            domain_server_rules: config.domain_servers.clone(),
            local_domains: config.local_domains.clone(),
        };

        Self {
            hosts,
            blocklist,
            geosite,
            address_map,
            geosite_address_rules,
            domain_server_map,
            local_domain_map,
            geosite_server_rules,
            geosite_rules: config.geosite_rules.clone(),
            summary,
        }
    }

    /// Deterministic rule evaluation:
    /// 1. Local hosts / host-record (and PTR)
    /// 2. Explicit address= overrides (domain suffix, then address=/geosite:...)
    /// 3. Blocklists (honoring @@|| whitelist)
    /// 4. Explicit server=/domain/... (longest suffix match)
    /// 5. GeoSite rules (server=/geosite:... and geosite-rule=...)
    /// 6. Default upstream group
    pub fn evaluate(&self, domain: &str, is_ptr: bool) -> RuleDecision {
        let norm = normalize_domain(domain);

        // 1. Local hosts & PTR
        if is_ptr {
            if let Some((hostname, ttl)) = self.hosts.lookup_ptr(&norm) {
                return RuleDecision::LocalPtr {
                    hostname: hostname.clone(),
                    ttl: *ttl,
                };
            }
        } else if let Some(entry) = self.hosts.lookup(&norm) {
            return RuleDecision::LocalHost {
                ipv4: entry.ipv4.clone(),
                ipv6: entry.ipv6.clone(),
                ttl: entry.ttl,
                source: entry.source.clone(),
            };
        }

        // 2. Explicit address= overrides
        if let Some((matched, action)) = self.address_map.find_longest(&norm) {
            return RuleDecision::AddressOverride {
                action: action.clone(),
                rule: format!("address=/{matched}"),
            };
        }
        for (tag, action) in &self.geosite_address_rules {
            if self.geosite.matches(tag, &norm) {
                return RuleDecision::AddressOverride {
                    action: action.clone(),
                    rule: format!("address=/geosite:{tag}"),
                };
            }
        }

        // 3. Blocklists
        if let Some(rule) = self.blocklist.check(&norm) {
            return RuleDecision::Blocked { rule };
        }

        // 4. Explicit domain server / local=/.../ rules (longest suffix wins; tie favors local)
        let srv_match = self.domain_server_map.find_longest(&norm);
        let local_match = self.local_domain_map.find_longest(&norm);
        match (local_match, srv_match) {
            (Some((l_dom, ())), Some((s_dom, _))) if l_dom.len() >= s_dom.len() => {
                return RuleDecision::LocalOnly {
                    rule: format!("local=/{l_dom}/"),
                };
            }
            (Some((l_dom, ())), None) => {
                return RuleDecision::LocalOnly {
                    rule: format!("local=/{l_dom}/"),
                };
            }
            (_, Some((matched, forward))) => {
                let route_tag = route_tag_for_forward(forward);
                return RuleDecision::Forward {
                    target: forward.clone(),
                    route_tag,
                    rule: format!("server=/{matched}"),
                };
            }
            (None, None) => {}
        }

        // 5. GeoSite rules (server=/geosite:... first, then geosite-rule=...)
        for (tag, forward) in &self.geosite_server_rules {
            if self.geosite.matches(tag, &norm) {
                let route_tag = route_tag_for_forward(forward);
                return RuleDecision::Forward {
                    target: forward.clone(),
                    route_tag,
                    rule: format!("server=/geosite:{tag}"),
                };
            }
        }
        for gs_rule in &self.geosite_rules {
            if self.geosite.matches(&gs_rule.tag, &norm) {
                return match &gs_rule.action {
                    GeoSiteAction::Block => RuleDecision::Blocked {
                        rule: format!("geosite:{}:block", gs_rule.tag),
                    },
                    GeoSiteAction::Address(action) => RuleDecision::AddressOverride {
                        action: action.clone(),
                        rule: format!("geosite:{}", gs_rule.tag),
                    },
                    GeoSiteAction::Group(group) => RuleDecision::Forward {
                        target: ForwardTarget::Group(group.clone()),
                        route_tag: format!("group:{group}"),
                        rule: format!("geosite:{}->@{group}", gs_rule.tag),
                    },
                };
            }
        }

        // 6. Default upstream group
        RuleDecision::Forward {
            target: ForwardTarget::Group("default".to_string()),
            route_tag: "group:default".to_string(),
            rule: "default".to_string(),
        }
    }

    pub fn summary(&self) -> &RuleSummary {
        &self.summary
    }
}

fn route_tag_for_forward(f: &ForwardTarget) -> String {
    match f {
        ForwardTarget::Group(g) => format!("group:{g}"),
        ForwardTarget::Direct(d) => format!("direct:{d}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn test_rule_priority_order() {
        let dir = TempDir::new().unwrap();
        let cn_file = dir.path().join("cn.txt");
        let bl_file = dir.path().join("block.txt");
        fs::write(&cn_file, "domain:baidu.com\n").unwrap();
        fs::write(&bl_file, "||ads.baidu.com^\n||doubleclick.net^\n@@||ok.doubleclick.net^\n")
            .unwrap();

        let conf = format!(
            r#"
no-hosts
host-record=router.lan,192.168.1.1
address=/override.baidu.com/10.0.0.1
upstream-group=cn,223.5.5.5
upstream-group=overseas,8.8.8.8
server=1.1.1.1
server=/special.baidu.com/@overseas
geosite-text=cn:{}
geosite-rule=cn,@cn
blocklist-file={}
"#,
            cn_file.display(),
            bl_file.display()
        );
        let (cfg, _) = Config::validate_str(&conf, dir.path()).unwrap();
        let engine = RuleEngine::from_config(&cfg);

        assert!(matches!(
            engine.evaluate("router.lan", false),
            RuleDecision::LocalHost { .. }
        ));
        assert!(matches!(
            engine.evaluate("1.1.168.192.in-addr.arpa", true),
            RuleDecision::LocalPtr { .. }
        ));
        assert!(matches!(
            engine.evaluate("override.baidu.com", false),
            RuleDecision::AddressOverride { .. }
        ));
        assert!(matches!(
            engine.evaluate("ads.baidu.com", false),
            RuleDecision::Blocked { .. }
        ));
        assert!(matches!(
            engine.evaluate("special.baidu.com", false),
            RuleDecision::Forward { ref route_tag, .. } if route_tag == "group:overseas"
        ));
        assert!(matches!(
            engine.evaluate("www.baidu.com", false),
            RuleDecision::Forward { ref route_tag, .. } if route_tag == "group:cn"
        ));
        assert!(matches!(
            engine.evaluate("ok.doubleclick.net", false),
            RuleDecision::Forward { ref route_tag, .. } if route_tag == "group:default"
        ));
        assert!(matches!(
            engine.evaluate("example.org", false),
            RuleDecision::Forward { ref route_tag, .. } if route_tag == "group:default"
        ));
    }

    #[test]
    fn test_local_only_domain_precedence() {
        let dir = TempDir::new().unwrap();
        let conf = r#"
no-hosts
host-record=nas.lan,192.168.1.10
address=/override.lan/192.168.1.20
local=/lan/
server=1.1.1.1
server=/sub.lan/10.0.0.53
"#;
        let (cfg, _) = Config::validate_str(conf, dir.path()).unwrap();
        let engine = RuleEngine::from_config(&cfg);

        assert!(matches!(
            engine.evaluate("db._dns-sd._udp.lan", true),
            RuleDecision::LocalOnly { ref rule } if rule == "local=/lan/"
        ));
        assert!(matches!(
            engine.evaluate("nas.lan", false),
            RuleDecision::LocalHost { .. }
        ));
        assert!(matches!(
            engine.evaluate("override.lan", false),
            RuleDecision::AddressOverride { .. }
        ));
        assert!(matches!(
            engine.evaluate("app.sub.lan", false),
            RuleDecision::Forward { ref route_tag, .. } if route_tag == "direct:10.0.0.53"
        ));
    }
}
