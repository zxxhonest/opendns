use super::domain_trie::{normalize_domain, DomainSuffixSet};
use aho_corasick::AhoCorasick;
use prost::Message;
use regex::RegexSet;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

/// V2Ray geosite.dat protobuf schema (pure Rust via prost, no protoc needed).
#[derive(Clone, PartialEq, Message)]
pub struct GeoSiteList {
    #[prost(message, repeated, tag = "1")]
    pub entry: Vec<GeoSite>,
}

#[derive(Clone, PartialEq, Message)]
pub struct GeoSite {
    #[prost(string, tag = "1")]
    pub country_code: String,
    #[prost(message, repeated, tag = "2")]
    pub domain: Vec<GeoDomain>,
}

#[derive(Clone, PartialEq, Message)]
pub struct GeoDomain {
    /// 0 = Plain (keyword), 1 = Regex, 2 = Domain (suffix), 3 = Full
    #[prost(int32, tag = "1")]
    pub r#type: i32,
    #[prost(string, tag = "2")]
    pub value: String,
}

#[derive(Debug)]
pub struct GeoSiteCategory {
    pub tag: String,
    pub full: HashSet<String>,
    pub suffix: DomainSuffixSet,
    pub keywords: Option<AhoCorasick>,
    pub regex: Option<RegexSet>,
    pub rule_count: usize,
}

#[derive(Default)]
struct CategoryBuilder {
    full: HashSet<String>,
    suffix: DomainSuffixSet,
    keywords: Vec<String>,
    regexes: Vec<String>,
}

impl CategoryBuilder {
    fn add_domain(&mut self, domain_type: i32, raw_value: &str) {
        let val = raw_value.trim();
        if val.is_empty() {
            return;
        }
        match domain_type {
            0 => self.keywords.push(val.to_ascii_lowercase()),
            1 => self.regexes.push(val.to_string()),
            2 => self.suffix.insert(val),
            3 => {
                self.full.insert(normalize_domain(val));
            }
            _ => self.suffix.insert(val),
        }
    }

    fn build(self, tag: String) -> GeoSiteCategory {
        let kw_count = self.keywords.len();
        let re_count = self.regexes.len();
        let keywords = if self.keywords.is_empty() {
            None
        } else {
            AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .build(&self.keywords)
                .ok()
        };
        let regex = if self.regexes.is_empty() {
            None
        } else {
            let valid: Vec<String> = self
                .regexes
                .into_iter()
                .filter(|r| regex::Regex::new(r).is_ok())
                .collect();
            if valid.is_empty() {
                None
            } else {
                RegexSet::new(&valid).ok()
            }
        };
        let rule_count = self.full.len() + self.suffix.len() + kw_count + re_count;
        GeoSiteCategory {
            tag,
            full: self.full,
            suffix: self.suffix,
            keywords,
            regex,
            rule_count,
        }
    }
}

impl GeoSiteCategory {
    pub fn matches(&self, domain: &str) -> bool {
        let norm = normalize_domain(domain);
        if norm.is_empty() {
            return false;
        }
        if self.full.contains(&norm) {
            return true;
        }
        if self.suffix.contains_match(&norm) {
            return true;
        }
        if let Some(ref ac) = self.keywords {
            if ac.is_match(&norm) {
                return true;
            }
        }
        if let Some(ref re) = self.regex {
            if re.is_match(&norm) {
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Default)]
pub struct GeoSiteDb {
    categories: HashMap<String, GeoSiteCategory>,
    sources: Vec<String>,
}

impl GeoSiteDb {
    pub fn load(
        dat_file: Option<&Path>,
        text_files: &HashMap<String, std::path::PathBuf>,
        needed_tags: &HashSet<String>,
    ) -> Self {
        let mut builders: HashMap<String, CategoryBuilder> = HashMap::new();
        let mut sources = Vec::new();

        if let Some(path) = dat_file {
            match load_dat_into(path, needed_tags, &mut builders) {
                Ok(count) => {
                    tracing::info!(
                        "Loaded {count} GeoSite categories from {}",
                        path.display()
                    );
                    sources.push(path.display().to_string());
                }
                Err(e) => {
                    tracing::warn!("Failed to load geosite.dat {}: {e}", path.display());
                }
            }
        }

        for (tag, path) in text_files {
            let norm_tag = tag.trim().to_ascii_lowercase();
            match load_text_into(path, &norm_tag, &mut builders) {
                Ok(count) => {
                    tracing::info!(
                        "Loaded {count} GeoSite rules for '{norm_tag}' from {}",
                        path.display()
                    );
                    sources.push(format!("{norm_tag}:{}", path.display()));
                }
                Err(e) => {
                    tracing::warn!(
                        "Failed to load geosite text file {} for '{norm_tag}': {e}",
                        path.display()
                    );
                }
            }
        }

        let categories = builders
            .into_iter()
            .map(|(tag, b)| (tag.clone(), b.build(tag)))
            .collect();

        Self {
            categories,
            sources,
        }
    }

    pub fn matches(&self, tag: &str, domain: &str) -> bool {
        let norm_tag = tag.trim().to_ascii_lowercase();
        self.categories
            .get(&norm_tag)
            .is_some_and(|cat| cat.matches(domain))
    }

    pub fn summary(&self) -> Vec<(String, usize)> {
        let mut list: Vec<(String, usize)> = self
            .categories
            .iter()
            .map(|(k, v)| (k.clone(), v.rule_count))
            .collect();
        list.sort_by(|a, b| a.0.cmp(&b.0));
        list
    }

    pub fn sources(&self) -> &[String] {
        &self.sources
    }
}

fn load_dat_into(
    path: &Path,
    needed_tags: &HashSet<String>,
    builders: &mut HashMap<String, CategoryBuilder>,
) -> anyhow::Result<usize> {
    let bytes = fs::read(path)?;
    let list = GeoSiteList::decode(bytes.as_slice())?;
    let mut loaded = 0usize;

    for site in list.entry {
        let code = site.country_code.trim().to_ascii_lowercase();
        if !needed_tags.is_empty() && !needed_tags.contains(&code) {
            continue;
        }
        let builder = builders.entry(code).or_default();
        for dom in site.domain {
            builder.add_domain(dom.r#type, &dom.value);
        }
        loaded += 1;
    }

    Ok(loaded)
}

fn load_text_into(
    path: &Path,
    tag: &str,
    builders: &mut HashMap<String, CategoryBuilder>,
) -> anyhow::Result<usize> {
    let content = fs::read_to_string(path)?;
    let builder = builders.entry(tag.to_string()).or_default();
    let mut count = 0usize;

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("full:") {
            builder.add_domain(3, rest);
        } else if let Some(rest) = line.strip_prefix("domain:") {
            builder.add_domain(2, rest);
        } else if let Some(rest) = line.strip_prefix("keyword:") {
            builder.add_domain(0, rest);
        } else if let Some(rest) = line.strip_prefix("regexp:") {
            builder.add_domain(1, rest);
        } else {
            builder.add_domain(2, line);
        }
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_geosite_protobuf_roundtrip_and_filtered_load() {
        let dir = TempDir::new().unwrap();
        let dat_path = dir.path().join("geosite.dat");

        let list = GeoSiteList {
            entry: vec![
                GeoSite {
                    country_code: "CN".to_string(),
                    domain: vec![
                        GeoDomain {
                            r#type: 2,
                            value: "baidu.com".to_string(),
                        },
                        GeoDomain {
                            r#type: 3,
                            value: "exact.cn".to_string(),
                        },
                        GeoDomain {
                            r#type: 0,
                            value: "taobao".to_string(),
                        },
                        GeoDomain {
                            r#type: 1,
                            value: r"^cdn\d+\.cn$".to_string(),
                        },
                    ],
                },
                GeoSite {
                    country_code: "UNUSED".to_string(),
                    domain: vec![GeoDomain {
                        r#type: 2,
                        value: "ignored.example".to_string(),
                    }],
                },
            ],
        };
        let encoded = list.encode_to_vec();
        fs::write(&dat_path, encoded).unwrap();

        let mut needed = HashSet::new();
        needed.insert("cn".to_string());
        let db = GeoSiteDb::load(Some(&dat_path), &HashMap::new(), &needed);

        assert!(db.matches("cn", "www.baidu.com"));
        assert!(db.matches("cn", "exact.cn"));
        assert!(!db.matches("cn", "sub.exact.cn"));
        assert!(db.matches("cn", "m.taobao.com"));
        assert!(db.matches("cn", "cdn42.cn"));
        assert!(!db.matches("cn", "google.com"));
        // Unused tag was filtered out to save RAM
        assert!(!db.matches("unused", "ignored.example"));
    }

    #[test]
    fn test_geosite_text_loader() {
        let dir = TempDir::new().unwrap();
        let txt_path = dir.path().join("cn.txt");
        fs::write(
            &txt_path,
            "# comment\ndomain:qq.com\nfull:only.local\nkeyword:bilibili\nregexp:^img[0-9]+\\.test$\njd.com\n",
        )
        .unwrap();

        let mut files = HashMap::new();
        files.insert("cn".to_string(), txt_path);
        let db = GeoSiteDb::load(None, &files, &HashSet::new());

        assert!(db.matches("cn", "news.qq.com"));
        assert!(db.matches("cn", "only.local"));
        assert!(!db.matches("cn", "sub.only.local"));
        assert!(db.matches("cn", "api.bilibili.com"));
        assert!(db.matches("cn", "img3.test"));
        assert!(db.matches("cn", "item.jd.com"));
    }
}
