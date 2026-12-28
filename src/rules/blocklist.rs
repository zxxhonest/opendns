use super::domain_trie::DomainSuffixSet;
use std::fs;
use std::path::Path;

#[derive(Debug, Default)]
pub struct Blocklist {
    blocked: DomainSuffixSet,
    allowed: DomainSuffixSet,
    loaded_files: Vec<String>,
}

impl Blocklist {
    pub fn load_files(paths: &[std::path::PathBuf]) -> Self {
        let mut bl = Self::default();
        for path in paths {
            if let Err(e) = bl.load_file(path) {
                tracing::warn!("Failed to load blocklist {}: {e}", path.display());
            }
        }
        bl
    }

    pub fn load_file(&mut self, path: &Path) -> anyhow::Result<()> {
        let content = fs::read_to_string(path)?;
        self.parse_str(&content);
        self.loaded_files.push(path.display().to_string());
        Ok(())
    }

    pub fn parse_str(&mut self, content: &str) {
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('!') || line.starts_with('[')
            {
                continue;
            }

            // AdGuard / ABP allowlist: @@||example.com^
            if let Some(rest) = line.strip_prefix("@@||") {
                if let Some(domain) = extract_adguard_domain(rest) {
                    self.allowed.insert(domain);
                }
                continue;
            }

            // AdGuard / ABP block: ||example.com^
            if let Some(rest) = line.strip_prefix("||") {
                if let Some(domain) = extract_adguard_domain(rest) {
                    self.blocked.insert(domain);
                }
                continue;
            }

            // Strip inline comments
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }

            // Hosts format: `0.0.0.0 ad.example.com` or `127.0.0.1 ad.example.com`
            let mut parts = line.split_whitespace();
            let Some(first) = parts.next() else {
                continue;
            };
            if let Some(second) = parts.next() {
                if first == "0.0.0.0" || first == "127.0.0.1" || first == "::" || first == "::1" {
                    if is_valid_domain_token(second) {
                        self.blocked.insert(second);
                    }
                    continue;
                }
            }

            // Plain domain line
            if is_valid_domain_token(first) {
                self.blocked.insert(first);
            }
        }
    }

    /// Returns `Some(matched_rule)` if the domain is blocked and not allowlisted.
    pub fn check(&self, domain: &str) -> Option<String> {
        if self.allowed.contains_match(domain) {
            return None;
        }
        self.blocked
            .find_match(domain)
            .map(|matched| format!("blocklist:{matched}"))
    }

    pub fn blocked_count(&self) -> usize {
        self.blocked.len()
    }

    pub fn allowed_count(&self) -> usize {
        self.allowed.len()
    }

    pub fn loaded_files(&self) -> &[String] {
        &self.loaded_files
    }
}

fn extract_adguard_domain(rest: &str) -> Option<&str> {
    let end = rest
        .find(['^', '/', '$', '?', '*'])
        .unwrap_or(rest.len());
    let candidate = rest[..end].trim().trim_end_matches('.');
    if is_valid_domain_token(candidate) {
        Some(candidate)
    } else {
        None
    }
}

fn is_valid_domain_token(s: &str) -> bool {
    !s.is_empty()
        && s.contains('.')
        && !s.contains(' ')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_blocklist_formats_and_whitelist() {
        let mut bl = Blocklist::default();
        bl.parse_str(
            r#"
# comment
! adguard comment
0.0.0.0 tracker.example.com
||ads.example.net^$important
@@||safe.ads.example.net^
plain-ad.org
"#,
        );
        assert!(bl.check("tracker.example.com").is_some());
        assert!(bl.check("sub.ads.example.net").is_some());
        assert!(bl.check("safe.ads.example.net").is_none());
        assert!(bl.check("plain-ad.org").is_some());
        assert!(bl.check("clean.example.com").is_none());
    }
}
