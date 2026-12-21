use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeFragmentProfile {
    pub fragment_size: usize,
    pub fragment_delay_ms: u64,
    pub use_tls_record_split: bool,
    pub split_at_sni: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeCategoryRule {
    pub id: String,
    pub name: String,
    pub domains: Vec<String>,
    pub enabled: bool,
    pub profile: NativeFragmentProfile,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeConfig {
    pub doh_url: String,
    pub fragment_enabled: bool,
    pub global_mode: bool,
    pub categories: Vec<NativeCategoryRule>,
    pub custom_domains: Vec<String>,
    pub direct_bypass_domains: Vec<String>,
    pub default_profile: NativeFragmentProfile,
    pub fragment_tls_only: bool,
    pub block_quic: bool,
    pub target_ports: Vec<u16>,
}

pub struct MatchedRule {
    pub category_name: String,
    pub profile: NativeFragmentProfile,
}

pub fn domain_matches(host: &str, suffixes: &[String]) -> bool {
    let norm = host.trim_end_matches('.').to_ascii_lowercase();
    suffixes.iter().any(|s| {
        let suf = s.trim_start_matches('.').trim_end_matches('.').to_ascii_lowercase();
        norm == suf || (norm.len() > suf.len() && norm.ends_with(&suf) && norm.as_bytes()[norm.len() - suf.len() - 1] == b'.')
    })
}

impl NativeConfig {
    pub fn match_rule(&self, sni: Option<&str>) -> Option<MatchedRule> {
        if let Some(host) = sni {
            if !host.is_empty() {
                if domain_matches(host, &self.direct_bypass_domains) {
                    return None;
                }
                for cat in &self.categories {
                    if cat.enabled && domain_matches(host, &cat.domains) {
                        return Some(MatchedRule {
                            category_name: cat.name.clone(),
                            profile: cat.profile.clone(),
                        });
                    }
                }
                if domain_matches(host, &self.custom_domains) {
                    return Some(MatchedRule {
                        category_name: "自定义域名".to_string(),
                        profile: self.default_profile.clone(),
                    });
                }
            }
        }
        if self.global_mode {
            return Some(MatchedRule {
                category_name: "全局默认".to_string(),
                profile: self.default_profile.clone(),
            });
        }
        None
    }
}
