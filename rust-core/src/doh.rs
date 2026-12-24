use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Notify};

struct CacheEntry {
    response: Vec<u8>,
    expires_at: Instant,
}

pub struct DohClient {
    http: reqwest::Client,
    cache: Mutex<HashMap<String, CacheEntry>>,
    in_flight: Mutex<HashMap<String, Arc<Notify>>>,
}

impl DohClient {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(6))
            .timeout(Duration::from_secs(8))
            .pool_idle_timeout(Duration::from_secs(90))
            .build()
            .expect("failed to build reqwest client");
        Self {
            http,
            cache: Mutex::new(HashMap::new()),
            in_flight: Mutex::new(HashMap::new()),
        }
    }

    pub async fn resolve(&self, doh_url: &str, query: &[u8]) -> Result<(Vec<u8>, String, u64), String> {
        if query.len() < 12 {
            return Err("DNS 报文过短".to_string());
        }
        let domain = extract_query_domain(query).unwrap_or_else(|| "unknown".to_string());
        let cache_key = extract_cache_key(query);

        // 1. Check cache
        if let Some(ref key) = cache_key {
            if let Some(patched) = self.get_cached(key, query).await {
                return Ok((patched, domain, 0));
            }
        }

        // 2. In-flight deduplication for concurrent identical queries
        let mut owned_notify: Option<Arc<Notify>> = None;
        if let Some(ref key) = cache_key {
            let waiter = {
                let mut map = self.in_flight.lock().await;
                if let Some(existing) = map.get(key) {
                    Some(existing.clone())
                } else {
                    let notify = Arc::new(Notify::new());
                    map.insert(key.clone(), notify.clone());
                    owned_notify = Some(notify);
                    None
                }
            };
            if let Some(notify) = waiter {
                let _ = tokio::time::timeout(Duration::from_secs(5), notify.notified()).await;
                if let Some(patched) = self.get_cached(key, query).await {
                    return Ok((patched, domain, 0));
                }
            }
        }

        let start = Instant::now();
        let mut result = self
            .http
            .post(doh_url)
            .header("Content-Type", "application/dns-message")
            .header("Accept", "application/dns-message")
            .body(query.to_vec())
            .send()
            .await;

        // If a pooled HTTP/2 connection went stale after 4G/5G/Wi-Fi switch, retry once on a fresh client
        if result.is_err() {
            if let Ok(fresh) = reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(6))
                .build()
            {
                result = fresh
                    .post(doh_url)
                    .header("Content-Type", "application/dns-message")
                    .header("Accept", "application/dns-message")
                    .body(query.to_vec())
                    .send()
                    .await;
            }
        }

        let out = match result {
            Ok(resp) => {
                if !resp.status().is_success() {
                    Err(format!("HTTP {}", resp.status().as_u16()))
                } else {
                    match resp.bytes().await {
                        Ok(bytes) if bytes.len() >= 12 => {
                            let vec = bytes.to_vec();
                            if let Some(ref key) = cache_key {
                                let mut c = self.cache.lock().await;
                                if c.len() > 2000 {
                                    c.clear();
                                }
                                c.insert(
                                    key.clone(),
                                    CacheEntry {
                                        response: vec.clone(),
                                        expires_at: Instant::now() + Duration::from_secs(600),
                                    },
                                );
                            }
                            Ok((vec, domain, start.elapsed().as_millis() as u64))
                        }
                        Ok(_) => Err("空响应".to_string()),
                        Err(e) => Err(e.to_string()),
                    }
                }
            }
            Err(e) => Err(e.to_string()),
        };

        // Wake up any waiters for this key
        if let (Some(ref key), Some(notify)) = (cache_key, owned_notify) {
            let mut map = self.in_flight.lock().await;
            map.remove(key);
            notify.notify_waiters();
        }

        out
    }

    async fn get_cached(&self, key: &str, query: &[u8]) -> Option<Vec<u8>> {
        let now = Instant::now();
        let mut c = self.cache.lock().await;
        if let Some(entry) = c.get(key) {
            if entry.expires_at > now {
                let mut patched = entry.response.clone();
                patched[0] = query[0];
                patched[1] = query[1];
                return Some(patched);
            } else {
                c.remove(key);
            }
        }
        None
    }
}

pub fn extract_query_domain(pkt: &[u8]) -> Option<String> {
    if pkt.len() < 13 {
        return None;
    }
    let qd_count = ((pkt[4] as usize) << 8) | (pkt[5] as usize);
    if qd_count == 0 {
        return None;
    }
    let mut out = String::new();
    let mut pos = 12usize;
    let mut jumps = 0;
    while pos < pkt.len() && jumps < 10 {
        let len = pkt[pos] as usize;
        if len == 0 {
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            pos = ((len & 0x3F) << 8) | (pkt[pos + 1] as usize);
            jumps += 1;
            continue;
        }
        pos += 1;
        if pos + len > pkt.len() {
            return None;
        }
        if !out.is_empty() {
            out.push('.');
        }
        if let Ok(label) = std::str::from_utf8(&pkt[pos..pos + len]) {
            out.push_str(label);
        } else {
            return None;
        }
        pos += len;
    }
    if out.is_empty() { None } else { Some(out) }
}

fn extract_cache_key(pkt: &[u8]) -> Option<String> {
    if pkt.len() < 17 {
        return None;
    }
    let mut out = String::new();
    let mut pos = 12usize;
    while pos < pkt.len() {
        let len = pkt[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || pos + len > pkt.len() {
            return None;
        }
        if !out.is_empty() {
            out.push('.');
        }
        let label = std::str::from_utf8(&pkt[pos..pos + len]).ok()?;
        out.push_str(&label.to_ascii_lowercase());
        pos += len;
    }
    if pos + 4 > pkt.len() {
        return None;
    }
    let qtype = ((pkt[pos] as u16) << 8) | (pkt[pos + 1] as u16);
    let qclass = ((pkt[pos + 2] as u16) << 8) | (pkt[pos + 3] as u16);
    Some(format!("{out}|{qtype}|{qclass}"))
}
