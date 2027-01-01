//! Same-origin spider (ZAP-style): robots.txt/sitemap seeding, link+form
//! discovery, JS endpoint mining (fetch/axios/ajax/XHR/API paths),
//! concurrent per-level fetching. No JS rendering.

use serde::Serialize;
use std::collections::BTreeSet;
use url::Url;

#[derive(Serialize, Clone)]
pub struct Page {
    pub url: String,
    pub status: u16,
}
#[derive(Serialize, Clone)]
pub struct Form {
    pub page: String,
    pub action: String,
    pub fields: Vec<String>,
}
#[derive(Serialize, Default, Clone)]
pub struct CrawlReport {
    pub pages_visited: Vec<Page>,
    pub forms_found: Vec<Form>,
    pub in_scope_urls: Vec<String>,
    pub js_endpoints: Vec<String>,
}

fn normalize(u: &Url) -> String {
    let mut u = u.clone();
    u.set_fragment(None);
    u.to_string()
}

fn quoted_strings(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' || bytes[i] == b'`' {
            let q = bytes[i];
            if let Some(end) = s[i + 1..].find(q as char) {
                out.push(s[i + 1..i + 1 + end].to_string());
                i += end + 2;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Mine endpoint-looking strings from a JS blob.
pub fn mine_js(blob: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for cand in quoted_strings(blob) {
        let is_api = ["/api/", "/v1/", "/v2/", "/graphql"]
            .iter()
            .any(|p| cand.starts_with(p));
        if is_api || ((cand.starts_with("http://") || cand.starts_with("https://")) && cand.contains("/api")) {
            found.insert(cand);
        }
    }
    // fetch("...") / axios.get("...") / $.ajax({url:"..."}) / xhr.open("GET","...")
    for marker in ["fetch(", "axios.", "$.get", "$.post", "$.ajax", ".open("] {
        let mut pos = 0;
        while let Some(rel) = blob[pos..].find(marker) {
            let start = pos + rel + marker.len();
            let window = &blob[start..(start + 200).min(blob.len())];
            for cand in quoted_strings(window) {
                if (cand.starts_with('/') || cand.starts_with("http")) && cand.len() > 1 {
                    found.insert(cand);
                }
            }
            pos = start;
        }
    }
    found
}

fn extract_links(body: &str) -> Vec<String> {
    let lower = body.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("href=") {
        let start = pos + rel;
        if let Some(v) = crate::dom::attr_value(&body[start..], "href") {
            if !v.starts_with('#') && !v.starts_with("javascript:") && !v.starts_with("mailto:") {
                out.push(v);
            }
        }
        pos = start + 5;
    }
    out
}

fn extract_forms(page: &Url, body: &str) -> Vec<Form> {
    let lower = body.to_ascii_lowercase();
    let mut forms = Vec::new();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("<form") {
        let start = pos + rel;
        let Some(tag_end) = lower[start..].find('>') else { break };
        let tag = &body[start..start + tag_end];
        let action_raw = crate::dom::attr_value(tag, "action").unwrap_or_default();
        let action = if action_raw.is_empty() {
            page.to_string()
        } else {
            page.join(&action_raw).map(|u| u.to_string()).unwrap_or(action_raw)
        };
        let end = lower[start..].find("</form").map(|e| start + e).unwrap_or(body.len());
        let inner = &body[start..end];
        let inner_lower = inner.to_ascii_lowercase();
        let mut fields = Vec::new();
        let mut p = 0;
        while let Some(r) = inner_lower[p..].find("<input") {
            let s = p + r;
            let e = inner_lower[s..].find('>').map(|x| s + x).unwrap_or(inner.len());
            if let Some(name) = crate::dom::attr_value(&inner[s..e], "name") {
                fields.push(name);
            }
            p = s + 6;
        }
        forms.push(Form { page: page.to_string(), action, fields });
        pos = end + 6;
    }
    forms
}

pub struct Fetcher<'a> {
    pub client: &'a reqwest::Client,
    pub cookie: Option<&'a str>,
    pub headers: &'a [String],
}

impl Fetcher<'_> {
    pub async fn get(&self, url: &Url) -> Option<(u16, String, Vec<(String, String)>)> {
        let mut req = self.client.get(url.clone());
        if let Some(c) = self.cookie {
            req = req.header("Cookie", c);
        }
        for h in self.headers {
            if let Some((k, v)) = h.split_once(':') {
                req = req.header(k.trim(), v.trim());
            }
        }
        let resp = req.send().await.ok()?;
        let code = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
            .collect();
        let body = resp.text().await.unwrap_or_default();
        Some((code, body, headers))
    }
}

async fn seeds(f: &Fetcher<'_>, start: &Url) -> Vec<Url> {
    let mut out = Vec::new();
    let root = format!("{}://{}", start.scheme(), start.authority());
    if let Ok(robots) = Url::parse(&format!("{root}/robots.txt")) {
        if let Some((200, body, _)) = f.get(&robots).await {
            for line in body.lines() {
                let line = line.trim();
                let lower = line.to_ascii_lowercase();
                if lower.starts_with("disallow:") || lower.starts_with("allow:") {
                    if let Some(path) = line.split_once(':').map(|(_, p)| p.trim()) {
                        if !path.is_empty() && path != "/" {
                            if let Ok(u) = start.join(path) {
                                out.push(u);
                            }
                        }
                    }
                } else if lower.starts_with("sitemap:") {
                    // splitn: URL itself contains ':'
                    if let Some(sm) = line.splitn(2, ':').nth(1).map(|s| s.trim()) {
                        if let Ok(sm_url) = Url::parse(sm) {
                            if let Some((_, sm_body, _)) = f.get(&sm_url).await {
                                let mut pos = 0;
                                while let Some(r) = sm_body[pos..].find("<loc>") {
                                    let s = pos + r + 5;
                                    if let Some(e) = sm_body[s..].find("</loc>") {
                                        if let Ok(u) = Url::parse(sm_body[s..s + e].trim()) {
                                            out.push(u);
                                        }
                                        pos = s + e + 6;
                                    } else {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

pub async fn crawl(f: &Fetcher<'_>, start: &Url, max_pages: usize) -> CrawlReport {
    let host = start.host_str().unwrap_or("").to_string();
    let mut report = CrawlReport::default();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut js_endpoints: BTreeSet<String> = BTreeSet::new();
    let mut level: Vec<Url> = vec![start.clone()];
    for u in seeds(f, start).await {
        if u.host_str() == Some(&host) {
            level.push(u);
        }
    }
    while !level.is_empty() && seen.len() < max_pages {
        level.retain(|u| !seen.contains(&normalize(u)));
        level.dedup_by(|a, b| normalize(a) == normalize(b));
        level.truncate(max_pages - seen.len());
        if level.is_empty() {
            break;
        }
        // concurrent per-level fetching
        let mut set = tokio::task::JoinSet::new();
        for u in level.drain(..) {
            seen.insert(normalize(&u));
            let client = f.client.clone();
            let cookie = f.cookie.map(|s| s.to_string());
            let headers: Vec<String> = f.headers.to_vec();
            set.spawn(async move {
                let fetcher = Fetcher { client: &client, cookie: cookie.as_deref(), headers: &headers };
                let res = fetcher.get(&u).await;
                (u, res)
            });
        }
        let mut next: Vec<Url> = Vec::new();
        while let Some(joined) = set.join_next().await {
            let Ok((url, Some((code, body, headers)))) = joined else { continue };
            let is_html = headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("content-type") && v.contains("text/html")
            }) || body.to_ascii_lowercase().contains("<html");
            if !is_html {
                continue;
            }
            report.pages_visited.push(Page { url: url.to_string(), status: code });
            for link in extract_links(&body) {
                if let Ok(abs) = url.join(&link) {
                    if abs.host_str() == Some(&host) && !seen.contains(&normalize(&abs)) {
                        next.push(abs);
                    }
                }
            }
            report.forms_found.extend(extract_forms(&url, &body));
            // JS endpoint mining: inline + same-origin external scripts
            for (_origin, code, src) in crate::dom::extract_scripts(&body) {
                if let Some(code) = code {
                    js_endpoints.extend(mine_js(&code));
                } else if let Some(src) = src {
                    if let Ok(abs) = url.join(&src) {
                        if abs.host_str() == Some(&host) {
                            if let Some((_, js, _)) = f.get(&abs).await {
                                js_endpoints.extend(mine_js(&js));
                            }
                        }
                    }
                }
            }
        }
        level = next;
    }
    report.in_scope_urls = seen.into_iter().collect();
    report.js_endpoints = js_endpoints.into_iter().collect();
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mines_endpoints() {
        let js = r#"fetch("/api/users"); axios.get('/v1/items'); const x="/graphql";"#;
        let found = mine_js(js);
        assert!(found.contains("/api/users") && found.contains("/v1/items") && found.contains("/graphql"));
    }
}
