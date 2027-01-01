//! Same-origin spider (ZAP-style): robots.txt/sitemap seeding, link+form
//! discovery, JS endpoint mining (fetch/axios/ajax/XHR/API paths),
//! concurrent per-level fetching. With `--render`, each page is also
//! loaded in headless Chrome and links/forms are collected from the
//! post-JS DOM (SPA routes, JS-injected forms).

use crate::ui;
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
    /// GET | POST (from the form's method attribute, default GET)
    #[serde(default = "default_method")]
    pub method: String,
}
#[allow(dead_code)]
fn default_method() -> String { "GET".into() }
#[derive(Serialize, Default, Clone)]
pub struct CrawlReport {
    pub pages_visited: Vec<Page>,
    pub forms_found: Vec<Form>,
    pub in_scope_urls: Vec<String>,
    /// Every in-scope URL discovered (links/seeds), visited or not
    #[serde(default)]
    pub discovered_urls: Vec<String>,
    pub js_endpoints: Vec<String>,
    /// Pages successfully JS-rendered (--render)
    pub rendered_pages: usize,
    /// Why rendering was skipped/partial, if applicable
    #[serde(skip_serializing_if = "Option::is_none")]
    pub render_note: Option<String>,
}

/// Headless-Chrome rendering options for `crawl --render`.
pub struct RenderOpts {
    pub chrome_path: Option<String>,
    pub timeout: std::time::Duration,
    /// Scroll + click safe buttons/links while rendering
    pub interact: bool,
    /// Type into search/text fields + fill safe form fields
    pub type_text: bool,
    /// Login form fill (once) before rendering authenticated routes
    pub login: Option<crate::verify::LoginConfig>,
}

/// Full crawl options (domain sweep). `crawl_render` wraps defaults.
#[derive(Default)]
pub struct CrawlOpts {
    pub max_pages: usize,
    /// Max BFS depth from the start URL (None = unlimited)
    pub max_depth: Option<usize>,
    pub include_subdomains: bool,
    pub render: Option<RenderOpts>,
    /// Extra seed URLs (wayback / common paths / JS endpoints)
    pub extra_seeds: Vec<Url>,
    pub progress: bool,
    /// Also fetch cross-origin <script src> files for JS endpoint
    /// mining (--allow-cross-origin-scripts; off by default so a
    /// scan never silently pulls third-party CDN code)
    pub allow_cross_origin_scripts: bool,
}

/// Is `url` in scope for a crawl rooted at `root_host`?
pub fn in_scope(url: &Url, root_host: &str, include_subdomains: bool) -> bool {
    match url.host_str() {
        Some(h) => h == root_host
            || (include_subdomains && h.ends_with(&format!(".{root_host}"))),
        None => false,
    }
}

/// Root host for subdomain scoping: strip a leading www.
pub fn root_host(host: &str) -> &str {
    host.strip_prefix("www.").unwrap_or(host)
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
        let method = crate::dom::attr_value(tag, "method")
            .map(|m| m.to_ascii_uppercase()).filter(|m| m == "POST")
            .unwrap_or_else(|| "GET".into());
        let end = lower[start..].find("</form").map(|e| start + e).unwrap_or(body.len());
        let inner = &body[start..end];
        let inner_lower = inner.to_ascii_lowercase();
        let mut fields = Vec::new();
        for tagname in ["<input", "<textarea", "<select"] {
            let mut p = 0;
            while let Some(r) = inner_lower[p..].find(tagname) {
                let s = p + r;
                let e = inner_lower[s..].find('>').map(|x| s + x).unwrap_or(inner.len());
                if let Some(name) = crate::dom::attr_value(&inner[s..e], "name") {
                    if !fields.contains(&name) { fields.push(name); }
                }
                p = s + tagname.len();
            }
        }
        forms.push(Form { page: page.to_string(), action, fields, method });
        pos = end + 6;
    }
    forms
}

pub struct Fetcher<'a> {
    pub client: &'a reqwest::Client,
    pub cookie: Option<&'a str>,
    pub headers: &'a [String],
    pub rate_limiter: Option<std::sync::Arc<crate::ratelimit::RateLimiter>>,
}

impl Fetcher<'_> {
    pub async fn get(&self, url: &Url) -> Option<(u16, String, Vec<(String, String)>)> {
        if let Some(rl) = &self.rate_limiter { rl.wait().await; }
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

    /// HEAD request, status only (wayback dead-URL pre-check).
    /// Some servers reject HEAD (405/501); caller falls back to GET.
    pub async fn head_status(&self, url: &Url) -> Option<u16> {
        if let Some(rl) = &self.rate_limiter { rl.wait().await; }
        let mut req = self.client.head(url.clone());
        if let Some(c) = self.cookie {
            req = req.header("Cookie", c);
        }
        for h in self.headers {
            if let Some((k, v)) = h.split_once(':') {
                req = req.header(k.trim(), v.trim());
            }
        }
        req.send().await.ok().map(|r| r.status().as_u16())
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

#[allow(dead_code)]
pub async fn crawl(f: &Fetcher<'_>, start: &Url, max_pages: usize) -> CrawlReport {
    crawl_render(f, start, max_pages, None).await
}

pub async fn crawl_render(
    f: &Fetcher<'_>, start: &Url, max_pages: usize, render: Option<RenderOpts>,
) -> CrawlReport {
    crawl_opts(f, start, CrawlOpts { max_pages, render, ..Default::default() }).await
}

pub async fn crawl_opts(f: &Fetcher<'_>, start: &Url, opts: CrawlOpts) -> CrawlReport {
    let host = start.host_str().unwrap_or("").to_string();
    let root = root_host(&host).to_string();
    let scope = |u: &Url| in_scope(u, &root, opts.include_subdomains)
        || u.host_str() == Some(host.as_str());
    let max_pages = opts.max_pages.max(1);
    let mut report = CrawlReport::default();
    let verifier = match &opts.render {
        Some(ro) => match crate::verify::Verifier::launch(
            ro.chrome_path.as_deref(), ro.timeout).await {
            Ok(mut v) => {
                v.set_rate_limiter(f.rate_limiter.clone());
                v.set_login(ro.login.clone());
                eprintln!("{} rendering pages in headless Chrome ({})...", ui::e_tag("*"), v.chrome_path.display());
                Some(v)
            }
            Err(e) => {
                report.render_note = Some(format!("--render skipped: {e}"));
                eprintln!("{} --render skipped: {e}", ui::e_tag("warn"));
                None
            }
        },
        None => None,
    };
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut discovered: BTreeSet<String> = BTreeSet::new();
    let mut js_endpoints: BTreeSet<String> = BTreeSet::new();
    let mut level: Vec<Url> = vec![start.clone()];
    for u in seeds(f, start).await.into_iter().chain(opts.extra_seeds.iter().cloned()) {
        if scope(&u) {
            discovered.insert(normalize(&u));
            level.push(u);
        }
    }
    discovered.insert(normalize(start));
    let mut depth = 0usize;
    while !level.is_empty() && seen.len() < max_pages {
        if let Some(max_depth) = opts.max_depth {
            if depth > max_depth { break; }
        }
        level.retain(|u| !seen.contains(&normalize(u)));
        let mut uniq = BTreeSet::new();
        level.retain(|u| uniq.insert(normalize(u)));
        level.truncate(max_pages - seen.len());
        if level.is_empty() {
            break;
        }
        if opts.progress {
            eprintln!("{} depth {depth}: fetching {} page(s) ({} visited, {} discovered)", ui::e_tag("crawl"),
                level.len(), seen.len(), discovered.len());
        }
        let mut set = tokio::task::JoinSet::new();
        for u in level.drain(..) {
            seen.insert(normalize(&u));
            let client = f.client.clone();
            let cookie = f.cookie.map(|s| s.to_string());
            let headers: Vec<String> = f.headers.to_vec();
            let rate_limiter = f.rate_limiter.clone();
            set.spawn(async move {
                let fetcher = Fetcher { client: &client, cookie: cookie.as_deref(), headers: &headers, rate_limiter };
                let res = fetcher.get(&u).await;
                (u, res)
            });
        }
        let mut next: Vec<Url> = Vec::new();
        let mut fetched: Vec<(Url, u16, String)> = Vec::new();
        while let Some(joined) = set.join_next().await {
            let Ok((url, Some((code, body, headers)))) = joined else { continue };
            let is_html = headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("content-type") && v.contains("text/html")
            }) || body.to_ascii_lowercase().contains("<html");
            if is_html {
                fetched.push((url, code, body));
            } else {
                report.pages_visited.push(Page { url: url.to_string(), status: code });
            }
        }
        for (url, code, mut body) in fetched {
            report.pages_visited.push(Page { url: url.to_string(), status: code });
            if let (Some(v), Some(ro)) = (&verifier, &opts.render) {
                match v.render_page_opts(url.as_str(), f.cookie, f.headers, ro.timeout, ro.interact, ro.type_text).await {
                    Ok(rendered) => {
                        report.rendered_pages += 1;
                        body.push_str("\n<!-- xssferret rendered DOM -->\n");
                        body.push_str(&rendered);
                    }
                    Err(e) => {
                        report.render_note = Some(format!("render failed for {url}: {e}"));
                    }
                }
            }
            for link in extract_links(&body) {
                if let Ok(abs) = url.join(&link) {
                    if scope(&abs) && matches!(abs.scheme(), "http" | "https") {
                        discovered.insert(normalize(&abs));
                        if !seen.contains(&normalize(&abs)) {
                            next.push(abs);
                        }
                    }
                }
            }
            let forms = extract_forms(&url, &body);
            for form in &forms {
                if let Ok(abs) = Url::parse(&form.action) {
                    if scope(&abs) { discovered.insert(normalize(&abs)); }
                }
            }
            report.forms_found.extend(forms);
            for (_origin, code, src) in crate::dom::extract_scripts(&body) {
                if let Some(code) = code {
                    js_endpoints.extend(mine_js(&code));
                    // dynamic import() chunks are real routes/code too
                    js_endpoints.extend(crate::dom::dynamic_imports(&code));
                } else if let Some(src) = src {
                    if let Ok(abs) = url.join(&src) {
                        if scope(&abs)
                            || (opts.allow_cross_origin_scripts
                                && matches!(abs.scheme(), "http" | "https"))
                        {
                            if let Some((_, js, _)) = f.get(&abs).await {
                                js_endpoints.extend(mine_js(&js));
                                js_endpoints.extend(
                                    crate::dom::dynamic_imports(&js));
                            }
                        }
                    }
                }
            }
        }
        level = next;
        depth += 1;
    }
    if let Some(v) = verifier { v.close().await; }
    // dedupe forms (rendered DOM repeats static forms)
    let mut form_keys = BTreeSet::new();
    report.forms_found.retain(|fm| form_keys.insert(
        format!("{}|{}|{}|{}", fm.page, fm.action, fm.method, fm.fields.join(","))));
    report.in_scope_urls = seen.into_iter().collect();
    report.discovered_urls = discovered.into_iter().collect();
    report.js_endpoints = js_endpoints.into_iter().collect();
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scope_checks() {
        let u = |s: &str| Url::parse(s).unwrap();
        assert!(in_scope(&u("https://example.com/a"), "example.com", false));
        assert!(!in_scope(&u("https://api.example.com/a"), "example.com", false));
        assert!(in_scope(&u("https://api.example.com/a"), "example.com", true));
        assert!(!in_scope(&u("https://badexample.com/a"), "example.com", true));
        assert_eq!(root_host("www.example.com"), "example.com");
    }
    #[test]
    fn mines_endpoints() {
        let js = r#"fetch("/api/users"); axios.get('/v1/items'); const x="/graphql";"#;
        let found = mine_js(js);
        assert!(found.contains("/api/users") && found.contains("/v1/items") && found.contains("/graphql"));
    }
}
