//! Headless-browser verification (Dalfox-style).
//!
//! For a `reflected_unencoded` finding we rebuild the payload URL with the
//! alert argument swapped for a unique marker, load it in headless Chrome
//! (via chromiumoxide / CDP), and check whether our payload actually
//! executed. Execution is detected two ways:
//!   1. an init script (`evaluate_on_new_document`) that hooks
//!      `alert`/`confirm`/`prompt` before any page script runs and records
//!      their arguments on `window.__xssHunterAlerts`, and
//!   2. the CDP `Page.javascriptDialogOpening` event, in case a dialog
//!      slips past the hook (e.g. from a subframe) — dialogs are accepted
//!      immediately so they can never hang the page.
//!
//! If no Chrome/Chromium binary is available, verification is skipped
//! gracefully: findings keep `verified: null` plus a note explaining why.

use chromiumoxide::browser::{Browser, BrowserConfig};
use chromiumoxide::cdp::browser_protocol::network::{
    CookieParam, Headers, SetExtraHttpHeadersParams,
};
use chromiumoxide::cdp::browser_protocol::page::{
    EventJavascriptDialogOpening, HandleJavaScriptDialogParams,
};
use futures::StreamExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Unique alert argument used only for verification, so a page's own
/// `alert(1)` can never be mistaken for our payload firing.
pub const VERIFY_MARKER: &str = "xsshunter7391";

/// Swap the payload's alert argument for the unique marker.
pub fn verification_payload(payload: &str) -> String {
    payload
        .replace("alert(1)", &format!("alert('{VERIFY_MARKER}')"))
        .replace("alert`1`", &format!("alert('{VERIFY_MARKER}')"))
        .replace("alert&#40;1&#41;", &format!("alert('{VERIFY_MARKER}')"))
}

/// All candidate Chrome/Chromium binaries, best first: env vars, common
/// install paths, browser caches (Puppeteer / Playwright / CloakBrowser),
/// then PATH. Launch tries each in turn, so one broken install (e.g. a
/// managed browser that refuses standalone startup) doesn't block the rest.
pub fn chrome_candidates() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut push = |p: PathBuf| {
        if p.exists() && !out.contains(&p) {
            out.push(p);
        }
    };
    for var in ["CHROME_PATH", "CHROME", "JARVIS_CHROMIUM_BINARY"] {
        if let Ok(v) = std::env::var(var) {
            push(PathBuf::from(v));
        }
    }
    for cand in [
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/opt/google/chrome/chrome",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
    ] {
        push(PathBuf::from(cand));
    }
    if let Ok(home) = std::env::var("HOME") {
        for cache in [".cache/puppeteer", ".cache/ms-playwright", ".cloakbrowser"] {
            let base = PathBuf::from(&home).join(cache);
            if let Ok(entries) = std::fs::read_dir(&base) {
                for entry in entries.flatten() {
                    let dir = entry.path();
                    for rel in [
                        "chrome",
                        "chromium",
                        "headless_shell",
                        "chrome-linux/chrome",
                        "chrome-linux64/chrome",
                        "chrome-mac/Chromium.app/Contents/MacOS/Chromium",
                    ] {
                        push(dir.join(rel));
                    }
                }
            }
        }
    }
    push(PathBuf::from("/opt/meta-chromium/chrome"));
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(':') {
            for name in ["chromium", "chromium-browser", "google-chrome", "chrome"] {
                push(PathBuf::from(dir).join(name));
            }
        }
    }
    out
}

/// First candidate Chrome/Chromium binary, if any.
#[allow(dead_code)]
pub fn find_chrome(explicit: Option<&str>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        let p = PathBuf::from(p);
        return if p.exists() { Some(p) } else { None };
    }
    chrome_candidates().into_iter().next()
}

#[derive(Debug, Clone)]
pub struct VerifyOutcome {
    /// Some(true) = payload executed, Some(false) = loaded but did not
    /// execute, None = verification could not run (skipped / error).
    pub verified: Option<bool>,
    pub note: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DomDynamicHit { pub sink: String, pub snippet: String, pub entry_point: String }

/// Login form fill config (--login-url/--username/--password-env).
/// The password is resolved from an environment variable by the CLI
/// layer and is never printed or logged.
#[derive(Debug, Clone)]
pub struct LoginConfig {
    pub url: String,
    pub username: String,
    pub password: String,
}

pub struct Verifier {
    browser: Browser,
    handler: tokio::task::JoinHandle<()>,
    pub chrome_path: PathBuf,
    /// Optional shared limiter: one token per browser page load, so
    /// --rate-limit also counts Chrome traffic (approximately -- a page
    /// load may fetch subresources, which are not individually counted).
    rate_limiter: Option<Arc<crate::ratelimit::RateLimiter>>,
    /// Optional login performed once (first page) so authenticated
    /// SPA routes render; session cookies persist in the browser.
    login: Option<LoginConfig>,
    logged_in: std::sync::atomic::AtomicBool,
}

impl Verifier {
    pub async fn launch(explicit: Option<&str>, timeout: Duration) -> Result<Self, String> {
        let candidates: Vec<PathBuf> = match explicit {
            Some(p) => {
                let p = PathBuf::from(p);
                if p.exists() {
                    vec![p]
                } else {
                    return Err(
                        "no Chrome/Chromium binary found (install Chrome or pass --chrome-path / set CHROME_PATH)"
                            .to_string(),
                    );
                }
            }
            None => chrome_candidates(),
        };
        if candidates.is_empty() {
            return Err(
                "no Chrome/Chromium binary found (install Chrome or pass --chrome-path / set CHROME_PATH)"
                    .to_string(),
            );
        }
        let mut last_err = String::new();
        for chrome_path in candidates {
            match Self::launch_one(&chrome_path, timeout).await {
                Ok(v) => return Ok(v),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    async fn launch_one(chrome_path: &PathBuf, timeout: Duration) -> Result<Self, String> {
        let config = BrowserConfig::builder()
            .chrome_executable(chrome_path)
            .new_headless_mode()
            .no_sandbox()
            .arg("--disable-gpu")
            .arg("--disable-dev-shm-usage")
            .arg("--mute-audio")
            .request_timeout(timeout)
            .launch_timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| format!("browser config error: {e}"))?;
        let (browser, mut handler) = Browser::launch(config)
            .await
            .map_err(|e| format!("failed to launch {}: {e}", chrome_path.display()))?;
        let handle = tokio::spawn(async move {
            while let Some(event) = handler.next().await {
                if event.is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            browser,
            handler: handle,
            chrome_path: chrome_path.clone(),
            rate_limiter: None,
            login: None,
            logged_in: std::sync::atomic::AtomicBool::new(false),
        })
    }

    pub fn set_rate_limiter(&mut self, rl: Option<Arc<crate::ratelimit::RateLimiter>>) {
        self.rate_limiter = rl;
    }

    pub fn set_login(&mut self, login: Option<LoginConfig>) {
        self.login = login;
    }

    /// Fill + submit the login form once, on `page`, before the real
    /// navigation. Best-effort: failures are noted on stderr and the
    /// caller proceeds (cookie/header auth may still apply). The
    /// password value is only ever sent to the page, never logged.
    async fn maybe_login(&self, page: &chromiumoxide::Page, timeout: Duration) {
        let Some(login) = &self.login else { return };
        if self.logged_in.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return; // already attempted; cookies persist in this browser
        }
        let nav = tokio::time::timeout(timeout, page.goto(login.url.as_str())).await;
        if !matches!(nav, Ok(Ok(_))) {
            eprintln!("{} login page did not load ({}); continuing without login",
                crate::ui::e_tag("warn"), login.url);
            return;
        }
        tokio::time::sleep(Duration::from_millis(800)).await;
        // JSON-escaped literals: credentials never break out of the JS
        // string, and are never interpolated into log output.
        let js = format!(
            "({})({}, {})",
            LOGIN_JS,
            serde_json::to_string(&login.username).unwrap_or_else(|_| "\"\"".into()),
            serde_json::to_string(&login.password).unwrap_or_else(|_| "\"\"".into()),
        );
        let filled = page.evaluate(js.as_str()).await
            .ok().and_then(|r| r.into_value::<bool>().ok()).unwrap_or(false);
        if filled {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let here = page.evaluate("location.href").await
                .ok().and_then(|r| r.into_value::<String>().ok())
                .unwrap_or_default();
            eprintln!("{} login submitted for user '{}' (now at {})",
                crate::ui::e_tag("OK"), login.username, here);
        } else {
            eprintln!("{} no login form fields found at {}; continuing without login",
                crate::ui::e_tag("warn"), login.url);
        }
    }

    async fn throttle(&self) {
        if let Some(rl) = &self.rate_limiter { rl.wait().await; }
    }

    /// Load `url` (payload already injected) and report whether the
    /// verification marker fired.
    pub async fn verify_url(
        &self,
        url: &str,
        cookie: Option<&str>,
        headers: &[String],
        timeout: Duration,
    ) -> VerifyOutcome {
        self.throttle().await;
        match tokio::time::timeout(timeout + Duration::from_secs(10), self.verify_inner(url, cookie, headers, timeout)).await {
            Ok(outcome) => outcome,
            Err(_) => VerifyOutcome {
                verified: None,
                note: "verification timed out".into(),
            },
        }
    }

    async fn verify_inner(
        &self,
        url: &str,
        cookie: Option<&str>,
        headers: &[String],
        timeout: Duration,
    ) -> VerifyOutcome {
        let page = match self.browser.new_page("about:blank").await {
            Ok(p) => p,
            Err(e) => {
                return VerifyOutcome {
                    verified: None,
                    note: format!("could not open page: {e}"),
                }
            }
        };

        // 2) Dialog-event safety net: record + accept any real dialog.
        let dialog_msgs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let dialog_task = match page.event_listener::<EventJavascriptDialogOpening>().await {
            Ok(mut stream) => {
                let msgs = dialog_msgs.clone();
                let page_clone = page.clone();
                Some(tokio::spawn(async move {
                    while let Some(ev) = stream.next().await {
                        if let Ok(mut v) = msgs.lock() {
                            v.push(ev.message.clone());
                        }
                        let _ = page_clone
                            .execute(HandleJavaScriptDialogParams::new(true))
                            .await;
                    }
                }))
            }
            Err(_) => None,
        };

        // Authenticated context, same as the scanner used.
        if let Some(cookie) = cookie {
            for pair in cookie.split(';') {
                if let Some((name, value)) = pair.trim().split_once('=') {
                    let mut param = CookieParam::new(name.trim(), value.trim());
                    param.url = Some(url.to_string());
                    let _ = page.set_cookie(param).await;
                }
            }
        }
        if !headers.is_empty() {
            let mut map = serde_json::Map::new();
            for h in headers {
                if let Some((k, v)) = h.split_once(':') {
                    map.insert(
                        k.trim().to_string(),
                        serde_json::Value::String(v.trim().to_string()),
                    );
                }
            }
            if !map.is_empty() {
                let _ = page
                    .execute(SetExtraHttpHeadersParams::new(Headers::new(
                        serde_json::Value::Object(map),
                    )))
                    .await;
            }
        }

        // 1) Hook alert/confirm/prompt before any page script runs.
        let hook = r#"
            window.__xssHunterAlerts = [];
            (function () {
                const rec = (kind) => function (msg) {
                    window.__xssHunterAlerts.push(kind + ':' + String(msg));
                    return true;
                };
                window.alert = rec('alert');
                window.confirm = rec('confirm');
                window.prompt = function (msg) {
                    window.__xssHunterAlerts.push('prompt:' + String(msg));
                    return '';
                };
            })();
        "#;
        if let Err(e) = page.evaluate_on_new_document(hook).await {
            if let Some(t) = dialog_task {
                t.abort();
            }
            let _ = page.close().await;
            return VerifyOutcome {
                verified: None,
                note: format!("could not install alert hook: {e}"),
            };
        }

        self.maybe_login(&page, timeout).await;
        let nav = tokio::time::timeout(timeout, page.goto(url)).await;
        let nav_note = match nav {
            Ok(Ok(_)) => None,
            Ok(Err(e)) => Some(format!("navigation error: {e}")),
            Err(_) => Some("navigation timed out".to_string()),
        };

        // Give async payloads a moment, then nudge interaction-based ones
        // (onmouseover / onfocus / javascript: links) like a user would.
        tokio::time::sleep(Duration::from_millis(600)).await;
        let _ = page
            .evaluate(
                r#"(() => {
                    document.querySelectorAll('*').forEach(el => {
                        try { el.dispatchEvent(new MouseEvent('mouseover', {bubbles: true})); } catch (e) {}
                        try { el.dispatchEvent(new MouseEvent('mouseenter', {bubbles: true})); } catch (e) {}
                        try { if (el.focus) el.focus(); } catch (e) {}
                    });
                    document.querySelectorAll('a[href^="javascript:"]').forEach(a => {
                        try { a.click(); } catch (e) {}
                    });
                    return true;
                })()"#,
            )
            .await;
        tokio::time::sleep(Duration::from_millis(600)).await;

        let hooked: Vec<String> = page
            .evaluate("window.__xssHunterAlerts || []")
            .await
            .ok()
            .and_then(|r| r.into_value::<Vec<String>>().ok())
            .unwrap_or_default();
        let dialogs = dialog_msgs.lock().map(|v| v.clone()).unwrap_or_default();

        if let Some(t) = dialog_task {
            t.abort();
        }
        let _ = page.close().await;

        let fired = hooked
            .iter()
            .chain(dialogs.iter())
            .any(|m| m.contains(VERIFY_MARKER));
        if fired {
            VerifyOutcome {
                verified: Some(true),
                note: format!(
                    "payload executed in headless Chrome (alert marker '{VERIFY_MARKER}' fired)"
                ),
            }
        } else if let Some(err) = nav_note {
            // Page never really loaded, so "did not fire" proves nothing.
            if hooked.is_empty() && dialogs.is_empty() {
                return VerifyOutcome {
                    verified: None,
                    note: format!("verification inconclusive: {err}"),
                };
            }
            VerifyOutcome {
                verified: Some(false),
                note: format!("payload did not execute ({err})"),
            }
        } else {
            VerifyOutcome {
                verified: Some(false),
                note: "page loaded in headless Chrome but payload did not execute".into(),
            }
        }
    }


    /// DOM-Invader-style dynamic scan: instrument sink functions, plant a
    /// canary in location.hash and location.search, report confirmed flows.
    pub async fn dynamic_dom_scan(&self, url: &str, timeout: Duration) -> Result<Vec<DomDynamicHit>, String> {
        let canary = format!("xu{}", crate::payloads::random_marker(10));
        let init = format!(r#"
            window.__domxss_hits__ = [];
            (() => {{
              const CANARY = "{canary}";
              const record = (sink, value) => {{
                try {{ if (typeof value === "string" && value.includes(CANARY))
                  window.__domxss_hits__.push({{sink, snippet: value.slice(0,200)}}); }} catch(e) {{}}
              }};
              const ow = document.write.bind(document);
              document.write = function(s){{ record("document.write", String(s)); return ow(s); }};
              const owl = document.writeln.bind(document);
              document.writeln = function(s){{ record("document.writeln", String(s)); return owl(s); }};
              const oe = window.eval;
              window.eval = function(s){{ record("eval", String(s)); return oe(s); }};
              for (const prop of ["innerHTML","outerHTML"]) {{
                const desc = Object.getOwnPropertyDescriptor(Element.prototype, prop);
                if (desc && desc.set) Object.defineProperty(Element.prototype, prop, {{
                  set(v){{ record(prop, String(v)); return desc.set.call(this, v); }},
                  get(){{ return desc.get.call(this); }}, configurable: true }});
              }}
              const oia = Element.prototype.insertAdjacentHTML;
              Element.prototype.insertAdjacentHTML = function(pos, html){{
                record("insertAdjacentHTML", String(html)); return oia.call(this, pos, html); }};
            }})();
        "#);
        let base = url.split('#').next().unwrap_or(url).split('?').next().unwrap_or(url);
        let mut hits = Vec::new();
        for suffix in [format!("#{canary}"), format!("?{canary}={canary}")] {
            self.throttle().await;
            let page = self.browser.new_page("about:blank").await
                .map_err(|e| format!("could not open page: {e}"))?;
            self.maybe_login(&page, timeout).await;
            let _ = page.evaluate_on_new_document(init.as_str()).await;
            let target = format!("{base}{suffix}");
            let _ = tokio::time::timeout(timeout, page.goto(target.as_str())).await;
            tokio::time::sleep(Duration::from_millis(800)).await;
            let found: Vec<serde_json::Value> = page.evaluate("window.__domxss_hits__ || []").await
                .ok().and_then(|r| r.into_value::<Vec<serde_json::Value>>().ok()).unwrap_or_default();
            for f in found {
                hits.push(DomDynamicHit {
                    sink: f.get("sink").and_then(|v| v.as_str()).unwrap_or("?").into(),
                    snippet: f.get("snippet").and_then(|v| v.as_str()).unwrap_or("").into(),
                    entry_point: suffix.clone(),
                });
            }
            let _ = page.close().await;
        }
        Ok(hits)
    }

    /// JS-render a page in headless Chrome and return the post-JS DOM
    /// HTML, so the crawler can collect links/forms that only exist
    /// after scripts run (SPA routes, injected forms).
    #[allow(dead_code)]
    pub async fn render_page(
        &self,
        url: &str,
        cookie: Option<&str>,
        headers: &[String],
        timeout: Duration,
    ) -> Result<String, String> {
        self.render_page_interact(url, cookie, headers, timeout, false).await
    }

    /// Like `render_page`, but with `interact` it also scrolls the page
    /// and clicks safe buttons/links (navigation suppressed, destructive
    /// labels skipped) so interaction-gated SPA routes/forms appear in
    /// the returned DOM.
    pub async fn render_page_interact(
        &self,
        url: &str,
        cookie: Option<&str>,
        headers: &[String],
        timeout: Duration,
        interact: bool,
    ) -> Result<String, String> {
        self.render_page_opts(url, cookie, headers, timeout, interact, false).await
    }

    /// Full render: optional login (once), optional scroll/click
    /// interaction, optional typing into search/text fields + safe
    /// form fill (`type_text`, --render-type) so search-suggestion
    /// and form-gated routes/forms surface in the returned DOM.
    pub async fn render_page_opts(
        &self,
        url: &str,
        cookie: Option<&str>,
        headers: &[String],
        timeout: Duration,
        interact: bool,
        type_text: bool,
    ) -> Result<String, String> {
        self.throttle().await;
        let page = self.browser.new_page("about:blank").await
            .map_err(|e| format!("could not open page: {e}"))?;
        if let Some(cookie) = cookie {
            for pair in cookie.split(';') {
                if let Some((name, value)) = pair.trim().split_once('=') {
                    let mut param = CookieParam::new(name.trim(), value.trim());
                    param.url = Some(url.to_string());
                    let _ = page.set_cookie(param).await;
                }
            }
        }
        if !headers.is_empty() {
            let mut map = serde_json::Map::new();
            for h in headers {
                if let Some((k, v)) = h.split_once(':') {
                    map.insert(k.trim().to_string(),
                        serde_json::Value::String(v.trim().to_string()));
                }
            }
            if !map.is_empty() {
                let _ = page.execute(SetExtraHttpHeadersParams::new(
                    Headers::new(serde_json::Value::Object(map)))).await;
            }
        }
        // accept dialogs so alert() in page JS cannot hang rendering
        if let Ok(mut stream) = page.event_listener::<EventJavascriptDialogOpening>().await {
            let pc = page.clone();
            tokio::spawn(async move {
                while stream.next().await.is_some() {
                    let _ = pc.execute(HandleJavaScriptDialogParams::new(true)).await;
                }
            });
        }
        self.maybe_login(&page, timeout).await;
        let nav = tokio::time::timeout(timeout, page.goto(url)).await;
        match nav {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => { let _ = page.close().await; return Err(format!("navigation error: {e}")); }
            Err(_) => { let _ = page.close().await; return Err("navigation timed out".into()); }
        }
        // let async rendering / fetch-driven DOM updates settle
        tokio::time::sleep(Duration::from_millis(1200)).await;
        if interact {
            let _ = page.evaluate(INTERACT_JS).await;
            tokio::time::sleep(Duration::from_millis(900)).await;
        }
        if type_text {
            // fill fields (search first), let suggestions/autocomplete
            // render, then submit search forms only
            let _ = page.evaluate(TYPE_JS).await;
            tokio::time::sleep(Duration::from_millis(900)).await;
            let _ = page.evaluate(SEARCH_SUBMIT_JS).await;
            tokio::time::sleep(Duration::from_millis(900)).await;
        }
        let html = page.evaluate("document.documentElement ? document.documentElement.outerHTML : ''")
            .await.ok()
            .and_then(|r| r.into_value::<String>().ok());
        let mut html = match html {
            Some(h) if !h.is_empty() => h,
            _ => page.content().await.map_err(|e| format!("could not read rendered DOM: {e}"))?,
        };
        // SPA interaction/typing may have changed the route; surface it
        if interact || type_text {
            if let Ok(r) = page.evaluate("location.href").await {
                if let Ok(current) = r.into_value::<String>() {
                    if current != url && !current.is_empty() {
                        html.push_str(&format!(
                            "\n<a href=\"{}\">xssferret-interacted-route</a>",
                            current.replace('"', "%22")));
                    }
                }
            }
        }
        let _ = page.close().await;
        Ok(html)
    }

    pub async fn close(mut self) {
        let _ = self.browser.close().await;
        self.handler.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_swap() {
        assert_eq!(
            verification_payload("<svg onload=alert(1)>"),
            "<svg onload=alert('xsshunter7391')>"
        );
        assert_eq!(
            verification_payload("<img src=x onerror=alert`1`>"),
            "<img src=x onerror=alert('xsshunter7391')>"
        );
        // Payloads without alert are left untouched.
        assert_eq!(verification_payload("javascript:fetch(1)"), "javascript:fetch(1)");
    }

    #[test]
    fn explicit_missing_chrome_is_none() {
        assert!(find_chrome(Some("/definitely/not/a/browser")).is_none());
    }
}


/// Scroll + safe-click script for --render-interact. Link navigation is
/// suppressed (capture-phase preventDefault; SPA click handlers still
/// run), destructive-looking controls are skipped, forms never submitted.
const INTERACT_JS: &str = r#"(() => {
  const bad = /log\s?out|sign\s?out|delete|remove|destroy|pay|checkout|purchase|submit|unsubscribe|deactivate/i;
  document.addEventListener('click', e => {
    const a = e.target.closest && e.target.closest('a[href]');
    if (a) e.preventDefault();
  }, true);
  // scroll through the page (lazy-load / infinite-scroll triggers)
  const h = Math.max(document.body ? document.body.scrollHeight : 0, 1000);
  for (let y = 0; y <= h; y += 600) {
    window.scrollTo(0, y);
    window.dispatchEvent(new Event('scroll'));
  }
  window.scrollTo(0, document.body ? document.body.scrollHeight : 0);
  // hover/focus reveals menus and tooltips
  document.querySelectorAll('*').forEach(el => {
    try { el.dispatchEvent(new MouseEvent('mouseover', {bubbles: true})); } catch (e) {}
  });
  // click buttons, tabs, accordions, links (nav suppressed above)
  const els = document.querySelectorAll(
    'button, [role="button"], [role="tab"], summary, details, a[href], input[type="button"], .tab, [data-toggle], [aria-expanded]');
  let clicked = 0;
  els.forEach(el => {
    if (clicked >= 60) return;
    const label = (el.innerText || el.value || el.getAttribute('aria-label') || '');
    if (bad.test(label)) return;
    if (el.type === 'submit') return;
    const form = el.closest && el.closest('form');
    if (form && el.tagName === 'BUTTON' && (!el.type || el.type === 'submit')) return;
    try { el.click(); clicked++; } catch (e) {}
  });
  window.scrollTo(0, 0);
  return clicked;
})()"#;


/// Fill + submit a login form: username-ish field (type=email/text or
/// name/id/autocomplete hints), password field, then submit button /
/// form.requestSubmit(). Returns true if both fields were filled.
/// Values arrive as JSON string literals from Rust.
const LOGIN_JS: &str = r#"function (user, pass) {
  const setVal = (el, v) => {
    const proto = el.tagName === 'TEXTAREA'
      ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, 'value');
    if (setter && setter.set) setter.set.call(el, v); else el.value = v;
    el.dispatchEvent(new Event('input', {bubbles: true}));
    el.dispatchEvent(new Event('change', {bubbles: true}));
  };
  const pw = document.querySelector('input[type="password"]');
  if (!pw) return false;
  const form = pw.closest('form');
  const scope = form || document;
  let userEl = scope.querySelector(
    'input[autocomplete="username"], input[autocomplete="email"], ' +
    'input[type="email"], input[name*="user" i], input[name*="email" i], ' +
    'input[id*="user" i], input[id*="email" i], input[name*="login" i]');
  if (!userEl) {
    userEl = [...scope.querySelectorAll('input')].find(el =>
      ['', 'text', 'email', 'tel'].includes((el.type || '').toLowerCase()) && el !== pw);
  }
  if (!userEl) return false;
  setVal(userEl, user);
  setVal(pw, pass);
  const btn = scope.querySelector(
    'button[type="submit"], input[type="submit"], button:not([type]), button');
  if (btn) { btn.click(); return true; }
  if (form) {
    if (form.requestSubmit) form.requestSubmit(); else form.submit();
    return true;
  }
  pw.dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter', bubbles: true}));
  return true;
}"#;

/// --render-type: type probe values into search/text-like fields and
/// fill other safe form fields (never password/hidden/file/checkbox),
/// dispatching input/change/keyup so frameworks + autocomplete react.
const TYPE_JS: &str = r#"(() => {
  const setVal = (el, v) => {
    const proto = el.tagName === 'TEXTAREA'
      ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, 'value');
    if (setter && setter.set) setter.set.call(el, v); else el.value = v;
    el.focus && el.focus();
    el.dispatchEvent(new Event('input', {bubbles: true}));
    el.dispatchEvent(new Event('change', {bubbles: true}));
    el.dispatchEvent(new KeyboardEvent('keyup', {key: 'a', bubbles: true}));
  };
  const valueFor = (el) => {
    const hint = ((el.type || '') + ' ' + (el.name || '') + ' ' + (el.id || '') +
      ' ' + (el.placeholder || '')).toLowerCase();
    if (hint.includes('search') || el.type === 'search') return 'xssferret';
    if (el.type === 'email' || hint.includes('email')) return 'test@example.com';
    if (el.type === 'url') return 'https://example.com/';
    if (el.type === 'number') return '1';
    if (el.type === 'tel') return '5550100';
    if (el.type === 'date') return '2027-01-01';
    return 'xssferret';
  };
  let filled = 0;
  document.querySelectorAll('input, textarea').forEach(el => {
    if (filled >= 40) return;
    const type = (el.type || 'text').toLowerCase();
    if (['password', 'hidden', 'file', 'checkbox', 'radio', 'submit',
         'button', 'reset', 'image', 'color', 'range'].includes(type)) return;
    if (el.disabled || el.readOnly) return;
    try { setVal(el, valueFor(el)); filled++; } catch (e) {}
  });
  document.querySelectorAll('select').forEach(el => {
    if (el.options && el.options.length > 1 && !el.disabled) {
      el.selectedIndex = 1;
      el.dispatchEvent(new Event('change', {bubbles: true}));
    }
  });
  return filled;
})()"#;

/// After typing: submit search forms only (role=search, action/name
/// hints, or a type=search field) so result routes surface. Other
/// forms are filled but never submitted (no data creation).
const SEARCH_SUBMIT_JS: &str = r#"(() => {
  const forms = [...document.querySelectorAll('form')];
  const search = forms.find(f =>
    f.getAttribute('role') === 'search' ||
    /search/i.test(f.getAttribute('action') || '') ||
    f.querySelector('input[type="search"]'));
  if (search) {
    if (search.requestSubmit) search.requestSubmit(); else search.submit();
    return true;
  }
  const input = document.querySelector('input[type="search"]');
  if (input) {
    input.dispatchEvent(new KeyboardEvent('keydown',
      {key: 'Enter', code: 'Enter', bubbles: true}));
    return true;
  }
  return false;
})()"#;
