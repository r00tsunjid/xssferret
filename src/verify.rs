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
use chromiumoxide::cdp::browser_protocol::fetch::{
    ContinueRequestParams, EnableParams as FetchEnableParams, EventRequestPaused,
};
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

/// Login form fill config (--login-url/--username/--password-env,
/// --login-steps FILE, --totp-env ENV). Secrets are resolved from
/// environment variables by the CLI layer and are never printed or
/// logged.
#[derive(Debug, Clone, Default)]
pub struct LoginConfig {
    pub url: String,
    pub username: String,
    pub password: String,
    /// Multi-step login (--login-steps): executed in order instead of
    /// the single username+password form when non-empty.
    pub steps: Vec<LoginStep>,
    /// TOTP shared secret (base32, from --totp-env's env var). After
    /// the password step, an OTP field is filled with the current
    /// 6-digit code.
    pub totp_secret: Option<String>,
}

/// One step of a multi-step login (--login-steps JSON file). Every
/// secret arrives via a named environment variable (`password_env`,
/// `value_env`, `totp_env` in the file); plain `value` is only for
/// non-secret fields (e.g. a tenant/company code).
#[derive(Debug, Clone, Default)]
pub struct LoginStep {
    /// Navigate here first (optional; omit to stay on the page)
    pub url: Option<String>,
    /// Fill the username-ish field with this
    pub username: Option<String>,
    /// Resolved password (from the step's `password_env`)
    pub password: Option<String>,
    /// CSS selector to fill with `value`
    pub selector: Option<String>,
    /// Value for `selector` (plain, or resolved from `value_env`)
    pub value: Option<String>,
    /// Fill the OTP field with a TOTP code from this resolved secret
    pub totp_secret: Option<String>,
    /// CSS selector to click
    pub click_selector: Option<String>,
    /// Submit the form / click the submit button after filling
    pub submit: bool,
    /// Extra settle wait after this step (ms)
    pub wait_ms: u64,
}

/// Parse a --login-steps JSON file: an array of step objects, e.g.
/// `[{"url":"https://ex/login","username":"alice","password_env":"XF_PW","submit":true},
///   {"totp_env":"XF_TOTP","submit":true}]`
/// Secret fields name environment variables; a missing/empty env var
/// is an error (never a silent empty fill). Values are never logged.
pub fn parse_login_steps(text: &str) -> Result<Vec<LoginStep>, String> {
    let raw: Vec<serde_json::Value> = serde_json::from_str(text)
        .map_err(|e| format!("--login-steps: not a JSON array of steps: {e}"))?;
    if raw.is_empty() {
        return Err("--login-steps: file contains no steps".into());
    }
    let env_value = |obj: &serde_json::Map<String, serde_json::Value>, key: &str|
        -> Result<Option<String>, String> {
        match obj.get(key).and_then(|v| v.as_str()) {
            None => Ok(None),
            Some(name) => {
                let v = std::env::var(name).map_err(|_| format!(
                    "--login-steps: {key} {name}: environment variable is not set"))?;
                if v.is_empty() {
                    return Err(format!(
                        "--login-steps: {key} {name}: environment variable is empty"));
                }
                Ok(Some(v))
            }
        }
    };
    let mut steps = Vec::new();
    for (i, item) in raw.iter().enumerate() {
        let obj = item.as_object().ok_or_else(||
            format!("--login-steps: step {} is not a JSON object", i + 1))?;
        let get_str = |k: &str| obj.get(k).and_then(|v| v.as_str()).map(|v| v.to_string());
        let mut step = LoginStep {
            url: get_str("url"),
            username: get_str("username"),
            selector: get_str("selector"),
            value: get_str("value"),
            click_selector: get_str("click_selector")
                .or_else(|| get_str("click")),
            submit: obj.get("submit").and_then(|v| v.as_bool()).unwrap_or(false),
            wait_ms: obj.get("wait_ms").and_then(|v| v.as_u64()).unwrap_or(0),
            ..Default::default()
        };
        step.password = env_value(obj, "password_env")?;
        if let Some(v) = env_value(obj, "value_env")? {
            step.value = Some(v);
        }
        step.totp_secret = env_value(obj, "totp_env")?;
        steps.push(step);
    }
    Ok(steps)
}

// ---- TOTP (RFC 6238, HMAC-SHA1) -------------------------------------
// Implemented directly (SHA-1 + HMAC + base32) so no extra crates are
// needed. Secret from env only; the generated code is filled into the
// page and never logged.

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1],
                chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a.rotate_left(5).wrapping_add(f)
                .wrapping_add(e).wrapping_add(k).wrapping_add(wi);
            e = d; d = c; c = b.rotate_left(30); b = a; a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..20].copy_from_slice(&sha1(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(data);
    let inner_hash = sha1(&inner);
    let mut outer: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&inner_hash);
    sha1(&outer)
}

/// Decode a base32 TOTP secret (spaces/hyphens ignored, padding
/// optional). Accepts a full `otpauth://` URL too.
pub fn decode_totp_secret(secret: &str) -> Result<Vec<u8>, String> {
    let secret = secret.trim();
    let secret = if secret.starts_with("otpauth://") {
        secret.split("secret=").nth(1)
            .map(|s| s.split('&').next().unwrap_or(""))
            .ok_or("otpauth:// URL has no secret= parameter")?
    } else {
        secret
    };
    let cleaned: String = secret.chars()
        .filter(|c| !matches!(c, ' ' | '-' | '='))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        return Err("TOTP secret is empty".into());
    }
    let mut out: Vec<u8> = Vec::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    for c in cleaned.chars() {
        let v = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return Err(format!("TOTP secret is not base32 (bad char '{c}')")),
        };
        buffer = (buffer << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    if out.is_empty() {
        return Err("TOTP secret decoded to nothing".into());
    }
    Ok(out)
}

/// TOTP code for a unix timestamp (30s step, 6 digits unless
/// `digits` says otherwise -- 8 for the RFC test vectors).
pub fn totp_at(secret: &str, unix_secs: u64, digits: u32) -> Result<String, String> {
    let key = decode_totp_secret(secret)?;
    let counter = unix_secs / 30;
    let hash = hmac_sha1(&key, &counter.to_be_bytes());
    let offset = (hash[19] & 0x0f) as usize;
    let code = ((hash[offset] as u32 & 0x7f) << 24)
        | ((hash[offset + 1] as u32) << 16)
        | ((hash[offset + 2] as u32) << 8)
        | (hash[offset + 3] as u32);
    Ok(format!("{:0width$}", code % 10u32.pow(digits), width = digits as usize))
}

/// Current 6-digit TOTP code.
pub fn totp_now(secret: &str) -> Result<String, String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs()).unwrap_or(0);
    totp_at(secret, now, 6)
}


/// Is `url` an SSO / IdP page relative to the login page? True when
/// the host changed to a known IdP (Okta, Microsoft, Google, Auth0,
/// OneLogin, Keycloak-ish paths, SAML/OIDC endpoints) or the URL
/// itself carries SAML/OIDC/OAuth markers. Used to follow SSO
/// redirects during login instead of giving up at the IdP.
pub fn is_sso_url(url: &str, login_url: &str) -> bool {
    let host_of = |u: &str| {
        u.split("://").nth(1).unwrap_or(u)
            .split(['/', ':', '?', '#']).next().unwrap_or("")
            .to_ascii_lowercase()
    };
    let (host, login_host) = (host_of(url), host_of(login_url));
    let lower = url.to_ascii_lowercase();
    const IDP_HOSTS: &[&str] = &[
        "okta.com", "oktapreview.com", "login.microsoftonline.com",
        "login.live.com", "accounts.google.com", "auth0.com",
        "onelogin.com", "pingidentity.com", "pingone.com",
        "duosecurity.com", "jumpcloud.com", "authentik", "keycloak",
        "idp.", "sso.", "auth.", "login.",
    ];
    if host != login_host && IDP_HOSTS.iter().any(|h| host.contains(h)) {
        return true;
    }
    const MARKERS: &[&str] = &[
        "saml", "sso", "oauth", "openid", "oidc", "/authorize",
        "response_type=code", "client_id=", "redirect_uri=",
        "auth/realms", "protocol/openid-connect", "adfs", "wsfed",
    ];
    host != login_host && MARKERS.iter().any(|m| lower.contains(m))
}

/// In-page WebSocket frame pacing script. CDP Fetch interception can
/// pause the upgrade handshake, but frames after it are not Fetch
/// requests, so `send()` is wrapped to queue frames at the configured
/// rate (one frame per interval, order preserved per socket).
pub fn ws_throttle_script(rate_per_sec: f64) -> String {
    let interval_ms = if rate_per_sec > 0.0 && rate_per_sec.is_finite() {
        (1000.0 / rate_per_sec).ceil() as u64
    } else {
        0
    };
    format!(r#"(() => {{
  if (window.__xssferretWsThrottled || !window.WebSocket) return;
  window.__xssferretWsThrottled = {interval_ms};
  const INTERVAL = {interval_ms};
  if (!INTERVAL) return;
  const origSend = WebSocket.prototype.send;
  WebSocket.prototype.send = function (data) {{
    const ws = this;
    ws.__xfQueue = ws.__xfQueue || [];
    ws.__xfQueue.push(data);
    if (ws.__xfDraining) return;
    ws.__xfDraining = true;
    const drain = () => {{
      const next = ws.__xfQueue.shift();
      if (next === undefined) {{ ws.__xfDraining = false; return; }}
      try {{ origSend.call(ws, next); }} catch (e) {{}}
      setTimeout(drain, INTERVAL);
    }};
    drain();
  }};
}})()"#)
}

pub struct Verifier {
    browser: Browser,
    handler: tokio::task::JoinHandle<()>,
    pub chrome_path: PathBuf,
    /// Optional shared limiter: with CDP Fetch interception every
    /// subresource request the page makes takes one token, so
    /// --rate-limit counts (and throttles) real Chrome traffic.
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
    /// navigation. Supports the single username+password form, a
    /// TOTP second factor (--totp-env), and multi-step logins
    /// (--login-steps). Best-effort: failures are noted on stderr and
    /// the caller proceeds (cookie/header auth may still apply).
    /// Secret values are only ever sent to the page, never logged.
    async fn maybe_login(&self, page: &chromiumoxide::Page, timeout: Duration) {
        let Some(login) = &self.login else { return };
        if self.logged_in.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return; // already attempted; cookies persist in this browser
        }
        if !login.steps.is_empty() {
            self.run_login_steps(page, timeout, &login.steps).await;
            return;
        }
        let nav = tokio::time::timeout(timeout, page.goto(login.url.as_str())).await;
        if !matches!(nav, Ok(Ok(_))) {
            eprintln!("{} login page did not load ({}); continuing without login",
                crate::ui::e_tag("warn"), login.url);
            return;
        }
        tokio::time::sleep(Duration::from_millis(800)).await;
        // SSO-aware login loop: the login page may redirect to a
        // third-party IdP (Okta/Microsoft/Google/Auth0/Keycloak...)
        // or show an SSO button that does. Follow up to 6 hops:
        // click an SSO button when there is no password field, fill
        // username+password wherever the form actually is (app or
        // IdP), then keep following redirects back to the app.
        // CAPTCHA / WebAuthn / push-MFA still cannot be solved; those
        // pages simply end the loop unauthenticated with a warning.
        let filled = self.sso_login_loop(
            page, &login.url, &login.username, &login.password).await;
        if filled {
            if let Some(secret) = &login.totp_secret {
                self.fill_totp(page, secret).await;
                // MFA may itself redirect (IdP -> app); settle briefly
                tokio::time::sleep(Duration::from_millis(1000)).await;
            }
            let here = page.evaluate("location.href").await
                .ok().and_then(|r| r.into_value::<String>().ok())
                .unwrap_or_default();
            eprintln!("{} login submitted for user '{}' (now at {})",
                crate::ui::e_tag("OK"), login.username, here);
        } else {
            eprintln!("{} no login form fields found at {} (SSO/CAPTCHA/WebAuthn may be in the way); continuing without login",
                crate::ui::e_tag("warn"), login.url);
        }
    }


    /// One SSO-aware login pass on the current page (already navigated
    /// to the login URL). Returns true if credentials were submitted
    /// at least once. Credentials are JSON-escaped into the page and
    /// never logged; the IdP host is logged, never the secrets.
    async fn sso_login_loop(&self, page: &chromiumoxide::Page,
                            login_url: &str, username: &str, password: &str) -> bool {
        let mut filled_any = false;
        let mut sso_clicks = 0;
        for _hop in 0..6 {
            let state = page.evaluate(SSO_STATE_JS).await
                .ok().and_then(|r| r.into_value::<serde_json::Value>().ok())
                .unwrap_or(serde_json::Value::Null);
            let href = state.get("href").and_then(|v| v.as_str()).unwrap_or("");
            let has_password = state.get("hasPassword")
                .and_then(|v| v.as_bool()).unwrap_or(false);
            let sso_label = state.get("ssoLabel")
                .and_then(|v| v.as_str()).unwrap_or("");
            if is_sso_url(href, login_url) {
                eprintln!("{} SSO redirect followed to IdP: {}",
                    crate::ui::e_tag("*"), href);
            }
            if has_password && !username.is_empty() {
                let js = format!("({})({}, {})", LOGIN_JS,
                    serde_json::to_string(username).unwrap_or_else(|_| "\"\"".into()),
                    serde_json::to_string(password).unwrap_or_else(|_| "\"\"".into()));
                let filled = page.evaluate(js.as_str()).await
                    .ok().and_then(|r| r.into_value::<bool>().ok()).unwrap_or(false);
                if filled {
                    filled_any = true;
                    tokio::time::sleep(Duration::from_millis(1800)).await;
                    continue; // redirect back / MFA / next hop
                }
            }
            if !sso_label.is_empty() && sso_clicks < 3 {
                // No password form here, but an SSO button/link:
                // "Continue with SSO/Microsoft/Google", "Sign in with
                // SAML", ... Click it and follow to the IdP.
                eprintln!("{} clicking SSO entry point: {sso_label}",
                    crate::ui::e_tag("*"));
                let clicked = page.evaluate(SSO_CLICK_JS).await
                    .ok().and_then(|r| r.into_value::<bool>().ok()).unwrap_or(false);
                sso_clicks += 1;
                if clicked {
                    tokio::time::sleep(Duration::from_millis(1800)).await;
                    continue;
                }
            }
            break;
        }
        filled_any
    }

    /// After a login step, follow SSO/IdP redirects: if we land on an
    /// IdP password page and this step carried credentials, fill them
    /// there too; otherwise just let the redirect chain settle.
    async fn follow_sso_after_step(&self, page: &chromiumoxide::Page,
                                   step: &LoginStep) {
        let href = page.evaluate("location.href").await
            .ok().and_then(|r| r.into_value::<String>().ok())
            .unwrap_or_default();
        let login_url = step.url.as_deref().unwrap_or("");
        if is_sso_url(&href, login_url) {
            eprintln!("{} login step redirected to SSO IdP: {href}",
                crate::ui::e_tag("*"));
            if let (Some(user), Some(pass)) = (&step.username, &step.password) {
                self.sso_login_loop(page, login_url, user, pass).await;
            } else {
                // no credentials for the IdP in this step: wait for
                // the chain to settle back (or time out quietly)
                tokio::time::sleep(Duration::from_millis(1500)).await;
            }
        }
    }

    /// Fill an OTP/TOTP field with the current code and submit.
    /// The code itself is never logged.
    async fn fill_totp(&self, page: &chromiumoxide::Page, secret: &str) {
        // wait briefly for the MFA page/field to appear
        for _ in 0..10 {
            let present = page.evaluate(OTP_PRESENT_JS).await
                .ok().and_then(|r| r.into_value::<bool>().ok()).unwrap_or(false);
            if present { break; }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        match totp_now(secret) {
            Ok(code) => {
                let js = format!("({})({})", OTP_JS,
                    serde_json::to_string(&code).unwrap_or_else(|_| "\"\"".into()));
                let filled = page.evaluate(js.as_str()).await
                    .ok().and_then(|r| r.into_value::<bool>().ok()).unwrap_or(false);
                if filled {
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    eprintln!("{} TOTP code submitted (MFA step)", crate::ui::e_tag("OK"));
                } else {
                    eprintln!("{} no OTP field found for TOTP step; continuing",
                        crate::ui::e_tag("warn"));
                }
            }
            Err(e) => eprintln!("{} TOTP failed: {e}; continuing without MFA",
                crate::ui::e_tag("warn")),
        }
    }

    /// Execute a --login-steps sequence in order.
    async fn run_login_steps(&self, page: &chromiumoxide::Page,
                             timeout: Duration, steps: &[LoginStep]) {
        for (i, step) in steps.iter().enumerate() {
            if let Some(url) = &step.url {
                let nav = tokio::time::timeout(timeout, page.goto(url.as_str())).await;
                if !matches!(nav, Ok(Ok(_))) {
                    eprintln!("{} login step {}: page did not load ({url}); continuing",
                        crate::ui::e_tag("warn"), i + 1);
                    continue;
                }
                tokio::time::sleep(Duration::from_millis(800)).await;
            }
            // username/password heuristics (same as single-step login)
            if step.username.is_some() || step.password.is_some() {
                let js = format!("({})({}, {})", LOGIN_JS,
                    serde_json::to_string(step.username.as_deref().unwrap_or(""))
                        .unwrap_or_else(|_| "\"\"".into()),
                    serde_json::to_string(step.password.as_deref().unwrap_or(""))
                        .unwrap_or_else(|_| "\"\"".into()));
                // LOGIN_JS submits when it finds a button; for a step
                // that only fills, that is still the usual flow. When
                // the step has more actions, they run after.
                let _ = page.evaluate(js.as_str()).await;
                tokio::time::sleep(Duration::from_millis(1200)).await;
            }
            if let (Some(selector), Some(value)) = (&step.selector, &step.value) {
                let js = format!("({})({}, {})", FILL_SELECTOR_JS,
                    serde_json::to_string(selector).unwrap_or_else(|_| "\"\"".into()),
                    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".into()));
                let filled = page.evaluate(js.as_str()).await
                    .ok().and_then(|r| r.into_value::<bool>().ok()).unwrap_or(false);
                if !filled {
                    eprintln!("{} login step {}: selector '{selector}' not found",
                        crate::ui::e_tag("warn"), i + 1);
                }
            }
            if let Some(secret) = &step.totp_secret {
                self.fill_totp(page, secret).await;
            }
            if let Some(selector) = &step.click_selector {
                let js = format!("({})({})", CLICK_SELECTOR_JS,
                    serde_json::to_string(selector).unwrap_or_else(|_| "\"\"".into()));
                let clicked = page.evaluate(js.as_str()).await
                    .ok().and_then(|r| r.into_value::<bool>().ok()).unwrap_or(false);
                if !clicked {
                    eprintln!("{} login step {}: click selector '{selector}' not found",
                        crate::ui::e_tag("warn"), i + 1);
                }
                tokio::time::sleep(Duration::from_millis(1000)).await;
            }
            if step.submit && step.username.is_none() && step.password.is_none()
                && step.totp_secret.is_none() {
                // fill-only steps (selector/value) still need their submit;
                // username/password and TOTP steps submit inside their JS
                let _ = page.evaluate(SUBMIT_JS).await;
                tokio::time::sleep(Duration::from_millis(1200)).await;
            }
            if step.wait_ms > 0 {
                tokio::time::sleep(Duration::from_millis(step.wait_ms)).await;
            }
            self.follow_sso_after_step(page, step).await;
            eprintln!("{} login step {}/{} done", crate::ui::e_tag("OK"),
                i + 1, steps.len());
        }
        let here = page.evaluate("location.href").await
            .ok().and_then(|r| r.into_value::<String>().ok())
            .unwrap_or_default();
        eprintln!("{} multi-step login finished (now at {})",
            crate::ui::e_tag("OK"), here);
    }

    /// Subresource rate limiting via CDP Fetch interception: every
    /// HTTP(S) request the page makes (document, scripts, XHR, images,
    /// ...) is paused, takes one token from the shared bucket, then
    /// continues. This replaces the old one-token-per-page-load
    /// approximation. Returns a task handle to abort after the page
    /// closes; `None` when no limiter is configured (or Fetch could
    /// not be enabled -- then one token is taken as a fallback).
    async fn arm_subresource_rate_limit(
        &self, page: &chromiumoxide::Page,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let limiter = self.rate_limiter.clone()?;
        // WebSocket frames are not Fetch requests: pace send() in-page
        // at the same rate (handshake itself is Fetch-paused below).
        let ws_script = ws_throttle_script(limiter.rate());
        let _ = page.evaluate_on_new_document(ws_script.as_str()).await;
        let _ = page.evaluate(ws_script.as_str()).await;
        let mut stream = match page.event_listener::<EventRequestPaused>().await {
            Ok(s) => s,
            Err(_) => {
                limiter.wait().await;
                return None;
            }
        };
        if page.execute(FetchEnableParams::default()).await.is_err() {
            limiter.wait().await;
            return None;
        }
        let page = page.clone();
        Some(tokio::spawn(async move {
            while let Some(ev) = stream.next().await {
                let (page, limiter, request_id) =
                    (page.clone(), limiter.clone(), ev.request_id.clone());
                // one task per paused request so a slow token wait
                // does not serialize unrelated subresources beyond
                // what the bucket itself enforces
                tokio::spawn(async move {
                    limiter.wait().await;
                    let _ = page.execute(ContinueRequestParams::new(request_id)).await;
                });
            }
        }))
    }

    #[allow(dead_code)]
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

        let rate_task = self.arm_subresource_rate_limit(&page).await;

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
            if let Some(t) = rate_task {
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
        if let Some(t) = rate_task {
            t.abort();
        }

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
            let page = self.browser.new_page("about:blank").await
                .map_err(|e| format!("could not open page: {e}"))?;
            let rate_task = self.arm_subresource_rate_limit(&page).await;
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
            if let Some(t) = rate_task {
                t.abort();
            }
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
        let page = self.browser.new_page("about:blank").await
            .map_err(|e| format!("could not open page: {e}"))?;
        let rate_task = self.arm_subresource_rate_limit(&page).await;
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
            Ok(Err(e)) => {
                let _ = page.close().await;
                if let Some(t) = rate_task { t.abort(); }
                return Err(format!("navigation error: {e}"));
            }
            Err(_) => {
                let _ = page.close().await;
                if let Some(t) = rate_task { t.abort(); }
                return Err("navigation timed out".into());
            }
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
        if let Some(t) = rate_task {
            t.abort();
        }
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
    fn totp_rfc6238_vectors() {
        // RFC 6238 Appendix B, SHA-1 secret "12345678901234567890"
        // base32 of that ASCII secret:
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(totp_at(secret, 59, 8).unwrap(), "94287082");
        assert_eq!(totp_at(secret, 1111111109, 8).unwrap(), "07081804");
        assert_eq!(totp_at(secret, 1234567890, 8).unwrap(), "89005924");
        assert_eq!(totp_at(secret, 59, 6).unwrap(), "287082");
        // spaces / lowercase / otpauth URL spellings
        assert_eq!(totp_at("gezd gnbv gy3t qojq gezd gnbv gy3t qojq", 59, 6).unwrap(),
            "287082");
        assert_eq!(totp_at(
            "otpauth://totp/Ex:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Ex",
            59, 6).unwrap(), "287082");
        assert!(totp_at("not!base32", 59, 6).is_err());
        assert!(totp_at("", 59, 6).is_err());
    }

    #[test]
    fn login_steps_parse_env_secrets() {
        std::env::set_var("XF_TEST_PW_STEPS", "s3cret");
        std::env::set_var("XF_TEST_TOTP_STEPS", "GEZDGNBVGY3TQOJQ");
        let steps = parse_login_steps(r##"[
            {"url":"https://ex.test/login","username":"alice",
             "password_env":"XF_TEST_PW_STEPS","submit":true},
            {"selector":"#tenant","value":"acme","submit":true,"wait_ms":250},
            {"totp_env":"XF_TEST_TOTP_STEPS","submit":true}
        ]"##).unwrap();
        assert_eq!(steps.len(), 3);
        assert_eq!(steps[0].password.as_deref(), Some("s3cret"));
        assert_eq!(steps[1].selector.as_deref(), Some("#tenant"));
        assert_eq!(steps[1].wait_ms, 250);
        assert!(steps[2].totp_secret.is_some());
        // missing env var is a hard error, not an empty fill
        assert!(parse_login_steps(
            r#"[{"password_env":"XF_TEST_DEFINITELY_UNSET_VAR"}]"#).is_err());
        assert!(parse_login_steps("[]").is_err());
        assert!(parse_login_steps("{}").is_err());
    }

    #[test]
    fn sso_url_detection() {
        let login = "https://app.example.com/login";
        assert!(is_sso_url("https://company.okta.com/app/login", login));
        assert!(is_sso_url("https://login.microsoftonline.com/common/oauth2/authorize?client_id=x", login));
        assert!(is_sso_url("https://accounts.google.com/o/oauth2/v2/auth", login));
        assert!(is_sso_url("https://idp.example.com/auth/realms/main/protocol/openid-connect/auth", login));
        assert!(is_sso_url("https://sso.example.com/saml/login", login));
        // same host / plain app pages are not SSO
        assert!(!is_sso_url("https://app.example.com/dashboard", login));
        assert!(!is_sso_url("https://app.example.com/login?next=/home", login));
        assert!(!is_sso_url("https://example.com/about", login));
    }

    #[test]
    fn ws_throttle_script_pacing() {
        let s = ws_throttle_script(5.0);
        assert!(s.contains("INTERVAL = 200"), "{s}");
        assert!(s.contains("WebSocket.prototype.send"));
        assert!(ws_throttle_script(0.0).contains("INTERVAL = 0"));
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


/// Is an OTP/TOTP field present? (autocomplete=one-time-code, or
/// name/id/placeholder hints, or a lone numeric input)
const OTP_PRESENT_JS: &str = r#"(() => {
  if (document.querySelector('input[autocomplete="one-time-code"]')) return true;
  const hint = /otp|totp|mfa|2fa|one[- ]?time|verification code|authenticator/i;
  return [...document.querySelectorAll('input')].some(el =>
    hint.test((el.name || '') + ' ' + (el.id || '') + ' ' +
      (el.placeholder || '') + ' ' + (el.getAttribute('aria-label') || '')));
})()"#;

/// Fill the OTP field with `code` (handles split single-digit boxes)
/// and submit. The code arrives as a JSON string literal.
const OTP_JS: &str = r#"function (code) {
  const setVal = (el, v) => {
    const setter = Object.getOwnPropertyDescriptor(
      window.HTMLInputElement.prototype, 'value');
    if (setter && setter.set) setter.set.call(el, v); else el.value = v;
    el.dispatchEvent(new Event('input', {bubbles: true}));
    el.dispatchEvent(new Event('change', {bubbles: true}));
    el.dispatchEvent(new KeyboardEvent('keyup', {key: v.slice(-1), bubbles: true}));
  };
  const hint = /otp|totp|mfa|2fa|one[- ]?time|verification|authenticator|code/i;
  let el = document.querySelector('input[autocomplete="one-time-code"]');
  if (!el) {
    el = [...document.querySelectorAll('input')].find(e =>
      hint.test((e.name || '') + ' ' + (e.id || '') + ' ' +
        (e.placeholder || '') + ' ' + (e.getAttribute('aria-label') || '')) &&
      !['password', 'hidden', 'submit', 'checkbox', 'radio'].includes(
        (e.type || '').toLowerCase()));
  }
  if (!el) {
    // split-digit boxes: several maxlength=1 numeric inputs
    const boxes = [...document.querySelectorAll(
      'input[maxlength="1"], input[inputmode="numeric"]')].filter(e =>
        !['password', 'hidden', 'submit'].includes((e.type || '').toLowerCase()));
    if (boxes.length >= code.length) {
      boxes.slice(0, code.length).forEach((b, i) => setVal(b, code[i]));
      el = boxes[0];
    } else {
      return false;
    }
  } else {
    setVal(el, code);
  }
  const form = el.closest && el.closest('form');
  const scope = form || document;
  const btn = scope.querySelector(
    'button[type="submit"], input[type="submit"], button:not([type]), button');
  if (btn) { btn.click(); return true; }
  if (form) {
    if (form.requestSubmit) form.requestSubmit(); else form.submit();
  }
  return true;
}"#;

/// Fill one field by CSS selector (--login-steps selector/value).
const FILL_SELECTOR_JS: &str = r#"function (selector, value) {
  const el = document.querySelector(selector);
  if (!el) return false;
  const proto = el.tagName === 'TEXTAREA'
    ? window.HTMLTextAreaElement.prototype
    : el.tagName === 'SELECT'
      ? window.HTMLSelectElement.prototype
      : window.HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, 'value');
  if (setter && setter.set) setter.set.call(el, value); else el.value = value;
  el.dispatchEvent(new Event('input', {bubbles: true}));
  el.dispatchEvent(new Event('change', {bubbles: true}));
  return true;
}"#;

/// Click one element by CSS selector (--login-steps click_selector).
const CLICK_SELECTOR_JS: &str = r#"function (selector) {
  const el = document.querySelector(selector);
  if (!el) return false;
  el.click();
  return true;
}"#;

/// Submit the (first) form on the page (--login-steps submit).
const SUBMIT_JS: &str = r#"(() => {
  const btn = document.querySelector(
    'button[type="submit"], input[type="submit"]');
  if (btn) { btn.click(); return true; }
  const form = document.querySelector('form');
  if (form) {
    if (form.requestSubmit) form.requestSubmit(); else form.submit();
    return true;
  }
  return false;
})()"#;


/// SSO page state: current URL, password field present?, and the
/// label of an SSO entry-point button/link if one exists.
const SSO_STATE_JS: &str = r#"(() => {
  const ssoRe = /sso|single sign|sign in with|continue with|log in with|saml|openid|oidc|okta|microsoft|google|auth0|onelogin|keycloak/i;
  let ssoLabel = '';
  const els = document.querySelectorAll('a, button, [role="button"], input[type="submit"], input[type="button"]');
  for (const el of els) {
    const label = (el.innerText || el.value || el.getAttribute('aria-label') || '').trim();
    const href = el.getAttribute && (el.getAttribute('href') || '');
    if (ssoRe.test(label) || /saml|sso|oauth|openid|oidc|authorize/i.test(href)) {
      ssoLabel = label || href;
      break;
    }
  }
  return {
    href: location.href,
    hasPassword: !!document.querySelector('input[type="password"]'),
    ssoLabel,
  };
})()"#;

/// Click the SSO entry point found by SSO_STATE_JS.
const SSO_CLICK_JS: &str = r#"(() => {
  const ssoRe = /sso|single sign|sign in with|continue with|log in with|saml|openid|oidc|okta|microsoft|google|auth0|onelogin|keycloak/i;
  const els = document.querySelectorAll('a, button, [role="button"], input[type="submit"], input[type="button"]');
  for (const el of els) {
    const label = (el.innerText || el.value || el.getAttribute('aria-label') || '').trim();
    const href = el.getAttribute && (el.getAttribute('href') || '');
    if (ssoRe.test(label) || /saml|sso|oauth|openid|oidc|authorize/i.test(href)) {
      el.click();
      return true;
    }
  }
  return false;
})()"#;
