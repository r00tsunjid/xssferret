# xssferret 🦀

[![Rust](https://img.shields.io/badge/Rust-stable-orange?logo=rust)](https://rustup.rs)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-0.4.0-green.svg)](Cargo.toml)

A fast, single-binary Rust XSS scanner that combines the best techniques
from Dalfox, XSStrike, kxss/Gxss, Burp DOM Invader, XSS Hunter and
OWASP ZAP's spider — reflection analysis, context-aware payloads,
encoder-bypass rotation, DOM taint tracking, blind-XSS tooling and
headless-browser confirmation in one CLI.

## ⚠️ Authorized testing only

Use this tool **only** on systems you own or have explicit written
permission to test (your own labs, CTFs, in-scope bug-bounty programs).
Scanning or injecting payloads into systems without authorization may be
illegal. The author accepts no liability for misuse.

## Features

| Feature | Inspired by |
|---|---|
| Reflection check + **per-char survival classification** (`raw` / `entity_encoded` / `url_encoded` / `stripped` / `transformed`, `--per-char`) | kxss / Gxss |
| **Multi-context detection** — every context a value lands in (HTML, attribute ×3, script, comment, URL attr, CSS), priority-ordered | XSStrike |
| Context-aware payload fuzzing across all contexts, confirmed only on verbatim unencoded reflection | XSStrike / Dalfox |
| **Encoder-bypass rotation** (`--encoders`): raw → HTML-entity → URL → case-toggle → JS-unicode → double-URL → null-byte | Dalfox |
| **WAF fingerprinting** (Cloudflare, Akamai, Sucuri, Imperva, AWS WAF, ModSecurity) | XSStrike |
| GET, **POST form and POST JSON** parameter testing (`--post`, `--json`) | Dalfox |
| **Header reflection** check — User-Agent / Referer / X-Forwarded-For (`--scan-headers`) | XSS Hunter |
| **Same-origin crawler** — links, forms, `robots.txt`/`sitemap.xml` seeding, JS-mined API endpoints, concurrent fetching; `--render` loads each page in headless Chrome and collects links/forms from the **post-JS DOM** (SPA routes, JS-injected forms) | OWASP ZAP spider |
| **Stored-XSS second-order check** (`--stored`, `--stored-url`, `--stored-wait`) — inject marker+payload, re-fetch same + listing pages; `--verify` confirms execution on the listing page | Dalfox |
| **Built-in rate limiting** (`--rate-limit N` req/sec token bucket shared across threads) + `--delay` | Dalfox |
| **DOM taint tracking** — reassignment/`+=`, concat, template literals, array/object members, destructuring, **function parameters + returns, closures**, known-sanitizer awareness + inline event-handler scan + **postMessage origin-check detector (CWE-346)** | Burp DOM Invader (static) |
| **Dynamic DOM scan** (`--dynamic` / `--dynamic-dom`) — instrumented headless Chrome, canary in `location.hash`/`search` traced into real sinks | Burp DOM Invader |
| **Headless-browser verification** (`--verify`) — payload must actually execute | Dalfox |
| **Blind XSS** — tokenised payloads, multi-context polyglot, DOM-snapshot capture, token→label persistence, built-in collector (`listen`) with **webhook notifications** (`--webhook`, Slack/Discord/generic JSON) | XSS Hunter |
| Text / JSON / **HTML reports with remediation notes**, URL-list + stdin pipeline, `--threads` concurrency | Dalfox |

Accuracy rules: a finding is `reflected_unencoded` only when the exact
payload comes back unencoded; reflection alone is `reflection_only`;
static DOM hits are leads, not proof — confirm with `--dynamic` /
`--verify` before reporting.

## Install

Requires Rust (https://rustup.rs). `--verify` / `--dynamic` also need a
local Chrome/Chromium (auto-detected, or pass `--chrome-path`).

One command (installs the `xssferret` binary to `~/.cargo/bin`):

```bash
cargo install --git https://github.com/r00tsunjid/xssferret
xssferret --help
```

Or build from source:

```bash
git clone https://github.com/r00tsunjid/xssferret
cd xssferret
cargo build --release
# binary: target/release/xssferret
```

## Usage

```bash
# Crawl: map links, forms, robots/sitemap seeds, JS endpoints
xssferret crawl "https://target.example/" --max-pages 40
# SPA? Render JS in headless Chrome first, politely (5 req/sec max)
xssferret crawl "https://target.example/" --max-pages 40 --render --rate-limit 5

# Scan: reflection + multi-context + payload fuzzing
xssferret scan "https://target.example/search?q=test"

# Deep scan: per-char classification, header reflection, encoder rotation,
# WAF hint, browser verification + dynamic DOM canary
xssferret scan "https://target.example/search?q=test" \
  --per-char --scan-headers --encoders --verify --dynamic-dom

# Stored XSS: inject, then re-check the listing page (+ browser-verify)
xssferret scan "https://target.example/comment?msg=hi" --stored \
  --stored-url "https://target.example/comments" --verify

# POST form / JSON body parameters
xssferret scan "https://target.example/submit?msg=hi" --post
xssferret scan "https://target.example/api/comment?msg=hi" --post --json

# DOM XSS only (static taint + postMessage; add --dynamic for real browser)
xssferret dom "https://target.example/page" --dynamic

# Everything: crawl (JS-rendered), then scan every param'd URL + DOM
xssferret full "https://target.example/search?q=test" \
  --render --rate-limit 5 --format html --output report.html

# Authenticated, one param, JSON report
xssferret scan "https://target.example/profile?name=x" --param name \
  --cookie "session=abc123" --format json --output report.json

# Pipeline mode (gau / waybackurls style), concurrent
cat urls.txt | xssferret scan --list - --threads 10 --format json

# Blind XSS: generate tokenised payloads, run your own collector
xssferret blind --callback https://your-id.oast.site --label ticket_subject
xssferret listen --port 8000 --webhook https://hooks.slack.com/services/XXX
# no public IP? expose the collector with your own tunnel, e.g.
#   cloudflared tunnel --url http://localhost:8000
# then use the tunnel URL as the --callback
# …or inject blind payloads during a scan (opt-in)
xssferret scan "https://target.example/feedback?msg=hi" \
  --blind "https://your-id.oast.site" --blind-inject

# Print payloads only (no requests sent)
xssferret payloads --context attribute_double
xssferret payloads --context script --blind "https://your-id.oast.site"
```

Run `xssferret <command> --help` for all options (`--timeout`, `--delay`,
`--chrome-path`, `--verify-timeout`, `--reflect-only`, …).

## How it works

1. **Crawl** (optional) — same-origin BFS seeded from `robots.txt` /
   `sitemap.xml`; forms and JS-mined endpoints (`fetch`, `axios`, `$.ajax`,
   XHR, `/api/` paths) are collected for follow-up. `--render` also loads
   every page in headless Chrome and extracts links/forms from the
   post-JS DOM, so SPA-injected routes and forms are found.
2. **Baseline + WAF fingerprint** — headers/cookies/body matched against
   known WAF signatures so you know when to rotate encoders.
3. **Reflection + context** — marker probe records *every* context it
   lands in; `--per-char` probes each meta-character individually between
   unique markers and classifies exactly what survived.
4. **Payload confirmation** — context payloads tried most-exploitable
   first; `--encoders` rotates encodings until the raw payload survives.
5. **DOM analysis** — taint tracking follows
   `location.hash` → variable → `innerHTML` through reassignments, `+=`,
   concat, template literals, array/object members, destructuring,
   same-script function parameters/returns and closures (inline +
   external same-origin scripts; known sanitizers like
   `DOMPurify.sanitize` clear taint), flags `postMessage` handlers
   using `event.data` without an `event.origin` check, and
   `--dynamic` confirms real flows in instrumented headless Chrome.
6. **Browser verification** (`--verify`) — confirmed payloads replayed
   with a unique alert marker; only real execution earns `verified: true`.
7. **Blind XSS** — tokenised beacons (incl. polyglot + DOM-snapshot
   capture) traceable via `blind_xss_tokens.json`; `listen` logs hits
   with label lookup to `blind_xss_hits.jsonl` and can POST each hit to
   a `--webhook` (Slack/Discord/generic JSON).
8. **Stored XSS** (`--stored`) — injects a unique marker + payload, then
   re-fetches the same URL and any `--stored-url` listing pages:
   payload verbatim = `stored_unencoded`, marker only =
   `stored_marker_only`. `--verify` loads the listing page in Chrome to
   confirm the stored payload actually executes.
9. **Rate limiting** — `--rate-limit N` is a token bucket (burst = N)
   shared across `--threads` and the crawler; `--delay` adds a fixed
   per-request pause on top.
10. **Report** — text, JSON (pipelines) or self-contained HTML with
   per-category remediation notes.

## Honest limitations

- Static DOM taint tracking is heuristic, not a full JS AST: it follows
  same-script function params/returns, closures, concat/template
  literals and array/object/destructuring flows, but cross-file calls,
  minified/framework internals (React/Vue render paths) and unknown
  sanitizers can still fool it — confirm with `--dynamic`.
- `--render` needs a local Chrome/Chromium, waits ~1.2s for async DOM
  updates, and does not click, scroll, or log in (cookie/header auth
  only) — interaction-gated SPA routes can still be missed; katana
  feeding `--list` remains a good complement.
- `--stored` only re-checks the same URL plus `--stored-url` pages you
  name; it does not discover admin/listing pages by itself (pair it
  with `crawl`/`full` output). The injected payload carries a scanner
  marker so `--verify` can prove execution.
- Blind XSS has no hosted SaaS and no built-in tunnel: use `listen`
  behind your own tunnel (`cloudflared tunnel --url
  http://localhost:8000`, ngrok), interact.sh or Burp Collaborator as
  the callback; `--webhook` notifies you on each hit.
- `--rate-limit` counts scanner/crawler HTTP requests in this process;
  headless-Chrome page loads (`--verify`, `--dynamic`, `--render`) and
  other tools you run in parallel are not counted.

## Roadmap

- [x] Headless-browser verification
- [x] Crawler + JS endpoint mining
- [x] POST / JSON parameter testing
- [x] WAF fingerprinting + encoder rotation
- [x] Dynamic DOM canary scan
- [x] Stored-XSS second-order check (inject, re-fetch listing pages)
- [x] JS-rendering crawler (`--render`)
- [x] Built-in rate limiting (`--rate-limit`)
- [x] Blind-XSS webhook notifications (`--webhook`)

## License

MIT
