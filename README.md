# xss-hunter 🦀

A Rust XSS scanner combining the best ideas from the classic tools:

| Feature | Inspired by |
|---|---|
| Reflection check — which params reflect, which chars (`< > " ' \``) survive | kxss / Gxss |
| Context detection — HTML / attribute (double, single, unquoted) / script / comment / URL attribute | XSStrike |
| Context-aware payload generation + fuzzing, confirmed only on verbatim unencoded reflection | XSStrike / Dalfox |
| Blind XSS callback payloads (XSS Hunter / interactsh style) | XSS Hunter |
| DOM sink + source grep (`innerHTML`, `document.write`, `location.hash`, …) | Burp DOM Invader (static triage) |
| Text + JSON reports, URL list / stdin pipeline mode | Dalfox |
| Headless-browser verification (`--verify`) — payload must actually execute in Chrome | Dalfox |

Accuracy note: a finding is only marked `reflected_unencoded` when the exact
payload comes back unencoded in the response. Reflection alone is reported as
`reflection_only`, and DOM grep hits are leads for manual triage, not proof.
Add `--verify` to confirm execution in headless Chrome before reporting:
findings then carry `verified: true/false` (or `null` + a note if Chrome is
unavailable, in which case verification is skipped gracefully).

## ⚠️ Authorized testing only

Use this tool **only** on systems you own or have explicit written permission
to test (your own labs, CTFs, bug-bounty programs in scope). Scanning or
injecting payloads into systems without authorization may be illegal.
The author accepts no liability for misuse.

## Install

Requires Rust (https://rustup.rs):

```bash
git clone <your-repo>/xss-hunter
cd xss-hunter
cargo build --release
# binary: target/release/xss-hunter
```

Or run without installing:

```bash
cargo run --release -- scan "https://target.example/search?q=test"
```

## Usage

```bash
# Basic scan: reflection + context + payload fuzzing on every query param
xss-hunter scan "https://target.example/search?q=test&page=1"

# Verify findings in headless Chrome (kills false positives)
xss-hunter scan "https://target.example/search?q=test" --verify
# Custom Chrome location / timeout if auto-detection fails
xss-hunter scan "https://target.example/search?q=test" --verify \
  --chrome-path /usr/bin/chromium --verify-timeout 20

# Fast triage only (reflection + DOM grep, no payloads sent)
xss-hunter scan "https://target.example/search?q=test" --reflect-only

# One parameter, authenticated, JSON report to file
xss-hunter scan "https://target.example/profile?name=x" \
  --param name \
  --cookie "session=abc123" \
  --header "Authorization: Bearer TOKEN" \
  --format json --output report.json

# Pipeline: many URLs from a file or stdin (e.g. from gau / waybackurls)
xss-hunter scan --list urls.txt --format json --output report.json
cat urls.txt | xss-hunter scan --list -

# Blind XSS: generate callback payloads (not sent unless --blind-inject)
xss-hunter scan "https://target.example/feedback?msg=hi" \
  --blind "https://your-id.xss.ht"
xss-hunter scan "https://target.example/feedback?msg=hi" \
  --blind "https://your-id.xss.ht" --blind-inject

# Just print payloads for a context (no requests sent)
xss-hunter payloads --context attribute_double
xss-hunter payloads --context script --blind "https://your-id.xss.ht"
```

Options: `--timeout <secs>`, `--delay <ms>` between requests (rate-limit
friendly), `--verify`, `--chrome-path <path>`, `--verify-timeout <secs>`,
`--help` on any command.

### Browser verification (`--verify`)

Requires a local Chrome/Chromium (auto-detected from `--chrome-path`,
`$CHROME_PATH` / `$CHROME`, common install paths, then `PATH`; no download).
For each `reflected_unencoded` finding the payload URL is rebuilt with the
alert argument swapped for a unique marker and loaded in headless Chrome.
An init script hooks `alert`/`confirm`/`prompt` before page scripts run,
CDP dialog events are recorded and auto-accepted as a safety net, and
mouseover/focus/`javascript:`-link interactions are simulated so
interaction-based payloads can fire. The finding is marked
`verified: true` only if the marker actually executes, `verified: false`
if the page loaded but nothing fired, and `verified: null` with a
`verify_note` if verification was skipped (no Chrome) or inconclusive.
Cookies (`--cookie`) and extra headers (`--header`) are passed to the
browser too. Summary counts gain `verified` / `not_verified` /
`verify_skipped`.

## How it works

1. **Baseline fetch** — DOM sink/source grep over the page.
2. **Reflection probe** — injects `xsshunter7391<>"'\`` into each parameter;
   records where it lands (context) and which special chars survive.
3. **Payload fuzzing** — context-tailored payloads first, generic/WAF-bypass
   variants second; stops at the first verbatim unencoded reflection.
4. **Blind payloads** — generated from your callback URL; injected only with
   `--blind-inject`, then watch your listener.
5. **Browser verification** (`--verify`) — confirmed payloads are replayed
   in headless Chrome; only real execution earns `verified: true`.
6. **Report** — text for humans, JSON (`--format json`) for pipelines.

## Roadmap

- [x] Headless-browser verification (Dalfox-style) to kill false positives
- [ ] POST body / JSON parameter testing
- [ ] Stored-XSS second-order check (inject, then re-fetch listing pages)
- [ ] Concurrency with `--threads`
- [ ] WAF fingerprinting + adaptive encoding

## License

MIT
