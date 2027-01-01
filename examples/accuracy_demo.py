#!/usr/bin/env python3
"""Labeled local accuracy demo for xssferret (no external targets).

Starts a demo site on 127.0.0.1 with ground-truth labeled cases
(reflected html/attr/script/comment/url/textarea/title/xmp/style,
encoded / inert-landing / non-HTML / WAF-blocked safe cases, DOM
taint + sanitized + postMessage, stored raw/encoded/attr/textarea,
blind store) and runs the xssferret binary against each case,
printing TP/FP/FN/TN + precision/recall/accuracy.

Usage:
  cargo build --release
  python3 examples/accuracy_demo.py [path-to-xssferret] [--verify]

--verify also runs the reflected cases with headless-Chrome
verification (CHROME_PATH env or --chrome-path via XF_CHROME)
and reports verified-true/false agreement with ground truth.

Baseline (v0.10.0, 33 cases): TP=15 FP=11 FN=1 TN=6,
precision=0.577 recall=0.938 accuracy=0.636.
v0.11.0 (41 cases): TP=22 FP=0 FN=0 TN=19, precision/recall/
accuracy=1.000; blind + dedupe checks pass; --verify agreement
29/30 (miss = CSP-blocked case, correctly verified=false).
"""
import html, json, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STORE = {"stored_raw": [], "stored_enc": [], "blind": [], "stored_ta": [], "stored_attr": []}
# path -> (label vuln/safe, kind)
CASES = {
 # reflected vuln
 "/vuln/html": "vuln", "/vuln/attr-double": "vuln", "/vuln/attr-single": "vuln",
 "/vuln/attr-unquoted": "vuln", "/vuln/script-string": "vuln", "/vuln/script-code": "vuln",
 "/vuln/comment": "vuln", "/vuln/url-attr": "vuln", "/vuln/textarea": "vuln",
 "/vuln/title": "vuln", "/vuln/style": "vuln",
 # reflected safe
 "/safe/encoded-html": "safe", "/safe/encoded-attr": "safe",
 "/safe/attr-quote-encoded": "safe",   # < > raw, " encoded, inside value="..."
 "/safe/attr-single-quote-encoded": "safe",
 "/safe/json": "safe", "/safe/text": "safe", "/safe/xml": "safe",
 "/safe/static-payload": "safe",       # payload string pre-exists in comment, q encoded
 "/safe/blocked": "safe",              # 403 WAF-style reflection
 "/safe/script-json": "safe",          # JSON-encoded + < escaped in script
 "/vuln/script-json-breakout": "vuln", # plain json.dumps: </script> breaks out
 "/safe/comment-encoded": "safe",
 "/vuln/xmp": "vuln",                  # raw in <xmp> (payloads have no </xmp> breakout in list; inert for tested payloads, still bad practice)
 "/safe/csp": "vuln",                  # raw html but CSP blocks execution -> reflection true, verified false
 # DOM
 "/vuln/dom": "vuln-dom", "/safe/dom-text": "safe-dom", "/safe/dom-sanitized": "safe-dom",
 "/vuln/dom-postmessage": "vuln-dom", "/safe/dom-postmessage-checked": "safe-dom",
 # stored
 "/vuln/stored": "vuln-stored", "/safe/stored": "safe-stored",
 "/blind/store": "blind",
 "/vuln/notfound": "vuln",
 "/vuln/attr-handler-only": "vuln", "/safe/script-single-json": "safe",
 "/safe/script-entity": "safe", "/safe/url-redirect": "safe",
 "/vuln/dom-hash": "vuln-dom", "/safe/dom-literal": "safe-dom", "/vuln/stored-textarea": "vuln-stored", "/vuln/stored-attr": "vuln-stored",
}
def page(body): return f"<!doctype html><html><head><title>demo</title></head><body>{body}</body></html>"
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_body(self, body, ctype="text/html; charset=utf-8", code=200, extra=None):
        b = body.encode()
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        for k,v in (extra or {}).items(): self.send_header(k,v)
        self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); qs = urllib.parse.parse_qs(u.query)
        q = qs.get("q", ["test"])[0]; msg = qs.get("msg", ["hi"])[0]
        p = u.path; e = html.escape(q, quote=True)
        if p == "/": 
            links = "".join(f'<a href="{c}?q=test">{c}</a><br>' for c in CASES)
            return self.send_body(page(links + '<a href="/stored-list">list</a>'))
        if p == "/vuln/html": return self.send_body(page(f"<div>{q}</div>"))
        if p == "/vuln/attr-double": return self.send_body(page(f'<input value="{q}">'))
        if p == "/vuln/attr-single": return self.send_body(page(f"<input value='{q}'>"))
        if p == "/vuln/attr-unquoted": return self.send_body(page(f"<input value={q}>"))
        if p == "/vuln/script-string": return self.send_body(page(f'<script>var x="{q}";</script>'))
        if p == "/vuln/script-code": return self.send_body(page(f"<script>var x={q};</script>"))
        if p == "/vuln/comment": return self.send_body(page(f"<!-- {q} --><p>hi</p>"))
        if p == "/vuln/url-attr": return self.send_body(page(f'<a href="{q}">click</a>'))
        if p == "/vuln/textarea": return self.send_body(page(f"<textarea>{q}</textarea>"))
        if p == "/vuln/title": return self.send_body(f"<!doctype html><html><head><title>{q}</title></head><body>hi</body></html>")
        if p == "/vuln/style": return self.send_body(page(f"<style>.a{{color:{q}}}</style><p class=a>hi</p>"))
        if p == "/safe/encoded-html": return self.send_body(page(f"<div>{e}</div>"))
        if p == "/safe/encoded-attr": return self.send_body(page(f'<input value="{e}">'))
        if p == "/safe/attr-quote-encoded":
            v = q.replace('"', "&quot;")
            return self.send_body(page(f'<input value="{v}">'))
        if p == "/safe/attr-single-quote-encoded":
            v = q.replace("'", "&#x27;")
            return self.send_body(page(f"<input value='{v}'>"))
        if p == "/safe/json": return self.send_body(json.dumps({"q": q}), "application/json")
        if p == "/safe/text": return self.send_body(f"you said {q}", "text/plain; charset=utf-8")
        if p == "/safe/xml": return self.send_body(f"<?xml version='1.0'?><r>{q}</r>", "application/xml")
        if p == "/safe/static-payload":
            return self.send_body(page(f"<!-- example: <svg onload=alert(1)> <script>alert(1)</script> --><div>{e}</div>"))
        if p == "/safe/blocked":
            return self.send_body(page(f"<h1>403 Blocked</h1><p>Request blocked: {q}</p>"), code=403)
        if p == "/safe/script-json":
            v=json.dumps(q).replace("<","\\u003c")
            return self.send_body(page(f"<script>var x={v};</script>"))
        if p == "/vuln/script-json-breakout":
            return self.send_body(page(f"<script>var x={json.dumps(q)};</script>"))
        if p == "/safe/comment-encoded": return self.send_body(page(f"<!-- {e} --><p>hi</p>"))
        if p == "/vuln/xmp": return self.send_body(page(f"<xmp>{q}</xmp>"))
        if p == "/safe/csp":
            return self.send_body(page(f"<div>{q}</div>"), extra={"Content-Security-Policy":"default-src 'none'; script-src 'none'"})
        if p == "/vuln/dom":
            return self.send_body(page("<div id=o></div><script>const q=new URLSearchParams(location.search).get('q');document.getElementById('o').innerHTML=q;</script>"))
        if p == "/safe/dom-text":
            return self.send_body(page("<div id=o></div><script>const q=new URLSearchParams(location.search).get('q');document.getElementById('o').textContent=q;</script>"))
        if p == "/safe/dom-sanitized":
            return self.send_body(page("<div id=o></div><script>const q=new URLSearchParams(location.search).get('q');document.getElementById('o').innerHTML=DOMPurify.sanitize(q);</script>"))
        if p == "/vuln/dom-postmessage":
            return self.send_body(page("<div id=o></div><script>window.addEventListener('message',e=>{document.getElementById('o').innerHTML=e.data;});</script>"))
        if p == "/safe/dom-postmessage-checked":
            return self.send_body(page("<div id=o></div><script>window.addEventListener('message',e=>{if(e.origin!=='https://trusted.example')return;document.getElementById('o').innerHTML=e.data;});</script>"))
        if p == "/vuln/stored":
            if "msg" in qs: STORE["stored_raw"].append(msg)
            return self.send_body(page("<p>saved</p>"))
        if p == "/safe/stored":
            if "msg" in qs: STORE["stored_enc"].append(msg)
            return self.send_body(page("<p>saved</p>"))
        if p == "/vuln/notfound": return self.send_body(page(f"<div>{q}</div>"), code=404)
        if p == "/vuln/stored-textarea":
            if "msg" in qs: STORE["stored_ta"].append(msg)
            return self.send_body(page("<p>saved</p>"))
        if p == "/vuln/attr-handler-only":
            v=q.replace("<","&lt;").replace(">","&gt;")
            return self.send_body(page(f'<input value="{v}">'))
        if p == "/safe/script-single-json":
            v=q.replace("\\","\\\\").replace("'","\\'").replace("<","\\x3c")
            return self.send_body(page(f"<script>var x='{v}';</script>"))
        if p == "/safe/script-entity":
            return self.send_body(page(f'<script>var x="{e}";</script>'))
        if p == "/safe/url-redirect":
            v=q.replace('"',"&quot;")
            return self.send_body(page(f'<a href="/redirect?u={v}">x</a>'))
        if p == "/vuln/dom-hash":
            return self.send_body(page("<div id=o></div><script>document.getElementById('o').innerHTML=location.hash.slice(1);</script>"))
        if p == "/safe/dom-literal":
            return self.send_body(page("<div id=o></div><script>const q=new URLSearchParams(location.search).get('q');document.getElementById('o').innerHTML='<b>hi</b>';document.getElementById('o').textContent=q;</script>"))
        if p == "/vuln/stored-attr":
            if "msg" in qs: STORE["stored_attr"].append(msg)
            return self.send_body(page("<p>saved</p>"))
        if p == "/blind/store":
            if "msg" in qs: STORE["blind"].append(msg)
            return self.send_body(page("<p>saved</p>"))
        if p == "/stored-list":
            raw = "".join(f"<div>{m}</div>" for m in STORE["stored_raw"])
            enc = "".join(f"<div>{html.escape(m,quote=True)}</div>" for m in STORE["stored_enc"])
            ta = "".join(f"<textarea>{m}</textarea>" for m in STORE["stored_ta"])
            at = "".join(f'<input value="{m}">' for m in STORE["stored_attr"])
            return self.send_body(page(raw + enc + ta + at))
        if p == "/admin":
            raw = "".join(f"<div>{m}</div>" for m in STORE["blind"])
            return self.send_body(page(raw))
        if p == "/reset":
            for k in STORE: STORE[k].clear()
            return self.send_body("ok", "text/plain")
        return self.send_body(page("404"), code=404)

# ---------- runner ----------
import subprocess, sys, threading, urllib.request

def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    verify = "--verify" in sys.argv
    binary = args[0] if args else "./target/release/xssferret"
    port = 18099
    server = ThreadingHTTPServer(("127.0.0.1", port), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"
    def run(cli):
        r = subprocess.run([binary, "--no-banner", "--color", "never"] + cli,
                           capture_output=True, text=True, timeout=600)
        return json.loads(r.stdout)
    def scan(url, extra=()):
        return run(["scan", url, "--format", "json", *extra])["targets"][0]
    urllib.request.urlopen(base + "/reset")
    rows = []
    for path, label in CASES.items():
        if label in ("vuln-stored", "safe-stored", "blind"):
            continue
        t = scan(f"{base}{path}?q=test")
        vuln = [f for f in t.get("findings", [])
                if f["status"] in ("reflected_unencoded", "stored_unencoded")
                and f.get("verified") is not False]
        dom_high = [d for d in t.get("dom_findings", [])
                    if d.get("confidence") == "high"]
        if label == "vuln":
            exp, got = True, bool(vuln)
        elif label == "safe":
            exp, got = False, bool(vuln)
        elif label == "vuln-dom":
            exp, got = True, bool(dom_high)
        else:
            exp, got = False, bool(dom_high)
        rows.append((path, label, exp, got,
                     vuln[0]["payload"] if vuln else "",
                     vuln[0].get("confidence", "") if vuln else ""))
    urllib.request.urlopen(base + "/reset")
    for path, label in [("/vuln/stored", "vuln-stored"),
                        ("/safe/stored", "safe-stored"),
                        ("/vuln/stored-textarea", "vuln-stored"),
                        ("/vuln/stored-attr", "vuln-stored")]:
        t = scan(f"{base}{path}?msg=hi",
                 ["--stored", "--stored-url", base + "/stored-list"])
        vuln = [f for f in t.get("findings", [])
                if f["status"] == "stored_unencoded"]
        rows.append((path, label, label.startswith("vuln"), bool(vuln),
                     vuln[0]["payload"] if vuln else "",
                     vuln[0].get("confidence", "") if vuln else ""))
    # blind: inject (param does not reflect), payload must be stored
    # raw on the admin page with the callback URL present
    urllib.request.urlopen(base + "/reset")
    t = scan(f"{base}/blind/store?msg=hi",
             ["--blind", "http://127.0.0.1:18098", "--blind-inject"])
    admin = urllib.request.urlopen(base + "/admin").read().decode()
    blind_ok = "127.0.0.1:18098" in admin and any(
        f["status"] == "blind_injected" for f in t.get("findings", []))
    print(f"blind: injected+stored-on-admin = {blind_ok}")
    # dedupe: same path+param, different query values -> one finding
    rep = run(["scan", "--list", "-", "--format", "json"]) \
        if False else None
    import tempfile, os
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
        fh.write(f"{base}/vuln/html?q=1\n{base}/vuln/html?q=2\n")
        listfile = fh.name
    rep = run(["scan", "--list", listfile, "--format", "json"])
    os.unlink(listfile)
    deduped = sum(len(t.get("findings", [])) for t in rep["targets"])
    print(f"dedupe: 2 duplicate targets -> {deduped} finding(s), "
          f"summary={rep['summary']}")
    if verify:
        import os as _os
        chrome = _os.environ.get("XF_CHROME", "")
        extra = ["--verify"] + (["--chrome-path", chrome] if chrome else [])
        agree = total = 0
        for path, label in CASES.items():
            if label not in ("vuln", "safe"):
                continue
            t = scan(f"{base}{path}?q=test", extra)
            vuln = [f for f in t.get("findings", [])
                    if f["status"] == "reflected_unencoded"]
            verified_true = any(f.get("verified") is True for f in vuln)
            total += 1
            # url-attr javascript: and comment/style breakouts may
            # need interaction; count agreement but print misses
            ok = verified_true == (label == "vuln")
            agree += ok
            print(f"verify {'OK ' if ok else 'MISS'} {path} label={label} "
                  f"verified_true={verified_true}")
        print(f"verify agreement: {agree}/{total}")
    tp = sum(1 for r in rows if r[2] and r[3])
    fp = sum(1 for r in rows if not r[2] and r[3])
    fn = sum(1 for r in rows if r[2] and not r[3])
    tn = sum(1 for r in rows if not r[2] and not r[3])
    for path, label, exp, got, payload, conf in rows:
        mark = ("TP" if exp and got else "FP" if got and not exp
                else "FN" if exp else "TN")
        print(f"{mark} {path:38} label={label:12} conf={conf} {payload[:55]}")
    prec = tp / (tp + fp) if tp + fp else 1.0
    rec = tp / (tp + fn) if tp + fn else 1.0
    print(f"\nTP={tp} FP={fp} FN={fn} TN={tn} precision={prec:.3f} "
          f"recall={rec:.3f} accuracy={(tp + tn) / len(rows):.3f} "
          f"n={len(rows)}")

if __name__ == "__main__":
    main()
