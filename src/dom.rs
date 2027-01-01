//! DOM XSS surface grep: dangerous sinks + user-controllable sources in page JS.
//! Static triage only — a sink hit is a lead, not a confirmed vulnerability.

use serde::Serialize;

pub const SINKS: &[&str] = &[
    "innerHTML",
    "outerHTML",
    "document.write",
    "document.writeln",
    "insertAdjacentHTML",
    "eval(",
    "setTimeout(",
    "setInterval(",
    "Function(",
    "location.href",
    "location.assign",
    "location.replace",
    "document.domain",
    "srcdoc",
    "dangerouslySetInnerHTML",
    "v-html",
    "bypassSecurityTrust",
];

pub const SOURCES: &[&str] = &[
    "location.hash",
    "location.search",
    "location.href",
    "document.URL",
    "document.documentURI",
    "document.referrer",
    "window.name",
    "postMessage",
    "URLSearchParams",
    "localStorage",
    "sessionStorage",
];

#[derive(Debug, Serialize)]
pub struct DomHit {
    pub kind: String, // "sink" | "source"
    pub pattern: String,
    pub count: usize,
    pub snippet: String,
}

pub fn grep(body: &str) -> Vec<DomHit> {
    let mut hits = Vec::new();
    for (kind, patterns) in [("sink", SINKS), ("source", SOURCES)] {
        for pat in patterns {
            let count = body.matches(pat).count();
            if count > 0 {
                let idx = body.find(pat).unwrap_or(0);
                let s = idx.saturating_sub(50);
                let e = (idx + pat.len() + 50).min(body.len());
                // avoid slicing inside a UTF-8 char
                let s = (0..=s).rev().find(|i| body.is_char_boundary(*i)).unwrap_or(0);
                let e = (e..=body.len())
                    .find(|i| body.is_char_boundary(*i))
                    .unwrap_or(body.len());
                hits.push(DomHit {
                    kind: kind.to_string(),
                    pattern: pat.to_string(),
                    count,
                    snippet: body[s..e].replace('\n', " "),
                });
            }
        }
    }
    hits
}

// ---- Advanced static DOM scan: cross-line taint tracking ----

#[derive(Debug, Serialize, Clone)]
pub struct DomFinding {
    pub script: String,
    pub line: usize,
    pub code: String,
    pub confidence: String, // high | low
    pub reason: String,
}

const SINK_PATTERNS: &[&str] = &[
    ".innerHTML", ".outerHTML", "document.write", "document.writeln",
    "insertAdjacentHTML", "eval(", "Function(", ".html(", "location.href =",
    "location.assign", "location.replace", "dangerouslySetInnerHTML",
];
const SOURCE_PATTERNS: &[&str] = &[
    "location.hash", "location.search", "location.href", "document.URL",
    "document.documentURI", "document.referrer", "window.name",
    "document.cookie", "URLSearchParams",
];

fn is_ident(s: &str) -> bool {
    !s.is_empty()
        && s.chars().next().map(|c| c.is_ascii_alphabetic() || c == '_' || c == '$').unwrap_or(false)
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

/// Parse `lhs = rhs` assignments on a line (bare var, not obj.prop).
fn assignment(line: &str) -> Option<(String, String)> {
    let eq = line.find('=')?;
    if line[eq..].starts_with("==") || line[eq..].starts_with("=>") {
        return None;
    }
    let mut lhs = line[..eq].trim();
    for kw in ["var ", "let ", "const "] {
        if let Some(rest) = lhs.strip_prefix(kw) {
            lhs = rest.trim();
        }
    }
    // take last token (handles `a, b = ...` loosely)
    let lhs = lhs.rsplit(|c: char| c.is_whitespace() || c == ';' || c == ',').next()?.trim();
    if !is_ident(lhs) {
        return None; // property access like el.innerHTML, or comparison
    }
    Some((lhs.to_string(), line[eq + 1..].trim().trim_end_matches(';').trim().to_string()))
}

fn word_in(hay: &str, word: &str) -> bool {
    hay.match_indices(word).any(|(i, _)| {
        let before_ok = i == 0 || !matches!(hay.as_bytes()[i - 1], b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'$' | b'.');
        let after = i + word.len();
        let after_ok = after >= hay.len() || !matches!(hay.as_bytes()[after], b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'$');
        before_ok && after_ok
    })
}

/// Cross-line taint tracking within one script body + postMessage
/// origin-check detection (CWE-346).
pub fn taint_track(origin: &str, code: &str) -> Vec<DomFinding> {
    let mut findings = Vec::new();
    let mut tainted: Vec<String> = Vec::new();
    for (idx, line) in code.lines().enumerate() {
        if let Some((lhs, rhs)) = assignment(line) {
            let from_source = SOURCE_PATTERNS.iter().any(|s| rhs.contains(s));
            let from_tainted = tainted.iter().any(|v| word_in(&rhs, v));
            if (from_source || from_tainted) && !tainted.contains(&lhs) {
                tainted.push(lhs);
            }
        }
        let has_sink = SINK_PATTERNS.iter().any(|s| line.contains(s))
            || ((line.contains("setTimeout(") || line.contains("setInterval("))
                && (line.contains('"') || line.contains('\'')));
        if has_sink {
            let has_source = SOURCE_PATTERNS.iter().any(|s| line.contains(s));
            let used: Vec<&String> = tainted.iter().filter(|v| word_in(line, v)).collect();
            let (confidence, reason) = if has_source {
                ("high", "source and sink on same line".to_string())
            } else if !used.is_empty() {
                ("high", format!("tainted variable(s) {used:?} reach sink (cross-line taint flow)"))
            } else {
                ("low", "sink only, no tracked taint reaches it here -- check manually".into())
            };
            findings.push(DomFinding {
                script: origin.into(),
                line: idx + 1,
                code: line.trim().chars().take(200).collect(),
                confidence: confidence.into(),
                reason,
            });
        }
    }
    // postMessage handler using event.data without event.origin check
    let mut search = 0;
    while let Some(rel) = code[search..].find("addEventListener") {
        let start = search + rel;
        let window_end = (start + 1000).min(code.len());
        let window = &code[start..window_end];
        if window.contains("message") {
            // handler param: first identifier inside function(...) or (...) =>
            let param = ["function", "=>"].iter().find_map(|_| {
                let open = window.find('(')?;
                // skip the addEventListener( paren: find handler paren after comma
                let after_comma = window[open..].find(',')? + open;
                let hopen = window[after_comma..].find('(')? + after_comma;
                let hclose = window[hopen..].find(')')? + hopen;
                let p = window[hopen + 1..hclose].split(',').next()?.trim().to_string();
                if is_ident(&p) { Some(p) } else { None }
            }).unwrap_or_else(|| "event".into());
            if window.contains(&format!("{param}.data"))
                && !window.contains(&format!("{param}.origin"))
            {
                findings.push(DomFinding {
                    script: origin.into(),
                    line: code[..start].matches('\n').count() + 1,
                    code: window.lines().next().unwrap_or("").trim().chars().take(200).collect(),
                    confidence: "high".into(),
                    reason: format!("postMessage handler uses {param}.data with no {param}.origin check -- any site can send this frame a message (CWE-346)"),
                });
            }
        }
        search = start + 16;
    }
    findings
}

/// Extract (origin, inline_code_or_none, src_or_none) script blocks.
pub fn extract_scripts(body: &str) -> Vec<(String, Option<String>, Option<String>)> {
    let lower = body.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("<script") {
        let start = pos + rel;
        let Some(tag_end) = lower[start..].find('>') else { break };
        let tag = &body[start..start + tag_end];
        let content_start = start + tag_end + 1;
        let Some(close_rel) = lower[content_start..].find("</script") else { break };
        let code = &body[content_start..content_start + close_rel];
        let src = attr_value(tag, "src");
        match src {
            Some(s) => out.push((s.clone(), None, Some(s))),
            None if !code.trim().is_empty() => {
                out.push(("inline".into(), Some(code.to_string()), None))
            }
            _ => {}
        }
        pos = content_start + close_rel + 9;
    }
    out
}

pub fn attr_value(tag: &str, attr: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let idx = lower.find(&format!("{attr}="))?;
    let rest = tag[idx + attr.len() + 1..].trim_start();
    if let Some(q) = rest.chars().next().filter(|c| *c == '"' || *c == '\'') {
        let inner = &rest[1..];
        inner.find(q).map(|e| inner[..e].to_string())
    } else {
        Some(rest.split(|c: char| c.is_whitespace() || c == '>').next()?.to_string())
    }
}

/// Static scan of a page body: inline scripts + inline event handlers.
/// (External scripts are fetched by the caller and passed to taint_track.)
pub fn static_scan_body(body: &str) -> Vec<DomFinding> {
    let mut findings = Vec::new();
    for (origin, code, _src) in extract_scripts(body) {
        if let Some(code) = code {
            findings.extend(taint_track(&origin, &code));
        }
    }
    // inline event-handler attributes containing source+sink
    let lower = body.to_ascii_lowercase();
    for handler in ["onclick=", "onerror=", "onload=", "onmouseover=", "onfocus=", "oninput=", "onchange="] {
        let mut pos = 0;
        while let Some(rel) = lower[pos..].find(handler) {
            let start = pos + rel;
            if let Some(code) = attr_value(&body[start..], handler.trim_end_matches('=')) {
                if SINK_PATTERNS.iter().any(|s| code.contains(s))
                    && SOURCE_PATTERNS.iter().any(|s| code.contains(s))
                {
                    findings.push(DomFinding {
                        script: "inline-event-attribute".into(),
                        line: body[..start].matches('\n').count() + 1,
                        code: code.chars().take(200).collect(),
                        confidence: "high".into(),
                        reason: "source and sink inside an inline event-handler attribute".into(),
                    });
                }
            }
            pos = start + handler.len();
        }
    }
    findings
}

#[cfg(test)]
mod taint_tests {
    use super::*;
    #[test]
    fn cross_line_and_postmessage() {
        let code = "var h = location.hash;\nvar x = h;\ndocument.getElementById('a').innerHTML = x;\nwindow.addEventListener('message', function(e){ el.innerHTML = e.data; });";
        let f = taint_track("inline", code);
        assert!(f.iter().any(|x| x.confidence == "high" && x.reason.contains("cross-line")), "{f:?}");
        assert!(f.iter().any(|x| x.reason.contains("CWE-346")), "{f:?}");
    }
}
