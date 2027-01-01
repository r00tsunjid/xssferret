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
    "[innerHTML]",
    "ng-bind-html",
    "{@html",
    "__html",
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

// ---- Advanced static DOM scan: taint tracking ----
//
// AST-ish heuristic (a real tokenizer, not a full JS AST): comments,
// string contents and regex literals are blanked before analysis (so a
// sink mentioned in a comment/string/regex is not a finding), template
// literal `${...}` expressions are kept as code, and statements are
// split respecting (), [] and {} nesting. Follows: reassignment +
// `+=`/`||=`/`&&=`/`??=`, multi-declarator `let a=.., b=..`, string
// concat, template literals, optional chaining, array/object member
// assignment (`a[0]=`, `o.x=`, `a.push(x)`), destructuring (incl. in
// parameters), function/class/object-method parameters and return
// values, closures capturing tainted outer variables, and known
// sanitizers (DOMPurify.sanitize, escapeHtml, encodeURIComponent, ...)
// which clear taint. Minified/framework internals still need --dynamic.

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
    "location.assign", "location.replace",
    // framework HTML bindings: React / Vue / Angular / Svelte
    "dangerouslySetInnerHTML", "__html", "v-html", "[innerHTML]",
    "ng-bind-html", "{@html", "bypassSecurityTrustHtml",
    "bypassSecurityTrust",
];
pub(crate) const SOURCE_PATTERNS: &[&str] = &[
    "location.hash", "location.search", "location.href", "document.URL",
    "document.documentURI", "document.referrer", "window.name",
    "document.cookie", "URLSearchParams",
    // framework router sources (Vue Router / React Router / Next)
    "route.query", "route.params", "route.hash", "useSearchParams",
    // optional-chaining spellings of the same sources
    "location?.hash", "location?.search", "location?.href",
    "document?.referrer", "route?.query", "route?.params",
    "searchParams.get", "window.location", "document.location",
];
pub(crate) const SANITIZERS: &[&str] = &[
    "DOMPurify.sanitize", "sanitizeHtml", "escapeHtml", "escapeHTML",
    "encodeURIComponent", "encodeURI(", "textContent",
];

fn is_ident(s: &str) -> bool {
    !s.is_empty()
        && s.chars().next().map(|c| c.is_ascii_alphabetic() || c == '_' || c == '$').unwrap_or(false)
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

pub(crate) fn word_in(hay: &str, word: &str) -> bool {
    hay.match_indices(word).any(|(i, _)| {
        let before_ok = i == 0 || !matches!(hay.as_bytes()[i - 1], b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'$' | b'.');
        let after = i + word.len();
        let after_ok = after >= hay.len() || !matches!(hay.as_bytes()[after], b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'$');
        before_ok && after_ok
    })
}

#[derive(Clone, Debug)]
struct FuncDef {
    name: String,
    params: Vec<String>,
    #[allow(dead_code)]
    body: String,          // body text (or arrow expression)
    returns: Vec<String>,  // return expressions
    start: usize,          // byte offset in code
    end: usize,
}

fn brace_match(code: &str, open: usize) -> usize {
    let mut depth = 0i32;
    for (i, c) in code[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => { depth -= 1; if depth == 0 { return open + i; } }
            _ => {}
        }
    }
    code.len().saturating_sub(1)
}

fn parse_params(s: &str) -> Vec<String> {
    // split at top-level commas only (defaults / destructuring nest)
    let mut parts: Vec<String> = Vec::new();
    let (mut depth, mut cur) = (0i32, String::new());
    for c in s.chars() {
        match c {
            '(' | '[' | '{' => { depth += 1; cur.push(c); }
            ')' | ']' | '}' => { depth -= 1; cur.push(c); }
            ',' if depth == 0 => { parts.push(std::mem::take(&mut cur)); }
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() { parts.push(cur); }
    let mut out: Vec<String> = Vec::new();
    for part in parts {
        let part = part.trim().trim_start_matches("...");
        let part = part.split('=').next().unwrap_or("").trim();
        if (part.starts_with('{') && part.ends_with('}'))
            || (part.starts_with('[') && part.ends_with(']'))
        {
            // destructured parameter: every bound name is a parameter
            for piece in part[1..part.len() - 1].split(',') {
                let name = piece.split(':').last().unwrap_or("")
                    .split('=').next().unwrap_or("").trim()
                    .trim_start_matches("...");
                if is_ident(name) && !out.contains(&name.to_string()) {
                    out.push(name.to_string());
                }
            }
        } else if is_ident(part) {
            out.push(part.to_string());
        }
    }
    out
}

/// Blank comments, string contents and regex literals (preserving byte
/// length and newlines, so offsets/line numbers stay valid), while
/// keeping template-literal `${...}` expressions as code. This is the
/// tokenizer pass that stops `// el.innerHTML = location.hash` in a
/// comment, `"innerHTML"` in a string, or /innerHTML/ in a regex from
/// being reported as a sink/source.
pub fn strip_non_code(code: &str) -> String {
    let bytes = code.as_bytes();
    let mut out: Vec<u8> = bytes.to_vec();
    let blank = |out: &mut Vec<u8>, i: usize| {
        if out[i] != b'\n' { out[i] = b' '; }
    };
    // Can a `/` here start a regex? Only after an operator/opening
    // token or a keyword like return -- after a value it is division.
    let regex_allowed = |out: &[u8], mut i: usize| -> bool {
        while i > 0 && matches!(out[i - 1], b' ' | b'\t' | b'\n' | b'\r') { i -= 1; }
        if i == 0 { return true; }
        let prev = out[i - 1];
        if matches!(prev, b'(' | b',' | b'=' | b':' | b'[' | b'!' | b'&' | b'|'
            | b'?' | b'{' | b'}' | b';' | b'+' | b'-' | b'*' | b'%' | b'<' | b'>'
            | b'^' | b'~') {
            return true;
        }
        if prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'$' {
            let mut s = i - 1;
            while s > 0 && (out[s - 1].is_ascii_alphanumeric()
                || out[s - 1] == b'_' || out[s - 1] == b'$') { s -= 1; }
            let word = std::str::from_utf8(&out[s..i]).unwrap_or("");
            return matches!(word, "return" | "typeof" | "case" | "in" | "of"
                | "new" | "delete" | "void" | "instanceof" | "yield" | "await"
                | "else" | "do");
        }
        false
    };
    // stack of template-literal brace depths: Some(d) = inside ${} of a
    // template at brace depth d; the matching } returns to template text
    let mut tmpl: Vec<i32> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        let in_tmpl_text = tmpl.last().map(|d| *d < 0).unwrap_or(false);
        if in_tmpl_text {
            // template literal text: blank until ` or ${
            if c == b'\\' && i + 1 < bytes.len() {
                blank(&mut out, i); blank(&mut out, i + 1); i += 2; continue;
            }
            if c == b'`' {
                tmpl.pop(); i += 1; continue;
            }
            if c == b'$' && bytes.get(i + 1) == Some(&b'{') {
                if let Some(d) = tmpl.last_mut() { *d = 0; }
                i += 2; continue;
            }
            blank(&mut out, i); i += 1; continue;
        }
        match c {
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    blank(&mut out, i); i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                blank(&mut out, i); blank(&mut out, i + 1); i += 2;
                while i < bytes.len()
                    && !(bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/')) {
                    blank(&mut out, i); i += 1;
                }
                if i < bytes.len() {
                    blank(&mut out, i);
                    if i + 1 < bytes.len() { blank(&mut out, i + 1); }
                    i += 2;
                }
            }
            b'/' if regex_allowed(&out, i) => {
                // regex literal: blank through the closing / (not in [])
                let mut j = i + 1;
                let mut in_class = false;
                let mut closed = false;
                while j < bytes.len() && bytes[j] != b'\n' {
                    match bytes[j] {
                        b'\\' => { j += 2; continue; }
                        b'[' => in_class = true,
                        b']' => in_class = false,
                        b'/' if !in_class => { closed = true; break; }
                        _ => {}
                    }
                    j += 1;
                }
                if closed {
                    for k in i..=j { blank(&mut out, k); }
                    i = j + 1;
                    while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                        blank(&mut out, i); i += 1; // flags
                    }
                } else {
                    i += 1; // was division after all
                }
            }
            b'\'' | b'"' => {
                let q = c;
                i += 1;
                while i < bytes.len() && bytes[i] != q && bytes[i] != b'\n' {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        blank(&mut out, i); blank(&mut out, i + 1); i += 2;
                    } else {
                        blank(&mut out, i); i += 1;
                    }
                }
                i += 1; // closing quote (or newline/EOF)
            }
            b'`' => { tmpl.push(-1); i += 1; }
            b'{' => {
                if let Some(d) = tmpl.last_mut() { if *d >= 0 { *d += 1; } }
                i += 1;
            }
            b'}' => {
                if let Some(d) = tmpl.last_mut() {
                    if *d == 0 { *d = -1; } else if *d > 0 { *d -= 1; }
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Split code into (line, statement) pairs on `;` at nesting depth 0
/// (so `for (let i = 0; i < n; i++)` stays one statement and multi-line
/// chains stay together), tracking the 1-based start line.
fn split_statements(code: &str) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    let (mut depth, mut line, mut stmt_line) = (0i32, 1usize, 1usize);
    let mut cur = String::new();
    for c in code.chars() {
        match c {
            '\n' => {
                line += 1;
                if cur.trim().is_empty() { stmt_line = line; }
                cur.push(' ');
            }
            '(' | '[' => { depth += 1; cur.push(c); }
            ')' | ']' => { depth -= 1; cur.push(c); }
            ';' if depth <= 0 => {
                let stmt = cur.trim().to_string();
                if !stmt.is_empty() { out.push((stmt_line, stmt)); }
                cur = String::new();
                stmt_line = line;
            }
            _ => {
                if cur.trim().is_empty() && !c.is_whitespace() { stmt_line = line; }
                cur.push(c);
            }
        }
    }
    let stmt = cur.trim().to_string();
    if !stmt.is_empty() { out.push((stmt_line, stmt)); }
    out
}

/// Split a multi-declarator statement (`let a = x, b = y`) at top-level
/// commas; returns the individual declarator statements.
fn split_declarators(stmt: &str) -> Vec<String> {
    let trimmed = stmt.trim_start();
    let kw = ["var ", "let ", "const "].iter()
        .find(|k| trimmed.starts_with(**k));
    let Some(kw) = kw else { return vec![stmt.to_string()] };
    let rest = &trimmed[kw.len()..];
    let parts = split_args(rest);
    if parts.len() <= 1 { return vec![stmt.to_string()]; }
    parts.into_iter().map(|p| format!("{kw}{p}")).collect()
}

fn collect_returns(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(rel) = body[pos..].find("return") {
        let start = pos + rel;
        if word_in(&body[start..(start+7).min(body.len())], "return") {
            let expr = body[start + 6..].split(';').next().unwrap_or("").trim();
            if !expr.is_empty() { out.push(expr.to_string()); }
        }
        pos = start + 6;
    }
    out
}

/// Collect same-script function definitions: `function f(p){}`,
/// `const f = function(p){}`, `const f = (p) => {}` / `=> expr`.
fn collect_functions(code: &str) -> Vec<FuncDef> {
    let mut funcs = Vec::new();
    // function declarations / expressions
    let mut pos = 0;
    while let Some(rel) = code[pos..].find("function") {
        let start = pos + rel;
        let rest = &code[start + 8..];
        let rest = rest.trim_start();
        let (name, after_name) = match rest.find('(') {
            Some(o) => {
                let n = rest[..o].trim().to_string();
                (n, o)
            }
            None => break,
        };
        let Some(close) = rest[after_name..].find(')') else { break };
        let params = parse_params(&rest[after_name + 1..after_name + close]);
        let after = &rest[after_name + close + 1..];
        let Some(brace) = after.find('{') else { break };
        let body_open = code.len() - after.len() + brace;
        let body_close = brace_match(code, body_open);
        let body = code[body_open + 1..body_close].to_string();
        // anonymous: look back for `name =` / `name:`
        let name = if is_ident(&name) { name } else {
            let before = code[..start].trim_end().trim_end_matches('=').trim_end();
            before.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
                .next().unwrap_or("").to_string()
        };
        if is_ident(&name) {
            funcs.push(FuncDef { returns: collect_returns(&body), name, params, body,
                start, end: body_close });
        }
        pos = start + 8;
    }
    // arrow functions: name = (params) => body  |  name = param => body
    let mut pos = 0;
    while let Some(rel) = code[pos..].find("=>") {
        let arrow = pos + rel;
        let before = code[..arrow].trim_end();
        // params: (...) immediately before, or single ident
        let (params, before_params) = if before.ends_with(')') {
            match before.rfind('(') {
                Some(o) => (parse_params(&before[o + 1..before.len() - 1]), &before[..o]),
                None => (vec![], before),
            }
        } else {
            let id = before.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
                .next().unwrap_or("");
            (if is_ident(id) { vec![id.to_string()] } else { vec![] },
             &before[..before.len().saturating_sub(id.len())])
        };
        let bp = before_params.trim_end().trim_end_matches('=').trim_end();
        let name = bp.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
            .next().unwrap_or("").to_string();
        let after = code[arrow + 2..].trim_start();
        let after_off = code.len() - after.len();
        let (body, end) = if after.starts_with('{') {
            let close = brace_match(code, after_off);
            (code[after_off + 1..close].to_string(), close)
        } else {
            let expr = after.split(';').next().unwrap_or("").trim().to_string();
            let e = after_off + expr.len();
            (format!("return {expr}"), e)
        };
        if is_ident(&name) && !funcs.iter().any(|f| f.name == name && f.start == arrow) {
            funcs.push(FuncDef { returns: collect_returns(&body), name, params, body,
                start: arrow, end });
        }
        pos = arrow + 2;
    }
    // class / object methods: `name(params) { ... }` (also async /
    // static / get / set prefixes), e.g. `class V { show(v){...} }`,
    // `const o = { render(v) { ... } }`
    let bytes = code.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' || bytes[i] == b'$') {
            i += 1; continue;
        }
        let s0 = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$') {
            i += 1;
        }
        let name = &code[s0..i];
        if matches!(name, "if" | "for" | "while" | "switch" | "catch" | "return"
            | "function" | "else" | "do" | "new" | "typeof" | "await" | "yield") {
            continue;
        }
        // must be preceded by { , ; } or a method prefix keyword
        let before = code[..s0].trim_end();
        let prev_ok = before.is_empty()
            || before.ends_with(['{', ',', ';', '}'])
            || ["async", "static", "get", "set", "public", "private"]
                .iter().any(|k| before.ends_with(k));
        if !prev_ok { continue; }
        let mut j = i;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() { j += 1; }
        if j >= bytes.len() || bytes[j] != b'(' { continue; }
        // match the parameter parens
        let (mut depth, mut k) = (0i32, j);
        while k < bytes.len() {
            match bytes[k] {
                b'(' => depth += 1,
                b')' => { depth -= 1; if depth == 0 { break; } }
                _ => {}
            }
            k += 1;
        }
        if k >= bytes.len() { continue; }
        let mut m = k + 1;
        while m < bytes.len() && bytes[m].is_ascii_whitespace() { m += 1; }
        if m >= bytes.len() || bytes[m] != b'{' { continue; }
        // `name(...) {` after `=`/`.`/`(` is a call + block, not a method;
        // prev_ok already excludes those. Constructor counts too.
        let body_close = brace_match(code, m);
        if funcs.iter().any(|f| f.name == name && f.start == s0) { continue; }
        let body = code[m + 1..body_close].to_string();
        funcs.push(FuncDef {
            returns: collect_returns(&body),
            name: name.to_string(),
            params: parse_params(&code[j + 1..k]),
            body,
            start: s0,
            end: body_close,
        });
    }
    funcs
}

/// Split call arguments at top-level commas.
fn split_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (mut depth, mut cur) = (0i32, String::new());
    for c in s.chars() {
        match c {
            '(' | '[' | '{' => { depth += 1; cur.push(c); }
            ')' | ']' | '}' => { depth -= 1; cur.push(c); }
            ',' if depth == 0 => { out.push(cur.trim().to_string()); cur = String::new(); }
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() { out.push(cur.trim().to_string()); }
    out
}

/// Find `name(args)` calls in an expression.
fn calls_in(expr: &str) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    let bytes = expr.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' || bytes[i] == b'$' {
            let s = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$') { i += 1; }
            let name = &expr[s..i];
            let mut j = i;
            while j < bytes.len() && bytes[j] == b' ' { j += 1; }
            if j < bytes.len() && bytes[j] == b'(' && !matches!(name, "if" | "for" | "while" | "return" | "function") {
                // match paren
                let mut depth = 0i32;
                let mut k = j;
                while k < bytes.len() {
                    match bytes[k] { b'(' => depth += 1, b')' => { depth -= 1; if depth == 0 { break; } } _ => {} }
                    k += 1;
                }
                if k < bytes.len() {
                    out.push((name.to_string(), split_args(&expr[j + 1..k])));
                }
            }
        } else { i += 1; }
    }
    out
}

use std::collections::BTreeSet;

fn expr_tainted(expr: &str, tainted: &BTreeSet<String>, funcs: &[FuncDef], depth: usize) -> bool {
    if depth > 4 { return false; }
    if SANITIZERS.iter().any(|s| expr.contains(s)) {
        // sanitized unless taint also appears outside the sanitizer call:
        // heuristic -- if the whole expr is / ends with the sanitizer call, clean.
        let trimmed = expr.trim();
        if SANITIZERS.iter().any(|s| trimmed.starts_with(s) || trimmed.contains(&format!("= {s}"))) {
            return false;
        }
    }
    if SOURCE_PATTERNS.iter().any(|s| expr.contains(s)) { return true; }
    // tainted var / member (o.x taints o and o.x; check both forms)
    for v in tainted {
        if v.contains('.') {
            if expr.contains(v.as_str()) { return true; }
        } else if word_in(expr, v) {
            return true;
        }
    }
    // function calls: known function -> follow params into return expr;
    // unknown passthrough (decodeURIComponent, .slice, String, JSON.parse...)
    // -> tainted if any argument is tainted (already covered by var check
    // above for direct vars; this covers nested source/call args).
    for (name, args) in calls_in(expr) {
        if let Some(f) = funcs.iter().find(|f| f.name == name) {
            let mut inner: BTreeSet<String> = tainted.clone();
            for (param, arg) in f.params.iter().zip(args.iter()) {
                if expr_tainted(arg, tainted, funcs, depth + 1) {
                    inner.insert(param.clone());
                }
            }
            if f.returns.iter().any(|r| expr_tainted(r, &inner, funcs, depth + 1)) {
                return true;
            }
        } else if args.iter().any(|a| expr_tainted(a, tainted, funcs, depth + 1)) {
            return true;
        }
    }
    false
}

/// Parse an assignment statement. Returns (lhs_targets, rhs, compound).
/// Handles `var/let/const x =`, `x +=`, `o.x =`, `a[i] =`,
/// destructuring `const {a, b: c} =` / `const [x, y] =`.
fn assignment(stmt: &str) -> Option<(Vec<String>, String, bool)> {
    let bytes = stmt.as_bytes();
    let mut eq = None;
    let mut compound = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            let next = bytes.get(i + 1);
            if matches!(next, Some(b'=') | Some(b'>')) { i += 2; continue; }
            if i > 0 && matches!(bytes[i - 1], b'!' | b'<' | b'>' | b'=') { i += 1; continue; }
            compound = i > 0 && matches!(bytes[i - 1], b'+' | b'|' | b'&' | b'?');
            eq = Some(i);
            break;
        }
        i += 1;
    }
    let eq = eq?;
    let mut lhs = stmt[..eq].trim()
        .trim_end_matches(['+', '|', '&', '?']).trim();
    for kw in ["var ", "let ", "const "] {
        if let Some(rest) = lhs.strip_prefix(kw) { lhs = rest.trim(); }
    }
    // drop leading statement noise (`; x`, `} x`, `else x`)
    if !lhs.starts_with('{') && !lhs.starts_with('[') {
      if let Some(pos) = lhs.rfind(|c| c == ';' || c == '{' || c == '}') {
        lhs = lhs[pos + 1..].trim();
        for kw in ["var ", "let ", "const "] {
            if let Some(rest) = lhs.strip_prefix(kw) { lhs = rest.trim(); }
        }
      }
    }
    let rhs = stmt[eq + 1..].trim().trim_end_matches(';').trim().to_string();
    if rhs.is_empty() { return None; }
    // destructuring
    if (lhs.starts_with('{') && lhs.ends_with('}')) || (lhs.starts_with('[') && lhs.ends_with(']')) {
        let targets: Vec<String> = lhs[1..lhs.len() - 1].split(',')
            .map(|p| p.split(':').last().unwrap_or("").split('=').next().unwrap_or("")
                .trim().trim_start_matches("...").to_string())
            .filter(|p| is_ident(p)).collect();
        return if targets.is_empty() { None } else { Some((targets, rhs, compound)) };
    }
    // member / index assignment: o.x, a[0], a[i]
    if let Some(dot) = lhs.rfind('.') {
        let (obj, prop) = (&lhs[..dot], lhs[dot + 1..].trim());
        let obj = obj.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
            .next().unwrap_or("");
        if is_ident(obj) && is_ident(prop) {
            return Some((vec![format!("{obj}.{prop}"), obj.to_string()], rhs, compound));
        }
        return None;
    }
    if lhs.ends_with(']') {
        if let Some(open) = lhs.rfind('[') {
            let obj = lhs[..open].rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
                .next().unwrap_or("");
            if is_ident(obj) {
                return Some((vec![obj.to_string()], rhs, compound));
            }
        }
        return None;
    }
    let lhs = lhs.rsplit(|c: char| c.is_whitespace() || c == ';' || c == ',').next()?.trim();
    if is_ident(lhs) {
        Some((vec![lhs.to_string()], rhs, compound))
    } else { None }
}

/// Taint tracking within one script body + postMessage origin-check
/// detection (CWE-346). Two passes: collect taint (incl. function
/// param/return flow and closure captures), then scan sinks.
pub fn taint_track(origin: &str, code: &str) -> Vec<DomFinding> {
    let mut findings = taint_track_heuristic(origin, code);
    // Real AST pass (oxc): high-confidence structural findings merged
    // in, deduped by line -- an AST finding on a line replaces the
    // heuristic finding for that line (its reason is more precise),
    // heuristic low-confidence leads on other lines are kept.
    if let Some(ast_findings) = crate::ast_dom::ast_taint_track(origin, code) {
        for af in ast_findings {
            findings.retain(|f| !(f.line == af.line && f.script == af.script));
            findings.push(af);
        }
        findings.sort_by_key(|f| f.line);
    }
    // Dedupe identical findings (same script+line+reason) -- AST,
    // heuristic and postMessage passes can overlap on one line.
    let mut seen = std::collections::BTreeSet::new();
    findings.retain(|f| seen.insert(
        (f.script.clone(), f.line, f.confidence.clone(), f.reason.clone())));
    findings
}

/// True when every taint reference on the line (tainted vars and
/// source patterns) sits inside a known sanitizer call, e.g.
/// `el.innerHTML = DOMPurify.sanitize(q)` on the same line as the
/// source that tainted `q`. The old check (`sanitized && !has_source`)
/// flagged exactly that as high when source+sink shared a line.
fn sanitizer_wraps_taint(line: &str, tainted: &BTreeSet<String>) -> bool {
    // sanitizer call spans (start..matching close paren)
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for san in SANITIZERS {
        let mut from = 0;
        while let Some(rel) = line[from..].find(san) {
            let start = from + rel;
            if let Some(open_rel) = line[start..].find('(') {
                let open = start + open_rel;
                let mut depth = 0i32;
                let mut end = line.len();
                for (i, c) in line[open..].char_indices() {
                    match c {
                        '(' => depth += 1,
                        ')' => { depth -= 1; if depth == 0 { end = open + i; break; } }
                        _ => {}
                    }
                }
                spans.push((start, end));
            }
            from = start + san.len();
        }
    }
    if spans.is_empty() { return false; }
    let inside = |pos: usize| spans.iter().any(|(a, b)| pos >= *a && pos <= *b);
    // any tainted var / source outside a sanitizer span?
    for v in tainted {
        let mut from = 0;
        while let Some(rel) = line[from..].find(v.as_str()) {
            let pos = from + rel;
            // assignment target `q = ...` is a definition, not a use
            let after = line[pos + v.len()..].trim_start();
            if !inside(pos) && !after.starts_with('=') {
                // only count word-boundary uses for plain idents
                if v.contains('.') || word_in(&line[pos..], v) {
                    return false;
                }
            }
            from = pos + v.len();
        }
    }
    for src in SOURCE_PATTERNS {
        let mut from = 0;
        while let Some(rel) = line[from..].find(src) {
            let pos = from + rel;
            if !inside(pos) {
                // source feeding a variable that is then sanitized is
                // fine; source directly in the sink expression is not.
                // Heuristic: source after the sink marker = direct.
                let sink_pos = SINK_PATTERNS.iter()
                    .filter_map(|p| line.find(p)).min().unwrap_or(usize::MAX);
                if pos > sink_pos { return false; }
            }
            from = pos + src.len();
        }
    }
    true
}

fn taint_track_heuristic(origin: &str, code: &str) -> Vec<DomFinding> {
    // Tokenizer pass: comments / string contents / regex literals are
    // blanked (same length + line numbers), template ${} kept as code.
    let original = code;
    let stripped = strip_non_code(code);
    let code = stripped.as_str();
    let funcs = collect_functions(code);
    let mut stmts: Vec<(usize, String)> = Vec::new();
    for (line, stmt) in split_statements(code) {
        for part in split_declarators(&stmt) {
            stmts.push((line, part));
        }
    }
    let mut tainted: BTreeSet<String> = BTreeSet::new();
    // function params tainted at some call site (for sink-in-function)
    let mut param_tainted: BTreeSet<(String, String)> = BTreeSet::new();
    // iterate to fixpoint (closures may capture vars tainted later)
    for _ in 0..4 {
        let before = (tainted.len(), param_tainted.len());
        for (_, stmt) in &stmts {
            if let Some((targets, rhs, compound)) = assignment(stmt) {
                // skip function-definition assignments (body handled via funcs)
                if rhs.trim_start().starts_with("function") || rhs.contains("=>") {
                    continue;
                }
                if expr_tainted(&rhs, &tainted, &funcs, 0) {
                    for t in targets { tainted.insert(t); }
                } else if !compound {
                    for t in &targets { tainted.remove(t); }
                }
            }
            // container mutation: a.push(x) / a.unshift(x) / o.set(k, x)
            for (name, args) in calls_in(stmt) {
                if matches!(name.as_str(), "push" | "unshift" | "add" | "set" | "append") {
                    if args.iter().any(|a| expr_tainted(a, &tainted, &funcs, 0)) {
                        if let Some(obj) = stmt.split(&format!(".{name}(")).next()
                            .and_then(|b| b.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$')).next()) {
                            if is_ident(obj) { tainted.insert(obj.to_string()); }
                        }
                    }
                }
                // call-site param taint for known functions
                if let Some(f) = funcs.iter().find(|f| f.name == name) {
                    for (param, arg) in f.params.iter().zip(args.iter()) {
                        if expr_tainted(arg, &tainted, &funcs, 0) {
                            param_tainted.insert((f.name.clone(), param.clone()));
                        }
                    }
                }
            }
        }
        if (tainted.len(), param_tainted.len()) == before { break; }
    }

    let original_lines: Vec<&str> = original.lines().collect();
    let mut findings = Vec::new();
    // Sink scan per STATEMENT, not per line: minified code puts
    // `const q = location.search...; el.innerHTML = '<b>hi</b>';
    // el.textContent = q;` on one line -- line-level source+sink
    // co-occurrence flagged that safe pattern high (FP).
    for (line_no, stmt) in &stmts {
        let idx = line_no - 1;
        let line: &str = stmt;
        let has_sink = SINK_PATTERNS.iter().any(|s| line.contains(s))
            || ((line.contains("setTimeout(") || line.contains("setInterval("))
                && (line.contains('"') || line.contains('\'')));
        if !has_sink { continue; }
        // which function (if any) encloses this line?
        let line_off: usize = code.lines().take(idx).map(|l| l.len() + 1).sum();
        let line_end = line_off + code.lines().nth(idx).map_or(0, |l| l.len());
        // overlap, not containment: `export function show(v){ sink }`
        // has the sink on the same line the function starts on
        let enclosing: Vec<&FuncDef> = funcs.iter()
            .filter(|f| line_off <= f.end && line_end >= f.start).collect();
        let sanitized = SANITIZERS.iter().any(|s| line.contains(s));
        let has_source = SOURCE_PATTERNS.iter().any(|s| line.contains(s));
        let used: Vec<&String> = tainted.iter()
            .filter(|v| if v.contains('.') { line.contains(v.as_str()) } else { word_in(line, v) })
            .collect();
        let param_hit: Vec<String> = enclosing.iter().flat_map(|f| {
            f.params.iter()
                .filter(|p| param_tainted.contains(&(f.name.clone(), (*p).clone()))
                    && word_in(line, p))
                .map(|p| format!("{}({})", f.name, p)).collect::<Vec<_>>()
        }).collect();
        let closure_hit = !enclosing.is_empty() && !used.is_empty();
        let (confidence, reason) = if sanitized
            && (!has_source || sanitizer_wraps_taint(line, &tainted)) {
            ("low", "sink value passes through a known sanitizer -- verify it is applied correctly".to_string())
        } else if has_source {
            ("high", "source and sink on same line".to_string())
        } else if !param_hit.is_empty() {
            ("high", format!("tainted argument flows into function parameter(s) {param_hit:?} reaching sink"))
        } else if closure_hit {
            ("high", format!("closure captures tainted variable(s) {used:?} reaching sink"))
        } else if !used.is_empty() {
            ("high", format!("tainted variable(s) {used:?} reach sink (concat/template/member/function flow tracked)"))
        } else {
            ("low", "sink only, no tracked taint reaches it here -- check manually".into())
        };
        findings.push(DomFinding {
            script: origin.into(),
            line: idx + 1,
            code: original_lines.get(idx).copied().unwrap_or(line)
                .trim().chars().take(200).collect(),
            confidence: confidence.into(),
            reason,
        });
    }
    // postMessage handler using event.data without event.origin check
    // (original text: the 'message' event name is a string literal,
    // which the tokenizer blanks)
    let code = original;
    let mut search = 0;
    while let Some(rel) = code[search..].find("addEventListener") {
        let start = search + rel;
        let window_end = (start + 1000).min(code.len());
        let window = &code[start..window_end];
        if window.contains("message") {
            let param = {
                // handler shapes: function(e){}, (e)=>{}, e=>{},
                // async e=>{} -- the arrow-without-parens form used
                // to fall back to "event" and miss `e.data` entirely.
                let p = (|| -> Option<String> {
                    let open = window.find('(')?;
                    let after_comma = window[open..].find(',')? + open;
                    let rest = window[after_comma + 1..].trim_start();
                    let rest = rest.strip_prefix("async ").unwrap_or(rest).trim_start();
                    if let Some(stripped) = rest.strip_prefix("function") {
                        let hopen = stripped.find('(')?;
                        let hclose = stripped[hopen..].find(')')? + hopen;
                        let p = stripped[hopen + 1..hclose]
                            .split(',').next()?.trim().to_string();
                        return if is_ident(&p) { Some(p) } else { None };
                    }
                    if rest.starts_with('(') {
                        let hclose = rest.find(')')?;
                        let p = rest[1..hclose].split(',').next()?
                            .trim().to_string();
                        return if is_ident(&p) { Some(p) } else { None };
                    }
                    // bare arrow param: ident =>
                    let ident: String = rest.chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
                        .collect();
                    if is_ident(&ident)
                        && rest[ident.len()..].trim_start().starts_with("=>") {
                        return Some(ident);
                    }
                    None
                })();
                p.unwrap_or_else(|| "event".into())
            };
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

/// Cross-file taint tracking: analyse inline + external scripts of one
/// page together, so a function/variable defined in one file and used
/// at a sink in another is followed. Findings keep the origin of the
/// script containing the sink line (line offsets are mapped back).
pub fn taint_track_multi(scripts: &[(String, String)]) -> Vec<DomFinding> {
    if scripts.len() == 1 {
        return taint_track(&scripts[0].0, &scripts[0].1);
    }
    // Concatenate with a marker comment line per script; remember the
    // combined-line range each script occupies to restore attribution.
    let mut combined = String::new();
    let mut ranges: Vec<(usize, usize, String)> = Vec::new(); // (start_line, end_line, origin) 1-based in combined
    let mut line = 1usize;
    for (origin, code) in scripts {
        combined.push_str(&format!("/* xssferret-file: {origin} */\n"));
        line += 1;
        let start = line;
        combined.push_str(code);
        if !code.ends_with('\n') { combined.push('\n'); }
        line += code.matches('\n').count() + usize::from(!code.ends_with('\n'));
        ranges.push((start, line - 1, origin.clone()));
        combined.push_str(";\n");
        line += 1;
    }
    let mut findings = taint_track("cross-file", &combined);
    for f in &mut findings {
        if let Some((start, _, origin)) = ranges.iter()
            .find(|(s, e, _)| f.line >= *s && f.line <= *e)
        {
            f.line = f.line - start + 1;
            f.script = origin.clone();
        }
    }
    findings
}

/// Inline event-handler attributes containing source+sink.
pub fn event_handler_scan(body: &str) -> Vec<DomFinding> {
    let mut findings = Vec::new();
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

/// Dynamic `import("...")` / `import ... from "..."` chunk paths in a
/// script, so lazily-loaded code can be fetched and taint-tracked too
/// (SPA route chunks are where sinks usually live).
pub fn dynamic_imports(code: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut push = |s: &str| {
        let s = s.trim();
        if !s.is_empty() && s.len() < 300 && !out.contains(&s.to_string()) {
            out.push(s.to_string());
        }
    };
    // import("...") / import('...') / import(`...`)
    let mut pos = 0;
    while let Some(rel) = code[pos..].find("import") {
        let start = pos + rel + 6;
        let rest = code[start..].trim_start();
        if let Some(inner) = rest.strip_prefix('(') {
            let inner = inner.trim_start();
            if let Some(q) = inner.chars().next().filter(|c| matches!(c, '"' | '\'' | '`')) {
                if let Some(end) = inner[1..].find(q) {
                    push(&inner[1..1 + end]);
                }
            }
        } else if rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '{' || c == '*') {
            // static: import x from "..." (same statement only)
            let stmt = rest.split(';').next().unwrap_or("");
            if let Some(f) = stmt.find("from") {
                let after = stmt[f + 4..].trim_start();
                if let Some(q) = after.chars().next().filter(|c| matches!(c, '"' | '\'')) {
                    if let Some(end) = after[1..].find(q) {
                        push(&after[1..1 + end]);
                    }
                }
            }
        }
        pos = start;
    }
    out
}

/// Framework HTML-binding sinks in page markup / templates:
/// React `dangerouslySetInnerHTML={{__html: expr}}`, Vue `v-html="expr"`,
/// Angular `[innerHTML]="expr"` / `ng-bind-html`, Svelte `{@html expr}`.
/// A dynamic (non-literal) expression is a high-confidence lead: the
/// binding renders raw HTML, so any unsanitized value is XSS. A plain
/// string literal is low. Sanitizer-wrapped expressions are low.
pub fn framework_scan(body: &str) -> Vec<DomFinding> {
    const BINDINGS: &[(&str, &str)] = &[
        ("dangerouslySetInnerHTML", "React dangerouslySetInnerHTML"),
        ("v-html", "Vue v-html"),
        ("[innerHTML]", "Angular [innerHTML] binding"),
        ("ng-bind-html", "AngularJS ng-bind-html"),
        ("{@html", "Svelte {@html}"),
        ("bypassSecurityTrustHtml", "Angular bypassSecurityTrustHtml"),
    ];
    let mut findings = Vec::new();
    for (idx, line) in body.lines().enumerate() {
        for (pat, name) in BINDINGS {
            let Some(at) = line.find(pat) else { continue };
            let after = &line[at + pat.len()..];
            // expression after = / : / whitespace, up to a delimiter
            let expr = after.trim_start_matches(['=', ':', ' ', '{'])
                .trim_start_matches("__html").trim_start_matches([':', ' ']);
            let expr = expr.split(['"', '\'', '}', '<'])
                .next().unwrap_or("").trim();
            // quoted template bindings: v-html="expr" / [innerHTML]='expr'
            let expr = if expr.is_empty() {
                let q = after.find(['"', '\'']);
                match q {
                    Some(qi) => {
                        let rest = &after[qi + 1..];
                        rest.split(after.as_bytes()[qi] as char).next().unwrap_or("").trim()
                    }
                    None => expr,
                }
            } else { expr };
            let sanitized = SANITIZERS.iter().any(|s| line.contains(s));
            let has_source = SOURCE_PATTERNS.iter().any(|s| line.contains(s));
            // a bare identifier/member is a DYNAMIC binding; only a
            // quoted string or number in the template is static
            let is_literal = expr.is_empty()
                || expr.starts_with('\'') || expr.starts_with('"')
                || expr.chars().all(|c| c.is_ascii_digit() || c == '.');
            let (confidence, reason) = if sanitized {
                ("low", format!("{name} with a known sanitizer on the line -- verify it wraps the value"))
            } else if has_source {
                ("high", format!("{name} bound to a user-controllable source on the same line"))
            } else if !is_literal {
                ("high", format!("{name} bound to dynamic expression `{expr}` -- raw HTML rendering; confirm the value is sanitized"))
            } else {
                ("low", format!("{name} with a static-looking value -- check manually"))
            };
            findings.push(DomFinding {
                script: "framework-template".into(),
                line: idx + 1,
                code: line.trim().chars().take(200).collect(),
                confidence: confidence.into(),
                reason,
            });
            break; // one finding per line
        }
    }
    findings
}

/// Static scan of a page body: inline scripts (cross-file together) +
/// inline event handlers. External scripts are fetched by the caller
/// and combined via taint_track_multi.
#[allow(dead_code)]
pub fn static_scan_body(body: &str) -> Vec<DomFinding> {
    let inline: Vec<(String, String)> = extract_scripts(body).into_iter()
        .filter_map(|(origin, code, _)| code.map(|c| (origin, c))).collect();
    let mut findings = taint_track_multi(&inline);
    findings.extend(event_handler_scan(body));
    findings.extend(framework_scan(body));
    findings
}


#[cfg(test)]
mod taint_tests {
    use super::*;
    fn high(code: &str) -> Vec<DomFinding> {
        taint_track("inline", code).into_iter().filter(|f| f.confidence == "high").collect()
    }
    #[test]
    fn literal_innerhtml_same_line_as_source_is_not_high() {
        let code = "const q=new URLSearchParams(location.search).get('q');document.getElementById('o').innerHTML='<b>hi</b>';document.getElementById('o').textContent=q;";
        let f = taint_track("inline", code);
        assert!(f.iter().all(|x| x.confidence != "high"), "{f:?}");
    }

    #[test]
    fn cross_line_and_postmessage() {
        let code = "var h = location.hash;\nvar x = h;\ndocument.getElementById('a').innerHTML = x;\nwindow.addEventListener('message', function(e){ el.innerHTML = e.data; });";
        let f = taint_track("inline", code);
        assert!(f.iter().any(|x| x.confidence == "high"), "{f:?}");
        assert!(f.iter().any(|x| x.reason.contains("CWE-346")), "{f:?}");
    }
    #[test]
    fn function_param_return_and_sink() {
        // return flow
        let code = "function wrap(v){ return '<b>' + v + '</b>'; }\nvar out = wrap(location.hash);\nel.innerHTML = out;";
        assert!(!high(code).is_empty(), "{:?}", taint_track("i", code));
        // param -> sink inside function, tainted at call site
        let code2 = "function show(v){ el.innerHTML = v; }\nshow(location.search);";
        let f = high(code2);
        assert!(f.iter().any(|x| x.reason.contains("parameter") || x.reason.contains("AST taint")), "{f:?}");
        // clean call site stays low
        let code3 = "function show(v){ el.innerHTML = v; }\nshow('hello');";
        assert!(high(code3).is_empty(), "{:?}", taint_track("i", code3));
        // arrow function return
        let code4 = "const id = (v) => v;\nvar y = id(location.hash);\nel.innerHTML = y;";
        assert!(!high(code4).is_empty());
    }
    #[test]
    fn closure_template_concat() {
        let code = "function render(){ el.innerHTML = `<p>${msg}</p>`; }\nvar msg = 'x' + location.hash;\nrender();";
        let f = high(code);
        assert!(f.iter().any(|x| x.reason.contains("closure") || x.reason.contains("AST taint")), "{f:?}");
        let code2 = "var a = location.hash;\nvar b = 'pre';\nb += a;\nel.innerHTML = b;";
        assert!(!high(code2).is_empty());
    }
    #[test]
    fn array_object_destructuring() {
        let code = "var o = {};\no.name = location.hash;\nel.innerHTML = o.name;";
        assert!(!high(code).is_empty(), "{:?}", taint_track("i", code));
        let code2 = "var a = [];\na.push(location.search);\nvar first = a[0];\nel.innerHTML = first;";
        assert!(!high(code2).is_empty(), "{:?}", taint_track("i", code2));
        let code3 = "var o = {v: location.hash};\nconst {v} = o;\nel.innerHTML = v;";
        assert!(!high(code3).is_empty(), "{:?}", taint_track("i", code3));
        let code4 = "var a = [location.hash];\nconst [x] = a;\nel.innerHTML = x;";
        assert!(!high(code4).is_empty());
    }
    #[test]
    fn cross_file_taint() {
        // helper defined in lib.js, sink in app.js
        let scripts = vec![
            ("lib.js".to_string(), "function show(v){ el.innerHTML = v; }\nvar q = location.hash;".to_string()),
            ("app.js".to_string(), "show(q);\nvar out = q;\ndocument.write(out);".to_string()),
        ];
        let f: Vec<_> = taint_track_multi(&scripts).into_iter()
            .filter(|x| x.confidence == "high").collect();
        assert!(!f.is_empty(), "{f:?}");
        assert!(f.iter().all(|x| x.script == "lib.js" || x.script == "app.js"), "{f:?}");
        assert!(f.iter().any(|x| x.script == "app.js"), "{f:?}");
    }
    #[test]
    fn framework_sinks_and_dynamic_imports() {
        // React: tainted var into __html
        let code = "var h = location.hash;\nconst el = <div dangerouslySetInnerHTML={{__html: h}} />;";
        assert!(!high(code).is_empty(), "{:?}", taint_track("i", code));
        // Vue router source into v-html (template line via framework_scan)
        let body = "<div v-html=\"route.query.q\"></div>\n<div v-html=\"'static'\"></div>\n<p [innerHTML]=\"userBio\"></p>\n{@html commentHtml}";
        let f = framework_scan(body);
        assert_eq!(f.len(), 4, "{f:?}");
        assert_eq!(f.iter().filter(|x| x.confidence == "high").count(), 3, "{f:?}");
        // sanitized binding stays low
        let body2 = "<div v-html=\"DOMPurify.sanitize(userBio)\"></div>";
        assert!(framework_scan(body2).iter().all(|x| x.confidence == "low"));
        // dynamic + static imports
        let js = "const m = await import('./chunk-admin.js');\nimport helper from \"./helper.js\";\nimport(\"/static/lazy.js\").then(x => x.show(location.hash));";
        let imps = dynamic_imports(js);
        assert!(imps.contains(&"./chunk-admin.js".to_string()), "{imps:?}");
        assert!(imps.contains(&"./helper.js".to_string()), "{imps:?}");
        assert!(imps.contains(&"/static/lazy.js".to_string()), "{imps:?}");
    }
    #[test]
    fn tokenizer_ignores_comments_strings_regex() {
        // sink/source only inside comment, string and regex: no high
        let code = "// el.innerHTML = location.hash;\nconst s = \"el.innerHTML = location.hash\";\nconst re = /innerHTML|location\\.hash/;\nconst t = 'a;b'; el.textContent = t;";
        assert!(high(code).is_empty(), "{:?}", taint_track("i", code));
        // division is not a regex; real flow after it still tracked
        let code2 = "var n = total / count / 2;\nvar h = location.hash;\nel.innerHTML = h + n;";
        assert!(!high(code2).is_empty(), "{:?}", taint_track("i", code2));
        // template literal text blanked, ${} expression kept
        let code3 = "var h = location.hash;\nel.innerHTML = `literal innerHTML ${h} end`;";
        assert!(!high(code3).is_empty(), "{:?}", taint_track("i", code3));
        let code4 = "el.innerHTML = `static text only`;";
        assert!(high(code4).is_empty(), "{:?}", taint_track("i", code4));
    }
    #[test]
    fn methods_multideclarator_optional_chain() {
        // class method param -> sink, tainted at call site
        let code = "class V { show(v) { el.innerHTML = v; } }\nnew V().show(location.hash);";
        let f = high(code);
        assert!(f.iter().any(|x| x.reason.contains("parameter") || x.reason.contains("AST taint")), "{f:?}");
        // object method
        let code2 = "const o = { render(v) { el.innerHTML = v; } };\no.render(location.search);";
        assert!(!high(code2).is_empty(), "{:?}", taint_track("i", code2));
        // multi-declarator + optional chaining + ??=
        let code3 = "let a = 'x', b = location?.hash;\nlet c; c ??= b;\nel.innerHTML = c;";
        assert!(!high(code3).is_empty(), "{:?}", taint_track("i", code3));
        // destructured parameter
        let code4 = "function show({msg}) { el.innerHTML = msg; }\nshow({msg: location.hash});";
        assert!(!high(code4).is_empty(), "{:?}", taint_track("i", code4));
        // for-loop header semicolons don't break the statement split
        let code5 = "var h = location.hash;\nfor (let i = 0; i < 3; i++) { el.innerHTML = h; }";
        assert!(!high(code5).is_empty(), "{:?}", taint_track("i", code5));
    }
    #[test]
    fn sanitizer_and_clean_reassignment() {
        let code = "var h = location.hash;\nvar safe = DOMPurify.sanitize(h);\nel.innerHTML = safe;";
        assert!(high(code).is_empty(), "{:?}", taint_track("i", code));
        let code2 = "var h = location.hash;\nh = 'constant';\nel.innerHTML = h;";
        assert!(high(code2).is_empty(), "{:?}", taint_track("i", code2));
    }
}
