//! Reflection context detection + payload landing analysis.
//!
//! Accuracy model (v0.11): a payload reflecting *verbatim* is not
//! enough to call XSS. `<svg onload=...>` inside a quoted attribute
//! value, a `<textarea>`, a comment, a JS string it never breaks out
//! of, or a JSON response is inert. `landing_verdict()` re-classifies
//! the exact spot each payload occurrence landed in (attribute quote
//! state, script string/template/code state, inert RCDATA/raw-text
//! elements, comments, style) and decides whether that payload
//! shape can actually execute from there. Occurrences already
//! present in the baseline response (static examples in docs /
//! comments) are discounted by snippet fingerprint.

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Context {
    Html,
    AttributeDouble,
    AttributeSingle,
    AttributeUnquoted,
    Script,
    Comment,
    UrlAttribute,
    Css,
    Textarea,
    Title,
    Xmp,
    Unknown,
}

impl std::fmt::Display for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Context::Html => "html",
            Context::AttributeDouble => "attribute_double",
            Context::AttributeSingle => "attribute_single",
            Context::AttributeUnquoted => "attribute_unquoted",
            Context::Script => "script",
            Context::Comment => "comment",
            Context::UrlAttribute => "url_attribute",
            Context::Css => "css_context",
            Context::Textarea => "textarea",
            Context::Title => "title",
            Context::Xmp => "xmp",
            Context::Unknown => "unknown",
        };
        write!(f, "{s}")
    }
}

pub struct Reflection {
    pub context: Context,
    pub surviving_chars: Vec<char>,
    pub snippet: String,
}

/// Find every occurrence of `marker`, classify its context, and
/// report which probe chars survived *in order* right after it.
/// The probe is `MARKER<>"'` + backtick; a char counts only at its
/// expected position (encoded/stripped chars shift the sequence).
pub fn analyze(body: &str, marker: &str) -> Vec<Reflection> {
    let mut out = Vec::new();
    let mut start = 0usize;
    while let Some(rel) = body[start..].find(marker) {
        let idx = start + rel;
        let after: Vec<char> = body[idx + marker.len()..].chars().take(5).collect();
        let probe = ['<', '>', '"', '\'', '`'];
        let surviving: Vec<char> = probe.iter().enumerate()
            .filter(|(i, c)| after.get(*i) == Some(c))
            .map(|(_, c)| *c).collect();
        let ctx = classify_at(body, idx).to_context();
        let s = (0..=idx.saturating_sub(60)).rev()
            .find(|x| body.is_char_boundary(*x)).unwrap_or(0);
        let e = (idx + marker.len() + 60).min(body.len());
        let e = (e..=body.len()).find(|x| body.is_char_boundary(*x)).unwrap_or(body.len());
        out.push(Reflection { context: ctx, surviving_chars: surviving,
            snippet: body[s..e].replace('\n', " ") });
        start = idx + marker.len();
    }
    out
}

/// Precise landing spot of an occurrence in the document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Landing {
    Html,
    Tag,
    AttrDouble { url: bool, at_value_start: bool },
    AttrSingle { url: bool, at_value_start: bool },
    AttrUnquoted { url: bool, at_value_start: bool },
    ScriptString(char),
    ScriptTemplate,
    ScriptCode,
    Comment,
    Textarea,
    Title,
    Xmp,
    Style,
}

impl Landing {
    pub fn name(&self) -> &'static str {
        match self {
            Landing::Html => "html",
            Landing::Tag => "tag",
            Landing::AttrDouble { url: true, .. }
            | Landing::AttrSingle { url: true, .. }
            | Landing::AttrUnquoted { url: true, .. } => "url_attribute",
            Landing::AttrDouble { .. } => "attribute_double",
            Landing::AttrSingle { .. } => "attribute_single",
            Landing::AttrUnquoted { .. } => "attribute_unquoted",
            Landing::ScriptString(_) => "script_string",
            Landing::ScriptTemplate => "script_template",
            Landing::ScriptCode => "script_code",
            Landing::Comment => "comment",
            Landing::Textarea => "textarea",
            Landing::Title => "title",
            Landing::Xmp => "xmp",
            Landing::Style => "css_context",
        }
    }
    fn to_context(&self) -> Context {
        match self {
            Landing::Html | Landing::Tag => Context::Html,
            Landing::AttrDouble { url: true, .. }
            | Landing::AttrSingle { url: true, .. }
            | Landing::AttrUnquoted { url: true, .. } => Context::UrlAttribute,
            Landing::AttrDouble { .. } => Context::AttributeDouble,
            Landing::AttrSingle { .. } => Context::AttributeSingle,
            Landing::AttrUnquoted { .. } => Context::AttributeUnquoted,
            Landing::ScriptString(_) | Landing::ScriptTemplate
            | Landing::ScriptCode => Context::Script,
            Landing::Comment => Context::Comment,
            Landing::Textarea => Context::Textarea,
            Landing::Title => Context::Title,
            Landing::Xmp => Context::Xmp,
            Landing::Style => Context::Css,
        }
    }
}

const URL_ATTRS: &[&str] = &["href", "src", "action", "formaction", "xlink:href", "poster", "data"];

/// Content-start offset if `<name>` element is still open at `idx`.
fn unclosed_element(lower: &str, idx: usize, name: &str) -> Option<usize> {
    let before = &lower[..idx];
    let open_pat = format!("<{name}");
    let close_pat = format!("</{name}");
    let mut pos = 0usize;
    let mut open_at: Option<usize> = None;
    loop {
        let next_open = before[pos..].find(&open_pat).map(|r| pos + r);
        let next_close = before[pos..].find(&close_pat).map(|r| pos + r);
        match (next_open, next_close) {
            (Some(o), Some(c)) if c < o => { open_at = None; pos = c + close_pat.len(); }
            (Some(o), _) => {
                let after = before[o + open_pat.len()..].chars().next();
                if matches!(after, Some(c) if c.is_ascii_alphanumeric() || c == '-') {
                    pos = o + open_pat.len();
                    continue;
                }
                match before[o..].find('>') {
                    Some(gt) if o + gt < idx => open_at = Some(o + gt + 1),
                    _ => open_at = None,
                }
                pos = o + open_pat.len();
            }
            (None, Some(c)) => { open_at = None; pos = c + close_pat.len(); }
            (None, None) => break,
        }
    }
    open_at
}

/// JS string/template/code state at `idx` in script content.
/// Approximate lexer: quotes, escapes, comments, template ${}.
fn script_state(body: &str, content_start: usize, idx: usize) -> Landing {
    let b = body[content_start..idx].as_bytes();
    let mut i = 0usize;
    let mut tpl_stack: Vec<i32> = Vec::new();
    // scan a template literal body starting just after '`' or '}'
    // returns true if it ended (closing backtick consumed)
    fn scan_template(b: &[u8], i: &mut usize, stack: &mut Vec<i32>) -> bool {
        loop {
            if *i >= b.len() { return false; }
            if b[*i] == b'\\' { *i += 2; continue; }
            if b[*i] == b'`' { *i += 1; return true; }
            if b[*i] == b'$' && b.get(*i + 1) == Some(&b'{') {
                stack.push(1);
                *i += 2;
                return true; // code state inside ${}
            }
            *i += 1;
        }
    }
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' { i += 1; }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') { i += 1; }
                i = (i + 2).min(b.len());
            }
            b'\'' | b'"' => {
                let q = b[i];
                i += 1;
                while i < b.len() {
                    if b[i] == b'\\' { i += 2; continue; }
                    if b[i] == q || b[i] == b'\n' { break; }
                    i += 1;
                }
                if i >= b.len() { return Landing::ScriptString(q as char); }
                i += 1;
            }
            b'`' => {
                i += 1;
                if !scan_template(b, &mut i, &mut tpl_stack) {
                    return Landing::ScriptTemplate;
                }
            }
            b'{' => {
                if let Some(d) = tpl_stack.last_mut() { *d += 1; }
                i += 1;
            }
            b'}' => {
                let mut resume_tpl = false;
                if let Some(d) = tpl_stack.last_mut() {
                    *d -= 1;
                    if *d == 0 { resume_tpl = true; }
                }
                if resume_tpl {
                    tpl_stack.pop();
                    i += 1;
                    if !scan_template(b, &mut i, &mut tpl_stack) {
                        return Landing::ScriptTemplate;
                    }
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    Landing::ScriptCode
}

/// Classify the exact landing spot of byte offset `idx` in `body`.
pub fn classify_at(body: &str, idx: usize) -> Landing {
    let lower = body.to_ascii_lowercase();
    let idx = idx.min(lower.len());
    let before = &lower[..idx];
    let mut best: Option<(usize, Landing)> = None;
    let mut consider = |start: usize, landing: Landing| {
        if best.as_ref().map_or(true, |(s, _)| start >= *s) {
            best = Some((start, landing));
        }
    };
    if let Some(c) = before.rfind("<!--") {
        if !before[c..].contains("-->") {
            consider(c, Landing::Comment);
        }
    }
    for (name, landing) in [
        ("textarea", Landing::Textarea),
        ("title", Landing::Title),
        ("xmp", Landing::Xmp),
        ("style", Landing::Style),
    ] {
        if let Some(start) = unclosed_element(&lower, idx, name) {
            consider(start, landing);
        }
    }
    if let Some(start) = unclosed_element(&lower, idx, "script") {
        consider(start, script_state(body, start, idx));
    }
    if let Some((_, landing)) = best {
        return landing;
    }
    // Inside a tag? Scan respecting quoted attribute values: a '>'
    // inside value="...&quot;>..." does not close the tag (that
    // naive last-'>' check was an FP source).
    let b = before.as_bytes();
    let mut i = 0usize;
    let mut tag_start: Option<usize> = None;
    let mut quote: Option<u8> = None;
    while i < b.len() {
        match tag_start {
            None => {
                if b[i] == b'<'
                    && b.get(i + 1).map_or(false, |c|
                        c.is_ascii_alphabetic() || *c == b'/' || *c == b'!') {
                    tag_start = Some(i);
                    quote = None;
                }
                i += 1;
            }
            Some(_) => match quote {
                Some(q) => {
                    if b[i] == q { quote = None; }
                    i += 1;
                }
                None => match b[i] {
                    b'"' | b'\'' => { quote = Some(b[i]); i += 1; }
                    b'>' => { tag_start = None; i += 1; }
                    _ => i += 1,
                },
            },
        }
    }
    if let Some(open) = tag_start {
        return classify_in_tag(&before[open..]);
    }
    Landing::Html
}

/// `tag` is lowercased text from '<' up to the occurrence.
fn classify_in_tag(tag: &str) -> Landing {
    let b = tag.as_bytes();
    let mut i = 1usize;
    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'-' || b[i] == b'/') {
        i += 1;
    }
    while i < b.len() {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') { i += 1; }
        if i >= b.len() { return Landing::Tag; }
        let name_start = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'=' && b[i] != b'>' {
            i += 1;
        }
        let cur_attr = &tag[name_start..i];
        while i < b.len() && b[i].is_ascii_whitespace() { i += 1; }
        if i >= b.len() { return Landing::Tag; }
        if b[i] == b'>' { return Landing::Tag; }
        if b[i] != b'=' {
            // boolean attribute; guarantee progress on stray chars
            // (a stored probe value can put '>'/quotes inside the
            // tag text we are handed -- never spin)
            if cur_attr.is_empty() { i += 1; }
            continue;
        }
        i += 1;
        while i < b.len() && b[i].is_ascii_whitespace() { i += 1; }
        let url = URL_ATTRS.contains(&cur_attr);
        if i >= b.len() {
            return Landing::AttrUnquoted { url, at_value_start: true };
        }
        match b[i] {
            b'"' | b'\'' => {
                let q = b[i];
                let val_start = i + 1;
                match tag[val_start..].find(q as char) {
                    Some(end) => { i = val_start + end + 1; }
                    None => {
                        let at_value_start = tag[val_start..].trim().is_empty();
                        return if q == b'"' {
                            Landing::AttrDouble { url, at_value_start }
                        } else {
                            Landing::AttrSingle { url, at_value_start }
                        };
                    }
                }
            }
            _ => {
                let val_start = i;
                while i < b.len() && !b[i].is_ascii_whitespace() { i += 1; }
                if i >= b.len() {
                    return Landing::AttrUnquoted {
                        url, at_value_start: tag[val_start..].trim().is_empty() };
                }
            }
        }
    }
    Landing::Tag
}

fn has_event_handler(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    let b = lower.as_bytes();
    let mut i = 0;
    while i + 2 < b.len() {
        if matches!(b[i], b' ' | b'\t' | b'\n' | b'/') && &lower[i + 1..i + 3] == "on" {
            let mut j = i + 3;
            while j < b.len() && b[j].is_ascii_alphabetic() { j += 1; }
            let mut k = j;
            while k < b.len() && b[k] == b' ' { k += 1; }
            if j > i + 3 && k < b.len() && b[k] == b'=' {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Tag that can execute in HTML content: <script>, tag with event
/// handler, iframe srcdoc/javascript:. Bare <svg>/<img> cannot.
pub fn has_executable_tag(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    if lower.contains("<script") { return true; }
    if has_event_handler(s) && lower.contains('<') { return true; }
    if lower.contains("<iframe")
        && (lower.contains("srcdoc") || lower.contains("javascript:")) {
        return true;
    }
    false
}

fn has_js_call(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    ["alert(", "alert`", "confirm(", "prompt(", "fetch(", "eval(",
     "import(", "document.", "location", "window.", "print("]
        .iter().any(|p| lower.contains(p))
}

fn is_js_uri(s: &str) -> bool {
    let t: String = s.trim_start().chars()
        .filter(|c| !c.is_ascii_whitespace() && !c.is_control())
        .collect::<String>().to_ascii_lowercase();
    t.starts_with("javascript:") || t.starts_with("vbscript:")
        || t.starts_with("data:text/html")
}

fn attr_breakout_executes(rest: &str) -> bool {
    if has_event_handler(rest) { return true; }
    if let Some(gt) = rest.find('>') {
        if has_executable_tag(&rest[gt + 1..]) { return true; }
    }
    let lower = rest.to_ascii_lowercase();
    lower.contains("formaction=") && lower.contains("javascript:")
}

fn close_tag_breakout(lower: &str, payload: &str, name: &str) -> bool {
    match lower.find(&format!("</{name}")) {
        Some(p) => payload[p..].find('>')
            .map_or(false, |gt| has_executable_tag(&payload[p + gt + 1..])),
        None => false,
    }
}

/// Can this payload execute from this landing spot?
pub fn payload_executable(landing: &Landing, payload: &str) -> bool {
    let lower = payload.to_ascii_lowercase();
    match landing {
        Landing::Html => has_executable_tag(payload),
        Landing::Tag => has_event_handler(payload)
            || payload.find('>')
                .map_or(false, |gt| has_executable_tag(&payload[gt + 1..])),
        Landing::AttrDouble { url, at_value_start } => {
            if *url && *at_value_start && is_js_uri(payload) { return true; }
            payload.find('"')
                .map_or(false, |q| attr_breakout_executes(&payload[q + 1..]))
        }
        Landing::AttrSingle { url, at_value_start } => {
            if *url && *at_value_start && is_js_uri(payload) { return true; }
            payload.find('\'')
                .map_or(false, |q| attr_breakout_executes(&payload[q + 1..]))
        }
        Landing::AttrUnquoted { url, at_value_start } => {
            if *url && *at_value_start && is_js_uri(payload) { return true; }
            has_event_handler(payload)
                || payload.find('>')
                    .map_or(false, |gt| has_executable_tag(&payload[gt + 1..]))
        }
        Landing::ScriptString(q) => {
            if let Some(p) = lower.find("</script") {
                return has_executable_tag(&payload[p..]);
            }
            let b = payload.as_bytes();
            let mut i = 0;
            while i < b.len() {
                if b[i] == b'\\' { i += 2; continue; }
                if b[i] == *q as u8 {
                    let rest = payload[i + 1..].trim_start();
                    if rest.is_empty() { return false; }
                    let first = rest.chars().next().unwrap();
                    // `";alert(1)` executes; `"><svg` is a syntax error
                    return matches!(first, ';' | ')' | ',' | ']' | '}' | '+' | '-'
                        | '*' | '/' | '%' | '<' | '>' | '=' | '!' | '&' | '|' | '?' | ':')
                        && has_js_call(rest);
                }
                i += 1;
            }
            false
        }
        Landing::ScriptTemplate => {
            if let Some(p) = lower.find("</script") {
                return has_executable_tag(&payload[p..]);
            }
            if let Some(p) = payload.find("${") {
                if has_js_call(&payload[p..]) { return true; }
            }
            payload.find('`').map_or(false, |q| {
                let rest = payload[q + 1..].trim_start();
                !rest.is_empty()
                    && matches!(rest.chars().next().unwrap(),
                        ';' | ')' | ',' | '+' | '-' | '*' | '/' | '%' | '.')
                    && has_js_call(rest)
            })
        }
        Landing::ScriptCode => {
            if let Some(p) = lower.find("</script") {
                return has_executable_tag(&payload[p..]);
            }
            let t = payload.trim_start();
            if t.starts_with('<') || t.starts_with("${") || t.starts_with("{{") {
                return false;
            }
            // `";alert(1);//` in code position opens an unterminated
            // string (syntax error, no execution) -- string-breakout
            // payloads are only executable from inside a string.
            if t.starts_with("//") || t.starts_with("/*") {
                return false;
            }
            if let Some(q) = t.chars().next().filter(|c| matches!(c, '"' | '\'' | '`')) {
                // balanced string followed by operator+call can run:
                // `"x";alert(1)` -- count unescaped quotes
                let mut n = 0;
                let mut chars = t.chars();
                while let Some(c) = chars.next() {
                    if c == '\\' { chars.next(); }
                    else if c == q { n += 1; }
                }
                if n % 2 == 1 { return false; }
            }
            has_js_call(payload)
        }
        Landing::Comment => payload.find("-->")
            .map_or(false, |p| has_executable_tag(&payload[p + 3..])),
        Landing::Textarea => close_tag_breakout(&lower, payload, "textarea"),
        Landing::Title => close_tag_breakout(&lower, payload, "title"),
        Landing::Xmp => close_tag_breakout(&lower, payload, "xmp"),
        Landing::Style => close_tag_breakout(&lower, payload, "style"),
    }
}

pub struct LandingVerdict {
    pub executable: bool,
    pub landing: Option<Landing>,
    pub reason: String,
    pub occurrences: usize,
    pub baseline_occurrences: usize,
}

fn occurrence_snippet(body: &str, idx: usize, len: usize) -> &str {
    let s = (0..=idx.saturating_sub(40)).rev()
        .find(|x| body.is_char_boundary(*x)).unwrap_or(0);
    let e = (idx + len).min(body.len()); // prefix fingerprint only
    let e = (e..=body.len()).find(|x| body.is_char_boundary(*x)).unwrap_or(body.len());
    &body[s..e]
}

/// Is `payload` in `body` executable XSS, discounting occurrences
/// already present in `baseline` (static examples) by snippet?
pub fn landing_verdict(body: &str, baseline: &str, payload: &str) -> LandingVerdict {
    let mut occurrences = 0usize;
    let mut baseline_occurrences = 0usize;
    let mut first_inert: Option<Landing> = None;
    let mut start = 0usize;
    while let Some(rel) = body[start..].find(payload) {
        let idx = start + rel;
        occurrences += 1;
        let snippet = occurrence_snippet(body, idx, payload.len());
        if !baseline.is_empty() && baseline.contains(snippet) {
            baseline_occurrences += 1;
        } else {
            let landing = classify_at(body, idx);
            // Payload whose first char is backslash-escaped in the
            // document (JSON-encoded JS string: \";alert(1)) did not
            // break out -- the quote is inert inside the string.
            let escaped_first = {
                let mut n = 0;
                let mut j = idx;
                while j > 0 && body.as_bytes()[j - 1] == b'\\' { n += 1; j -= 1; }
                n % 2 == 1
            };
            let effective = if escaped_first
                && matches!(landing, Landing::ScriptString(_)
                    | Landing::ScriptTemplate | Landing::ScriptCode)
                && payload.len() > 1 {
                &payload[1..]
            } else { payload };
            if payload_executable(&landing, effective) {
                return LandingVerdict {
                    executable: true,
                    reason: format!("payload executes from {} landing", landing.name()),
                    landing: Some(landing),
                    occurrences,
                    baseline_occurrences,
                };
            }
            if first_inert.is_none() { first_inert = Some(landing); }
        }
        start = idx + payload.len().max(1);
    }
    let reason = if occurrences == 0 {
        "payload not reflected verbatim".to_string()
    } else if baseline_occurrences == occurrences {
        "payload already present in baseline response (static content), not injected reflection".to_string()
    } else if let Some(l) = &first_inert {
        format!("payload reflected verbatim but inert in {} landing (no breakout)", l.name())
    } else {
        "payload reflected but not executable".to_string()
    };
    LandingVerdict { executable: false, landing: first_inert, reason,
        occurrences, baseline_occurrences }
}

/// How is `payload` reflected? raw | entity_encoded | url_encoded |
/// double_url_encoded | js_unicode | case_mangled | not_reflected.
pub fn reflection_encoding(body: &str, payload: &str) -> &'static str {
    if body.contains(payload) { return "raw"; }
    let entity: String = payload.chars().map(|c| match c {
        '<' => "&lt;".to_string(), '>' => "&gt;".to_string(),
        '"' => "&quot;".to_string(), '\'' => "&#x27;".to_string(),
        '&' => "&amp;".to_string(), _ => c.to_string(),
    }).collect();
    if entity != payload && body.contains(&entity) { return "entity_encoded"; }
    let entity_num: String = payload.chars().map(|c| {
        if "<>\"'`".contains(c) { format!("&#x{:x};", c as u32) } else { c.to_string() }
    }).collect();
    if body.contains(&entity_num) { return "entity_encoded"; }
    let pct = |s: &str| -> String {
        s.bytes().map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' =>
                (b as char).to_string(),
            _ => format!("%{b:02X}"),
        }).collect()
    };
    if body.contains(&pct(payload)) { return "url_encoded"; }
    if body.contains(&pct(&pct(payload))) { return "double_url_encoded"; }
    let uni: String = payload.chars().map(|c| {
        if "<>\"'();".contains(c) { format!("\\u{:04x}", c as u32) } else { c.to_string() }
    }).collect();
    if uni != payload && body.contains(&uni) { return "js_unicode"; }
    if body.to_ascii_lowercase().contains(&payload.to_ascii_lowercase()) {
        return "case_mangled";
    }
    "not_reflected"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verdict(body: &str, payload: &str) -> LandingVerdict {
        landing_verdict(body, "", payload)
    }

    #[test]
    fn attr_value_tag_is_inert_breakout_executes() {
        assert!(!verdict(r#"<input value="<svg onload=alert(1)>">"#, "<svg onload=alert(1)>").executable);
        assert!(verdict(r#"<input value=""><svg onload=alert(1)>">"#, "\"><svg onload=alert(1)>").executable);
        assert!(verdict(r#"<input value="x" onmouseover="alert(1)">"#, "\" onmouseover=\"alert(1)").executable);
        assert!(!verdict(r#"<input value="&quot;><svg onload=alert(1)>">"#, "<svg onload=alert(1)>").executable);
    }

    #[test]
    fn inert_elements_need_breakout() {
        assert!(!verdict("<textarea><svg onload=alert(1)></textarea>", "<svg onload=alert(1)>").executable);
        assert!(verdict("<textarea></textarea><svg onload=alert(1)></textarea>",
            "</textarea><svg onload=alert(1)>").executable);
        assert!(!verdict("<title><svg onload=alert(1)></title>", "<svg onload=alert(1)>").executable);
        assert!(verdict("<title></title><svg onload=alert(1)>", "</title><svg onload=alert(1)>").executable);
        assert!(!verdict("<!-- <svg onload=alert(1)> -->", "<svg onload=alert(1)>").executable);
        assert!(verdict("<!-- --><svg onload=alert(1)> -->", "--><svg onload=alert(1)>").executable);
        assert!(!verdict("<style>.a{color:red}<svg onload=alert(1)></style>", "<svg onload=alert(1)>").executable);
        assert!(verdict("<style>.a{}</style><script>alert(1)</script>",
            "</style><script>alert(1)</script>").executable);
    }

    #[test]
    fn script_string_vs_code() {
        assert!(!verdict(r#"<script>var x="<svg onload=alert(1)>";</script>"#, "<svg onload=alert(1)>").executable);
        assert!(!verdict(r#"<script>var x=""'><svg onload=alert(1)>";</script>"#, "\"'><svg onload=alert(1)>").executable);
        assert!(verdict(r#"<script>var x="";alert(1);//";</script>"#, "\";alert(1);//").executable);
        assert!(verdict(r#"<script>var x="</script><svg onload=alert(1)>";</script>"#,
            "</script><svg onload=alert(1)>").executable);
        assert!(!verdict(r#"<script>var x=<svg onload=alert(1)>;</script>"#, "<svg onload=alert(1)>").executable);
        assert!(verdict(r#"<script>var x="";alert(1);//;</script>"#, "\";alert(1);//").executable);
        assert!(verdict("<script>var x=`${alert(1)}`;</script>", "${alert(1)}").executable);
        assert!(!verdict("<script>var x=`<svg onload=alert(1)>`;</script>", "<svg onload=alert(1)>").executable);
    }

    #[test]
    fn json_escaped_quote_in_script_string_is_inert() {
        // var x="\";alert(1);//";  (JSON-encoded reflection)
        let body = r#"<script>var x="\";alert(1);//";</script>"#;
        assert!(!verdict(body, "\";alert(1);//").executable);
    }

    #[test]
    fn classify_in_tag_never_spins_on_stray_gt() {
        let body = "<input value=\"x<>\"'`\"><input value=\"PAYLOAD\">";
        let idx = body.find("PAYLOAD").unwrap();
        let _ = classify_at(body, idx);
    }

    #[test]
    fn baseline_static_payload_discounted() {
        let baseline = "<!-- example: <svg onload=alert(1)> --><div>test</div>";
        let body = "<!-- example: <svg onload=alert(1)> --><div>&lt;svg&gt;</div>";
        let v = landing_verdict(body, baseline, "<svg onload=alert(1)>");
        assert!(!v.executable);
        assert_eq!(v.baseline_occurrences, 1);
        let body2 = format!("{baseline}<div><svg onload=alert(1)></div>");
        assert!(landing_verdict(&body2, baseline, "<svg onload=alert(1)>").executable);
    }

    #[test]
    fn url_attr_javascript_uri() {
        assert!(verdict(r#"<a href="javascript:alert(1)">x</a>"#, "javascript:alert(1)").executable);
        assert!(!verdict(r#"<a href="/go?u=javascript:alert(1)">x</a>"#, "javascript:alert(1)").executable);
    }

    #[test]
    fn encoding_detection() {
        assert_eq!(reflection_encoding("<div>&lt;svg&gt;</div>", "<svg>"), "entity_encoded");
        assert_eq!(reflection_encoding("<div>%3Csvg%3E</div>", "<svg>"), "url_encoded");
        assert_eq!(reflection_encoding("<div><svg></div>", "<svg>"), "raw");
        assert_eq!(reflection_encoding("<div>hi</div>", "<svg>"), "not_reflected");
    }

    #[test]
    fn probe_surviving_chars_positional() {
        let r = analyze("<div>xsshunter7391<>\"'`</div>", "xsshunter7391");
        assert_eq!(r[0].surviving_chars, vec!['<', '>', '"', '\'', '`']);
        let r = analyze("<div>xsshunter7391<>&quot;'`</div>", "xsshunter7391");
        assert_eq!(r[0].surviving_chars, vec!['<', '>']);
        assert_eq!(analyze("<textarea>xsshunter7391</textarea>", "xsshunter7391")[0].context,
            Context::Textarea);
    }
}
