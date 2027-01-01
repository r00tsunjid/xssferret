//! Reflection context detection: where in the HTML did our marker land?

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

/// Find every occurrence of `marker` in `body`, classify its context,
/// and report which of < > " ' ` survived right after the marker.
pub fn analyze(body: &str, marker: &str) -> Vec<Reflection> {
    let mut out = Vec::new();
    let lower = body.to_ascii_lowercase();
    let mut start = 0usize;
    while let Some(rel) = body[start..].find(marker) {
        let idx = start + rel;
        let after = &body[idx + marker.len()..];
        let surviving: Vec<char> = "<>\"'`"
            .chars()
            .filter(|c| after.starts_with(&format!("{c}")) || {
                // chars were sent in order <>\"'` right after marker;
                // check the first 5 chars after marker
                after.chars().take(5).any(|a| a == *c)
            })
            .collect();
        let ctx = classify(&lower, idx);
        let s = idx.saturating_sub(60);
        let e = (idx + marker.len() + 60).min(body.len());
        let snippet = body[s..e].replace('\n', " ");
        out.push(Reflection {
            context: ctx,
            surviving_chars: surviving,
            snippet,
        });
        start = idx + marker.len();
    }
    out
}

fn classify(lower: &str, idx: usize) -> Context {
    let before = &lower[..idx];
    // Inside an HTML comment?
    if let Some(c) = before.rfind("<!--") {
        if before[c..].find("-->").is_none() {
            return Context::Comment;
        }
    }
    // Inside a <script> block?
    if let Some(s) = before.rfind("<script") {
        if before[s..].find("</script").is_none() {
            return Context::Script;
        }
    }
    if let Some(s) = before.rfind("<style") {
        if before[s..].find("</style").is_none() { return Context::Css; }
    }
    // Inside a tag?
    let last_open = before.rfind('<');
    let last_close = before.rfind('>');
    if let Some(open) = last_open {
        if last_close.map_or(true, |c| open > c) {
            let tag = &before[open..];
            // URL-bearing attribute?
            for attr in ["href=", "src=", "action=", "formaction="] {
                if let Some(p) = tag.rfind(attr) {
                    let val = &tag[p + attr.len()..];
                    if !val.contains('"') && !val.contains('\'') || val.len() < 2 {
                        return Context::UrlAttribute;
                    }
                }
            }
            // Quoted attribute value still open?
            let dq = tag.matches('"').count();
            let sq = tag.matches('\'').count();
            if dq % 2 == 1 {
                return Context::AttributeDouble;
            }
            if sq % 2 == 1 {
                return Context::AttributeSingle;
            }
            if tag.contains('=') {
                return Context::AttributeUnquoted;
            }
            return Context::Html;
        }
    }
    Context::Html
}
