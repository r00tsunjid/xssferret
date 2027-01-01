//! WAF/CDN fingerprinting from response headers, cookies and body.

pub fn detect(headers: &[(String, String)], body: &str, status: u16) -> Option<String> {
    let has_header = |names: &[&str]| {
        headers
            .iter()
            .any(|(k, _)| names.iter().any(|n| k.eq_ignore_ascii_case(n)))
    };
    let cookies: String = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| v.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(" ");
    let sample: String = body.chars().take(2000).collect::<String>().to_ascii_lowercase();
    let sigs: &[(&str, &[&str], &[&str], &[&str])] = &[
        ("Cloudflare", &["cf-ray", "cf-mitigated"], &["__cfduid", "cf_clearance"], &["attention required", "cloudflare"]),
        ("Akamai", &["akamai-ghost-ip", "x-akamai-transformed"], &[], &["akamai"]),
        ("Sucuri", &["x-sucuri-id", "x-sucuri-cache"], &[], &["sucuri website firewall"]),
        ("Imperva/Incapsula", &["x-iinfo"], &["incap_ses", "visid_incap"], &["incapsula"]),
        ("AWS WAF", &["x-amzn-requestid", "x-amzn-waf-action"], &[], &[]),
        ("ModSecurity", &[], &[], &["mod_security", "not acceptable"]),
    ];
    for (name, hs, cs, bs) in sigs {
        if has_header(hs)
            || cs.iter().any(|c| cookies.contains(c))
            || bs.iter().any(|b| sample.contains(b))
        {
            return Some(name.to_string());
        }
    }
    if matches!(status, 403 | 406 | 429) && body.len() < 500 {
        return Some("unknown (blocked short response)".into());
    }
    None
}
