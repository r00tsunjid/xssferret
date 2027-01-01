//! Blind XSS: tokenised payload generation (polyglot + DOM-snapshot),
//! on-disk token->label persistence, and a self-hosted callback collector.

use crate::{payloads, ui};
use anyhow::Result;
use serde::Serialize;
use std::collections::BTreeMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const TOKENS_DB: &str = "blind_xss_tokens.json";
pub const HITS_LOG: &str = "blind_xss_hits.jsonl";

#[derive(Serialize)]
pub struct BlindSet {
    pub token: String,
    pub label: String,
    pub payloads: Vec<String>,
    pub also_try_in_headers: Vec<String>,
    pub token_db: String,
}

pub fn generate(callback: &str, label: &str) -> BlindSet {
    let token = payloads::random_marker(12);
    save_token(&token, label, callback);
    BlindSet {
        payloads: payloads::blind_token(callback, &token),
        token,
        label: label.to_string(),
        also_try_in_headers: vec!["User-Agent".into(), "Referer".into(), "X-Forwarded-For".into()],
        token_db: TOKENS_DB.into(),
    }
}

fn save_token(token: &str, label: &str, callback: &str) {
    let mut db: BTreeMap<String, serde_json::Value> = std::fs::read_to_string(TOKENS_DB)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    db.insert(
        token.to_string(),
        serde_json::json!({"label": label, "callback_url": callback,
            "generated_unix": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)}),
    );
    let _ = std::fs::write(TOKENS_DB, serde_json::to_string_pretty(&db).unwrap_or_default());
}

fn lookup_label(path: &str) -> Option<String> {
    let db: BTreeMap<String, serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(TOKENS_DB).ok()?).ok()?;
    db.iter()
        .find(|(tok, _)| path.contains(tok.as_str()))
        .and_then(|(_, v)| v.get("label")?.as_str().map(|s| s.to_string()))
}

/// POST a hit notification to a webhook (Slack/Discord/generic JSON:
/// `text` + `content` fields for chat webhooks, full hit under `hit`).
pub async fn notify_webhook(client: &reqwest::Client, webhook: &str, hit: &serde_json::Value) {
    let label = hit.get("matched_label").and_then(|v| v.as_str()).unwrap_or("-");
    let path = hit.get("path").and_then(|v| v.as_str()).unwrap_or("/");
    let text = format!("[xssferret] Blind XSS hit! label={label} path={path}");
    let payload = serde_json::json!({ "text": text, "content": text, "hit": hit });
    match client.post(webhook).header("Content-Type", "application/json").body(payload.to_string())
        .timeout(std::time::Duration::from_secs(10)).send().await {
        Ok(r) if r.status().is_success() => println!("{} webhook notified ({})", ui::tag("*"), r.status()),
        Ok(r) => eprintln!("{} webhook returned {}", ui::e_tag("warn"), r.status()),
        Err(e) => eprintln!("{} webhook notification failed: {e}", ui::e_tag("warn")),
    }
}

fn find_binary(name: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join(name)).find(|p| p.is_file())
}

/// Extract a public tunnel URL from cloudflared/ngrok/localtunnel output.
pub fn tunnel_url_from_line(line: &str) -> Option<String> {
    for token in line.split(|c: char| c.is_whitespace() || c == '"' || c == '|' || c == '=') {
        let token = token.trim_matches(|c| c == ',' || c == ';');
        if (token.starts_with("https://") || token.starts_with("http://"))
            && (token.contains("trycloudflare.com") || token.contains("ngrok")
                || token.contains(".loca.lt"))
        {
            return Some(token.trim_end_matches('/').to_string());
        }
    }
    None
}

/// Tunnel helpers in `--tunnel auto` preference order:
/// (kind, binary name, args template with {port}, install hint).
/// No auto-download: only binaries already on PATH are spawned.
pub fn tunnel_candidates(port: u16) -> Vec<(&'static str, &'static str, Vec<String>, &'static str)> {
    vec![
        ("cloudflared", "cloudflared",
            vec!["tunnel".into(), "--url".into(), format!("http://localhost:{port}")],
            "install: https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/ (or: winget install Cloudflare.cloudflared / brew install cloudflared)"),
        ("ngrok", "ngrok",
            vec!["http".into(), port.to_string(), "--log=stdout".into()],
            "install: https://ngrok.com/download (or: winget install ngrok.ngrok / brew install ngrok), then `ngrok config add-authtoken <token>`"),
        ("localtunnel", "lt",
            vec!["--port".into(), port.to_string()],
            "install: npm install -g localtunnel (provides the `lt` binary)"),
    ]
}

/// Spawn a tunnel helper exposing the local collector, printing the
/// public callback URL when it appears. `kind` is `cloudflared`,
/// `ngrok`, `localtunnel`, or `auto` (try each installed helper in
/// that order). Nothing is downloaded: a missing binary prints
/// install instructions and the collector still runs locally.
pub fn spawn_tunnel(kind: &str, port: u16) -> Option<tokio::process::Child> {
    let candidates = tunnel_candidates(port);
    let wanted: Vec<_> = if kind == "auto" {
        candidates.iter().collect()
    } else {
        candidates.iter().filter(|(k, _, _, _)| *k == kind).collect()
    };
    if wanted.is_empty() {
        eprintln!("{} unknown --tunnel '{kind}' (use auto, cloudflared, ngrok or localtunnel); collector runs without a tunnel",
            ui::e_tag("warn"));
        return None;
    }
    for (name, bin_name, args, install) in &wanted {
        let Some(bin) = find_binary(bin_name) else {
            if kind != "auto" {
                eprintln!("{} --tunnel {kind}: '{bin_name}' not found on PATH.", ui::e_tag("warn"));
                eprintln!("  {install}");
                eprintln!("  then re-run, or expose manually: {bin_name} {} -- collector keeps running locally on port {port}",
                    args.join(" "));
            }
            continue;
        };
        if kind == "auto" {
            println!("{} --tunnel auto: using {name} ({})", ui::tag("*"), bin.display());
        }
        println!("{} starting tunnel: {} {}", ui::tag("*"), bin.display(), args.join(" "));
        match tokio::process::Command::new(&bin).args(args)
            .stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped())
            .kill_on_drop(true).spawn()
        {
            Ok(mut child) => {
                for stream in [child.stdout.take().map(|s| Box::new(s) as Box<dyn tokio::io::AsyncRead + Unpin + Send>),
                               child.stderr.take().map(|s| Box::new(s) as Box<dyn tokio::io::AsyncRead + Unpin + Send>)]
                    .into_iter().flatten()
                {
                    tokio::spawn(async move {
                        use tokio::io::AsyncBufReadExt;
                        let mut lines = tokio::io::BufReader::new(stream).lines();
                        let mut announced = false;
                        while let Ok(Some(line)) = lines.next_line().await {
                            if !announced {
                                if let Some(url) = tunnel_url_from_line(&line) {
                                    println!("{} tunnel up: {}", ui::tag("+"), ui::cyan(&url));
                                    println!("{} use as blind callback: xssferret blind --callback {url} --label <field>", ui::tag("+"));
                                    announced = true;
                                }
                            }
                        }
                    });
                }
                return Some(child);
            }
            Err(e) => {
                eprintln!("{} could not start {bin_name}: {e}{}", ui::e_tag("warn"),
                    if kind == "auto" { "; trying the next tunnel helper" }
                    else { "; collector runs without a tunnel" });
                continue;
            }
        }
    }
    if kind == "auto" {
        eprintln!("{} --tunnel auto: no tunnel helper found on PATH (tried cloudflared, ngrok, lt/localtunnel).",
            ui::e_tag("warn"));
        for (_, _, _, install) in &candidates {
            eprintln!("  {install}");
        }
        eprintln!("  collector keeps running locally on port {port}; expose it with any tunnel and use that URL as the callback");
    }
    None
}


/// Extract an interact.sh / oast payload domain from a line of
/// `interactsh-client` output, e.g. `c123.oast.site`.
pub fn oob_payload_domain(line: &str) -> Option<String> {
    for token in line.split(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '[' || c == ']') {
        let token = token.trim_matches(|c| c == ',' || c == ';' || c == ':')
            .trim_start_matches("https://").trim_start_matches("http://")
            .trim_end_matches('/');
        let lower = token.to_ascii_lowercase();
        if (lower.contains(".oast.") || lower.ends_with(".interact.sh")
            || lower.contains(".interact.sh"))
            && lower.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
            && lower.contains('.')
        {
            return Some(lower);
        }
    }
    None
}

/// Does a line look like an interactsh interaction record (JSON with
/// protocol / unique-id / raw-request fields)?
pub fn is_oob_interaction_line(line: &str) -> bool {
    let l = line.to_ascii_lowercase();
    (l.contains("\"protocol\"") || l.contains("protocol:")
        || l.contains("\"unique-id\"") || l.contains("unique id")
        || l.contains("\"raw-request\"") || l.contains("interaction"))
        && (l.contains("http") || l.contains("dns") || l.contains("smtp")
            || l.contains("ldap") || l.contains("interaction"))
}

/// Split an OOB poll response body into individual entries: JSON
/// array elements, JSON-lines, or plain lines. Each entry is a
/// stable string used for dedupe across polls.
pub fn oob_entries(body: &str) -> Vec<String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
        match &v {
            serde_json::Value::Array(items) => {
                return items.iter().map(|i| i.to_string()).collect();
            }
            serde_json::Value::Object(map) => {
                for key in ["data", "interactions", "hits", "results", "items"] {
                    if let Some(serde_json::Value::Array(items)) = map.get(key) {
                        return items.iter().map(|i| i.to_string()).collect();
                    }
                }
                return vec![v.to_string()];
            }
            _ => return vec![v.to_string()],
        }
    }
    trimmed.lines().map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty()).collect()
}

fn record_oob_hit(entry: &str, source: &str) -> serde_json::Value {
    let label = lookup_label(entry);
    let hit = serde_json::json!({
        "time_unix": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        "path": format!("oob:{source}"),
        "matched_label": label,
        "body": entry.chars().take(5000).collect::<String>(),
        "source": source,
    });
    println!("{} OOB interaction via {source}{}: {}",
        ui::tag("HIT"),
        label.as_ref().map(|l| format!(" (label: {l})")).unwrap_or_default(),
        entry.chars().take(200).collect::<String>());
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(HITS_LOG) {
        let _ = writeln!(f, "{hit}");
    }
    hit
}

/// `--oob-poll` helper. Two modes:
///   * `interactsh` (or `interact.sh`): spawn the official
///     `interactsh-client` binary if installed (nothing is
///     downloaded -- the interact.sh protocol needs RSA/AES client
///     crypto, so we drive the real client instead of reimplementing
///     it), print its payload domain for use as `--blind` callback,
///     and log/webhook every interaction it reports.
///   * an `https://...` URL: poll that endpoint every `interval`
///     seconds (JSON array / {data:[...]} / JSON-lines / text),
///     dedupe entries across polls, log + webhook new ones. Works
///     with self-hosted OOB servers / webhook inboxes that expose a
///     poll endpoint. Optional bearer token from a named env var.
pub async fn oob_poll(target: &str, interval_secs: u64,
                      token_env: Option<&str>, webhook: Option<String>) {
    let client = reqwest::Client::new();
    if target == "interactsh" || target == "interact.sh" {
        spawn_interactsh_client(webhook).await;
        return;
    }
    let token = token_env.and_then(|name| match std::env::var(name) {
        Ok(v) if !v.is_empty() => Some(v),
        _ => {
            eprintln!("{} --oob-token-env {name}: env var not set/empty; polling without auth",
                ui::e_tag("warn"));
            None
        }
    });
    println!("{} OOB polling {} every {}s (new entries -> {HITS_LOG})",
        ui::tag("*"), target, interval_secs.max(1));
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    loop {
        let mut req = client.get(target)
            .timeout(std::time::Duration::from_secs(20));
        if let Some(tok) = &token {
            req = req.header("Authorization", format!("Bearer {tok}"));
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                let body = resp.text().await.unwrap_or_default();
                for entry in oob_entries(&body) {
                    if seen.insert(entry.clone()) {
                        let hit = record_oob_hit(&entry, "oob-poll");
                        if let Some(w) = &webhook {
                            notify_webhook(&client, w, &hit).await;
                        }
                    }
                }
            }
            Ok(resp) => eprintln!("{} OOB poll {} returned {}",
                ui::e_tag("warn"), target, resp.status()),
            Err(e) => eprintln!("{} OOB poll failed: {e}", ui::e_tag("warn")),
        }
        tokio::time::sleep(std::time::Duration::from_secs(interval_secs.max(1))).await;
    }
}

async fn spawn_interactsh_client(webhook: Option<String>) {
    let Some(bin) = find_binary("interactsh-client") else {
        eprintln!("{} --oob-poll interactsh: 'interactsh-client' not found on PATH.",
            ui::e_tag("warn"));
        eprintln!("  install: go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest");
        eprintln!("  (or download from https://github.com/projectdiscovery/interactsh/releases)");
        eprintln!("  then re-run; or poll an HTTP OOB endpoint instead: --oob-poll https://your-oob-server/poll");
        eprintln!("  collector keeps running locally meanwhile");
        // keep the task alive so listen() does not treat this as done
        std::future::pending::<()>().await;
        return;
    };
    println!("{} starting interactsh-client: {}", ui::tag("*"), bin.display());
    let mut child = match tokio::process::Command::new(&bin)
        .args(["-json", "-v"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{} could not start interactsh-client: {e}", ui::e_tag("warn"));
            std::future::pending::<()>().await;
            return;
        }
    };
    let client = reqwest::Client::new();
    let mut streams: Vec<Box<dyn tokio::io::AsyncRead + Unpin + Send>> = Vec::new();
    if let Some(s) = child.stdout.take() { streams.push(Box::new(s)); }
    if let Some(s) = child.stderr.take() { streams.push(Box::new(s)); }
    let mut handles = Vec::new();
    for stream in streams {
        let (client, webhook) = (client.clone(), webhook.clone());
        handles.push(tokio::spawn(async move {
            use tokio::io::AsyncBufReadExt;
            let mut lines = tokio::io::BufReader::new(stream).lines();
            let mut announced = false;
            while let Ok(Some(line)) = lines.next_line().await {
                if !announced {
                    if let Some(domain) = oob_payload_domain(&line) {
                        println!("{} interact.sh payload domain: {}",
                            ui::tag("+"), ui::cyan(&domain));
                        println!("{} use as blind callback: xssferret blind --callback https://{domain} --label <field>",
                            ui::tag("+"));
                        announced = true;
                        continue;
                    }
                }
                if is_oob_interaction_line(&line) {
                    let hit = record_oob_hit(&line, "interactsh");
                    if let Some(w) = &webhook {
                        notify_webhook(&client, w, &hit).await;
                    }
                }
            }
        }));
    }
    let _ = child.wait().await;
    for h in handles { h.abort(); }
}

/// Minimal HTTP collector: logs GET/POST hits (with token->label lookup)
/// to blind_xss_hits.jsonl, optionally POSTs each hit to `--webhook`,
/// and replies with a JS no-op. No built-in tunnel: expose it yourself,
/// e.g. `cloudflared tunnel --url http://localhost:8000` or ngrok, and
/// use that public URL as the blind callback.
pub async fn listen(host: &str, port: u16, webhook: Option<String>, tunnel: Option<String>,
                    oob_poll_target: Option<String>, oob_interval: u64,
                    oob_token_env: Option<String>) -> Result<()> {
    let listener = tokio::net::TcpListener::bind((host, port)).await?;
    let client = reqwest::Client::new();
    println!("{} Blind XSS collector listening on {} (hits -> {HITS_LOG}, tokens -> {TOKENS_DB})", ui::tag("*"), ui::bold(&format!("{host}:{port}")));
    if let Some(w) = &webhook { println!("{} webhook notifications -> {w}", ui::tag("*")); }
    // keep the tunnel child alive for the collector's lifetime
    let _tunnel_child = tunnel.as_deref().and_then(|kind| spawn_tunnel(kind, port));
    if let Some(target) = oob_poll_target {
        let webhook = webhook.clone();
        tokio::spawn(async move {
            oob_poll(&target, oob_interval, oob_token_env.as_deref(), webhook).await;
        });
    }
    println!("{} Ctrl+C to stop", ui::dim("[*]"));
    loop {
        let (mut sock, addr) = listener.accept().await?;
        let (client, webhook) = (client.clone(), webhook.clone());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let raw = String::from_utf8_lossy(&buf[..n]).to_string();
            let mut parts = raw.splitn(2, "\r\n\r\n");
            let head = parts.next().unwrap_or("");
            let body = parts.next().unwrap_or("");
            let path = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/")
                .to_string();
            let label = lookup_label(&path);
            let hit = serde_json::json!({
                "time_unix": std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
                "path": path, "client_ip": addr.ip().to_string(),
                "matched_label": label, "body": body.chars().take(5000).collect::<String>(),
                "headers": head.lines().skip(1).collect::<Vec<_>>(),
            });
            println!("{} {} from {}{}", ui::tag("HIT"), hit["path"], addr.ip(),
                label.as_ref().map(|l| format!(" (label: {l})")).unwrap_or_default());
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(HITS_LOG) {
                let _ = writeln!(f, "{hit}");
            }
            if let Some(w) = &webhook {
                notify_webhook(&client, w, &hit).await;
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 5\r\n\r\n// ok")
                .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_tunnel_urls() {
        assert_eq!(
            tunnel_url_from_line("|  https://foo-bar.trycloudflare.com  |").as_deref(),
            Some("https://foo-bar.trycloudflare.com"));
        assert_eq!(
            tunnel_url_from_line(r#"lvl=info msg="started tunnel" url=https://abc.ngrok-free.app"#).as_deref(),
            Some("https://abc.ngrok-free.app"));
        assert!(tunnel_url_from_line("no url here").is_none());
        assert_eq!(
            tunnel_url_from_line("your url is: https://tame-pandas-jump.loca.lt").as_deref(),
            Some("https://tame-pandas-jump.loca.lt"));
        // oob helpers
        assert_eq!(oob_payload_domain("[INF] Listing 1 payload for OOB Testing").as_deref(), None);
        assert_eq!(oob_payload_domain("c8f3k2.oast.site").as_deref(), Some("c8f3k2.oast.site"));
        assert_eq!(oob_payload_domain("https://abc123.interact.sh/").as_deref(),
            Some("abc123.interact.sh"));
        assert!(is_oob_interaction_line(
            r#"{"protocol":"http","unique-id":"c8f3","raw-request":"GET / HTTP/1.1"}"#));
        assert!(!is_oob_interaction_line("[INF] Listing payloads"));
        assert_eq!(oob_entries(r#"[{"a":1},{"b":2}]"#).len(), 2);
        assert_eq!(oob_entries(r#"{"data":[{"a":1}]}"#).len(), 1);
        assert_eq!(oob_entries("line1\nline2\n").len(), 2);
        assert!(oob_entries("").is_empty());
        // auto preference order: cloudflared, ngrok, localtunnel
        let kinds: Vec<&str> = tunnel_candidates(8000).iter().map(|c| c.0).collect();
        assert_eq!(kinds, vec!["cloudflared", "ngrok", "localtunnel"]);
    }
}
