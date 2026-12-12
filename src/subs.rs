use crate::audit::extract_html_title;
use crate::net::{
    build_client, build_default_headers, csv_escape, json_escape, md_escape, send_get_with_retry,
    unescape_json_string, OutputFormat, RateLimiter,
};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Semaphore;

const COMMON_SUBDOMAINS: &[&str] = &[
    "www", "api", "app", "dev", "staging", "test", "admin", "portal", "mail", "webmail", "cdn",
    "static", "assets", "auth", "login", "shop", "store", "docs", "status", "blog", "beta", "v1",
    "v2", "dashboard", "panel", "git", "ci", "media", "files", "support", "help", "mobile", "m",
    "sandbox", "demo", "internal", "sso", "graphql", "webhooks",
];

pub struct SubsConfig {
    pub target: String,
    pub scope: Option<String>,
    pub output: Option<PathBuf>,
    pub format: Option<OutputFormat>,
    pub threads: usize,
    pub timeout_ms: u64,
    pub insecure: bool,
    pub user_agent: Option<String>,
    pub rate: Option<f64>,
    pub retries: usize,
    pub headers: Vec<String>,
    pub cookie: Option<String>,
    pub proxy: Option<String>,
}

#[derive(Clone, Debug)]
pub struct LiveHost {
    pub host: String,
    pub url: String,
    pub ip: Option<String>,
    pub status: u16,
    pub size: usize,
    pub title: Option<String>,
    pub server: Option<String>,
}

impl LiveHost {
    fn to_json_object(&self) -> String {
        let opt = |v: &Option<String>| {
            v.as_deref()
                .map(json_escape)
                .unwrap_or_else(|| "null".to_string())
        };
        format!(
            "  {{\"host\": {}, \"url\": {}, \"ip\": {}, \"status\": {}, \"size\": {}, \"title\": {}, \"server\": {}}}",
            json_escape(&self.host),
            json_escape(&self.url),
            opt(&self.ip),
            self.status,
            self.size,
            opt(&self.title),
            opt(&self.server),
        )
    }
}

pub fn parse_crtsh_names(json_body: &str, domain: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let domain_lower = domain.to_ascii_lowercase();
    let bytes = json_body.as_bytes();

    for key in ["\"name_value\"", "\"common_name\""] {
        let mut idx = 0;
        while let Some(pos) = json_body[idx..].find(key) {
            let mut j = idx + pos + key.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b':' {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'"' {
                    j += 1;
                    let start = j;
                    while j < bytes.len() {
                        if bytes[j] == b'\\' {
                            j += 2;
                            continue;
                        }
                        if bytes[j] == b'"' {
                            break;
                        }
                        j += 1;
                    }
                    if j <= bytes.len() {
                        let decoded = unescape_json_string(&json_body[start..j]);
                        for raw_line in decoded.lines() {
                            let host = raw_line
                                .trim()
                                .trim_start_matches("*.")
                                .trim_end_matches('.')
                                .to_ascii_lowercase();
                            if !host.is_empty()
                                && (host == domain_lower || host.ends_with(&format!(".{domain_lower}")))
                                && !host.contains(' ')
                                && seen.insert(host.clone())
                            {
                                out.push(host);
                            }
                        }
                    }
                }
            }
            idx = j.max(idx + pos + key.len());
        }
    }
    out
}

pub fn filter_by_scope(items: Vec<String>, scope: Option<&str>) -> Vec<String> {
    let Some(pat) = scope.map(str::trim).filter(|s| !s.is_empty()) else {
        return items;
    };
    let pat_lower = pat.to_ascii_lowercase();
    items
        .into_iter()
        .filter(|h| h.to_ascii_lowercase().contains(&pat_lower))
        .collect()
}

pub fn render_subs(hosts: &[LiveHost], fmt: OutputFormat) -> String {
    match fmt {
        OutputFormat::Json => {
            if hosts.is_empty() {
                "[]\n".to_string()
            } else {
                let items = hosts
                    .iter()
                    .map(LiveHost::to_json_object)
                    .collect::<Vec<_>>()
                    .join(",\n");
                format!("[\n{items}\n]\n")
            }
        }
        OutputFormat::Urls => {
            hosts
                .iter()
                .map(|h| h.url.clone())
                .collect::<Vec<_>>()
                .join("\n")
                + if hosts.is_empty() { "" } else { "\n" }
        }
        OutputFormat::Csv => {
            let mut lines = Vec::with_capacity(hosts.len() + 1);
            lines.push("status,size,url,host,ip,title,server".to_string());
            for h in hosts {
                lines.push(format!(
                    "{},{},{},{},{},{},{}",
                    h.status,
                    h.size,
                    csv_escape(&h.url),
                    csv_escape(&h.host),
                    csv_escape(h.ip.as_deref().unwrap_or("")),
                    csv_escape(h.title.as_deref().unwrap_or("")),
                    csv_escape(h.server.as_deref().unwrap_or("")),
                ));
            }
            lines.join("\n") + "\n"
        }
        OutputFormat::Md => {
            let mut out = String::from("# Subdomain & Host Hidup (`ketok`)\n\n");
            out.push_str("| Status | URL | IP | Title | Server |\n");
            out.push_str("|---|---|---|---|---|\n");
            for h in hosts {
                out.push_str(&format!(
                    "| {} | {} | {} | {} | {} |\n",
                    h.status,
                    md_escape(&h.url),
                    md_escape(h.ip.as_deref().unwrap_or("-")),
                    md_escape(h.title.as_deref().unwrap_or("-")),
                    md_escape(h.server.as_deref().unwrap_or("-")),
                ));
            }
            out
        }
        OutputFormat::Text => hosts
            .iter()
            .map(|h| {
                let title = h.title.as_deref().unwrap_or("-");
                let srv = h.server.as_deref().unwrap_or("-");
                format!(
                    "[{}] {} ({} B) [{}] [{}]",
                    h.status, h.url, h.size, title, srv
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
            + if hosts.is_empty() { "" } else { "\n" },
    }
}

pub async fn run_subs(cfg: SubsConfig) -> Result<Vec<LiveHost>, Box<dyn std::error::Error>> {
    let default_headers = build_default_headers(&cfg.headers, cfg.cookie.as_deref())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let client = build_client(
        cfg.timeout_ms,
        cfg.insecure,
        cfg.user_agent.as_deref(),
        true,
        &default_headers,
        cfg.proxy.as_deref(),
    )?;
    let rate_limiter = cfg.rate.and_then(RateLimiter::new);

    let maybe_file = Path::new(&cfg.target);
    let mut candidate_targets: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let is_file_mode = maybe_file.exists();

    if is_file_mode {
        let raw = std::fs::read_to_string(maybe_file)?;
        for line in raw.lines() {
            let item = line.trim();
            if !item.is_empty() && !item.starts_with('#') && seen.insert(item.to_string()) {
                candidate_targets.push(item.to_string());
            }
        }
        eprintln!("probe    : {} ({} host/URL dari file)", maybe_file.display(), candidate_targets.len());
    } else {
        let domain = cfg
            .target
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if domain.is_empty() {
            return Err("domain target tidak valid".into());
        }
        eprintln!("subs     : mencari subdomain untuk {domain} (crt.sh + DNS umum)...");

        if seen.insert(domain.clone()) {
            candidate_targets.push(domain.clone());
        }
        let crt_url = format!("https://crt.sh/?q=%25.{domain}&output=json");
        if let Ok(resp) = send_get_with_retry(&client, &crt_url, None, None, 1).await {
            if resp.status().is_success() {
                let body = resp.text().await.unwrap_or_default();
                let found = parse_crtsh_names(&body, &domain);
                eprintln!("crt.sh   : {} subdomain ditemukan di CT logs", found.len());
                for h in found {
                    if seen.insert(h.clone()) {
                        candidate_targets.push(h);
                    }
                }
            }
        }
        for prefix in COMMON_SUBDOMAINS {
            let sub = format!("{prefix}.{domain}");
            if seen.insert(sub.clone()) {
                candidate_targets.push(sub);
            }
        }
    }

    candidate_targets = filter_by_scope(candidate_targets, cfg.scope.as_deref());
    eprintln!("kandidat : {} target siap dicek DNS & HTTP...", candidate_targets.len());

    let semaphore = Arc::new(Semaphore::new(cfg.threads.max(1)));
    let mut handles = Vec::with_capacity(candidate_targets.len());

    for entry in candidate_targets {
        let semaphore = semaphore.clone();
        let client = client.clone();
        let rate_limiter = rate_limiter.clone();
        let retries = cfg.retries;

        handles.push(tokio::spawn(async move {
            let _permit = semaphore.acquire_owned().await.ok()?;
            let (host_label, probe_urls, ip): (String, Vec<String>, Option<String>) =
                if entry.starts_with("http://") || entry.starts_with("https://") {
                    let host = entry
                        .split("://")
                        .nth(1)
                        .and_then(|r| r.split('/').next())
                        .unwrap_or(&entry)
                        .to_string();
                    (host, vec![entry], None)
                } else {
                    let addr = format!("{entry}:443");
                    let resolved = tokio::net::lookup_host(&addr)
                        .await
                        .ok()
                        .and_then(|mut it| it.next())
                        .map(|sa| sa.ip().to_string());
                    resolved.as_ref()?;
                    (
                        entry.clone(),
                        vec![format!("https://{entry}"), format!("http://{entry}")],
                        resolved,
                    )
                };

            for url in probe_urls {
                if let Ok(resp) =
                    send_get_with_retry(&client, &url, None, rate_limiter.as_ref(), retries).await
                {
                    let status = resp.status().as_u16();
                    let final_url = resp.url().to_string();
                    let headers = resp.headers().clone();
                    let bytes = resp.bytes().await.unwrap_or_default();
                    let size = bytes.len();
                    let body = String::from_utf8_lossy(&bytes);
                    let title = extract_html_title(&body);
                    let server = headers
                        .get(reqwest::header::SERVER)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    return Some(LiveHost {
                        host: host_label,
                        url: final_url,
                        ip,
                        status,
                        size,
                        title,
                        server,
                    });
                }
            }
            None
        }));
    }

    let mut live_hosts = Vec::new();
    for h in handles {
        if let Ok(Some(live)) = h.await {
            live_hosts.push(live);
        }
    }

    let stdout_fmt = cfg.format.unwrap_or(OutputFormat::Text);
    print!("{}", render_subs(&live_hosts, stdout_fmt));
    eprintln!("selesai subs: {} host hidup terdeteksi.", live_hosts.len());

    if let Some(out) = &cfg.output {
        let fmt = cfg
            .format
            .unwrap_or_else(|| OutputFormat::from_output_path(out));
        std::fs::write(out, render_subs(&live_hosts, fmt))?;
        eprintln!("hasil subdomain/host disimpan ke {} ({:?})", out.display(), fmt);
    }

    Ok(live_hosts)
}
