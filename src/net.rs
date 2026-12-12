use clap::ValueEnum;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, COOKIE};
use reqwest::{Client, Method, Response};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::Instant;

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputFormat {
    Text,
    Urls,
    Json,
    Csv,
    Md,
}

impl OutputFormat {
    pub fn from_output_path(path: &Path) -> Self {
        match path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("json") => Self::Json,
            Some("csv") => Self::Csv,
            Some("urls") => Self::Urls,
            Some("md" | "markdown") => Self::Md,
            _ => Self::Text,
        }
    }
}

pub fn build_default_headers(
    raw_headers: &[String],
    cookie: Option<&str>,
) -> Result<HeaderMap, String> {
    let mut map = HeaderMap::new();
    for item in raw_headers {
        let Some((k, v)) = item.split_once(':') else {
            return Err(format!(
                "format header tidak valid: '{item}' (gunakan 'Nama: Nilai')"
            ));
        };
        let name = HeaderName::from_bytes(k.trim().as_bytes())
            .map_err(|_| format!("nama header tidak valid: '{}'", k.trim()))?;
        let val = HeaderValue::from_str(v.trim())
            .map_err(|_| format!("nilai header tidak valid untuk '{}'", k.trim()))?;
        map.append(name, val);
    }
    if let Some(c) = cookie.map(str::trim).filter(|s| !s.is_empty()) {
        let val = HeaderValue::from_str(c)
            .map_err(|_| "nilai cookie mengandung karakter tidak valid".to_string())?;
        map.insert(COOKIE, val);
    }
    Ok(map)
}

pub fn build_client(
    timeout_ms: u64,
    insecure: bool,
    user_agent: Option<&str>,
    follow_redirects: bool,
    default_headers: &HeaderMap,
    proxy: Option<&str>,
) -> Result<Client, reqwest::Error> {
    let policy = if follow_redirects {
        reqwest::redirect::Policy::limited(5)
    } else {
        reqwest::redirect::Policy::none()
    };
    let mut builder = Client::builder()
        .timeout(Duration::from_millis(timeout_ms))
        .redirect(policy)
        .danger_accept_invalid_certs(insecure)
        .default_headers(default_headers.clone())
        .user_agent(
            user_agent
                .map(str::to_string)
                .unwrap_or_else(|| format!("ketok/{}", env!("CARGO_PKG_VERSION"))),
        );
    if let Some(p) = proxy.map(str::trim).filter(|s| !s.is_empty()) {
        builder = builder.proxy(reqwest::Proxy::all(p)?);
    }
    builder.build()
}

/// Pacer sederhana berbasis slot waktu agar rate limit berjalan halus lintas task async.
#[derive(Clone)]
pub struct RateLimiter {
    interval: Duration,
    next_slot: Arc<Mutex<Instant>>,
}

impl RateLimiter {
    pub fn new(req_per_sec: f64) -> Option<Self> {
        if !req_per_sec.is_finite() || req_per_sec <= 0.0 {
            return None;
        }
        Some(Self {
            interval: Duration::from_secs_f64(1.0 / req_per_sec),
            next_slot: Arc::new(Mutex::new(Instant::now())),
        })
    }

    pub async fn wait(&self) {
        let target = {
            let mut guard = self.next_slot.lock().await;
            let now = Instant::now();
            let scheduled = if *guard > now { *guard } else { now };
            *guard = scheduled + self.interval;
            scheduled
        };
        let now = Instant::now();
        if target > now {
            tokio::time::sleep_until(target).await;
        }
    }
}

/// Kirim HTTP request dengan rate limiter opsional + auto-retry saat 429/503 atau error jaringan.
pub async fn send_request_with_retry(
    client: &Client,
    method: Method,
    url: &str,
    extra_origin: Option<&str>,
    rate_limiter: Option<&RateLimiter>,
    max_retries: usize,
) -> Result<Response, reqwest::Error> {
    let mut attempt = 0usize;
    loop {
        if let Some(rl) = rate_limiter {
            rl.wait().await;
        }
        let mut req = client.request(method.clone(), url);
        if let Some(origin) = extra_origin {
            req = req.header("Origin", origin);
        }
        match req.send().await {
            Ok(resp) => {
                let code = resp.status().as_u16();
                if (code == 429 || code == 503) && attempt < max_retries {
                    let retry_after = resp
                        .headers()
                        .get(reqwest::header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        .map(|s| Duration::from_secs(s.min(10)));
                    let backoff = retry_after
                        .unwrap_or_else(|| Duration::from_millis(350 * (1u64 << attempt.min(4))));
                    attempt += 1;
                    tokio::time::sleep(backoff).await;
                    continue;
                }
                return Ok(resp);
            }
            Err(err) => {
                if attempt < max_retries {
                    let backoff = Duration::from_millis(300 * (1u64 << attempt.min(4)));
                    attempt += 1;
                    tokio::time::sleep(backoff).await;
                    continue;
                }
                return Err(err);
            }
        }
    }
}

pub async fn send_get_with_retry(
    client: &Client,
    url: &str,
    extra_origin: Option<&str>,
    rate_limiter: Option<&RateLimiter>,
    max_retries: usize,
) -> Result<Response, reqwest::Error> {
    send_request_with_retry(
        client,
        Method::GET,
        url,
        extra_origin,
        rate_limiter,
        max_retries,
    )
    .await
}

pub async fn send_post_json_with_retry(
    client: &Client,
    url: &str,
    json_body: &str,
    rate_limiter: Option<&RateLimiter>,
    max_retries: usize,
) -> Result<Response, reqwest::Error> {
    let mut attempt = 0usize;
    loop {
        if let Some(rl) = rate_limiter {
            rl.wait().await;
        }
        let res = client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(json_body.to_string())
            .send()
            .await;
        match res {
            Ok(resp) => {
                let code = resp.status().as_u16();
                if (code == 429 || code == 503) && attempt < max_retries {
                    let backoff = Duration::from_millis(350 * (1u64 << attempt.min(4)));
                    attempt += 1;
                    tokio::time::sleep(backoff).await;
                    continue;
                }
                return Ok(resp);
            }
            Err(err) => {
                if attempt < max_retries {
                    let backoff = Duration::from_millis(300 * (1u64 << attempt.min(4)));
                    attempt += 1;
                    tokio::time::sleep(backoff).await;
                    continue;
                }
                return Err(err);
            }
        }
    }
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn md_escape(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

pub fn url_origin(url: &str) -> Option<&str> {
    let scheme_end = url.find("://")? + 3;
    match url[scheme_end..].find('/') {
        Some(i) => Some(&url[..scheme_end + i]),
        None => Some(url),
    }
}

pub fn unescape_json_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('/') => out.push('/'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => break,
            }
        } else {
            out.push(ch);
        }
    }
    out
}
