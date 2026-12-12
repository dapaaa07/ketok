use crate::net::{build_client, json_escape, md_escape, OutputFormat};
use crate::scanner::normalize_target_url;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

pub struct ProxyConfig {
    pub listen_addr: String,
    pub upstream_url: String,
    pub output: Option<PathBuf>,
    pub format: Option<OutputFormat>,
    pub timeout_ms: u64,
    pub insecure: bool,
    pub max_requests: Option<usize>,
}

#[derive(Clone, Debug)]
pub struct TrafficEntry {
    pub method: String,
    pub path: String,
    pub status: u16,
    pub req_bytes: usize,
    pub resp_bytes: usize,
    pub has_cookie: bool,
    pub set_cookie: bool,
    pub content_type: Option<String>,
}

impl TrafficEntry {
    fn to_json_object(&self) -> String {
        let ct = self
            .content_type
            .as_deref()
            .map(json_escape)
            .unwrap_or_else(|| "null".to_string());
        format!(
            "  {{\"method\": {}, \"path\": {}, \"status\": {}, \"req_bytes\": {}, \"resp_bytes\": {}, \"has_cookie\": {}, \"set_cookie\": {}, \"content_type\": {}}}",
            json_escape(&self.method),
            json_escape(&self.path),
            self.status,
            self.req_bytes,
            self.resp_bytes,
            self.has_cookie,
            self.set_cookie,
            ct
        )
    }
}

pub fn render_traffic(entries: &[TrafficEntry], upstream: &str, fmt: OutputFormat) -> String {
    match fmt {
        OutputFormat::Json => {
            if entries.is_empty() {
                "[]\n".to_string()
            } else {
                let items = entries
                    .iter()
                    .map(TrafficEntry::to_json_object)
                    .collect::<Vec<_>>()
                    .join(",\n");
                format!("[\n{items}\n]\n")
            }
        }
        OutputFormat::Urls => {
            entries
                .iter()
                .map(|e| format!("{upstream}{}", e.path))
                .collect::<Vec<_>>()
                .join("\n")
                + if entries.is_empty() { "" } else { "\n" }
        }
        OutputFormat::Md => {
            let mut out = format!("# Rekaman Traffic Proxy (`{upstream}`)\n\n");
            out.push_str("| Status | Method | Path | Req (B) | Resp (B) | Type |\n");
            out.push_str("|---|---|---|---|---|---|\n");
            for e in entries {
                out.push_str(&format!(
                    "| {} | {} | `{}` | {} | {} | {} |\n",
                    e.status,
                    e.method,
                    md_escape(&e.path),
                    e.req_bytes,
                    e.resp_bytes,
                    md_escape(e.content_type.as_deref().unwrap_or("-"))
                ));
            }
            out
        }
        _ => entries
            .iter()
            .map(|e| format!("[{}] {} {} ({} B)", e.status, e.method, e.path, e.resp_bytes))
            .collect::<Vec<_>>()
            .join("\n")
            + if entries.is_empty() { "" } else { "\n" },
    }
}

async fn read_http_request(stream: &mut TcpStream) -> Option<(String, String, HeaderMap, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 65536 {
            return None;
        }
    }

    let head_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut headers = HeaderMap::new();
    let mut content_length = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "content-length" {
                content_length = val.parse().unwrap_or(0);
            }
            if matches!(
                kl.as_str(),
                "host" | "connection" | "accept-encoding" | "content-length"
            ) {
                continue;
            }
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(kl.as_bytes()),
                HeaderValue::from_str(val),
            ) {
                headers.append(hn, hv);
            }
        }
    }

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length && body.len() < 2 * 1024 * 1024 {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);

    Some((method, path, headers, body))
}

async fn handle_connection(
    mut stream: TcpStream,
    client: Client,
    upstream: String,
    log: Arc<Mutex<Vec<TrafficEntry>>>,
) {
    let Some((method_str, path, headers, req_body)) = read_http_request(&mut stream).await else {
        return;
    };
    let req_bytes = req_body.len();
    let has_cookie = headers.contains_key(reqwest::header::COOKIE);
    let method = Method::from_bytes(method_str.as_bytes()).unwrap_or(Method::GET);
    let target_url = if path.starts_with('/') {
        format!("{upstream}{path}")
    } else {
        format!("{upstream}/{path}")
    };

    let resp = match client
        .request(method, &target_url)
        .headers(headers)
        .body(req_body)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            let msg = format!("ketok proxy error: {e}");
            let raw = format!(
                "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                msg.len()
            );
            let _ = stream.write_all(raw.as_bytes()).await;
            return;
        }
    };

    let status = resp.status();
    let status_u16 = status.as_u16();
    let reason = status.canonical_reason().unwrap_or("OK");
    let resp_headers = resp.headers().clone();
    let resp_body = resp.bytes().await.unwrap_or_default();
    let resp_bytes = resp_body.len();
    let set_cookie = resp_headers.contains_key(reqwest::header::SET_COOKIE);
    let content_type = resp_headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let mut raw_head = format!("HTTP/1.1 {status_u16} {reason}\r\n");
    for (name, val) in &resp_headers {
        let nl = name.as_str();
        if matches!(
            nl,
            "transfer-encoding" | "content-length" | "connection" | "content-encoding"
        ) {
            continue;
        }
        if let Ok(vstr) = val.to_str() {
            if nl == "location" {
                let rewritten = vstr.replacen(&upstream, "", 1);
                let loc = if rewritten.is_empty() { "/" } else { &rewritten };
                raw_head.push_str(&format!("Location: {loc}\r\n"));
            } else {
                raw_head.push_str(&format!("{name}: {vstr}\r\n"));
            }
        }
    }
    raw_head.push_str(&format!(
        "Content-Length: {resp_bytes}\r\nConnection: close\r\n\r\n"
    ));

    let _ = stream.write_all(raw_head.as_bytes()).await;
    let _ = stream.write_all(&resp_body).await;

    eprintln!(
        "[{status_u16}] {method_str} {path} (req {req_bytes} B -> resp {resp_bytes} B){}",
        if has_cookie { " [Cookie]" } else { "" }
    );

    log.lock().await.push(TrafficEntry {
        method: method_str,
        path,
        status: status_u16,
        req_bytes,
        resp_bytes,
        has_cookie,
        set_cookie,
        content_type,
    });
}

pub async fn run_proxy_recorder(cfg: ProxyConfig) -> Result<(), Box<dyn std::error::Error>> {
    let upstream = normalize_target_url(&cfg.upstream_url);
    let client = build_client(
        cfg.timeout_ms,
        cfg.insecure,
        None,
        false,
        &HeaderMap::new(),
        None,
    )?;

    let listener = TcpListener::bind(&cfg.listen_addr).await?;
    let local_addr = listener.local_addr()?;
    eprintln!("proxy    : http://{local_addr} -> {upstream}");
    eprintln!("petunjuk : buka http://{local_addr} di browser / curl, tekan Ctrl+C untuk berhenti & simpan.");
    eprintln!();

    let log: Arc<Mutex<Vec<TrafficEntry>>> = Arc::new(Mutex::new(Vec::new()));
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    let mut handled = 0usize;

    loop {
        if let Some(limit) = cfg.max_requests {
            if handled >= limit {
                break;
            }
        }
        tokio::select! {
            _ = &mut ctrl_c => {
                eprintln!("\n[!] Proxy dihentikan (Ctrl+C).");
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        handled += 1;
                        let client = client.clone();
                        let upstream = upstream.clone();
                        let log = log.clone();
                        tokio::spawn(async move {
                            handle_connection(stream, client, upstream, log).await;
                        });
                    }
                    Err(e) => {
                        eprintln!("[!] gagal terima koneksi: {e}");
                    }
                }
            }
        }
    }

    // Beri jeda singkat agar task koneksi terakhir selesai mencatat log.
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let entries = log.lock().await.clone();
    eprintln!("selesai proxy: {} request tercatat.", entries.len());

    if let Some(out) = &cfg.output {
        let fmt = cfg
            .format
            .unwrap_or_else(|| OutputFormat::from_output_path(out));
        std::fs::write(out, render_traffic(&entries, &upstream, fmt))?;
        eprintln!("rekaman traffic disimpan ke {} ({:?})", out.display(), fmt);
    }
    Ok(())
}
