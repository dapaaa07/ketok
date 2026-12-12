use crate::net::{
    build_client, build_default_headers, csv_escape, json_escape, md_escape, send_get_with_retry,
    send_post_json_with_retry, OutputFormat, RateLimiter,
};
use reqwest::Client;
use std::collections::HashSet;
use std::path::PathBuf;

const DEFAULT_PARAMS: &[&str] = &[
    "id", "user", "user_id", "uid", "account", "order", "order_id", "page", "limit", "offset",
    "size", "per_page", "sort", "order_by", "dir", "q", "query", "search", "keyword", "filter",
    "category", "type", "status", "role", "admin", "debug", "test", "dev", "preview", "verbose",
    "format", "output", "callback", "jsonp", "redirect", "redirect_uri", "next", "return",
    "return_url", "url", "target", "dest", "file", "filename", "path", "template", "view", "lang",
    "locale", "currency", "email", "username", "name", "phone", "code", "token", "key",
    "api_key", "secret", "voucher", "coupon", "discount", "price", "amount", "qty", "quantity",
    "product", "product_id", "slug", "tag", "from", "to", "start", "end", "date", "year",
    "month", "include", "fields", "expand", "action", "mode", "step", "version", "v",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamMethod {
    Get,
    Post,
}

pub struct ParamsConfig {
    pub url: String,
    pub method: ParamMethod,
    pub wordlist: Option<PathBuf>,
    pub output: Option<PathBuf>,
    pub format: Option<OutputFormat>,
    pub timeout_ms: u64,
    pub insecure: bool,
    pub user_agent: Option<String>,
    pub rate: Option<f64>,
    pub retries: usize,
    pub headers: Vec<String>,
    pub cookie: Option<String>,
    pub proxy: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamFinding {
    pub name: String,
    pub method: String,
    pub status: u16,
    pub size: usize,
    pub reason: String,
    pub example_url: String,
}

impl ParamFinding {
    fn to_json_object(&self) -> String {
        format!(
            "  {{\"param\": {}, \"method\": {}, \"status\": {}, \"size\": {}, \"reason\": {}, \"example_url\": {}}}",
            json_escape(&self.name),
            json_escape(&self.method),
            self.status,
            self.size,
            json_escape(&self.reason),
            json_escape(&self.example_url),
        )
    }
}

pub fn load_param_names(wordlist: Option<&PathBuf>) -> Result<Vec<String>, std::io::Error> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    if let Some(p) = wordlist {
        let raw = std::fs::read_to_string(p)?;
        for line in raw.lines() {
            let w = line.trim();
            if !w.is_empty() && !w.starts_with('#') && seen.insert(w.to_string()) {
                out.push(w.to_string());
            }
        }
    } else {
        for &w in DEFAULT_PARAMS {
            if seen.insert(w.to_string()) {
                out.push(w.to_string());
            }
        }
    }
    Ok(out)
}

fn build_query_url(base_url: &str, pairs: &[(&str, &str)]) -> String {
    let sep = if base_url.contains('?') { '&' } else { '?' };
    let qs = pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    format!("{base_url}{sep}{qs}")
}

fn build_json_body(pairs: &[(&str, &str)]) -> String {
    let inner = pairs
        .iter()
        .map(|(k, v)| format!("{}: {}", json_escape(k), json_escape(v)))
        .collect::<Vec<_>>()
        .join(", ");
    format!("{{{inner}}}")
}

async fn send_probe_batch(
    client: &Client,
    base_url: &str,
    method: ParamMethod,
    pairs: &[(&str, &str)],
    rate_limiter: Option<&RateLimiter>,
    retries: usize,
) -> Result<(u16, String), reqwest::Error> {
    let resp = match method {
        ParamMethod::Get => {
            let url = build_query_url(base_url, pairs);
            send_get_with_retry(client, &url, None, rate_limiter, retries).await?
        }
        ParamMethod::Post => {
            let body = build_json_body(pairs);
            send_post_json_with_retry(client, base_url, &body, rate_limiter, retries).await?
        }
    };
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    Ok((status, text))
}

pub fn render_params(findings: &[ParamFinding], base_url: &str, fmt: OutputFormat) -> String {
    match fmt {
        OutputFormat::Json => {
            if findings.is_empty() {
                "[]\n".to_string()
            } else {
                let items = findings
                    .iter()
                    .map(ParamFinding::to_json_object)
                    .collect::<Vec<_>>()
                    .join(",\n");
                format!("[\n{items}\n]\n")
            }
        }
        OutputFormat::Csv => {
            let mut lines = Vec::with_capacity(findings.len() + 1);
            lines.push("param,method,status,size,reason,example_url".to_string());
            for f in findings {
                lines.push(format!(
                    "{},{},{},{},{},{}",
                    csv_escape(&f.name),
                    csv_escape(&f.method),
                    f.status,
                    f.size,
                    csv_escape(&f.reason),
                    csv_escape(&f.example_url)
                ));
            }
            lines.join("\n") + "\n"
        }
        OutputFormat::Urls => findings
            .iter()
            .map(|f| f.example_url.clone())
            .collect::<Vec<_>>()
            .join("\n")
            + if findings.is_empty() { "" } else { "\n" },
        OutputFormat::Md => {
            let mut out = format!("# Parameter Discovery: {base_url}\n\n");
            if findings.is_empty() {
                out.push_str("_Tidak ada parameter aktif terdeteksi._\n");
                return out;
            }
            out.push_str("| Parameter | Method | Status | Size | Alasan |\n");
            out.push_str("|---|---|---|---|---|\n");
            for f in findings {
                out.push_str(&format!(
                    "| `{}` | {} | {} | {} | {} |\n",
                    md_escape(&f.name),
                    f.method,
                    f.status,
                    f.size,
                    md_escape(&f.reason)
                ));
            }
            out
        }
        OutputFormat::Text => findings
            .iter()
            .map(|f| {
                format!(
                    "[{}] {}={} ({} B) - {}",
                    f.status, f.method, f.name, f.size, f.reason
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
            + if findings.is_empty() { "" } else { "\n" },
    }
}

fn payload_len(method: ParamMethod, pairs: &[(&str, &str)]) -> usize {
    match method {
        ParamMethod::Get => {
            if pairs.is_empty() {
                0
            } else {
                pairs.iter().map(|(k, v)| k.len() + 1 + v.len()).sum::<usize>() + pairs.len() - 1
            }
        }
        ParamMethod::Post => build_json_body(pairs).len(),
    }
}

pub async fn run_params(cfg: ParamsConfig) -> Result<Vec<ParamFinding>, Box<dyn std::error::Error>> {
    let params = load_param_names(cfg.wordlist.as_ref())?;
    if params.is_empty() {
        return Err("daftar parameter kosong".into());
    }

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
    let method_label = match cfg.method {
        ParamMethod::Get => "GET",
        ParamMethod::Post => "POST-JSON",
    };

    eprintln!("params   : {} ({method_label}, {} kandidat)", cfg.url, params.len());

    // Kalibrasi baseline: 2 probe pendek (ukur jitter) + 1 probe panjang (ukur pantulan URL/query)
    let p_short1 = [("kb1", "kv1")];
    let p_short2 = [("kb2", "kv2")];
    let p_long = [("ketok_baseline_param_panjang", "ketok_baseline_val_panjang")];
    let len_short = payload_len(cfg.method, &p_short1);
    let len_long = payload_len(cfg.method, &p_long);

    let (s1, b1) =
        send_probe_batch(&client, &cfg.url, cfg.method, &p_short1, rate_limiter.as_ref(), cfg.retries)
            .await?;
    let (s2, b2) =
        send_probe_batch(&client, &cfg.url, cfg.method, &p_short2, rate_limiter.as_ref(), cfg.retries)
            .await?;
    let (_s3, b3) =
        send_probe_batch(&client, &cfg.url, cfg.method, &p_long, rate_limiter.as_ref(), cfg.retries)
            .await?;

    let base_status = s1;
    let base_size = b1.len();
    let jitter = b1.len().abs_diff(b2.len());
    let mut tolerance = (jitter * 2).max(24);
    let baseline_reflects_val =
        b1.contains("kv1") && b3.contains("ketok_baseline_val_panjang");

    let slope = if len_long > len_short && b3.len() >= b1.len() {
        let raw_slope = (b3.len() - b1.len()) as f64 / (len_long - len_short) as f64;
        if (b3.len() - b1.len()) > tolerance && raw_slope <= 32.0 {
            tolerance = tolerance.max(40);
            raw_slope
        } else {
            0.0
        }
    } else {
        0.0
    };

    let expected_size = |qlen: usize| -> usize {
        (base_size as f64 + slope * (qlen as f64 - len_short as f64))
            .max(0.0)
            .round() as usize
    };

    eprintln!(
        "baseline : status {base_status}, size ~{base_size} B (toleransi +/-{tolerance} B{})",
        if baseline_reflects_val || slope > 0.0 {
            format!(", URL-echo {:.1} B/char", slope)
        } else {
            String::new()
        }
    );
    if s1 != s2 {
        eprintln!("[!] peringatan: status baseline berubah-ubah ({s1} vs {s2}).");
    }

    let mut findings: Vec<ParamFinding> = Vec::new();
    let chunk_size = 12usize;

    for (chunk_idx, chunk) in params.chunks(chunk_size).enumerate() {
        let tokens: Vec<String> = (0..chunk.len())
            .map(|i| format!("ktkprobe{}x{}", chunk_idx, i))
            .collect();
        let pairs: Vec<(&str, &str)> = chunk
            .iter()
            .zip(tokens.iter())
            .map(|(p, t)| (p.as_str(), t.as_str()))
            .collect();
        let batch_len = payload_len(cfg.method, &pairs);

        let Ok((st, body)) = send_probe_batch(
            &client,
            &cfg.url,
            cfg.method,
            &pairs,
            rate_limiter.as_ref(),
            cfg.retries,
        )
        .await
        else {
            continue;
        };

        let reflected_any = !baseline_reflects_val && tokens.iter().any(|t| body.contains(t.as_str()));
        let status_diff = st != base_status;
        let exp = expected_size(batch_len);
        let size_diff = body.len().abs_diff(exp) > tolerance;

        if !reflected_any && !status_diff && !size_diff {
            continue;
        }

        // Isolasi satu per satu parameter dalam batch yang bereaksi
        for (i, param_name) in chunk.iter().enumerate() {
            let tok = format!("ktksolo{}x{}", chunk_idx, i);
            let single = [(param_name.as_str(), tok.as_str())];
            let single_len = payload_len(cfg.method, &single);
            let Ok((pst, pbody)) = send_probe_batch(
                &client,
                &cfg.url,
                cfg.method,
                &single,
                rate_limiter.as_ref(),
                cfg.retries,
            )
            .await
            else {
                continue;
            };

            let mut reasons = Vec::new();
            if pst != base_status {
                reasons.push(format!("status berubah ({base_status}->{pst})"));
            }
            let single_exp = expected_size(single_len);
            if pbody.len().abs_diff(single_exp) > tolerance {
                reasons.push(format!("ukuran berubah ({single_exp}->{} B)", pbody.len()));
            }
            if !baseline_reflects_val && pbody.contains(&tok) {
                reasons.push("nilai parameter reflected di body".to_string());
            }
            if !reasons.is_empty() {
                let example_url = match cfg.method {
                    ParamMethod::Get => build_query_url(&cfg.url, &[(param_name.as_str(), "test")]),
                    ParamMethod::Post => cfg.url.clone(),
                };
                let finding = ParamFinding {
                    name: param_name.clone(),
                    method: method_label.to_string(),
                    status: pst,
                    size: pbody.len(),
                    reason: reasons.join("; "),
                    example_url,
                };
                println!(
                    "[{}] {}={} ({} B) -> {}",
                    finding.status, finding.method, finding.name, finding.size, finding.reason
                );
                findings.push(finding);
            }
        }
    }

    eprintln!("selesai params: {} parameter aktif ditemukan.", findings.len());
    if let Some(out) = &cfg.output {
        let fmt = cfg
            .format
            .unwrap_or_else(|| OutputFormat::from_output_path(out));
        std::fs::write(out, render_params(&findings, &cfg.url, fmt))?;
        eprintln!("hasil parameter disimpan ke {} ({:?})", out.display(), fmt);
    }
    Ok(findings)
}
