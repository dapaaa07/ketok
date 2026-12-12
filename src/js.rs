use crate::audit::{
    detect_secret_hints, extract_js_routes, extract_same_origin_scripts, extract_sourcemap_url,
    extract_urls_from_file,
};
use crate::net::{
    build_client, build_default_headers, json_escape, md_escape, send_get_with_retry,
    OutputFormat, RateLimiter,
};
use crate::scanner::normalize_target_url;
use std::collections::HashSet;
use std::path::PathBuf;

const MAX_JS_FILES: usize = 20;

pub struct JsConfig {
    pub target: String,
    pub js_dir: Option<PathBuf>,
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

#[derive(Clone, Debug)]
pub struct JsReportEntry {
    pub url: String,
    pub raw_bytes: usize,
    pub pretty_file: Option<String>,
    pub routes: Vec<String>,
    pub next_public_vars: Vec<String>,
    pub dom_sinks: Vec<String>,
    pub secret_hints: Vec<String>,
    pub open_sourcemap: Option<String>,
}

impl JsReportEntry {
    fn to_json_object(&self) -> String {
        let str_arr = |items: &[String]| {
            items
                .iter()
                .map(|s| json_escape(s))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let pf = self
            .pretty_file
            .as_deref()
            .map(json_escape)
            .unwrap_or_else(|| "null".to_string());
        let sm = self
            .open_sourcemap
            .as_deref()
            .map(json_escape)
            .unwrap_or_else(|| "null".to_string());
        format!(
            "  {{\"url\": {}, \"raw_bytes\": {}, \"pretty_file\": {}, \"routes\": [{}], \"next_public_vars\": [{}], \"dom_sinks\": [{}], \"secret_hints\": [{}], \"open_sourcemap\": {}}}",
            json_escape(&self.url),
            self.raw_bytes,
            pf,
            str_arr(&self.routes),
            str_arr(&self.next_public_vars),
            str_arr(&self.dom_sinks),
            str_arr(&self.secret_hints),
            sm,
        )
    }
}

/// Format ulang JS yang ter-minify menjadi mudah dibaca (indentasi + newline aman di luar string).
pub fn unminify_js(src: &str) -> String {
    let mut out = String::with_capacity(src.len() + src.len() / 4);
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut indent = 0usize;
    let mut paren_depth = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut escaped = false;

    let push_indent = |buf: &mut String, level: usize| {
        for _ in 0..level {
            buf.push_str("  ");
        }
    };

    while i < bytes.len() {
        let b = bytes[i];
        let ch = src[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();

        if let Some(q) = in_quote {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                in_quote = None;
            }
            i += ch_len;
            continue;
        }

        match b {
            b'"' | b'\'' | b'`' => {
                in_quote = Some(b);
                out.push(ch);
            }
            b'(' => {
                paren_depth += 1;
                out.push('(');
            }
            b')' => {
                paren_depth = paren_depth.saturating_sub(1);
                out.push(')');
            }
            b'{' => {
                out.push_str(" {\n");
                indent += 1;
                push_indent(&mut out, indent);
            }
            b'}' => {
                indent = indent.saturating_sub(1);
                if !out.ends_with('\n') {
                    out.push('\n');
                }
                push_indent(&mut out, indent);
                out.push('}');
                if i + 1 < bytes.len() && !matches!(bytes[i + 1], b';' | b',' | b')' | b'}') {
                    out.push('\n');
                    push_indent(&mut out, indent);
                }
            }
            b';' if paren_depth == 0 => {
                out.push_str(";\n");
                push_indent(&mut out, indent);
            }
            b'\n' | b'\r' => {}
            _ => out.push(ch),
        }
        i += ch_len;
    }
    out
}

pub fn extract_next_public_vars(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let needle = "NEXT_PUBLIC_";
    let mut pos = 0usize;
    while let Some(rel) = text[pos..].find(needle) {
        let start = pos + rel;
        let name: String = text[start..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if name.len() > needle.len() && seen.insert(name.clone()) {
            out.push(name);
        }
        pos = start + needle.len();
    }
    out
}

pub fn detect_dom_sinks(text: &str) -> Vec<String> {
    let sinks = [
        "dangerouslySetInnerHTML",
        ".innerHTML",
        ".outerHTML",
        "document.write(",
        "eval(",
        "postMessage(",
    ];
    sinks
        .iter()
        .filter(|s| text.contains(*s))
        .map(|s| (*s).to_string())
        .collect()
}

fn sanitize_js_filename(url: &str, idx: usize) -> String {
    let tail = url
        .split('?')
        .next()
        .unwrap_or(url)
        .rsplit('/')
        .next()
        .unwrap_or("bundle.js");
    let clean: String = tail
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let stem = clean.strip_suffix(".js").unwrap_or(&clean);
    format!("{:02}_{stem}.pretty.js", idx + 1)
}

pub fn render_js_report(entries: &[JsReportEntry], fmt: OutputFormat) -> String {
    match fmt {
        OutputFormat::Json => {
            if entries.is_empty() {
                "[]\n".to_string()
            } else {
                let items = entries
                    .iter()
                    .map(JsReportEntry::to_json_object)
                    .collect::<Vec<_>>()
                    .join(",\n");
                format!("[\n{items}\n]\n")
            }
        }
        OutputFormat::Urls => {
            let mut routes = Vec::new();
            let mut seen = HashSet::new();
            for e in entries {
                for r in &e.routes {
                    if seen.insert(r.clone()) {
                        routes.push(r.clone());
                    }
                }
            }
            routes.join("\n") + if routes.is_empty() { "" } else { "\n" }
        }
        OutputFormat::Md => {
            let mut out = String::from("# Analisis Bundle JS (`ketok`)\n\n");
            for e in entries {
                out.push_str(&format!("## `{}` ({} bytes)\n\n", md_escape(&e.url), e.raw_bytes));
                if let Some(pf) = &e.pretty_file {
                    out.push_str(&format!("- File unminified: `{}`\n", md_escape(pf)));
                }
                if let Some(sm) = &e.open_sourcemap {
                    out.push_str(&format!("- **Source Map Terbuka:** {}\n", md_escape(sm)));
                }
                if !e.routes.is_empty() {
                    out.push_str(&format!("- Rute ditemukan: {}\n", e.routes.iter().map(|r| format!("`{r}`")).collect::<Vec<_>>().join(", ")));
                }
                if !e.next_public_vars.is_empty() {
                    out.push_str(&format!("- `NEXT_PUBLIC_*`: {}\n", e.next_public_vars.join(", ")));
                }
                if !e.dom_sinks.is_empty() {
                    out.push_str(&format!("- DOM sinks (cek XSS manual): {}\n", e.dom_sinks.join(", ")));
                }
                if !e.secret_hints.is_empty() {
                    out.push_str(&format!("- **Secret hints:** {}\n", e.secret_hints.join("; ")));
                }
                out.push('\n');
            }
            out
        }
        _ => {
            let mut out = String::new();
            for e in entries {
                out.push_str(&format!("[JS] {} ({} bytes)\n", e.url, e.raw_bytes));
                if let Some(pf) = &e.pretty_file {
                    out.push_str(&format!("  pretty : {pf}\n"));
                }
                if let Some(sm) = &e.open_sourcemap {
                    out.push_str(&format!("  map!   : {sm} (200 OK terbuka)\n"));
                }
                if !e.routes.is_empty() {
                    out.push_str(&format!("  routes : {}\n", e.routes.join(", ")));
                }
                if !e.next_public_vars.is_empty() {
                    out.push_str(&format!("  env    : {}\n", e.next_public_vars.join(", ")));
                }
                if !e.dom_sinks.is_empty() {
                    out.push_str(&format!("  sinks  : {}\n", e.dom_sinks.join(", ")));
                }
                if !e.secret_hints.is_empty() {
                    out.push_str(&format!("  secret : {}\n", e.secret_hints.join("; ")));
                }
            }
            out
        }
    }
}

pub async fn run_js_inspect(cfg: JsConfig) -> Result<Vec<JsReportEntry>, Box<dyn std::error::Error>> {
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

    let mut js_urls: Vec<String> = Vec::new();
    let mut seen_js: HashSet<String> = HashSet::new();

    let maybe_file = std::path::Path::new(&cfg.target);
    let page_urls: Vec<String> = if maybe_file.exists() {
        let raw = std::fs::read_to_string(maybe_file)?;
        extract_urls_from_file(&raw)
    } else {
        vec![normalize_target_url(&cfg.target)]
    };

    for target_url in page_urls {
        let path_part = target_url.split('?').next().unwrap_or(&target_url);
        if path_part.ends_with(".js") {
            if seen_js.insert(target_url.clone()) {
                js_urls.push(target_url);
            }
            continue;
        }
        if let Ok(resp) =
            send_get_with_retry(&client, &target_url, None, rate_limiter.as_ref(), cfg.retries)
                .await
        {
            let final_url = resp.url().to_string();
            let body = resp.text().await.unwrap_or_default();
            for s in extract_same_origin_scripts(&body, &final_url) {
                if js_urls.len() < MAX_JS_FILES && seen_js.insert(s.clone()) {
                    js_urls.push(s);
                }
            }
        }
    }

    if js_urls.is_empty() {
        return Err("tidak ada bundle JS same-origin ditemukan pada target".into());
    }

    if let Some(dir) = &cfg.js_dir {
        std::fs::create_dir_all(dir)?;
    }

    eprintln!("js-scan  : membedah {} file JS...", js_urls.len());
    let mut entries = Vec::with_capacity(js_urls.len());

    for (idx, js_url) in js_urls.into_iter().enumerate() {
        let Ok(resp) =
            send_get_with_retry(&client, &js_url, None, rate_limiter.as_ref(), cfg.retries).await
        else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let body = resp.text().await.unwrap_or_default();
        let raw_bytes = body.len();

        let pretty_file = if let Some(dir) = &cfg.js_dir {
            let fname = sanitize_js_filename(&js_url, idx);
            let full_path = dir.join(fname);
            let formatted = unminify_js(&body);
            std::fs::write(&full_path, formatted)?;
            Some(full_path.display().to_string())
        } else {
            None
        };

        let routes = extract_js_routes(&body);
        let next_public_vars = extract_next_public_vars(&body);
        let dom_sinks = detect_dom_sinks(&body);
        let secret_hints = detect_secret_hints(&body);

        let mut open_sourcemap = None;
        if let Some(map_url) = extract_sourcemap_url(&body, &js_url) {
            if let Ok(mresp) =
                send_get_with_retry(&client, &map_url, None, rate_limiter.as_ref(), 0).await
            {
                if mresp.status().as_u16() == 200 {
                    open_sourcemap = Some(map_url);
                }
            }
        }

        entries.push(JsReportEntry {
            url: js_url,
            raw_bytes,
            pretty_file,
            routes,
            next_public_vars,
            dom_sinks,
            secret_hints,
            open_sourcemap,
        });
    }

    let stdout_fmt = cfg.format.unwrap_or(OutputFormat::Text);
    print!("{}", render_js_report(&entries, stdout_fmt));

    if let Some(out) = &cfg.output {
        let fmt = cfg
            .format
            .unwrap_or_else(|| OutputFormat::from_output_path(out));
        std::fs::write(out, render_js_report(&entries, fmt))?;
        eprintln!("laporan JS disimpan ke {} ({:?})", out.display(), fmt);
    }

    Ok(entries)
}
