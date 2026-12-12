use crate::net::{
    build_client, build_default_headers, csv_escape, json_escape, md_escape, send_get_with_retry,
    send_request_with_retry, unescape_json_string, url_origin, OutputFormat, RateLimiter,
};
use reqwest::header::HeaderMap;
use reqwest::Method;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Semaphore;

const CORS_PROBE_ORIGIN: &str = "https://ketok-cors-check.invalid";
const MAX_JS_BUNDLES: usize = 8;

pub struct AuditConfig {
    pub audit_path: PathBuf,
    pub base_url: Option<String>,
    pub output: Option<PathBuf>,
    pub save_paths: Option<PathBuf>,
    pub format: Option<OutputFormat>,
    pub threads: usize,
    pub timeout_ms: u64,
    pub insecure: bool,
    pub user_agent: Option<String>,
    pub rate: Option<f64>,
    pub retries: usize,
    pub extract_js: bool,
    pub headers: Vec<String>,
    pub cookie: Option<String>,
    pub proxy: Option<String>,
}

#[derive(Clone, Debug)]
pub struct AuditEntry {
    pub url: String,
    pub final_url: String,
    pub status: u16,
    pub size: usize,
    pub content_type: Option<String>,
    pub title: Option<String>,
    pub server: Option<String>,
    pub allowed_methods: Option<String>,
    pub missing_headers: Vec<&'static str>,
    pub cookie_issues: Vec<String>,
    pub cors_finding: Option<String>,
    pub extra_findings: Vec<String>,
}

impl AuditEntry {
    pub fn to_json_object(&self) -> String {
        let opt_str = |v: &Option<String>| {
            v.as_deref()
                .map(json_escape)
                .unwrap_or_else(|| "null".to_string())
        };
        let str_list = |items: &[String]| {
            items
                .iter()
                .map(|s| json_escape(s))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let missing = self
            .missing_headers
            .iter()
            .map(|h| json_escape(h))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "    {{\"url\": {}, \"final_url\": {}, \"status\": {}, \"size\": {}, \"content_type\": {}, \"title\": {}, \"server\": {}, \"allowed_methods\": {}, \"missing_headers\": [{}], \"cookie_issues\": [{}], \"cors_finding\": {}, \"findings\": [{}]}}",
            json_escape(&self.url),
            json_escape(&self.final_url),
            self.status,
            self.size,
            opt_str(&self.content_type),
            opt_str(&self.title),
            opt_str(&self.server),
            opt_str(&self.allowed_methods),
            missing,
            str_list(&self.cookie_issues),
            opt_str(&self.cors_finding),
            str_list(&self.extra_findings),
        )
    }
}

/// Ambil daftar URL unik dari file JSON ketok, daftar URL polos, CSV, atau teks hasil ketok (bila `base_url` diberikan).
pub fn extract_urls_from_file(content: &str) -> Vec<String> {
    extract_urls_from_file_with_base(content, None)
}

pub fn extract_urls_from_file_with_base(content: &str, base_url: Option<&str>) -> Vec<String> {
    let mut urls = Vec::new();
    let mut seen = HashSet::new();
    let trimmed = content.trim_start();
    let clean_base = base_url.map(|b| b.trim_end_matches('/'));

    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        let bytes = content.as_bytes();
        let mut i = 0;
        while let Some(pos) = content[i..].find("\"url\"") {
            let mut j = i + pos + 5;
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
                        let url = unescape_json_string(&content[start..j]);
                        if (url.starts_with("http://") || url.starts_with("https://"))
                            && seen.insert(url.clone())
                        {
                            urls.push(url);
                        }
                    }
                }
            }
            i = j.max(i + pos + 5);
        }
        if !urls.is_empty() {
            return urls;
        }
    }

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        for token in line.split(',') {
            let tok = token.trim().trim_matches('"');
            if (tok.starts_with("http://") || tok.starts_with("https://"))
                && seen.insert(tok.to_string())
            {
                urls.push(tok.to_string());
            }
        }
        // Fallback untuk baris teks ketok: `[200] /account (27713 bytes)`
        if let Some(base) = clean_base {
            if line.starts_with('[') {
                if let Some((_, rest)) = line.split_once(']') {
                    if let Some(path_tok) = rest.split_whitespace().next() {
                        if path_tok.starts_with('/') {
                            let full = format!("{base}{path_tok}");
                            if seen.insert(full.clone()) {
                                urls.push(full);
                            }
                        }
                    }
                }
            }
        }
    }
    urls
}

pub fn extract_html_title(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let start_tag = lower.find("<title")?;
    let after_gt = lower[start_tag..].find('>')? + start_tag + 1;
    let end_tag = lower[after_gt..].find("</title>")? + after_gt;
    let collapsed = body[after_gt..end_tag]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if collapsed.is_empty() {
        None
    } else {
        Some(collapsed)
    }
}

pub fn is_directory_listing(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("<title>index of /")
        || lower.contains("<h1>index of /")
        || lower.contains("directory listing for /")
        || (lower.contains("parent directory") && lower.contains("last modified"))
}

pub fn extract_robots_paths(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in body.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let lower = line.to_ascii_lowercase();
        let val = if lower.starts_with("disallow:")
            || lower.starts_with("allow:")
            || lower.starts_with("sitemap:")
        {
            line.split_once(':').map(|(_, v)| v.trim())
        } else {
            None
        };
        if let Some(p) = val {
            if !p.is_empty() && p != "/" && p != "*" && seen.insert(p.to_string()) {
                out.push(p.to_string());
            }
        }
    }
    out
}

pub fn extract_sitemap_paths(body: &str, source_url: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let lower = body.to_ascii_lowercase();
    let origin = url_origin(source_url);
    let mut pos = 0;

    while let Some(open_rel) = lower[pos..].find("<loc>") {
        let content_start = pos + open_rel + 5;
        let Some(close_rel) = lower[content_start..].find("</loc>") else {
            break;
        };
        let raw_loc = body[content_start..content_start + close_rel].trim();
        let item = if let Some(orig) = origin {
            if let Some(rest) = raw_loc.strip_prefix(orig) {
                if rest.is_empty() || rest == "/" {
                    String::new()
                } else {
                    rest.to_string()
                }
            } else {
                raw_loc.to_string()
            }
        } else {
            raw_loc.to_string()
        };
        if !item.is_empty() && seen.insert(item.clone()) {
            out.push(item);
        }
        pos = content_start + close_rel + 6;
    }
    out
}

/// Ambil path `<script src="...">` same-origin dari HTML untuk discan rute API-nya.
pub fn extract_same_origin_scripts(html: &str, page_url: &str) -> Vec<String> {
    let Some(origin) = url_origin(page_url) else {
        return Vec::new();
    };
    let lower = html.to_ascii_lowercase();
    let mut scripts = Vec::new();
    let mut seen = HashSet::new();
    let mut pos = 0;

    while let Some(rel) = lower[pos..].find("<script") {
        let tag_start = pos + rel;
        let Some(tag_end_rel) = lower[tag_start..].find('>') else {
            break;
        };
        let tag = &html[tag_start..tag_start + tag_end_rel + 1];
        let tag_lower = tag.to_ascii_lowercase();
        if let Some(src_pos) = tag_lower.find("src=") {
            let after_eq = &tag[src_pos + 4..];
            let quote = after_eq.chars().next();
            let raw_src = match quote {
                Some('"') | Some('\'') => {
                    let q = quote.unwrap();
                    after_eq[1..].split(q).next().unwrap_or("")
                }
                _ => after_eq.split_whitespace().next().unwrap_or(""),
            };
            let resolved = if raw_src.starts_with(origin) {
                Some(raw_src.to_string())
            } else if raw_src.starts_with('/') && !raw_src.starts_with("//") {
                Some(format!("{origin}{raw_src}"))
            } else {
                None
            };
            if let Some(u) = resolved {
                if seen.insert(u.clone()) {
                    scripts.push(u);
                }
            }
        }
        pos = tag_start + tag_end_rel + 1;
    }
    scripts
}

/// Ekstrak rute API/internal dari string JS/HTML (mis. `"/api/orders"`, `"/graphql"`).
pub fn extract_js_routes(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let bytes = text.as_bytes();
    let prefixes = ["/api/", "/graphql", "/v1/", "/v2/", "/auth/", "/admin/"];

    for prefix in prefixes {
        let mut idx = 0;
        while let Some(rel) = text[idx..].find(prefix) {
            let start = idx + rel;
            let prev_ok = start > 0 && matches!(bytes[start - 1], b'"' | b'\'' | b'`');
            if prev_ok {
                let quote = bytes[start - 1];
                let mut end = start;
                while end < bytes.len() && end - start < 120 {
                    let b = bytes[end];
                    if b == quote || b == b'?' || b == b'#' || b.is_ascii_whitespace() {
                        break;
                    }
                    if b == b'$' && end + 1 < bytes.len() && bytes[end + 1] == b'{' {
                        break;
                    }
                    end += 1;
                }
                let candidate = text[start..end].trim_end_matches('/');
                if candidate.len() > 1
                    && !candidate.contains(['<', '>', '\\', ' '])
                    && seen.insert(candidate.to_string())
                {
                    out.push(candidate.to_string());
                }
            }
            idx = start + prefix.len();
        }
    }
    out
}

pub fn extract_sourcemap_url(js_body: &str, js_url: &str) -> Option<String> {
    for line in js_body.lines().rev().take(8) {
        let trimmed = line.trim();
        let raw_ref = trimmed
            .strip_prefix("//# sourceMappingURL=")
            .or_else(|| trimmed.strip_prefix("//@ sourceMappingURL="))
            .map(str::trim);
        if let Some(target) = raw_ref {
            if target.is_empty() || target.starts_with("data:") {
                continue;
            }
            if target.starts_with("http://") || target.starts_with("https://") {
                return Some(target.to_string());
            }
            if target.starts_with('/') {
                if let Some(origin) = url_origin(js_url) {
                    return Some(format!("{origin}{target}"));
                }
            } else if let Some((dir, _)) = js_url.rsplit_once('/') {
                return Some(format!("{dir}/{target}"));
            }
        }
    }
    None
}

/// Deteksi pasif indikasi key/secret yang tertanam di JS bundle (nilai disamarkan).
pub fn detect_secret_hints(text: &str) -> Vec<String> {
    let mut hints = Vec::new();
    let patterns: &[(&str, &str)] = &[
        ("AKIA", "AWS Access Key pattern (AKIA...)"),
        ("AIza", "Google API Key pattern (AIza...)"),
        ("sk_live_", "Stripe Live Key pattern (sk_live_...)"),
        ("ghp_", "GitHub Personal Token pattern (ghp_...)"),
        ("-----BEGIN PRIVATE KEY-----", "Private Key PEM header"),
        ("-----BEGIN RSA PRIVATE KEY-----", "RSA Private Key PEM header"),
    ];
    for (needle, label) in patterns {
        if text.contains(needle) {
            hints.push((*label).to_string());
        }
    }
    hints
}

fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    let val_of = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'-' | b'+' => Some(62),
            b'_' | b'/' => Some(63),
            _ => None,
        }
    };
    let clean: Vec<u8> = input
        .bytes()
        .take_while(|&b| b != b'=')
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let mut out = Vec::with_capacity((clean.len() * 3) / 4);
    let mut i = 0;
    while i < clean.len() {
        let rem = clean.len() - i;
        if rem == 1 {
            return None;
        }
        let a = val_of(clean[i])?;
        let b = val_of(clean[i + 1])?;
        out.push((a << 2) | (b >> 4));
        if rem >= 3 {
            let c = val_of(clean[i + 2])?;
            out.push((b << 4) | (c >> 2));
            if rem >= 4 {
                let d = val_of(clean[i + 3])?;
                out.push((c << 6) | d);
            }
        }
        i += 4;
    }
    Some(out)
}

/// Inspeksi pasif token JWT (`header.payload.sig`) tanpa brute-force/modifikasi.
pub fn inspect_jwt(token: &str) -> Option<String> {
    let mut parts = token.trim().split('.');
    let h_b64 = parts.next()?;
    let p_b64 = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() || !h_b64.starts_with("eyJ") {
        return None;
    }
    let header_bytes = decode_base64url(h_b64)?;
    let payload_bytes = decode_base64url(p_b64)?;
    let header_str = String::from_utf8(header_bytes).ok()?;
    let payload_str = String::from_utf8(payload_bytes).ok()?;
    if !header_str.trim_start().starts_with('{') || !payload_str.trim_start().starts_with('{') {
        return None;
    }
    let lower_h = header_str.to_ascii_lowercase();
    let alg = if lower_h.contains("\"none\"") {
        "none (PERINGATAN: alg=none!)"
    } else if lower_h.contains("hs256") {
        "HS256"
    } else if lower_h.contains("rs256") {
        "RS256"
    } else {
        "lainnya"
    };
    let has_exp = payload_str.contains("\"exp\"");
    if has_exp {
        Some(format!("JWT terdeteksi (alg={alg}, ada exp)"))
    } else {
        Some(format!("JWT terdeteksi (alg={alg}, tanpa klaim exp!)"))
    }
}

pub fn audit_set_cookies(headers: &HeaderMap, is_https: bool) -> (Vec<String>, Vec<String>) {
    let mut issues = Vec::new();
    let mut extra = Vec::new();
    for val in headers.get_all(reqwest::header::SET_COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        let mut parts = raw.split(';');
        let Some((name, cookie_val)) = parts.next().and_then(|kv| kv.split_once('=')) else {
            continue;
        };
        let name = name.trim();
        let attrs: Vec<String> = parts.map(|p| p.trim().to_ascii_lowercase()).collect();

        let has_httponly = attrs.iter().any(|a| a == "httponly");
        let has_secure = attrs.iter().any(|a| a == "secure");
        let samesite = attrs
            .iter()
            .find_map(|a| a.strip_prefix("samesite="))
            .map(str::to_string);

        let mut missing = Vec::new();
        if !has_httponly {
            missing.push("HttpOnly");
        }
        if is_https && !has_secure {
            missing.push("Secure");
        }
        match samesite.as_deref() {
            None => missing.push("SameSite"),
            Some("none") if !has_secure => missing.push("Secure(untuk SameSite=None)"),
            _ => {}
        }
        if !missing.is_empty() {
            issues.push(format!("{name}: tanpa {}", missing.join(", ")));
        }
        if let Some(jwt_info) = inspect_jwt(cookie_val) {
            extra.push(format!("cookie {name}: {jwt_info}"));
        }
    }
    (issues, extra)
}

pub fn evaluate_cors(headers: &HeaderMap) -> Option<String> {
    let acao = headers
        .get("access-control-allow-origin")
        .and_then(|v| v.to_str().ok())?
        .trim();
    let acac = headers
        .get("access-control-allow-credentials")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    if acao == CORS_PROBE_ORIGIN {
        if acac {
            Some(format!(
                "reflected origin + credentials=true (ACAO: {acao})"
            ))
        } else {
            Some(format!("reflected origin (ACAO: {acao})"))
        }
    } else if acao == "*" {
        if acac {
            Some("wildcard ACAO=* dengan credentials=true".to_string())
        } else {
            Some("ACAO=* (terbuka untuk semua origin)".to_string())
        }
    } else {
        None
    }
}

fn is_sensitive_route(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    ["/account", "/order", "/auth", "/api/", "/profile", "/admin", "/user"]
        .iter()
        .any(|p| lower.contains(p))
}

pub fn detect_mixed_content(html: &str, is_https: bool) -> Option<String> {
    if !is_https {
        return None;
    }
    let lower = html.to_ascii_lowercase();
    if lower.contains("src=\"http://")
        || lower.contains("src='http://")
        || lower.contains("action=\"http://")
        || lower.contains("action='http://")
    {
        Some("Mixed content: ada referensi src/action http:// pada halaman HTTPS".to_string())
    } else {
        None
    }
}

pub struct AuditReport {
    pub entries: Vec<AuditEntry>,
    pub wordlist_lines: Vec<String>,
}

fn check_cache_headers(headers: &HeaderMap, url: &str, has_cookies: bool) -> Option<String> {
    if !is_sensitive_route(url) && !has_cookies {
        return None;
    }
    let cc = headers
        .get(reqwest::header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase());
    match cc {
        Some(val) if val.contains("no-store") || val.contains("private") => None,
        Some(val) => Some(format!("Cache-Control kurang ketat untuk rute sensitif: '{val}'")),
        None => Some("Header Cache-Control tidak diset pada rute sensitif".to_string()),
    }
}

pub fn render_audit(entries: &[AuditEntry], extracted: &[String], fmt: OutputFormat) -> String {
    match fmt {
        OutputFormat::Json => {
            let results_json = if entries.is_empty() {
                String::new()
            } else {
                format!(
                    "\n{}\n  ",
                    entries
                        .iter()
                        .map(AuditEntry::to_json_object)
                        .collect::<Vec<_>>()
                        .join(",\n")
                )
            };
            let paths_json = extracted
                .iter()
                .map(|p| json_escape(p))
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "{{\n  \"results\": [{results_json}],\n  \"extracted_paths\": [{paths_json}]\n}}\n"
            )
        }
        OutputFormat::Csv => {
            let mut lines = Vec::with_capacity(entries.len() + 1);
            lines.push(
                "status,size,url,final_url,content_type,title,server,allowed_methods,missing_headers,cookie_issues,cors_finding,findings"
                    .to_string(),
            );
            for e in entries {
                lines.push(format!(
                    "{},{},{},{},{},{},{},{},{},{},{},{}",
                    e.status,
                    e.size,
                    csv_escape(&e.url),
                    csv_escape(&e.final_url),
                    csv_escape(e.content_type.as_deref().unwrap_or("")),
                    csv_escape(e.title.as_deref().unwrap_or("")),
                    csv_escape(e.server.as_deref().unwrap_or("")),
                    csv_escape(e.allowed_methods.as_deref().unwrap_or("")),
                    csv_escape(&e.missing_headers.join("; ")),
                    csv_escape(&e.cookie_issues.join("; ")),
                    csv_escape(e.cors_finding.as_deref().unwrap_or("")),
                    csv_escape(&e.extra_findings.join("; ")),
                ));
            }
            lines.join("\n") + "\n"
        }
        OutputFormat::Urls => {
            if extracted.is_empty() {
                entries
                    .iter()
                    .map(|e| e.final_url.clone())
                    .collect::<Vec<_>>()
                    .join("\n")
                    + "\n"
            } else {
                extracted.join("\n") + "\n"
            }
        }
        OutputFormat::Md => {
            let mut out = String::from("# Laporan Audit Keamanan Web (`ketok`)\n\n");
            out.push_str("| Status | URL | Title | Server | Header Hilang | Catatan Tambahan |\n");
            out.push_str("|---|---|---|---|---|---|\n");
            for e in entries {
                let mut notes = Vec::new();
                if let Some(m) = &e.allowed_methods {
                    notes.push(format!("Methods: {m}"));
                }
                if !e.cookie_issues.is_empty() {
                    notes.push(format!("Cookie: {}", e.cookie_issues.join("; ")));
                }
                if let Some(c) = &e.cors_finding {
                    notes.push(format!("CORS: {c}"));
                }
                notes.extend(e.extra_findings.iter().cloned());
                out.push_str(&format!(
                    "| {} | {} | {} | {} | {} | {} |\n",
                    e.status,
                    md_escape(&e.url),
                    md_escape(e.title.as_deref().unwrap_or("-")),
                    md_escape(e.server.as_deref().unwrap_or("-")),
                    md_escape(&if e.missing_headers.is_empty() {
                        "lengkap".to_string()
                    } else {
                        e.missing_headers.join(", ")
                    }),
                    md_escape(&if notes.is_empty() {
                        "-".to_string()
                    } else {
                        notes.join(" / ")
                    }),
                ));
            }
            if !extracted.is_empty() {
                out.push_str("\n## Path Hasil Ekstraksi (`robots.txt` / `sitemap.xml` / JS)\n\n");
                for p in extracted {
                    out.push_str(&format!("- `{p}`\n"));
                }
            }
            out
        }
        OutputFormat::Text => {
            let mut out = String::new();
            for e in entries {
                out.push_str(&format!("[{}] {} ({} bytes)", e.status, e.url, e.size));
                if e.final_url != e.url {
                    out.push_str(&format!(" -> {}", e.final_url));
                }
                out.push('\n');
                if let Some(ct) = &e.content_type {
                    out.push_str(&format!("  type   : {ct}\n"));
                }
                if let Some(t) = &e.title {
                    out.push_str(&format!("  title  : {t}\n"));
                }
                if let Some(s) = &e.server {
                    out.push_str(&format!("  server : {s}\n"));
                }
                if let Some(m) = &e.allowed_methods {
                    out.push_str(&format!("  methods: {m}\n"));
                }
                if e.missing_headers.is_empty() {
                    out.push_str("  headers: lengkap\n");
                } else {
                    out.push_str(&format!("  missing: {}\n", e.missing_headers.join(", ")));
                }
                if !e.cookie_issues.is_empty() {
                    out.push_str(&format!("  cookie : {}\n", e.cookie_issues.join(" | ")));
                }
                if let Some(cors) = &e.cors_finding {
                    out.push_str(&format!("  cors   : {cors}\n"));
                }
                for f in &e.extra_findings {
                    out.push_str(&format!("  temuan : {f}\n"));
                }
            }
            if !extracted.is_empty() {
                out.push_str("\n[path diekstrak dari robots.txt / sitemap.xml / JS]\n");
                for p in extracted {
                    out.push_str(&format!("  {p}\n"));
                }
            }
            out
        }
    }
}

pub async fn run_audit(cfg: AuditConfig) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(run_audit_detailed(cfg).await?.wordlist_lines)
}

pub async fn run_audit_detailed(
    cfg: AuditConfig,
) -> Result<AuditReport, Box<dyn std::error::Error>> {
    let raw = std::fs::read_to_string(&cfg.audit_path)?;
    let urls = extract_urls_from_file_with_base(&raw, cfg.base_url.as_deref());
    if urls.is_empty() {
        return Err(format!(
            "tidak ada URL ditemukan di {} (jika file berformat teks, sertakan URL target: ketok <URL> --audit {})",
            cfg.audit_path.display(),
            cfg.audit_path.display()
        )
        .into());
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
    eprintln!("audit    : {} ({} URL)", cfg.audit_path.display(), urls.len());
    if let Some(r) = cfg.rate {
        eprintln!("rate     : {r:.0} req/detik, retry maks {}", cfg.retries);
    }
    eprintln!();

    let semaphore = Arc::new(Semaphore::new(cfg.threads.max(1)));
    let mut handles = Vec::with_capacity(urls.len());
    let extract_js = cfg.extract_js;
    let retries = cfg.retries;

    for (idx, url) in urls.into_iter().enumerate() {
        let semaphore = semaphore.clone();
        let client = client.clone();
        let rate_limiter = rate_limiter.clone();
        handles.push(tokio::spawn(async move {
            let _permit = semaphore.acquire_owned().await.expect("semaphore tutup");
            match send_get_with_retry(
                &client,
                &url,
                Some(CORS_PROBE_ORIGIN),
                rate_limiter.as_ref(),
                retries,
            )
            .await
            {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let final_url = resp.url().to_string();
                    let headers = resp.headers().clone();
                    let bytes = resp.bytes().await.unwrap_or_default();
                    let size = bytes.len();
                    let body = String::from_utf8_lossy(&bytes).into_owned();

                    let content_type = headers
                        .get(reqwest::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.to_string());

                    let server_parts: Vec<String> = ["server", "x-powered-by"]
                        .iter()
                        .filter_map(|name| {
                            headers
                                .get(*name)
                                .and_then(|v| v.to_str().ok())
                                .map(|val| format!("{name}: {val}"))
                        })
                        .collect();
                    let server = if server_parts.is_empty() {
                        None
                    } else {
                        Some(server_parts.join("; "))
                    };

                    let is_https = final_url.starts_with("https://");
                    let mut missing_headers = Vec::new();
                    if is_https && !headers.contains_key("strict-transport-security") {
                        missing_headers.push("strict-transport-security");
                    }
                    for h in [
                        "content-security-policy",
                        "x-frame-options",
                        "x-content-type-options",
                        "referrer-policy",
                    ] {
                        if !headers.contains_key(h) {
                            missing_headers.push(h);
                        }
                    }

                    let (cookie_issues, mut extra_findings) =
                        audit_set_cookies(&headers, is_https);
                    let cors_finding = evaluate_cors(&headers);
                    let title = extract_html_title(&body);

                    if is_directory_listing(&body) {
                        extra_findings.push("Directory listing terbuka (Index of /)".to_string());
                    }
                    if let Some(mixed) = detect_mixed_content(&body, is_https) {
                        extra_findings.push(mixed);
                    }
                    let has_cookies = headers.contains_key(reqwest::header::SET_COOKIE);
                    if let Some(cache_warn) = check_cache_headers(&headers, &final_url, has_cookies)
                    {
                        extra_findings.push(cache_warn);
                    }

                    // Cek OPTIONS pada rute API atau endpoint yang membalas 405
                    let mut allowed_methods = None;
                    if status == 405 || url.to_ascii_lowercase().contains("/api") {
                        if let Ok(opt_resp) = send_request_with_retry(
                            &client,
                            Method::OPTIONS,
                            &final_url,
                            None,
                            rate_limiter.as_ref(),
                            0,
                        )
                        .await
                        {
                            let allow_val = opt_resp
                                .headers()
                                .get(reqwest::header::ALLOW)
                                .or_else(|| {
                                    opt_resp.headers().get("access-control-allow-methods")
                                })
                                .and_then(|v| v.to_str().ok())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string);
                            if let Some(ref methods_str) = allow_val {
                                let upper = methods_str.to_ascii_uppercase();
                                if upper.contains("TRACE") {
                                    extra_findings
                                        .push("HTTP TRACE method aktif pada Allow header".into());
                                }
                            }
                            allowed_methods = allow_val;
                        }
                    }

                    let mut paths = Vec::new();
                    let lower_url = url.to_ascii_lowercase();
                    if lower_url.ends_with("/robots.txt") {
                        paths.extend(extract_robots_paths(&body));
                    }
                    if lower_url.ends_with("/sitemap.xml") || body.contains("<loc>") {
                        paths.extend(extract_sitemap_paths(&body, &url));
                    }
                    let mut script_urls = Vec::new();
                    if extract_js
                        && content_type
                            .as_deref()
                            .map(|ct| ct.contains("html") || ct.contains("javascript"))
                            .unwrap_or(false)
                    {
                        paths.extend(extract_js_routes(&body));
                        script_urls = extract_same_origin_scripts(&body, &final_url);
                    }

                    Ok((
                        idx,
                        AuditEntry {
                            url,
                            final_url,
                            status,
                            size,
                            content_type,
                            title,
                            server,
                            allowed_methods,
                            missing_headers,
                            cookie_issues,
                            cors_finding,
                            extra_findings,
                        },
                        paths,
                        script_urls,
                    ))
                }
                Err(e) => Err((url, e.to_string())),
            }
        }));
    }

    let mut entries_indexed: Vec<(usize, AuditEntry)> = Vec::new();
    let mut extracted_paths: Vec<String> = Vec::new();
    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut js_queue: Vec<String> = Vec::new();
    let mut seen_js: HashSet<String> = HashSet::new();
    let mut err_count = 0usize;

    for h in handles {
        match h.await? {
            Ok((idx, entry, paths, scripts)) => {
                entries_indexed.push((idx, entry));
                for p in paths {
                    if seen_paths.insert(p.clone()) {
                        extracted_paths.push(p);
                    }
                }
                for s in scripts {
                    if js_queue.len() < MAX_JS_BUNDLES && seen_js.insert(s.clone()) {
                        js_queue.push(s);
                    }
                }
            }
            Err((url, err)) => {
                err_count += 1;
                eprintln!("[!] gagal audit {url}: {err}");
            }
        }
    }

    // Scan hingga MAX_JS_BUNDLES bundle JS same-origin: rute API, source maps (.js.map), & secret hints.
    let mut js_findings: Vec<String> = Vec::new();
    if cfg.extract_js && !js_queue.is_empty() {
        eprintln!("js-scan  : memeriksa {} bundle JS...", js_queue.len());
        let mut js_handles = Vec::with_capacity(js_queue.len());
        for js_url in js_queue {
            let semaphore = semaphore.clone();
            let client = client.clone();
            let rate_limiter = rate_limiter.clone();
            js_handles.push(tokio::spawn(async move {
                let _permit = semaphore.acquire_owned().await.expect("semaphore tutup");
                let Ok(resp) =
                    send_get_with_retry(&client, &js_url, None, rate_limiter.as_ref(), retries)
                        .await
                else {
                    return (Vec::new(), Vec::new());
                };
                if !resp.status().is_success() {
                    return (Vec::new(), Vec::new());
                }
                let body = resp.text().await.unwrap_or_default();
                let routes = extract_js_routes(&body);
                let mut findings = detect_secret_hints(&body)
                    .into_iter()
                    .map(|h| format!("{h} di {js_url}"))
                    .collect::<Vec<_>>();

                if let Some(map_url) = extract_sourcemap_url(&body, &js_url) {
                    if let Ok(mresp) =
                        send_get_with_retry(&client, &map_url, None, rate_limiter.as_ref(), 0)
                            .await
                    {
                        if mresp.status().as_u16() == 200 {
                            findings.push(format!("Source map terbuka (200 OK): {map_url}"));
                        }
                    }
                }
                (routes, findings)
            }));
        }
        for jh in js_handles {
            if let Ok((routes, findings)) = jh.await {
                for r in routes {
                    if seen_paths.insert(r.clone()) {
                        extracted_paths.push(r);
                    }
                }
                for f in findings {
                    if !js_findings.contains(&f) {
                        js_findings.push(f);
                    }
                }
            }
        }
    }

    entries_indexed.sort_by_key(|(idx, _)| *idx);
    let mut entries: Vec<AuditEntry> = entries_indexed.into_iter().map(|(_, e)| e).collect();
    if !js_findings.is_empty() {
        if let Some(first) = entries.first_mut() {
            first.extra_findings.extend(js_findings);
        }
    }

    let stdout_fmt = cfg.format.unwrap_or(OutputFormat::Text);
    print!("{}", render_audit(&entries, &extracted_paths, stdout_fmt));

    eprintln!(
        "selesai audit: {} URL dicek, {} path diekstrak, {} error",
        entries.len(),
        extracted_paths.len(),
        err_count
    );

    if let Some(out) = &cfg.output {
        let file_fmt = cfg
            .format
            .unwrap_or_else(|| OutputFormat::from_output_path(out));
        std::fs::write(out, render_audit(&entries, &extracted_paths, file_fmt))?;
        eprintln!("hasil audit disimpan ke {} ({:?})", out.display(), file_fmt);
    }

    let wordlist_lines: Vec<String> = extracted_paths
        .iter()
        .filter_map(|p| {
            let clean = if p.starts_with("http://") || p.starts_with("https://") {
                p.split("://")
                    .nth(1)
                    .and_then(|r| r.find('/').map(|i| &r[i..]))
                    .unwrap_or("")
            } else {
                p.as_str()
            };
            let trimmed = clean.trim_matches('/');
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        })
        .collect();

    if let Some(paths_out) = &cfg.save_paths {
        std::fs::write(
            paths_out,
            if wordlist_lines.is_empty() {
                String::new()
            } else {
                wordlist_lines.join("\n") + "\n"
            },
        )?;
        eprintln!(
            "path hasil ekstraksi disimpan ke {} ({} item)",
            paths_out.display(),
            wordlist_lines.len()
        );
    }

    Ok(AuditReport {
        entries,
        wordlist_lines,
    })
}
