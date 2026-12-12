use crate::audit::{run_audit_detailed, AuditConfig, AuditEntry};
use crate::diff::{compute_diff, parse_scan_json, render_diff, DiffReport};
use crate::js::{run_js_inspect, JsConfig, JsReportEntry};
use crate::net::{json_escape, md_escape, unescape_json_string, OutputFormat};
use crate::params::{run_params, ParamFinding, ParamMethod, ParamsConfig};
use crate::scanner::{normalize_target_url, run_scan, Found, ScanConfig};
use crate::subs::{run_subs, LiveHost, SubsConfig};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct ScopeGuard {
    allowed_domains: Vec<String>,
}

impl ScopeGuard {
    pub fn from_target_and_scope(target: &str, scope_spec: Option<&str>) -> Self {
        let mut allowed = Vec::new();
        if let Some(spec) = scope_spec {
            for part in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let host = extract_host(part).to_ascii_lowercase();
                if !host.is_empty() && !allowed.contains(&host) {
                    allowed.push(host);
                }
            }
        }
        if allowed.is_empty() {
            let host = extract_host(target).to_ascii_lowercase();
            let stripped = host.strip_prefix("www.").unwrap_or(&host).to_string();
            if !stripped.is_empty() {
                allowed.push(stripped);
            }
        }
        Self {
            allowed_domains: allowed,
        }
    }

    pub fn is_in_scope(&self, url_or_host: &str) -> bool {
        let host = extract_host(url_or_host).to_ascii_lowercase();
        if host.is_empty() {
            return false;
        }
        self.allowed_domains
            .iter()
            .any(|d| host == *d || host.ends_with(&format!(".{d}")))
    }

    pub fn summary(&self) -> String {
        self.allowed_domains.join(", ")
    }
}

pub fn extract_host(url_or_host: &str) -> String {
    let without_scheme = url_or_host
        .trim()
        .split("://")
        .last()
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("");
    // Tangani host:port (abaikan IPv6 bracket sederhana bila ada)
    if let Some(rest) = without_scheme.strip_prefix('[') {
        rest.split(']').next().unwrap_or("").to_string()
    } else {
        without_scheme
            .split(':')
            .next()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_string()
    }
}

fn is_local_or_ip_host(host: &str) -> bool {
    host == "localhost"
        || host.parse::<std::net::IpAddr>().is_ok()
}

#[derive(Clone, Debug)]
pub struct AutoConfig {
    pub target: String,
    pub scope: Option<String>,
    pub out_dir: Option<PathBuf>,
    pub profile: Option<String>,
    pub threads: usize,
    pub timeout_ms: u64,
    pub insecure: bool,
    pub user_agent: Option<String>,
    pub rate: Option<f64>,
    pub retries: usize,
    pub headers: Vec<String>,
    pub cookie: Option<String>,
    pub proxy: Option<String>,
    pub skip_subs: bool,
}

fn json_field_str(raw: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = raw.find(&needle)?;
    let rest = raw[pos + needle.len()..].trim_start().strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            return Some(unescape_json_string(&rest[..i]));
        }
        i += 1;
    }
    None
}

fn json_field_num(raw: &str, key: &str) -> Option<f64> {
    let needle = format!("\"{key}\"");
    let pos = raw.find(&needle)?;
    let rest = raw[pos + needle.len()..].trim_start().strip_prefix(':')?.trim_start();
    let token: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    token.parse().ok()
}

fn json_field_bool(raw: &str, key: &str) -> Option<bool> {
    let needle = format!("\"{key}\"");
    let pos = raw.find(&needle)?;
    let rest = raw[pos + needle.len()..].trim_start().strip_prefix(':')?.trim_start();
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn json_field_str_array(raw: &str, key: &str) -> Vec<String> {
    let needle = format!("\"{key}\"");
    let Some(pos) = raw.find(&needle) else {
        return Vec::new();
    };
    let Some(rest) = raw[pos + needle.len()..].trim_start().strip_prefix(':') else {
        return Vec::new();
    };
    let Some(after_open) = rest.trim_start().strip_prefix('[') else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let bytes = after_open.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b']' => break,
            b'"' => {
                i += 1;
                let start = i;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        break;
                    }
                    i += 1;
                }
                if i <= bytes.len() {
                    out.push(unescape_json_string(&after_open[start..i]));
                }
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// Muat konfigurasi JSON (`target.json`) untuk mode `--auto`.
pub fn apply_json_config_file(path: &Path, cfg: &mut AutoConfig) -> Result<(), String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("gagal membaca config {}: {e}", path.display()))?;
    let target = json_field_str(&raw, "target")
        .ok_or_else(|| format!("config {} harus memiliki field \"target\"", path.display()))?;
    cfg.target = target;
    if cfg.scope.is_none() {
        cfg.scope = json_field_str(&raw, "scope");
    }
    if cfg.out_dir.is_none() {
        cfg.out_dir = json_field_str(&raw, "out_dir").map(PathBuf::from);
    }
    if cfg.profile.is_none() {
        cfg.profile = json_field_str(&raw, "profile");
    }
    if cfg.rate.is_none() {
        cfg.rate = json_field_num(&raw, "rate");
    }
    if let Some(t) = json_field_num(&raw, "threads") {
        cfg.threads = (t as usize).max(1);
    }
    if cfg.cookie.is_none() {
        cfg.cookie = json_field_str(&raw, "cookie");
    }
    if cfg.headers.is_empty() {
        cfg.headers = json_field_str_array(&raw, "headers");
    }
    if cfg.proxy.is_none() {
        cfg.proxy = json_field_str(&raw, "proxy");
    }
    if let Some(b) = json_field_bool(&raw, "skip_subs") {
        cfg.skip_subs = cfg.skip_subs || b;
    }
    if let Some(b) = json_field_bool(&raw, "insecure") {
        cfg.insecure = cfg.insecure || b;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Low => "LOW",
            Self::Info => "INFO",
        }
    }
}

#[derive(Clone, Debug)]
pub struct SecurityFinding {
    pub severity: Severity,
    pub title: String,
    pub target: String,
    pub evidence: String,
    pub remediation: String,
}

impl SecurityFinding {
    fn to_json_object(&self) -> String {
        format!(
            "    {{\"severity\": {}, \"title\": {}, \"target\": {}, \"evidence\": {}, \"remediation\": {}}}",
            json_escape(self.severity.label()),
            json_escape(&self.title),
            json_escape(&self.target),
            json_escape(&self.evidence),
            json_escape(&self.remediation),
        )
    }
}

fn is_sensitive_exposed_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        ".env",
        ".git/config",
        ".git/head",
        "backup.sql",
        "backup.zip",
        "db.sql",
        "dump.sql",
        "site.zip",
        "archive.zip",
        "www.zip",
        "phpinfo.php",
        "server-status",
        "server-info",
        "actuator/env",
    ]
    .iter()
    .any(|p| lower == *p || lower.ends_with(&format!("/{p}")))
}

pub fn classify_findings(
    base_url: &str,
    scan_founds: &[Found],
    stage2_founds: &[Found],
    audit_entries: &[AuditEntry],
    js_entries: &[JsReportEntry],
    param_hits: &[ParamFinding],
) -> Vec<SecurityFinding> {
    let mut findings = Vec::new();
    let mut seen_keys = HashSet::new();
    let mut push_unique = |f: SecurityFinding| {
        let key = format!("{}|{}|{}", f.severity.label(), f.title, f.target);
        if seen_keys.insert(key) {
            findings.push(f);
        }
    };

    for f in scan_founds.iter().chain(stage2_founds.iter()) {
        if f.status == 200 && is_sensitive_exposed_path(&f.display_path) {
            push_unique(SecurityFinding {
                severity: Severity::High,
                title: "Sensitif File / Konfigurasi Terbuka (200 OK)".to_string(),
                target: f.full_url(base_url),
                evidence: format!("GET /{} mengembalikan HTTP 200 ({} bytes)", f.display_path, f.size),
                remediation: "Hapus file sensitif/arsip/VCS dari webroot produksi, rotasi kredensial yang mungkin terekspos, dan blokir akses pada konfigurasi web server.".to_string(),
            });
        }
    }

    for entry in audit_entries {
        if let Some(cors) = &entry.cors_finding {
            let sev = if cors.contains("credentials=true") {
                Severity::High
            } else if cors.contains("reflected") {
                Severity::Medium
            } else {
                Severity::Info
            };
            push_unique(SecurityFinding {
                severity: sev,
                title: format!("Konfigurasi CORS ({cors})"),
                target: entry.final_url.clone(),
                evidence: cors.clone(),
                remediation: "Batasi header Access-Control-Allow-Origin hanya ke daftar domain frontend tepercaya (hindari pantulan Origin sembarang atau wildcard dengan credentials).".to_string(),
            });
        }

        for cookie_issue in &entry.cookie_issues {
            push_unique(SecurityFinding {
                severity: Severity::Medium,
                title: "Atribut Keamanan Cookie Kurang".to_string(),
                target: entry.final_url.clone(),
                evidence: cookie_issue.clone(),
                remediation: "Tambahkan atribut HttpOnly, Secure (untuk HTTPS), dan SameSite=Lax/Strict pada cookie sesi.".to_string(),
            });
        }

        if !entry.missing_headers.is_empty() {
            push_unique(SecurityFinding {
                severity: Severity::Low,
                title: "Security Header Standar Belum Terpasang".to_string(),
                target: entry.final_url.clone(),
                evidence: format!("Hilang: {}", entry.missing_headers.join(", ")),
                remediation: "Pasang header Strict-Transport-Security, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, dan Referrer-Policy di reverse proxy atau aplikasi.".to_string(),
            });
        }

        if let Some(srv) = &entry.server {
            if srv.to_ascii_lowercase().contains("x-powered-by") {
                push_unique(SecurityFinding {
                    severity: Severity::Low,
                    title: "Technology Stack Disclosure (X-Powered-By)".to_string(),
                    target: entry.final_url.clone(),
                    evidence: srv.clone(),
                    remediation: "Nonaktifkan header X-Powered-By (misal poweredByHeader: false di Next.js) agar tidak membocorkan detail framework.".to_string(),
                });
            }
        }

        for extra in &entry.extra_findings {
            let lower = extra.to_ascii_lowercase();
            let (sev, rem) = if lower.contains("alg=none") {
                (
                    Severity::High,
                    "Tolak algoritma JWT 'none' di sisi server dan wajibkan verifikasi signature dengan secret/key kuat.",
                )
            } else if lower.contains("source map terbuka") {
                (
                    Severity::Medium,
                    "Jangan upload atau sajikan file *.js.map di environment produksi.",
                )
            } else if lower.contains("directory listing") {
                (
                    Severity::Medium,
                    "Matikan autoindex / directory listing di web server (Nginx/Apache).",
                )
            } else if lower.contains("cache-control") {
                (
                    Severity::Medium,
                    "Tambahkan Cache-Control: no-store, private pada endpoint sensitif.",
                )
            } else if lower.contains("trace method") {
                (
                    Severity::Medium,
                    "Nonaktifkan HTTP method TRACE pada konfigurasi web server.",
                )
            } else if lower.contains("mixed content") {
                (
                    Severity::Low,
                    "Ubah semua referensi aset dan form action http:// menjadi https://.",
                )
            } else if lower.contains("pattern") || lower.contains("pem header") {
                (
                    Severity::High,
                    "Pindahkan key/secret dari kode frontend ke server-side environment variable dan lakukan rotasi key.",
                )
            } else {
                (
                    Severity::Info,
                    "Tinjau konfigurasi terkait pada endpoint ini.",
                )
            };
            push_unique(SecurityFinding {
                severity: sev,
                title: extra.clone(),
                target: entry.final_url.clone(),
                evidence: extra.clone(),
                remediation: rem.to_string(),
            });
        }
    }

    for js in js_entries {
        if let Some(sm) = &js.open_sourcemap {
            push_unique(SecurityFinding {
                severity: Severity::Medium,
                title: "Source Map JS Terbuka (200 OK)".to_string(),
                target: sm.clone(),
                evidence: format!("Terreferensi dari {}", js.url),
                remediation: "Hapus file .js.map dari public deployment atau batasi aksesnya hanya untuk internal debugging.".to_string(),
            });
        }
        for hint in &js.secret_hints {
            push_unique(SecurityFinding {
                severity: Severity::High,
                title: format!("Indikasi Secret di Bundle JS: {hint}"),
                target: js.url.clone(),
                evidence: hint.clone(),
                remediation: "Pastikan tidak ada private API key di kode klien; pindahkan ke backend dan rotasi key.".to_string(),
            });
        }
        if !js.dom_sinks.is_empty() {
            push_unique(SecurityFinding {
                severity: Severity::Info,
                title: "DOM Sink Ditemukan di JS (Review Manual XSS)".to_string(),
                target: js.url.clone(),
                evidence: format!("Sink: {}", js.dom_sinks.join(", ")),
                remediation: "Pastikan setiap data user yang masuk ke DOM sink disanitasi atau di-encode dengan aman.".to_string(),
            });
        }
    }

    for p in param_hits {
        let sev = if p.reason.contains("reflected") {
            Severity::Medium
        } else {
            Severity::Info
        };
        push_unique(SecurityFinding {
            severity: sev,
            title: format!("Parameter Aktif Ditemukan: {}={}", p.method, p.name),
            target: p.example_url.clone(),
            evidence: p.reason.clone(),
            remediation: if sev == Severity::Medium {
                "Pastikan parameter yang dipantulkan di-encode sesuai konteks HTML/JSON/URL untuk mencegah XSS.".to_string()
            } else {
                "Pastikan validasi input dan otorisasi diterapkan pada parameter ini.".to_string()
            },
        });
    }

    findings.sort_by_key(|f| f.severity);
    findings
}

pub struct ReportContext<'a> {
    pub target: &'a str,
    pub scope: &'a ScopeGuard,
    pub live_hosts: &'a [LiveHost],
    pub scan_founds: &'a [Found],
    pub stage2_founds: &'a [Found],
    pub js_entries: &'a [JsReportEntry],
    pub param_hits: &'a [ParamFinding],
    pub diff_report: Option<&'a DiffReport>,
    pub findings: &'a [SecurityFinding],
}

pub fn render_consolidated_markdown(ctx: &ReportContext<'_>) -> String {
    let target = ctx.target;
    let scope = ctx.scope;
    let live_hosts = ctx.live_hosts;
    let scan_founds = ctx.scan_founds;
    let stage2_founds = ctx.stage2_founds;
    let js_entries = ctx.js_entries;
    let param_hits = ctx.param_hits;
    let diff_report = ctx.diff_report;
    let findings = ctx.findings;
    let count_sev = |sev: Severity| findings.iter().filter(|f| f.severity == sev).count();

    let mut out = format!("# Laporan Automasi Recon & Security Audit: {target}\n\n");
    out.push_str("## 1. Ringkasan Eksekutif\n\n");
    out.push_str(&format!("- **Target Utama:** `{target}`\n"));
    out.push_str(&format!("- **Scope Allowlist:** `{}`\n", scope.summary()));
    out.push_str(&format!("- **Host Hidup Terdeteksi:** {}\n", live_hosts.len()));
    out.push_str(&format!(
        "- **Total Endpoint Ditemukan:** {} (Tahap 1: {}, Tahap 2: {})\n",
        scan_founds.len() + stage2_founds.len(),
        scan_founds.len(),
        stage2_founds.len()
    ));
    out.push_str(&format!("- **Bundle JS Dianalisis:** {}\n", js_entries.len()));
    out.push_str(&format!("- **Parameter Aktif Ditemukan:** {}\n", param_hits.len()));
    out.push_str(&format!(
        "- **Ringkasan Temuan:** HIGH: **{}** | MEDIUM: **{}** | LOW: **{}** | INFO: **{}**\n\n",
        count_sev(Severity::High),
        count_sev(Severity::Medium),
        count_sev(Severity::Low),
        count_sev(Severity::Info),
    ));

    if !live_hosts.is_empty() {
        out.push_str("## 2. Aset & Subdomain Hidup (In-Scope)\n\n");
        out.push_str("| Status | URL | IP | Title | Server |\n");
        out.push_str("|---|---|---|---|---|\n");
        for h in live_hosts {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} |\n",
                h.status,
                md_escape(&h.url),
                md_escape(h.ip.as_deref().unwrap_or("-")),
                md_escape(h.title.as_deref().unwrap_or("-")),
                md_escape(h.server.as_deref().unwrap_or("-")),
            ));
        }
        out.push('\n');
    }

    out.push_str("## 3. Temuan & Rekomendasi Perbaikan\n\n");
    if findings.is_empty() {
        out.push_str("_Tidak ada temuan konfigurasi atau exposure yang tercatat._\n\n");
    } else {
        for (i, f) in findings.iter().enumerate() {
            out.push_str(&format!(
                "### {}. [{}] {}\n- **Target:** `{}`\n- **Bukti:** {}\n- **Rekomendasi:** {}\n\n",
                i + 1,
                f.severity.label(),
                f.title,
                f.target,
                f.evidence,
                f.remediation
            ));
        }
    }

    if let Some(diff) = diff_report {
        out.push_str("## 4. Perubahan dari Baseline Sebelumnya (Diff)\n\n```text\n");
        out.push_str(&render_diff(diff, OutputFormat::Text));
        out.push_str("```\n\n");
    }

    out.push_str("## 5. Langkah Verifikasi Manual Lanjutan (Burp Suite / Proxy)\n\n");
    out.push_str("1. Review request endpoint akun/API di Burp HTTP History (uji kontrol akses / IDOR dengan 2 akun berbeda).\n");
    out.push_str("2. Uji logika bisnis (checkout, voucher, perubahan harga/kuantitas) serta proteksi CSRF secara manual.\n");
    out.push_str("3. Untuk parameter `reflected` atau JS DOM sinks yang tercatat di atas, periksa sanitasi input/output di kode sumber.\n");
    out
}

pub fn render_consolidated_json(
    target: &str,
    scope: &ScopeGuard,
    findings: &[SecurityFinding],
) -> String {
    let items = findings
        .iter()
        .map(SecurityFinding::to_json_object)
        .collect::<Vec<_>>()
        .join(",\n");
    format!(
        "{{\n  \"target\": {},\n  \"scope\": {},\n  \"total_findings\": {},\n  \"findings\": [\n{}\n  ]\n}}\n",
        json_escape(target),
        json_escape(&scope.summary()),
        findings.len(),
        items
    )
}

pub async fn run_auto(mut cfg: AutoConfig) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let maybe_cfg_path = PathBuf::from(&cfg.target);
    if maybe_cfg_path.exists()
        && maybe_cfg_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("json"))
            .unwrap_or(false)
    {
        apply_json_config_file(&maybe_cfg_path, &mut cfg)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    }

    let base_url = normalize_target_url(&cfg.target);
    let host = extract_host(&base_url);
    let scope = ScopeGuard::from_target_and_scope(&base_url, cfg.scope.as_deref());

    let out_dir = cfg.out_dir.clone().unwrap_or_else(|| {
        let safe_host: String = host
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' })
            .collect();
        PathBuf::from("ketok-reports").join(safe_host)
    });
    std::fs::create_dir_all(&out_dir)?;

    let scan_json = out_dir.join("scan.json");
    let prev_baseline = out_dir.join("baseline-scan.json");
    let audit_json = out_dir.join("audit.json");
    let paths_txt = out_dir.join("paths.txt");
    let stage2_json = out_dir.join("stage2.json");
    let js_dir = out_dir.join("js-pretty");
    let js_json = out_dir.join("js-report.json");
    let params_json = out_dir.join("params.json");
    let subs_json = out_dir.join("subs.json");
    let report_md = out_dir.join("report.md");
    let report_json = out_dir.join("report.json");

    eprintln!("======================================================");
    eprintln!(" ketok --auto | Target: {base_url}");
    eprintln!(" Scope : {} | Folder: {}", scope.summary(), out_dir.display());
    eprintln!("======================================================");

    // Tahap 1: Subdomain & Live Host Discovery (dilewati untuk localhost/IP atau --skip-subs)
    let mut live_hosts: Vec<LiveHost> = Vec::new();
    if !cfg.skip_subs && !is_local_or_ip_host(&host) {
        eprintln!("\n[1/6] Subdomain & Live Host Discovery...");
        if let Ok(subs) = run_subs(SubsConfig {
            target: host.clone(),
            scope: Some(scope.summary()),
            output: Some(subs_json),
            format: Some(OutputFormat::Json),
            threads: cfg.threads.min(25),
            timeout_ms: cfg.timeout_ms,
            insecure: cfg.insecure,
            user_agent: cfg.user_agent.clone(),
            rate: cfg.rate,
            retries: cfg.retries,
            headers: cfg.headers.clone(),
            cookie: cfg.cookie.clone(),
            proxy: cfg.proxy.clone(),
        })
        .await
        {
            live_hosts = subs
                .into_iter()
                .filter(|h| scope.is_in_scope(&h.url))
                .collect();
        }
    } else {
        eprintln!("\n[1/6] Subdomain discovery dilewati (target lokal/IP atau --skip-subs).");
    }

    // Tahap 2: Discovery pada target utama
    eprintln!("\n[2/6] Content Discovery pada {base_url}...");
    let scan_founds = run_scan(ScanConfig {
        raw_url: base_url.clone(),
        wordlist: None,
        profile: Some(cfg.profile.clone().unwrap_or_else(|| "all".to_string())),
        threads: cfg.threads,
        extensions: None,
        status: "200,204,301,302,307,401,403,405".to_string(),
        timeout_ms: cfg.timeout_ms,
        output: Some(scan_json.clone()),
        user_agent: cfg.user_agent.clone(),
        insecure: cfg.insecure,
        recursive: true,
        depth: Some(2),
        format: None,
        filter_size: None,
        rate: cfg.rate,
        retries: cfg.retries,
        headers: cfg.headers.clone(),
        cookie: cfg.cookie.clone(),
        follow_redirects: false,
        auto_calibrate: true,
        handle_ctrl_c: true,
        proxy: cfg.proxy.clone(),
    })
    .await?;

    // Cek baseline diff sebelum menimpa baseline-scan.json
    let diff_report: Option<DiffReport> = if prev_baseline.exists() {
        let old_raw = std::fs::read_to_string(&prev_baseline).unwrap_or_default();
        let new_raw = std::fs::read_to_string(&scan_json).unwrap_or_default();
        let old_recs = parse_scan_json(&old_raw);
        let new_recs = parse_scan_json(&new_raw);
        Some(compute_diff(&old_recs, &new_recs))
    } else {
        None
    };
    let _ = std::fs::copy(&scan_json, &prev_baseline);

    // Tahap 3: Security Posture Audit
    eprintln!("\n[3/6] Security Posture Audit...");
    let audit_report = if !scan_founds.is_empty() {
        run_audit_detailed(AuditConfig {
            audit_path: scan_json.clone(),
            base_url: Some(base_url.clone()),
            output: Some(audit_json),
            save_paths: Some(paths_txt.clone()),
            format: None,
            threads: cfg.threads.min(25),
            timeout_ms: cfg.timeout_ms,
            insecure: cfg.insecure,
            user_agent: cfg.user_agent.clone(),
            rate: cfg.rate,
            retries: cfg.retries,
            extract_js: true,
            headers: cfg.headers.clone(),
            cookie: cfg.cookie.clone(),
            proxy: cfg.proxy.clone(),
        })
        .await?
    } else {
        crate::audit::AuditReport {
            entries: Vec::new(),
            wordlist_lines: Vec::new(),
        }
    };

    // Tahap 4: JS Unminify & Deep Analysis
    eprintln!("\n[4/6] JS Bundle Unminify & Analysis...");
    let js_target = if scan_founds.is_empty() {
        base_url.clone()
    } else {
        scan_json.display().to_string()
    };
    let js_entries = run_js_inspect(JsConfig {
        target: js_target,
        js_dir: Some(js_dir),
        output: Some(js_json),
        format: None,
        timeout_ms: cfg.timeout_ms.max(8000),
        insecure: cfg.insecure,
        user_agent: cfg.user_agent.clone(),
        rate: cfg.rate,
        retries: cfg.retries,
        headers: cfg.headers.clone(),
        cookie: cfg.cookie.clone(),
        proxy: cfg.proxy.clone(),
    })
    .await
    .unwrap_or_default();

    // Tahap 5: Stage-2 Scan + Parameter Discovery (dibatasi dalam scope)
    let mut stage2_founds = Vec::new();
    let in_scope_paths: Vec<String> = audit_report
        .wordlist_lines
        .iter()
        .filter(|p| {
            let candidate = format!("{base_url}/{}", p.trim_start_matches('/'));
            scope.is_in_scope(&candidate)
        })
        .cloned()
        .collect();

    if !in_scope_paths.is_empty() {
        std::fs::write(&paths_txt, in_scope_paths.join("\n") + "\n")?;
        eprintln!(
            "\n[5/6] Stage-2 Discovery ({} path in-scope) + Parameter Discovery...",
            in_scope_paths.len()
        );
        if let Ok(s2) = run_scan(ScanConfig {
            raw_url: base_url.clone(),
            wordlist: Some(paths_txt.clone()),
            profile: None,
            threads: cfg.threads,
            extensions: None,
            status: "200,204,301,302,307,401,403,405".to_string(),
            timeout_ms: cfg.timeout_ms,
            output: Some(stage2_json.clone()),
            user_agent: cfg.user_agent.clone(),
            insecure: cfg.insecure,
            recursive: true,
            depth: Some(2),
            format: None,
            filter_size: None,
            rate: cfg.rate,
            retries: cfg.retries,
            headers: cfg.headers.clone(),
            cookie: cfg.cookie.clone(),
            follow_redirects: false,
            auto_calibrate: true,
            handle_ctrl_c: true,
            proxy: cfg.proxy.clone(),
        })
        .await
        {
            stage2_founds = s2;
        }
    } else {
        eprintln!("\n[5/6] Tidak ada path baru untuk Stage-2; cek Parameter Discovery...");
    }

    // Audit juga endpoint baru yang ditemukan di Stage-2 (mis. /api/* hasil ekstraksi JS)
    let mut all_audit_entries = audit_report.entries;
    if !stage2_founds.is_empty() {
        let already_audited: HashSet<String> =
            all_audit_entries.iter().map(|e| e.url.clone()).collect();
        let stage2_only_urls: Vec<String> = stage2_founds
            .iter()
            .map(|f| f.full_url(&base_url))
            .filter(|u| !already_audited.contains(u) && scope.is_in_scope(u))
            .collect();
        if !stage2_only_urls.is_empty() {
            let stage2_urls_file = out_dir.join("stage2-urls.txt");
            let stage2_audit_json = out_dir.join("stage2-audit.json");
            let _ = std::fs::write(&stage2_urls_file, stage2_only_urls.join("\n") + "\n");
            eprintln!(
                "audit    : memeriksa {} endpoint baru dari Stage-2...",
                stage2_only_urls.len()
            );
            if let Ok(s2_audit) = run_audit_detailed(AuditConfig {
                audit_path: stage2_urls_file,
                base_url: Some(base_url.clone()),
                output: Some(stage2_audit_json),
                save_paths: None,
                format: None,
                threads: cfg.threads.min(25),
                timeout_ms: cfg.timeout_ms,
                insecure: cfg.insecure,
                user_agent: cfg.user_agent.clone(),
                rate: cfg.rate,
                retries: cfg.retries,
                extract_js: false,
                headers: cfg.headers.clone(),
                cookie: cfg.cookie.clone(),
                proxy: cfg.proxy.clone(),
            })
            .await
            {
                all_audit_entries.extend(s2_audit.entries);
            }
        }
    }

    // Pilih maksimal 3 endpoint dinamis/API untuk Parameter Discovery
    let mut param_targets: Vec<String> = Vec::new();
    for f in scan_founds.iter().chain(stage2_founds.iter()) {
        if param_targets.len() >= 3 {
            break;
        }
        let lower = f.display_path.to_ascii_lowercase();
        if matches!(f.status, 200 | 405)
            && (lower.contains("search")
                || lower.contains("api/")
                || lower.contains("products")
                || lower.contains("orders"))
        {
            let full = f.full_url(&base_url);
            if scope.is_in_scope(&full) && !param_targets.contains(&full) {
                param_targets.push(full);
            }
        }
    }
    let mut param_hits = Vec::new();
    for purl in param_targets {
        if let Ok(hits) = run_params(ParamsConfig {
            url: purl,
            method: ParamMethod::Get,
            wordlist: None,
            output: None,
            format: Some(OutputFormat::Text),
            timeout_ms: cfg.timeout_ms,
            insecure: cfg.insecure,
            user_agent: cfg.user_agent.clone(),
            rate: cfg.rate,
            retries: cfg.retries,
            headers: cfg.headers.clone(),
            cookie: cfg.cookie.clone(),
            proxy: cfg.proxy.clone(),
        })
        .await
        {
            param_hits.extend(hits);
        }
    }
    if !param_hits.is_empty() {
        std::fs::write(
            &params_json,
            crate::params::render_params(&param_hits, &base_url, OutputFormat::Json),
        )?;
    }

    // Tahap 6: Consolidated Report
    eprintln!("\n[6/6] Menyusun Consolidated Security Report...");
    let findings = classify_findings(
        &base_url,
        &scan_founds,
        &stage2_founds,
        &all_audit_entries,
        &js_entries,
        &param_hits,
    );

    let md = render_consolidated_markdown(&ReportContext {
        target: &base_url,
        scope: &scope,
        live_hosts: &live_hosts,
        scan_founds: &scan_founds,
        stage2_founds: &stage2_founds,
        js_entries: &js_entries,
        param_hits: &param_hits,
        diff_report: diff_report.as_ref(),
        findings: &findings,
    });
    let json = render_consolidated_json(&base_url, &scope, &findings);
    std::fs::write(&report_md, md)?;
    std::fs::write(&report_json, json)?;

    eprintln!("======================================================");
    eprintln!(" Automasi selesai! {} temuan diklasifikasikan.", findings.len());
    eprintln!(" Laporan Markdown : {}", report_md.display());
    eprintln!(" Laporan JSON     : {}", report_json.display());
    eprintln!("======================================================");

    Ok(report_md)
}
