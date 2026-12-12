//! ketok: web recon, discovery, & audit toolkit untuk belajar bug bounty.
//!
//! Fitur utama:
//! - Mode interaktif looping (`ketok` tanpa argumen atau `-i`)
//! - Content discovery (`ketok <URL>`) + audit (`--audit`) + diff (`--diff`)
//! - Outbound proxy ke Burp/ZAP (`--proxy`) & local proxy recorder (`--proxy-listen --upstream`)
//! - Parameter discovery ala Arjun/x8 (`--params`)
//! - JS bundle unminifier & analyzer ala wakaru (`--js`)
//! - Subdomain enumeration & live prober ala subfinder+httpx (`--subs`)
//!
//! PENTING: pakai cuma buat target yang lu punya izinnya.

mod audit;
mod auto;
mod diff;
mod interactive;
mod js;
mod net;
mod params;
mod proxy;
mod scanner;
mod subs;
mod wordlist;

use audit::{run_audit, AuditConfig};
use auto::{run_auto, AutoConfig};
use clap::{Parser, ValueEnum};
use diff::run_diff;
use js::{run_js_inspect, JsConfig};
use net::OutputFormat;
use params::{run_params, ParamMethod, ParamsConfig};
use proxy::{run_proxy_recorder, ProxyConfig};
use scanner::{run_scan, ScanConfig};
use std::path::PathBuf;
use subs::{run_subs, SubsConfig};

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum CliParamMethod {
    Get,
    Post,
}

#[derive(Parser, Debug)]
#[command(
    name = "ketok",
    version,
    about = "Toolkit recon, discovery, & audit website. Jalankan tanpa argumen untuk mode interaktif."
)]
struct Args {
    /// URL target, contoh: https://store.dafung.web.id (kosongkan untuk mode interaktif)
    url: Option<String>,

    /// Jalankan mode menu interaktif (looping)
    #[arg(short = 'i', long)]
    interactive: bool,

    /// Automasi penuh (Subs -> Scan -> Audit -> JS -> Params -> Report.md/json) dari URL atau file config JSON
    #[arg(long, value_name = "TARGET_OR_CONFIG")]
    auto: Option<String>,

    /// Lewati tahap enumerasi subdomain saat memakai --auto
    #[arg(long)]
    skip_subs: bool,

    /// Folder output laporan untuk mode --auto (default: ketok-reports/<host>)
    #[arg(long, value_name = "DIR")]
    out_dir: Option<PathBuf>,

    /// Olah file hasil scan (JSON/URLs/CSV) untuk audit header, cookie, CORS, cache, JWT & JS
    #[arg(long, value_name = "FILE")]
    audit: Option<PathBuf>,

    /// Bandingkan dua file JSON hasil scan (lama lalu baru)
    #[arg(long, num_args = 2, value_names = ["LAMA", "BARU"])]
    diff: Option<Vec<PathBuf>>,

    /// Cari parameter tersembunyi (GET/POST) pada URL endpoint (ala Arjun/x8)
    #[arg(long, value_name = "URL")]
    params: Option<String>,

    /// Method HTTP untuk mode --params: get atau post
    #[arg(long, value_enum, default_value_t = CliParamMethod::Get)]
    param_method: CliParamMethod,

    /// Bedah & unminify bundle JS modern dari URL/file hasil (ala wakaru)
    #[arg(long, value_name = "URL_OR_FILE")]
    js: Option<String>,

    /// Folder output untuk file *.pretty.js hasil unminify dari --js
    #[arg(long, value_name = "DIR")]
    js_dir: Option<PathBuf>,

    /// Enumerasi subdomain (crt.sh + DNS) & cek host hidup (ala subfinder + httpx)
    #[arg(long, value_name = "DOMAIN_OR_FILE")]
    subs: Option<String>,

    /// Filter host/URL berdasarkan pola scope (dipakai dengan --subs)
    #[arg(long, value_name = "PATTERN")]
    scope: Option<String>,

    /// Jalankan proxy recorder lokal (mis. 127.0.0.1:8888) meneruskan ke --upstream
    #[arg(long, value_name = "BIND_ADDR")]
    proxy_listen: Option<String>,

    /// URL target upstream untuk --proxy-listen
    #[arg(long, value_name = "URL")]
    upstream: Option<String>,

    /// Rute semua request ketok lewat proxy eksternal (Burp Suite / OWASP ZAP / mitmproxy)
    #[arg(long, value_name = "PROXY_URL")]
    proxy: Option<String>,

    /// Simpan path hasil ekstraksi robots.txt/sitemap.xml/JS dari --audit ke file wordlist
    #[arg(long, value_name = "FILE")]
    save_paths: Option<PathBuf>,

    /// Nonaktifkan ekstraksi rute dari bundle JS saat --audit
    #[arg(long)]
    no_js: bool,

    /// File wordlist kustom (menimpa --profile atau daftar --params)
    #[arg(short, long)]
    wordlist: Option<PathBuf>,

    /// Profil wordlist bawaan, pisah koma: default, nextjs, api, php, all
    #[arg(short = 'p', long)]
    profile: Option<String>,

    /// Header HTTP kustom (bisa dipakai berulang), misal: -H "Authorization: Bearer ..."
    #[arg(short = 'H', long = "header")]
    headers: Vec<String>,

    /// Cookie HTTP untuk sesi login, misal: -b "session=abc123"
    #[arg(short = 'b', long = "cookie")]
    cookie: Option<String>,

    /// Ikuti redirect HTTP pada mode scan
    #[arg(short = 'L', long = "location")]
    follow_redirects: bool,

    /// Matikan auto-calibrate (jangan saring status/ukuran noise yang berulang >8x)
    #[arg(long)]
    no_auto_calibrate: bool,

    /// Jumlah request yang jalan bersamaan
    #[arg(short = 't', long, default_value_t = 50)]
    threads: usize,

    /// Batas kecepatan request per detik (mis. 20 untuk menghindari rate-limit WAF)
    #[arg(long)]
    rate: Option<f64>,

    /// Jumlah retry otomatis saat 429/503 atau error jaringan
    #[arg(long, default_value_t = 2)]
    retries: usize,

    /// Ekstensi tambahan, pisah koma. Contoh: php,html,bak
    #[arg(short = 'x', long)]
    extensions: Option<String>,

    /// Status code yang ditampilkan, pisah koma
    #[arg(short = 's', long, default_value = "200,204,301,302,307,401,403,405")]
    status: String,

    /// Timeout per request, dalam milidetik
    #[arg(long, default_value_t = 5000)]
    timeout: u64,

    /// Simpan hasil ke file
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// User-Agent custom
    #[arg(long)]
    user_agent: Option<String>,

    /// Abaikan error sertifikat TLS (buat target lab dengan self-signed cert)
    #[arg(short = 'k', long)]
    insecure: bool,

    /// Mode rekursif: folder yang ketemu diketok lagi isinya
    #[arg(short = 'r', long)]
    recursive: bool,

    /// Kedalaman maksimum mode rekursif (1 = cuma root, default 2 kalau -r)
    #[arg(long)]
    depth: Option<usize>,

    /// Format output untuk stdout & file (-o): text, urls, json, csv, md
    #[arg(short = 'f', long, value_enum)]
    format: Option<OutputFormat>,

    /// Saring ukuran respons tertentu (bytes), pisah koma atau rentang. Contoh: 0,6925,34700-35100
    #[arg(long = "fs", alias = "filter-size")]
    filter_size: Option<String>,
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    if let Some(auto_target) = &args.auto {
        run_auto(AutoConfig {
            target: auto_target.clone(),
            scope: args.scope,
            out_dir: args.out_dir,
            profile: args.profile,
            threads: args.threads,
            timeout_ms: args.timeout,
            insecure: args.insecure,
            user_agent: args.user_agent,
            rate: args.rate,
            retries: args.retries,
            headers: args.headers,
            cookie: args.cookie,
            proxy: args.proxy,
            skip_subs: args.skip_subs,
        })
        .await?;
        return Ok(());
    }

    if let Some(files) = &args.diff {
        return run_diff(
            &files[0],
            &files[1],
            args.output.as_deref(),
            args.format,
        );
    }

    if let Some(listen) = &args.proxy_listen {
        let upstream = args
            .upstream
            .or(args.url)
            .ok_or("--proxy-listen membutuhkan --upstream <URL> (atau argumen <URL>)")?;
        return run_proxy_recorder(ProxyConfig {
            listen_addr: listen.clone(),
            upstream_url: upstream,
            output: args.output,
            format: args.format,
            timeout_ms: args.timeout,
            insecure: args.insecure,
            max_requests: None,
        })
        .await;
    }

    if let Some(param_url) = &args.params {
        let method = match args.param_method {
            CliParamMethod::Get => ParamMethod::Get,
            CliParamMethod::Post => ParamMethod::Post,
        };
        run_params(ParamsConfig {
            url: scanner::normalize_target_url(param_url),
            method,
            wordlist: args.wordlist,
            output: args.output,
            format: args.format,
            timeout_ms: args.timeout,
            insecure: args.insecure,
            user_agent: args.user_agent,
            rate: args.rate,
            retries: args.retries,
            headers: args.headers,
            cookie: args.cookie,
            proxy: args.proxy,
        })
        .await?;
        return Ok(());
    }

    if let Some(js_target) = &args.js {
        run_js_inspect(JsConfig {
            target: js_target.clone(),
            js_dir: args.js_dir,
            output: args.output,
            format: args.format,
            timeout_ms: args.timeout,
            insecure: args.insecure,
            user_agent: args.user_agent,
            rate: args.rate,
            retries: args.retries,
            headers: args.headers,
            cookie: args.cookie,
            proxy: args.proxy,
        })
        .await?;
        return Ok(());
    }

    if let Some(subs_target) = &args.subs {
        run_subs(SubsConfig {
            target: subs_target.clone(),
            scope: args.scope,
            output: args.output,
            format: args.format,
            threads: args.threads,
            timeout_ms: args.timeout,
            insecure: args.insecure,
            user_agent: args.user_agent,
            rate: args.rate,
            retries: args.retries,
            headers: args.headers,
            cookie: args.cookie,
            proxy: args.proxy,
        })
        .await?;
        return Ok(());
    }

    if args.interactive || (args.url.is_none() && args.audit.is_none()) {
        return interactive::run_interactive_loop().await;
    }

    if let Some(audit_path) = &args.audit {
        let base_url = args
            .url
            .as_deref()
            .map(scanner::normalize_target_url);
        let cfg = AuditConfig {
            audit_path: audit_path.clone(),
            base_url,
            output: args.output.clone(),
            save_paths: args.save_paths.clone(),
            format: args.format,
            threads: args.threads,
            timeout_ms: args.timeout,
            insecure: args.insecure,
            user_agent: args.user_agent.clone(),
            rate: args.rate,
            retries: args.retries,
            extract_js: !args.no_js,
            headers: args.headers.clone(),
            cookie: args.cookie.clone(),
            proxy: args.proxy.clone(),
        };
        run_audit(cfg).await?;
        return Ok(());
    }

    let raw_url = args
        .url
        .ok_or("URL target harus diisi (atau jalankan tanpa argumen untuk mode interaktif)")?;
    let cfg = ScanConfig {
        raw_url,
        wordlist: args.wordlist,
        profile: args.profile,
        threads: args.threads,
        extensions: args.extensions,
        status: args.status,
        timeout_ms: args.timeout,
        output: args.output,
        user_agent: args.user_agent,
        insecure: args.insecure,
        recursive: args.recursive,
        depth: args.depth,
        format: args.format,
        filter_size: args.filter_size,
        rate: args.rate,
        retries: args.retries,
        headers: args.headers,
        cookie: args.cookie,
        follow_redirects: args.follow_redirects,
        auto_calibrate: !args.no_auto_calibrate,
        handle_ctrl_c: true,
        proxy: args.proxy,
    };
    run_scan(cfg).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::audit::{
        audit_set_cookies, detect_mixed_content, detect_secret_hints, evaluate_cors,
        extract_html_title, extract_js_routes, extract_robots_paths, extract_same_origin_scripts,
        extract_sitemap_paths, extract_sourcemap_url, extract_urls_from_file,
        extract_urls_from_file_with_base, inspect_jwt, is_directory_listing, run_audit,
        AuditConfig,
    };
    use crate::auto::{
        apply_json_config_file, classify_findings, run_auto, AutoConfig, ScopeGuard, Severity,
    };
    use crate::diff::{compute_diff, parse_scan_json, render_diff};
    use crate::js::{
        detect_dom_sinks, extract_next_public_vars, run_js_inspect, unminify_js, JsConfig,
    };
    use crate::net::{build_default_headers, OutputFormat};
    use crate::params::{run_params, ParamMethod, ParamsConfig};
    use crate::proxy::{run_proxy_recorder, ProxyConfig};
    use crate::scanner::{
        parse_size_filters, render_all, run_scan, Found, ScanConfig, SizeFilter, WildcardMatcher,
    };
    use crate::subs::{filter_by_scope, parse_crtsh_names, run_subs, SubsConfig};
    use crate::wordlist::{build_candidates, parse_profiles, WordlistProfile};
    use reqwest::header::{HeaderMap, HeaderValue};
    use std::collections::HashSet;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn parse_size_filters_supports_exact_and_ranges() {
        let filters = parse_size_filters(Some("0, 6925, 34700-35100")).unwrap();
        assert_eq!(
            filters,
            vec![
                SizeFilter::Exact(0),
                SizeFilter::Exact(6925),
                SizeFilter::Range(34700, 35100),
            ]
        );
        assert!(filters.iter().any(|f| f.matches(6925)));
        assert!(filters.iter().any(|f| f.matches(34806)));
        assert!(!filters.iter().any(|f| f.matches(419)));
    }

    #[test]
    fn dynamic_wildcard_filters_reflected_path_lengths() {
        let wanted: HashSet<u16> = [200, 403].into_iter().collect();
        let matcher =
            WildcardMatcher::from_probes(200, 23, 34861, 200, 49, 35147, &wanted).unwrap();
        assert!(matcher.matches(200, 11, 34729));
        assert!(matcher.matches(200, 18, 34806));
        assert!(!matcher.matches(200, 18, 500));
    }

    #[test]
    fn git_files_are_not_directory_candidates() {
        let git_head = Found {
            display_path: ".git/HEAD".to_string(),
            status: 403,
            size: 6925,
            location: None,
        };
        let git_config = Found {
            display_path: ".git/config".to_string(),
            status: 403,
            size: 6925,
            location: None,
        };
        let account = Found {
            display_path: "account".to_string(),
            status: 200,
            size: 27713,
            location: None,
        };
        assert!(!git_head.is_dir_candidate());
        assert!(!git_config.is_dir_candidate());
        assert!(account.is_dir_candidate());
    }

    #[test]
    fn render_formats_json_urls_csv_and_md() {
        let items = vec![Found {
            display_path: "account".to_string(),
            status: 200,
            size: 27713,
            location: None,
        }];
        let base = "https://store.dafung.web.id";
        assert_eq!(
            render_all(base, &items, OutputFormat::Urls),
            "https://store.dafung.web.id/account\n"
        );
        assert_eq!(
            render_all(base, &items, OutputFormat::Csv),
            "status,size,url,path,location\n200,27713,https://store.dafung.web.id/account,/account,\n"
        );
        let json = render_all(base, &items, OutputFormat::Json);
        assert!(json.contains("\"url\": \"https://store.dafung.web.id/account\""));
        assert!(json.contains("\"status\": 200"));
        let md = render_all(base, &items, OutputFormat::Md);
        assert!(md.contains("| 200 | 27713 | `/account` |"));
    }

    #[test]
    fn extract_urls_supports_json_urls_and_csv() {
        let json = r#"[
  {"status": 200, "size": 100, "url": "https://example.com/account", "path": "/account", "location": null},
  {"status": 200, "size": 50, "url": "https://example.com/robots.txt", "path": "/robots.txt", "location": null}
]"#;
        assert_eq!(
            extract_urls_from_file(json),
            vec![
                "https://example.com/account",
                "https://example.com/robots.txt"
            ]
        );

        let csv = "status,size,url,path,location\n200,100,https://example.com/orders,/orders,\n";
        assert_eq!(
            extract_urls_from_file(csv),
            vec!["https://example.com/orders"]
        );

        let plain =
            "# komentar\nhttps://example.com/a\nhttps://example.com/a\nhttps://example.com/b\n";
        assert_eq!(
            extract_urls_from_file(plain),
            vec!["https://example.com/a", "https://example.com/b"]
        );

        let text_lines = "[200] /api/products (160904 bytes)\n[403] /admin (6925 bytes)\n";
        assert_eq!(
            extract_urls_from_file_with_base(text_lines, Some("https://store.dafung.web.id/")),
            vec![
                "https://store.dafung.web.id/api/products",
                "https://store.dafung.web.id/admin"
            ]
        );
    }

    #[test]
    fn extract_title_robots_sitemap_js_and_sourcemap() {
        let html = "<html><head><TITLE>  My  Store \n Login </title></head><script src=\"/_next/static/chunks/app.js\"></script><script src=\"https://cdn.other.com/x.js\"></script></html>";
        assert_eq!(extract_html_title(html).as_deref(), Some("My Store Login"));
        assert_eq!(
            extract_same_origin_scripts(html, "https://store.dafung.web.id/account"),
            vec!["https://store.dafung.web.id/_next/static/chunks/app.js"]
        );
        assert!(is_directory_listing("<title>Index of /uploads/</title>"));

        let js = "fetch(\"/api/orders/history?limit=10\"); const x = '/api/auth/session';\n//# sourceMappingURL=app.js.map";
        assert_eq!(
            extract_js_routes(js),
            vec!["/api/orders/history", "/api/auth/session"]
        );
        assert_eq!(
            extract_sourcemap_url(js, "https://store.dafung.web.id/_next/static/chunks/app.js")
                .as_deref(),
            Some("https://store.dafung.web.id/_next/static/chunks/app.js.map")
        );
        assert_eq!(
            detect_secret_hints("const k = 'AIzaSyTestHint';"),
            vec!["Google API Key pattern (AIza...)"]
        );

        let robots = "User-agent: *\nDisallow: /admin/\nDisallow: /api/v1\nDisallow: /\nSitemap: https://store.dafung.web.id/sitemap_index.xml\n";
        assert_eq!(
            extract_robots_paths(robots),
            vec![
                "/admin/",
                "/api/v1",
                "https://store.dafung.web.id/sitemap_index.xml"
            ]
        );

        let sitemap = "<urlset><url><loc>https://store.dafung.web.id/products/promo</loc></url><url><loc>https://store.dafung.web.id/</loc></url></urlset>";
        assert_eq!(
            extract_sitemap_paths(sitemap, "https://store.dafung.web.id/sitemap.xml"),
            vec!["/products/promo"]
        );
    }

    #[test]
    fn profiles_headers_jwt_cookie_cors_and_diff() {
        let profiles = parse_profiles(Some("nextjs,api")).unwrap();
        assert_eq!(
            profiles,
            vec![WordlistProfile::Nextjs, WordlistProfile::Api]
        );
        let candidates = build_candidates(None, &profiles, &[]).unwrap();
        assert!(candidates.contains(&"api/auth/session".to_string()));
        assert!(candidates.contains(&"openapi.json".to_string()));

        let hdrs = build_default_headers(
            &["Authorization: Bearer tok".to_string()],
            Some("sid=xyz"),
        )
        .unwrap();
        assert_eq!(hdrs.get("authorization").unwrap(), "Bearer tok");
        assert_eq!(hdrs.get("cookie").unwrap(), "sid=xyz");

        let jwt = "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxMjMifQ.sig";
        assert_eq!(
            inspect_jwt(jwt).as_deref(),
            Some("JWT terdeteksi (alg=none (PERINGATAN: alg=none!), tanpa klaim exp!)")
        );

        let mut headers = HeaderMap::new();
        headers.append(
            reqwest::header::SET_COOKIE,
            HeaderValue::from_static("sid=abc123; Path=/"),
        );
        headers.append(
            reqwest::header::SET_COOKIE,
            HeaderValue::from_static("ok=1; HttpOnly; Secure; SameSite=Lax"),
        );
        let (cookie_issues, _) = audit_set_cookies(&headers, true);
        assert_eq!(cookie_issues, vec!["sid: tanpa HttpOnly, Secure, SameSite"]);

        headers.insert(
            "access-control-allow-origin",
            HeaderValue::from_static("https://ketok-cors-check.invalid"),
        );
        headers.insert(
            "access-control-allow-credentials",
            HeaderValue::from_static("true"),
        );
        assert_eq!(
            evaluate_cors(&headers).as_deref(),
            Some("reflected origin + credentials=true (ACAO: https://ketok-cors-check.invalid)")
        );

        let old_recs = parse_scan_json(
            r#"[{"status": 200, "size": 100, "url": "https://a.test/home", "path": "/home"}]"#,
        );
        let new_recs = parse_scan_json(
            r#"[{"status": 200, "size": 120, "url": "https://a.test/home", "path": "/home"}, {"status": 200, "size": 50, "url": "https://a.test/new", "path": "/new"}]"#,
        );
        let diff = compute_diff(&old_recs, &new_recs);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.changed.len(), 1);
        assert!(render_diff(&diff, OutputFormat::Text).contains("[BARU]"));
    }

    #[test]
    fn js_unminify_vars_sinks_and_crtsh_scope_helpers() {
        let min = "function f(a){const x=\"a;b\";el.innerHTML=a;return process.env.NEXT_PUBLIC_SITE_URL;}";
        let pretty = unminify_js(min);
        assert!(pretty.contains("function f(a) {\n"));
        assert!(pretty.contains("\"a;b\""));
        assert_eq!(extract_next_public_vars(min), vec!["NEXT_PUBLIC_SITE_URL"]);
        assert_eq!(detect_dom_sinks(min), vec![".innerHTML"]);

        let crt = r#"[{"name_value":"*.dafung.web.id\nstore.dafung.web.id","common_name":"api.dafung.web.id"}]"#;
        let parsed = parse_crtsh_names(crt, "dafung.web.id");
        assert_eq!(
            parsed,
            vec!["dafung.web.id", "store.dafung.web.id", "api.dafung.web.id"]
        );
        assert_eq!(
            filter_by_scope(parsed, Some("api.")),
            vec!["api.dafung.web.id"]
        );
    }

    #[tokio::test]
    async fn end_to_end_scan_audit_params_js_subs_and_proxy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let raw_target = parts.next().unwrap_or("/");
                    let (path, query) = raw_target.split_once('?').unwrap_or((raw_target, ""));
                    let has_auth = req
                        .to_ascii_lowercase()
                        .contains("authorization: bearer secret-token");

                    let (status, headers, body): (&str, &str, String) = match (method, path) {
                        ("GET", "/account") => (
                            "200 OK",
                            "Content-Type: text/html\r\nSet-Cookie: tok=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig; Path=/\r\nAccess-Control-Allow-Origin: https://ketok-cors-check.invalid\r\n",
                            "<html><title>Akun</title><script src=\"/app.js\"></script></html>".to_string(),
                        ),
                        ("GET", "/app.js") => (
                            "200 OK",
                            "Content-Type: application/javascript\r\n",
                            "function go(){fetch(\"/api/checkout\");el.innerHTML=x;console.log(NEXT_PUBLIC_APP);}\n//# sourceMappingURL=/app.js.map".to_string(),
                        ),
                        ("GET", "/app.js.map") => (
                            "200 OK",
                            "Content-Type: application/json\r\n",
                            "{\"version\":3}".to_string(),
                        ),
                        ("GET", "/orders") => (
                            "200 OK",
                            "Content-Type: text/html\r\n",
                            format!("<html><link href=\"/orders?{query}\"><script>u='/orders?{query}';r='/orders?{query}';</script></html>"),
                        ),
                        ("GET", "/search") => {
                            let val = query
                                .split('&')
                                .find_map(|kv| kv.strip_prefix("q="))
                                .unwrap_or("");
                            if val.is_empty() {
                                ("200 OK", "Content-Type: text/html\r\n", "<html><title>Cari</title>ok</html>".to_string())
                            } else {
                                ("200 OK", "Content-Type: text/html\r\n", format!("<html>hasil:{val}</html>"))
                            }
                        }
                        ("GET", "/api/checkout") if has_auth => (
                            "405 Method Not Allowed",
                            "Content-Type: application/json\r\n",
                            "{\"error\":\"use POST\"}".to_string(),
                        ),
                        ("OPTIONS", "/api/checkout") => (
                            "204 No Content",
                            "Allow: POST, OPTIONS\r\n",
                            String::new(),
                        ),
                        _ => ("404 Not Found", "Content-Type: text/plain\r\n", "nope".to_string()),
                    };

                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{headers}Connection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                });
            }
        });

        let tmp_dir = std::env::temp_dir().join(format!("ketok_test_v7_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let wl_path = tmp_dir.join("wl.txt");
        let scan_json = tmp_dir.join("scan.json");
        let audit_md = tmp_dir.join("audit.md");
        let paths_txt = tmp_dir.join("paths.txt");
        let js_dir = tmp_dir.join("js_out");
        let hosts_txt = tmp_dir.join("hosts.txt");
        let traffic_json = tmp_dir.join("traffic.json");

        std::fs::write(&wl_path, "account\napi/checkout\nmissing\n").unwrap();
        std::fs::write(&hosts_txt, format!("http://{addr}/account\n")).unwrap();

        let founds = run_scan(ScanConfig {
            raw_url: format!("http://{addr}"),
            wordlist: Some(wl_path.clone()),
            profile: None,
            threads: 4,
            extensions: None,
            status: "200,405".to_string(),
            timeout_ms: 3000,
            output: Some(scan_json.clone()),
            user_agent: None,
            insecure: false,
            recursive: false,
            depth: Some(1),
            format: Some(OutputFormat::Json),
            filter_size: None,
            rate: Some(200.0),
            retries: 1,
            headers: vec!["Authorization: Bearer secret-token".to_string()],
            cookie: None,
            follow_redirects: false,
            auto_calibrate: true,
            handle_ctrl_c: false,
            proxy: None,
        })
        .await
        .unwrap();

        assert_eq!(founds.len(), 2);

        let extracted = run_audit(AuditConfig {
            audit_path: scan_json.clone(),
            base_url: None,
            output: Some(audit_md.clone()),
            save_paths: Some(paths_txt.clone()),
            format: Some(OutputFormat::Md),
            threads: 4,
            timeout_ms: 3000,
            insecure: false,
            user_agent: None,
            rate: Some(200.0),
            retries: 1,
            extract_js: true,
            headers: vec!["Authorization: Bearer secret-token".to_string()],
            cookie: None,
            proxy: None,
        })
        .await
        .unwrap();
        assert!(extracted.contains(&"api/checkout".to_string()));

        // Test --params (Arjun-style)
        let param_hits = run_params(ParamsConfig {
            url: format!("http://{addr}/search"),
            method: ParamMethod::Get,
            wordlist: None,
            output: None,
            format: Some(OutputFormat::Text),
            timeout_ms: 3000,
            insecure: false,
            user_agent: None,
            rate: Some(200.0),
            retries: 0,
            headers: Vec::new(),
            cookie: None,
            proxy: None,
        })
        .await
        .unwrap();
        assert!(param_hits.iter().any(|p| p.name == "q"));

        // Next.js-style URL reflection pada /orders tidak boleh menghasilkan false positive
        let orders_hits = run_params(ParamsConfig {
            url: format!("http://{addr}/orders"),
            method: ParamMethod::Get,
            wordlist: None,
            output: None,
            format: Some(OutputFormat::Text),
            timeout_ms: 3000,
            insecure: false,
            user_agent: None,
            rate: Some(200.0),
            retries: 0,
            headers: Vec::new(),
            cookie: None,
            proxy: None,
        })
        .await
        .unwrap();
        assert!(orders_hits.is_empty());

        // Test --js (wakaru-style)
        let js_entries = run_js_inspect(JsConfig {
            target: format!("http://{addr}/account"),
            js_dir: Some(js_dir.clone()),
            output: None,
            format: Some(OutputFormat::Text),
            timeout_ms: 3000,
            insecure: false,
            user_agent: None,
            rate: None,
            retries: 0,
            headers: Vec::new(),
            cookie: None,
            proxy: None,
        })
        .await
        .unwrap();
        assert_eq!(js_entries.len(), 1);
        assert!(js_entries[0].routes.contains(&"/api/checkout".to_string()));
        assert!(js_entries[0].dom_sinks.contains(&".innerHTML".to_string()));
        assert!(js_entries[0].pretty_file.is_some());

        // Test --subs file prober (httpx-style)
        let live = run_subs(SubsConfig {
            target: hosts_txt.display().to_string(),
            scope: None,
            output: None,
            format: Some(OutputFormat::Text),
            threads: 4,
            timeout_ms: 3000,
            insecure: false,
            user_agent: None,
            rate: None,
            retries: 0,
            headers: Vec::new(),
            cookie: None,
            proxy: None,
        })
        .await
        .unwrap();
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].title.as_deref(), Some("Akun"));

        // Test local proxy recorder + outbound proxy via reqwest
        let proxy_probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_probe_listener.local_addr().unwrap();
        drop(proxy_probe_listener);

        let proxy_task = tokio::spawn({
            let traffic_json = traffic_json.clone();
            async move {
                run_proxy_recorder(ProxyConfig {
                    listen_addr: proxy_addr.to_string(),
                    upstream_url: format!("http://{addr}"),
                    output: Some(traffic_json),
                    format: Some(OutputFormat::Json),
                    timeout_ms: 3000,
                    insecure: false,
                    max_requests: Some(1),
                })
                .await
                .unwrap();
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let resp = reqwest::get(format!("http://{proxy_addr}/account"))
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        proxy_task.await.unwrap();
        let recorded = std::fs::read_to_string(&traffic_json).unwrap();
        assert!(recorded.contains("\"/account\""));

        // Test --auto full pipeline + consolidated report.md & report.json
        let auto_dir = tmp_dir.join("auto_report");
        let auto_cfg_file = tmp_dir.join("ketok.json");
        std::fs::write(
            &auto_cfg_file,
            format!(
                "{{\"target\": \"http://{addr}\", \"profile\": \"default\", \"rate\": 200, \"threads\": 4, \"headers\": [\"Authorization: Bearer secret-token\"], \"skip_subs\": true}}"
            ),
        )
        .unwrap();

        let mut auto_cfg = AutoConfig {
            target: auto_cfg_file.display().to_string(),
            scope: None,
            out_dir: Some(auto_dir.clone()),
            profile: None,
            threads: 4,
            timeout_ms: 3000,
            insecure: false,
            user_agent: None,
            rate: None,
            retries: 0,
            headers: Vec::new(),
            cookie: None,
            proxy: None,
            skip_subs: false,
        };
        apply_json_config_file(&auto_cfg_file, &mut auto_cfg).unwrap();
        assert_eq!(auto_cfg.target, format!("http://{addr}"));
        assert!(auto_cfg.skip_subs);

        let report_path = run_auto(AutoConfig {
            target: auto_cfg_file.display().to_string(),
            scope: None,
            out_dir: Some(auto_dir.clone()),
            profile: None,
            threads: 4,
            timeout_ms: 3000,
            insecure: false,
            user_agent: None,
            rate: None,
            retries: 0,
            headers: Vec::new(),
            cookie: None,
            proxy: None,
            skip_subs: false,
        })
        .await
        .unwrap();
        let report_md = std::fs::read_to_string(&report_path).unwrap();
        assert!(report_md.contains("# Laporan Automasi Recon & Security Audit"));
        assert!(report_md.contains("Source Map JS Terbuka"));
        assert!(report_md.contains("/api/checkout"));
        assert!(auto_dir.join("stage2-audit.json").exists());
        assert!(auto_dir.join("report.json").exists());

        server_task.abort();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn scope_guard_mixed_content_and_severity_classifier() {
        let sg = ScopeGuard::from_target_and_scope("https://store.dafung.web.id", None);
        assert!(sg.is_in_scope("https://store.dafung.web.id/account"));
        assert!(sg.is_in_scope("https://api.store.dafung.web.id/v1"));
        assert!(!sg.is_in_scope("https://evil.example.com/phish"));

        assert!(detect_mixed_content("<img src=\"http://cdn.x/a.png\">", true).is_some());
        assert!(detect_mixed_content("<img src=\"http://cdn.x/a.png\">", false).is_none());

        let founds = vec![Found {
            display_path: ".env".to_string(),
            status: 200,
            size: 512,
            location: None,
        }];
        let classified = classify_findings(
            "https://store.dafung.web.id",
            &founds,
            &[],
            &[],
            &[],
            &[],
        );
        assert_eq!(classified.len(), 1);
        assert_eq!(classified[0].severity, Severity::High);
    }
}
