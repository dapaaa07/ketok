use crate::audit::{extract_urls_from_file, run_audit, AuditConfig};
use crate::auto::{run_auto, AutoConfig};
use crate::diff::run_diff;
use crate::js::{run_js_inspect, JsConfig};
use crate::net::OutputFormat;
use crate::params::{run_params, ParamMethod, ParamsConfig};
use crate::proxy::{run_proxy_recorder, ProxyConfig};
use crate::scanner::{normalize_target_url, run_scan, ScanConfig};
use crate::subs::{run_subs, SubsConfig};
use std::io::{self, Write};
use std::path::PathBuf;

const DEFAULT_STATUS: &str = "200,204,301,302,307,401,403,405";

struct SessionState {
    target_url: Option<String>,
    profile: String,
    recursive: bool,
    rate: Option<f64>,
    threads: usize,
    filter_size: Option<String>,
    auto_calibrate: bool,
    cookie: Option<String>,
    headers: Vec<String>,
    proxy: Option<String>,
    insecure: bool,
    out_dir: PathBuf,
    scan_file: PathBuf,
    audit_file: PathBuf,
    paths_file: PathBuf,
    stage2_file: PathBuf,
}

impl Default for SessionState {
    fn default() -> Self {
        Self {
            target_url: None,
            profile: "all".to_string(),
            recursive: true,
            rate: Some(25.0),
            threads: 25,
            filter_size: None,
            auto_calibrate: true,
            cookie: None,
            headers: Vec::new(),
            proxy: None,
            insecure: false,
            out_dir: PathBuf::from("."),
            scan_file: PathBuf::from("hasil.json"),
            audit_file: PathBuf::from("audit.json"),
            paths_file: PathBuf::from("paths.txt"),
            stage2_file: PathBuf::from("tahap2.json"),
        }
    }
}

impl SessionState {
    fn effective_insecure(&self) -> bool {
        self.insecure || self.proxy.is_some()
    }

    fn resolve_out(&self, p: &PathBuf) -> PathBuf {
        if p.is_absolute() || self.out_dir.as_os_str() == "." {
            p.clone()
        } else {
            let _ = std::fs::create_dir_all(&self.out_dir);
            self.out_dir.join(p)
        }
    }
}

fn prompt_line(label: &str) -> io::Result<String> {
    print!("{label}");
    io::stdout().flush()?;
    let mut buf = String::new();
    io::stdin().read_line(&mut buf)?;
    Ok(buf.trim().to_string())
}

fn prompt_with_default(label: &str, default: &str) -> io::Result<String> {
    let ans = prompt_line(&format!("{label} [{default}]: "))?;
    if ans.is_empty() {
        Ok(default.to_string())
    } else {
        Ok(ans)
    }
}

fn prompt_yes_no(label: &str, default_yes: bool) -> io::Result<bool> {
    let hint = if default_yes { "Y/n" } else { "y/N" };
    let ans = prompt_line(&format!("{label} [{hint}]: "))?;
    if ans.is_empty() {
        return Ok(default_yes);
    }
    Ok(matches!(
        ans.to_ascii_lowercase().as_str(),
        "y" | "ya" | "yes"
    ))
}

fn ensure_target(state: &mut SessionState) -> io::Result<Option<String>> {
    let default = state.target_url.as_deref().unwrap_or("");
    let prompt = if default.is_empty() {
        "URL target (contoh: https://store.dafung.web.id): ".to_string()
    } else {
        format!("URL target [{default}]: ")
    };
    let ans = prompt_line(&prompt)?;
    let chosen = if ans.is_empty() {
        default.to_string()
    } else {
        ans
    };
    if chosen.is_empty() {
        println!("[!] Target belum diisi.");
        return Ok(None);
    }
    let norm = normalize_target_url(&chosen);
    state.target_url = Some(norm.clone());
    Ok(Some(norm))
}

async fn action_scan(state: &mut SessionState) {
    let Ok(Some(target)) = ensure_target(state) else {
        return;
    };
    let profile = prompt_with_default(
        "Profil wordlist (default/nextjs/api/php/all)",
        &state.profile,
    )
    .unwrap_or_else(|_| state.profile.clone());
    state.profile = profile.clone();

    let recursive = prompt_yes_no("Mode rekursif?", state.recursive).unwrap_or(state.recursive);
    state.recursive = recursive;

    let rate_default = state
        .rate
        .map(|r| format!("{r:.0}"))
        .unwrap_or_else(|| "0".to_string());
    let rate_str = prompt_with_default("Rate limit req/detik (0 = tanpa batas)", &rate_default)
        .unwrap_or(rate_default);
    state.rate = rate_str.parse::<f64>().ok().filter(|r| *r > 0.0);

    let out_str = prompt_with_default("Simpan hasil ke", &state.scan_file.display().to_string())
        .unwrap_or_else(|_| "hasil.json".to_string());
    state.scan_file = PathBuf::from(&out_str);
    let resolved_out = state.resolve_out(&state.scan_file);

    let cfg = ScanConfig {
        raw_url: target,
        wordlist: None,
        profile: Some(profile),
        threads: state.threads,
        extensions: None,
        status: DEFAULT_STATUS.to_string(),
        timeout_ms: 5000,
        output: Some(resolved_out),
        user_agent: None,
        insecure: state.effective_insecure(),
        recursive,
        depth: None,
        format: None,
        filter_size: state.filter_size.clone(),
        rate: state.rate,
        retries: 2,
        headers: state.headers.clone(),
        cookie: state.cookie.clone(),
        follow_redirects: false,
        auto_calibrate: state.auto_calibrate,
        handle_ctrl_c: true,
        proxy: state.proxy.clone(),
    };

    if let Err(e) = run_scan(cfg).await {
        eprintln!("[!] error scan: {e}");
    }
}

async fn action_audit(state: &mut SessionState) {
    let default_in = state.resolve_out(&state.scan_file).display().to_string();
    let in_str =
        prompt_with_default("File hasil scan yang diaudit", &default_in).unwrap_or(default_in);
    let in_path = PathBuf::from(&in_str);
    if !in_path.exists() {
        println!("[!] File tidak ditemukan: {}", in_path.display());
        return;
    }

    let default_audit = state.resolve_out(&state.audit_file).display().to_string();
    let out_str = prompt_with_default(
        "Simpan laporan audit ke (.json/.md/.csv/.txt)",
        &default_audit,
    )
    .unwrap_or(default_audit);
    let out_path = PathBuf::from(&out_str);

    let default_paths = state.resolve_out(&state.paths_file).display().to_string();
    let paths_str = prompt_with_default(
        "Simpan path ekstraksi (robots/sitemap/JS) ke",
        &default_paths,
    )
    .unwrap_or(default_paths);
    let paths_path = PathBuf::from(&paths_str);

    let cfg = AuditConfig {
        audit_path: in_path,
        base_url: state.target_url.clone(),
        output: Some(out_path),
        save_paths: Some(paths_path),
        format: None,
        threads: state.threads,
        timeout_ms: 5000,
        insecure: state.effective_insecure(),
        user_agent: None,
        rate: state.rate,
        retries: 2,
        extract_js: true,
        headers: state.headers.clone(),
        cookie: state.cookie.clone(),
        proxy: state.proxy.clone(),
    };

    if let Err(e) = run_audit(cfg).await {
        eprintln!("[!] error audit: {e}");
    }
}

async fn action_stage2(state: &mut SessionState) {
    let Ok(Some(target)) = ensure_target(state) else {
        return;
    };
    let default_paths = state.resolve_out(&state.paths_file).display().to_string();
    let paths_str = prompt_with_default("File wordlist/paths untuk tahap 2", &default_paths)
        .unwrap_or(default_paths);
    let paths_path = PathBuf::from(&paths_str);
    if !paths_path.exists() {
        println!(
            "[!] File {} belum ada. Jalankan Audit [2] atau Pipeline [4] dulu.",
            paths_path.display()
        );
        return;
    }

    let default_out = state.resolve_out(&state.stage2_file).display().to_string();
    let out_str = prompt_with_default("Simpan hasil tahap 2 ke", &default_out).unwrap_or(default_out);

    let cfg = ScanConfig {
        raw_url: target,
        wordlist: Some(paths_path),
        profile: None,
        threads: state.threads,
        extensions: None,
        status: DEFAULT_STATUS.to_string(),
        timeout_ms: 5000,
        output: Some(PathBuf::from(&out_str)),
        user_agent: None,
        insecure: state.effective_insecure(),
        recursive: true,
        depth: Some(2),
        format: None,
        filter_size: state.filter_size.clone(),
        rate: state.rate,
        retries: 2,
        headers: state.headers.clone(),
        cookie: state.cookie.clone(),
        follow_redirects: false,
        auto_calibrate: state.auto_calibrate,
        handle_ctrl_c: true,
        proxy: state.proxy.clone(),
    };

    if let Err(e) = run_scan(cfg).await {
        eprintln!("[!] error scan tahap 2: {e}");
    }
}

async fn action_pipeline(state: &mut SessionState) {
    let Ok(Some(target)) = ensure_target(state) else {
        return;
    };

    let scan_out = state.resolve_out(&state.scan_file);
    let audit_out = state.resolve_out(&state.audit_file);
    let paths_out = state.resolve_out(&state.paths_file);
    let stage2_out = state.resolve_out(&state.stage2_file);

    println!("\n--- [1/3] Discovery Scan ({}) ---", state.profile);
    let scan_cfg = ScanConfig {
        raw_url: target.clone(),
        wordlist: None,
        profile: Some(state.profile.clone()),
        threads: state.threads,
        extensions: None,
        status: DEFAULT_STATUS.to_string(),
        timeout_ms: 5000,
        output: Some(scan_out.clone()),
        user_agent: None,
        insecure: state.effective_insecure(),
        recursive: state.recursive,
        depth: None,
        format: None,
        filter_size: state.filter_size.clone(),
        rate: state.rate,
        retries: 2,
        headers: state.headers.clone(),
        cookie: state.cookie.clone(),
        follow_redirects: false,
        auto_calibrate: state.auto_calibrate,
        handle_ctrl_c: true,
        proxy: state.proxy.clone(),
    };
    match run_scan(scan_cfg).await {
        Ok(founds) if founds.is_empty() => {
            println!("[!] Tidak ada endpoint ditemukan pada scan awal.");
            return;
        }
        Err(e) => {
            eprintln!("[!] error scan awal: {e}");
            return;
        }
        Ok(_) => {}
    }

    println!("\n--- [2/3] Audit & Ekstraksi (robots/sitemap/JS/cookie/CORS/cache/JWT) ---");
    let audit_cfg = AuditConfig {
        audit_path: scan_out,
        base_url: Some(target.clone()),
        output: Some(audit_out),
        save_paths: Some(paths_out.clone()),
        format: None,
        threads: state.threads,
        timeout_ms: 5000,
        insecure: state.effective_insecure(),
        user_agent: None,
        rate: state.rate,
        retries: 2,
        extract_js: true,
        headers: state.headers.clone(),
        cookie: state.cookie.clone(),
        proxy: state.proxy.clone(),
    };
    let extracted = match run_audit(audit_cfg).await {
        Ok(paths) => paths,
        Err(e) => {
            eprintln!("[!] error audit: {e}");
            return;
        }
    };

    if extracted.is_empty() {
        println!("\n--- [3/3] Tidak ada path baru diekstrak; tahap 2 dilewati ---");
        return;
    }

    println!(
        "\n--- [3/3] Scan Tahap 2 ({} path dari ekstraksi) ---",
        extracted.len()
    );
    let stage2_cfg = ScanConfig {
        raw_url: target,
        wordlist: Some(paths_out),
        profile: None,
        threads: state.threads,
        extensions: None,
        status: DEFAULT_STATUS.to_string(),
        timeout_ms: 5000,
        output: Some(stage2_out),
        user_agent: None,
        insecure: state.effective_insecure(),
        recursive: true,
        depth: Some(2),
        format: None,
        filter_size: state.filter_size.clone(),
        rate: state.rate,
        retries: 2,
        headers: state.headers.clone(),
        cookie: state.cookie.clone(),
        follow_redirects: false,
        auto_calibrate: state.auto_calibrate,
        handle_ctrl_c: true,
        proxy: state.proxy.clone(),
    };
    if let Err(e) = run_scan(stage2_cfg).await {
        eprintln!("[!] error scan tahap 2: {e}");
    }
}

fn action_summary(state: &SessionState) {
    let default_path = state.resolve_out(&state.scan_file).display().to_string();
    let chosen =
        prompt_with_default("File hasil yang mau dilihat", &default_path).unwrap_or(default_path);
    let path = PathBuf::from(&chosen);
    match std::fs::read_to_string(&path) {
        Ok(content) => {
            let urls = extract_urls_from_file(&content);
            if urls.is_empty() {
                println!("{content}");
            } else {
                println!("Ditemukan {} URL di {}:", urls.len(), path.display());
                for (i, u) in urls.iter().enumerate() {
                    println!("  {}. {}", i + 1, u);
                }
            }
        }
        Err(e) => println!("[!] gagal baca {}: {e}", path.display()),
    }
}

fn action_diff(state: &SessionState) {
    let default_old = state.resolve_out(&state.scan_file).display().to_string();
    let old_str =
        prompt_with_default("File JSON lama (baseline)", &default_old).unwrap_or(default_old);
    let new_str = prompt_line("File JSON baru: ").unwrap_or_default();
    if new_str.is_empty() {
        println!("[!] File JSON baru belum diisi.");
        return;
    }
    if let Err(e) = run_diff(
        &PathBuf::from(old_str),
        &PathBuf::from(new_str),
        None,
        Some(OutputFormat::Text),
    ) {
        eprintln!("[!] error diff: {e}");
    }
}

async fn action_params(state: &mut SessionState) {
    let default_url = state
        .target_url
        .clone()
        .unwrap_or_else(|| "https://store.dafung.web.id/api/products".to_string());
    let target = prompt_with_default("URL endpoint untuk cari parameter", &default_url)
        .unwrap_or(default_url);
    let method_str = prompt_with_default("Method (get/post)", "get").unwrap_or_else(|_| "get".into());
    let method = if method_str.eq_ignore_ascii_case("post") {
        ParamMethod::Post
    } else {
        ParamMethod::Get
    };
    let out_default = state
        .resolve_out(&PathBuf::from("params.json"))
        .display()
        .to_string();
    let out_str = prompt_with_default("Simpan hasil parameter ke", &out_default).unwrap_or(out_default);

    let cfg = ParamsConfig {
        url: normalize_target_url(&target),
        method,
        wordlist: None,
        output: Some(PathBuf::from(out_str)),
        format: None,
        timeout_ms: 5000,
        insecure: state.effective_insecure(),
        user_agent: None,
        rate: state.rate,
        retries: 2,
        headers: state.headers.clone(),
        cookie: state.cookie.clone(),
        proxy: state.proxy.clone(),
    };
    if let Err(e) = run_params(cfg).await {
        eprintln!("[!] error params: {e}");
    }
}

async fn action_js(state: &mut SessionState) {
    let default_target = if state.resolve_out(&state.scan_file).exists() {
        state.resolve_out(&state.scan_file).display().to_string()
    } else {
        state.target_url.clone().unwrap_or_default()
    };
    let target = if default_target.is_empty() {
        prompt_line("URL halaman/.js atau file hasil.json: ").unwrap_or_default()
    } else {
        prompt_with_default("URL halaman/.js atau file hasil.json", &default_target)
            .unwrap_or(default_target)
    };
    if target.is_empty() {
        println!("[!] Target JS belum diisi.");
        return;
    }
    let dir_default = state
        .resolve_out(&PathBuf::from("js-pretty"))
        .display()
        .to_string();
    let dir_str = prompt_with_default("Simpan JS unminified ke folder", &dir_default)
        .unwrap_or(dir_default);
    let out_default = state
        .resolve_out(&PathBuf::from("js-report.md"))
        .display()
        .to_string();
    let out_str = prompt_with_default("Simpan laporan JS ke", &out_default).unwrap_or(out_default);

    let cfg = JsConfig {
        target,
        js_dir: if dir_str == "-" || dir_str.is_empty() {
            None
        } else {
            Some(PathBuf::from(dir_str))
        },
        output: Some(PathBuf::from(out_str)),
        format: None,
        timeout_ms: 8000,
        insecure: state.effective_insecure(),
        user_agent: None,
        rate: state.rate,
        retries: 2,
        headers: state.headers.clone(),
        cookie: state.cookie.clone(),
        proxy: state.proxy.clone(),
    };
    if let Err(e) = run_js_inspect(cfg).await {
        eprintln!("[!] error JS inspect: {e}");
    }
}

async fn action_subs(state: &mut SessionState) {
    let default_domain = state
        .target_url
        .as_deref()
        .and_then(|u| u.split("://").nth(1))
        .and_then(|r| r.split('/').next())
        .unwrap_or("")
        .to_string();
    let target = if default_domain.is_empty() {
        prompt_line("Domain utama atau file daftar host: ").unwrap_or_default()
    } else {
        prompt_with_default("Domain utama atau file daftar host", &default_domain)
            .unwrap_or(default_domain)
    };
    if target.is_empty() {
        println!("[!] Domain/file belum diisi.");
        return;
    }
    let scope_str = prompt_line("Filter scope (opsional, Enter = semua): ").unwrap_or_default();
    let out_default = state
        .resolve_out(&PathBuf::from("subs.json"))
        .display()
        .to_string();
    let out_str = prompt_with_default("Simpan daftar host hidup ke", &out_default).unwrap_or(out_default);

    let cfg = SubsConfig {
        target,
        scope: if scope_str.is_empty() {
            None
        } else {
            Some(scope_str)
        },
        output: Some(PathBuf::from(out_str)),
        format: None,
        threads: state.threads,
        timeout_ms: 5000,
        insecure: state.effective_insecure(),
        user_agent: None,
        rate: state.rate,
        retries: 1,
        headers: state.headers.clone(),
        cookie: state.cookie.clone(),
        proxy: state.proxy.clone(),
    };
    if let Err(e) = run_subs(cfg).await {
        eprintln!("[!] error subs: {e}");
    }
}

async fn action_proxy_recorder(state: &mut SessionState) {
    let Ok(Some(target)) = ensure_target(state) else {
        return;
    };
    let listen = prompt_with_default("Alamat listen proxy lokal", "127.0.0.1:8888")
        .unwrap_or_else(|_| "127.0.0.1:8888".to_string());
    let out_default = state
        .resolve_out(&PathBuf::from("traffic.json"))
        .display()
        .to_string();
    let out_str =
        prompt_with_default("Simpan rekaman traffic ke", &out_default).unwrap_or(out_default);

    let cfg = ProxyConfig {
        listen_addr: listen,
        upstream_url: target,
        output: Some(PathBuf::from(out_str)),
        format: None,
        timeout_ms: 10000,
        insecure: state.effective_insecure(),
        max_requests: None,
    };
    if let Err(e) = run_proxy_recorder(cfg).await {
        eprintln!("[!] error proxy recorder: {e}");
    }
}

async fn action_auto(state: &mut SessionState) {
    let default_target = state.target_url.as_deref().unwrap_or("");
    let target_input = if default_target.is_empty() {
        prompt_line("URL target atau file config JSON: ").unwrap_or_default()
    } else {
        prompt_with_default("URL target atau file config JSON", default_target)
            .unwrap_or_else(|_| default_target.to_string())
    };
    if target_input.is_empty() {
        println!("[!] Target/config belum diisi.");
        return;
    }
    if !std::path::Path::new(&target_input).exists() {
        state.target_url = Some(normalize_target_url(&target_input));
    }
    let scope_str = prompt_line("Scope allowlist (kosong = ikuti domain target): ").unwrap_or_default();
    let skip_subs = !prompt_yes_no("Cari subdomain dulu (crt.sh + DNS)?", true).unwrap_or(true);

    let cfg = AutoConfig {
        target: target_input,
        scope: if scope_str.is_empty() {
            None
        } else {
            Some(scope_str)
        },
        out_dir: if state.out_dir.as_os_str() == "." {
            None
        } else {
            Some(state.out_dir.clone())
        },
        profile: Some(state.profile.clone()),
        threads: state.threads,
        timeout_ms: 5000,
        insecure: state.effective_insecure(),
        user_agent: None,
        rate: state.rate,
        retries: 2,
        headers: state.headers.clone(),
        cookie: state.cookie.clone(),
        proxy: state.proxy.clone(),
        skip_subs,
    };
    if let Err(e) = run_auto(cfg).await {
        eprintln!("[!] error automasi: {e}");
    }
}

fn action_settings(state: &mut SessionState) {
    let _ = ensure_target(state);
    if let Ok(p) = prompt_with_default(
        "Profil default (default/nextjs/api/php/all)",
        &state.profile,
    ) {
        state.profile = p;
    }
    if let Ok(dir) = prompt_with_default(
        "Folder output file (. = folder sekarang)",
        &state.out_dir.display().to_string(),
    ) {
        if !dir.is_empty() {
            state.out_dir = PathBuf::from(dir);
        }
    }
    if let Ok(ac) = prompt_yes_no("Aktifkan auto-calibrate noise?", state.auto_calibrate) {
        state.auto_calibrate = ac;
    }
    if let Ok(fs) = prompt_with_default(
        "Filter ukuran manual (ketik - untuk kosong)",
        state.filter_size.as_deref().unwrap_or("-"),
    ) {
        state.filter_size = if fs == "-" || fs.is_empty() {
            None
        } else {
            Some(fs)
        };
    }
    let rate_def = state
        .rate
        .map(|r| format!("{r:.0}"))
        .unwrap_or_else(|| "0".to_string());
    if let Ok(r) = prompt_with_default("Rate limit default req/detik (0 = bebas)", &rate_def) {
        state.rate = r.parse::<f64>().ok().filter(|v| *v > 0.0);
    }
    if let Ok(t) = prompt_with_default("Threads bersamaan", &state.threads.to_string()) {
        if let Ok(parsed) = t.parse::<usize>() {
            state.threads = parsed.max(1);
        }
    }
    if let Ok(px) = prompt_with_default(
        "Outbound Proxy Burp/ZAP (mis. http://127.0.0.1:8080, '-' = matikan)",
        state.proxy.as_deref().unwrap_or("-"),
    ) {
        state.proxy = if px == "-" || px.is_empty() {
            None
        } else {
            println!("[i] Proxy aktif: verifikasi sertifikat TLS diabaikan otomatis untuk sertifikat CA Burp/ZAP.");
            Some(px)
        };
    }
    if let Ok(c) = prompt_with_default(
        "Cookie sesi (ketik - untuk hapus)",
        state.cookie.as_deref().unwrap_or("-"),
    ) {
        state.cookie = if c == "-" || c.is_empty() {
            None
        } else {
            Some(c)
        };
    }
    if let Ok(h) = prompt_line("Tambah header kustom ('Nama: Nilai', kosong = lewati, '-' = reset): ")
    {
        if h == "-" {
            state.headers.clear();
        } else if !h.is_empty() {
            state.headers.push(h);
        }
    }
}

pub async fn run_interactive_loop() -> Result<(), Box<dyn std::error::Error>> {
    let mut state = SessionState::default();

    loop {
        println!();
        println!("================================================");
        println!(" ketok v{} - Mode Interaktif", env!("CARGO_PKG_VERSION"));
        println!("================================================");
        println!(
            " Target : {}",
            state.target_url.as_deref().unwrap_or("(belum diset)")
        );
        println!(
            " Profil : {} | Rekursif: {} | Rate: {} | AutoCal: {}",
            state.profile,
            if state.recursive { "ya" } else { "tidak" },
            state
                .rate
                .map(|r| format!("{r:.0}/s"))
                .unwrap_or_else(|| "bebas".to_string()),
            if state.auto_calibrate { "on" } else { "off" }
        );
        println!(
            " Auth   : cookie={} | header={} | proxy={}",
            if state.cookie.is_some() { "set" } else { "-" },
            state.headers.len(),
            state.proxy.as_deref().unwrap_or("-")
        );
        println!("------------------------------------------------");
        println!(" [1]  Scan target (discovery)");
        println!(" [2]  Audit hasil scan (header/cookie/CORS/cache/JWT/JS)");
        println!(" [3]  Scan tahap 2 (pakai paths hasil ekstraksi)");
        println!(" [4]  Pipeline otomatis (Scan -> Audit -> Tahap 2)");
        println!(" [5]  Ringkas daftar URL dari file hasil");
        println!(" [6]  Ubah pengaturan sesi (target/auth/proxy/rate)");
        println!(" [7]  Bandingkan 2 hasil scan JSON (diff)");
        println!(" [8]  Cari parameter tersembunyi (ala Arjun/x8)");
        println!(" [9]  Bedah & unminify bundle JS (ala wakaru)");
        println!(" [10] Enumerasi subdomain & cek host hidup (subfinder+httpx)");
        println!(" [11] Jalankan Proxy Recorder lokal (tangkap traffic HTTP)");
        println!(" [12] Automasi Penuh (Subs -> Scan -> Audit -> JS -> Params -> Report)");
        println!(" [0]  Keluar");
        println!("------------------------------------------------");

        let choice = prompt_line("Pilih menu [0-12]: ")?;
        match choice.as_str() {
            "1" => action_scan(&mut state).await,
            "2" => action_audit(&mut state).await,
            "3" => action_stage2(&mut state).await,
            "4" => action_pipeline(&mut state).await,
            "5" => action_summary(&state),
            "6" => action_settings(&mut state),
            "7" => action_diff(&state),
            "8" => action_params(&mut state).await,
            "9" => action_js(&mut state).await,
            "10" => action_subs(&mut state).await,
            "11" => action_proxy_recorder(&mut state).await,
            "12" => action_auto(&mut state).await,
            "0" | "q" | "exit" | "keluar" => {
                println!("Sampai jumpa.");
                break;
            }
            "" => continue,
            _ => println!("[!] Pilihan tidak dikenal: {choice}"),
        }
    }

    Ok(())
}
