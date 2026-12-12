use crate::net::{
    build_client, build_default_headers, csv_escape, json_escape, md_escape, send_get_with_retry,
    OutputFormat, RateLimiter,
};
use crate::wordlist::{build_candidates, parse_profiles};
use reqwest::Client;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{mpsc, Semaphore};

/// Batas pengaman jumlah direktori yang diketok dalam mode rekursif.
const MAX_DIRS: usize = 500;
/// Batas kemunculan berulang (status, size) non-200 / 0-byte sebelum disaring otomatis.
const AUTO_CALIBRATE_LIMIT: usize = 4;

pub struct ScanConfig {
    pub raw_url: String,
    pub wordlist: Option<PathBuf>,
    pub profile: Option<String>,
    pub threads: usize,
    pub extensions: Option<String>,
    pub status: String,
    pub timeout_ms: u64,
    pub output: Option<PathBuf>,
    pub user_agent: Option<String>,
    pub insecure: bool,
    pub recursive: bool,
    pub depth: Option<usize>,
    pub format: Option<OutputFormat>,
    pub filter_size: Option<String>,
    pub rate: Option<f64>,
    pub retries: usize,
    pub headers: Vec<String>,
    pub cookie: Option<String>,
    pub follow_redirects: bool,
    pub auto_calibrate: bool,
    pub handle_ctrl_c: bool,
    pub proxy: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SizeFilter {
    Exact(usize),
    Range(usize, usize),
}

impl SizeFilter {
    pub fn matches(self, size: usize) -> bool {
        match self {
            Self::Exact(n) => size == n,
            Self::Range(lo, hi) => size >= lo && size <= hi,
        }
    }
}

pub fn parse_size_filters(spec: Option<&str>) -> Result<Vec<SizeFilter>, String> {
    let Some(raw) = spec else {
        return Ok(Vec::new());
    };
    let mut filters = Vec::new();
    for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((a, b)) = part.split_once('-') {
            let lo = a
                .trim()
                .parse::<usize>()
                .map_err(|_| format!("filter ukuran tidak valid: {part}"))?;
            let hi = b
                .trim()
                .parse::<usize>()
                .map_err(|_| format!("filter ukuran tidak valid: {part}"))?;
            filters.push(SizeFilter::Range(lo.min(hi), lo.max(hi)));
        } else {
            let n = part
                .parse::<usize>()
                .map_err(|_| format!("filter ukuran tidak valid: {part}"))?;
            filters.push(SizeFilter::Exact(n));
        }
    }
    Ok(filters)
}

#[derive(Clone, Copy, Debug)]
pub enum WildcardMatcher {
    Static {
        status: u16,
        size: usize,
    },
    Dynamic {
        status: u16,
        base_len: usize,
        base_size: usize,
        bytes_per_char: f64,
    },
}

impl WildcardMatcher {
    pub fn from_probes(
        status1: u16,
        len1: usize,
        size1: usize,
        status2: u16,
        len2: usize,
        size2: usize,
        wanted: &HashSet<u16>,
    ) -> Option<Self> {
        if status1 != status2 || !wanted.contains(&status1) {
            return None;
        }
        if size1 == size2 {
            return Some(Self::Static {
                status: status1,
                size: size1,
            });
        }
        let len_diff = len2.abs_diff(len1);
        if len_diff == 0 {
            return None;
        }
        let slope = (size2 as f64 - size1 as f64) / (len2 as f64 - len1 as f64);
        if (0.0..=32.0).contains(&slope) {
            Some(Self::Dynamic {
                status: status1,
                base_len: len1,
                base_size: size1,
                bytes_per_char: slope,
            })
        } else {
            None
        }
    }

    pub fn matches(&self, status: u16, path_len: usize, size: usize) -> bool {
        match *self {
            Self::Static {
                status: ws,
                size: wz,
            } => status == ws && size == wz,
            Self::Dynamic {
                status: ws,
                base_len,
                base_size,
                bytes_per_char,
            } => {
                if status != ws {
                    return false;
                }
                let expected =
                    base_size as f64 + bytes_per_char * (path_len as f64 - base_len as f64);
                (size as f64 - expected).abs() <= 64.0
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct Found {
    pub display_path: String,
    pub status: u16,
    pub size: usize,
    pub location: Option<String>,
}

impl Found {
    pub fn full_url(&self, base: &str) -> String {
        format!("{base}/{}", self.display_path)
    }

    pub fn line(&self) -> String {
        let mut line = format!("[{}] /{} ({} bytes)", self.status, self.display_path, self.size);
        if let Some(loc) = &self.location {
            line.push_str(&format!(" -> {loc}"));
        }
        line
    }

    pub fn format_stream_line(&self, base: &str, fmt: OutputFormat) -> Option<String> {
        match fmt {
            OutputFormat::Text => Some(self.line()),
            OutputFormat::Urls => Some(self.full_url(base)),
            OutputFormat::Csv => Some(format!(
                "{},{},{},{},{}",
                self.status,
                self.size,
                csv_escape(&self.full_url(base)),
                csv_escape(&format!("/{}", self.display_path)),
                csv_escape(self.location.as_deref().unwrap_or("")),
            )),
            OutputFormat::Json | OutputFormat::Md => None,
        }
    }

    pub fn to_json_object(&self, base: &str) -> String {
        let loc = match &self.location {
            Some(l) => json_escape(l),
            None => "null".to_string(),
        };
        format!(
            "  {{\"status\": {}, \"size\": {}, \"url\": {}, \"path\": {}, \"location\": {}}}",
            self.status,
            self.size,
            json_escape(&self.full_url(base)),
            json_escape(&format!("/{}", self.display_path)),
            loc
        )
    }

    pub fn is_dir_candidate(&self) -> bool {
        if let Some(loc) = &self.location {
            let loc_path = match loc.split("://").nth(1) {
                Some(rest) => match rest.find('/') {
                    Some(i) => &rest[i..],
                    None => "/",
                },
                None => loc.as_str(),
            };
            if loc_path.ends_with('/')
                && loc_path.trim_end_matches('/') == format!("/{}", self.display_path)
            {
                return true;
            }
        }
        if self.display_path.starts_with(".git/") || self.display_path.contains("/.git/") {
            return false;
        }
        let last = self.display_path.rsplit('/').next().unwrap_or("");
        if last.contains('.')
            || matches!(
                last,
                "HEAD"
                    | "FETCH_HEAD"
                    | "ORIG_HEAD"
                    | "MERGE_HEAD"
                    | "config"
                    | "description"
                    | "index"
                    | "Makefile"
                    | "Dockerfile"
                    | "Procfile"
                    | "README"
                    | "LICENSE"
                    | "CHANGELOG"
            )
        {
            return false;
        }
        matches!(self.status, 200 | 401 | 403)
    }
}

pub fn render_all(base: &str, founds: &[Found], fmt: OutputFormat) -> String {
    match fmt {
        OutputFormat::Text => {
            if founds.is_empty() {
                String::new()
            } else {
                founds.iter().map(Found::line).collect::<Vec<_>>().join("\n") + "\n"
            }
        }
        OutputFormat::Urls => {
            if founds.is_empty() {
                String::new()
            } else {
                founds
                    .iter()
                    .map(|f| f.full_url(base))
                    .collect::<Vec<_>>()
                    .join("\n")
                    + "\n"
            }
        }
        OutputFormat::Csv => {
            let mut lines = Vec::with_capacity(founds.len() + 1);
            lines.push("status,size,url,path,location".to_string());
            for f in founds {
                if let Some(line) = f.format_stream_line(base, OutputFormat::Csv) {
                    lines.push(line);
                }
            }
            lines.join("\n") + "\n"
        }
        OutputFormat::Json => {
            if founds.is_empty() {
                "[]\n".to_string()
            } else {
                let items = founds
                    .iter()
                    .map(|f| f.to_json_object(base))
                    .collect::<Vec<_>>()
                    .join(",\n");
                format!("[\n{items}\n]\n")
            }
        }
        OutputFormat::Md => {
            let mut out = format!("# Laporan Discovery: {base}\n\n");
            if founds.is_empty() {
                out.push_str("_Tidak ada endpoint ditemukan._\n");
                return out;
            }
            out.push_str("| Status | Size (bytes) | Path | URL | Redirect |\n");
            out.push_str("|---|---|---|---|---|\n");
            for f in founds {
                out.push_str(&format!(
                    "| {} | {} | `{}` | {} | {} |\n",
                    f.status,
                    f.size,
                    md_escape(&format!("/{}", f.display_path)),
                    md_escape(&f.full_url(base)),
                    md_escape(f.location.as_deref().unwrap_or("-"))
                ));
            }
            out
        }
    }
}

pub fn normalize_target_url(raw_url: &str) -> String {
    let mut base = raw_url.trim().trim_end_matches('/').to_string();
    if !base.starts_with("http://") && !base.starts_with("https://") {
        base = format!("http://{base}");
    }
    base
}

fn should_auto_calibrate(status: u16, size: usize) -> bool {
    size == 0 || status != 200
}

pub async fn run_scan(cfg: ScanConfig) -> Result<Vec<Found>, Box<dyn std::error::Error>> {
    let base = normalize_target_url(&cfg.raw_url);
    let extensions: Vec<String> = cfg
        .extensions
        .as_deref()
        .map(|s| {
            s.split(',')
                .map(|e| e.trim().trim_start_matches('.').to_string())
                .filter(|e| !e.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let profiles = parse_profiles(cfg.profile.as_deref())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let candidates = build_candidates(cfg.wordlist.as_deref(), &profiles, &extensions)?;
    if candidates.is_empty() {
        return Err("wordlist kosong, tidak ada kandidat path untuk dites".into());
    }

    let wanted: Arc<HashSet<u16>> = Arc::new(
        cfg.status
            .split(',')
            .filter_map(|s| s.trim().parse::<u16>().ok())
            .collect(),
    );
    let size_filters: Arc<Vec<SizeFilter>> = Arc::new(
        parse_size_filters(cfg.filter_size.as_deref())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?,
    );
    let default_headers = build_default_headers(&cfg.headers, cfg.cookie.as_deref())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let stdout_fmt = cfg.format.unwrap_or(OutputFormat::Text);
    let max_depth = cfg
        .depth
        .unwrap_or(if cfg.recursive { 2 } else { 1 })
        .max(1);

    let client = build_client(
        cfg.timeout_ms,
        cfg.insecure,
        cfg.user_agent.as_deref(),
        cfg.follow_redirects,
        &default_headers,
        cfg.proxy.as_deref(),
    )?;

    let rate_limiter = cfg.rate.and_then(RateLimiter::new);

    // Peringatan otomatis jika user memakai http:// padahal server langsung redirect ke https://
    if base.starts_with("http://") && !cfg.follow_redirects {
        if let Ok(resp) = send_get_with_retry(&client, &format!("{base}/"), None, None, 0).await {
            let code = resp.status().as_u16();
            if matches!(code, 301 | 302 | 307 | 308) {
                if let Some(loc) = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                {
                    if loc.starts_with("https://") {
                        eprintln!(
                            "[!] catatan: {base} redirect ({code}) ke {loc}. Disarankan scan langsung ke https:// atau pakai -L."
                        );
                    }
                }
            }
        }
    }

    eprintln!("target   : {base}");
    eprintln!(
        "path     : {} kandidat per folder, {} bersamaan",
        candidates.len(),
        cfg.threads
    );
    eprintln!("status   : {}", cfg.status);
    if max_depth > 1 {
        eprintln!("mode     : rekursif, kedalaman maksimum {max_depth}");
    }
    if let Some(r) = cfg.rate {
        eprintln!("rate     : {r:.0} req/detik, retry maks {}", cfg.retries);
    }
    if cfg.auto_calibrate {
        eprintln!("filter   : auto-calibrate aktif (noise berulang >{AUTO_CALIBRATE_LIMIT}x disaring)");
    }
    eprintln!();

    let semaphore = Arc::new(Semaphore::new(cfg.threads.max(1)));
    let done = Arc::new(AtomicUsize::new(0));
    let total = Arc::new(AtomicUsize::new(candidates.len()));
    let errors = Arc::new(AtomicUsize::new(0));
    let finished = Arc::new(AtomicBool::new(false));
    let cancelled = Arc::new(AtomicBool::new(false));
    let started = Instant::now();

    let progress = {
        let done = done.clone();
        let total = total.clone();
        let finished = finished.clone();
        tokio::spawn(async move {
            loop {
                eprint!(
                    "\r[{}/{}] ngetok...",
                    done.load(Ordering::Relaxed),
                    total.load(Ordering::Relaxed)
                );
                if finished.load(Ordering::Relaxed) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            }
        })
    };

    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    queue.push_back((String::new(), 1));
    let mut visited: HashSet<String> = HashSet::new();
    visited.insert(String::new());
    let mut seen_display: HashSet<String> = HashSet::new();
    let mut noise_counts: HashMap<(u16, usize), usize> = HashMap::new();
    let mut suppressed_noise: HashSet<(u16, usize)> = HashSet::new();
    let mut found_all: Vec<Found> = Vec::new();
    let mut dirs_scanned = 0usize;

    if stdout_fmt == OutputFormat::Csv {
        println!("status,size,url,path,location");
    }

    while let Some((prefix, depth)) = queue.pop_front() {
        if cancelled.load(Ordering::Relaxed) {
            break;
        }
        if dirs_scanned >= MAX_DIRS {
            eprint!("\r{:width$}\r", "", width = 40);
            eprintln!("[!] batas {MAX_DIRS} folder tercapai, antrean sisanya dilewati.");
            break;
        }
        dirs_scanned += 1;
        if max_depth > 1 {
            eprint!("\r{:width$}\r", "", width = 40);
            eprintln!("== /{prefix} (kedalaman {depth})");
        }

        let founds = scan_dir(
            &client,
            &base,
            &prefix,
            &candidates,
            &wanted,
            &size_filters,
            stdout_fmt,
            &semaphore,
            rate_limiter.as_ref(),
            cfg.retries,
            cfg.auto_calibrate,
            cfg.handle_ctrl_c,
            &done,
            &errors,
            &cancelled,
            &mut seen_display,
            &mut noise_counts,
            &mut suppressed_noise,
        )
        .await;

        for found in founds {
            if !cancelled.load(Ordering::Relaxed) && depth < max_depth && found.is_dir_candidate()
            {
                let new_prefix = format!("{}/", found.display_path);
                if visited.insert(new_prefix.clone()) {
                    total.fetch_add(candidates.len(), Ordering::Relaxed);
                    queue.push_back((new_prefix, depth + 1));
                }
            }
            found_all.push(found);
        }
    }

    finished.store(true, Ordering::Relaxed);
    let _ = progress.await;
    eprintln!();

    if matches!(stdout_fmt, OutputFormat::Json | OutputFormat::Md) {
        print!("{}", render_all(&base, &found_all, stdout_fmt));
    }

    let elapsed = started.elapsed().as_secs_f64();
    let tested = done.load(Ordering::Relaxed);
    if cancelled.load(Ordering::Relaxed) {
        eprintln!(
            "[!] dibatalkan (Ctrl+C): {tested} path dites, {} temuan tersimpan.",
            found_all.len()
        );
    } else {
        eprintln!(
            "selesai: {tested} path dites di {dirs_scanned} folder, {} ketemu, {} error, {:.2} detik ({:.0} req/detik)",
            found_all.len(),
            errors.load(Ordering::Relaxed),
            elapsed,
            tested as f64 / elapsed.max(0.001)
        );
    }

    if let Some(out) = &cfg.output {
        let file_fmt = cfg
            .format
            .unwrap_or_else(|| OutputFormat::from_output_path(out));
        std::fs::write(out, render_all(&base, &found_all, file_fmt))?;
        eprintln!("hasil disimpan ke {} ({:?})", out.display(), file_fmt);
    }

    Ok(found_all)
}

#[allow(clippy::too_many_arguments)]
async fn scan_dir(
    client: &Client,
    base: &str,
    prefix: &str,
    candidates: &[String],
    wanted: &Arc<HashSet<u16>>,
    size_filters: &Arc<Vec<SizeFilter>>,
    stdout_fmt: OutputFormat,
    semaphore: &Arc<Semaphore>,
    rate_limiter: Option<&RateLimiter>,
    retries: usize,
    auto_calibrate: bool,
    handle_ctrl_c: bool,
    done: &Arc<AtomicUsize>,
    errors: &Arc<AtomicUsize>,
    cancelled: &Arc<AtomicBool>,
    seen_display: &mut HashSet<String>,
    noise_counts: &mut HashMap<(u16, usize), usize>,
    suppressed_noise: &mut HashSet<(u16, usize)>,
) -> Vec<Found> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let probe1 = format!("kp-{nanos:x}");
    let probe2 = format!("ketok-wildcard-probe-panjang-{:x}", nanos.wrapping_add(1));
    let len1 = prefix.len() + probe1.len();
    let len2 = prefix.len() + probe2.len();

    let probe1_url = format!("{base}/{prefix}{probe1}");
    let probe2_url = format!("{base}/{prefix}{probe2}");
    let (res1, res2) = tokio::join!(
        send_get_with_retry(client, &probe1_url, None, rate_limiter, retries),
        send_get_with_retry(client, &probe2_url, None, rate_limiter, retries),
    );

    let wildcard: Option<WildcardMatcher> = match (res1, res2) {
        (Ok(r1), Ok(r2)) => {
            let s1 = r1.status().as_u16();
            let s2 = r2.status().as_u16();
            let z1 = r1.bytes().await.map(|b| b.len()).unwrap_or(0);
            let z2 = r2.bytes().await.map(|b| b.len()).unwrap_or(0);
            let matcher = WildcardMatcher::from_probes(s1, len1, z1, s2, len2, z2, wanted);
            if let Some(m) = matcher {
                eprint!("\r{:width$}\r", "", width = 40);
                match m {
                    WildcardMatcher::Static { status, size } => eprintln!(
                        "[!] wildcard di /{prefix}: path ngasal dibalas {status} ({size} bytes), hasil yang sama persis disaring."
                    ),
                    WildcardMatcher::Dynamic { status, .. } => eprintln!(
                        "[!] wildcard dinamis di /{prefix}: path ngasal dibalas {status} ({z1}..{z2} bytes), hasil serupa disaring."
                    ),
                }
            }
            matcher
        }
        _ => None,
    };

    let (tx, mut rx) = mpsc::channel::<Found>(256);
    let mut handles = Vec::with_capacity(candidates.len());
    for word in candidates {
        let semaphore = semaphore.clone();
        let client = client.clone();
        let wanted = wanted.clone();
        let size_filters = size_filters.clone();
        let rate_limiter = rate_limiter.cloned();
        let tx = tx.clone();
        let done = done.clone();
        let errors = errors.clone();
        let cancelled = cancelled.clone();
        let display_path = format!("{prefix}{word}");
        let url = format!("{base}/{display_path}");

        handles.push(tokio::spawn(async move {
            let Ok(_permit) = semaphore.acquire_owned().await else {
                return;
            };
            if cancelled.load(Ordering::Relaxed) {
                return;
            }
            match send_get_with_retry(&client, &url, None, rate_limiter.as_ref(), retries).await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let location = resp
                        .headers()
                        .get(reqwest::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.to_string());
                    let size = resp.bytes().await.map(|b| b.len()).unwrap_or(0);

                    let is_wildcard_echo = wildcard
                        .map(|w| w.matches(status, display_path.len(), size))
                        .unwrap_or(false);
                    let is_size_filtered = size_filters.iter().any(|f| f.matches(size));
                    if wanted.contains(&status) && !is_wildcard_echo && !is_size_filtered {
                        let _ = tx
                            .send(Found {
                                display_path,
                                status,
                                size,
                                location,
                            })
                            .await;
                    }
                }
                Err(_) => {
                    errors.fetch_add(1, Ordering::Relaxed);
                }
            }
            done.fetch_add(1, Ordering::Relaxed);
        }));
    }
    drop(tx);

    let mut founds = Vec::new();
    let ctrl_c_fut = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c_fut);

    loop {
        let next_found = if handle_ctrl_c {
            tokio::select! {
                _ = &mut ctrl_c_fut => {
                    cancelled.store(true, Ordering::Relaxed);
                    for h in &handles {
                        h.abort();
                    }
                    break;
                }
                msg = rx.recv() => msg,
            }
        } else {
            rx.recv().await
        };

        let Some(found) = next_found else {
            break;
        };

        if auto_calibrate && should_auto_calibrate(found.status, found.size) {
            let key = (found.status, found.size);
            let count = noise_counts.entry(key).or_insert(0);
            *count += 1;
            if *count > AUTO_CALIBRATE_LIMIT {
                if suppressed_noise.insert(key) {
                    eprint!("\r{:width$}\r", "", width = 40);
                    eprintln!(
                        "[!] auto-calibrate: status {} ({} bytes) muncul >{}x, kemunculan berikutnya disaring.",
                        found.status, found.size, AUTO_CALIBRATE_LIMIT
                    );
                }
                continue;
            }
        }

        if seen_display.insert(found.display_path.clone()) {
            if let Some(line) = found.format_stream_line(base, stdout_fmt) {
                eprint!("\r{:width$}\r", "", width = 40);
                println!("{line}");
            }
            founds.push(found);
        }
    }

    for handle in handles {
        let _ = handle.await;
    }
    founds
}
