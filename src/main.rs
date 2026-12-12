//! ketok: content discovery tool buat belajar bug bounty.
//!
//! Cara kerja: ambil daftar path dari wordlist, tembak semuanya ke target
//! secara bersamaan (async), lalu tampilkan yang balasannya menarik
//! (200, 301, 403, dan kawan kawan). Path yang 404 dibuang.
//! Dengan mode rekursif (-r), folder yang ketemu diketok lagi isinya,
//! sampai kedalaman maksimum yang ditentukan (--depth).
//!
//! PENTING: pakai cuma buat target yang lu punya izinnya, misalnya
//! lab lokal (bWAPP), website sendiri, atau program bug bounty resmi.

use clap::Parser;
use reqwest::Client;
use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Semaphore};

/// Wordlist bawaan, ditanam langsung ke binary biar bisa langsung jalan
/// tanpa file tambahan. Kalau mau yang lebih gede, pakai -w (mis. SecLists).
const DEFAULT_WORDLIST: &str = include_str!("wordlist.txt");

/// Batas pengaman jumlah direktori yang diketok dalam mode rekursif,
/// biar nggak meledak kalau targetnya punya struktur folder yang dalam.
const MAX_DIRS: usize = 500;

#[derive(Parser, Debug)]
#[command(
    name = "ketok",
    version,
    about = "Ketok pintu path tersembunyi di website. Pakai cuma buat target yang lu punya izinnya."
)]
struct Args {
    /// URL target, contoh: http://localhost:8000
    url: String,

    /// File wordlist (default: wordlist bawaan, sekitar 200 path umum)
    #[arg(short, long)]
    wordlist: Option<PathBuf>,

    /// Jumlah request yang jalan bersamaan
    #[arg(short = 't', long, default_value_t = 50)]
    threads: usize,

    /// Ekstensi tambahan, pisah koma. Contoh: php,html,bak
    #[arg(short = 'x', long)]
    extensions: Option<String>,

    /// Status code yang ditampilkan, pisah koma
    #[arg(short = 's', long, default_value = "200,204,301,302,307,401,403")]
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
}

/// Satu path yang ketemu.
struct Found {
    /// Path lengkap dari root, contoh: "admin/config.php"
    display_path: String,
    status: u16,
    size: usize,
    location: Option<String>,
}

impl Found {
    fn line(&self) -> String {
        let mut line = format!("[{}] /{} ({} bytes)", self.status, self.display_path, self.size);
        if let Some(loc) = &self.location {
            line.push_str(&format!(" -> {loc}"));
        }
        line
    }

    /// Tebakan apakah temuan ini folder yang layak diketok lagi.
    fn is_dir_candidate(&self) -> bool {
        // Redirect yang cuma nambahin slash di ujung, misalnya
        // /admin -> /admin/, itu hampir pasti folder.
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
        // File berekstensi (.env, robots.txt, config.php) bukan folder.
        let last = self.display_path.rsplit('/').next().unwrap_or("");
        if last.contains('.') {
            return false;
        }
        // Selain itu, 200/401/403 tanpa ekstensi kita anggap mungkin folder.
        // Kalau ternyata bukan, isinya bakal 404 semua dan selesai sendiri.
        matches!(self.status, 200 | 401 | 403)
    }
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

    // Normalisasi URL target: pastikan ada skema, buang slash di ujung.
    let mut base = args.url.trim().trim_end_matches('/').to_string();
    if !base.starts_with("http://") && !base.starts_with("https://") {
        base = format!("http://{base}");
    }

    // Baca wordlist, lalu kembangkan dengan ekstensi kalau diminta.
    let raw = match &args.wordlist {
        Some(path) => std::fs::read_to_string(path)?,
        None => DEFAULT_WORDLIST.to_string(),
    };
    let extensions: Vec<String> = args
        .extensions
        .as_deref()
        .map(|s| {
            s.split(',')
                .map(|e| e.trim().trim_start_matches('.').to_string())
                .filter(|e| !e.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let mut candidates: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for line in raw.lines() {
        let word = line.trim().trim_matches('/');
        if word.is_empty() || word.starts_with('#') {
            continue;
        }
        // HashSet buat buang duplikat: "config" + ekstensi php dan
        // "config.php" di wordlist bakal menghasilkan path yang sama.
        if seen.insert(word.to_string()) {
            candidates.push(word.to_string());
        }
        // Ekstensi cuma ditempel ke kata yang belum punya titik,
        // biar nggak jadi "robots.txt.php".
        if !word.contains('.') {
            for ext in &extensions {
                let with_ext = format!("{word}.{ext}");
                if seen.insert(with_ext.clone()) {
                    candidates.push(with_ext);
                }
            }
        }
    }

    let wanted: Arc<HashSet<u16>> = Arc::new(
        args.status
            .split(',')
            .filter_map(|s| s.trim().parse::<u16>().ok())
            .collect(),
    );

    // Kedalaman: --depth menang, -r sendirian berarti 2, tanpa dua duanya 1.
    let max_depth = args
        .depth
        .unwrap_or(if args.recursive { 2 } else { 1 })
        .max(1);

    // Client HTTP: redirect TIDAK diikuti, biar 301/302 kelihatan apa adanya.
    let client = Client::builder()
        .timeout(Duration::from_millis(args.timeout))
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(args.insecure)
        .user_agent(
            args.user_agent
                .clone()
                .unwrap_or_else(|| format!("ketok/{}", env!("CARGO_PKG_VERSION"))),
        )
        .build()?;

    eprintln!("target   : {base}");
    eprintln!(
        "path     : {} kandidat per folder, {} bersamaan",
        candidates.len(),
        args.threads
    );
    eprintln!("status   : {}", args.status);
    if max_depth > 1 {
        eprintln!("mode     : rekursif, kedalaman maksimum {max_depth}");
    }
    eprintln!();

    let semaphore = Arc::new(Semaphore::new(args.threads.max(1)));
    let done = Arc::new(AtomicUsize::new(0));
    let total = Arc::new(AtomicUsize::new(candidates.len()));
    let errors = Arc::new(AtomicUsize::new(0));
    let finished = Arc::new(AtomicBool::new(false));
    let started = Instant::now();

    // Indikator progres di stderr, biar stdout bersih buat hasil doang.
    // Totalnya bisa nambah di tengah jalan kalau ada folder baru yang
    // masuk antrean rekursif.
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
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        })
    };

    // Antrean folder gaya BFS: root dulu, lalu folder yang ketemu,
    // lalu folder di dalam folder itu, sampai kedalaman maksimum.
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    queue.push_back((String::new(), 1));
    let mut visited: HashSet<String> = HashSet::new();
    visited.insert(String::new());
    let mut seen_display: HashSet<String> = HashSet::new();
    let mut found_all: Vec<Found> = Vec::new();
    let mut dirs_scanned = 0usize;

    while let Some((prefix, depth)) = queue.pop_front() {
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
            &semaphore,
            &done,
            &errors,
            &mut seen_display,
        )
        .await;

        for found in founds {
            if depth < max_depth && found.is_dir_candidate() {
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

    let elapsed = started.elapsed().as_secs_f64();
    let tested = done.load(Ordering::Relaxed);
    eprintln!(
        "selesai: {tested} path dites di {dirs_scanned} folder, {} ketemu, {} error, {:.2} detik ({:.0} req/detik)",
        found_all.len(),
        errors.load(Ordering::Relaxed),
        elapsed,
        tested as f64 / elapsed.max(0.001)
    );

    if let Some(out) = &args.output {
        let lines: Vec<String> = found_all.iter().map(|f| f.line()).collect();
        std::fs::write(out, lines.join("\n") + "\n")?;
        eprintln!("hasil disimpan ke {}", out.display());
    }

    Ok(())
}

/// Ketok satu folder: semua kandidat dicoba bersamaan, hasil yang menarik
/// dicetak langsung dan dikembalikan buat bahan rekursi.
#[allow(clippy::too_many_arguments)]
async fn scan_dir(
    client: &Client,
    base: &str,
    prefix: &str,
    candidates: &[String],
    wanted: &Arc<HashSet<u16>>,
    semaphore: &Arc<Semaphore>,
    done: &Arc<AtomicUsize>,
    errors: &Arc<AtomicUsize>,
    seen_display: &mut HashSet<String>,
) -> Vec<Found> {
    // Deteksi wildcard / soft-404 per folder: ketok satu path ngasal yang
    // hampir pasti nggak ada. Kalau server tetap balas 200, hasil yang
    // status + ukurannya sama persis dengan balasan ngasal ini disaring.
    let probe = format!(
        "ketok-probe-{:x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let wildcard: Option<(u16, usize)> =
        match client.get(format!("{base}/{prefix}{probe}")).send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let size = resp.bytes().await.map(|b| b.len()).unwrap_or(0);
                if wanted.contains(&status) {
                    eprint!("\r{:width$}\r", "", width = 40);
                    eprintln!(
                        "[!] wildcard di /{prefix}: path ngasal dibalas {status} ({size} bytes), hasil yang sama persis disaring."
                    );
                    Some((status, size))
                } else {
                    None
                }
            }
            Err(_) => None,
        };

    // Semaphore membatasi berapa request jalan bersamaan di seluruh
    // program, hasil yang ketemu dikirim lewat channel biar bisa
    // dicetak langsung begitu datang.
    let (tx, mut rx) = mpsc::channel::<Found>(256);
    let mut handles = Vec::with_capacity(candidates.len());
    for word in candidates {
        let semaphore = semaphore.clone();
        let client = client.clone();
        let wanted = wanted.clone();
        let tx = tx.clone();
        let done = done.clone();
        let errors = errors.clone();
        let display_path = format!("{prefix}{word}");
        let url = format!("{base}/{display_path}");

        handles.push(tokio::spawn(async move {
            let _permit = semaphore.acquire_owned().await.expect("semaphore tutup");
            match client.get(&url).send().await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let location = resp
                        .headers()
                        .get(reqwest::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.to_string());
                    let size = resp.bytes().await.map(|b| b.len()).unwrap_or(0);

                    let is_wildcard_echo = wildcard == Some((status, size));
                    if wanted.contains(&status) && !is_wildcard_echo {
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
    while let Some(found) = rx.recv().await {
        // Path yang sama bisa ketemu dari dua arah, misalnya .git/config
        // dari wordlist root dan dari rekursi ke .git/. Cukup sekali.
        if seen_display.insert(found.display_path.clone()) {
            eprint!("\r{:width$}\r", "", width = 40);
            println!("{}", found.line());
            founds.push(found);
        }
    }
    for handle in handles {
        let _ = handle.await;
    }
    founds
}
