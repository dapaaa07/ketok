//! ketok: content discovery tool buat belajar bug bounty.
//!
//! Cara kerja: ambil daftar path dari wordlist, tembak semuanya ke target
//! secara bersamaan (async), lalu tampilkan yang balasannya menarik
//! (200, 301, 403, dan kawan kawan). Path yang 404 dibuang.
//!
//! PENTING: pakai cuma buat target yang lu punya izinnya, misalnya
//! lab lokal (bWAPP), website sendiri, atau program bug bounty resmi.

use clap::Parser;
use reqwest::Client;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Semaphore};

/// Wordlist bawaan, ditanam langsung ke binary biar bisa langsung jalan
/// tanpa file tambahan. Kalau mau yang lebih gede, pakai -w (mis. SecLists).
const DEFAULT_WORDLIST: &str = include_str!("wordlist.txt");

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
        let word = line.trim().trim_start_matches('/');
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
    let total = candidates.len();

    let wanted: Arc<HashSet<u16>> = Arc::new(
        args.status
            .split(',')
            .filter_map(|s| s.trim().parse::<u16>().ok())
            .collect(),
    );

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
    eprintln!("path     : {total} kandidat, {} bersamaan", args.threads);
    eprintln!("status   : {}", args.status);
    eprintln!();

    // Deteksi wildcard / soft-404: ketok satu path ngasal yang hampir
    // pasti nggak ada. Kalau server tetap balas 200, berarti semua path
    // bakal kelihatan "ketemu". Hasil yang status + ukurannya sama persis
    // dengan balasan ngasal ini bakal disaring.
    let probe = format!(
        "ketok-probe-{:x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let wildcard: Option<(u16, usize)> =
        match client.get(format!("{base}/{probe}")).send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let size = resp.bytes().await.map(|b| b.len()).unwrap_or(0);
                if wanted.contains(&status) {
                    eprintln!(
                        "[!] wildcard terdeteksi: path ngasal dibalas {status} ({size} bytes)."
                    );
                    eprintln!("    hasil yang sama persis bakal disaring otomatis.");
                    eprintln!();
                    Some((status, size))
                } else {
                    None
                }
            }
            Err(_) => None,
        };

    // Mesin utamanya: semaphore membatasi berapa request jalan bersamaan,
    // hasil yang ketemu dikirim lewat channel biar bisa dicetak langsung.
    let semaphore = Arc::new(Semaphore::new(args.threads.max(1)));
    let (tx, mut rx) = mpsc::channel::<String>(256);
    let done = Arc::new(AtomicUsize::new(0));
    let errors = Arc::new(AtomicUsize::new(0));
    let started = Instant::now();

    let mut handles = Vec::with_capacity(total);
    for path in candidates {
        let semaphore = semaphore.clone();
        let client = client.clone();
        let base = base.clone();
        let wanted = wanted.clone();
        let tx = tx.clone();
        let done = done.clone();
        let errors = errors.clone();

        handles.push(tokio::spawn(async move {
            let _permit = semaphore.acquire_owned().await.expect("semaphore tutup");
            let url = format!("{base}/{path}");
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
                        let mut line = format!("[{status}] /{path} ({size} bytes)");
                        if let Some(loc) = location {
                            line.push_str(&format!(" -> {loc}"));
                        }
                        let _ = tx.send(line).await;
                    }
                }
                Err(_) => {
                    errors.fetch_add(1, Ordering::Relaxed);
                }
            }
            done.fetch_add(1, Ordering::Relaxed);
        }));
    }
    // Tutup pengirim utama; channel selesai kalau semua task selesai.
    drop(tx);

    // Indikator progres di stderr, biar stdout bersih buat hasil doang.
    let progress_counter = done.clone();
    let progress = tokio::spawn(async move {
        loop {
            let d = progress_counter.load(Ordering::Relaxed);
            eprint!("\r[{d}/{total}] ngetok...");
            if d >= total {
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    });

    let mut found: Vec<String> = Vec::new();
    while let Some(line) = rx.recv().await {
        eprint!("\r{:width$}\r", "", width = 40);
        println!("{line}");
        found.push(line);
    }
    for handle in handles {
        let _ = handle.await;
    }
    let _ = progress.await;
    eprintln!();

    let elapsed = started.elapsed().as_secs_f64();
    eprintln!(
        "selesai: {total} path dites, {} ketemu, {} error, {:.2} detik ({:.0} req/detik)",
        found.len(),
        errors.load(Ordering::Relaxed),
        elapsed,
        total as f64 / elapsed.max(0.001)
    );

    if let Some(out) = &args.output {
        std::fs::write(out, found.join("\n") + "\n")?;
        eprintln!("hasil disimpan ke {}", out.display());
    }

    Ok(())
}
