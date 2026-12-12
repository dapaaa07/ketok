# ketok

Toolkit recon, content discovery, & automasi security audit web lintas platform (**Linux** & **Windows**), ditulis pakai Rust (`tokio` + `reqwest` dengan `rustls-tls` tanpa dependensi OpenSSL sistem).

> Gunakan hanya untuk lab lokal (bWAPP, OWASP Juice Shop), website sendiri, atau program bug bounty yang memang memberi izin.

## Fitur Utama (`v0.8.1`)

- **Automasi Penuh 1 Perintah (`--auto <URL_OR_CONFIG.json>` / Menu `[12]`)**:
  - **Scope Guard:** memastikan seluruh subdomain, path ekstraksi, dan endpoint tetap berada di dalam domain izin (`--scope`).
  - **6 Tahap Otomatis:** Subdomain & Live Host (`--subs`) → Content Discovery → Security Posture Audit (`--audit`) → JS Unminify & Analysis (`--js`) → Stage-2 Discovery & Parameter Discovery (`--params`) → Baseline Diff & Consolidated Report (`report.md` + `report.json` dengan klasifikasi `HIGH`/`MEDIUM`/`LOW`/`INFO` & rekomendasi perbaikan).
- **Mode Interaktif Looping (`ketok` / `ketok -i`)**: menu `[0-12]` berulang yang menyimpan target, auth cookie/header, proxy, rate limit, dan folder output selama sesi.
- **Proxy Integration & Local Traffic Recorder**:
  - `--proxy http://127.0.0.1:8080`: rute request ke Burp Suite / OWASP ZAP / mitmproxy.
  - `--proxy-listen 127.0.0.1:8888 --upstream <URL>`: recorder traffic HTTP lokal.
- **Discovery & Audit Lengkap**:
  - Deteksi wildcard statis & dinamis, auto-calibrate noise, profil wordlist (`default,nextjs,api,php,all`), parameter discovery (`--params` dengan kalibrasi *URL-echo*), JS unminifier (`--js`), subdomain prober (`--subs`), audit header/cookie/CORS/cache/mixed-content/HTTP `OPTIONS`/`TRACE`/directory listing/passive JWT, serta `--diff`.

## Instalasi

### Linux (Ubuntu / Debian / Kali / Arch)
**Opsi 1 — Install langsung lewat Cargo (paling cepat):**
```bash
# Jika Rust belum terpasang:
# curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

cargo install --git https://github.com/dapaaa07/ketok --locked
```

**Opsi 2 — Clone & jalankan `install.sh`:**
```bash
git clone https://github.com/dapaaa07/ketok.git
cd ketok
chmod +x install.sh
./install.sh
```

**Opsi 3 — Download binary siap pakai (Linux static musl):**
Unduh `ketok-linux-x86_64` dari halaman **GitHub Releases**, lalu:
```bash
chmod +x ketok-linux-x86_64
sudo mv ketok-linux-x86_64 /usr/local/bin/ketok
```

### Windows
```powershell
cargo install --git https://github.com/dapaaa07/ketok --locked
```
Atau clone repo lalu jalankan `cargo install --path . --locked`.

## Contoh Pemakaian

```bash
# Mode interaktif (menu 0-12)
ketok

# Automasi penuh ke website sendiri (output rapi di ketok-reports/<host>/report.md)
ketok --auto https://store.dafung.web.id --rate 20

# Automasi dengan file konfigurasi JSON
ketok --auto target.json

# Scan dengan output diarahkan ke Burp Suite
ketok https://store.dafung.web.id -p all -r --rate 20 --proxy http://127.0.0.1:8080 -k -o hasil.json
```
