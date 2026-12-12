# ketok

Content discovery tool kecil-kecilan, ditulis pakai Rust. Tugasnya satu: ngetok path-path yang mungkin tersembunyi di sebuah website (`/admin`, `/.env`, `/backup`, dan kawan kawan), lalu melaporkan mana yang benar-benar ada.

Dibuat buat belajar bug bounty dan async Rust (tokio). Bukan pengganti gobuster atau ffuf, tapi cukup buat paham cara kerja di baliknya.


## Fitur

- Async penuh pakai tokio, ratusan request bersamaan tanpa thread OS sebanyak itu
- Wordlist bawaan sekitar 200 path umum, ditanam langsung di binary
- Bisa pakai wordlist sendiri, misalnya dari SecLists
- Mode rekursif (`-r`, `--depth`): folder yang ketemu diketok lagi isinya, gaya BFS, dengan batas kedalaman dan batas pengaman 500 folder
- Deteksi wildcard / soft-404 otomatis per folder: path ngasal dites duluan, hasil yang balasannya sama persis disaring
- Filter status code, ekstensi tambahan, timeout, User-Agent custom
- Hasil bersih di stdout, progres di stderr, jadi enak di-pipe ke file atau tool lain

## Build

```bash
cargo build --release
# binary ada di target/release/ketok
```

## Pakai

```bash
# paling simpel, pakai wordlist bawaan
ketok http://localhost:8000

# wordlist sendiri + ekstensi + 100 request bersamaan
ketok http://localhost:8000 -w wordlist.txt -x php,html,bak -t 100

# cuma tampilkan 200 dan 403, simpan hasil ke file
ketok http://localhost:8000 -s 200,403 -o hasil.txt

# target lab dengan sertifikat self-signed
ketok https://localhost:8443 -k

# mode rekursif: folder yang ketemu diketok lagi, maksimal 3 tingkat
ketok http://localhost:8000 -r --depth 3
```

Contoh output:

```
target   : http://localhost:8000
path     : 214 kandidat, 50 bersamaan
status   : 200,204,301,302,307,401,403

[200] /.env (128 bytes)
[301] /admin (0 bytes) -> /admin/
[200] /robots.txt (64 bytes)
selesai: 214 path dites, 3 ketemu, 0 error, 0.31 detik (690 req/detik)
```

## Opsi

| Flag | Arti | Default |
|---|---|---|
| `-w, --wordlist` | File wordlist | bawaan |
| `-t, --threads` | Request bersamaan | 50 |
| `-x, --extensions` | Ekstensi tambahan, pisah koma | tidak ada |
| `-s, --status` | Status code yang ditampilkan | 200,204,301,302,307,401,403 |
| `--timeout` | Timeout per request (ms) | 5000 |
| `-o, --output` | Simpan hasil ke file | tidak ada |
| `--user-agent` | User-Agent custom | ketok/versi |
| `-k, --insecure` | Abaikan error sertifikat TLS | mati |
| `-r, --recursive` | Folder yang ketemu diketok lagi isinya | mati |
| `--depth` | Kedalaman maksimum rekursi (1 = cuma root) | 2 kalau `-r` |

## Ide pengembangan

- Fuzzing parameter dan virtual host, gaya ffuf
- Filter berdasarkan ukuran respons, bukan cuma status
- Header custom, misalnya `Authorization` buat area yang sudah login
- Rate limit per detik, biar sopan ke server target
