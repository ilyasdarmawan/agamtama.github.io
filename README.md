# Agamtama Engine 3.6+

Runtime dan bahasa skrip web *server-side* berbasis C dengan sintaks berbahasa Indonesia (`.agam`).

## Fitur

* **Database:** SQLite3 (WAL dan *busy timeout*), MySQL/MariaDB
* **Web:** sesi, CSRF, HTTPS, Server-Sent Events (SSE) dengan otorisasi channel, WebSocket
* **Bahasa:** pemeriksaan sintaks otomatis, fungsi lintas file `sisipkan`, pembersihan memori di dalam loop, Async Task
* **Operasional:** backup otomatis SQLite, sinkronisasi cabang dan pusat, cache RAM atau Redis, cron harian
* **Lainnya:** fixed-point 64-bit, waktu WIB, analitik lokal / RAG / Dual-LLM, retensi file, email SMTP, transpiler IoT

## Arsitektur Modular

* Orkestrator dan jaringan: `main.c`, `agam_core.c`, `agam_http_net.c`, `agam_ws.c`
* Bahasa dan eksekusi: `agam_compiler.c`, `agam_vm.c`, `agam_async_task.c`, `agam_exec.c`, `agam_iot_transpile.c`
* Data, keamanan, dan integrasi: `agam_db.c`, `agam_crypto_sess.c`, `agam_smtp.c`, `agam_ai_analitik.c`, `agam_mcp.c`
* Konfigurasi dan build: `agam.ini`, `Makefile`, `Makefile_Windows.bat`
* Pendukung: `tests/` (tes otomatis), `contoh_sync/` (skrip sisi pusat), `deploy/` (contoh systemd dan nginx)

## Instalasi dan Build

### Linux

```bash
sudo apt install build-essential libsqlite3-dev libssl-dev libcurl4-openssl-dev libmariadb-dev zlib1g-dev
make          # build lengkap
make lite     # build ringan (tetap butuh SQLite, OpenSSL, libcurl, zlib)
make test     # tes otomatis
```

### Windows

Gunakan `Makefile_Windows.bat` (TDM-GCC). Sesuaikan dulu path compiler di dalamnya. Script ini juga membutuhkan `sqlite3.o`, `libz.a`, dan `zlib.h` di folder proyek (atau sesuaikan path-nya).

> Perubahan terbaru sudah diuji di Linux, **belum diuji di Windows**.

### Database

* **SQLite:** sudah terhubung ke engine. Cukup `db_buka "nama_file.db"`.
* **MySQL/MariaDB:** server database harus terpasang dan berjalan (di Windows bisa memakai XAMPP). Hubungkan lewat `mysql_buka(...)` atau `db_buka "mysql://..."`. Gunakan user dengan hak terbatas, bukan `root`.

## Mulai Cepat

1. Build, lalu jalankan `./agamtama` (port bawaan `8080`, alamat bawaan `127.0.0.1`).
2. Buka `http://127.0.0.1:8080`.
3. Agar diakses dari komputer lain tanpa reverse proxy, set `bind_address = 0.0.0.0`.

Sebagian besar perubahan `agam.ini` dimuat ulang otomatis, kecuali `port`, `bind_address`, `max_workers`, dan sertifikat SSL.

### Perintah CLI

| Perintah | Fungsi |
|---|---|
| `agamtama run file.agam` | Menjalankan skrip |
| `agamtama run file.agam --json` | Keluaran mentah tanpa server |
| `agamtama --check file.agam` | Memeriksa tanpa menjalankan |
| `agamtama backup` | Backup sekarang |
| `agamtama sync` | Sinkronisasi sekarang |

## Konfigurasi Penting (`agam.ini`)

| Pengaturan | Produksi | Keterangan |
|---|---|---|
| `sintaks_ketat` | `1` | `0` longgar, `1` sintaks, `2` sintaks dan variabel (untuk lokal) |
| `debug_error` | `0` | `1` menampilkan detail error |
| `exec_aktif`, `exec_web` | `0` | Menjalankan program luar |
| `trust_proxy` | `1` jika di belakang nginx/Caddy | IP klien dari `X-Forwarded-For` |
| `url_allow_private` | `0` | Akses ke IP internal |
| `ws_aktif` | `0` jika tidak dipakai | WebSocket `/ws` |
| `ws_wajib_login` | `1` | Skrip login: `session_set "ws_ok" "1"` |

## Backup Otomatis (SQLite)

```ini
backup_aktif = 1
backup_db = data.db,absen.db
backup_dir = backups
backup_jam = 1
backup_simpan_hari = 7
```

Backup yang gagal diulang tiap 10 menit selama server hidup. Salin juga hasilnya ke mesin lain. MySQL/MariaDB memakai `mysqldump`.

## Sinkronisasi Cabang dan Pusat

Transaksi naik dari cabang ke pusat. Data master hanya diubah di pusat lalu turun ke cabang.

```ini
sync_aktif = 1
sync_db = cabang.db
sync_token = token-rahasia-yang-panjang
sync_menit = 5
sync_url = https://server-anda/terima_sync.agam
sync_tabel = penjualan,penjualan_detail
master_url = https://server-anda/kirim_master.agam
master_tabel = users,role,item,vendor,customer
```

* Database cabang harus SQLite. Tabel transaksi wajib punya `id` unik dan `terkirim INTEGER DEFAULT 0`.
* Hanya baris baru yang dikirim; perubahan dan penghapusan transaksi tidak disinkronkan.
* Sesuaikan nama tabel dan kolom di skrip `contoh_sync/` sebelum dipakai di pusat.

## Cache dan Redis

```
var data = cache_ambil("rekap")
if data == null then
  db_buka "data.db"
  data = db_semua_json("SELECT status, COUNT(*) AS jml FROM absen GROUP BY status")
  cache_simpan("rekap", data, 300)
end
respon raw data
```

Bawaan: cache di RAM (maks. 512 kunci, 1 MB per nilai, 64 MB total). Isi `redis_host`, `redis_port`, dan `redis_password` untuk memakai Redis (tanpa TLS).

## File Statis dan Upload

* Hanya isi folder `public/` yang bisa diakses sebagai file statis: `public/gambar/a.png` dibuka lewat `/gambar/a.png`.
* Bawaan `upload_dir = uploads` tidak bisa diakses lewat URL. Pakai `public/uploads` hanya untuk file yang boleh dilihat siapa saja.
* Header `Content-Disposition: attachment` tidak disisipkan otomatis; atur dari skrip atau reverse proxy bila perlu.

## Kompresi Gzip

`kompresi = 0` mati, `1` untuk HTML/CSS/JS di `public/`, `2` (bawaan) juga halaman `.agam`. Hanya teks minimal 1 KB, bila browser mendukung.

## Manajemen Database Visual

* `agam_mysqliteadmin/`: antarmuka SQLite (jelajah file `.db`, struktur tabel, edit, hapus, export CSV)
* `agam_mysqladmin/`: antarmuka MySQL/MariaDB (kelola database, tabel, data, dan kueri SQL)

> **Peringatan:** panel admin memberi akses langsung ke database. Jangan di-deploy ke server publik tanpa login yang kuat dan pembatasan akses.

## Keamanan Sebelum Produksi

* Pakai HTTPS dan jalankan sebagai user biasa (lihat `deploy/`).
* Tutup port database dan Redis dari internet.
* Jangan deploy panel admin yang tidak dipakai, dan jangan simpan dokumen pribadi di `public/`.
* Uji di staging dan lakukan uji keamanan independen untuk aplikasi publik.

## Dokumentasi

* `manual_agamtama.html`: perintah, fungsi bawaan, dan konfigurasi
* `system_prompt_referensi_agamtama.md`: referensi sintaks untuk asisten AI

## Pengembang

* **Nama:** Ilyas Darmawan
* **Email:** ilyas.darmawan@gmail.com
* **YouTube:** https://www.youtube.com/@ilyasdarmawan
