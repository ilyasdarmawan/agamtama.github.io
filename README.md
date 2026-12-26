# Agamtama Engine 3.6+

Runtime dan bahasa skrip web *server-side* berbasis C dengan sintaks berbahasa Indonesia (`.agam`), dilengkapi dukungan **SQLite3** (WAL & *busy timeout*), **MySQL/MariaDB**, **Server-Sent Events (SSE)** (dengan otorisasi channel pada varian `main (1).c`), **Async Task non-blocking** (`agam_async_task.c`), **fixed-point 64-bit** & zona waktu **Asia/Jakarta (WIB)**, **analitik lokal / RAG / Dual-LLM** (`agam_ai_analitik.c`), **retensi file tanggal**, **SMTP email** (`agam_smtp.c`), keamanan sesi & CSRF, serta antarmuka manajemen database mini siap pakai

---

## Arsitektur Modular (Multi-Translation-Unit)

Sumber utama Agamtama terpisah ke beberapa modul C/H dan konfigurasi di dalam direktori kerja:

* Orkestrator & jaringan: `main.c`, `agam_core.c`/`.h`, `agam_http_net.c`/`.h`
* Bahasa & eksekusi: `agam_compiler.c`/`.h`, `agam_vm.c`/`.h`, `agam_async_task.c`/`.h`
* Data, keamanan & integrasi: `agam_db.c`/`.h`, `agam_crypto_sess.c`/`.h`, `agam_smtp.c`/`.h`, `agam_ai_analitik.c`/`.h`
* Konfigurasi & build: `agam.ini`, `Makefile`

---

## Persiapan Database: SQLite vs. MySQL/MariaDB

**Untuk di Windows**
* **SQLite — Tidak Perlu Instalasi Tambahan:** Agamtama menggunakan SQLite secara bawaan (*embedded*). Cukup panggil `db_buka "nama_file.db"` langsung dari skrip `.agam` (otomatis mengaktifkan WAL dan *busy timeout* dari `agam.ini`)
* **MySQL / MariaDB — Wajib Terinstal & Berjalan:** Server database harus aktif di sistem Anda. Untuk pengujian lokal, Anda bisa memakai layanan MySQL/MariaDB dari **XAMPP** sebelum menghubungkannya lewat `mysql_buka(...)` atau `db_buka "mysql://..."

**Untuk di Linux**
Install paket runtime yang dibutuhkan:

```bash
sudo apt install libsqlite3-0 libssl3 libcurl4 libmariadb3


Setelah MariaDB terpasang, verifikasi koneksi/kredensial sesuai konfigurasi Anda (contoh pengujian):

```bash
mariadb -h 127.0.0.1 -u root -pagam123 agamdb -e "SELECT 1"


## Manajemen Database Visual (Mini phpMyAdmin Bawaan)

* **`agam_mysqliteadmin/`** — Antarmuka manajemen visual untuk **SQLite** (jelajah file `.db`, struktur tabel, inline edit, hapus baris, serta export CSV dinamis)
* **`agam_mysqladmin/`** — Antarmuka manajemen visual untuk **MySQL / MariaDB** (kelola database, tabel, data, dan kueri SQL)

---

## Struktur & Mulai Cepat

* `index.agam` — Halaman sambutan dan pintu masuk aplikasi
* `manual_agamtama.html` — Dokumentasi lengkap perintah, fungsi *built-in* (RAG, Dual-LLM, Async Task, `fp_persen`, `tgl_wib`, SMTP), dan konfigurasi `agam.ini`
* `system_prompt_referensi_agamtama.txt` — System prompt referensi sintaks & jebakan runtime untuk asisten AI[cite: 11].
* `agam_mysqliteadmin/` & `agam_mysqladmin/` — Utilitas admin mini

1. Kompilasi *executable* sesuai target (`Makefile` di Linux atau `gcc -O2 -Wall` di Windows dengan `-DAGAM_ENABLE_SSL` / `-DAGAM_ENABLE_MYSQL` dan modul `agam_async_task.c`, `agam_smtp.c`, `agam_ai_analitik.c`)
2. Jalankan *executable* **Agamtama** (port bawaan `8080`; perubahan `agam.ini` di-reload otomatis kecuali `port`, `bind_address`, `max_workers`, dan sertifikat SSL)
3. Jika memakai MySQL/MariaDB lokal via XAMPP, jalankan modul MySQL terlebih dahulu
4. Buka `http://127.0.0.1:8080` untuk mengakses aplikasi maupun panel admin database

---

## Catatan Operasional Terbaru

* **File statis (`kirim_file_statis`):** Pada v3.6.0, header `Content-Disposition: attachment` tidak lagi disisipkan otomatis untuk PDF/ZIP/CSV; atur dari skrip `.agam` (seperti export CSV dinamis) atau reverse proxy bila perlu
* **SSE & shutdown:** Otorisasi channel `/events` (`AGAM_SESSID` & `sse_channels` -> `403` untuk channel selain `global`/`publik-*`) tersedia pada varian `main (1).c`; handler konsol Windows (`SetConsoleCtrlHandler`) sudah aktif di `main.c`

---

## Pengembang

* **Nama:** Ilyas Darmawan
* **Email:** ilyas.darmawan@gmail.com
Youtube : https://www.youtube.com/watch?v=Z-qa_inCDRQ
