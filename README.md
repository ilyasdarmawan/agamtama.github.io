# Agamtama Engine 3.6

Runtime dan bahasa skrip web *server-side* berbasis C dengan sintaks berbahasa Indonesia (`.agam`), dilengkapi dukungan **SQLite3**, **MySQL/MariaDB**, **Server-Sent Events (SSE)**, keamanan sesi & CSRF, serta antarmuka manajemen database mini siap pakai.

---

## Persiapan Database: SQLite vs. MySQL/MariaDB

**Untuk di windows**
SQLite — Tidak Perlu Instalasi Tambahan: Agamtama menggunakan SQLite secara bawaan (*embedded*). Anda cukup memanggil `db_buka "nama_file.db"` langsung dari skrip `.agam` tanpa perlu menginstal atau menjalankan layanan server database terpisah.
* **MySQL / MariaDB — Wajib Terinstal & Berjalan:** Untuk menggunakan MySQL atau MariaDB, server database harus sudah terinstal dan aktif di sistem Anda. Pada pengujian lokal, Anda bisa memanfaatkan layanan MySQL/MariaDB dari **XAMPP** (milik PHP) sebagai server database lokal sebelum menghubungkannya dari Agamtama.

**Untuk di linux** perlu install paket yang dibutuhkan bahasa pemrograman agamtama seperti ini ;
**sudo apt install libsqlite3-0 libssl3 libcurl4 libmariadb3**

---

## Manajemen Database Visual (Mini phpMyAdmin Bawaan)

Agamtama sudah menyediakan antarmuka web mini bergaya phpMyAdmin untuk mengelola database langsung lewat browser:

* **Folder `agam_mysqliteadmin/`** — Antarmuka manajemen visual untuk database **SQLite** (menjelajahi file database, melihat struktur tabel, melihat isi data, mengedit baris, serta menghapus data).
* **Folder `agam_mysqladmin/`** — Antarmuka manajemen visual untuk database **MySQL / MariaDB** (mengelola database, tabel, data, dan eksekusi kueri SQL).

Untuk di linux setelah terinstall mariadb maka set password db nya di mariadb dengan ini 
mariadb -h 127.0.0.1 -u root -pagam123 agamdb -e "SELECT 1"
---

## Struktur & Mulai Cepat

Pastikan file utama dan folder utilitas berada di direktori kerja yang sama:

* `index.agam` — Halaman sambutan dan pintu masuk aplikasi.
* `manual_agamtama.html` — Dokumentasi lengkap perintah, fungsi *built-in*, dan konfigurasi `agam.ini`.
* `agam_mysqliteadmin/` — Utilitas admin mini untuk SQLite.
* `agam_mysqladmin/` — Utilitas admin mini untuk MySQL/MariaDB.

1. Jalankan *executable* **Agamtama** (port bawaan `8080`, konfigurasi otomatis dibuat di `agam.ini`).
2. Jika memakai MySQL/MariaDB lokal via XAMPP, pastikan modul MySQL pada XAMPP sudah dijalankan (*Start*).
3. Buka browser dan akses `http://127.0.0.1:8080` untuk mulai menggunakan aplikasi maupun panel admin database.

---

## Pengembang

* **Nama:** Ilyas Darmawan
* **Email:** ilyas.darmawan@gmail.com
