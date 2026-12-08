# SIAP Aman — Pemeriksa Keamanan Web (milik sendiri)

SIAP adalah singkatan dari **Sistem Informasi Akbar Platform**, merek untuk semua aplikasi buatan Anugerah Akbar. Logo aplikasi ada di `public/logo.webp` (perisai hijau dengan huruf S dan tanda centang).

Aplikasi web profesional untuk memeriksa keamanan sebuah situs secara pasif (non-intrusif) dan menyusun laporan bug bounty. Aplikasi ini milikmu sepenuhnya: semua berkas ada di folder ini dan bisa dipasang di mana saja di luar Muse.

## Fitur

- Akun pengguna: daftar, masuk, keluar, lupa kata sandi (tautan reset via email, berlaku 1 jam), ganti kata sandi, hapus akun. Kata sandi disimpan teracak (scrypt), sesi memakai token, percobaan masuk dibatasi.
- Pemeriksa dengan radar pelacakan: langkah pemeriksaan tampil satu per satu dengan persentase, bisa dibatalkan kapan saja.
- Hasil lengkap: skor 0–100, nilai huruf, temuan per tingkat risiko, bukti teknis tiap temuan, dampak, dan cara perbaikan.
- Unduh laporan: PDF (lewat cetak browser), Word, TXT, cetak, dan salin laporan.
- Dasbor: tren skor per situs, diagram temuan per tingkat risiko, pemakaian paket.
- Paket Gratis (10 pemeriksaan/bulan) dan Pro (tanpa batas) — batasnya sudah ditegakkan; pembayaran Pro tinggal disambungkan nanti.
- Halaman jualan, paket harga, syarat layanan, kebijakan privasi, kontak.
- Info lomba & program Indonesia diperbarui otomatis harian dari YesWeHack.
- Riwayat tersimpan per akun di `db.json` (struktur siap dipindah ke SQLite/PostgreSQL).

## Pengaturan (variabel lingkungan)

- `PORT` — port server (hosting mengisinya otomatis).
- `APP_URL` — alamat publik aplikasimu, misalnya `https://siap-aman.onrender.com` (dipakai untuk tautan reset).
- `BREVO_API_KEY` — kunci Brevo (paket gratis 300 email/hari, tanpa kartu, tanpa domain: cukup verifikasi satu alamat pengirim) untuk mengirim email konfirmasi, reset, dan pemberitahuan keamanan. Atur `EMAIL_FROM` ke alamat pengirim yang terverifikasi di Brevo.
- `RESEND_API_KEY` — alternatif Resend (paket gratis hanya bisa mengirim ke email pemilik akun sampai domain diverifikasi).
- `TURNSTILE_SITE_KEY` dan `TURNSTILE_SECRET_KEY` — perlindungan anti-bot Cloudflare Turnstile (gratis) di formulir Daftar dan Masuk. Tanpa kunci ini, verifikasi anti-bot dilewati.
- `EMAIL_FROM` — pengirim email reset (opsional).

## Isi folder

- `server.js` — server Node.js (tanpa dependensi tambahan). Melayani halaman aplikasi dan API pemeriksaan.
- `public/index.html` — tampilan aplikasi (HTML, CSS, JavaScript dalam satu berkas).
- `programs.json` — daftar program bug bounty dan lomba Indonesia. Ubah berkas ini untuk memperbarui daftar.
- `db.json` — database aplikasi (pengguna, sesi, token reset, riwayat pemeriksaan), dibuat otomatis. Penyimpanan berkas JSON ini gratis tanpa server database dan strukturnya siap dipindah ke SQLite/PostgreSQL nanti bila data sudah besar.
- `programs-cache.json` — hasil pembaruan otomatis info program (dibuat otomatis).
- `package.json` — keterangan proyek Node.js.
- `README.md` — panduan ini.

## Yang diperiksa

HTTPS, pengalihan HTTP ke HTTPS, sertifikat TLS, header keamanan (HSTS, CSP, anti-clickjacking, X-Content-Type-Options, Referrer-Policy, Permissions-Policy), bendera cookie (Secure/HttpOnly), bocoran versi teknologi, dan berkas security.txt. Hasilnya: skor 0–100 (aman bila 90 ke atas), daftar temuan per tingkat risiko beserta dampak dan cara perbaikannya, dan draf laporan siap salin/unduh.

## Cara menjalankan di komputer sendiri

Syarat: Node.js versi 18 atau lebih baru (unduh di https://nodejs.org).

1. Buka terminal di folder ini.
2. Jalankan: `node server.js`
3. Buka browser ke http://localhost:3000

## Cara memasang di internet (hosting)

Pilih salah satu:

1. **Render / Railway / Fly.io** (paling mudah, ada paket gratis):
   - Buat akun, pilih "New Web Service", unggah folder ini (atau hubungkan repositori Git).
   - Perintah jalan (start command): `node server.js`
   - Aplikasi otomatis memakai port dari hosting.
2. **VPS sendiri** (misalnya VPS murah):
   - Pasang Node.js, salin folder ini ke VPS.
   - Jalankan `node server.js` (atau pakai pm2 agar tetap jalan: `pm2 start server.js`).
   - Arahkan domain dan HTTPS lewat Nginx/Caddy bila perlu.
3. **Hosting statis saja** (Netlify/Vercel/GitHub Pages): hanya `public/index.html` yang bisa dipasang, tetapi pemeriksaan situs lain membutuhkan server, jadi gunakan pilihan 1 atau 2 agar pemeriksaan berfungsi penuh.

## Memperbarui info lomba

Info program diperbarui **otomatis**: setiap server menyala dan setiap 24 jam, server mengambil daftar program bug bounty berbayar aktif dari API publik YesWeHack (perusahaan Indonesia diprioritaskan), menyimpannya ke `programs-cache.json`, dan menampilkannya sebagai kelompok "Memberi uang — diperbarui otomatis dari YesWeHack". Ada juga tombol "Perbarui info sekarang" di halaman aplikasi untuk memperbarui manual kapan pun. Syaratnya hanya satu: server aplikasimu harus menyala dan terhubung ke internet (itulah sebabnya hosting seperti Render/Railway/VPS cocok).

Daftar program pemerintah dan lomba Indonesia (BSSN, Kemdikdasmen, CTF) ada di `programs.json` dan bisa kamu edit sendiri: tambah atau ubah entri program (nama, detail, tautan resmi), lalu jalankan ulang server.

## Batas hukum

Periksa hanya situs milikmu sendiri atau yang masuk ruang lingkup program bug bounty resmi/izin tertulis. Pemeriksaan aplikasi ini pasif (hanya membaca respons publik), tetapi pengujian di luar izin berisiko pidana menurut UU ITE. Untuk situs tanpa program, kirim laporan ke kontak di berkas security.txt situs itu atau ke BSSN di bantuan70@bssn.go.id.

## Fitur profesional (v1.2)
- Analisis TLS mendalam: versi TLS 1.0–1.3, cipher, rantai sertifikat, peringatan kedaluwarsa.
- Pemeriksaan terjadwal (harian/mingguan/bulanan) dengan pemberitahuan email & dasbor bila skor turun.
- Perbandingan perubahan: temuan BARU dan DIPERBAIKI antar pemeriksaan.
- Pemetaan OWASP Top 10 pada setiap temuan dan laporan.
- Masuk dengan Google (atur env GOOGLE_CLIENT_ID dari Google Cloud Console, gratis) dan akun tim berperan.
- Kunci API: POST /api/v1/scan dengan header X-API-Key.
- Bahasa Indonesia & English. Halaman status di #/status. Kesalahan aplikasi tercatat untuk pemilik (env OWNER_EMAIL; bila kosong, pengguna pertama adalah pemilik).


## Penyimpanan data

Database tersimpan di folder `DATA_DIR` (bawaan: folder aplikasi). Di hosting, arahkan `DATA_DIR` ke volume persisten (mis. `/data`) agar data tidak hilang saat aplikasi diperbarui. Berkas `docker-compose.yml` bawaan sudah menyiapkan volume `siap-data` di `/data`.
