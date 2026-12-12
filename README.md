# SIAP Aman — Pemeriksa Keamanan Web

SIAP adalah singkatan dari **Sistem Informasi Akbar Platform**, merek aplikasi
buatan Anugerah Akbar. Logo ada di `public/logo-wordmark.webp` (tema terang),
`public/logo-wordmark-putih.webp` (tema gelap), dan `public/logo-icon.webp`.

SIAP Aman memeriksa keamanan situs web secara **pasif** (non-intrusif):
HTTPS dan pengalihan, sertifikat dan konfigurasi TLS, header keamanan, cookie,
security.txt, paparan berkas sensitif, autentikasi email (SPF/DMARC/DKIM),
daftar hitam malware/phishing, dan puluhan pemeriksaan lapisan standar lain
(total 41). Hasilnya skor 0–100 yang jujur ("Skor Lapisan Standar"), bukti
teknis tiap temuan, pemetaan OWASP Top 10, dan laporan dwibahasa (Indonesia /
English) yang bisa diunduh (PDF lewat cetak, Word, TXT) atau disalin.

Aplikasi ini milik pemiliknya sepenuhnya: semua berkas ada di folder ini dan
bisa dipasang di mana saja di luar Muse. Server Node.js **tanpa dependensi
npm** — hanya modul bawaan.

## Cara menjalankan

Syarat: Node.js 22 atau lebih baru (https://nodejs.org).

```bash
node server.js
# buka http://localhost:3000
```

Dengan Docker:

```bash
docker compose up -d --build
# buka http://localhost:3000
```

Data tersimpan di folder `DATA_DIR` (bawaan: folder aplikasi; di Docker
`/data` pada volume `siap-data`). Arahkan `DATA_DIR` ke volume persisten agar
data tidak hilang saat aplikasi diperbarui.

## Variabel lingkungan

| Variabel | Wajib | Keterangan |
|---|---|---|
| `PORT` | tidak | Port server (hosting mengisinya otomatis, bawaan 3000). |
| `DATA_DIR` | tidak | Folder data persisten (`db.json`, cadangan, cache). |
| `APP_URL` | disarankan | Alamat publik aplikasi, dipakai untuk tautan email dan webhook. |
| `APP_ALLOWED_HOSTS` | tidak | Daftar host tambahan yang boleh menjadi Host aplikasi (pisah koma). |
| `OWNER_EMAIL` | disarankan | Email pemilik platform (otomatis Pro, bisa melihat log error dan unduh cadangan). **Bila kosong, tidak ada pemilik** (gagal-tertutup). |
| `CONTACT_EMAIL` | tidak | Email kontak publik di security.txt dan halaman Kontak. |
| `BREVO_API_KEY` + `EMAIL_FROM` | tidak | Email transaksional via Brevo (gratis 300/hari). `EMAIL_FROM` harus pengirim terverifikasi. |
| `RESEND_API_KEY` | tidak | Alternatif email via Resend. |
| `TURNSTILE_SITE_KEY` + `TURNSTILE_SECRET_KEY` | tidak | Anti-bot Cloudflare Turnstile di Daftar/Masuk/pindai anonim. Tanpa kunci, verifikasi dilewati. |
| `GOOGLE_CLIENT_ID` | tidak | Mengaktifkan masuk dengan Google. |
| `URLHAUS_AUTH_KEY` | tidak | Kunci abuse.ch URLhaus untuk pemeriksaan daftar hitam. |
| `TOTP_ENC_KEY` | tidak | Kunci enkripsi rahasia 2FA (hex 64). Bila kosong dibuat berkas `.totp-key` di `DATA_DIR` — **cadangkan kunci ini terpisah**; tanpa kunci yang sama, 2FA pengguna tidak bisa dipulihkan. |
| `TRUST_PROXY_HOPS` | tidak | Jumlah proxy tepercaya di depan aplikasi untuk membaca IP klien (bawaan 1). |

Tanpa penyedia email, tautan konfirmasi/reset hanya ditulis ke log server
(mode catatan) — jangan pakai mode ini untuk pengguna sungguhan.

## Isi folder

- `server.js` — server Node.js (API + pemeriksaan + email + jadwal).
- `public/index.html` — cangkang halaman dan CSS.
- `public/app.js` — seluruh antarmuka (SPA dwibahasa).
- `public/theme.js` — tema terang/gelap sebelum render (anti-kedip).
- `public/sw.js` — service worker PWA (offline shell, update toast).
- `public/manifest.webmanifest` — manifest PWA.
- `programs.json` — daftar program bug bounty dan lomba Indonesia.
- `tests/regression-tahapA.py` — suite regresi (lihat Pengujian).
- `Dockerfile`, `docker-compose.yml` — pemasangan container.
- `.github/workflows/ci.yml` — CI: sintaks + regresi otomatis.

## API publik (kunci API)

Buat kunci di halaman Akun Saya, lalu:

```bash
curl -X POST https://ALAMAT-APLIKASI/api/v1/scan \
  -H "X-API-Key: siap_live_..." \
  -H "Content-Type: application/json" \
  -d '{"url":"https://example.com"}'
```

Respons JSON berisi skor, nilai, dan temuan. Batas 60 permintaan/jam per
kunci; header `X-RateLimit-Limit` dan `X-RateLimit-Remaining` disertakan.
Kode error: 400 target tidak valid/terblokir SSRF, 401 kunci salah,
429 batas tercapai atau pemeriksaan lain masih berjalan.

## Pengujian

```bash
# terminal 1
PORT=3341 DATA_DIR=/tmp/siap-data node server.js > /tmp/server.log 2>&1
# terminal 2
SIAP_TEST_BASE=http://127.0.0.1:3341 SIAP_TEST_DB=/tmp/siap-data/db.json \
SIAP_TEST_LOG=/tmp/server.log python3 tests/regression-tahapA.py
```

Suite membaca tautan verifikasi dari log server (mode tanpa penyedia email).
CI GitHub Actions menjalankan hal yang sama pada setiap push.

## Cadangan dan pemulihan

- `db.json` ditulis atomik (tmp + fsync + rename), izin berkas 600, salinan
  `.bak` tiap simpan, dan cadangan harian `backups/db-YYYY-MM-DD.json`
  (14 hari terakhir) di `DATA_DIR`.
- Bila `db.json` rusak, server otomatis memulihkan dari `.bak` atau cadangan
  harian terbaru saat menyala.
- Pemilik bisa mengunduh cadangan dari halaman Akun Saya.
- Cadangan harian tidak akan ditimpa oleh database yang lebih kosong.
- **Penting:** salin cadangan keluar volume secara berkala (volume hilang =
  data dan cadangan hilang bersama), dan simpan `TOTP_ENC_KEY`/`.totp-key`
  terpisah dari cadangan database.

## Runbook insiden singkat

| Gejala | Diagnosis | Perbaikan |
|---|---|---|
| Aplikasi tidak terbuka | `curl /health` dan log hosting | Restart layanan; periksa kuota/batas paket hosting. |
| `/health` 503 | `dbSaveOk` gagal: volume penuh/izin salah | Bebaskan ruang volume, periksa izin `DATA_DIR`, restart. |
| Status "terganggu" | `recentErrors` di `/api/status`, log error pemilik | Baca pesan error terakhir; perbaiki penyebabnya. |
| Email tidak terkirim | Status email "mode-catatan" atau kuota Brevo habis | Periksa `BREVO_API_KEY`/`EMAIL_FROM` dan kuota harian. |
| Deploy gagal | Log build hosting | Kembalikan commit terakhir yang baik (revert = rollback), deploy ulang. |
| Data hilang/rusak | Periksa `backups/` di volume | Hentikan server, salin cadangan terbaru menjadi `db.json`, nyalakan lagi, verifikasi login. |
| 2FA pengguna rusak sesudah pindah volume | `.totp-key` tidak ikut pindah | Pasang `TOTP_ENC_KEY` yang sama seperti sebelumnya. |

## Batas hukum

Periksa hanya situs milikmu sendiri atau yang masuk ruang lingkup program bug
bounty resmi/izin tertulis. Pemeriksaan aplikasi ini pasif (hanya membaca
respons publik), tetapi pengujian di luar izin berisiko pidana menurut UU ITE.
Untuk situs tanpa program, kirim laporan ke kontak di berkas security.txt
situs itu atau ke BSSN di bantuan70@bssn.go.id.

## Lisensi

Milik Anugerah Akbar, seluruh hak dilindungi. Lihat berkas `LICENSE`.
