# Section 2 — Account Recovery & Infrastructure Security

PIC: **____** (isi nama PIC)

Dokumen ini menjelaskan **apa yang diubah**, **kenapa**, dan **bagaimana membuktikannya** untuk bagian ke-2 checklist AoL Secure Programming: reset password yang aman, rate limiting, pencegahan account takeover, HTTP security headers/CSP, pengamanan credentials, Docker/database hardening, pencegahan sensitive file exposure, dan pengamanan error/debug.

Status pengujian terakhir (lokal, PHP 8.2 + Node 24):

- **54/54 unit & file-level test** lulus (`php -d extension=gd tests/run.php`)
- **56/56 HTTP black-box test** lulus (`tests/e2e/run-recovery.ps1`)
- **14/14 assertion database** lulus (`tests/e2e/verify-recovery.php`)
- **Stack Docker + MySQL** diuji: image berhasil dibuild, `schema.sql` + `001` + `002` + grant init berjalan, app user ditolak saat `CREATE TABLE`, dan request reset ke-6 dari IP yang sama berhasil dithrottle.

> Catatan: 23 test Section 3 membutuhkan ekstensi GD. Di XAMPP jalankan dengan
> `php -d extension=gd tests/run.php` atau aktifkan `extension=gd` di `php.ini`.

---

## 1. Ringkasan perubahan

| Sebelum | Sesudah |
|---|---|
| `forgot-password.php` dan `do_forgot_password.php` masih TODO | Alur reset password lengkap: request → email/log → form reset → password baru |
| Token reset belum ada | Token 256-bit acak; database hanya menyimpan HMAC-SHA256 |
| Belum ada expiry/single-use | Token kedaluwarsa 60 menit (maks. 24 jam) dan hanya bisa dipakai sekali |
| Belum ada rate limit forgot password | Batas per IP, per akun, per submit, dan per token (reuse `login_attempts`) |
| Risiko account takeover | Respons generik, token terikat `session_version`, semua sesi dicabut setelah reset |
| Belum ada security headers global | CSP dengan nonce, HSTS (HTTPS), nosniff, frame-ancestors, Referrer-Policy, Permissions-Policy, COOP/CORP/COEP |
| Credentials DB hardcoded di `docker-compose.yml` | Semua kredensial lewat `.env`; `.env` di-ignore git dan tidak pernah di public/ |
| Container DB terbuka ke host dan memakai user ALL privileges | Port DB tidak diekspos; app user hanya SELECT/INSERT/UPDATE/DELETE; root dibatasi localhost |
| Error PHP bisa tampil ke client | `display_errors=Off`, error handler generik, detail hanya di log; `APP_DEBUG` dipaksa off di production |
| File sensitif bisa diakses lewat DocumentRoot root | `.htaccess` deny `.env`, `.git`, `app/`, `database/`, `storage/`, `tests/`, `docs/`, backup, SQL, log |
| `X-Powered-By` dan versi Apache terekspos | `expose_php=Off`, `ServerTokens Prod`, `ServerSignature Off`, `TraceEnable Off` |

**File baru**

- `app/config/env.php` — loader `.env` tanpa Composer
- `app/config/app.php` — `APP_ENV`, `APP_DEBUG`, `APP_URL`, timezone, bootstrap error
- `app/includes/errors.php` — error/exception handler generik + log privat
- `app/includes/http_security.php` — security headers + CSP nonce
- `app/includes/password_reset.php` — issue/validate/consume/purge token + delivery
- `public/reset-password.php` — form reset password
- `public/actions/do_reset_password.php` — handler reset password
- `database/migrations/002_account_recovery.sql` — migrasi additive & idempotent
- `database/init/06_app_grants.sh` — least-privilege DB grant untuk Docker
- `docker/apache-security.conf` — hardening Apache
- `public/.htaccess`, `public/uploads/.htaccess` — deny file sensitif & legacy upload
- `.env.example`, `.dockerignore`
- `tests/test_recovery.php`
- `tests/e2e/recovery-setup.php`, `recovery-client.mjs`, `verify-recovery.php`, `run-recovery.ps1`
- `SECURITY-SECTION-2.md`

**File yang diubah**

- `app/config/security.php` — konfigurasi TTL/rate limit reset + warning `AUTH_HASH_KEY`
- `app/config/database.php` — `.env`, PDO hardening, error 503 generik
- `app/includes/auth.php` — security headers global + `FOR UPDATE` portabel untuk SQLite test
- `app/includes/admin_security.php` — memakai header/nonce terpusat
- `public/forgot-password.php`, `public/actions/do_forgot_password.php`
- `public/actions/do_change_password.php` — hapus token reset setelah ganti password
- `public/views/seller/index.php` — hapus inline `onsubmit` (CSP)
- `public/views/customer/index.php` — require login + headers
- `public/media.php` — Referrer-Policy + X-Permitted-Cross-Domain-Policies
- `database/schema.sql` — definisi `password_resets` baru untuk instalasi fresh
- `Dockerfile`, `docker-compose.yml`, `.htaccess`, `.gitignore`, `tests/run.php`

---

## 2. Checklist → implementasi → bukti

| Item checklist | Implementasi | Bukti pengujian |
|---|---|---|
| Secure password reset token | `random_bytes(32)` → 64 hex; DB menyimpan `hash_hmac('sha256', token, AUTH_HASH_KEY)`; token dikirim lewat email/log di luar webroot | Unit: *“only an HMAC of the token is stored”*; E2E: token 64 hex dari mail log, bukan dari respons HTTP |
| Token expiration & single-use | `expires_at` 60 menit; `used_at`; konsumsi di dalam transaksi + row lock; token terikat `users.session_version` | Unit: expired ditolak, replay ditolak, password berubah + `session_version` naik; E2E: token bekas tidak merender form |
| Rate limiting forgot password | Bucket `pwreset-ip`, `pwreset-acct`, `pwreset-subip`, `pwreset-tok` di `login_attempts`; identifier di-HMAC | Unit: identifier pseudonim; integrasi MySQL: bucket UPSERT dari WP1 dipakai ulang; E2E: request tanpa CSRF/GET ditolak |
| Pencegahan account takeover | Respons generik untuk email tidak ada/suspended/ada; token hanya untuk user aktif; semua sesi dicabut; token lama dihapus saat request baru; link memakai `APP_URL`/allowlist (anti Host header injection) | E2E: unknown & suspended menghasilkan pesan sama, tidak ada email terkirim; sesi lama invalid setelah reset; password lama gagal |
| HTTP security headers & CSP | `http_security_headers()`: CSP nonce, `default-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`, `form-action 'self'`, nosniff, XFO, Referrer-Policy no-referrer, Permissions-Policy, COOP/CORP/COEP; HSTS hanya HTTPS non-localhost | E2E: 12 assertion header, termasuk tidak ada `X-Powered-By` |
| Pengamanan credentials & environment variables | `.env` loader; `.env.example`; `.gitignore`; `docker-compose` memakai `${VAR:?...}`; `AUTH_HASH_KEY` wajib di production; tidak ada password di source | Unit: `docker-compose.yml` tidak memuat `secprog_pass123`/`root_password_123`; `.htaccess` menolak `.env` |
| Docker & database hardening | MySQL tanpa port host, network `backend` internal, root hanya localhost, `local-infile=0`, `skip-symbolic-links`, strict SQL mode, app user hanya DML, healthcheck, `no-new-privileges`, log rotation | `database/init/06_app_grants.sh`; review `docker-compose.yml`; `docker compose config` (lihat §6) |
| Pencegahan sensitive file exposure | Docker DocumentRoot hanya `public/`; `.htaccess` root & public menolak `.env`, `.git`, `app/`, `database/`, `storage/`, `tests/`, `docs/`, `Dockerfile`, `docker-compose.yml`, `*.sql`, `*.log`, `*.md`, backup; `storage/` sudah di luar webroot | E2E: 10 path sensitif tidak membocorkan konten |
| Pengamanan error message & debug mode | `display_errors=Off`; exception/fatal handler generik; log JSON privat tanpa stack args; `APP_DEBUG` default false & dipaksa off di production; DB error → 503 generik | Unit/file test; cek header/body E2E; `database.php` tidak lagi `die()` dengan detail |

---

## 3. Alur reset password (setelah perbaikan)

```
Browser ──POST email + CSRF──▶ public/actions/do_forgot_password.php
                                      │
                                      ├─ rate limit per IP
                                      ├─ rate limit per akun (valid email)
                                      ├─ cari user aktif (email)
                                      │
                                      ├─ ADA & AKTIF:
                                      │    token = random_bytes(32)
                                      │    hash  = HMAC-SHA256(token)
                                      │    DELETE token lama user
                                      │    INSERT (user_id, hash, session_version, expires_at)
                                      │    kirim link via mail/log di luar public/
                                      │
                                      └─ TIDAK ADA / SUSPENDED:
                                           dummy hash + delay
                                      │
                                      ▼
                         respons GENERIK (selalu sama)

Browser ──GET /reset-password.php?token=...──▶ validasi format + DB (belum consume)
                                      │
                                      ├─ valid  → form password baru + CSRF
                                      └─ invalid/expired/used → halaman generik

Browser ──POST password + CSRF──▶ public/actions/do_reset_password.php
                                      │
                                      ├─ rate limit per IP + per token
                                      ├─ cek konfirmasi + password policy
                                      ├─ pre-check token (hindari KDF untuk token acak)
                                      ├─ hitung hash password baru (di luar lock)
                                      │
                                      ├─ TRANSAKSI:
                                      │    SELECT token ... FOR UPDATE (used_at IS NULL, expires_at > now)
                                      │    SELECT user ... FOR UPDATE (aktif, session_version cocok)
                                      │    UPDATE users SET password, password_changed_at,
                                      │           session_version = session_version + 1
                                      │    UPDATE password_resets SET used_at = now
                                      │    DELETE token lain milik user
                                      │    COMMIT
                                      │
                                      ▼
                         semua sesi lama invalid → redirect /login.php
```

---

## 4. Keputusan desain (untuk presentasi)

1. **Kenapa token disimpan sebagai HMAC, bukan plaintext?**
   Kalau database bocor, penyerang tidak langsung mendapat token yang bisa dipakai. Token asli 256-bit tetap hanya diketahui pemilik email. HMAC juga mengikat token ke `AUTH_HASH_KEY`, sehingga hash tidak bisa diverifikasi tanpa secret aplikasi.

2. **Kenapa token terikat `session_version`?**
   Reset password dan ganti password menaikkan `users.session_version`. Token yang diterbitkan sebelum perubahan otomatis tidak valid. Ini menutup celah “token lama masih bisa dipakai setelah korban mengganti password”.

3. **Kenapa single-use harus di dalam transaksi?**
   Dua request paralel dengan token yang sama bisa lolos pengecekan `used_at` jika tidak dikunci. `SELECT ... FOR UPDATE` + `UPDATE ... WHERE used_at IS NULL` + pengecekan `rowCount()` memastikan hanya satu request yang berhasil.

4. **Kenapa respons selalu generik?**
   Pesan “email tidak terdaftar” membantu penyerang memetakan akun. Semua jalur (tidak ada, suspended, ada) memberi pesan yang sama. Rate limit akun tetap dihitung untuk email yang tidak ada, jadi status HTTP tidak membocorkan keberadaan akun.

5. **Kenapa link reset memakai `APP_URL`?**
   Jika link dibentuk dari `HTTP_HOST`, penyerang bisa mengirim request dengan `Host: evil.example` dan membuat korban menerima link reset ke domain penyerang (account takeover). `APP_URL` wajib di production; `HTTP_HOST` hanya dipakai jika ada di `APP_ALLOWED_HOSTS`.

6. **Kenapa CSP memakai nonce?**
   Nonce unik per request membuat script inline yang sah tetap berjalan tanpa mengizinkan semua inline script. Inline event handler (`onsubmit`) di halaman seller dihapus dan diganti listener dengan nonce. `style-src` masih `'unsafe-inline'` karena banyak view lama memakai atribut `style=""`; script tetap ketat.

7. **Kenapa error tidak ditampilkan?**
   Stack trace/path/detail query bisa membantu penyerang. Semua detail masuk log server; client hanya melihat pesan generik. `APP_DEBUG` hanya boleh aktif di lokal dan otomatis dimatikan jika `APP_ENV=production`.

8. **Kenapa database tidak diekspos ke host?**
   Database tidak perlu diakses dari luar Docker network. `phpmyadmin` hanya bind ke `127.0.0.1` dan app user hanya DML, sehingga kebocoran kredensial web tidak otomatis memberi akses DDL/root.

---

## 5. Cara menjalankan pengujian

### 5.1 Unit + file-level (tanpa MySQL)

Butuh PHP 8.2 CLI dengan `pdo_sqlite`, `gd`, `fileinfo`, `mbstring`.

```powershell
# XAMPP: GD belum tentu aktif di CLI
& C:\xampp\php\php.exe -d extension=gd tests\run.php
```

Hasil yang diharapkan: `RESULT: 54/54 passed - all green`.

### 5.2 HTTP black-box (PHP built-in server + SQLite)

```powershell
$env:PHP_BIN  = "C:\xampp\php\php.exe"
$env:NODE_BIN = "C:\Program Files\nodejs\node.exe"
powershell -ExecutionPolicy Bypass -File tests\e2e\run-recovery.ps1
```

Hasil yang diharapkan:

```
RESULT: 56/56 passed - all green
DB RESULT: 14/14 passed - all green
```

Test ini memakai `AUTH_RATE_LIMIT_ENABLED=0` karena `login_attempts` memakai
UPSERT MySQL. Rate limit diuji pada stack MySQL/Docker (lihat §5.3).

### 5.3 Docker + MySQL

```bash
# 1. Siapkan environment
cp .env.example .env
# ganti DB_PASS, MYSQL_ROOT_PASSWORD, AUTH_HASH_KEY
php -r "echo bin2hex(random_bytes(32)), PHP_EOL;"   # contoh AUTH_HASH_KEY

# 2. Build & jalankan (volume DB harus fresh agar init + grants berjalan)
docker compose down -v
docker compose up -d --build
docker compose config        # memastikan tidak ada secret hardcoded/error interpolasi

# 3. Cek aplikasi
#    http://localhost:8080/login.php
#    http://localhost:8080/forgot-password.php
```

Untuk demo reset password tanpa SMTP, tambahkan ke `.env`:

```env
PASSWORD_RESET_TRANSPORT=log
PASSWORD_RESET_MAIL_LOG=/tmp/shopsecure-reset-mail.log
```

Lalu lihat link reset (hanya di container, tidak lewat web):

```bash
docker compose exec web cat /tmp/shopsecure-reset-mail.log
```

Untuk produksi, gunakan `PASSWORD_RESET_TRANSPORT=mail` dan konfigurasi MTA/SMTP relay.

---

## 6. Konfigurasi environment

| Variabel | Default | Keterangan |
|---|---|---|
| `APP_ENV` | `production` | `production`, `staging`, `local`, `development`, `test` |
| `APP_DEBUG` | `0` | Detail error hanya untuk lokal; dipaksa `0` di production |
| `APP_URL` | kosong | Base URL absolut untuk link reset. **Wajib di production** |
| `APP_ALLOWED_HOSTS` | kosong | Allowlist Host header saat `APP_URL` kosong (lokal) |
| `APP_TIMEZONE` | `UTC` | Timezone PHP |
| `DB_USER` / `DB_PASS` | — | Kredensial app (wajib di Docker) |
| `MYSQL_ROOT_PASSWORD` | — | Root MySQL (wajib di Docker, tidak dipakai app) |
| `AUTH_HASH_KEY` | nilai dev | Kunci HMAC rate limit + token reset. **Wajib diganti** |
| `PASSWORD_RESET_TRANSPORT` | `mail` (production) / `log` (non-production) | `mail`, `log`, `none` |
| `PASSWORD_RESET_MAIL_LOG` | kosong | Path log pengembangan; **ditolak jika di dalam `public/`** |
| `MAIL_FROM` | kosong | Alamat From untuk `mail()` |
| `AUTH_PASSWORD_RESET_TTL` | `3600` | Umur token (detik), maksimum 86400 |
| `AUTH_PASSWORD_RESET_REQUEST_IP_MAX` | `5` | Request reset per IP per window |
| `AUTH_PASSWORD_RESET_REQUEST_ACCOUNT_MAX` | `3` | Request reset per akun per window |
| `AUTH_PASSWORD_RESET_SUBMIT_IP_MAX` | `10` | Submit reset per IP per window |
| `AUTH_PASSWORD_RESET_SUBMIT_TOKEN_MAX` | `5` | Submit reset per token per window |
| `AUTH_PASSWORD_RESET_RATE_WINDOW` | `3600` | Window rate limit reset (detik) |
| `AUTH_PASSWORD_RESET_IP_ENABLED` | `1` | Bisa dimatikan pada NAT kampus yang agresif |
| `AUTH_TRUST_PROXY` / `AUTH_TRUSTED_PROXY_IPS` | `0` / kosong | Hanya aktifkan di belakang reverse proxy yang dikendalikan |

**Jangan commit `.env`.** `.env.example` hanya template. File `.env` sudah di-ignore dan ditolak oleh `.htaccess`.

---

## 7. Migrasi database

```bash
# Untuk database yang sudah ada (setelah 001_auth_session.sql)
mysql -u <admin> -p <database> < database/migrations/002_account_recovery.sql
```

Migrasi bersifat additive & idempotent:

- Menambah `user_id`, `session_version`, `used_at`, `requested_ip_hash`.
- Menghapus token lama yang tidak punya `user_id` (token lama tidak aman dan tidak boleh dipakai).
- Menambah unique index `token_hash`, index `user_id`/`expires_at`, dan FK ke `users` dengan `ON DELETE CASCADE`.
- Untuk instalasi fresh, `database/schema.sql` sudah memuat definisi baru.

Di Docker, file migrasi dimount ke `/docker-entrypoint-initdb.d/` sehingga
dijalankan otomatis pada volume database baru. Jika volume `db_data` sudah ada,
init tidak dijalankan ulang; jalankan migrasi manual atau `docker compose down -v`.

---

## 8. Skenario demo untuk penguji

| Serangan / skenario | Langkah | Hasil yang diharapkan |
|---|---|---|
| Enumerasi email | Request reset untuk email tidak ada, suspended, dan ada | Pesan & redirect sama; tidak ada token di respons |
| Replay token | Pakai link reset dua kali | Percobaan kedua: “Tautan reset tidak valid…” |
| Token kedaluwarsa | Set `expires_at` ke masa lalu / tunggu TTL | Form tidak muncul |
| Token diubah | Ubah satu karakter token | Form tidak muncul |
| Reset akun lain | Token milik user A + submit | Hanya user A yang berubah |
| Sesi lama | Login di browser lain, lalu reset password | Sesi lama langsung invalid |
| Password lama | Login dengan password lama setelah reset | Gagal |
| Rate limit | Kirim >5 request reset dari IP yang sama | Pesan “Terlalu banyak permintaan…” |
| CSRF | POST forgot/reset tanpa `csrf_token` | 403 |
| Method | GET ke endpoint forgot/reset | 405 |
| Host header injection | Kirim `Host: evil.example` saat `APP_URL` kosong | Link tetap memakai localhost/allowlist, bukan Host penyerang |
| Token di URL | Lihat respons POST forgot | Tidak ada token/link reset di body/header |
| Sensitive file | `GET /.env`, `/.git/config`, `/database/schema.sql`, `/app/config/database.php`, `/tests/...`, `/storage/...` | 403/404 atau tidak ada konten sensitif |
| Header | `curl -I http://localhost:8080/login.php` | CSP nonce, nosniff, XFO DENY, Referrer-Policy, Permissions-Policy, tanpa `X-Powered-By` |
| Debug | Set `APP_ENV=production` + `APP_DEBUG=1` lalu picu error | Tetap pesan generik; detail hanya di log |
| Docker DB | `docker compose port db 3306` | Tidak ada port host untuk DB |
| Least privilege | `docker compose exec db mysql -u shopsecure_app -p` lalu `CREATE TABLE ...` | Ditolak (hanya DML) |
| phpMyAdmin | Buka dari host non-loopback | Tidak bisa (bind `127.0.0.1`) |

---

## 9. Batas & risiko tersisa

- **Email timing**: pengiriman email nyata bisa membuat waktu respons sedikit berbeda antara akun ada dan tidak ada. Respons publik sudah generik dan rate limit membatasi enumerasi, tetapi solusi produksi yang lebih kuat adalah queue/worker asynchronous.
- **SMTP**: `mail()` bergantung pada konfigurasi MTA host/container. Untuk produksi gunakan SMTP relay atau library mailer.
- **CSP style**: `style-src 'unsafe-inline'` masih diperlukan karena view lama memakai atribut `style=""`. Script sudah nonce-based; migrasi style ke file eksternal bisa dilakukan di section lain.
- **Rate limit**: tabel `login_attempts` memakai UPSERT MySQL. Test HTTP SQLite menonaktifkan rate limit; pengujian rate limit penuh dilakukan pada stack MySQL/Docker.
- **Seed passwords**: akun demo di `seed.sql` memakai password yang terdokumentasi. Ganti sebelum produksi atau gunakan alur reset password.
- **Backup**: `storage/avatars`, `storage/products`, dan `db_data` tetap perlu backup; jangan backup `.env` ke tempat publik.

---

## 10. Rollback

Karena perubahan Section 2 berada di branch terpisah:

```bash
git checkout main
git branch -D security/section-2
git push origin --delete security/section-2   # hanya jika sudah terlanjur di-push
```

Migrasi database dapat dibalik manual dengan komentar rollback di akhir
`database/migrations/002_account_recovery.sql` (hapus FK/index/kolom baru).
Jangan drop tabel `password_resets` jika masih ada token aktif yang dibutuhkan.

---

## 11. Di luar cakupan section ini

- Login/registrasi/session timeout → WP1 (sudah ada, dipakai ulang).
- Profil, IDOR, upload gambar → Section 3 (sudah ada).
- RBAC admin penuh & audit log UI → WP5.
- Transaksi/race condition pesanan → Section 4.
- Email verification, MFA/WebAuthn, password history → tidak diminta checklist.
- Antivirus scanning, WAF, CDN, image proxy → tidak diminta checklist.
