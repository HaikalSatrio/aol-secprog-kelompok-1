# WP1 — Authentication & Session Security

Dokumen kontrak teknis untuk Work Package 1 (Autentikasi & Keamanan Sesi).
Ditujukan untuk PIC WP2–WP5 dan reviewer keamanan.

## 1. Ruang lingkup

- Registrasi, login, logout, ganti password.
- Bootstrap session terpusat (cookie, timeout, strict mode).
- Kebijakan password + hashing (Argon2id, fallback bcrypt).
- Rate limiting login (per akun & per IP, throttle sementara, tanpa lockout permanen).
- Pencabutan sesi berbasis `users.session_version`.
- Event audit autentikasi (delegasi + fallback `error_log`).

Di luar WP1: reset password (WP2), hardening infrastruktur (WP2), profil & upload (WP3),
CSP/inline handler (WP4), admin & otorisasi (WP5).

## 2. Berkas

Dibuat:

| Berkas | Isi |
|---|---|
| `app/config/security.php` | Konfigurasi (threshold, timeout, parameter hash) — dapat dioverride via env |
| `app/includes/session.php` | `session_bootstrap()`, `auth_destroy_session()`, `auth_request_is_https()` |
| `app/includes/db.php` | `app_db()`: koneksi PDO bersama |
| `app/includes/password.php` | Kebijakan password, hashing, rehash, timing equalizer |
| `app/includes/rate_limit.php` | Counter window per (scope, identifier) |
| `app/includes/audit.php` | `auth_audit()` — delegasi/fallback, redaksi |
| `public/change-password.php` | Halaman ganti password |
| `public/actions/do_change_password.php` | Handler ganti password |
| `app/data/common-passwords.txt` | Blocklist (10.000 entri SecLists + augmentasi) |
| `database/migrations/001_auth_session.sql` | Migrasi additive & idempotent |
| `tests/unit_auth.php`, `tests/integration_wp1.php`, `tests/bcrypt_compat_wp1.php`, `tests/migration_wp1.sh` | Pengujian |

Diubah: `app/includes/auth.php`, `app/includes/security.php`,
`public/actions/do_login.php`, `public/actions/do_register.php`,
`public/actions/do_logout.php`, `public/login.php`, `public/register.php`.

Tidak diubah (milik WP lain): `Dockerfile`, `docker-compose.yml`, `database/schema.sql`,
`database/seed.sql`, `public/views/admin/*`, `public/profile.php`, `public/views/customer/*`,
`public/actions/do_forgot_password.php`, `public/actions/do_update_*`, `public/views/seller/*`,
handler produk.

## 3. Migrasi database

File: `database/migrations/001_auth_session.sql`. Additive, idempotent, tidak mengubah
`schema.sql`/`seed.sql`. Menambahkan:

- `users.session_version` INT UNSIGNED NOT NULL DEFAULT 0 — counter pencabutan sesi.
- `users.password_changed_at` DATETIME NULL — waktu perubahan password terakhir.
- `users.last_login_at` DATETIME NULL — waktu login terakhir.
- Tabel `login_attempts` — bucket rate limiting; identifier disimpan sebagai
  HMAC-SHA256 (bukan email/IP mentah); unique key `(scope, identifier_hash)`;
  index `updated_at` untuk purge.

Prosedur:

```bash
# instalasi baru: schema.sql + seed.sql dahulu, lalu migrasi
mysql -u <user> -p aol_secprog < database/schema.sql
mysql -u <user> -p aol_secprog < database/seed.sql
mysql -u <user> -p aol_secprog < database/migrations/001_auth_session.sql
```

- File migrasi **tidak** memuat pernyataan `USE`, sehingga nama database diambil dari argumen CLI.
- Aman dijalankan berulang (kolom dicek lewat `information_schema`; tabel memakai `IF NOT EXISTS`).
- Data lama dipertahankan; `session_version` terisi otomatis lewat `DEFAULT 0`.
- Verifikasi pasca-migrasi tersedia sebagai komentar di akhir file migrasi.

Login tanpa migrasi menolak autentikasi dengan respons 503 generik. Halaman
terproteksi tetap menolak sesi yang gagal divalidasi. Jika koneksi gagal sebelum
PDO tersedia, konfigurasi DB bersama masih bisa mengakhiri request sendiri.

Reservasi rate limit memakai satu UPSERT bersyarat. Hasil affected rows
menentukan keputusan request tersebut. Pertahankan `PDO::MYSQL_ATTR_FOUND_ROWS`
nonaktif agar bucket penuh menghasilkan nol perubahan. Login memeriksa bucket
IP sebelum bucket akun. Setiap reservasi yang diterima memakai satu slot hingga
window habis, termasuk login berhasil. Pada NAT bersama, sesuaikan ambang IP
dengan jumlah peserta yang diizinkan.

## 4. Kontrak helper bersama

Kontrak lama yang dipertahankan (tidak berubah bentuk):

| Fungsi | Catatan |
|---|---|
| `is_logged_in(): bool` | Kini divalidasi ulang ke DB pada setiap request |
| `require_login(): void` | Redirect ke `/login.php`; menyimpan `intended_url` (hanya GET, path lokal valid) |
| `require_role(string ...$roles): void` | Signature variadic dipertahankan; 403 + audit `authz.denied` |
| `csrf_token(): string` / `verify_csrf_token(): bool` | Nama field tetap `csrf_token` |
| `e(?string $str): string` | `htmlspecialchars` ENT_QUOTES/UTF-8 |
| `$_SESSION['user']` | Tetap berisi `id,name,email,role,avatar` (snapshot tampilan; DB sumber kebenaran) |

Kontrak baru (dipakai lintas WP):

| Fungsi | Kontrak |
|---|---|
| `current_user(): ?array` | User tervalidasi DB atau `null`; cache per request |
| `require_guest(): void` | Redirect `/index.php` bila sudah login |
| `auth_login_user(array $row): void` | Membangun sesi terautentikasi; **wajib** `session_version` dari DB; regenerasi ID + rotasi CSRF |
| `auth_logout_current(): void` | Logout aman (destroy + hapus cookie) |
| `auth_revoke_sessions(int $userId): void` | Naikkan `session_version` — **kontrak pencabutan untuk WP2 (reset password) dan WP5 (suspend/ubah role)** |
| `auth_update_password(int $userId, string $newPassword): void` | Reset WP2. Satu UPDATE atomik untuk hash, tanggal perubahan dan versi. Mengikuti transaksi pemanggil bila ada. |
| `auth_touch_last_login(int $userId): void` | Non-fatal |
| `auth_find_user_by_email(string $email): ?array` | Termasuk kolom `password`, `status`, `session_version` |
| `auth_unavailable(string $reason): never` | Fail closed 503 + audit |
| `auth_password_policy_errors(string $pw, ?string $email, ?string $name): array` | `[]` = lolos |
| `auth_password_hash(string $pw): string` | Argon2id/bcrypt; lempar `InvalidArgumentException` bila melebihi batas |
| `auth_password_timing_equalizer(): void` | Penyetara biaya hashing; hasil dibuang |
| `auth_audit(string $action, string $status, array $ctx): void` | `$status` ∈ success/failed/denied/blocked |
| `csrf_rotate(): void` | Wajib dipanggil setelah login/logout/ganti password |
| `require_method(string ...$methods): void` | 405 bila metode tak sesuai |
| `auth_require_csrf(string $msg): void` | 403 generik bila CSRF gagal |
| `client_ip(): string` | Alamat peer atau satu alamat yang dipasok proxy terdaftar |
| `auth_safe_local_path(?string $path): ?string` | Validasi redirect lokal (anti open redirect) |
| `session_bootstrap(): void` | Satu-satunya jalur `session_start()` |

Aturan pencabutan sesi (disetujui owner):

1. Ganti password → bump `session_version` (atomik dengan update hash) → **semua** sesi
   berakhir, termasuk sesi yang memicu perubahan; pengguna diarahkan ke `/login.php`.
2. Reset password (WP2) → `auth_update_password($userId, $newPassword)` memperbarui hash dan versi sesi secara atomik.
3. Suspensi/perubahan role (WP5) → ubah `users.status`/`users.role` lalu panggil
   `auth_revoke_sessions($userId)`. Suspensi juga berlaku tanpa bump: `current_user()`
   menolak sesi bila `status !== 'active'` dan role selalu dibaca ulang dari DB.

## 5. Konfigurasi (env, semua opsional)

| Variabel | Default | Keterangan |
|---|---|---|
| `AUTH_SESSION_IDLE_TIMEOUT` | 1800 | Idle timeout (detik) |
| `AUTH_SESSION_ABSOLUTE_TIMEOUT` | 28800 | Absolute timeout (detik) |
| `AUTH_PASSWORD_MIN_LENGTH` | 15 | Panjang minimum |
| `AUTH_PASSWORD_MAX_LENGTH` | 1024 | Batas atas anti-DoS |
| `AUTH_PASSWORD_REQUIRE_COMPOSITION` | 0 | Komposisi karakter (flag rubrik) |
| `AUTH_BCRYPT_COST` | 12 | Hasil benchmark |
| `AUTH_ARGON2_MEMORY_COST / _TIME_COST / _THREADS` | 65536 / 5 / 2 | Hasil benchmark |
| `AUTH_FORCE_BCRYPT` | 0 | Uji jalur bcrypt |
| `AUTH_RATE_LIMIT_ACCOUNT_MAX` | 10 | Percobaan login per akun dan percobaan ganti password per ID |
| `AUTH_RATE_LIMIT_IP_MAX` | 20 | Percobaan login per IP per window |
| `AUTH_RATE_LIMIT_WINDOW` | 900 | Window dalam detik, maksimum 86.400 |
| `AUTH_RATE_LIMIT_IP_ENABLED` | 1 | Bisa dimatikan pada NAT kampus yang agresif |
| `AUTH_RATE_LIMIT_ENABLED` | 1 | Master switch |
| `AUTH_RATE_LIMIT_REGISTER_ENABLED / _MAX` | 1 / 50 | Pembatas percobaan registrasi per IP |
| `AUTH_TRUST_PROXY` | 0 | Aktifkan pembacaan header pada proxy terdaftar |
| `AUTH_TRUSTED_PROXY_IPS` | kosong | IP peer proxy dipisah koma. Ingress harus menimpa XFF dan XFP. |
| `AUTH_HASH_KEY` | nilai dev | Kunci HMAC identifier rate limit — **ganti di produksi** |

## 6. Integrasi untuk WP2–WP5

- **WP2 (reset password):** gunakan `auth_password_policy_errors()` dan
  `auth_update_password()` (sudah menghitung hash dan menaikkan versi sesi).
  Jika memakai satu transaksi dengan konsumsi token reset, gunakan `app_db()`
  untuk keduanya dan tangani rollback di pemanggil.
- **WP5 (admin/suspend):** setelah mengubah `status`/`role`, panggil
  `auth_revoke_sessions($userId)`. Implementasi `audit_event(...)` dapat mendelegasikan
  event WP1 otomatis — signature 3 argumen `(action, status, context)` didukung.
  `app/includes/admin_security.php` masih hilang (blocker pre-existing WP5).
- **WP3 (profil):** tautkan `/change-password.php` dari profil; jangan duplikasi handler.
- **WP4 (CSP):** jangan aktifkan CSP ketat sebelum inline handler dieksternalisasi;
  cookie/`Set-Cookie` sesi sepenuhnya diatur oleh `session.php` (bukan di `.htaccess`).
- Semua entry point baru **wajib** me-`require_once` `app/includes/auth.php`
  (bukan `session_start()` sendiri).

## 7. Batas & risiko tersisa

- Enumerasi email pada registrasi tetap eksplisit (keputusan owner; email verification ditunda).
- `display_errors=On` dan `X-Powered-By` sudah ditutup oleh Section 2
  (`app/includes/errors.php`, `app/includes/http_security.php`, PHP ini Docker).
- Layanan DB wajib tersedia. Detail status HTTP dapat berbeda pada kegagalan
  koneksi dan kegagalan validasi sesi.
- Bucket lama dibersihkan probabilistik dalam batch 500. Banyak sumber IP
  tetap dapat menghasilkan banyak bucket dan memerlukan pemantauan kapasitas.
- Kunci HMAC rate limit memakai nilai default dev; ganti via `AUTH_HASH_KEY` di produksi.
