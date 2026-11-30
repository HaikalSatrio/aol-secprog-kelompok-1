# Section 3 — Profile & File Upload Security

Dokumen ini menjelaskan **apa yang diubah**, **kenapa**, dan **bagaimana membuktikannya** untuk bagian ke-3 checklist AoL Secure Programming (profil, IDOR, upload foto profil & produk).

Status pengujian terakhir: **38 unit test + 47 HTTP test + 16 assertion database/storage — semuanya lulus**.

---

## 1. Ringkasan perubahan

| Sebelum | Sesudah |
|---|---|
| `profile.php` masih TODO (tanpa data user) | Halaman profil menampilkan data user dari session, form edit, dan form upload |
| `do_update_profile.php` masih TODO | Update profil dengan validasi + CSRF + anti-IDOR + anti mass assignment |
| `do_update_photo.php` masih TODO | Upload avatar: validasi ekstensi/MIME/signature → re-encode → simpan di luar webroot |
| Foto produk belum bisa di-upload | Endpoint `do_upload_product_image.php` + form di halaman edit produk seller |
| File upload disimpan di `public/uploads/avatars/` (bisa dieksekusi) | Disimpan di `storage/avatars/` & `storage/products/` (di luar DocumentRoot), disajikan lewat `public/media.php` |
| Proteksi upload hanya mengandalkan `.htaccess` | Berlapis: di luar webroot + `media.php` whitelist + `.htaccess` deny (defence in depth) |
| Image GD tidak terpasang di Docker | Dockerfile meng-install GD dengan dukungan JPEG/PNG/WebP |

**File baru**

- `app/includes/upload.php` — mesin validasi & penyimpanan gambar
- `app/includes/profile_service.php` — logika baca/update profil (session-scoped)
- `app/includes/flash.php` — pesan flash (PRG), dipisah agar tidak menyentuh `security.php`
- `public/media.php` — satu-satunya pintu akses file gambar
- `public/actions/do_upload_product_image.php` — upload foto produk (seller-only)
- `storage/`, `storage/avatars/`, `storage/products/`, `storage/.htaccess`
- `tests/bootstrap.php`, `tests/test_upload.php`, `tests/test_profile.php`, `tests/run.php`
- `tests/e2e/setup.php`, `tests/e2e/client.mjs`, `tests/e2e/verify.php`, `tests/e2e/run-e2e.ps1`

**File yang diubah**

- `public/profile.php`, `public/actions/do_update_profile.php`, `public/actions/do_update_photo.php`
- `public/views/seller/edit.php` (form + thumbnail foto produk)
- `app/config/database.php` (opsi `DB_DSN` untuk test; Docker/MySQL tidak berubah)
- `.htaccess`, `public/uploads/avatars/.htaccess`, `Dockerfile`, `docker-compose.yml`, `.gitignore`

---

## 2. Checklist → implementasi → bukti

| Item checklist | Implementasi | Bukti pengujian |
|---|---|---|
| Validasi kepemilikan profil | Identitas **selalu** dari `$_SESSION['user']['id']`; tidak ada parameter user di query (`app/includes/profile_service.php`) | Unit: *"another user row is never touched"*; HTTP: *"profile update ignores id/user_id"* |
| Pencegahan IDOR pada profil | `profile.php` tidak membaca `?id=`/`?user_id=` sama sekali; `do_update_profile.php` mengabaikan field `id`, `user_id` | HTTP: `/profile.php?id=2` tetap menampilkan user login, bukan admin |
| Validasi ekstensi, MIME type, file signature | `upload_client_extension()`, `upload_detect_mime()` (finfo), `getimagesize()`, cek ekstensi↔MIME (`.php`, `.phtml`, `.svg`, `.gif`, zip, teks semua ditolak) | 12 unit test + 5 HTTP test |
| Image re-encoding | `imagecreatefromstring()` → `imagescale()` → `imagewebp()`; byte asli tidak pernah disimpan | Polyglot PNG/JPEG (gambar valid + `<?php`): file tersimpan tidak mengandung `<?php` |
| Random filename | `bin2hex(random_bytes(16))` + ekstensi dipilih server | Unit: nama tidak mengandung nama asli; cocok pola `^[a-f0-9]{32}\.(webp|png|jpg)$` |
| Pembatasan ukuran & resolusi | 2 MB, min 16 px, maks 4096 px/sisi, maks 16 MP (cek header **sebelum** decode) | File >2 MB, gambar 5000 px, "bomb" 4050×4050 ditolak |
| Pencegahan file execution | File di luar DocumentRoot (`storage/`), Apache tidak punya akses; `uploads/` lama jadi *deny all*; `media.php` hanya mengirim `image/*` + `nosniff` | HTTP: `/storage/...` & `/uploads/avatars/...` → 404; verifikasi: tidak ada file `.php` di storage |
| Pencegahan path traversal | Nama file dari server, input user tidak pernah jadi path; `upload_stored_path()` = regex + `realpath()` + prefix check | Unit: `../../public/uploads/avatars/evil.png` → tetap tersimpan sebagai nama acak; `upload_delete()` tidak bisa menghapus file luar |
| Pengamanan upload foto profil | `do_update_photo.php` + `upload.php` + tampilan di `profile.php` | HTTP: upload valid, ganti foto, foto lama terhapus |
| Pengamanan upload foto produk | `do_upload_product_image.php` dengan `WHERE id = ? AND seller_id = ?` | HTTP: seller lain & customer ditolak (404/403) |
| Pengujian keamanan file upload | 101 assertion otomatis (`tests/`) | `php tests/run.php` & `tests/e2e/run-e2e.ps1` |

---

## 3. Alur upload (setelah perbaikan)

```
Browser ──POST multipart──▶ public/actions/do_update_photo.php
                                   │
                                   ├─ require_login() + CSRF + status akun aktif
                                   ▼
                          app/includes/upload.php
                                   │
      1. cek $_FILES['error'] & is_uploaded_file()
      2. cek ukuran (≤ 2 MB) & ekstensi allowlist (jpg/jpeg/png/webp)
      3. cek MIME asli via finfo  ──► harus image/jpeg|png|webp
      4. cek ekstensi cocok dengan MIME
      5. getimagesize(): min 16 px, maks 4096 px, maks 16 MP
      6. decode + resize + re-encode ke WebP (byte asli dibuang)
      7. nama = 32 hex acak + .webp
      8. tulis ke storage/avatars/ (di luar DocumentRoot)
                                   │
                                   ▼
                     UPDATE users SET avatar = ? WHERE id = <session id>
                                   │
                                   ▼
              (opsional) hapus file avatar lama, redirect 302 + flash

Browser ──GET /media.php?type=avatars&f=<32hex>.webp──▶ public/media.php
                                   │
                      regex nama + type allowlist + realpath
                                   ▼
              Content-Type: image/webp, nosniff, CSP sandbox, 404 jika aneh
```

---

## 4. Keputusan desain (untuk dijelaskan saat presentasi)

1. **Kenapa file disimpan di luar `public/`?**
   `.htaccess` hanya berlaku di Apache dan bisa lupa terbawa saat deploy (nginx, PHP built-in server). Kalau file ada di luar DocumentRoot, tidak ada konfigurasi web server yang bisa membuatnya dieksekusi. `media.php` menjadi satu-satunya pintu masuk, dan ia hanya mau mengirim `image/*`.

2. **Kenapa harus re-encode?**
   Validasi MIME saja tidak cukup: penyerang bisa membuat PNG valid yang di belakangnya ditempeli kode PHP (polyglot), atau menyisipkan payload di komentar EXIF. Dengan decode → resize → encode ulang, hanya piksel yang tersisa; semua metadata dan byte tambahan hilang. Ini juga menghapus EXIF GPS (privasi).

3. **Kenapa ekstensi ditentukan server, bukan user?**
   Nama file user adalah input yang tidak dipercaya. Nama acak + ekstensi turunan dari hasil encode membuat path traversal, double extension (`.php.jpg`), dan race collision menjadi tidak relevan.

4. **Kenapa batas dimensi dicek dari header dulu?**
   `getimagesize()` hanya membaca header, jadi gambar "bomb" 4050×4050 yang filenya kecil bisa ditolak **sebelum** di-decode menjadi ~65 MB di RAM.

5. **Kenapa tidak ada parameter `user_id` di endpoint profil?**
   IDOR paling sering muncul karena aplikasi menerima ID dari client. Dengan mengambil ID dari session, tidak ada nilai yang bisa dimanipulasi. Field `id`/`user_id`/`role`/`status` yang tetap dikirim penyerang akan diabaikan karena tidak ada di statement `UPDATE`.

---

## 5. Cara menjalankan pengujian

### 5.1 Unit test (tanpa database server)

Butuh PHP 8.2 CLI dengan ekstensi `pdo_sqlite`, `gd`, `fileinfo`, `mbstring`.

```bash
php tests/run.php
# atau simpan artefak untuk diperiksa:
php tests/run.php --keep
```

### 5.2 HTTP test (PHP built-in server + MySQL/MariaDB)

Buat database kosong `aol_secprog_e2e`. Impor `database/schema.sql` dengan nama database diganti ke `aol_secprog_e2e`, lalu impor `database/migrations/001_auth_session.sql`, `database/audit_logs.sql`, dan `database/migrations/002_checkout.sql` ke database itu. Runner mengisi fixture sendiri; jangan impor `seed.sql` ke database tes.

```powershell
$env:PHP_BIN  = "C:\xampp\php\php.exe"
$env:NODE_BIN = "C:\Program Files\nodejs\node.exe"
$env:DB_DSN = "mysql:host=127.0.0.1;port=3307;dbname=aol_secprog_e2e;charset=utf8mb4"
$env:DB_USER = "root"
$env:DB_PASS = Read-Host "Password database tes" -MaskInput
powershell -ExecutionPolicy Bypass -File tests\e2e\run-e2e.ps1
```

Hasil yang diharapkan: `RESULT: 47/47 passed` dan `DB RESULT: 16/16 passed`.

### 5.3 Menguji aplikasi Docker yang sedang berjalan

```bash
docker compose up -d --build          # rebuild wajib: GD baru ditambahkan
node tests/admin_access.mjs http://localhost:8080
```

> Docker mengimpor migrasi saat volume database baru dibuat. Untuk volume lama, impor tiga file migrasi di atas secara manual ke database aplikasi agar data tetap utuh.

---

## 6. Skenario demo untuk penguji (dan hasil yang diharapkan)

| Serangan | Perintah / langkah | Hasil |
|---|---|---|
| IDOR profil | Login customer, buka `/profile.php?id=2` | Tetap profil sendiri |
| Mass assignment | POST `do_update_profile.php` + `role=admin&status=suspended&email=...` | Diabaikan, hanya nama/HP/bio berubah |
| Upload webshell | Upload `shell.php` | Ditolak: "Format file tidak diizinkan" |
| Webshell menyamar | `shell.jpg` berisi `<?php` | Ditolak: "Isi file bukan gambar" |
| Polyglot | PNG valid + `<?php ... ?>` | Diterima sebagai gambar, kode PHP hilang setelah re-encode |
| Double extension | `shell.php.jpg` | Ditolak |
| SVG XSS | `xss.svg` | Ditolak |
| File besar | > 2 MB | Ditolak |
| Decompression bomb | PNG 4050×4050 / 5000 px | Ditolak sebelum decode |
| Path traversal | filename `../../public/uploads/avatars/evil.png` | Tersimpan sebagai nama acak di storage; tidak ada file di `public/` |
| Akses langsung storage | `/storage/avatars/<file>` | 404 |
| Traversal di media | `/media.php?f=../../app/config/database.php` | 404 |
| Eksekusi via media | `/media.php?f=<file>.php` | 404 |
| IDOR foto produk | Seller A upload ke produk seller B | 404 |
| Akses lintas role | Customer memanggil endpoint seller | 403 |
| CSRF | Upload tanpa token | Ditolak (redirect + pesan error), foto tidak berubah |
| Upload tanpa login | POST tanpa session | Redirect ke `/login.php` |

---

## 7. Catatan deployment

- **Docker:** `docker compose up -d --build`. Volume `avatar_storage` dan `product_storage` membuat direktori storage selalu bisa ditulis `www-data`. Jangan hapus volume ini kalau ingin foto lama tetap ada.
- **XAMPP/Laragon:** aktifkan `extension=gd` dan `extension=fileinfo` di `php.ini`, lalu restart Apache. Folder `storage/` harus writable oleh user Apache.
- **Jangan** mengembalikan lokasi upload ke `public/uploads/`; folder itu sekarang sengaja `Require all denied` hanya sebagai jaring pengaman file lama.
- **Backup:** isi `storage/avatars` dan `storage/products` (bukan `public/uploads`).

---

## 8. Di luar cakupan section ini

Sengaja tidak dikerjakan karena menjadi milik section lain, dan sudah disiapkan agar tidak bentrok:

- Rate limiting login/forgot password → section 1 & 2
- Security headers global, CSP halaman, Docker/DB hardening → section 2
- RBAC penuh, audit logging, deny-by-default seluruh endpoint → section 5
- Transaksi/race condition pesanan → section 4
- Antivirus scanning, CDN/image proxy, watermark → tidak diminta checklist

Yang sudah dipakai bersama: CSRF dari `security.php`, role check dari `auth.php`, dan pengecekan `status` akun pada setiap aksi tulis profil/upload.
