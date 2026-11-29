# Cara Memasang Section 3 ke Repo GitHub

Panduan ini untuk memasukkan hasil hardening **Section 3 (profil, IDOR, upload foto profil & produk)** ke repo kelompok, lalu push ke GitHub.

Ada dua cara: **pakai script** (disarankan, 1 perintah) atau **copy manual** (kalau mau lihat satu per satu).

---

## 0. Clone repo & siapkan

Repo kelompok: **https://github.com/darflashxd/aol-secprog-kelompok-1** (branch `main`).

Kalau repo belum ada di komputer:

```powershell
cd C:\Users\MARINNN\Documents
git clone https://github.com/darflashxd/aol-secprog-kelompok-1.git
cd aol-secprog-kelompok-1
git status
```

`git status` harus menampilkan `On branch main` dan `nothing to commit, working tree clean`.

Yang perlu disiapkan:

- Folder repo lokal yang sudah ter-`git init` dan terhubung ke GitHub (`git remote -v` menampilkan origin).
- PHP 8.2 + ekstensi `gd`, `fileinfo`, `pdo_sqlite` (untuk menjalankan test; XAMPP/Laragon biasanya sudah, tinggal aktifkan `extension=gd`).
- Git dan, kalau memakai container, Docker Desktop.

Ekstrak `aol-secprog-kelompok-1-secure.zip`. Semua perintah di bawah dijalankan **dari dalam folder hasil ekstrak** (folder yang berisi `app/`, `public/`, `tests/`, `apply-section3.ps1`).

---

## 1. Cara cepat (script)

```powershell
# 1. Lihat dulu apa yang akan berubah (tidak menulis apa pun)
.\apply-section3.ps1 -Repo "C:\path\ke\repo-kalian" -DryRun

# 2. Terapkan + otomatis commit ke branch baru
.\apply-section3.ps1 -Repo "C:\path\ke\repo-kalian" -Commit

# 3. Push branch tersebut ke GitHub
.\apply-section3.ps1 -Repo "C:\path\ke\repo-kalian" -Commit -Push
```

Script akan:

1. menyalin **hanya file Section 3** (daftar di bagian 2), sehingga file anggota lain tidak tersentuh;
2. menampilkan status `[BARU]` / `[TIMPA]` untuk setiap file;
3. kalau `-Commit`: membuat branch `security/section-3`, `git add` file yang disalin, lalu commit;
4. kalau `-Push`: `git push -u origin security/section-3`.

Kalau teman satu kelompok sudah mengubah file infrastruktur (`Dockerfile`, `docker-compose.yml`, `app/config/database.php`, `.htaccess`, `.gitignore`), jalankan dengan `-SkipInfra` agar file-file itu tidak ditimpa — lalu merge manual sesuai bagian 4.

```powershell
.\apply-section3.ps1 -Repo "C:\path\ke\repo-kalian" -SkipInfra -Commit
```

Kalau hanya `database.php` yang perlu dilewati: tambahkan `-SkipDatabase`.

---

## 2. Daftar file: di mana harus dimasukkan

Semua path relatif terhadap **root repo** (sejajar dengan `public/`, `app/`, `docker-compose.yml`).

### 2.1 File BARU (tidak ada di repo — buat folder bila perlu)

| Path | Isi |
|---|---|
| `app/includes/upload.php` | Validasi ekstensi/MIME/signature, re-encode, resize, nama acak, path traversal |
| `app/includes/profile_service.php` | Baca/update profil berbasis session (anti-IDOR, anti mass assignment) |
| `app/includes/flash.php` | Pesan flash PRG (dipisah agar `security.php` tidak diubah) |
| `public/media.php` | Satu-satunya pintu akses gambar dari `storage/` |
| `public/actions/do_upload_product_image.php` | Upload foto produk (seller-only, owner-checked) |
| `storage/.htaccess` | Deny akses langsung (defence in depth untuk XAMPP) |
| `storage/avatars/.gitkeep` | Menjaga folder ada di git |
| `storage/products/.gitkeep` | Menjaga folder ada di git |
| `SECURITY-SECTION-3.md` | Dokumentasi checklist → kode → bukti test |
| `CARA-PASANG.md` | Dokumen ini |
| `tests/bootstrap.php` | Harness test + SQLite |
| `tests/run.php` | Runner unit test (38 test) |
| `tests/test_upload.php` | Test upload & serangan file |
| `tests/test_profile.php` | Test IDOR & mass assignment |
| `tests/e2e/setup.php` | Menyiapkan DB + fixture untuk test HTTP |
| `tests/e2e/client.mjs` | Klien penyerang (HTTP black box) |
| `tests/e2e/verify.php` | Verifikasi DB & storage setelah serangan |
| `tests/e2e/run-e2e.ps1` | Orkestrator test HTTP (Windows) |

### 2.2 File yang DITIMPA (sudah ada di repo)

| Path | Yang berubah |
|---|---|
| `public/profile.php` | Halaman profil dari TODO → tampil data session + form edit + form upload |
| `public/actions/do_update_profile.php` | TODO → validasi, CSRF, update hanya kolom name/phone/bio |
| `public/actions/do_update_photo.php` | TODO → pipeline upload avatar yang aman |
| `public/views/seller/edit.php` | Tambah form + thumbnail foto produk |
| `app/config/database.php` | Tambah override `DB_DSN` (untuk test; Docker/MySQL tetap normal) |
| `public/uploads/avatars/.htaccess` | Jadi `Require all denied` (folder lama dinonaktifkan) |
| `.htaccess` | Deny `storage/` dan `tests/` |
| `.gitignore` | Abaikan isi `storage/*` dan `tests/tmp/` |
| `Dockerfile` | Install GD (JPEG/PNG/WebP) + buat folder `storage/` milik `www-data` |
| `docker-compose.yml` | Named volume `avatar_storage` & `product_storage` |

---

## 3. Cara manual (tanpa script)

Kalau lebih nyaman pakai Explorer/FileZilla, cukup copy folder/file berikut dari hasil ekstrak ke root repo, **ganti** yang sudah ada:

```
app/includes/upload.php
app/includes/profile_service.php
app/includes/flash.php
app/config/database.php
public/media.php
public/profile.php
public/actions/do_update_profile.php
public/actions/do_update_photo.php
public/actions/do_upload_product_image.php
public/uploads/avatars/.htaccess
public/views/seller/edit.php
storage/  (seluruh folder)
tests/    (seluruh folder)
Dockerfile
docker-compose.yml
.htaccess
.gitignore
SECURITY-SECTION-3.md
CARA-PASANG.md
```

Lalu:

```bash
git checkout -b security/section-3
git add app public storage tests Dockerfile docker-compose.yml .htaccess .gitignore SECURITY-SECTION-3.md CARA-PASANG.md
git commit -m "feat(security): harden profile & file upload (section 3)"
git push -u origin security/section-3
```

---

## 4. Kalau file infrastruktur sudah diubah teman (merge manual)

Bagian ini hanya perlu kalau kalian memakai `-SkipInfra` / `-SkipDatabase`.

### 4.1 `app/config/database.php`

Tambahkan blok berikut **setelah** baris `$dsn = "mysql:host=...";`:

```php
// Optional full DSN override (e.g. sqlite::memory: in the automated tests).
// Docker/MySQL deployments never set DB_DSN, so behaviour there is unchanged.
$dsnOverride = getenv('DB_DSN');
if (is_string($dsnOverride) && $dsnOverride !== '') {
    $dsn    = $dsnOverride;
    $dbUser = getenv('DB_USER');
    $dbPass = getenv('DB_PASS');
    $dbUser = $dbUser === false ? null : $dbUser;
    $dbPass = $dbPass === false ? null : $dbPass;
}
```

Tanpa blok ini aplikasi tetap jalan; hanya test HTTP (`tests/e2e`) yang tidak bisa memakai SQLite.

### 4.2 `Dockerfile`

Ganti baris `RUN docker-php-ext-install pdo pdo_mysql && a2enmod rewrite` dengan:

```dockerfile
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libfreetype6-dev libjpeg62-turbo-dev libpng-dev libwebp-dev \
    && docker-php-ext-configure gd --with-freetype --with-jpeg --with-webp \
    && docker-php-ext-install -j"$(nproc)" gd pdo pdo_mysql \
    && a2enmod rewrite headers \
    && rm -rf /var/lib/apt/lists/*
```

Dan tambahkan setelah `WORKDIR /var/www/html`:

```dockerfile
RUN mkdir -p /var/www/html/storage/avatars /var/www/html/storage/products \
    && chown -R www-data:www-data /var/www/html/storage \
    && chmod 0750 /var/www/html/storage /var/www/html/storage/avatars /var/www/html/storage/products
```

### 4.3 `docker-compose.yml`

Pada service `web`:

```yaml
    volumes:
      - .:/var/www/html
      - avatar_storage:/var/www/html/storage/avatars
      - product_storage:/var/www/html/storage/products
```

Dan di bagian paling bawah:

```yaml
volumes:
  db_data:
  avatar_storage:
  product_storage:
```

### 4.4 `.htaccess` root

Baris deny menjadi:

```apache
RewriteRule ^(?:app|database|storage|tests)(?:/|$) - [F,L,NC]
```

### 4.5 `.gitignore`

Tambahkan:

```
/storage/avatars/*
!/storage/avatars/.gitkeep
/storage/products/*
!/storage/products/.gitkeep
/tests/tmp/
```

---

## 5. Setelah push: verifikasi

```bash
# 1. Rebuild image (WAJIB: GD baru ditambahkan)
docker compose up -d --build

# 2. Cek aplikasi
#    - login customer@shopsecure.com / Customer123!@#
#    - buka /profile.php, edit profil, upload foto JPG
#    - login seller@shopsecure.com / Seller123!@#, edit produk, upload foto

# 3. Unit test (di host, butuh PHP CLI)
php tests/run.php

# 4. Test HTTP black box (Windows)
powershell -ExecutionPolicy Bypass -File tests\e2e\run-e2e.ps1
```

Hasil yang diharapkan:

```
RESULT: 38/38 passed - all green      (unit)
RESULT: 47/47 passed - all green      (HTTP)
DB RESULT: 16/16 passed - all green   (database & storage)
```

---

## 6. Troubleshooting

| Gejala | Penyebab & solusi |
|---|---|
| Upload error "Pemrosesan gambar tidak tersedia di server" | GD belum terpasang. Rebuild Docker (`--build`), atau aktifkan `extension=gd` di XAMPP. |
| Upload error "Penyimpanan foto sedang tidak tersedia" | Folder `storage/avatars` tidak writable oleh user Apache. Di Docker pastikan volume `avatar_storage` dipakai; di XAMPP beri permission tulis. |
| `/media.php?...` → 404 padahal foto ada | Cek nama file harus 32 hex + `.webp`; cek `storage/` benar-benar berisi file (bukan folder kosong karena volume lain). |
| Foto lama hilang setelah rebuild | Named volume terhapus (`docker compose down -v`). Backup isi `storage/`. |
| Test HTTP gagal "DB_DSN" | Blok override `DB_DSN` belum ada di `app/config/database.php` (lihat 4.1). |

---

## 7. Rollback

Karena semua perubahan ada di satu branch:

```bash
git checkout main
git branch -D security/section-3        # lokal
git push origin --delete security/section-3
```

Atau kalau sudah ter-merge:

```bash
git revert <commit-hash>
```

---

## 8. Saran alur GitHub

1. `apply-section3.ps1 -Commit` membuat branch `security/section-3` (tidak langsung ke `main`).
2. Push branch, buka Pull Request ke `main`.
3. Minta 1 anggota lain review — terutama bagian `app/includes/upload.php` dan `public/media.php`.
4. Setelah review, merge. Ini juga bukti pembagian kerja yang rapi untuk penilaian.
