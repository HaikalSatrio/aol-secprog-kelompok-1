<?php
/**
 * Password policy & hashing (Work Package 1).
 *
 * - Argon2id dipakai bila tersedia pada runtime; jika tidak, bcrypt dengan
 *   cost hasil benchmark.
 * - bcrypt hanya membaca 72 byte pertama. Password baru yang melebihi batas
 *   tersebut DITOLAK (bukan dipotong diam-diam).
 * - Password lama tetap dapat login: kebijakan baru hanya berlaku pada
 *   registrasi, ganti password, dan reset password.
 */

require_once __DIR__ . '/../config/security.php';

const AUTH_PASSWORD_BLOCKLIST_FILE = __DIR__ . '/../data/common-passwords.txt';

/**
 * Algoritma hashing yang benar-benar tersedia di runtime.
 */
function auth_password_algo(): string
{
    static $algo = null;
    if ($algo !== null) {
        return $algo;
    }
    if (defined('PASSWORD_ARGON2ID') && !AUTH_FORCE_BCRYPT) {
        return $algo = PASSWORD_ARGON2ID;
    }
    return $algo = PASSWORD_BCRYPT;
}

/**
 * @return array<string,int>
 */
function auth_password_options(): array
{
    if (auth_password_algo() === PASSWORD_ARGON2ID) {
        return [
            'memory_cost' => AUTH_ARGON2_MEMORY_COST,
            'time_cost'   => AUTH_ARGON2_TIME_COST,
            'threads'     => AUTH_ARGON2_THREADS,
        ];
    }
    return ['cost' => AUTH_BCRYPT_COST];
}

function auth_password_uses_bcrypt(): bool
{
    return auth_password_algo() === PASSWORD_BCRYPT;
}

/**
 * Apakah password melebihi batas representasi bcrypt?
 */
function auth_password_exceeds_hash_limit(string $password): bool
{
    return auth_password_uses_bcrypt() && strlen($password) > AUTH_BCRYPT_MAX_BYTES;
}

/**
 * Hash password baru. Melempar InvalidArgumentException bila tidak dapat
 * direpresentasikan dengan aman oleh algoritma aktif.
 */
function auth_password_hash(string $password): string
{
    if (auth_password_exceeds_hash_limit($password)) {
        throw new InvalidArgumentException('Password exceeds the configured hash input limit.');
    }
    $hash = password_hash($password, auth_password_algo(), auth_password_options());
    if (!is_string($hash) || $hash === '') {
        throw new RuntimeException('Password hashing failed.');
    }
    return $hash;
}

/**
 * Penyetara biaya komputasi (timing equalizer).
 *
 * Dijalankan saat email TIDAK dikenal agar biaya request setara dengan jalur
 * verifikasi password nyata (satu operasi Argon2id/bcrypt). Hasil dibuang —
 * JANGAN memverifikasi password terhadap hasilnya, karena itu akan
 * menggandakan biaya.
 */
function auth_password_timing_equalizer(): void
{
    password_hash(bin2hex(random_bytes(16)), auth_password_algo(), auth_password_options());
}

/**
 * Bolehkah hash lama di-upgrade ke algoritma aktif?
 *
 * Password >72 byte pada hash bcrypt bersifat ambigu (bcrypt memotong input),
 * sehingga TIDAK di-upgrade otomatis. Password tersebut tetap dapat login.
 */
function auth_password_may_upgrade(string $password, string $legacyHash): bool
{
    if (strlen($password) > AUTH_BCRYPT_MAX_BYTES && str_starts_with($legacyHash, '$2')) {
        return false;
    }
    if (auth_password_uses_bcrypt() && strlen($password) > AUTH_BCRYPT_MAX_BYTES) {
        return false;
    }
    return true;
}

function auth_password_needs_rehash(string $hash): bool
{
    if (auth_password_uses_bcrypt()) {
        $info = password_get_info($hash);
        if (in_array($info['algoName'], ['argon2i', 'argon2id'], true)
            || ($info['algoName'] === 'bcrypt' && $info['options']['cost'] >= AUTH_BCRYPT_COST)) {
            return false;
        }
    }
    return password_needs_rehash($hash, auth_password_algo(), auth_password_options());
}

/**
 * Muat blocklist (di-cache per proses). Format: satu password per baris.
 *
 * @return array<string,true>
 */
function auth_password_blocklist(): array
{
    static $set = null;
    if (is_array($set)) {
        return $set;
    }

    $set = [];
    if (!is_readable(AUTH_PASSWORD_BLOCKLIST_FILE)) {
        error_log('[auth] blocklist password tidak dapat dibaca: ' . AUTH_PASSWORD_BLOCKLIST_FILE);
        return $set;
    }

    $handle = fopen(AUTH_PASSWORD_BLOCKLIST_FILE, 'rb');
    if ($handle === false) {
        return $set;
    }
    while (($line = fgets($handle)) !== false) {
        $entry = strtolower(trim($line));
        if ($entry === '' || str_starts_with($entry, '#')) {
            continue;
        }
        $set[$entry] = true;
    }
    fclose($handle);

    return $set;
}

/**
 * Apakah password cocok dengan blocklist?
 *
 * Tiga bentuk pemeriksaan:
 *  1. kecocokan persis (lowercase),
 *  2. kecocokan setelah membuang sufiks angka/simbol umum ("password123!"),
 *  3. kata dasar dari blocklist yang diulang ("passwordpassword").
 *
 * @param array<string,true> $blocklist
 */
function auth_password_is_common(string $lower, array $blocklist): bool
{
    if ($blocklist === []) {
        return false;
    }
    if (isset($blocklist[$lower])) {
        return true;
    }

    $trimmed = preg_replace('/[0-9!@#$%^&*()_+\-=\[\]{};\'",.<>\/?\\\\|`~]+$/', '', $lower);
    if (is_string($trimmed) && $trimmed !== '' && $trimmed !== $lower && isset($blocklist[$trimmed])) {
        return true;
    }

    if (preg_match('/\A(.{4,32}?)\1+\z/', $lower, $match) === 1 && isset($blocklist[$match[1]])) {
        return true;
    }

    return false;
}

/**
 * Validasi kebijakan password.
 *
 * @return string[] daftar pesan error (kosong = lolos)
 */
function auth_password_policy_errors(string $password, ?string $email = null, ?string $name = null): array
{
    $errors = [];
    $length = mb_strlen($password, 'UTF-8');

    if (trim($password) === '') {
        return ['Password tidak boleh kosong.'];
    }
    if ($length < AUTH_PASSWORD_MIN_LENGTH) {
        $errors[] = 'Password minimal ' . AUTH_PASSWORD_MIN_LENGTH . ' karakter.';
    }
    if (strlen($password) > AUTH_PASSWORD_MAX_LENGTH) {
        $errors[] = 'Password terlalu panjang (maksimal ' . AUTH_PASSWORD_MAX_LENGTH . ' byte).';
    }
    if (auth_password_exceeds_hash_limit($password)) {
        $errors[] = 'Password terlalu panjang untuk algoritma hashing yang aktif (maksimal '
            . AUTH_BCRYPT_MAX_BYTES . ' byte).';
    }

    $lower = mb_strtolower($password, 'UTF-8');
    $blocklist = auth_password_blocklist();
    if (auth_password_is_common($lower, $blocklist)) {
        $errors[] = 'Password termasuk daftar password umum yang tidak diizinkan.';
    }
    if (str_contains($lower, 'shopsecure')) {
        $errors[] = 'Password tidak boleh mengandung nama aplikasi.';
    }

    if ($email !== null && $email !== '') {
        $emailLower = mb_strtolower(trim($email), 'UTF-8');
        $localPart = strstr($emailLower, '@', true);
        if (is_string($localPart) && mb_strlen($localPart) >= 4 && str_contains($lower, $localPart)) {
            $errors[] = 'Password tidak boleh mengandung bagian dari alamat email.';
        }
    }

    if ($name !== null && $name !== '') {
        $nameLower = mb_strtolower(trim($name), 'UTF-8');
        if (mb_strlen($nameLower) >= 4 && str_contains($lower, $nameLower)) {
            $errors[] = 'Password tidak boleh mengandung nama pengguna.';
        }
    }

    if (AUTH_PASSWORD_REQUIRE_COMPOSITION) {
        if (!preg_match('/[a-z]/', $password)
            || !preg_match('/[A-Z]/', $password)
            || !preg_match('/[0-9]/', $password)
            || !preg_match('/[^A-Za-z0-9]/', $password)) {
            $errors[] = 'Password harus mengandung huruf besar, huruf kecil, angka, dan simbol.';
        }
    }

    return array_values(array_unique($errors));
}

/**
 * Pesan generik untuk ditampilkan ke pengguna (tanpa detail internal).
 */
function auth_password_policy_message(array $errors): string
{
    if ($errors === []) {
        return '';
    }
    return implode(' ', $errors);
}
