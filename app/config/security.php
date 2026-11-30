<?php
/**
 * Authentication & Session Security Configuration (Work Package 1)
 *
 * Nilai dapat dioverride melalui environment variable agar threshold dapat
 * disesuaikan (mis. lingkungan kampus dengan NAT bersama) tanpa mengubah kode.
 *
 * Catatan: seluruh konstanta di bawah ini BUKAN secret. Tidak ada kredensial
 * atau kunci rahasia yang disimpan di file ini.
 */

require_once __DIR__ . '/app.php';

if (!defined('AUTH_CONFIG_LOADED')) {
    define('AUTH_CONFIG_LOADED', true);

    function auth_config_bool(string $name, bool $default): bool
    {
        $value = getenv($name);
        if ($value === false) {
            return $default;
        }
        $parsed = filter_var($value, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
        if ($parsed === null || trim($value) === '') {
            error_log('[auth] Invalid boolean configuration: ' . $name);
            return $default;
        }
        return $parsed;
    }

    function auth_config_rate_int(string $name, int $default, int $max): int
    {
        $value = getenv($name);
        if ($value === false) {
            return $default;
        }
        $parsed = filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => $max]]);
        if ($parsed === false) {
            error_log('[auth] Invalid rate limit configuration: ' . $name);
            return $default;
        }
        return $parsed;
    }

    // ---------------------------------------------------------------- session
    define('AUTH_SESSION_NAME', 'SHOPSESSID');
    // Timeout dapat dioverride untuk pengujian otomatis (default sesuai keputusan owner).
    define('AUTH_SESSION_IDLE_TIMEOUT', (int) (getenv('AUTH_SESSION_IDLE_TIMEOUT') ?: 1800));      // 30 menit
    define('AUTH_SESSION_ABSOLUTE_TIMEOUT', (int) (getenv('AUTH_SESSION_ABSOLUTE_TIMEOUT') ?: 28800)); // 8 jam

    // Percayai X-Forwarded-Proto hanya jika di belakang reverse proxy terpercaya.
    define('AUTH_TRUST_PROXY', auth_config_bool('AUTH_TRUST_PROXY', false));
    define('AUTH_TRUSTED_PROXY_IPS', array_map('trim', explode(',', getenv('AUTH_TRUSTED_PROXY_IPS') ?: '')));

    // --------------------------------------------------------------- password
    define('AUTH_PASSWORD_MIN_LENGTH', 15);
    define('AUTH_PASSWORD_MAX_LENGTH', 1024);       // batas atas (byte) anti-DoS

    // Komposisi karakter: OFF secara default (sesuai keputusan owner).
    // Flag dipertahankan untuk kompatibilitas rubrik tugas bila diwajibkan.
    define('AUTH_PASSWORD_REQUIRE_COMPOSITION', filter_var(getenv('AUTH_PASSWORD_REQUIRE_COMPOSITION') ?: '0', FILTER_VALIDATE_BOOLEAN));

    // bcrypt hanya membaca 72 byte pertama; nilainya tidak dapat diubah.
    define('AUTH_BCRYPT_MAX_BYTES', 72);

    // Paksa bcrypt walau Argon2id tersedia. Dipakai untuk menguji guard 72 byte
    // pada runtime yang mendukung Argon2id. Default: nonaktif.
    define('AUTH_FORCE_BCRYPT', filter_var(getenv('AUTH_FORCE_BCRYPT') ?: '0', FILTER_VALIDATE_BOOLEAN));

    // Cost bcrypt hasil benchmark lokal (PHP 8.2/8.3): cost 12 ~ 240 ms.
    // Naikkan/turunkan setelah benchmark ulang pada hardware target.
    define('AUTH_BCRYPT_COST', (int) (getenv('AUTH_BCRYPT_COST') ?: 12));

    // Parameter Argon2id hasil benchmark: ~100 ms, 64 MiB per hash.
    define('AUTH_ARGON2_MEMORY_COST', (int) (getenv('AUTH_ARGON2_MEMORY_COST') ?: 65536));
    define('AUTH_ARGON2_TIME_COST', (int) (getenv('AUTH_ARGON2_TIME_COST') ?: 5));
    define('AUTH_ARGON2_THREADS', (int) (getenv('AUTH_ARGON2_THREADS') ?: 2));

    // ----------------------------------------------------------- rate limiting
    define('AUTH_RATE_LIMIT_ENABLED', auth_config_bool('AUTH_RATE_LIMIT_ENABLED', true));
    define('AUTH_RATE_LIMIT_ACCOUNT_MAX', auth_config_rate_int('AUTH_RATE_LIMIT_ACCOUNT_MAX', 10, 2147483647));
    define('AUTH_RATE_LIMIT_IP_MAX', auth_config_rate_int('AUTH_RATE_LIMIT_IP_MAX', 20, 2147483647));
    define('AUTH_RATE_LIMIT_RETENTION', 86400); // purge bucket > 24 jam
    define('AUTH_RATE_LIMIT_WINDOW', auth_config_rate_int('AUTH_RATE_LIMIT_WINDOW', 900, AUTH_RATE_LIMIT_RETENTION));
    // Per-IP throttle dapat dimatikan pada lingkungan NAT bersama yang agresif.
    define('AUTH_RATE_LIMIT_IP_ENABLED', auth_config_bool('AUTH_RATE_LIMIT_IP_ENABLED', true));

    // Pembatasan pendaftaran akun baru per IP (anti mass-registration).
    // Nilai sengaja besar agar demo/kelas dari satu NAT tidak terganggu;
    // dimatikan dengan AUTH_RATE_LIMIT_REGISTER_ENABLED=0.
    define('AUTH_RATE_LIMIT_REGISTER_ENABLED', auth_config_bool('AUTH_RATE_LIMIT_REGISTER_ENABLED', true));
    define('AUTH_RATE_LIMIT_REGISTER_MAX', auth_config_rate_int('AUTH_RATE_LIMIT_REGISTER_MAX', 50, 2147483647));

    // ------------------------------------------------- password reset (WP2)
    // Token reset berlaku singkat dan hanya sekali pakai. Nilai TTL dibatasi
    // maksimum 24 jam agar salah konfigurasi tidak membuat token abadi.
    define('AUTH_PASSWORD_RESET_TTL', auth_config_rate_int('AUTH_PASSWORD_RESET_TTL', 3600, 86400));
    define('AUTH_PASSWORD_RESET_RATE_WINDOW', auth_config_rate_int(
        'AUTH_PASSWORD_RESET_RATE_WINDOW',
        3600,
        AUTH_RATE_LIMIT_RETENTION
    ));
    define('AUTH_PASSWORD_RESET_IP_ENABLED', auth_config_bool('AUTH_PASSWORD_RESET_IP_ENABLED', true));
    define('AUTH_PASSWORD_RESET_REQUEST_IP_MAX', auth_config_rate_int('AUTH_PASSWORD_RESET_REQUEST_IP_MAX', 5, 1000));
    define('AUTH_PASSWORD_RESET_REQUEST_ACCOUNT_MAX', auth_config_rate_int('AUTH_PASSWORD_RESET_REQUEST_ACCOUNT_MAX', 3, 1000));
    define('AUTH_PASSWORD_RESET_SUBMIT_IP_MAX', auth_config_rate_int('AUTH_PASSWORD_RESET_SUBMIT_IP_MAX', 10, 1000));
    define('AUTH_PASSWORD_RESET_SUBMIT_TOKEN_MAX', auth_config_rate_int('AUTH_PASSWORD_RESET_SUBMIT_TOKEN_MAX', 5, 1000));
    define('AUTH_PASSWORD_RESET_CLEANUP_RETENTION', 86400);

    // ---------------------------------------------------------------- helpers
    // Kunci untuk pseudonimisasi identifier pada tabel login_attempts dan HMAC
    // token reset password. Wajib diganti di produksi melalui AUTH_HASH_KEY.
    define('AUTH_HASH_KEY', getenv('AUTH_HASH_KEY') ?: 'shopsecure-auth-rate-limit');

    if (PHP_SAPI !== 'cli' && APP_ENV === 'production' && getenv('AUTH_HASH_KEY') === false) {
        error_log('[security] CRITICAL: AUTH_HASH_KEY belum diset di produksi; rate-limit dan token reset memakai nilai default pengembangan.');
    }
}
