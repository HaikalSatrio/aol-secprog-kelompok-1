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

if (!defined('AUTH_CONFIG_LOADED')) {
    define('AUTH_CONFIG_LOADED', true);

    // ---------------------------------------------------------------- session
    define('AUTH_SESSION_NAME', 'SHOPSESSID');
    // Timeout dapat dioverride untuk pengujian otomatis (default sesuai keputusan owner).
    define('AUTH_SESSION_IDLE_TIMEOUT', (int) (getenv('AUTH_SESSION_IDLE_TIMEOUT') ?: 1800));      // 30 menit
    define('AUTH_SESSION_ABSOLUTE_TIMEOUT', (int) (getenv('AUTH_SESSION_ABSOLUTE_TIMEOUT') ?: 28800)); // 8 jam

    // Percayai X-Forwarded-Proto hanya jika di belakang reverse proxy terpercaya.
    define('AUTH_TRUST_PROXY', filter_var(getenv('AUTH_TRUST_PROXY') ?: '0', FILTER_VALIDATE_BOOLEAN));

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
    define('AUTH_RATE_LIMIT_ENABLED', filter_var(getenv('AUTH_RATE_LIMIT_ENABLED') ?: '1', FILTER_VALIDATE_BOOLEAN));
    define('AUTH_RATE_LIMIT_ACCOUNT_MAX', (int) (getenv('AUTH_RATE_LIMIT_ACCOUNT_MAX') ?: 10));
    define('AUTH_RATE_LIMIT_IP_MAX', (int) (getenv('AUTH_RATE_LIMIT_IP_MAX') ?: 20));
    define('AUTH_RATE_LIMIT_WINDOW', (int) (getenv('AUTH_RATE_LIMIT_WINDOW') ?: 900)); // 15 menit
    // Per-IP throttle dapat dimatikan pada lingkungan NAT bersama yang agresif.
    define('AUTH_RATE_LIMIT_IP_ENABLED', filter_var(getenv('AUTH_RATE_LIMIT_IP_ENABLED') ?: '1', FILTER_VALIDATE_BOOLEAN));
    define('AUTH_RATE_LIMIT_RETENTION', 86400); // purge bucket > 24 jam

    // Pembatasan pendaftaran akun baru per IP (anti mass-registration).
    // Nilai sengaja besar agar demo/kelas dari satu NAT tidak terganggu;
    // dimatikan dengan AUTH_RATE_LIMIT_REGISTER_ENABLED=0.
    define('AUTH_RATE_LIMIT_REGISTER_ENABLED', filter_var(getenv('AUTH_RATE_LIMIT_REGISTER_ENABLED') ?: '1', FILTER_VALIDATE_BOOLEAN));
    define('AUTH_RATE_LIMIT_REGISTER_MAX', (int) (getenv('AUTH_RATE_LIMIT_REGISTER_MAX') ?: 50));

    // ---------------------------------------------------------------- helpers
    // Kunci untuk pseudonimisasi identifier pada tabel login_attempts.
    // Bukan pengganti secret aplikasi; gunakan AUTH_HASH_KEY bila tersedia.
    define('AUTH_HASH_KEY', getenv('AUTH_HASH_KEY') ?: 'shopsecure-auth-rate-limit');
}
