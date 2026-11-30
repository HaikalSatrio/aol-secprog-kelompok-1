<?php
/**
 * Centralized session bootstrap (Work Package 1).
 *
 * Semua entry point WAJIB melewati session_bootstrap(). Tidak ada file lain
 * yang boleh memanggil session_start() secara langsung.
 */

require_once __DIR__ . '/../config/security.php';

function auth_address(?string $address): ?string
{
    if ($address === null || filter_var($address, FILTER_VALIDATE_IP) === false) {
        return null;
    }
    $binary = inet_pton($address);
    if (strlen($binary) === 16 && substr($binary, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
        $binary = substr($binary, 12);
    }
    return inet_ntop($binary);
}

function auth_request_from_trusted_proxy(): bool
{
    $peer = auth_address($_SERVER['REMOTE_ADDR'] ?? null);
    return AUTH_TRUST_PROXY && $peer !== null
        && in_array($peer, array_map('auth_address', AUTH_TRUSTED_PROXY_IPS), true);
}

/**
 * Apakah request berjalan melalui HTTPS?
 * Header proxy hanya dipercaya jika AUTH_TRUST_PROXY diaktifkan secara eksplisit.
 */
function auth_request_is_https(): bool
{
    if (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off') {
        return true;
    }
    if ((int) ($_SERVER['SERVER_PORT'] ?? 0) === 443) {
        return true;
    }
    if (auth_request_from_trusted_proxy()) {
        $proto = strtolower(trim((string) ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')));
        if ($proto === 'https') {
            return true;
        }
    }
    return false;
}

/**
 * Konfigurasi session terpusat. Idempoten.
 */
function session_bootstrap(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }
    if (headers_sent($file, $line)) {
        error_log('[auth] session_bootstrap dipanggil setelah output dikirim: ' . $file . ':' . $line);
        return;
    }

    $secure = auth_request_is_https();

    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    ini_set('session.use_trans_sid', '0');
    ini_set('session.cookie_httponly', '1');
    ini_set('session.cookie_samesite', 'Lax');
    ini_set('session.cookie_secure', $secure ? '1' : '0');
    if (PHP_VERSION_ID < 80400) {
        ini_set('session.sid_length', '48');
        ini_set('session.sid_bits_per_character', '6');
    }
    // gc_maxlifetime HARUS lebih besar dari batas idle/absolut. Jika sama,
    // handler session membuang data lebih dulu sehingga pemeriksaan timeout
    // aplikasi tidak pernah berjalan dan pengguna tidak mendapat notifikasi.
    ini_set('session.gc_maxlifetime', (string) (AUTH_SESSION_ABSOLUTE_TIMEOUT + 3600));

    session_name(AUTH_SESSION_NAME);
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'domain'   => '',
        'secure'   => $secure,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);

    session_start();
}

/**
 * Hapus session aktif beserta cookie-nya, lalu (opsional) mulai session baru
 * yang kosong agar pesan flash tetap dapat ditampilkan setelah redirect.
 */
function auth_destroy_session(bool $restart = true): void
{
    $canSetCookie = !headers_sent();

    if (session_status() === PHP_SESSION_ACTIVE) {
        $_SESSION = [];
        if ($canSetCookie) {
            $params = session_get_cookie_params();
            setcookie(session_name(), '', [
                'expires'  => time() - 42000,
                'path'     => $params['path'] ?: '/',
                'domain'   => $params['domain'] ?: '',
                'secure'   => (bool) $params['secure'],
                'httponly' => true,
                'samesite' => 'Lax',
            ]);
        }
        session_destroy();
    } else {
        $_SESSION = [];
    }

    if ($restart) {
        // session_destroy() tidak mengosongkan session_id(); tanpa ini ID lama
        // dipakai ulang sehingga cookie hasil penghapusan tidak pernah diganti
        // dan data sesi baru (mis. notifikasi) hilang di sisi klien.
        if ($canSetCookie) {
            session_id('');
        }
        session_bootstrap();
    }
}
