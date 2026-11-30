<?php
/**
 * Security Helpers (Work Package 1).
 *
 * Kontrak publik yang DIPERTAHANKAN (dipakai WP2–WP5 dan seluruh view):
 *   e(?string $str): string
 *   csrf_token(): string
 *   verify_csrf_token(): bool
 *
 * Tambahan WP1:
 *   require_method(string ...$methods): void
 *   client_ip(): string
 *   auth_safe_local_path(?string $path): ?string
 *   auth_require_csrf(string $failureMessage = ...): void
 *   csrf_rotate(): void
 */

require_once __DIR__ . '/session.php';

function e(?string $str): string {
    return htmlspecialchars($str ?? '', ENT_QUOTES, 'UTF-8');
}

/**
 * Token CSRF per session. Nama field tetap "csrf_token" agar form yang sudah
 * ada (login, register, seller, admin) tetap kompatibel.
 */
function csrf_token(): string {
    session_bootstrap();
    if (empty($_SESSION['csrf_token']) || !is_string($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function verify_csrf_token(): bool {
    session_bootstrap();
    $submitted = $_POST['csrf_token'] ?? '';
    return is_string($submitted)
        && isset($_SESSION['csrf_token'])
        && is_string($_SESSION['csrf_token'])
        && hash_equals($_SESSION['csrf_token'], $submitted);
}

/**
 * Rotasi token CSRF. Dipanggil pada batas autentikasi (login, logout,
 * ganti password) agar token lama tidak dapat dipakai ulang.
 */
function csrf_rotate(): void {
    session_bootstrap();
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

/**
 * Tolak request dengan metode yang tidak diizinkan.
 */
function require_method(string ...$methods): void {
    $current = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
    $allowed = array_map('strtoupper', $methods);
    if (!in_array($current, $allowed, true)) {
        header('Allow: ' . implode(', ', $allowed));
        http_response_code(405);
        exit('405 Method Not Allowed');
    }
}

/**
 * Alamat IP klien.
 *
 * Proxy yang terdaftar harus menimpa X-Forwarded-For dengan satu alamat.
 */
function client_ip(): string {
    if (auth_request_from_trusted_proxy()) {
        $forwarded = auth_address(trim((string) ($_SERVER['HTTP_X_FORWARDED_FOR'] ?? '')));
        if ($forwarded !== null) {
            return $forwarded;
        }
    }

    return auth_address($_SERVER['REMOTE_ADDR'] ?? null) ?? '0.0.0.0';
}

/**
 * Validasi path lokal untuk redirect (mencegah open redirect).
 * Mengembalikan null bila path tidak aman.
 */
function auth_safe_local_path(?string $path): ?string {
    if (!is_string($path) || $path === '' || strlen($path) > 512) {
        return null;
    }
    if ($path[0] !== '/' || str_starts_with($path, '//')) {
        return null;
    }
    if (preg_match('/[\x00-\x1F\x7F\\\\]/', $path)) {
        return null;
    }
    if (preg_match('#(^|/)\.\.(/|$)#', $path)) {
        return null;
    }
    // Tolak skema/protokol dan backslash-based bypass.
    if (preg_match('#^/[^/]*:#', $path)) {
        return null;
    }
    if (!preg_match('#^/[A-Za-z0-9\-._~!$&\'()*+,;=:@/%?]*$#', $path)) {
        return null;
    }
    if (preg_match('/%(?![a-f0-9]{2})/i', $path)
        || preg_match('/[\x00-\x1F\x7F]/', rawurldecode($path))) {
        return null;
    }
    $decoded = explode('?', $path, 2)[0];
    while (($next = rawurldecode($decoded)) !== $decoded) {
        if (str_starts_with($next, '//') || str_contains($next, '\\')
            || preg_match('/[\x00-\x1F\x7F]/', $next)
            || preg_match('#(?:^|/)\.{1,2}(?:/|$)#', $next)) {
            return null;
        }
        $decoded = $next;
    }
    return $path;
}

/**
 * Wajib CSRF valid; menghentikan request dengan 403 generik bila gagal.
 */
function auth_require_csrf(string $failureMessage = 'Sesi form tidak valid atau sudah kedaluwarsa.'): void {
    if (!verify_csrf_token()) {
        http_response_code(403);
        exit(e($failureMessage));
    }
}
