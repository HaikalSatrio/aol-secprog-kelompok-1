<?php
/**
 * Proses login (Work Package 1).
 *
 * - Method + CSRF validation.
 * - Rate limiting per akun dan per IP (lihat app/includes/rate_limit.php).
 * - Respons generik untuk email tidak dikenal, password salah, dan akun
 *   suspended; verifikasi dummy menyamakan biaya komputasi.
 * - Regenerasi session ID melalui auth_login_user().
 */

require_once __DIR__ . '/../../app/includes/auth.php';
require_once __DIR__ . '/../../app/includes/security.php';
require_once __DIR__ . '/../../app/includes/rate_limit.php';

function login_error(string $message, int $statusCode = 302): never
{
    $_SESSION['auth_error'] = $message;
    if ($statusCode === 302) {
        header('Location: /login.php');
        exit;
    }
    http_response_code($statusCode);
    exit(e($message));
}

const LOGIN_GENERIC_ERROR = 'Email atau password tidak valid.';
const LOGIN_THROTTLED_ERROR = 'Terlalu banyak percobaan login. Silakan coba lagi beberapa menit lagi.';

require_method('POST');
auth_require_csrf('Sesi form tidak valid atau sudah kedaluwarsa. Silakan muat ulang halaman login.');

$emailRaw = $_POST['email'] ?? '';
$password = $_POST['password'] ?? '';

// Tolak input tidak valid/tidak terduga (array, objek, atau payload berlebih).
if (!is_string($emailRaw) || !is_string($password)
    || $password === '' || strlen($password) > 4096
    || strlen($emailRaw) > 320) {
    auth_audit('auth.login.failed', 'failed', ['reason' => 'malformed_input', 'ip' => client_ip()]);
    login_error(LOGIN_GENERIC_ERROR);
}

$email = filter_var(trim($emailRaw), FILTER_VALIDATE_EMAIL);
if ($email === false) {
    auth_audit('auth.login.failed', 'failed', ['reason' => 'invalid_email_format', 'ip' => client_ip()]);
    login_error(LOGIN_GENERIC_ERROR);
}

$identifier = mb_strtolower(trim($email), 'UTF-8');

try {
    auth_rate_limit_cleanup();

    $ipBlocked = AUTH_RATE_LIMIT_IP_ENABLED
        && auth_rate_limit_reserve('ip', client_ip(), AUTH_RATE_LIMIT_IP_MAX, AUTH_RATE_LIMIT_WINDOW);

    $accountBlocked = auth_rate_limit_reserve(
        'account',
        $identifier,
        AUTH_RATE_LIMIT_ACCOUNT_MAX,
        AUTH_RATE_LIMIT_WINDOW
    );

    if ($ipBlocked || $accountBlocked) {
        auth_audit('auth.login.rate_limited', 'blocked', [
            'email_masked' => auth_mask_email($identifier),
            'ip'           => client_ip(),
            'reason'       => $ipBlocked ? 'ip_threshold' : 'account_threshold',
        ]);
        login_error(LOGIN_THROTTLED_ERROR);
    }

    $user = auth_find_user_by_email($identifier);
} catch (Throwable $e) {
    // Skema belum dimigrasi atau DB tidak tersedia: fail closed, tanpa detail.
    error_log('[auth] login dependency failure: ' . $e->getMessage());
    auth_unavailable('login_dependency_failure');
}

$verified = false;
if ($user === null) {
    // Satu operasi hashing dengan parameter yang sama seperti verifikasi nyata,
    // menyamakan biaya komputasi dengan akun yang ada (timing equalizer).
    auth_password_timing_equalizer();
} else {
    $verified = password_verify($password, (string) $user['password']);
}

// Akun non-aktif diperlakukan identik dengan kredensial salah.
if (!$verified || $user === null || ($user['status'] ?? '') !== 'active') {
    auth_audit('auth.login.failed', 'failed', [
        'email_masked' => auth_mask_email($identifier),
        'ip'           => client_ip(),
        'reason'       => $user === null ? 'unknown_account'
            : (($user['status'] ?? '') !== 'active' ? 'account_not_active' : 'bad_password'),
    ]);
    login_error(LOGIN_GENERIC_ERROR);
}

// Autentikasi berhasil: kembalikan slot yang dipakai percobaan ini.
try {
    auth_rate_limit_refund('account', $identifier);
    if (AUTH_RATE_LIMIT_IP_ENABLED) {
        auth_rate_limit_refund('ip', client_ip());
    }
} catch (Throwable $e) {
    error_log('[auth] refund rate limit gagal: ' . $e->getMessage());
}

// Upgrade hash lama hanya jika tidak ambigu (lihat auth_password_may_upgrade).
if (auth_password_needs_rehash((string) $user['password'])
    && auth_password_may_upgrade($password, (string) $user['password'])) {
    try {
        $newHash = auth_password_hash($password);
        app_db()->prepare('UPDATE users SET password = ? WHERE id = ?')
            ->execute([$newHash, (int) $user['id']]);
        $user['password'] = $newHash;
        auth_audit('auth.password.rehash', 'success', ['user_id' => (int) $user['id']]);
    } catch (Throwable $e) {
        // Non-fatal: login tetap berjalan dengan hash lama.
        error_log('[auth] rehash gagal: ' . $e->getMessage());
    }
}

auth_touch_last_login((int) $user['id']);
auth_login_user($user);

auth_audit('auth.login.success', 'success', [
    'user_id' => (int) $user['id'],
    'role'    => (string) $user['role'],
    'ip'      => client_ip(),
]);

$intended = auth_safe_local_path($_SESSION['intended_url'] ?? null);
unset($_SESSION['intended_url']);

header('Location: ' . ($intended ?? '/index.php'));
exit;
