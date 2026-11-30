<?php
/**
 * Forgot-password request handler (Section 2).
 *
 * - POST + CSRF only.
 * - Per-IP and per-account rate limiting (shared login_attempts buckets).
 * - Generic response for unknown, inactive and existing accounts.
 * - Tokens are delivered out-of-band; never in the HTTP response.
 */

require_once __DIR__ . '/../../app/includes/auth.php';
require_once __DIR__ . '/../../app/includes/security.php';
require_once __DIR__ . '/../../app/includes/rate_limit.php';
require_once __DIR__ . '/../../app/includes/password_reset.php';

const RECOVERY_GENERIC_NOTICE = 'Jika email tersebut terdaftar, kami telah mengirim tautan reset password. Periksa inbox dan folder spam Anda.';
const RECOVERY_THROTTLE_ERROR = 'Terlalu banyak permintaan reset password. Silakan coba lagi beberapa saat lagi.';

function recovery_finish(string $notice, string $error = ''): never
{
    if ($notice !== '') {
        $_SESSION['recovery_notice'] = $notice;
    }
    if ($error !== '') {
        $_SESSION['recovery_error'] = $error;
    }
    header('Location: /forgot-password.php', true, 303);
    exit;
}

require_method('POST');
auth_require_csrf('Sesi form tidak valid atau sudah kedaluwarsa. Silakan muat ulang halaman.');

$emailRaw = $_POST['email'] ?? '';
$email = false;
if (is_string($emailRaw) && strlen($emailRaw) <= 320) {
    $email = filter_var(trim($emailRaw), FILTER_VALIDATE_EMAIL);
}
$identifier = $email !== false ? mb_strtolower(trim((string) $email), 'UTF-8') : '';

try {
    $db = app_db();
    password_reset_purge($db);
    auth_rate_limit_cleanup();

    if (AUTH_PASSWORD_RESET_IP_ENABLED
        && auth_rate_limit_reserve(
            'pwreset-ip',
            client_ip(),
            AUTH_PASSWORD_RESET_REQUEST_IP_MAX,
            AUTH_PASSWORD_RESET_RATE_WINDOW
        )) {
        auth_audit('auth.password.reset.request', 'blocked', [
            'reason' => 'ip_threshold',
            'ip'     => client_ip(),
        ]);
        recovery_finish('', RECOVERY_THROTTLE_ERROR);
    }

    if ($email !== false && auth_rate_limit_reserve(
        'pwreset-acct',
        $identifier,
        AUTH_PASSWORD_RESET_REQUEST_ACCOUNT_MAX,
        AUTH_PASSWORD_RESET_RATE_WINDOW
    )) {
        auth_audit('auth.password.reset.request', 'blocked', [
            'reason'       => 'account_threshold',
            'email_masked' => auth_mask_email($identifier),
            'ip'           => client_ip(),
        ]);
        recovery_finish('', RECOVERY_THROTTLE_ERROR);
    }

    if ($email === false) {
        auth_audit('auth.password.reset.request', 'failed', [
            'reason' => 'invalid_email_format',
            'ip'     => client_ip(),
        ]);
        recovery_finish(RECOVERY_GENERIC_NOTICE);
    }

    $stmt = $db->prepare(
        "SELECT id, name, email, status, session_version
         FROM users WHERE email = ? LIMIT 1"
    );
    $stmt->execute([$identifier]);
    $user = $stmt->fetch();

    if ($user !== false && ($user['status'] ?? '') === 'active') {
        $token = password_reset_issue($db, $user);
        $sent = password_reset_send_mail((string) $user['email'], password_reset_url($token));

        auth_audit('auth.password.reset.request', $sent ? 'success' : 'failed', [
            'reason'       => $sent ? 'issued' : 'delivery_failed',
            'user_id'      => (int) $user['id'],
            'email_masked' => auth_mask_email($identifier),
            'ip'           => client_ip(),
        ]);
    } else {
        // Same public response, roughly the same work as the real path.
        hash_hmac('sha256', bin2hex(random_bytes(32)), AUTH_HASH_KEY);
        usleep(random_int(30000, 90000));
        auth_audit('auth.password.reset.request', 'failed', [
            'reason'       => 'unknown_or_inactive_account',
            'email_masked' => auth_mask_email($identifier),
            'ip'           => client_ip(),
        ]);
    }
} catch (Throwable $e) {
    error_log('[password_reset] request dependency failure: ' . $e->getMessage());
    auth_unavailable('password_reset_request_dependency_failure');
}

recovery_finish(RECOVERY_GENERIC_NOTICE);
