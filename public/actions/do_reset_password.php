<?php
/**
 * Password-reset submit handler (Section 2).
 *
 * The token is consumed atomically with the password update. A second request
 * with the same token always fails, and users.session_version is incremented so
 * every existing session is revoked.
 */

require_once __DIR__ . '/../../app/includes/auth.php';
require_once __DIR__ . '/../../app/includes/security.php';
require_once __DIR__ . '/../../app/includes/rate_limit.php';
require_once __DIR__ . '/../../app/includes/password_reset.php';

const RESET_INVALID_MESSAGE = 'Tautan reset tidak valid, sudah kedaluwarsa, atau sudah pernah dipakai. Silakan minta tautan baru.';
const RESET_THROTTLE_MESSAGE = 'Terlalu banyak percobaan reset password. Silakan coba lagi beberapa saat lagi.';

function reset_finish(string $location, string $message, string $flashKey): never
{
    if ($message !== '') {
        $_SESSION[$flashKey] = $message;
    }
    header('Location: ' . $location, true, 303);
    exit;
}

function reset_back_to_form(string $token, string $message): never
{
    reset_finish(
        '/reset-password.php?token=' . rawurlencode($token),
        $message,
        'reset_error'
    );
}

require_method('POST');
auth_require_csrf('Sesi form tidak valid atau sudah kedaluwarsa. Silakan muat ulang halaman reset password.');

$token = $_POST['token'] ?? '';
$password = $_POST['password'] ?? '';
$confirm = $_POST['confirm_password'] ?? '';

if (!is_string($token) || !password_reset_token_is_well_formed($token)) {
    auth_audit('auth.password.reset.submit', 'failed', [
        'reason' => 'malformed_token',
        'ip'     => client_ip(),
    ]);
    reset_finish('/forgot-password.php', RESET_INVALID_MESSAGE, 'recovery_error');
}

if (!is_string($password) || !is_string($confirm)
    || $password === '' || strlen($password) > AUTH_PASSWORD_MAX_LENGTH
    || strlen($confirm) > AUTH_PASSWORD_MAX_LENGTH) {
    auth_audit('auth.password.reset.submit', 'failed', [
        'reason' => 'malformed_input',
        'ip'     => client_ip(),
    ]);
    reset_back_to_form($token, 'Data password tidak valid.');
}

if (!hash_equals($password, $confirm)) {
    auth_audit('auth.password.reset.submit', 'failed', [
        'reason' => 'confirmation_mismatch',
        'ip'     => client_ip(),
    ]);
    reset_back_to_form($token, 'Konfirmasi password baru tidak sama.');
}

try {
    $db = app_db();
    auth_rate_limit_cleanup();

    if (AUTH_PASSWORD_RESET_IP_ENABLED
        && auth_rate_limit_reserve(
            'pwreset-subip',
            client_ip(),
            AUTH_PASSWORD_RESET_SUBMIT_IP_MAX,
            AUTH_PASSWORD_RESET_RATE_WINDOW
        )) {
        auth_audit('auth.password.reset.submit', 'blocked', [
            'reason' => 'ip_threshold',
            'ip'     => client_ip(),
        ]);
        reset_finish('/forgot-password.php', RESET_THROTTLE_MESSAGE, 'recovery_error');
    }

    if (auth_rate_limit_reserve(
        'pwreset-tok',
        password_reset_token_hash($token),
        AUTH_PASSWORD_RESET_SUBMIT_TOKEN_MAX,
        AUTH_PASSWORD_RESET_RATE_WINDOW
    )) {
        auth_audit('auth.password.reset.submit', 'blocked', [
            'reason' => 'token_threshold',
            'ip'     => client_ip(),
        ]);
        reset_finish('/forgot-password.php', RESET_THROTTLE_MESSAGE, 'recovery_error');
    }

    $result = password_reset_consume($db, $token, $password);
} catch (Throwable $e) {
    error_log('[password_reset] submit dependency failure: ' . $e->getMessage());
    auth_unavailable('password_reset_submit_dependency_failure');
}

if (!$result['ok']) {
    if (($result['reason'] ?? '') === 'policy') {
        auth_audit('auth.password.reset.submit', 'failed', [
            'reason' => 'password_policy',
            'ip'     => client_ip(),
        ]);
        reset_back_to_form($token, auth_password_policy_message($result['errors'] ?? []));
    }

    auth_audit('auth.password.reset.submit', 'failed', [
        'reason' => 'invalid_or_used_token',
        'ip'     => client_ip(),
    ]);
    reset_finish('/forgot-password.php', RESET_INVALID_MESSAGE, 'recovery_error');
}

auth_audit('auth.password.reset.submit', 'success', [
    'user_id' => (int) $result['user_id'],
    'ip'      => client_ip(),
]);

// The session_version bump already invalidated every session; also remove any
// session material from this browser.
auth_destroy_session(true);
$_SESSION['auth_notice'] = 'Password berhasil direset. Silakan login dengan password baru Anda.';

header('Location: /login.php', true, 303);
exit;
