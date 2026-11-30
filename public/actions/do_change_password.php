<?php
/**
 * Proses ganti password (Work Package 1).
 *
 * Perilaku yang disetujui owner:
 * - Password baru mengikuti kebijakan (min 15 karakter + blocklist).
 * - Verifikasi password saat ini dilakukan server-side dengan rate limit.
 * - Update password + password_changed_at + session_version berjalan atomik.
 * - SEMUA sesi, termasuk sesi yang memulai perubahan, diakhiri.
 * - Pengguna diarahkan ke halaman login.
 */

require_once __DIR__ . '/../../app/includes/auth.php';
require_once __DIR__ . '/../../app/includes/security.php';
require_once __DIR__ . '/../../app/includes/rate_limit.php';
require_once __DIR__ . '/../../app/includes/password_reset.php';

function change_password_error(string $message): never
{
    $_SESSION['auth_error'] = $message;
    header('Location: /change-password.php');
    exit;
}

require_method('POST');
require_login();
auth_require_csrf('Sesi form tidak valid atau sudah kedaluwarsa. Silakan muat ulang halaman.');

$user = current_user();
$userId = (int) $user['id'];

$currentPassword = $_POST['current_password'] ?? '';
$newPassword = $_POST['new_password'] ?? '';
$confirmPassword = $_POST['confirm_password'] ?? '';

if (!is_string($currentPassword) || !is_string($newPassword) || !is_string($confirmPassword)
    || $currentPassword === '' || strlen($currentPassword) > 4096
    || strlen($newPassword) > 4096) {
    auth_audit('auth.password.change', 'failed', ['user_id' => $userId, 'reason' => 'malformed_input']);
    change_password_error('Data perubahan password tidak valid.');
}

try {
    $blocked = auth_rate_limit_reserve(
        'pwchange',
        (string) $userId,
        AUTH_RATE_LIMIT_ACCOUNT_MAX,
        AUTH_RATE_LIMIT_WINDOW
    );
    if ($blocked) {
        auth_audit('auth.password.change', 'blocked', ['user_id' => $userId, 'reason' => 'rate_limited']);
        change_password_error('Terlalu banyak percobaan. Silakan coba lagi beberapa menit lagi.');
    }

    $stmt = app_db()->prepare(
        "SELECT id, password, session_version, role FROM users
         WHERE id = ? AND session_version = ? AND status = 'active' AND role = ?"
    );
    $stmt->execute([$userId, (int) $_SESSION['sv'], $user['role']]);
    $row = $stmt->fetch();
} catch (Throwable $e) {
    auth_unavailable('change_password_dependency_failure');
}

if (!$row || !password_verify($currentPassword, (string) $row['password'])) {
    auth_audit('auth.password.change', 'failed', ['user_id' => $userId, 'reason' => 'bad_current_password']);
    change_password_error('Password saat ini tidak sesuai.');
}

if (!hash_equals($newPassword, $confirmPassword)) {
    change_password_error('Konfirmasi password baru tidak sama.');
}

if (hash_equals($currentPassword, $newPassword)) {
    change_password_error('Password baru harus berbeda dari password saat ini.');
}

$policyErrors = auth_password_policy_errors($newPassword, $user['email'] ?? null, $user['name'] ?? null);
if ($policyErrors !== []) {
    auth_audit('auth.password.change', 'failed', ['user_id' => $userId, 'reason' => 'password_policy']);
    change_password_error(auth_password_policy_message($policyErrors));
}

try {
    if (!auth_change_verified_password($row, $newPassword)) {
        auth_audit('auth.password.change', 'denied', ['user_id' => $userId, 'reason' => 'stale_credentials']);
        change_password_error('Status akun berubah. Silakan login kembali.');
    }
} catch (InvalidArgumentException $e) {
    change_password_error('Password tidak dapat diproses. Gunakan password yang lebih pendek.');
} catch (Throwable $e) {
    error_log('[auth] gagal mengubah password: ' . $e->getMessage());
    auth_audit('auth.password.change', 'failed', ['user_id' => $userId, 'reason' => 'storage_failure']);
    change_password_error('Password belum dapat diubah. Silakan coba lagi.');
}

auth_audit('auth.password.changed', 'success', ['user_id' => $userId]);

// Outstanding reset tokens are already invalid because session_version changed;
// remove them as defence in depth.
password_reset_delete_for_user(app_db(), $userId);

// Semua sesi (termasuk sesi ini) tidak valid setelah session_version naik.
auth_destroy_session(true);
$_SESSION['auth_notice'] = 'Password berhasil diubah. Silakan login kembali dengan password baru.';

header('Location: /login.php');
exit;
