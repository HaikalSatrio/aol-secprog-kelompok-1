<?php
/**
 * Proses registrasi (Work Package 1).
 *
 * - Role di-allowlist di server (customer/seller); admin tidak pernah dapat
 *   didaftarkan melalui endpoint publik.
 * - Password mengikuti kebijakan baru (min 15 karakter + blocklist).
 * - Hash memakai Argon2id bila tersedia, fallback bcrypt dengan batas 72 byte.
 */

require_once __DIR__ . '/../../app/includes/auth.php';
require_once __DIR__ . '/../../app/includes/security.php';
require_once __DIR__ . '/../../app/includes/rate_limit.php';

function register_error(string $message): never
{
    $_SESSION['auth_error'] = $message;
    header('Location: /register.php');
    exit;
}

require_method('POST');
auth_require_csrf('Sesi form tidak valid atau sudah kedaluwarsa. Silakan muat ulang halaman registrasi.');

$nameRaw = $_POST['name'] ?? '';
$emailRaw = $_POST['email'] ?? '';
$password = $_POST['password'] ?? '';
$roleRaw = $_POST['role'] ?? '';

// Tolak input tidak terduga (array/objek) sebelum diproses.
if (!is_string($nameRaw) || !is_string($emailRaw) || !is_string($password) || !is_string($roleRaw)) {
    auth_audit('auth.register.rejected', 'failed', ['reason' => 'malformed_input']);
    register_error('Data pendaftaran tidak valid.');
}

$name = trim($nameRaw);
$email = filter_var(trim($emailRaw), FILTER_VALIDATE_EMAIL);
$role = $roleRaw;

if (!preg_match('/\A.{1,100}\z/us', $name)) {
    register_error('Nama wajib diisi dan maksimal 100 karakter.');
}
if ($email === false || strlen($email) > 150) {
    register_error('Masukkan alamat email yang valid.');
}
if (!in_array($role, ['customer', 'seller'], true)) {
    auth_audit('auth.register.rejected', 'denied', ['reason' => 'role_not_allowed', 'role' => $role]);
    register_error('Role yang dipilih tidak valid.');
}

$policyErrors = auth_password_policy_errors($password, $email, $name);
if ($policyErrors !== []) {
    auth_audit('auth.register.rejected', 'failed', ['reason' => 'password_policy']);
    register_error(auth_password_policy_message($policyErrors));
}

// Anti mass-registration: dihitung per IP, hanya untuk input yang lolos
// validasi sehingga spam validasi tidak menghabiskan kuota pengguna sah.
if (AUTH_RATE_LIMIT_REGISTER_ENABLED) {
    try {
        auth_rate_limit_cleanup();
        $registerBlocked = auth_rate_limit_reserve(
            'register',
            client_ip(),
            AUTH_RATE_LIMIT_REGISTER_MAX,
            AUTH_RATE_LIMIT_WINDOW
        );
    } catch (Throwable $e) {
        error_log('[auth] register dependency failure: ' . $e->getMessage());
        auth_unavailable('register_dependency_failure');
    }
    if ($registerBlocked) {
        auth_audit('auth.register.rate_limited', 'blocked', ['ip' => client_ip()]);
        register_error('Terlalu banyak pendaftaran dari jaringan ini. Silakan coba lagi nanti.');
    }
}

$identifier = mb_strtolower(trim($email), 'UTF-8');

try {
    $stmt = app_db()->prepare('SELECT id FROM users WHERE email = ? LIMIT 1');
    $stmt->execute([$identifier]);
    if ($stmt->fetch()) {
        register_error('Email sudah terdaftar. Silakan login atau gunakan email lain.');
    }

    $hash = auth_password_hash($password);

    $stmt = app_db()->prepare(
        'INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)'
    );
    $stmt->execute([$name, $email, $hash, $role]);
} catch (PDOException $e) {
    // Unique constraint tetap menjadi penjaga terakhir untuk request paralel.
    if ($e->getCode() === '23000') {
        register_error('Email sudah terdaftar. Silakan login atau gunakan email lain.');
    }
    error_log('Registration failed: ' . $e->getMessage());
    register_error('Pendaftaran belum dapat diproses. Silakan coba lagi.');
} catch (InvalidArgumentException $e) {
    auth_audit('auth.register.rejected', 'failed', ['reason' => 'password_hash_limit']);
    register_error('Password tidak dapat diproses. Gunakan password yang lebih pendek.');
} catch (Throwable $e) {
    error_log('Registration failed: ' . $e->getMessage());
    register_error('Pendaftaran belum dapat diproses. Silakan coba lagi.');
}

auth_audit('auth.register.success', 'success', [
    'email_masked' => auth_mask_email($identifier),
    'role'         => $role,
    'ip'           => client_ip(),
]);

csrf_rotate();
$_SESSION['auth_notice'] = 'Pendaftaran berhasil. Silakan login.';
header('Location: /login.php');
exit;
