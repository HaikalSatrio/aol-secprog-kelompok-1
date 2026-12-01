<?php


require_once __DIR__ . '/../../../app/includes/admin_security.php';

$pdo = admin_post(['mode', 'admin_password']);
unset($_SESSION['admin_reauth']);
$mode = $_POST['mode'] ?? '';
if ($mode === 'lock') {
    try {
        audit_event('admin.reauth.lock', 'success');
    } catch (Throwable $e) {
        error_log('Admin reauthentication lock audit failed.');
    }
    admin_finish('success', 'Aksi sensitif dikunci.');
}

$password = $_POST['admin_password'] ?? null;
if ($mode !== 'unlock' || !is_string($password) || $password === '' || strlen($password) > 4096 || str_contains($password, "\0")) {
    admin_deny('admin.reauth.unlock', 400, 'invalid_input');
}

try {
    $pdo->beginTransaction();
    $admin = admin_account($pdo, true);
    if (!$admin) {
        $pdo->rollBack();
        admin_deny('admin.reauth.unlock', 403, 'admin_required');
    }
    $stmt = $pdo->prepare("SELECT COUNT(*) FROM audit_logs WHERE actor_user_id = ?
        AND action = 'admin.reauth.unlock' AND status = 'failed' AND created_at >= NOW() - INTERVAL 5 MINUTE");
    $stmt->execute([$admin['id']]);
    if ((int) $stmt->fetchColumn() >= 5) {
        audit_event('admin.reauth.unlock', 'blocked', ['reason' => 'rate_limit']);
        $pdo->commit();
        http_response_code(429);
        header('Retry-After: 300');
        exit('Terlalu banyak percobaan. Coba lagi nanti.');
    }
    $valid = password_verify($password, $admin['password']);
    audit_event('admin.reauth.unlock', $valid ? 'success' : 'failed', $valid ? [] : ['reason' => 'invalid_password']);
    $pdo->commit();
} catch (Throwable $e) {
    if ($pdo->inTransaction()) {
        $pdo->rollBack();
    }
    error_log('Admin reauthentication failed.');
    admin_finish('error', 'Verifikasi ulang tidak tersedia.');
}

if (!$valid) {
    admin_finish('error', 'Password admin tidak valid.');
}

$_SESSION['admin_reauth'] = ['until' => time() + 300, 'proof' => hash('sha256', $admin['password'])];
admin_finish('success', 'Verifikasi ulang berhasil.');
