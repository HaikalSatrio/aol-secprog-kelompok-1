<?php

require_once __DIR__ . '/../../../app/includes/admin_security.php';

$pdo = admin_post(['user_id', 'role', 'status']);
$id = filter_var($_POST['user_id'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
$role = $_POST['role'] ?? null;
$status = $_POST['status'] ?? null;
if ($id === false || !in_array($role, ['admin', 'seller', 'customer'], true) || !in_array($status, ['active', 'suspended'], true)) {
    admin_deny('admin.user.update', 400, 'invalid_input');
}
if ($id === (int) $_SESSION['user']['id']) {
    admin_deny('admin.user.update', 403, 'self_update');
}

admin_write($pdo, 'admin.user.update', function () use ($pdo, $id, $role, $status): array {
    $stmt = $pdo->prepare('SELECT role, status FROM users WHERE id = ? FOR UPDATE');
    $stmt->execute([$id]);
    $target = $stmt->fetch();
    if (!$target || !function_exists('auth_revoke_sessions')) {
        throw new RuntimeException('User update unavailable');
    }
    if ($target['role'] !== $role || $target['status'] !== $status) {
        $stmt = $pdo->prepare('UPDATE users SET role = ?, status = ? WHERE id = ?');
        $stmt->execute([$role, $status, $id]);
        auth_revoke_sessions($id);
    }
    return ['target_type' => 'user', 'target_id' => $id, 'role_from' => $target['role'], 'role_to' => $role,
        'status_from' => $target['status'], 'status_to' => $status];
}, true);
