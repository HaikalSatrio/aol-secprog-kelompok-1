<?php

require_once __DIR__ . '/auth.php';
require_once __DIR__ . '/security.php';
require_once __DIR__ . '/http_security.php';

function admin_account(PDO $pdo, bool $lock = false): array|false
{
    $sessionVersion = $_SESSION['sv'] ?? null;
    $sql = 'SELECT id, role, status, password FROM users WHERE id = ?';
    $params = [(int) $_SESSION['user']['id']];
    if ($sessionVersion !== null) {
        $sql .= ' AND session_version = ?';
        $params[] = $sessionVersion;
    }
    $stmt = $pdo->prepare($lock ? $sql . ' FOR UPDATE' : $sql);
    $stmt->execute($params);
    $user = $stmt->fetch();
    return $user && $user['role'] === 'admin' && $user['status'] === 'active' ? $user : false;
}

function audit_event(string $action, string $status, array $context = []): void
{
    global $pdo;
    $db = $pdo ?? (function_exists('app_db') ? app_db() : null);
    if (!$db instanceof PDO) {
        throw new RuntimeException('Audit database unavailable.');
    }
    $user = $_SESSION['user'] ?? [];
    $details = array_intersect_key($context, array_flip(['reason', 'required_roles', 'role_from', 'role_to', 'status_from', 'status_to']));
    $stmt = $db->prepare('INSERT INTO audit_logs
        (actor_user_id, actor_role, action, target_type, target_id, status, details, request_method, request_path)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)');
    $stmt->execute([
        $user['id'] ?? $context['user_id'] ?? null, $user['role'] ?? $context['role'] ?? null,
        $action, $context['target_type'] ?? null, $context['target_id'] ?? null, $status,
        json_encode($details, JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR),
        substr($_SERVER['REQUEST_METHOD'] ?? '', 0, 16),
        substr(explode('?', $_SERVER['REQUEST_URI'] ?? '', 2)[0], 0, 255),
    ]);
}

function admin_deny(string $action, int $code, string $reason): never
{
    try {
        audit_event($action, 'denied', ['reason' => $reason]);
    } catch (Throwable $e) {
        error_log("Admin access denied: $reason");
    }
    http_response_code($code);
    exit(match ($code) {
        400 => 'Permintaan tidak valid.',
        405 => 'Metode tidak diizinkan.',
        default => 'Akses ditolak.',
    });
}

function admin_csp(): string
{
    $nonce = admin_csp_nonce();
    return "default-src 'none'; style-src 'nonce-$nonce'; script-src 'nonce-$nonce'; "
        . "img-src 'self' data:; connect-src 'self'; form-action 'self'; "
        . "base-uri 'none'; frame-ancestors 'none'";
}

function admin_bootstrap(): void
{
    // Re-apply the central headers with the stricter admin CSP (same nonce as
    // the one rendered into the admin view).
    http_security_headers(['csp' => admin_csp()]);

    require_login();
    global $pdo;
    if (function_exists('app_db')) {
        $pdo = app_db();
    } else {
        require_once __DIR__ . '/../config/database.php';
    }
    if (($_SESSION['user']['role'] ?? '') !== 'admin' || !admin_account($pdo)) {
        unset($_SESSION['admin_reauth']);
        admin_deny('authz.admin.denied', 403, 'admin_required');
    }
}

function admin_csp_nonce(): string
{
    return csp_nonce();
}

function admin_post(array $fields): PDO
{
    admin_bootstrap();
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        header('Allow: POST');
        admin_deny('admin.method.denied', 405, 'post_required');
    }
    if (!verify_csrf_token()) {
        admin_deny('admin.csrf.denied', 403, 'csrf_invalid');
    }
    if (array_diff(array_keys($_POST), ['csrf_token', ...$fields]) !== []) {
        admin_deny('admin.mass_assignment.denied', 400, 'unexpected_fields');
    }
    return $GLOBALS['pdo'];
}

function admin_reauth_remaining_seconds(): int
{
    return max(0, ($_SESSION['admin_reauth']['until'] ?? 0) - time());
}

function admin_has_recent_reauth(): bool
{
    return admin_reauth_remaining_seconds() > 0;
}

function admin_finish(string $type, string $message): never
{
    $_SESSION['admin_flash'] = ['type' => $type, 'message' => $message];
    header('Location: /views/admin/index.php', true, 303);
    exit;
}

function admin_write(PDO $pdo, string $action, callable $write, bool $sensitive = false): never
{
    try {
        $pdo->beginTransaction();
        $admin = admin_account($pdo, true);
        if (!$admin || ($sensitive && (!admin_has_recent_reauth()
            || !hash_equals($_SESSION['admin_reauth']['proof'] ?? '', hash('sha256', $admin['password']))))) {
            $pdo->rollBack();
            admin_deny($action, 403, $admin ? 'reauth_required' : 'admin_required');
        }
        audit_event($action, 'success', $write());
        $pdo->commit();
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        try {
            audit_event($action, 'failed', ['reason' => 'write_failed']);
        } catch (Throwable $auditError) {
            error_log("Admin operation failed: $action");
        }
        admin_finish('error', 'Perubahan gagal disimpan.');
    }
    admin_finish('success', 'Perubahan disimpan.');
}
