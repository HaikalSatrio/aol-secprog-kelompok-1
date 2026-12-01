<?php


require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/session.php';
require_once __DIR__ . '/security.php';
require_once __DIR__ . '/db.php';
require_once __DIR__ . '/audit.php';
require_once __DIR__ . '/password.php';
require_once __DIR__ . '/http_security.php';

session_bootstrap();


function auth_unavailable(string $reason = 'security_state_unavailable'): never
{
    error_log('[auth] fail-closed: ' . $reason);
    auth_audit('auth.system.unavailable', 'failed', ['reason' => $reason]);
    http_response_code(503);
    header('Retry-After: 60');
    exit('Layanan autentikasi sementara tidak tersedia. Silakan coba lagi nanti.');
}


function auth_user_cache_reset(): void
{
    unset($GLOBALS['__auth_current_user_resolved'], $GLOBALS['__auth_current_user_value']);
}


function auth_end_session(string $reason): void
{
    $userId = isset($_SESSION['uid']) ? (int) $_SESSION['uid'] : null;
    auth_destroy_session(true);
    auth_user_cache_reset();

    if ($userId !== null && $userId > 0) {
        auth_audit('auth.session.end', 'success', [
            'user_id' => $userId,
            'reason'  => $reason,
        ]);
    }

    $_SESSION['auth_notice'] = match ($reason) {
        'idle_timeout', 'absolute_timeout' => 'Sesi Anda telah berakhir. Silakan login kembali.',
        default => 'Sesi Anda tidak lagi valid. Silakan login kembali.',
    };
}


function current_user(): ?array
{
    if (!empty($GLOBALS['__auth_current_user_resolved'])) {
        return $GLOBALS['__auth_current_user_value'] ?? null;
    }
    $GLOBALS['__auth_current_user_resolved'] = true;
    $GLOBALS['__auth_current_user_value'] = null;

    if (empty($_SESSION['uid'])) {
        return null;
    }

    try {
        $stmt = app_db()->prepare(
            'SELECT id, name, email, role, avatar, status, session_version
             FROM users WHERE id = ? LIMIT 1'
        );
        $stmt->execute([(int) $_SESSION['uid']]);
        $row = $stmt->fetch();
    } catch (Throwable $e) {
        // Skema belum dimigrasi / DB tidak tersedia: anggap tidak terautentikasi.
        error_log('[auth] validasi sesi gagal: ' . $e->getMessage());
        auth_destroy_session(true);
        return null;
    }

    if (!$row || ($row['status'] ?? '') !== 'active') {
        auth_end_session('account_not_active');
        return null;
    }

    $sessionVersion = (int) ($_SESSION['sv'] ?? -1);
    if ($sessionVersion !== (int) $row['session_version']) {
        auth_end_session('session_revoked');
        return null;
    }

    $now = time();
    $created = (int) ($_SESSION['auth_created_at'] ?? 0);
    $lastActivity = (int) ($_SESSION['auth_last_activity'] ?? 0);

    if ($created <= 0 || $lastActivity <= 0) {
        auth_end_session('session_state_missing');
        return null;
    }
    if (($now - $lastActivity) > AUTH_SESSION_IDLE_TIMEOUT) {
        auth_end_session('idle_timeout');
        return null;
    }
    if (($now - $created) > AUTH_SESSION_ABSOLUTE_TIMEOUT) {
        auth_end_session('absolute_timeout');
        return null;
    }

    $_SESSION['auth_last_activity'] = $now;

    $user = [
        'id'     => (int) $row['id'],
        'name'   => (string) $row['name'],
        'email'  => (string) $row['email'],
        'role'   => (string) $row['role'],
        'avatar' => $row['avatar'] !== null ? (string) $row['avatar'] : null,
    ];

    // Snapshot untuk konsumen lama ($_SESSION['user']); DB tetap sumber kebenaran.
    $_SESSION['user'] = $user;

    return $GLOBALS['__auth_current_user_value'] = $user;
}

function is_logged_in(): bool
{
    return current_user() !== null;
}


function require_login(): void
{
    if (is_logged_in()) {
        return;
    }

    if (strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET')) === 'GET') {
        $safe = auth_safe_local_path((string) ($_SERVER['REQUEST_URI'] ?? ''));
        if ($safe !== null) {
            $_SESSION['intended_url'] = $safe;
        }
    }

    header('Location: /login.php');
    exit;
}


function require_role(string ...$roles): void
{
    require_login();

    $user = current_user();
    if ($user === null || !in_array($user['role'], $roles, true)) {
        auth_audit('authz.denied', 'denied', [
            'user_id'        => $user['id'] ?? null,
            'role'           => $user['role'] ?? null,
            'required_roles' => implode('|', $roles),
            'path'           => (string) ($_SERVER['REQUEST_URI'] ?? ''),
            'method'         => (string) ($_SERVER['REQUEST_METHOD'] ?? ''),
            'ip'             => client_ip(),
        ]);
        http_response_code(403);
        exit('403 Forbidden');
    }
}


function require_guest(): void
{
    if (is_logged_in()) {
        header('Location: /index.php');
        exit;
    }
}

/**
 * Bangun session terautentikasi untuk user yang sudah lolos verifikasi.
 *
 * @param array{id:int|string,session_version:int|string,name:string,email:string,role:string,avatar:?string} $row
 */
function auth_login_user(array $row): void
{
    session_bootstrap();

    // Regenerasi ID sebelum menulis identitas: mencegah session fixation.
    if (!session_regenerate_id(true)) {
        auth_unavailable('session_rotation_failed');
    }

    $_SESSION = [];

    $userId = (int) $row['id'];
    $_SESSION['uid'] = $userId;
    $_SESSION['sv'] = (int) $row['session_version'];
    $_SESSION['auth_created_at'] = time();
    $_SESSION['auth_last_activity'] = time();
    $_SESSION['user'] = [
        'id'     => $userId,
        'name'   => (string) $row['name'],
        'email'  => (string) $row['email'],
        'role'   => (string) $row['role'],
        'avatar' => $row['avatar'] !== null ? (string) $row['avatar'] : null,
    ];

    // Token CSRF lama tidak boleh dipakai setelah privilege berubah.
    csrf_rotate();
    auth_user_cache_reset();
}


function auth_logout_current(): void
{
    $userId = isset($_SESSION['uid']) ? (int) $_SESSION['uid'] : null;
    auth_destroy_session(true);
    auth_user_cache_reset();

    if ($userId !== null && $userId > 0) {
        auth_audit('auth.logout', 'success', ['user_id' => $userId]);
    }
}


function auth_revoke_sessions(int $userId): void
{
    app_db()->prepare(
        'UPDATE users SET session_version = session_version + 1 WHERE id = ?'
    )->execute([$userId]);
}


function auth_update_password(int $userId, string $newPassword): void
{
    if (!auth_write_password($userId, auth_password_hash($newPassword))) {
        throw new RuntimeException('User not found or password update rejected.');
    }
}


function auth_change_verified_password(array $verified, string $newPassword): bool
{
    return auth_write_password((int) $verified['id'], auth_password_hash($newPassword), $verified);
}


function auth_write_password(int $userId, string $hash, ?array $verified = null): bool
{
    $sql = 'UPDATE users
            SET password = ?, password_changed_at = NOW(), session_version = session_version + 1
            WHERE id = ?';
    $params = [$hash, $userId];
    if ($verified !== null) {
        $sql .= " AND session_version = ? AND status = 'active' AND role = ?
                  AND CAST(password AS BINARY) = CAST(? AS BINARY)";
        array_push($params, (int) $verified['session_version'], $verified['role'], $verified['password']);
    }

    $stmt = app_db()->prepare($sql);
    $stmt->execute($params);
    return $stmt->rowCount() === 1;
}


function auth_finalize_verified_login(array $verified, ?string $replacementHash): ?array
{
    $db = app_db();
    $forUpdate = (string) $db->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql' ? ' FOR UPDATE' : '';
    $db->beginTransaction();
    try {
        $stmt = $db->prepare(
            'SELECT id, name, email, password, role, avatar, status, session_version
             FROM users WHERE id = ?' . $forUpdate
        );
        $stmt->execute([(int) $verified['id']]);
        $row = $stmt->fetch();
        if (!$row || $row['status'] !== 'active' || $row['role'] !== $verified['role']
            || (int) $row['session_version'] !== (int) $verified['session_version']
            || !hash_equals($verified['password'], $row['password'])) {
            $db->rollBack();
            return null;
        }

        if ($replacementHash !== null) {
            $stmt = $db->prepare(
                "UPDATE users SET password = ?
                 WHERE id = ? AND session_version = ? AND status = 'active'
                   AND CAST(password AS BINARY) = CAST(? AS BINARY)"
            );
            $stmt->execute([$replacementHash, (int) $row['id'], (int) $verified['session_version'], $verified['password']]);
            if ($stmt->rowCount() !== 1) {
                $db->rollBack();
                return null;
            }
        }

        $db->commit();
        unset($row['password']);
        return $row;
    } catch (Throwable $e) {
        if ($db->inTransaction()) {
            $db->rollBack();
        }
        throw $e;
    }
}

function auth_touch_last_login(int $userId): void
{
    try {
        app_db()->prepare('UPDATE users SET last_login_at = NOW() WHERE id = ?')->execute([$userId]);
    } catch (PDOException $e) {
        // Tidak kritis: jangan gagalkan login hanya karena kolom audit.
        error_log('[auth] gagal memperbarui last_login_at: ' . $e->getMessage());
    }
}

/**
 * Ambil user berdasarkan email (case-insensitive melalui collation utf8mb4).
 * Melempar PDOException bila skema/DB tidak tersedia.
 */
function auth_find_user_by_email(string $email): ?array
{
    $stmt = app_db()->prepare(
        'SELECT id, name, email, password, role, avatar, status, session_version
         FROM users WHERE email = ? LIMIT 1'
    );
    $stmt->execute([$email]);
    $row = $stmt->fetch();
    return $row === false ? null : $row;
}


current_user();

