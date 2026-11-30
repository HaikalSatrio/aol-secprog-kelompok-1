<?php
/**
 * Secure password-reset tokens (Section 2).
 *
 * Security properties:
 * - 256-bit random token; only an HMAC-SHA256 hash is stored in the database.
 * - Short expiry (AUTH_PASSWORD_RESET_TTL, default 60 minutes).
 * - Single use: consumed under a row lock and marked used_at atomically.
 * - Bound to users.session_version, so changing the password (or any other
 *   session revocation) invalidates every outstanding reset token.
 * - Issuing a new token removes previous tokens for the same account.
 * - The token is never returned in an HTTP response. Development/test builds
 *   may write it to a dedicated mail log outside public/.
 */

require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/security.php';
require_once __DIR__ . '/password.php';
require_once __DIR__ . '/audit.php';
require_once __DIR__ . '/db.php';

const PASSWORD_RESET_TOKEN_BYTES = 32;

function password_reset_token_is_well_formed(mixed $token): bool
{
    return is_string($token) && preg_match('/\A[a-f0-9]{64}\z/', $token) === 1;
}

function password_reset_token_hash(string $token): string
{
    return hash_hmac('sha256', $token, AUTH_HASH_KEY);
}

function password_reset_ip_hash(string $ip): ?string
{
    $ip = trim($ip);
    return $ip === '' ? null : hash_hmac('sha256', 'pwreset|' . $ip, AUTH_HASH_KEY);
}

function password_reset_now(): string
{
    return gmdate('Y-m-d H:i:s');
}

function password_reset_expiry(): string
{
    return gmdate('Y-m-d H:i:s', time() + AUTH_PASSWORD_RESET_TTL);
}

function password_reset_for_update(PDO $pdo): string
{
    return (string) $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql' ? ' FOR UPDATE' : '';
}

/**
 * Issue a new token for an active user. Returns the plaintext token exactly
 * once; the database only receives the HMAC.
 *
 * @param array{id:int|string,email:string,session_version:int|string,status?:string} $user
 */
function password_reset_issue(PDO $pdo, array $user): string
{
    if (!isset($user['id'], $user['email'], $user['session_version'])) {
        throw new InvalidArgumentException('Incomplete user row for password reset.');
    }

    $token = bin2hex(random_bytes(PASSWORD_RESET_TOKEN_BYTES));
    $tokenHash = password_reset_token_hash($token);
    $now = password_reset_now();
    $expiresAt = password_reset_expiry();
    $ipHash = function_exists('client_ip') ? password_reset_ip_hash(client_ip()) : null;

    $pdo->beginTransaction();
    try {
        // Serialise issuance per account: only one active token may exist.
        $lock = $pdo->prepare(
            "SELECT id FROM users WHERE id = ? AND status = 'active'" . password_reset_for_update($pdo)
        );
        $lock->execute([(int) $user['id']]);
        if (!$lock->fetch()) {
            throw new RuntimeException('Account is not active.');
        }

        $pdo->prepare('DELETE FROM password_resets WHERE user_id = ?')->execute([(int) $user['id']]);

        $stmt = $pdo->prepare(
            'INSERT INTO password_resets
                (user_id, email, token_hash, session_version, expires_at, used_at, requested_ip_hash, created_at)
             VALUES (?, ?, ?, ?, ?, NULL, ?, ?)'
        );
        $stmt->execute([
            (int) $user['id'],
            (string) $user['email'],
            $tokenHash,
            (int) $user['session_version'],
            $expiresAt,
            $ipHash,
            $now,
        ]);

        $pdo->commit();
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $e;
    }

    return $token;
}

/**
 * Validate a token without consuming it. Used by the GET reset page.
 *
 * @return array{reset_id:int,user_id:int,email:string,name:string,session_version:int,expires_at:string}|null
 */
function password_reset_find(PDO $pdo, mixed $token): ?array
{
    if (!password_reset_token_is_well_formed($token)) {
        return null;
    }

    $stmt = $pdo->prepare(
        'SELECT pr.id AS reset_id, pr.user_id, pr.email AS token_email,
                pr.session_version AS token_session_version, pr.expires_at,
                u.name, u.email AS user_email, u.status, u.session_version AS user_session_version
         FROM password_resets pr
         INNER JOIN users u ON u.id = pr.user_id
         WHERE pr.token_hash = ?
           AND pr.used_at IS NULL
           AND pr.expires_at > ?
           AND u.status = \'active\'
           AND u.session_version = pr.session_version
         LIMIT 1'
    );
    $stmt->execute([password_reset_token_hash($token), password_reset_now()]);
    $row = $stmt->fetch();
    if ($row === false) {
        return null;
    }

    return [
        'reset_id'       => (int) $row['reset_id'],
        'user_id'        => (int) $row['user_id'],
        'email'          => (string) ($row['user_email'] ?? $row['token_email']),
        'name'           => (string) $row['name'],
        'session_version'=> (int) $row['user_session_version'],
        'expires_at'     => (string) $row['expires_at'],
    ];
}

/**
 * Consume a token and set a new password atomically.
 *
 * @return array{ok:bool,reason:string,user_id?:int,email?:string,errors?:string[]}
 */
function password_reset_consume(PDO $pdo, mixed $token, string $newPassword): array
{
    if (!password_reset_token_is_well_formed($token)) {
        return ['ok' => false, 'reason' => 'invalid'];
    }

    // Cheap pre-check: do not run an expensive KDF for random tokens.
    $pre = password_reset_find($pdo, $token);
    if ($pre === null) {
        return ['ok' => false, 'reason' => 'invalid'];
    }

    $errors = auth_password_policy_errors($newPassword, $pre['email'], $pre['name']);
    if ($errors !== []) {
        return ['ok' => false, 'reason' => 'policy', 'errors' => $errors];
    }

    try {
        $hash = auth_password_hash($newPassword);
    } catch (InvalidArgumentException $e) {
        return [
            'ok' => false,
            'reason' => 'policy',
            'errors' => ['Password terlalu panjang untuk diproses. Gunakan password yang lebih pendek.'],
        ];
    }

    $now = password_reset_now();
    $tokenHash = password_reset_token_hash($token);

    $pdo->beginTransaction();
    try {
        $stmt = $pdo->prepare(
            'SELECT id AS reset_id, user_id, session_version AS token_session_version
             FROM password_resets
             WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?' . password_reset_for_update($pdo)
        );
        $stmt->execute([$tokenHash, $now]);
        $reset = $stmt->fetch();
        if ($reset === false) {
            $pdo->rollBack();
            return ['ok' => false, 'reason' => 'invalid'];
        }

        $userStmt = $pdo->prepare(
            'SELECT id, email, name, status, session_version FROM users WHERE id = ?' . password_reset_for_update($pdo)
        );
        $userStmt->execute([(int) $reset['user_id']]);
        $user = $userStmt->fetch();
        if ($user === false
            || ($user['status'] ?? '') !== 'active'
            || (int) $user['session_version'] !== (int) $reset['token_session_version']) {
            $pdo->rollBack();
            return ['ok' => false, 'reason' => 'invalid'];
        }

        $update = $pdo->prepare(
            "UPDATE users
             SET password = ?, password_changed_at = ?, session_version = session_version + 1
             WHERE id = ? AND session_version = ? AND status = 'active'"
        );
        $update->execute([
            $hash,
            $now,
            (int) $user['id'],
            (int) $user['session_version'],
        ]);
        if ($update->rowCount() !== 1) {
            $pdo->rollBack();
            return ['ok' => false, 'reason' => 'invalid'];
        }

        $used = $pdo->prepare(
            'UPDATE password_resets SET used_at = ? WHERE id = ? AND used_at IS NULL'
        );
        $used->execute([$now, (int) $reset['reset_id']]);
        if ($used->rowCount() !== 1) {
            $pdo->rollBack();
            return ['ok' => false, 'reason' => 'invalid'];
        }

        // No other token may remain usable after a successful reset.
        $pdo->prepare('DELETE FROM password_resets WHERE user_id = ? AND id <> ?')
            ->execute([(int) $user['id'], (int) $reset['reset_id']]);

        $pdo->commit();

        return [
            'ok'      => true,
            'reason'  => 'reset',
            'user_id' => (int) $user['id'],
            'email'   => (string) $user['email'],
        ];
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $e;
    }
}

/**
 * Probabilistic cleanup of old/used tokens.
 */
function password_reset_purge(PDO $pdo): void
{
    if (random_int(1, 100) !== 1) {
        return;
    }

    try {
        $pdo->prepare(
            'DELETE FROM password_resets
             WHERE expires_at < ?
                OR (used_at IS NOT NULL AND used_at < ?)'
        )->execute([
            gmdate('Y-m-d H:i:s', time() - AUTH_PASSWORD_RESET_CLEANUP_RETENTION),
            gmdate('Y-m-d H:i:s', time() - AUTH_PASSWORD_RESET_CLEANUP_RETENTION),
        ]);
    } catch (Throwable $e) {
        error_log('[password_reset] cleanup failed: ' . $e->getMessage());
    }
}

/**
 * Delete outstanding tokens for an account (e.g. after a manual password
 * change). Session-version binding already invalidates them; this keeps the
 * table clean without weakening that guarantee.
 */
function password_reset_delete_for_user(PDO $pdo, int $userId): void
{
    try {
        $pdo->prepare('DELETE FROM password_resets WHERE user_id = ?')->execute([$userId]);
    } catch (Throwable $e) {
        error_log('[password_reset] delete-for-user failed: ' . $e->getMessage());
    }
}

function password_reset_url(string $token): string
{
    return app_base_url() . '/reset-password.php?token=' . rawurlencode($token);
}

function password_reset_transport(): string
{
    $transport = strtolower(trim((string) (getenv('PASSWORD_RESET_TRANSPORT') ?: '')));
    if ($transport === '') {
        return APP_ENV === 'production' ? 'mail' : 'log';
    }
    return in_array($transport, ['mail', 'log', 'none'], true) ? $transport : 'none';
}

/**
 * Resolve the development/test mail log path and refuse anything inside public/.
 */
function password_reset_mail_log_path(): ?string
{
    $path = getenv('PASSWORD_RESET_MAIL_LOG');
    if (!is_string($path) || trim($path) === '') {
        return null;
    }

    $path = trim($path);
    if (preg_match('/\A[A-Za-z]:[\\\\\/]|\A\//', $path) !== 1) {
        $path = dirname(__DIR__, 2) . '/' . $path;
    }

    $public = realpath(dirname(__DIR__, 2) . '/public');
    $real = realpath($path);
    if ($real === false) {
        $dirReal = realpath(dirname($path));
        $real = $dirReal !== false ? $dirReal . DIRECTORY_SEPARATOR . basename($path) : $path;
    }
    if ($public !== false) {
        $publicNorm = str_replace('\\', '/', $public);
        $check = str_replace('\\', '/', $real);
        if ($check === $publicNorm || str_starts_with($check, $publicNorm . '/')) {
            error_log('[password_reset] refusing to write reset tokens inside public/');
            return null;
        }
    }

    $dir = dirname($path);
    if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
        return null;
    }

    return $path;
}

/**
 * Deliver the reset link. Production uses PHP mail(); development/test can use
 * an append-only log outside the web root. The token is never written to the
 * HTTP response or to error_log.
 */
function password_reset_send_mail(string $to, string $resetUrl): bool
{
    if (filter_var($to, FILTER_VALIDATE_EMAIL) === false) {
        return false;
    }

    $transport = password_reset_transport();
    if ($transport === 'none') {
        error_log('[password_reset] transport disabled; reset link not delivered');
        return false;
    }

    if ($transport === 'log') {
        $path = password_reset_mail_log_path();
        if ($path === null) {
            error_log('[password_reset] log transport selected but PASSWORD_RESET_MAIL_LOG is missing/unsafe');
            return false;
        }

        $line = json_encode([
            'to'        => $to,
            'url'       => $resetUrl,
            'expires_in'=> AUTH_PASSWORD_RESET_TTL,
            'created_at'=> gmdate('c'),
        ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        if ($line === false) {
            return false;
        }

        $isNew = !is_file($path);
        $written = @file_put_contents($path, $line . PHP_EOL, FILE_APPEND | LOCK_EX);
        if ($written === false) {
            error_log('[password_reset] failed to write development mail log');
            return false;
        }
        if ($isNew) {
            @chmod($path, 0600);
        }
        return true;
    }

    $from = trim((string) (getenv('MAIL_FROM') ?: ''));
    if ($from !== '' && filter_var($from, FILTER_VALIDATE_EMAIL) === false) {
        $from = '';
    }

    $minutes = max(1, (int) ceil(AUTH_PASSWORD_RESET_TTL / 60));
    $subject = 'Reset password ShopSecure';
    $body = "Halo,\n\n"
        . "Kami menerima permintaan reset password untuk akun ini.\n"
        . "Tautan berikut berlaku {$minutes} menit dan hanya dapat dipakai sekali:\n\n"
        . $resetUrl . "\n\n"
        . "Jika Anda tidak meminta reset password, abaikan email ini. Password Anda tidak berubah.\n";
    $headers = "Content-Type: text/plain; charset=UTF-8\r\n"
        . "MIME-Version: 1.0\r\n"
        . ($from !== '' ? "From: {$from}\r\n" : '');

    $sent = @mail($to, $subject, $body, $headers);
    if (!$sent) {
        // Never log the URL/token here; mail transport errors are not secrets.
        error_log('[password_reset] mail transport failed');
    }
    return (bool) $sent;
}
