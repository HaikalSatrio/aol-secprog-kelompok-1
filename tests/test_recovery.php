<?php
/**
 * Section 2 unit tests: password-reset tokens, expiry, single-use,
 * session revocation, header policy and configuration hygiene.
 *
 * Runs on SQLite (no MySQL server required). Rate limiting itself is exercised
 * by the MySQL integration/E2E suite because login_attempts uses an UPSERT.
 */

declare(strict_types=1);

// Keep the KDF cheap for tests, but exercise the real functions.
putenv('APP_ENV=test');
putenv('APP_DEBUG=0');
putenv('APP_URL=http://localhost');
putenv('APP_ALLOWED_HOSTS=localhost');
putenv('DB_DSN=sqlite::memory:');
putenv('DB_USER=');
putenv('DB_PASS=');
putenv('AUTH_FORCE_BCRYPT=1');
putenv('AUTH_BCRYPT_COST=4');
putenv('AUTH_HASH_KEY=test-only-hmac-key-0123456789abcdef');
putenv('PASSWORD_RESET_TRANSPORT=log');
putenv('PASSWORD_RESET_MAIL_LOG=' . TEST_TMP . '/recovery-mail.log');

require_once PROJECT_ROOT . '/app/includes/password_reset.php';
require_once PROJECT_ROOT . '/app/includes/http_security.php';
require_once PROJECT_ROOT . '/app/includes/rate_limit.php';

const RECOVERY_INITIAL_PASSWORD = 'Initial-Password-123';
const RECOVERY_STRONG_PASSWORD  = 'quiet-meadow-lantern-42x';
const RECOVERY_OTHER_PASSWORD   = 'bright-orbit-canyon-77q';

function recovery_pdo(): PDO
{
    static $ready = false;
    $pdo = app_db();

    if (!$ready) {
        $pdo->exec('CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT "customer",
            avatar TEXT NULL,
            phone TEXT NULL,
            bio TEXT NULL,
            status TEXT NOT NULL DEFAULT "active",
            session_version INTEGER NOT NULL DEFAULT 0,
            password_changed_at TEXT NULL,
            last_login_at TEXT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )');
        $pdo->exec('CREATE TABLE IF NOT EXISTS password_resets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            email TEXT NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            session_version INTEGER NOT NULL DEFAULT 0,
            expires_at TEXT NOT NULL,
            used_at TEXT NULL,
            requested_ip_hash TEXT NULL,
            created_at TEXT NOT NULL
        )');
        $ready = true;
    }

    return $pdo;
}

function recovery_seed(): void
{
    $pdo = recovery_pdo();
    $pdo->exec('DELETE FROM password_resets');
    $pdo->exec('DELETE FROM users');

    $hash = password_hash(RECOVERY_INITIAL_PASSWORD, PASSWORD_BCRYPT, ['cost' => 4]);
    $insert = $pdo->prepare(
        'INSERT INTO users (id, name, email, password, role, status, session_version)
         VALUES (?, ?, ?, ?, ?, ?, 0)'
    );
    $insert->execute([1, 'Alice Example', 'alice@example.com', $hash, 'customer', 'active']);
    $insert->execute([2, 'Bob Example', 'bob@example.com', $hash, 'customer', 'active']);
    $insert->execute([3, 'Suspended Example', 'suspended@example.com', $hash, 'customer', 'suspended']);
}

function recovery_user(int $id): array
{
    $stmt = recovery_pdo()->prepare('SELECT * FROM users WHERE id = ?');
    $stmt->execute([$id]);
    $row = $stmt->fetch();
    if ($row === false) {
        throw new RuntimeException('user fixture missing');
    }
    return $row;
}

function recovery_test(string $name, callable $fn): void
{
    test($name, static function () use ($fn): void {
        recovery_seed();
        $fn();
    });
}

recovery_test('token format is 32 random bytes as 64 lowercase hex', function (): void {
    $token = bin2hex(random_bytes(32));
    ok(password_reset_token_is_well_formed($token));
    same(64, strlen($token));
    ok(preg_match('/\A[a-f0-9]{64}\z/', $token) === 1);
    ok(!password_reset_token_is_well_formed('abc'));
    ok(!password_reset_token_is_well_formed(strtoupper($token)));
    ok(!password_reset_token_is_well_formed(['x']));
});

recovery_test('only an HMAC of the token is stored', function (): void {
    $token = password_reset_issue(recovery_pdo(), recovery_user(1));
    $row = recovery_pdo()->query('SELECT token_hash FROM password_resets')->fetch();

    ok($row !== false);
    ok($row['token_hash'] !== $token);
    same(password_reset_token_hash($token), $row['token_hash']);
    same(64, strlen($row['token_hash']));
});

recovery_test('issued token is bound to the user session_version and expires', function (): void {
    $token = password_reset_issue(recovery_pdo(), recovery_user(1));
    $row = recovery_pdo()->query('SELECT * FROM password_resets')->fetch();

    ok($row !== false);
    same(1, (int) $row['user_id']);
    same(0, (int) $row['session_version']);
    ok($row['expires_at'] > password_reset_now());
    ok($row['used_at'] === null);
    ok($row['requested_ip_hash'] !== null);
    ok(password_reset_find(recovery_pdo(), $token) !== null);
});

recovery_test('a new request invalidates the previous token', function (): void {
    $pdo = recovery_pdo();
    $first = password_reset_issue($pdo, recovery_user(1));
    $second = password_reset_issue($pdo, recovery_user(1));

    ok(password_reset_find($pdo, $first) === null);
    ok(password_reset_find($pdo, $second) !== null);
    same(1, (int) $pdo->query('SELECT COUNT(*) FROM password_resets')->fetchColumn());
});

recovery_test('unknown, malformed and tampered tokens are rejected', function (): void {
    $pdo = recovery_pdo();
    $token = password_reset_issue($pdo, recovery_user(1));

    ok(password_reset_find($pdo, str_repeat('a', 64)) === null);
    ok(password_reset_find($pdo, 'not-a-token') === null);
    $tampered = ($token[0] === 'a' ? 'b' : 'a') . substr($token, 1);
    ok(password_reset_find($pdo, $tampered) === null);
});

recovery_test('expired tokens are rejected', function (): void {
    $pdo = recovery_pdo();
    $token = password_reset_issue($pdo, recovery_user(1));
    $pdo->prepare('UPDATE password_resets SET expires_at = ? WHERE user_id = 1')
        ->execute([gmdate('Y-m-d H:i:s', time() - 60)]);

    ok(password_reset_find($pdo, $token) === null);
    $result = password_reset_consume($pdo, $token, RECOVERY_STRONG_PASSWORD);
    ok(!$result['ok']);
    same(0, (int) $pdo->query('SELECT COUNT(*) FROM password_resets WHERE used_at IS NOT NULL')->fetchColumn());
});

recovery_test('a token is single-use and updates password + session_version', function (): void {
    $pdo = recovery_pdo();
    $token = password_reset_issue($pdo, recovery_user(1));

    $result = password_reset_consume($pdo, $token, RECOVERY_STRONG_PASSWORD);
    ok($result['ok']);
    same(1, (int) $result['user_id']);

    $user = recovery_user(1);
    ok(password_verify(RECOVERY_STRONG_PASSWORD, $user['password']));
    same(1, (int) $user['session_version']);
    ok($user['password_changed_at'] !== null);

    $used = $pdo->query('SELECT used_at FROM password_resets WHERE user_id = 1')->fetch();
    ok($used !== false && $used['used_at'] !== null);

    // Replay fails and does not change the password again.
    $replay = password_reset_consume($pdo, $token, RECOVERY_OTHER_PASSWORD);
    ok(!$replay['ok']);
    ok(password_verify(RECOVERY_STRONG_PASSWORD, recovery_user(1)['password']));
});

recovery_test('a weak password is rejected without consuming the token', function (): void {
    $pdo = recovery_pdo();
    $token = password_reset_issue($pdo, recovery_user(1));

    $result = password_reset_consume($pdo, $token, 'short');
    same(false, $result['ok']);
    same('policy', $result['reason']);
    ok(password_reset_find($pdo, $token) !== null);
    same(0, (int) $pdo->query('SELECT COUNT(*) FROM password_resets WHERE used_at IS NOT NULL')->fetchColumn());
});

recovery_test('changing the password/session_version invalidates old tokens', function (): void {
    $pdo = recovery_pdo();
    $token = password_reset_issue($pdo, recovery_user(1));

    $pdo->exec('UPDATE users SET session_version = session_version + 1 WHERE id = 1');

    ok(password_reset_find($pdo, $token) === null);
    $result = password_reset_consume($pdo, $token, RECOVERY_STRONG_PASSWORD);
    ok(!$result['ok']);
});

recovery_test('suspended accounts cannot use a reset token', function (): void {
    $pdo = recovery_pdo();
    // Issue while active, then suspend.
    $token = password_reset_issue($pdo, recovery_user(1));
    $pdo->exec("UPDATE users SET status = 'suspended' WHERE id = 1");

    ok(password_reset_find($pdo, $token) === null);
    $result = password_reset_consume($pdo, $token, RECOVERY_STRONG_PASSWORD);
    ok(!$result['ok']);
});

recovery_test('a token only changes its own account', function (): void {
    $pdo = recovery_pdo();
    $bobBefore = recovery_user(2)['password'];
    $token = password_reset_issue($pdo, recovery_user(1));

    $result = password_reset_consume($pdo, $token, RECOVERY_STRONG_PASSWORD);
    ok($result['ok']);
    same($bobBefore, recovery_user(2)['password']);
    same(0, (int) recovery_user(2)['session_version']);
});

recovery_test('development mail log is outside public and contains the token', function (): void {
    $log = TEST_TMP . '/recovery-mail.log';
    @unlink($log);
    putenv('PASSWORD_RESET_TRANSPORT=log');
    putenv('PASSWORD_RESET_MAIL_LOG=' . $log);

    $token = password_reset_issue(recovery_pdo(), recovery_user(1));
    ok(password_reset_send_mail('alice@example.com', password_reset_url($token)));

    $contents = (string) @file_get_contents($log);
    contains($token, $contents);
    contains('alice@example.com', $contents);

    // Writing tokens into the web root must be refused.
    putenv('PASSWORD_RESET_MAIL_LOG=' . PROJECT_ROOT . '/public/recovery-mail.log');
    same(null, password_reset_mail_log_path());
    putenv('PASSWORD_RESET_MAIL_LOG=' . $log);
});

recovery_test('rate-limit identifiers are pseudonymous and scoped', function (): void {
    $email = 'alice@example.com';
    $account = auth_rate_limit_identifier('pwreset-acct', $email);
    $ip = auth_rate_limit_identifier('pwreset-ip', $email);

    ok($account !== $email);
    same(64, strlen($account));
    same($account, auth_rate_limit_identifier('pwreset-acct', $email));
    ok($account !== $ip);
});

recovery_test('default CSP uses a nonce and blocks objects/frames', function (): void {
    $csp = http_security_default_csp();
    contains("script-src 'self' 'nonce-", $csp);
    contains("object-src 'none'", $csp);
    contains("frame-ancestors 'none'", $csp);
    ok(preg_match('/nonce-[A-Za-z0-9+\/=]{10,}/', $csp) === 1);
    same(csp_nonce(), csp_nonce());
});

recovery_test('APP_URL normalisation rejects dangerous/credential URLs', function (): void {
    same('https://example.com', app_normalize_url('https://example.com/'));
    same('https://example.com/app', app_normalize_url('https://example.com/app/'));
    same('', app_normalize_url('javascript:alert(1)'));
    same('', app_normalize_url('https://user:pass@example.com'));
    same('', app_normalize_url('//evil.example'));
    same('', app_normalize_url('ftp://example.com'));
});

recovery_test('production config has no hardcoded Docker secrets', function (): void {
    $compose = (string) @file_get_contents(PROJECT_ROOT . '/docker-compose.yml');
    ok($compose !== '');
    ok(!str_contains($compose, 'secprog_pass123'));
    ok(!str_contains($compose, 'root_password_123'));
    ok(str_contains($compose, 'no-new-privileges:true'));

    $htaccess = (string) @file_get_contents(PROJECT_ROOT . '/.htaccess');
    ok($htaccess !== '');
    ok(str_contains($htaccess, '\.env'));
    ok(str_contains($htaccess, 'database'));
    ok(str_contains($htaccess, 'storage'));
});
