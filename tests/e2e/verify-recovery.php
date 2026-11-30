<?php
/**
 * Database assertions after the Section 2 HTTP tests.
 */

declare(strict_types=1);

$results = ['pass' => 0, 'fail' => 0, 'failures' => []];

function check(string $name, bool $condition, string $detail = ''): void
{
    global $results;
    if ($condition) {
        $results['pass']++;
        echo "  [PASS] {$name}\n";
        return;
    }
    $results['fail']++;
    $results['failures'][] = $name . ($detail !== '' ? ': ' . $detail : '');
    echo "  [FAIL] {$name}" . ($detail !== '' ? " -> {$detail}" : '') . "\n";
}

$tmp = __DIR__ . '/../tmp';
$fixtures = json_decode((string) @file_get_contents($tmp . '/e2e-recovery-fixtures.json'), true);
if (!is_array($fixtures)) {
    fwrite(STDERR, "fixtures missing\n");
    exit(1);
}

$pdo = new PDO('sqlite:' . $tmp . '/recovery.sqlite');
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);

$key = getenv('AUTH_HASH_KEY') ?: 'shopsecure-auth-rate-limit';
$token = '';
$log = (string) @file_get_contents($tmp . '/recovery-mail.log');
foreach (array_filter(explode(PHP_EOL, $log)) as $line) {
    $entry = json_decode($line, true);
    if (!is_array($entry) || ($entry['to'] ?? '') !== ($fixtures['active_email'] ?? '')) {
        continue;
    }
    $query = parse_url((string) ($entry['url'] ?? ''), PHP_URL_QUERY);
    parse_str((string) $query, $params);
    if (isset($params['token']) && is_string($params['token'])) {
        $token = $params['token'];
    }
}

echo "\n== Database state after the recovery flow ==\n";

check('reset token was delivered to the development mail log', preg_match('/\A[a-f0-9]{64}\z/', $token) === 1, $token);

$hash = hash_hmac('sha256', $token, $key);
$rows = $pdo->query('SELECT * FROM password_resets ORDER BY id')->fetchAll();
$tokenRow = null;
foreach ($rows as $row) {
    if (hash_equals((string) $row['token_hash'], $hash)) {
        $tokenRow = $row;
    }
}

check('token hash exists in the database', $tokenRow !== null);
if ($tokenRow !== null) {
    check('plaintext token is not stored', $tokenRow['token_hash'] !== $token);
    check('token hash is 64 hex characters', preg_match('/\A[a-f0-9]{64}\z/', (string) $tokenRow['token_hash']) === 1);
    check('token is marked used (single use)', $tokenRow['used_at'] !== null, (string) $tokenRow['used_at']);
    check('token belongs to the active user', (int) $tokenRow['user_id'] === 1, (string) $tokenRow['user_id']);
    check('token retains its issuing session_version', (int) $tokenRow['session_version'] === 0, (string) $tokenRow['session_version']);
}

$user = $pdo->query('SELECT * FROM users WHERE id = 1')->fetch();
check('active user password was changed', $user !== false && password_verify((string) $fixtures['active_new_password'], (string) $user['password']));
check('old password no longer verifies', $user !== false && !password_verify((string) $fixtures['active_initial_password'], (string) $user['password']));
check('session_version was incremented', $user !== false && (int) $user['session_version'] === 1, (string) ($user['session_version'] ?? ''));
check('password_changed_at was recorded', $user !== false && $user['password_changed_at'] !== null);

check('only one reset token remains for the active user', count(array_filter(
    $rows,
    static fn (array $row): bool => (int) $row['user_id'] === 1
)) === 1);

$expiredHash = hash_hmac('sha256', (string) ($fixtures['expired_token'] ?? ''), $key);
$expired = null;
foreach ($rows as $row) {
    if (hash_equals((string) $row['token_hash'], $expiredHash)) {
        $expired = $row;
    }
}
check('expired token was never consumed', $expired !== null && $expired['used_at'] === null && (int) $expired['user_id'] === 4);

$suspendedRows = array_filter($rows, static fn (array $row): bool => (int) $row['user_id'] === 3);
check('no token was issued for the suspended account', $suspendedRows === []);

echo "\n" . '=' . str_repeat('=', 40) . "\n";
$total = $results['pass'] + $results['fail'];
if ($results['fail'] > 0) {
    echo "DB RESULT: {$results['pass']}/{$total} passed, {$results['fail']} FAILED\n";
    foreach ($results['failures'] as $failure) {
        echo " - {$failure}\n";
    }
    exit(1);
}
echo "DB RESULT: {$results['pass']}/{$total} passed - all green\n";
exit(0);
