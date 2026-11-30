<?php
declare(strict_types=1);

/**
 * Run against a disposable, already migrated MySQL fixture. The test creates
 * synthetic users/buckets and never deletes rows. Worker mode is internal.
 */

if (getenv('WP1_ISOLATED_TEST_DB') !== '1'
    || !in_array(getenv('WP1_DB_HOST'), ['127.0.0.1', 'localhost', '::1'], true)) {
    fwrite(STDERR, "Use a disposable loopback DB and set WP1_ISOLATED_TEST_DB=1.\n");
    exit(2);
}
foreach (['HOST', 'PORT', 'NAME', 'USER', 'PASS'] as $part) {
    $value = getenv('WP1_DB_' . $part);
    if ($value === false || $value === '') {
        throw new RuntimeException("Missing fixture setting WP1_DB_$part.");
    }
    putenv("DB_$part=$value");
}

$mode = $argv[1] ?? '';
if ($mode === '') {
    ob_start();
    $finished = false;
    register_shutdown_function(static function () use (&$finished): void {
        if (!$finished) {
            fwrite(STDERR, "Regression suite did not complete.\n");
            exit(1);
        }
    });
}

require_once __DIR__ . '/../app/includes/auth.php';
require_once __DIR__ . '/../app/includes/rate_limit.php';

if ($mode === '--reserve') {
    // Open the independent connection before announcing readiness.
    app_db();
    echo "ready\n";
    fflush(STDOUT);
    if (trim((string) fgets(STDIN)) !== 'start') {
        exit(2);
    }
    echo auth_rate_limit_reserve($argv[2], $argv[3], 3, 60) ? "denied\n" : "admitted\n";
    exit;
}

if ($mode === '--change') {
    $verified = auth_find_user_by_email($argv[2]);
    if ($verified === null || !password_verify($argv[3], $verified['password'])) {
        exit(2);
    }
    echo "ready\n";
    fflush(STDOUT);
    if (trim((string) fgets(STDIN)) !== 'start') {
        exit(2);
    }
    echo auth_change_verified_password($verified, $argv[4]) ? "committed\n" : "stale\n";
    exit;
}

$passed = 0;
$failed = 0;
function expect(string $case, bool $ok): void
{
    global $passed, $failed;
    if ($ok) {
        $passed++;
    } else {
        $failed++;
    }
    echo ($ok ? 'PASS ' : 'FAIL ') . $case . PHP_EOL;
}

function startWorker(array $args): array
{
    $process = proc_open(
        [PHP_BINARY, __FILE__, ...$args],
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => STDERR],
        $pipes
    );
    if (!is_resource($process)) {
        throw new RuntimeException('Cannot spawn regression worker.');
    }
    stream_set_timeout($pipes[1], 10);
    return [$process, $pipes];
}

function concurrentAdmission(string $scope, string $key): array
{
    $workers = [];
    $outcomes = ['admitted' => 0, 'denied' => 0];
    try {
        for ($i = 0; $i < 8; $i++) {
            $workers[] = startWorker(['--reserve', $scope, $key]);
        }
        foreach ($workers as [, $pipes]) {
            if (trim((string) fgets($pipes[1])) !== 'ready') {
                throw new RuntimeException('Worker did not reach the barrier.');
            }
        }
        foreach ($workers as [, $pipes]) {
            fwrite($pipes[0], "start\n");
        }
        foreach ($workers as [, $pipes]) {
            $outcome = trim((string) fgets($pipes[1]));
            if (!isset($outcomes[$outcome])) {
                throw new RuntimeException('Unexpected reservation outcome from worker.');
            }
            $outcomes[$outcome]++;
        }
    } finally {
        foreach ($workers as [$process, $pipes]) {
            fclose($pipes[0]);
            fclose($pipes[1]);
            proc_close($process);
        }
    }
    return $outcomes;
}

$observer = new PDO(
    sprintf('mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4', getenv('DB_HOST'), getenv('DB_PORT'), getenv('DB_NAME')),
    getenv('DB_USER'), getenv('DB_PASS'),
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false]
);
$stamp = bin2hex(random_bytes(8));
$oldPassword = 'Original fixture password ' . $stamp;
$newPassword = 'Replacement fixture password ' . $stamp;
$legacyHash = password_hash($oldPassword, PASSWORD_BCRYPT, ['cost' => 4]);
$insert = $observer->prepare('INSERT INTO users (name,email,password) VALUES (?,?,?)');
$update = $observer->prepare('UPDATE users SET session_version=session_version+1 WHERE id=?');

function fixture(string $label): array
{
    global $stamp, $legacyHash, $insert;
    $email = "$label.$stamp@wp1test.local";
    $insert->execute(['WP1 regression', $email, $legacyHash]);
    $row = auth_find_user_by_email($email);
    if ($row === null) {
        throw new RuntimeException('User fixture was not found.');
    }
    return $row;
}

$before = fixture('rehash');
expect('Legacy snapshot is valid and eligible for rehash',
    password_verify($oldPassword, $before['password']) && auth_password_needs_rehash($before['password']));
$replacementHash = auth_password_hash($oldPassword);

// Login observes A, another connection commits B, and login then finalizes A.
$externalChange = $observer->prepare(
    'UPDATE users SET password=?, session_version=session_version+1 WHERE id=?'
);
$externalChange->execute([auth_password_hash($newPassword), $before['id']]);
expect('Delayed rehash rejects pre-change credentials',
    auth_finalize_verified_login($before, $replacementHash) === null);
$after = auth_find_user_by_email($before['email']);
expect('Committed credential and version survive rehash decision',
    (int) $after['session_version'] === (int) $before['session_version'] + 1
    && password_verify($newPassword, $after['password']) && !password_verify($oldPassword, $after['password']));

$before = fixture('change');
[$changeWorker, $changePipes] = startWorker([
    '--change', $before['email'], $oldPassword, 'Different fixture password ' . $stamp,
]);
try {
    expect('Both change requests observe the same original credential before either commits',
        trim((string) fgets($changePipes[1])) === 'ready' && password_verify($oldPassword, $before['password']));
    expect('First verified password change commits', auth_change_verified_password($before, $newPassword));
    fwrite($changePipes[0], "start\n");
    expect('Second verified request cannot overwrite the committed password', trim((string) fgets($changePipes[1])) === 'stale');
} finally {
    fclose($changePipes[0]);
    fclose($changePipes[1]);
    proc_close($changeWorker);
}
$after = auth_find_user_by_email($before['email']);
expect('Exactly one version bump and the first credential remains valid',
    (int) $after['session_version'] === (int) $before['session_version'] + 1
    && password_verify($newPassword, $after['password']));

foreach ([
    'revocation' => 'session_version=session_version+1',
    'suspension' => "status='suspended'",
    'role-change' => "role='seller'",
] as $label => $mutation) {
    $before = fixture($label);
    $observer->prepare("UPDATE users SET $mutation WHERE id=?")->execute([$before['id']]);
    expect("Login finalization rejects concurrent $label", auth_finalize_verified_login($before, null) === null);
    expect("Password change rejects concurrent $label", !auth_change_verified_password($before, $newPassword));
}

$before = fixture('normal');
$final = auth_finalize_verified_login($before, $replacementHash);
$after = auth_find_user_by_email($before['email']);
expect('Eligible rehash preserves the authenticated version',
    $final !== null && !isset($final['password'])
    && (int) $final['session_version'] === (int) $before['session_version']
    && (int) $after['session_version'] === (int) $before['session_version']
    && $after['password'] === $replacementHash);
$update->execute([$before['id']]);
auth_login_user($final);
expect('Session creation after finalization never adopts the new unverified version',
    (int) $_SESSION['sv'] === (int) $before['session_version']);
expect('Session issued from the old version is rejected on next validation', current_user() === null);

$before = fixture('reset');
app_db()->beginTransaction();
try {
    auth_update_password((int) $before['id'], $newPassword);
    $inTransaction = auth_find_user_by_email($before['email']);
    expect('WP2 two-argument reset updates password and version in the calling transaction',
        password_verify($newPassword, $inTransaction['password'])
        && (int) $inTransaction['session_version'] === (int) $before['session_version'] + 1);
} finally {
    app_db()->rollBack();
}
$after = auth_find_user_by_email($before['email']);
expect('Rollback restores previous password and session version',
    $before['password'] === $after['password'] && $before['session_version'] === $after['session_version']);

foreach (['account', 'ip', 'register', 'pwchange'] as $scope) {
    $outcomes = concurrentAdmission($scope, $stamp);
    $bucket = auth_rate_limit_status($scope, $stamp, 60);
    expect("$scope concurrency consumes exactly three slots from eight independent connections",
        $outcomes === ['admitted' => 3, 'denied' => 5] && $bucket === ['count' => 3, 'expired' => false]);
    expect("$scope saturation preserves the counter until rollover",
        auth_rate_limit_reserve($scope, $stamp, 3, 60) && auth_rate_limit_status($scope, $stamp, 60)['count'] === 3);
    $observer->prepare(
        'UPDATE login_attempts SET window_started_at=NOW()-INTERVAL 61 SECOND WHERE scope=? AND identifier_hash=?'
    )->execute([$scope, auth_rate_limit_identifier($scope, $stamp)]);
    expect("$scope rollover starts the next window at one admitted attempt",
        !auth_rate_limit_reserve($scope, $stamp, 3, 60)
        && auth_rate_limit_status($scope, $stamp, 60) === ['count' => 1, 'expired' => false]);
}

expect('Valid encoded local query is preserved', auth_safe_local_path('/views/seller/edit.php?id=10&view=a%20b')
    === '/views/seller/edit.php?id=10&view=a%20b');
foreach (['https://example.invalid/', '//example.invalid/', '/%2fexample.invalid/', '/%255cexample.invalid/',
          '/views/%2e%2e/profile.php', '/index.php?x=%0d%0a', '/index.php?x=%q1'] as $path) {
    expect('Unsafe or malformed destination rejected ' . $path, auth_safe_local_path($path) === null);
}
$_SERVER['REMOTE_ADDR'] = '::ffff:192.0.2.8';
$_SERVER['HTTP_X_FORWARDED_FOR'] = '198.51.100.1';
$_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https';
expect('Untrusted peer headers are ignored and mapped IPv4 is canonicalized',
    client_ip() === '192.0.2.8' && !auth_request_is_https());

echo "TOTAL: $passed PASS, $failed FAIL\n";
$finished = true;
exit($failed > 0 ? 1 : 0);
