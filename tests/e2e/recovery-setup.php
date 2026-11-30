<?php
/**
 * Prepares the SQLite database and fixtures for the Section 2 HTTP tests.
 * Local verification only; production keeps using MySQL/Docker.
 */

declare(strict_types=1);

$tmpDir = __DIR__ . '/../tmp';
@mkdir($tmpDir, 0777, true);

$dbPath = $tmpDir . '/recovery.sqlite';
$fixturesPath = $tmpDir . '/e2e-recovery-fixtures.json';
$mailLog = $tmpDir . '/recovery-mail.log';
@unlink($dbPath);
@unlink($fixturesPath);
@unlink($mailLog);

$pdo = new PDO('sqlite:' . $dbPath);
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);

$pdo->exec('
CREATE TABLE users (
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
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
)');

// public/index.php renders the catalog, so the session checks need a products
// table even though the recovery flow itself does not touch products.
$pdo->exec('
CREATE TABLE products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    seller_id INTEGER NOT NULL,
    category_id INTEGER NULL,
    name TEXT NOT NULL,
    description TEXT NULL,
    price REAL NOT NULL,
    stock INTEGER NOT NULL DEFAULT 0,
    image TEXT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
)');
$pdo->exec("INSERT INTO products (id, seller_id, name, price, stock) VALUES (1, 2, 'Recovery Test Product', 1000, 5)");

$pdo->exec('
CREATE TABLE password_resets (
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

$hash = password_hash('Initial-Recovery-Pass-1', PASSWORD_BCRYPT, ['cost' => 4]);
$insert = $pdo->prepare(
    'INSERT INTO users (id, name, email, password, role, status, session_version)
     VALUES (?, ?, ?, ?, ?, ?, 0)'
);
$insert->execute([1, 'Alice Recovery', 'alice.recovery@shopsecure.com', $hash, 'customer', 'active']);
$insert->execute([2, 'Bob Recovery', 'bob.recovery@shopsecure.com', $hash, 'customer', 'active']);
$insert->execute([3, 'Suspended Recovery', 'suspended.recovery@shopsecure.com', $hash, 'customer', 'suspended']);
$insert->execute([4, 'Expired Recovery', 'expired.recovery@shopsecure.com', $hash, 'customer', 'active']);

$key = getenv('AUTH_HASH_KEY') ?: 'shopsecure-auth-rate-limit';

// Expired token for Bob (never returned by any HTTP response).
$expiredToken = bin2hex(random_bytes(32));
$expiredHash = hash_hmac('sha256', $expiredToken, $key);
$pdo->prepare(
    'INSERT INTO password_resets
        (user_id, email, token_hash, session_version, expires_at, used_at, requested_ip_hash, created_at)
     VALUES (?, ?, ?, 0, ?, NULL, ?, ?)'
)->execute([
    4,
    'expired.recovery@shopsecure.com',
    $expiredHash,
    gmdate('Y-m-d H:i:s', time() - 120),
    hash_hmac('sha256', 'pwreset|127.0.0.1', $key),
    gmdate('Y-m-d H:i:s', time() - 7200),
]);

$fixtures = [
    'active_email'            => 'alice.recovery@shopsecure.com',
    'active_initial_password' => 'Initial-Recovery-Pass-1',
    'active_new_password'     => 'quiet-meadow-lantern-42x',
    'other_email'             => 'bob.recovery@shopsecure.com',
    'suspended_email'         => 'suspended.recovery@shopsecure.com',
    'expired_token'           => $expiredToken,
    'mail_log'                => $mailLog,
];
file_put_contents($fixturesPath, json_encode($fixtures, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

echo "Recovery fixtures ready in {$fixturesPath}\n";
echo "SQLite DB: {$dbPath}\n";
