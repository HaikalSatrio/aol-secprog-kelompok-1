<?php
/**
 * Database Connection Configuration (Secure PDO)
 *
 * Security features:
 * 1. Strict exception mode (PDO::ERRMODE_EXCEPTION).
 * 2. Disabled emulated prepares to enforce server-side prepared statements.
 * 3. utf8mb4 to avoid multibyte-truncation SQL injection.
 * 4. No credentials in source code: values come from the environment/.env.
 * 5. Multi-statements and LOCAL INFILE are disabled for MySQL.
 * 6. Connection errors are logged privately; clients receive a generic 503.
 */

require_once __DIR__ . '/app.php';

$dbHost = getenv('DB_HOST') ?: '127.0.0.1';
$dbPort = getenv('DB_PORT') ?: '3306';
$dbName = getenv('DB_NAME') ?: 'aol_secprog';
// XAMPP's local MariaDB commonly uses root with no password. Docker overrides
// these values through the DB_USER and DB_PASS environment variables.
$dbUser = getenv('DB_USER');
$dbUser = $dbUser === false ? 'root' : $dbUser;
$dbPass = getenv('DB_PASS');
$dbPass = $dbPass === false ? '' : $dbPass;

$dsn = "mysql:host={$dbHost};port={$dbPort};dbname={$dbName};charset=utf8mb4";

// Optional full DSN override (e.g. sqlite::memory: in the automated tests).
// Docker/MySQL deployments never set DB_DSN, so behaviour there is unchanged.
$dsnOverride = getenv('DB_DSN');
if (is_string($dsnOverride) && $dsnOverride !== '') {
    $dsn    = $dsnOverride;
    $dbUser = getenv('DB_USER');
    $dbPass = getenv('DB_PASS');
    $dbUser = $dbUser === false ? null : $dbUser;
    $dbPass = $dbPass === false ? null : $dbPass;
}

$options = [
    PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    PDO::ATTR_EMULATE_PREPARES   => false,
    PDO::ATTR_PERSISTENT         => false,
    PDO::ATTR_STRINGIFY_FETCHES  => false,
];

if (str_starts_with($dsn, 'mysql:')) {
    if (defined('PDO::MYSQL_ATTR_MULTI_STATEMENTS')) {
        $options[PDO::MYSQL_ATTR_MULTI_STATEMENTS] = false;
    }
    if (defined('PDO::MYSQL_ATTR_LOCAL_INFILE')) {
        $options[PDO::MYSQL_ATTR_LOCAL_INFILE] = false;
    }
}

try {
    $pdo = new PDO($dsn, $dbUser, $dbPass, $options);
} catch (PDOException $e) {
    // Never echo DSN/credentials/stack traces to the client.
    if (PHP_SAPI === 'cli') {
        throw $e;
    }
    app_fail('Layanan sedang tidak tersedia. Silakan coba lagi nanti.', 503, $e);
}
