<?php
/**
 * Minimal test harness (no Composer/PHPUnit needed).
 *
 * Run:  php tests/run.php
 *
 * Everything is written to tests/tmp/ and removed again at start/end.
 */

declare(strict_types=1);

const PROJECT_ROOT = __DIR__ . '/..';
const TEST_TMP     = __DIR__ . '/tmp';
const FIXTURES     = TEST_TMP . '/fixtures';

// Uploads during tests go to tests/tmp/storage instead of the real storage/ dir.
@mkdir(TEST_TMP, 0777, true);
@mkdir(FIXTURES, 0777, true);
putenv('UPLOAD_STORAGE_PATH=' . realpath(TEST_TMP) . '/storage');

require_once PROJECT_ROOT . '/app/includes/upload.php';
require_once PROJECT_ROOT . '/app/includes/profile_service.php';

$GLOBALS['test_results'] = ['pass' => 0, 'fail' => 0, 'failures' => []];

function test(string $name, callable $fn): void
{
    try {
        $fn();
        $GLOBALS['test_results']['pass']++;
        echo "  [PASS] {$name}\n";
    } catch (Throwable $e) {
        $GLOBALS['test_results']['fail']++;
        $GLOBALS['test_results']['failures'][] = $name . ': ' . $e->getMessage();
        echo "  [FAIL] {$name}\n         -> {$e->getMessage()}\n";
    }
}

function ok(bool $condition, string $message = 'assertion failed'): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function same(mixed $expected, mixed $actual, string $message = ''): void
{
    if ($expected !== $actual) {
        $detail = $message !== '' ? $message . ' ' : '';
        throw new RuntimeException($detail . 'expected ' . var_export($expected, true) . ', got ' . var_export($actual, true));
    }
}

function contains(string $needle, string $haystack, string $message = ''): void
{
    if (!str_contains($haystack, $needle)) {
        throw new RuntimeException(($message !== '' ? $message . ' ' : '') . 'missing "' . $needle . '" in: ' . substr($haystack, 0, 200));
    }
}

/** @param class-string<Throwable> $class */
function throws(string $class, callable $fn, string $message = ''): Throwable
{
    try {
        $fn();
    } catch (Throwable $e) {
        if ($e instanceof $class) {
            return $e;
        }
        throw new RuntimeException(($message !== '' ? $message . ' ' : '') . 'expected ' . $class . ', got ' . $e::class . ': ' . $e->getMessage());
    }

    throw new RuntimeException(($message !== '' ? $message . ' ' : '') . 'expected ' . $class . ' but nothing was thrown');
}

function fresh_dir(string $path): void
{
    if (!is_dir($path)) {
        return;
    }

    $items = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($path, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );

    foreach ($items as $item) {
        $item->isDir() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
    }

    @rmdir($path);
}

/** Writes a fixture file and returns its absolute path. */
function fixture(string $name, string $bytes): string
{
    $path = FIXTURES . '/' . $name;
    file_put_contents($path, $bytes);

    return $path;
}

/** @return array{0: int, 1: int} */
function gd_size(string $path): array
{
    $info = getimagesize($path);
    if (!is_array($info)) {
        throw new RuntimeException('fixture is not a valid image: ' . $path);
    }

    return [(int) $info[0], (int) $info[1]];
}

/** Encode a GD image to bytes in the requested format. */
function gd_bytes(string $format, int $width, int $height): string
{
    $image = imagecreatetruecolor($width, $height);
    imagealphablending($image, false);
    imagesavealpha($image, true);
    $bg = imagecolorallocatealpha($image, 30, 120, 200, 0);
    imagefilledrectangle($image, 0, 0, $width, $height, $bg);
    $fg = imagecolorallocate($image, 255, 255, 255);
    imagestring($image, 5, 5, 5, 'ShopSecure', $fg);

    ob_start();
    match ($format) {
        'webp'  => imagewebp($image, null, 85),
        'jpeg'  => imagejpeg($image, null, 85),
        default => imagepng($image, null, 6),
    };
    $bytes = (string) ob_get_clean();

    imagedestroy($image);

    return $bytes;
}

function test_pdo(): PDO
{
    $pdo = new PDO('sqlite::memory:');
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
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    ');
    $pdo->exec('
        CREATE TABLE products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            seller_id INTEGER NOT NULL,
            category_id INTEGER NULL,
            name TEXT NOT NULL,
            description TEXT NULL,
            price REAL NOT NULL,
            stock INTEGER NOT NULL DEFAULT 0,
            image TEXT NULL
        )
    ');

    $insert = $pdo->prepare('INSERT INTO users (id, name, email, password, role, status) VALUES (?, ?, ?, ?, ?, ?)');
    $insert->execute([1, 'John Customer', 'customer@shopsecure.com', 'hash', 'customer', 'active']);
    $insert->execute([2, 'Administrator', 'admin@shopsecure.com', 'hash', 'admin', 'active']);
    $insert->execute([3, 'Suspended User', 'suspended@shopsecure.com', 'hash', 'customer', 'suspended']);

    $pdo->exec('INSERT INTO products (id, seller_id, name, price, stock) VALUES (10, 2, "Key", 1000, 5)');

    return $pdo;
}
