<?php
/**
 * Prepares the SQLite database and attack fixtures used by the HTTP (E2E) tests.
 * Uses a fresh MySQL test database with the application migrations applied.
 */

declare(strict_types=1);

$tmpDir = __DIR__ . '/../tmp';
@mkdir($tmpDir, 0777, true);
@mkdir($tmpDir . '/e2e-fixtures', 0777, true);

/** Removes a directory tree so every run starts from an empty storage area. */
function e2e_rmdir(string $path): void
{
    if (!is_dir($path)) {
        @unlink($path);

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

e2e_rmdir($tmpDir . '/e2e-storage');

$dsn = getenv('DB_DSN') ?: '';
if (!str_starts_with($dsn, 'mysql:') || !preg_match('/(?:^mysql:|;)dbname=aol_secprog_e2e(?:;|$)/', $dsn)) {
    throw new RuntimeException('Gunakan DB_DSN MySQL khusus aol_secprog_e2e.');
}
require __DIR__ . '/../../app/config/database.php';
if ((int) $pdo->query('SELECT COUNT(*) FROM users')->fetchColumn() !== 0) {
    throw new RuntimeException('Database E2E harus baru dan belum berisi seed.');
}

$users = [
    [1, 'Administrator', 'admin@shopsecure.com', 'Admin123!@#', 'admin', 'active'],
    [2, 'Official Cyber Gear Store', 'seller@shopsecure.com', 'Seller123!@#', 'seller', 'active'],
    [3, 'John Customer', 'customer@shopsecure.com', 'Customer123!@#', 'customer', 'active'],
    [4, 'Second Seller', 'seller2@shopsecure.com', 'Seller123!@#', 'seller', 'active'],
    [5, 'Suspended User', 'suspended@shopsecure.com', 'Customer123!@#', 'customer', 'suspended'],
];

$insert = $pdo->prepare('INSERT INTO users (id, name, email, password, role, status) VALUES (?, ?, ?, ?, ?, ?)');
foreach ($users as [$id, $name, $email, $password, $role, $status]) {
    $insert->execute([$id, $name, $email, password_hash($password, PASSWORD_BCRYPT), $role, $status]);
}

$pdo->exec("INSERT INTO categories (id, name, description) VALUES
    (1, 'Hardware Security Keys', 'FIDO2 keys'),
    (2, 'Cybersecurity Books', 'Books')");

$pdo->exec("INSERT INTO products (id, seller_id, category_id, name, description, price, stock) VALUES
    (10, 2, 1, 'YubiKey 5 NFC', 'Security key', 850000.00, 25),
    (11, 4, 2, 'Other Seller Product', 'Not yours', 100000.00, 3)");

// ---------------------------------------------------------------- fixtures --
$dir = $tmpDir . '/e2e-fixtures';

function e2e_png(int $width, int $height): string
{
    $image = imagecreatetruecolor($width, $height);
    imagefilledrectangle($image, 0, 0, $width, $height, imagecolorallocate($image, 20, 110, 190));
    imagestring($image, 5, 5, 5, 'ShopSecure', imagecolorallocate($image, 255, 255, 255));
    ob_start();
    imagepng($image, null, 6);
    $bytes = (string) ob_get_clean();
    imagedestroy($image);

    return $bytes;
}

function e2e_jpeg(int $width, int $height): string
{
    $image = imagecreatetruecolor($width, $height);
    imagefilledrectangle($image, 0, 0, $width, $height, imagecolorallocate($image, 200, 60, 40));
    ob_start();
    imagejpeg($image, null, 85);
    $bytes = (string) ob_get_clean();
    imagedestroy($image);

    return $bytes;
}

function e2e_png_chunk(string $type, string $data): string
{
    return pack('N', strlen($data)) . $type . $data . pack('N', crc32($type . $data));
}

file_put_contents($dir . '/avatar.jpg', e2e_jpeg(800, 600));
file_put_contents($dir . '/product.png', e2e_png(2000, 1000));
file_put_contents($dir . '/polyglot.png', e2e_png(300, 300) . '<?php echo 1; ?>');
file_put_contents($dir . '/shell.php', '<?php echo 1; ?>');
file_put_contents($dir . '/shell.jpg', '<?php echo 1; ?>');
file_put_contents($dir . '/xss.svg', '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>');
file_put_contents($dir . '/too-big.jpg', e2e_jpeg(100, 100) . str_repeat("\x00", 2 * 1024 * 1024));
file_put_contents(
    $dir . '/wide.png',
    "\x89PNG\r\n\x1a\n"
    . e2e_png_chunk('IHDR', pack('NNCCCCC', 5000, 100, 8, 6, 0, 0, 0))
    . e2e_png_chunk('IEND', '')
);

echo "E2E fixtures ready in {$dir}\n";
