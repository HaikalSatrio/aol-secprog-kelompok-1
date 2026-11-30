<?php
/**
 * Database / storage assertions that run after the HTTP tests.
 * Proves that rejected uploads wrote nothing and that no other account changed.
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

$pdo = new PDO('sqlite:' . __DIR__ . '/../tmp/e2e.sqlite');
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

$users = [];
foreach ($pdo->query('SELECT * FROM users') as $row) {
    $users[(int) $row['id']] = $row;
}

echo "\n== Database state after the attacks ==\n";

check('own profile name updated', $users[3]['name'] === 'Budi E2E', (string) $users[3]['name']);
check('own phone updated', $users[3]['phone'] === '+62 812-0000-1111', (string) $users[3]['phone']);
check('role escalation via profile form ignored', $users[3]['role'] === 'customer', (string) $users[3]['role']);
check('status change via profile form ignored', $users[3]['status'] === 'active', (string) $users[3]['status']);
check('email change via profile form ignored', $users[3]['email'] === 'customer@shopsecure.com', (string) $users[3]['email']);

check('admin account untouched', $users[1]['name'] === 'Administrator' && $users[1]['role'] === 'admin' && $users[1]['email'] === 'admin@shopsecure.com');
check('second seller untouched', $users[2]['name'] === 'Official Cyber Gear Store' && $users[2]['role'] === 'seller');
check('second seller has no avatar', ($users[2]['avatar'] ?? null) === null, (string) ($users[2]['avatar'] ?? 'null'));
check('victim seller 4 untouched', $users[4]['name'] === 'Second Seller');

$product = $pdo->query('SELECT image FROM products WHERE id = 10')->fetch();
check('own product has an image', is_string($product['image']) && $product['image'] !== '');
$foreignProduct = $pdo->query('SELECT image FROM products WHERE id = 11')->fetch();
check('other seller product has no image', ($foreignProduct['image'] ?? null) === null, (string) ($foreignProduct['image'] ?? 'null'));

echo "\n== Storage directory ==\n";

$storage = __DIR__ . '/../tmp/e2e-storage';
$avatars  = glob($storage . '/avatars/*') ?: [];
$products = glob($storage . '/products/*') ?: [];

// Two successful avatar uploads happened, but the second one replaces the first
// and the old file is deleted, so exactly one avatar may remain.
check('exactly 1 avatar file remains after the replacement', count($avatars) === 1, implode(', ', array_map('basename', $avatars)));
check('exactly 1 accepted product image was stored', count($products) === 1, implode(', ', array_map('basename', $products)));

$allFiles = array_merge($avatars, $products);
$badNames  = [];
$badContent = [];

foreach ($allFiles as $file) {
    if (preg_match('/\A[a-f0-9]{32}\.(?:webp|png|jpg)\z/', basename($file)) !== 1) {
        $badNames[] = basename($file);
    }

    $bytes = (string) file_get_contents($file);

    // A stored image must be a real image and must not carry executable code.
    if (str_contains($bytes, '<?php') || str_contains($bytes, '<script')) {
        $badContent[] = basename($file);
    }

    if (mime_content_type($file) === false || !str_starts_with((string) mime_content_type($file), 'image/')) {
        $badContent[] = basename($file) . ' (' . (string) mime_content_type($file) . ')';
    }
}

check('every stored filename matches the random pattern', $badNames === [], implode(', ', $badNames));
check('no stored file contains PHP/script code', $badContent === [], implode(', ', $badContent));

$recursive = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($storage, FilesystemIterator::SKIP_DOTS));
$executable = [];
foreach ($recursive as $file) {
    if (preg_match('/\.(php|phtml|phar|sh|cgi|py|js)$/i', $file->getFilename()) === 1) {
        $executable[] = $file->getPathname();
    }
}
check('no executable file exists in the storage tree', $executable === [], implode(', ', $executable));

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
