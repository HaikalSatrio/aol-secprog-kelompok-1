<?php

require __DIR__ . '/../app/includes/orders.php';

$dsn = getenv('DB_DSN') ?: '';
if (!str_starts_with($dsn, 'mysql:') || !preg_match('/(?:^mysql:|;)dbname=aol_secprog_e2e(?:;|$)/', $dsn)) {
    throw new RuntimeException('Gunakan database aol_secprog_e2e dengan fixture E2E.');
}
require __DIR__ . '/../app/config/database.php';

function check_order(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function reject_order(callable $operation): void
{
    try {
        $operation();
    } catch (DomainException $error) {
        return;
    }
    throw new RuntimeException('Operasi pesanan seharusnya ditolak.');
}

$stock = fn () => (int) $pdo->query('SELECT stock FROM products WHERE id = 10')->fetchColumn();
$before = $stock();
reject_order(fn () => create_order($pdo, 3, 10, 0, 'Alamat tes', bin2hex(random_bytes(32))));
reject_order(fn () => create_order($pdo, 3, 10, $before + 1, 'Alamat tes', bin2hex(random_bytes(32))));
$key = bin2hex(random_bytes(32));
$id = create_order($pdo, 3, 10, 2, 'Alamat tes', $key);
check_order(create_order($pdo, 3, 10, 2, 'Alamat tes', $key) === $id, 'Checkout ulang harus mengembalikan pesanan yang sama.');
check_order($stock() === $before - 2, 'Stok berkurang tepat sekali.');
$stmt = $pdo->prepare('SELECT total_amount FROM orders WHERE id = ?');
$stmt->execute([$id]);
check_order($stmt->fetchColumn() === '1700000.00', 'Harga harus dihitung dari database.');
reject_order(fn () => change_order($pdo, 2, 'seller', $id, 'ship'));
change_order($pdo, 3, 'customer', $id, 'pay');
reject_order(fn () => change_order($pdo, 3, 'customer', $id, 'pay'));
reject_order(fn () => change_order($pdo, 4, 'seller', $id, 'ship'));
change_order($pdo, 2, 'seller', $id, 'ship');
change_order($pdo, 3, 'customer', $id, 'complete');
$cancel = create_order($pdo, 3, 10, 1, 'Alamat tes', bin2hex(random_bytes(32)));
change_order($pdo, 3, 'customer', $cancel, 'cancel');
reject_order(fn () => change_order($pdo, 3, 'customer', $cancel, 'cancel'));
check_order($stock() === $before - 2, 'Pembatalan mengembalikan stok tepat sekali.');

echo "Tes transaksi lulus.\n";
