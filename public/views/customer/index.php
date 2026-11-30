<?php
// Customer Dashboard
require_once __DIR__ . '/../../../app/includes/auth.php';
require_once __DIR__ . '/../../../app/includes/security.php';

require_role('customer');

$user = current_user();

$stmt = app_db()->prepare('SELECT id, total_amount, status FROM orders WHERE customer_id = ? ORDER BY id DESC');
$stmt->execute([(int) $_SESSION['user']['id']]);
$orders = $stmt->fetchAll();
$message = $_SESSION['order_message'] ?? '';
unset($_SESSION['order_message']);
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Pesanan saya</title>
</head>
<body>
    <h1>Pesanan saya</h1>
    <p>Halo, <?= e($user['name'] ?? '') ?>.</p>
    <p><a href="/index.php">Katalog</a> | <a href="/profile.php">Profile</a></p>
    <?php if ($message !== ''): ?><p role="status"><?= e($message) ?></p><?php endif; ?>
    <?php if (!$orders): ?><p>Belum ada pesanan.</p><?php endif; ?>
    <?php foreach ($orders as $order): ?>
        <article>
            <p>Pesanan <?= (int) $order['id'] ?> · Rp <?= e((string) $order['total_amount']) ?> · <?= e($order['status']) ?></p>
            <?php if (in_array($order['status'], ['pending', 'shipped'], true)): ?>
                <form action="/actions/do_order_status.php" method="post">
                    <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
                    <input type="hidden" name="order_id" value="<?= (int) $order['id'] ?>">
                    <?php if ($order['status'] === 'pending'): ?>
                        <button name="action" value="pay">Bayar simulasi</button>
                        <button name="action" value="cancel">Batalkan</button>
                    <?php else: ?>
                        <button name="action" value="complete">Pesanan diterima</button>
                    <?php endif; ?>
                </form>
            <?php endif; ?>
        </article>
    <?php endforeach; ?>
</body>
</html>
