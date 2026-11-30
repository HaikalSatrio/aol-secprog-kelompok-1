<?php

require_once __DIR__ . '/../../../app/includes/auth.php';
require_role('seller');

$stmt = app_db()->prepare('SELECT DISTINCT o.id, o.status, o.shipping_address FROM orders o
    JOIN order_items oi ON oi.order_id = o.id JOIN products p ON p.id = oi.product_id
    WHERE p.seller_id = ? AND NOT EXISTS (
        SELECT 1 FROM order_items other JOIN products owner ON owner.id = other.product_id
        WHERE other.order_id = o.id AND owner.seller_id <> p.seller_id
    ) ORDER BY o.id DESC');
$stmt->execute([(int) $_SESSION['user']['id']]);
$orders = $stmt->fetchAll();
$message = $_SESSION['order_message'] ?? '';
unset($_SESSION['order_message']);
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <title>Pesanan masuk</title>
</head>
<body>
    <h1>Pesanan masuk</h1>
    <p><a href="/views/seller/index.php">Dashboard seller</a></p>
    <?php if ($message !== ''): ?><p role="status"><?= e($message) ?></p><?php endif; ?>
    <?php if (!$orders): ?><p>Belum ada pesanan.</p><?php endif; ?>
    <?php foreach ($orders as $order): ?>
        <article>
            <p>Pesanan <?= (int) $order['id'] ?> · <?= e($order['status']) ?></p>
            <?php if ($order['status'] === 'paid'): ?>
                <p>Alamat: <?= e($order['shipping_address']) ?></p>
                <form action="/actions/do_order_status.php" method="post">
                    <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
                    <input type="hidden" name="order_id" value="<?= (int) $order['id'] ?>">
                    <button name="action" value="ship">Tandai dikirim</button>
                </form>
            <?php endif; ?>
        </article>
    <?php endforeach; ?>
</body>
</html>
