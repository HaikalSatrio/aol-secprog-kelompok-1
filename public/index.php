<?php
// Home / Catalog Page
require_once __DIR__ . '/../app/includes/auth.php';
require_once __DIR__ . '/../app/includes/security.php';
$products = app_db()->query('SELECT id, name, price, stock FROM products WHERE stock > 0 ORDER BY id')->fetchAll();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>ShopSecure - Home</title>
</head>
<body>
    <h1>Selamat Datang di ShopSecure</h1>
    <p>Katalog produk publik.</p>
    <nav>
        <?php if (is_logged_in()): ?>
            <span>Masuk sebagai <?= e($_SESSION['user']['name'] ?? '') ?></span> |
            <a href="/profile.php">Profile</a>
            <?php if (($_SESSION['user']['role'] ?? '') === 'seller'): ?>
                | <a href="/views/seller/index.php">Seller Dashboard</a>
                | <a href="/views/seller/orders.php">Pesanan masuk</a>
            <?php elseif (($_SESSION['user']['role'] ?? '') === 'admin'): ?>
                | <a href="/views/admin/index.php">Admin Dashboard</a>
            <?php else: ?>
                | <a href="/views/customer/index.php">Pesanan saya</a>
            <?php endif; ?>
            | <form action="/actions/do_logout.php" method="POST" style="display:inline">
                <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
                <button type="submit">Logout</button>
            </form>
        <?php else: ?>
            <a href="/login.php">Login</a> |
            <a href="/register.php">Register</a>
        <?php endif; ?>
    </nav>
    <h2>Produk</h2>
    <?php foreach ($products as $product): ?>
        <article>
            <h3><?= e($product['name']) ?></h3>
            <p>Rp <?= e((string) $product['price']) ?> · Stok <?= (int) $product['stock'] ?></p>
            <?php if (($_SESSION['user']['role'] ?? '') === 'customer'): ?>
                <form action="/actions/do_checkout.php" method="post">
                    <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
                    <input type="hidden" name="product_id" value="<?= (int) $product['id'] ?>">
                    <input type="hidden" name="checkout_key" value="<?= bin2hex(random_bytes(32)) ?>">
                    <label>Jumlah <input name="quantity" type="number" min="1" max="<?= min(100, (int) $product['stock']) ?>" value="1" required></label>
                    <label>Alamat <input name="address" maxlength="500" required></label>
                    <button type="submit">Buat pesanan</button>
                </form>
            <?php endif; ?>
        </article>
    <?php endforeach; ?>
</body>
</html>
