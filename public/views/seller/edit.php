<?php

require_once __DIR__ . '/../../../app/includes/auth.php';
require_once __DIR__ . '/../../../app/includes/security.php';
require_once __DIR__ . '/../../../app/includes/upload.php';
require_once __DIR__ . '/../../../app/config/database.php';

/** @var PDO $pdo */

// Wajib login sebagai seller
require_role('seller');
$sellerId = (int)$_SESSION['user']['id'];

$productId = $_GET['id'] ?? null;

if (!filter_var($productId, FILTER_VALIDATE_INT)) {
    die('Invalid product ID.');
}

// Pastikan produk milik seller yang sedang login
$stmt = $pdo->prepare("
    SELECT
        id,
        category_id,
        name,
        description,
        price,
        stock,
        image
    FROM products
    WHERE id = ?
      AND seller_id = ?
");

$stmt->execute([
    $productId,
    $sellerId
]);

$product = $stmt->fetch();

if (!$product) {
    die('Product not found or access denied.');
}

$categoryStmt = $pdo->query("
    SELECT id, name
    FROM categories
    ORDER BY name ASC
");

$categories = $categoryStmt->fetchAll();

$flash     = $_SESSION['seller_flash'] ?? null;
unset($_SESSION['seller_flash']);
$imageUrl  = upload_public_url('product', $product['image'] ?? null);
?>

<!DOCTYPE html>
<html lang="en">

<head>
    <meta charset="UTF-8">
    <title>Edit Product</title>
</head>

<body>

    <h1>Edit Product</h1>

    <?php if (is_array($flash) && isset($flash['message'])): ?>
        <p role="status"><?= e((string) $flash['message']) ?></p>
    <?php endif; ?>

    <section>
        <h2>Product Photo</h2>

        <?php if ($imageUrl !== null): ?>
            <img src="<?= e($imageUrl) ?>" alt="Foto produk <?= e($product['name']) ?>" width="160" height="160"
                 style="object-fit: cover; border: 1px solid #ccc;">
        <?php else: ?>
            <p><em>Belum ada foto produk.</em></p>
        <?php endif; ?>

        <form action="/actions/do_upload_product_image.php" method="POST" enctype="multipart/form-data">
            <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
            <input type="hidden" name="id" value="<?= e($product['id']) ?>">

            <label>Pilih foto produk</label><br>
            <input type="file" name="image" accept="image/jpeg,image/png,image/webp" required>
            <small>JPG, PNG, atau WebP. Maksimal 2 MB, resolusi maksimal 4096 x 4096 px.</small>
            <br><br>
            <button type="submit">Upload Foto Produk</button>
        </form>
    </section>

    <hr>

    <form action="/actions/do_update_product.php" method="POST">
        <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
        <input type="hidden" name="id" value="<?= e($product['id']) ?>">

        <label>Product Name</label><br>
        <input type="text" name="name" value="<?= e($product['name']) ?>" required>

        <br><br>

        <label>Description</label><br>

        <textarea name="description"><?= e($product['description'] ?? '') ?></textarea>

        <br><br>

        <label>Category</label><br>

        <select name="category_id" required>

            <?php foreach ($categories as $category): ?>

            <option value="<?= e($category['id']) ?>"
                <?= $category['id'] == $product['category_id'] ? 'selected' : '' ?>>
                <?= e($category['name']) ?>
            </option>

            <?php endforeach; ?>

        </select>

        <br><br>

        <label>Price</label><br>

        <input type="number" name="price" min="0" step="0.01" value="<?= e($product['price']) ?>"
            required>

        <br><br>

        <label>Stock</label><br>

        <input type="number" name="stock" min="0" value="<?= e($product['stock']) ?>" required>

        <br><br>

        <button type="submit">Update Product</button>

    </form>

    <br>

    <a href="index.php">Back to Seller Dashboard</a>

</body>

</html>
