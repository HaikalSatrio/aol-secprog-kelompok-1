<?php

require_once __DIR__ . '/../../app/includes/auth.php';
require_once __DIR__ . '/../../app/includes/security.php';
require_once __DIR__ . '/../../app/includes/upload.php';
require_once __DIR__ . '/../../app/config/database.php';

/** @var PDO $pdo */

// Wajib login sebagai seller
require_role('seller');
$sellerId = (int)$_SESSION['user']['id'];

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: /views/seller/index.php');
    exit;
}

if (!verify_csrf_token()) {
    http_response_code(400);
    die('Invalid CSRF token.');
}

$productId = $_POST['id'] ?? null;

if (!filter_var($productId, FILTER_VALIDATE_INT)) {
    die('Invalid product ID.');
}

$pdo->beginTransaction();
try {
    $stmt = $pdo->prepare('SELECT image FROM products WHERE id = ? AND seller_id = ? FOR UPDATE');
    $stmt->execute([$productId, $sellerId]);
    $product = $stmt->fetch();
    if ($product) {
        $stmt = $pdo->prepare('SELECT 1 FROM order_items WHERE product_id = ? LIMIT 1');
        $stmt->execute([$productId]);
        if ($stmt->fetchColumn()) {
            $pdo->rollBack();
            http_response_code(409);
            exit('Produk masih tercatat dalam pesanan.');
        }
        $pdo->prepare('DELETE FROM products WHERE id = ? AND seller_id = ?')->execute([$productId, $sellerId]);
    }
    $pdo->commit();
} catch (Throwable $error) {
    if ($pdo->inTransaction()) {
        $pdo->rollBack();
    }
    error_log('Product deletion failed: ' . $error->getMessage());
    http_response_code(500);
    exit('Produk belum bisa dihapus.');
}
if ($product) {
    upload_delete('product', $product['image']);
}

header('Location: /views/seller/index.php');
exit;
