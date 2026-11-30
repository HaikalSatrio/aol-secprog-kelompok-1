<?php
/**
 * Upload / replace the photo of a product owned by the logged-in seller.
 *
 * Ownership is enforced in the WHERE clause (id + seller_id), so a seller
 * cannot attach a photo to somebody else's product (IDOR).
 */

require_once __DIR__ . '/../../app/includes/auth.php';
require_once __DIR__ . '/../../app/includes/security.php';
require_once __DIR__ . '/../../app/includes/upload.php';
require_once __DIR__ . '/../../app/config/database.php';

/** @var PDO $pdo */

require_role('seller');

$sellerId = (int) $_SESSION['user']['id'];

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    header('Allow: POST');
    exit('Metode tidak diizinkan.');
}

if (!verify_csrf_token()) {
    http_response_code(400);
    exit('Invalid CSRF token.');
}

$productId = $_POST['id'] ?? null;

if (!filter_var($productId, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]])) {
    http_response_code(400);
    exit('Invalid product ID.');
}

$productId = (int) $productId;

$stmt = $pdo->prepare('SELECT id, image FROM products WHERE id = :id AND seller_id = :seller');
$stmt->execute(['id' => $productId, 'seller' => $sellerId]);
$product = $stmt->fetch();

if (!$product) {
    http_response_code(404);
    exit('Product not found or access denied.');
}

$file = $_FILES['image'] ?? null;
if (!is_array($file)) {
    $_SESSION['seller_flash'] = ['type' => 'error', 'message' => 'Tidak ada file yang dipilih.'];
    header('Location: /views/seller/edit.php?id=' . $productId);
    exit;
}

try {
    $filename = upload_store_image($file, 'product');
} catch (UploadRejected $e) {
    $_SESSION['seller_flash'] = ['type' => 'error', 'message' => $e->getMessage()];
    header('Location: /views/seller/edit.php?id=' . $productId);
    exit;
} catch (Throwable $e) {
    error_log('Product image upload failed: ' . $e->getMessage());
    $_SESSION['seller_flash'] = ['type' => 'error', 'message' => 'Foto gagal diproses. Silakan coba lagi.'];
    header('Location: /views/seller/edit.php?id=' . $productId);
    exit;
}

try {
    $pdo->beginTransaction();
    $stmt = $pdo->prepare('SELECT image FROM products WHERE id = :id AND seller_id = :seller FOR UPDATE');
    $stmt->execute(['id' => $productId, 'seller' => $sellerId]);
    $product = $stmt->fetch();
    if (!$product) {
        $pdo->rollBack();
        upload_delete('product', $filename);
        http_response_code(404);
        exit('Product not found or access denied.');
    }
    $stmt = $pdo->prepare('UPDATE products SET image = :image WHERE id = :id AND seller_id = :seller');
    $stmt->execute(['image' => $filename, 'id' => $productId, 'seller' => $sellerId]);
    $pdo->commit();
} catch (Throwable $e) {
    if ($pdo->inTransaction()) {
        $pdo->rollBack();
    }
    error_log('Product image DB update failed: ' . $e->getMessage());
    upload_delete('product', $filename);
    $_SESSION['seller_flash'] = ['type' => 'error', 'message' => 'Foto gagal disimpan. Silakan coba lagi.'];
    header('Location: /views/seller/edit.php?id=' . $productId);
    exit;
}

upload_delete('product', $product['image'] ?? null);

$_SESSION['seller_flash'] = ['type' => 'success', 'message' => 'Foto produk berhasil diperbarui.'];
header('Location: /views/seller/edit.php?id=' . $productId);
exit;
