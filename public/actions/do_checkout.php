<?php

require_once __DIR__ . '/../../app/includes/auth.php';
require_once __DIR__ . '/../../app/includes/orders.php';

require_role('customer');
if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !verify_csrf_token()) {
    http_response_code(400);
    exit('Permintaan tidak valid.');
}

$id = filter_var($_POST['product_id'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
$quantity = filter_var($_POST['quantity'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 100]]);
$address = $_POST['address'] ?? null;
$key = $_POST['checkout_key'] ?? null;
if ($id === false || $quantity === false || !is_string($address) || !is_string($key) || !preg_match('/\A[a-f0-9]{64}\z/', $key)) {
    http_response_code(400);
    exit('Data checkout tidak valid.');
}

try {
    create_order(app_db(), (int) $_SESSION['user']['id'], $id, $quantity, trim($address), $key);
    $_SESSION['order_message'] = 'Pesanan dibuat.';
} catch (DomainException $error) {
    $_SESSION['order_message'] = $error->getMessage();
} catch (Throwable $error) {
    error_log('Checkout failed: ' . $error->getMessage());
    $_SESSION['order_message'] = 'Pesanan belum bisa dibuat. Coba lagi.';
}
header('Location: /views/customer/index.php', true, 303);
