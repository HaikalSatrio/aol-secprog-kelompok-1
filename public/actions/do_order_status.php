<?php

require_once __DIR__ . '/../../app/includes/auth.php';
require_once __DIR__ . '/../../app/includes/orders.php';

require_role('customer', 'seller');
if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !verify_csrf_token()) {
    http_response_code(400);
    exit('Permintaan tidak valid.');
}

$id = filter_var($_POST['order_id'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
$action = $_POST['action'] ?? null;
if ($id === false || !is_string($action)) {
    http_response_code(400);
    exit('Data pesanan tidak valid.');
}

$role = $_SESSION['user']['role'];
try {
    change_order(app_db(), (int) $_SESSION['user']['id'], $role, $id, $action);
    $_SESSION['order_message'] = 'Status pesanan diperbarui.';
} catch (DomainException $error) {
    $_SESSION['order_message'] = $error->getMessage();
} catch (Throwable $error) {
    error_log('Order update failed: ' . $error->getMessage());
    $_SESSION['order_message'] = 'Status belum bisa diperbarui. Coba lagi.';
}
$location = $role === 'seller' ? '/views/seller/orders.php' : '/views/customer/index.php';
header('Location: ' . $location, true, 303);
