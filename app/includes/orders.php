<?php

function create_order(PDO $pdo, int $customerId, int $productId, int $quantity, string $address, string $key): int
{
    if ($quantity < 1 || $quantity > 100 || $address === '' || strlen($address) > 2000) {
        throw new DomainException('Kuantitas atau alamat tidak valid.');
    }
    $pdo->beginTransaction();
    try {
        $stmt = $pdo->prepare("SELECT id FROM users WHERE id = ? AND role = 'customer' AND status = 'active' FOR UPDATE");
        $stmt->execute([$customerId]);
        if (!$stmt->fetchColumn()) {
            throw new DomainException('Akun tidak aktif.');
        }

        $stmt = $pdo->prepare('SELECT order_id FROM checkout_requests WHERE customer_id = ? AND request_key = ?');
        $stmt->execute([$customerId, $key]);
        $existing = $stmt->fetchColumn();
        if ($existing !== false) {
            $pdo->commit();
            return (int) $existing;
        }

        $stmt = $pdo->prepare('SELECT price, stock FROM products WHERE id = ? FOR UPDATE');
        $stmt->execute([$productId]);
        $product = $stmt->fetch();
        if (!$product || $quantity > (int) $product['stock']) {
            throw new DomainException('Stok tidak cukup atau produk tidak tersedia.');
        }

        $stmt = $pdo->prepare('INSERT INTO orders (customer_id, total_amount, shipping_address)
            VALUES (?, CAST(? AS DECIMAL(12,2)) * ?, ?)');
        $stmt->execute([$customerId, $product['price'], $quantity, $address]);
        $orderId = (int) $pdo->lastInsertId();
        $pdo->prepare('INSERT INTO order_items (order_id, product_id, quantity, price_per_unit) VALUES (?, ?, ?, ?)')
            ->execute([$orderId, $productId, $quantity, $product['price']]);
        $pdo->prepare('UPDATE products SET stock = stock - ? WHERE id = ?')->execute([$quantity, $productId]);
        $pdo->prepare('INSERT INTO checkout_requests (customer_id, request_key, order_id) VALUES (?, ?, ?)')
            ->execute([$customerId, $key, $orderId]);
        $pdo->commit();
        return $orderId;
    } catch (Throwable $error) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $error;
    }
}

function change_order(PDO $pdo, int $userId, string $role, int $orderId, string $action): void
{
    $transition = match ([$role, $action]) {
        ['customer', 'pay'] => ['pending', 'paid'],
        ['customer', 'cancel'] => ['pending', 'cancelled'],
        ['seller', 'ship'] => ['paid', 'shipped'],
        ['customer', 'complete'] => ['shipped', 'completed'],
        default => throw new DomainException('Aksi tidak diizinkan.'),
    };

    $pdo->beginTransaction();
    try {
        $stmt = $pdo->prepare('SELECT id FROM users WHERE id = ? AND role = ? AND status = ? FOR UPDATE');
        $stmt->execute([$userId, $role, 'active']);
        if (!$stmt->fetchColumn()) {
            throw new DomainException('Akun tidak aktif.');
        }

        $stmt = $pdo->prepare('SELECT customer_id, status FROM orders WHERE id = ? FOR UPDATE');
        $stmt->execute([$orderId]);
        $order = $stmt->fetch();
        if (!$order || ($role === 'customer' && (int) $order['customer_id'] !== $userId)) {
            throw new DomainException('Pesanan tidak tersedia.');
        }
        $stmt = $pdo->prepare('SELECT oi.product_id, oi.quantity, p.seller_id FROM order_items oi
            JOIN products p ON p.id = oi.product_id WHERE oi.order_id = ? ORDER BY oi.product_id');
        $stmt->execute([$orderId]);
        $items = $stmt->fetchAll();
        if (!$items) {
            throw new DomainException('Pesanan tidak tersedia.');
        }
        if ($role === 'seller') {
            foreach ($items as $item) {
                if ((int) $item['seller_id'] !== $userId) {
                    throw new DomainException('Pesanan tidak tersedia.');
                }
            }
        }
        if ($order['status'] !== $transition[0]) {
            throw new DomainException('Status pesanan tidak bisa diubah.');
        }
        if ($action === 'cancel') {
            $stmt = $pdo->prepare('UPDATE products SET stock = stock + ? WHERE id = ?');
            foreach ($items as $item) {
                $stmt->execute([$item['quantity'], $item['product_id']]);
            }
        }
        $pdo->prepare('UPDATE orders SET status = ? WHERE id = ?')->execute([$transition[1], $orderId]);
        $pdo->commit();
    } catch (Throwable $error) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $error;
    }
}
