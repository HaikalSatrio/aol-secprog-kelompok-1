<?php

require_once __DIR__ . '/../../../app/includes/admin_categories.php';

$pdo = admin_post(['category_id']);
$id = admin_category_id('admin.category.delete');
admin_write($pdo, 'admin.category.delete', function () use ($pdo, $id): array {
    $stmt = $pdo->prepare('DELETE FROM categories WHERE id = ?');
    $stmt->execute([$id]);
    if ($stmt->rowCount() !== 1) {
        throw new RuntimeException('Category missing');
    }
    return ['target_type' => 'category', 'target_id' => $id];
}, true);
