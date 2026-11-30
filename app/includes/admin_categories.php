<?php

require_once __DIR__ . '/admin_security.php';

function admin_save_category(bool $update): never
{
    $action = $update ? 'admin.category.update' : 'admin.category.add';
    $pdo = admin_post($update ? ['category_id', 'name', 'description'] : ['name', 'description']);
    $id = $update ? admin_category_id($action) : null;
    $name = $_POST['name'] ?? '';
    $description = $_POST['description'] ?? '';
    if (!is_string($name) || !is_string($description) || !mb_check_encoding($name, 'UTF-8') || !mb_check_encoding($description, 'UTF-8')) {
        admin_deny($action, 400, 'invalid_input');
    }
    $name = trim($name);
    $description = trim($description);
    if ($name === '' || mb_strlen($name, 'UTF-8') > 100 || mb_strlen($description, 'UTF-8') > 255) {
        admin_deny($action, 400, 'invalid_input');
    }
    admin_write($pdo, $action, function () use ($pdo, $id, $name, $description): array {
        if ($id === null) {
            $pdo->prepare('INSERT INTO categories (name, description) VALUES (?, ?)')->execute([$name, $description]);
            $id = (int) $pdo->lastInsertId();
        } else {
            $stmt = $pdo->prepare('SELECT id FROM categories WHERE id = ? FOR UPDATE');
            $stmt->execute([$id]);
            if ($stmt->fetchColumn() === false) {
                throw new RuntimeException('Category missing');
            }
            $pdo->prepare('UPDATE categories SET name = ?, description = ? WHERE id = ?')->execute([$name, $description, $id]);
        }
        return ['target_type' => 'category', 'target_id' => $id];
    });
}

function admin_category_id(string $action): int
{
    $id = filter_var($_POST['category_id'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
    if ($id === false) {
        admin_deny($action, 400, 'invalid_category');
    }
    return $id;
}
