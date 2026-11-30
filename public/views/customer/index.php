<?php
// Customer Dashboard
require_once __DIR__ . '/../../../app/includes/auth.php';
require_once __DIR__ . '/../../../app/includes/security.php';

require_role('customer');

$user = current_user();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Customer Dashboard</title>
</head>
<body>
    <h1>Customer Dashboard</h1>
    <p>Halo, <?= e($user['name'] ?? '') ?>. Halaman riwayat transaksi customer.</p>
    <p><a href="/profile.php">Profile</a> | <a href="/index.php">Home</a></p>
</body>
</html>
