<?php
require_once __DIR__ . '/../app/includes/auth.php';
require_once __DIR__ . '/../app/includes/security.php';
require_guest();

$error = $_SESSION['auth_error'] ?? '';
unset($_SESSION['auth_error']);
$notice = $_SESSION['auth_notice'] ?? '';
unset($_SESSION['auth_notice']);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Login - ShopSecure</title>
</head>
<body>
    <h2>Login</h2>
    <?php if ($notice !== ''): ?><p role="status"><?= e($notice) ?></p><?php endif; ?>
    <?php if ($error !== ''): ?><p role="alert"><?= e($error) ?></p><?php endif; ?>
    <form action="/actions/do_login.php" method="POST">
        <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
        <div>
            <label>Email:</label>
            <input type="email" name="email" maxlength="150" autocomplete="email" required>
        </div>
        <div>
            <label>Password:</label>
            <input type="password" name="password" autocomplete="current-password" required>
        </div>
        <button type="submit">Login</button>
    </form>
    <br>
    <a href="/register.php">Belum punya akun? Register</a> | 
    <a href="/forgot-password.php">Lupa password?</a>
</body>
</html>
