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
    <title>Register - ShopSecure</title>
</head>
<body>
    <h2>Register</h2>
    <?php if ($notice !== ''): ?><p role="status"><?= e($notice) ?></p><?php endif; ?>
    <?php if ($error !== ''): ?><p role="alert"><?= e($error) ?></p><?php endif; ?>
    <form action="/actions/do_register.php" method="POST">
        <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
        <div>
            <label>Nama Lengkap:</label>
            <input type="text" name="name" maxlength="100" autocomplete="name" required>
        </div>
        <div>
            <label>Email:</label>
            <input type="email" name="email" maxlength="150" autocomplete="email" required>
        </div>
        <div>
            <label>Password:</label>
            <input type="password" name="password" minlength="<?= AUTH_PASSWORD_MIN_LENGTH ?>"
                   autocomplete="new-password" required>
        </div>
        <small>Minimal <?= AUTH_PASSWORD_MIN_LENGTH ?> karakter. Password umum, nama aplikasi,
            serta nama/email Anda tidak boleh dipakai. Komposisi karakter khusus tidak diwajibkan.</small>
        <div>
            <label>Role:</label>
            <select name="role" required>
                <option value="customer">Customer</option>
                <option value="seller">Seller</option>
            </select>
        </div>
        <button type="submit">Daftar</button>
    </form>
    <br>
    <a href="/login.php">Sudah punya akun? Login</a>
</body>
</html>
