<?php
/**
 * Halaman ganti password (Work Package 1).
 *
 * WP3 hanya perlu menautkan halaman ini dari profil; form dan handler
 * kepemilikannya ada di WP1.
 */

require_once __DIR__ . '/../app/includes/auth.php';
require_once __DIR__ . '/../app/includes/security.php';

require_login();

$user = current_user();
$error = $_SESSION['auth_error'] ?? '';
unset($_SESSION['auth_error']);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Ganti Password - ShopSecure</title>
</head>
<body>
    <h2>Ganti Password</h2>
    <p>Masuk sebagai <?= e($user['name'] ?? '') ?>.</p>

    <?php if ($error !== ''): ?><p role="alert"><?= e($error) ?></p><?php endif; ?>

    <form action="/actions/do_change_password.php" method="POST">
        <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">

        <div>
            <label>Password saat ini:</label>
            <input type="password" name="current_password" autocomplete="current-password" required>
        </div>
        <div>
            <label>Password baru:</label>
            <input type="password" name="new_password" minlength="<?= AUTH_PASSWORD_MIN_LENGTH ?>"
                   autocomplete="new-password" required>
        </div>
        <div>
            <label>Ulangi password baru:</label>
            <input type="password" name="confirm_password" minlength="<?= AUTH_PASSWORD_MIN_LENGTH ?>"
                   autocomplete="new-password" required>
        </div>

        <small>Minimal <?= AUTH_PASSWORD_MIN_LENGTH ?> karakter. Password umum dan yang mengandung nama/email ditolak.
            Setelah berhasil, semua sesi (termasuk sesi ini) akan diakhiri.</small>

        <button type="submit">Simpan Password Baru</button>
    </form>

    <br>
    <a href="/index.php">Kembali</a>
</body>
</html>
