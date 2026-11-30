<?php
/**
 * Forgot-password request page (Section 2).
 *
 * The response is always generic: it never reveals whether an email is
 * registered. The reset token is only delivered by email (or, in local/test
 * mode, to a log file outside public/).
 */

require_once __DIR__ . '/../app/includes/auth.php';
require_once __DIR__ . '/../app/includes/security.php';
require_once __DIR__ . '/../app/includes/password_reset.php';

$notice = $_SESSION['recovery_notice'] ?? '';
$error  = $_SESSION['recovery_error'] ?? '';
unset($_SESSION['recovery_notice'], $_SESSION['recovery_error']);

$resetMinutes = max(1, (int) ceil(AUTH_PASSWORD_RESET_TTL / 60));
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="referrer" content="no-referrer">
    <title>Lupa Password - ShopSecure</title>
</head>
<body>
    <h2>Lupa Password</h2>

    <?php if ($notice !== ''): ?><p role="status"><?= e($notice) ?></p><?php endif; ?>
    <?php if ($error !== ''): ?><p role="alert"><?= e($error) ?></p><?php endif; ?>

    <p>Masukkan email akun Anda. Kami akan mengirim tautan reset yang berlaku
        <?= $resetMinutes ?> menit dan hanya dapat dipakai sekali.</p>

    <form action="/actions/do_forgot_password.php" method="POST" autocomplete="on">
        <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
        <div>
            <label for="email">Email akun:</label>
            <input id="email" type="email" name="email" maxlength="150"
                   autocomplete="email" required>
        </div>
        <button type="submit">Kirim Tautan Reset</button>
    </form>

    <p>
        Demi keamanan, halaman ini tidak memberi tahu apakah sebuah email terdaftar.
        Jika email tersebut ada, tautan reset akan dikirim.
    </p>

    <br>
    <a href="/login.php">Kembali ke Login</a> |
    <a href="/register.php">Buat akun baru</a>
</body>
</html>
