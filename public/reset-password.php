<?php
/**
 * Password-reset form (Section 2).
 *
 * The GET request only validates the token; it does not consume it. A valid
 * token shows the password form. Expired, used, tampered and unknown tokens
 * all render the same generic "invalid" page.
 */

require_once __DIR__ . '/../app/includes/auth.php';
require_once __DIR__ . '/../app/includes/security.php';
require_once __DIR__ . '/../app/includes/password_reset.php';

header('Cache-Control: no-store, max-age=0, must-revalidate');

$token = $_GET['token'] ?? '';
$error = $_SESSION['reset_error'] ?? '';
unset($_SESSION['reset_error']);

$record = null;
$serviceError = '';
if (password_reset_token_is_well_formed($token)) {
    try {
        $record = password_reset_find(app_db(), $token);
    } catch (Throwable $e) {
        error_log('[password_reset] validation dependency failure: ' . $e->getMessage());
        $serviceError = 'Layanan reset password sementara tidak tersedia. Silakan coba lagi nanti.';
        http_response_code(503);
    }
}

$valid = is_array($record);
$safeToken = $valid ? (string) $token : '';
$resetMinutes = max(1, (int) ceil(AUTH_PASSWORD_RESET_TTL / 60));
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="referrer" content="no-referrer">
    <title>Reset Password - ShopSecure</title>
</head>
<body>
    <h2>Reset Password</h2>

    <?php if ($serviceError !== ''): ?>
        <p role="alert"><?= e($serviceError) ?></p>
    <?php elseif ($valid): ?>
        <?php if ($error !== ''): ?><p role="alert"><?= e($error) ?></p><?php endif; ?>

        <p>Buat password baru untuk akun Anda. Tautan ini hanya dapat dipakai sekali
            dan akan kedaluwarsa dalam <?= $resetMinutes ?> menit sejak diminta.</p>

        <form action="/actions/do_reset_password.php" method="POST" autocomplete="off">
            <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
            <input type="hidden" name="token" value="<?= e($safeToken) ?>">

            <div>
                <label for="password">Password baru:</label>
                <input id="password" type="password" name="password"
                       minlength="<?= AUTH_PASSWORD_MIN_LENGTH ?>" maxlength="<?= AUTH_PASSWORD_MAX_LENGTH ?>"
                       autocomplete="new-password" required>
            </div>
            <div>
                <label for="confirm">Ulangi password baru:</label>
                <input id="confirm" type="password" name="confirm_password"
                       minlength="<?= AUTH_PASSWORD_MIN_LENGTH ?>" maxlength="<?= AUTH_PASSWORD_MAX_LENGTH ?>"
                       autocomplete="new-password" required>
            </div>

            <small>Minimal <?= AUTH_PASSWORD_MIN_LENGTH ?> karakter. Password umum, nama aplikasi,
                serta nama/email Anda tidak boleh dipakai. Setelah berhasil, semua sesi lama
                akan diakhiri.</small>

            <button type="submit">Simpan Password Baru</button>
        </form>
    <?php else: ?>
        <p role="alert">Tautan reset tidak valid, sudah kedaluwarsa, atau sudah pernah dipakai.</p>
        <p><a href="/forgot-password.php">Minta tautan reset baru</a></p>
    <?php endif; ?>

    <br>
    <a href="/login.php">Kembali ke Login</a>
</body>
</html>
