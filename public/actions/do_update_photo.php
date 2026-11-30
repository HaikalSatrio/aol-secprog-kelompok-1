<?php
/**
 * Upload / replace the logged-in user's avatar.
 *
 * The file never keeps its original name, extension or bytes: it is validated,
 * decoded, resized and re-encoded by app/includes/upload.php, then stored under
 * storage/avatars (outside the DocumentRoot).
 */

require_once __DIR__ . '/../../app/includes/auth.php';
require_once __DIR__ . '/../../app/includes/security.php';
require_once __DIR__ . '/../../app/includes/flash.php';
require_once __DIR__ . '/../../app/includes/upload.php';
require_once __DIR__ . '/../../app/includes/profile_service.php';
require_once __DIR__ . '/../../app/config/database.php';

/** @var PDO $pdo */

require_login();

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    header('Allow: POST');
    exit('Metode tidak diizinkan.');
}

if (!verify_csrf_token()) {
    flash_set('error', 'Sesi form tidak valid atau sudah kedaluwarsa. Silakan coba lagi.');
    header('Location: /profile.php');
    exit;
}

$userId = (int) $_SESSION['user']['id'];

$current = profile_find_user($pdo, $userId);
if ($current === null || $current['status'] !== 'active') {
    // Akun tidak lagi aktif: akhiri sesi lewat helper WP1 agar cookie sesi
    // dihapus, sesi kosong dibuat ulang, dan notifikasi ditampilkan.
    auth_end_session('account_not_active');
    header('Location: /login.php');
    exit;
}

$file = $_FILES['avatar'] ?? null;
if (!is_array($file)) {
    flash_set('error', 'Tidak ada file yang dipilih.');
    header('Location: /profile.php');
    exit;
}

try {
    $filename = upload_store_image($file, 'avatar');
} catch (UploadRejected $e) {
    // UploadRejected messages are written for end users and never contain paths.
    flash_set('error', $e->getMessage());
    header('Location: /profile.php');
    exit;
} catch (Throwable $e) {
    error_log('Avatar upload failed: ' . $e->getMessage());
    flash_set('error', 'Foto gagal diproses. Silakan coba lagi.');
    header('Location: /profile.php');
    exit;
}

try {
    profile_set_avatar($pdo, $userId, $filename);
} catch (Throwable $e) {
    error_log('Avatar DB update failed: ' . $e->getMessage());
    upload_delete('avatar', $filename);
    flash_set('error', 'Foto gagal disimpan. Silakan coba lagi.');
    header('Location: /profile.php');
    exit;
}

// Only after the new file is committed do we remove the previous one.
upload_delete('avatar', $current['avatar'] ?? null);

$_SESSION['user']['avatar'] = $filename;
flash_set('success', 'Foto profil berhasil diperbarui.');
header('Location: /profile.php');
exit;
