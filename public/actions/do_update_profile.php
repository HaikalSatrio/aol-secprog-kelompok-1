<?php
/**
 * Update the logged-in user's own profile.
 *
 * The target account is taken from the session only. Any id / user_id / role /
 * status field sent by the client is ignored (see app/includes/profile_service.php).
 */

require_once __DIR__ . '/../../app/includes/auth.php';
require_once __DIR__ . '/../../app/includes/security.php';
require_once __DIR__ . '/../../app/includes/flash.php';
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

// Re-check the account on every write: deleted or suspended accounts must not act.
$current = profile_find_user($pdo, $userId);
if ($current === null || $current['status'] !== 'active') {
    // Akun tidak lagi aktif: akhiri sesi lewat helper WP1 agar cookie sesi
    // dihapus, sesi kosong dibuat ulang, dan notifikasi ditampilkan.
    auth_end_session('account_not_active');
    header('Location: /login.php');
    exit;
}

$result = profile_update($pdo, $userId, $_POST);

if (!$result['ok']) {
    flash_set('error', implode(' ', $result['errors']));
    header('Location: /profile.php');
    exit;
}

// Keep the session copy in sync so the navbar shows the new name immediately.
$_SESSION['user']['name'] = (string) $result['user']['name'];
$_SESSION['user']['phone'] = $result['user']['phone'];
$_SESSION['user']['bio'] = $result['user']['bio'];

flash_set('success', 'Profil berhasil diperbarui.');
header('Location: /profile.php');
exit;
