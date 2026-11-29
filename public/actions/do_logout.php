<?php
/**
 * Proses logout (Work Package 1).
 *
 * Logout hanya menerima POST + CSRF valid. Session dan cookie dihapus.
 */

require_once __DIR__ . '/../../app/includes/auth.php';
require_once __DIR__ . '/../../app/includes/security.php';

require_method('POST');

if (!verify_csrf_token()) {
    auth_audit('auth.logout', 'denied', ['reason' => 'invalid_csrf', 'ip' => client_ip()]);
    http_response_code(400);
    exit('Permintaan logout tidak valid.');
}

auth_logout_current();
$_SESSION['auth_notice'] = 'Anda telah logout.';

header('Location: /login.php');
exit;
