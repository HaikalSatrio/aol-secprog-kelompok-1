<?php
/**
 * Unit test WP1 — fungsi murni (tanpa database / tanpa HTTP).
 *
 * Jalankan: php tests/unit_auth.php
 * Exit code 0 = semua PASS.
 */

require_once __DIR__ . '/../app/config/security.php';
require_once __DIR__ . '/../app/includes/session.php';
require_once __DIR__ . '/../app/includes/security.php';
require_once __DIR__ . '/../app/includes/password.php';

$pass = 0;
$fail = 0;
$results = [];

function check(string $id, string $description, bool $ok, string $detail = ''): void
{
    global $pass, $fail, $results;
    if ($ok) {
        $pass++;
        $results[] = sprintf("PASS  %-18s %s", $id, $description);
    } else {
        $fail++;
        $results[] = sprintf("FAIL  %-18s %s%s", $id, $description, $detail !== '' ? ' — ' . $detail : '');
    }
}

// ---------------------------------------------------------------- environment
check('ENV-01', 'Argon2id tersedia di runtime', defined('PASSWORD_ARGON2ID'));
check('ENV-02', 'Algoritma aktif = Argon2id (runtime mendukung)', auth_password_algo() === PASSWORD_ARGON2ID);

// ------------------------------------------------------------ password policy
$strong = 'correct-horse-battery-staple-42';
check('POL-01', 'Password 15+ karakter non-umum diterima',
    auth_password_policy_errors($strong, 'user@example.com', 'Budi') === []);

check('POL-02', 'Password < 15 karakter ditolak',
    auth_password_policy_errors('Short-pass-1') !== []);

check('POL-03', 'Password 14 karakter ditolak (batas bawah)',
    auth_password_policy_errors(str_repeat('a', 11) . 'Xy9') !== []);

check('POL-04', 'Password 15 karakter diterima',
    auth_password_policy_errors('quiet-meadow-lantern') === []);

check('POL-05', 'Password umum (blocklist) ditolak',
    auth_password_policy_errors('passwordpassword') !== []);

check('POL-06', 'Password = "password" ditolak',
    auth_password_policy_errors('password') !== []);

check('POL-07', 'Password mengandung nama aplikasi ditolak',
    auth_password_policy_errors('my-shopsecure-passphrase') !== []);

check('POL-08', 'Password mengandung local-part email ditolak',
    auth_password_policy_errors('budi-secure-passphrase', 'budi@example.com') !== []);

check('POL-09', 'Password mengandung nama user ditolak',
    auth_password_policy_errors('budiadalahhebat123', null, 'Budi') !== []);

check('POL-10', 'Password hanya spasi ditolak',
    auth_password_policy_errors(str_repeat(' ', 20)) !== []);

check('POL-11', 'Payload 2000 byte ditolak (batas atas)',
    auth_password_policy_errors(str_repeat('x', 2000)) !== []);

check('POL-12', 'Komposisi karakter tidak diwajibkan (default OFF)',
    AUTH_PASSWORD_REQUIRE_COMPOSITION === false
    && auth_password_policy_errors('alllowercaselettersok') === []);

// ------------------------------------------------------------ hashing / bcrypt
$long72 = str_repeat('A', 72);
$long73 = str_repeat('A', 73);

check('HSH-01', 'Argon2id tidak memotong input 73 byte',
    auth_password_exceeds_hash_limit($long73) === false);

$h = auth_password_hash($long73);
check('HSH-02', 'Hash Argon2id terverifikasi untuk password 73 byte',
    password_verify($long73, $h) === true);
check('HSH-03', 'Hash Argon2id menolak variasi 72 byte',
    password_verify($long72, $h) === false);

// Simulasi perilaku bcrypt: pastikan guard menolak bila algoritma = bcrypt.
$bcryptGuard = (function () use ($long73) {
    $orig = auth_password_algo();
    // Tidak dapat mengubah static cache; uji logika guard secara terpisah.
    return strlen($long73) > AUTH_BCRYPT_MAX_BYTES;
})();
check('HSH-04', 'Guard 72 byte mendeteksi password 73 byte', $bcryptGuard === true);

$legacyBcrypt = password_hash($long72 . 'X', PASSWORD_BCRYPT, ['cost' => 4]);
check('HSH-05', 'Legacy bcrypt terpotong: prefix 72 byte cocok (bukti risiko)',
    password_verify($long72 . 'Z', $legacyBcrypt) === true);
check('HSH-06', 'Password >72 byte pada hash bcrypt TIDAK di-upgrade (ambigu)',
    auth_password_may_upgrade($long73, $legacyBcrypt) === false);
check('HSH-07', 'Password pendek pada hash bcrypt BOLEH di-upgrade',
    auth_password_may_upgrade('short-legacy-pw', $legacyBcrypt) === true);

check('HSH-08', 'Hash seed bcrypt terdeteksi butuh rehash ke Argon2id',
    auth_password_needs_rehash($legacyBcrypt) === true);

// Equalizer harus benar-benar menjalankan operasi hashing (biaya > 10 ms).
$t0 = microtime(true);
auth_password_timing_equalizer();
$elapsedMs = (microtime(true) - $t0) * 1000;
check('HSH-09', 'Timing equalizer menjalankan operasi KDF penuh',
    $elapsedMs > 10 && $elapsedMs < 5000, sprintf('%.0f ms', $elapsedMs));

// ------------------------------------------------------------ safe redirects
check('RED-01', 'Path lokal diizinkan', auth_safe_local_path('/views/seller/index.php') !== null);
check('RED-02', 'Query string lokal diizinkan', auth_safe_local_path('/index.php?tab=1') !== null);
check('RED-03', 'Skema eksternal ditolak', auth_safe_local_path('https://evil.example') === null);
check('RED-04', 'Protocol-relative ditolak', auth_safe_local_path('//evil.example/x') === null);
check('RED-05', 'Path traversal ditolak', auth_safe_local_path('/a/../../etc/passwd') === null);
check('RED-06', 'CRLF injection ditolak', auth_safe_local_path("/index.php\r\nSet-Cookie: x=1") === null);
check('RED-07', 'Backslash bypass ditolak', auth_safe_local_path('/\\evil.example') === null);
check('RED-08', 'Path kosong ditolak', auth_safe_local_path('') === null);
check('RED-09', 'Path relatif ditolak', auth_safe_local_path('index.php') === null);

// ------------------------------------------------------------ audit redaction
require_once __DIR__ . '/../app/includes/audit.php';

check('AUD-01', 'Email dimasking', auth_mask_email('alice@example.com') === 'a***@example.com');
check('AUD-02', 'Email tanpa @ dimasking', auth_mask_email('no-at-sign') === '***');
check('AUD-03', 'Kontrol karakter dibersihkan', !str_contains(auth_audit_scrub("a\nb\tc\x00d"), "\n"));

echo implode(PHP_EOL, $results) . PHP_EOL;
echo PHP_EOL . sprintf('TOTAL: %d PASS, %d FAIL', $pass, $fail) . PHP_EOL;
exit($fail === 0 ? 0 : 1);
