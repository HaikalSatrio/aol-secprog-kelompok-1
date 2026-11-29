<?php
/**
 * Rate limiting autentikasi (Work Package 1).
 *
 * Model: fixed window counter per (scope, identifier) di tabel login_attempts.
 * Increment dilakukan dengan SATU statement INSERT ... ON DUPLICATE KEY UPDATE
 * yang atomik pada level InnoDB (row lock), sehingga request paralel:
 *   - tidak dapat melewati batas (race read-then-write tidak ada),
 *   - tidak menghasilkan deadlock antar transaksi,
 *   - tetap benar saat window berganti (counter direset ke 1 pada window baru).
 *
 * Alur pemakaian:
 *   $blocked = auth_rate_limit_reserve('account', $email, 10, 900);
 *   ... verifikasi password ...
 *   jika berhasil: auth_rate_limit_refund('account', $email);
 *
 * Refund hanya mengurangi satu slot, sehingga percobaan yang gagal tetap
 * terhitung dan login yang berhasil tidak menghukum pengguna (termasuk pada
 * lingkungan NAT bersama). Tidak ada lockout permanen: bucket kedaluwarsa
 * bersama window dan dibersihkan berkala.
 */

require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/db.php';

function auth_rate_limit_identifier(string $scope, string $identifier): string
{
    return hash_hmac('sha256', $scope . '|' . $identifier, AUTH_HASH_KEY);
}

/**
 * Reservasi satu slot percobaan.
 *
 * @return bool true bila pemanggil HARUS menolak percobaan (sudah melewati batas)
 */
function auth_rate_limit_reserve(string $scope, string $identifier, int $max, int $windowSeconds): bool
{
    if (!AUTH_RATE_LIMIT_ENABLED || $max < 1 || $windowSeconds < 1) {
        return false;
    }

    $hash = auth_rate_limit_identifier($scope, $identifier);
    $db = app_db();

    // Satu statement atomik. InnoDB mengunci baris bucket selama UPSERT,
    // sehingga increment dari request paralel terserialisasi tanpa transaksi
    // read-then-write eksplisit (yang rawan deadlock) dan tanpa celah bypass.
    $db->prepare(
        'INSERT INTO login_attempts (scope, identifier_hash, attempt_count, window_started_at)
         VALUES (?, ?, 1, NOW())
         ON DUPLICATE KEY UPDATE
            attempt_count = IF(window_started_at <= (NOW() - INTERVAL ? SECOND), 1, attempt_count + 1),
            window_started_at = IF(window_started_at <= (NOW() - INTERVAL ? SECOND), NOW(), window_started_at)'
    )->execute([$scope, $hash, $windowSeconds, $windowSeconds]);

    $stmt = $db->prepare(
        'SELECT attempt_count FROM login_attempts WHERE scope = ? AND identifier_hash = ?'
    );
    $stmt->execute([$scope, $hash]);
    $count = (int) ($stmt->fetchColumn() ?: 0);

    // > max (bukan >=) agar tepat `max` percobaan diizinkan per window.
    return $count > $max;
}

/**
 * Kembalikan satu slot setelah autentikasi berhasil.
 */
function auth_rate_limit_refund(string $scope, string $identifier): void
{
    if (!AUTH_RATE_LIMIT_ENABLED) {
        return;
    }
    $hash = auth_rate_limit_identifier($scope, $identifier);
    app_db()->prepare(
        'UPDATE login_attempts
         SET attempt_count = GREATEST(attempt_count - 1, 0)
         WHERE scope = ? AND identifier_hash = ?'
    )->execute([$scope, $hash]);
}

/**
 * Bersihkan bucket lama. Dipanggil secara probabilistik agar tidak membebani
 * setiap request.
 */
function auth_rate_limit_cleanup(): void
{
    if (random_int(1, 100) !== 1) {
        return;
    }
    try {
        app_db()->prepare(
            'DELETE FROM login_attempts WHERE updated_at < (NOW() - INTERVAL ? SECOND)'
        )->execute([AUTH_RATE_LIMIT_RETENTION]);
    } catch (Throwable $e) {
        error_log('[auth] rate limit cleanup gagal: ' . $e->getMessage());
    }
}

/**
 * Status bucket tanpa menambah counter (untuk pengujian/diagnostik).
 *
 * @return array{count:int,expired:bool}
 */
function auth_rate_limit_status(string $scope, string $identifier, int $windowSeconds): array
{
    $hash = auth_rate_limit_identifier($scope, $identifier);
    $stmt = app_db()->prepare(
        'SELECT attempt_count, (window_started_at <= (NOW() - INTERVAL ? SECOND)) AS expired
         FROM login_attempts WHERE scope = ? AND identifier_hash = ?'
    );
    $stmt->execute([$windowSeconds, $scope, $hash]);
    $row = $stmt->fetch();
    if (!$row) {
        return ['count' => 0, 'expired' => true];
    }
    return ['count' => (int) $row['attempt_count'], 'expired' => (int) $row['expired'] === 1];
}
