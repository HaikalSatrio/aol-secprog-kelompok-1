<?php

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
    if (!AUTH_RATE_LIMIT_ENABLED) {
        return false;
    }
    if ($max < 1 || $windowSeconds < 1 || $windowSeconds > AUTH_RATE_LIMIT_RETENTION) {
        throw new InvalidArgumentException('Invalid authentication rate limit.');
    }

    $hash = auth_rate_limit_identifier($scope, $identifier);
    
        'INSERT INTO login_attempts (scope, identifier_hash, attempt_count, window_started_at)
         VALUES (?, ?, 1, NOW())
         ON DUPLICATE KEY UPDATE
            attempt_count = CASE
                WHEN window_started_at <= (NOW() - INTERVAL ? SECOND) THEN 1
                WHEN attempt_count < ? THEN attempt_count + 1
                ELSE attempt_count
            END,
            window_started_at = IF(window_started_at <= (NOW() - INTERVAL ? SECOND), NOW(), window_started_at)'
    );
    $stmt->execute([$scope, $hash, $windowSeconds, $max, $windowSeconds]);
    return $stmt->rowCount() === 0;
}


function auth_rate_limit_cleanup(): void
{
    if (!AUTH_RATE_LIMIT_ENABLED || random_int(1, 100) !== 1) {
        return;
    }
    try {
        app_db()->prepare(
            'DELETE FROM login_attempts WHERE updated_at < (NOW() - INTERVAL ? SECOND)
             ORDER BY updated_at LIMIT 500'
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
