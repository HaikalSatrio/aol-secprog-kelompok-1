<?php
/**
 * Akses PDO bersama untuk modul autentikasi.
 *
 * Menggunakan file konfigurasi yang sudah ada (app/config/database.php) agar
 * tidak menduplikasi kredensial. Variabel $pdo hasil include bersifat lokal
 * terhadap fungsi ini sehingga tidak bocor ke scope global pemanggil.
 */

function app_db(): PDO
{
    static $db = null;

    if ($db instanceof PDO) {
        return $db;
    }

    $pdo = null;
    require __DIR__ . '/../config/database.php';

    if (!$pdo instanceof PDO) {
        throw new RuntimeException('Database connection is not available.');
    }

    // Kompatibilitas: beberapa view lama mengandalkan variabel global $pdo
    // setelah `require_once app/config/database.php`. Karena file itu sudah
    // dimuat di dalam fungsi ini, require_once di view menjadi no-op; tanpa
    // penugasan berikut view tersebut akan melihat $pdo = null.
    $GLOBALS['pdo'] = $pdo;

    return $db = $pdo;
}
