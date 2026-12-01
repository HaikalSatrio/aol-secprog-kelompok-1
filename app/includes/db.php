<?php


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

    
    $GLOBALS['pdo'] = $pdo;

    return $db = $pdo;
}
