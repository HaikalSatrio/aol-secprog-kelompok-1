<?php
/**
 * Serves stored images from the private storage area.
 *
 * This is the only way an uploaded file can reach the browser: the storage
 * directory itself is outside the DocumentRoot, so Apache can never execute or
 * list it. Filenames must match the server-generated pattern
 * (32 hex chars + .webp/.png/.jpg); anything else is a flat 404.
 */

require_once __DIR__ . '/../app/includes/upload.php';

$type     = $_GET['type'] ?? '';
$filename = $_GET['f'] ?? '';

// Arrays ("?type[]=x") are rejected instead of being coerced.
if (!is_string($type) || !is_string($filename)) {
    media_not_found();
}

$path = upload_media_path($type, $filename);

if ($path === null) {
    media_not_found();
}

$mime = upload_media_mime($path);
$size = filesize($path);
$name = basename($path);

header('Content-Type: ' . $mime);
header('Content-Length: ' . ($size === false ? 0 : $size));
header('X-Content-Type-Options: nosniff');
header('Content-Security-Policy: default-src \'none\'; sandbox');
header('Cross-Origin-Resource-Policy: same-origin');
header('X-Frame-Options: DENY');
header('Referrer-Policy: no-referrer');
header('X-Permitted-Cross-Domain-Policies: none');
header('Content-Disposition: inline; filename="' . $name . '"');
header('Cache-Control: public, max-age=31536000, immutable');

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'HEAD') {
    exit;
}

readfile($path);
exit;

function media_not_found(): never
{
    http_response_code(404);
    header('Content-Type: text/plain; charset=UTF-8');
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: no-store');
    echo 'Not found';
    exit;
}
