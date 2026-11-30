<?php
/**
 * Secure image upload handling.
 *
 * Security properties (mapped to the AoL checklist):
 *  - Extension, real MIME type and image signature are all validated (not $_FILES['type']).
 *  - The image is decoded and re-encoded, so appended/embedded PHP or metadata is destroyed.
 *  - The stored filename is 32 random hex chars plus an extension chosen by the server.
 *  - Files are stored outside the DocumentRoot, so the web server can never execute them.
 *  - Size (bytes), dimensions and total pixel count are capped (decompression-bomb guard).
 *  - Path traversal is impossible: no user-supplied path/filename reaches the filesystem.
 */

declare(strict_types=1);

/** Thrown for every rejected upload. The message is safe to show to the user. */
final class UploadRejected extends RuntimeException
{
}

const UPLOAD_MAX_BYTES    = 2 * 1024 * 1024; // 2 MB per file
const UPLOAD_MAX_SIDE     = 4096;            // px, hard cap for width/height
const UPLOAD_MAX_PIXELS   = 16000000;        // 16 MP, decompression-bomb guard
const UPLOAD_MIN_SIDE     = 16;              // px, reject empty/tracker images
const UPLOAD_AVATAR_BOX   = 512;             // px, longest side of stored avatar
const UPLOAD_PRODUCT_BOX  = 1200;            // px, longest side of stored product image

const UPLOAD_ALLOWED_EXT  = ['jpg', 'jpeg', 'png', 'webp'];
const UPLOAD_ALLOWED_MIME = ['image/jpeg', 'image/png', 'image/webp'];

/** kind => storage sub-directory (also the only accepted values for media.php?type=). */
const UPLOAD_KIND_DIRS = [
    'avatar'  => 'avatars',
    'product' => 'products',
];

/**
 * Root of the private storage area.
 *
 * In Docker the repository is mounted at /var/www/html and only public/ is the
 * DocumentRoot, so "storage/" is unreachable over HTTP. The env override exists
 * for tests and for deployments that mount the storage volume elsewhere.
 */
function upload_storage_root(): string
{
    $env = getenv('UPLOAD_STORAGE_PATH');
    if (is_string($env) && $env !== '') {
        return rtrim(str_replace(['/', '\\'], DIRECTORY_SEPARATOR, $env), DIRECTORY_SEPARATOR);
    }

    return dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'storage';
}

function upload_dir(string $kind): string
{
    if (!isset(UPLOAD_KIND_DIRS[$kind])) {
        throw new InvalidArgumentException('Unknown upload kind.');
    }

    return upload_storage_root() . DIRECTORY_SEPARATOR . UPLOAD_KIND_DIRS[$kind];
}

function upload_ensure_dir(string $kind): string
{
    $dir = upload_dir($kind);

    if (!is_dir($dir) && !mkdir($dir, 0770, true) && !is_dir($dir)) {
        error_log('Upload: cannot create storage directory ' . $dir);
        throw new UploadRejected('Penyimpanan foto sedang tidak tersedia. Hubungi administrator.');
    }

    // is_writable() is unreliable on some platforms (Windows ACLs, mounted
    // volumes), so probe with a real create+delete instead of trusting it.
    $probePath = $dir . DIRECTORY_SEPARATOR . '.probe-' . bin2hex(random_bytes(6));
    $probe     = @fopen($probePath, 'x');

    if ($probe === false) {
        error_log('Upload: storage directory is not writable: ' . $dir);
        throw new UploadRejected('Penyimpanan foto sedang tidak tersedia. Hubungi administrator.');
    }

    fclose($probe);
    @unlink($probePath);

    return $dir;
}

/** Human readable (and non-leaky) message for $_FILES['error'] codes. */
function upload_error_message(int $code): string
{
    return match ($code) {
        UPLOAD_ERR_INI_SIZE, UPLOAD_ERR_FORM_SIZE => 'Ukuran file melebihi batas 2 MB.',
        UPLOAD_ERR_PARTIAL   => 'File hanya ter-upload sebagian. Silakan ulangi.',
        UPLOAD_ERR_NO_FILE   => 'Tidak ada file yang dipilih.',
        UPLOAD_ERR_NO_TMP_DIR, UPLOAD_ERR_CANT_WRITE => 'Server gagal menyimpan file. Silakan coba lagi.',
        UPLOAD_ERR_EXTENSION => 'Upload dihentikan oleh server.',
        default              => 'File tidak dapat diproses.',
    };
}

/** Lower-cased extension taken from the *client* name; never used as a path. */
function upload_client_extension(string $originalName): string
{
    if ($originalName === '' || str_contains($originalName, "\0")) {
        return '';
    }

    // Strip any directory component the browser may have sent (IE style paths).
    $base = basename(str_replace('\\', '/', $originalName));
    $ext  = strtolower(pathinfo($base, PATHINFO_EXTENSION));

    return preg_match('/\A[a-z0-9]{1,5}\z/', $ext) === 1 ? $ext : '';
}

function upload_mime_allowed_for_ext(string $ext): bool
{
    return in_array($ext, UPLOAD_ALLOWED_EXT, true);
}

function upload_extension_matches_mime(string $ext, string $mime): bool
{
    return match ($mime) {
        'image/jpeg' => $ext === 'jpg' || $ext === 'jpeg',
        'image/png'  => $ext === 'png',
        'image/webp' => $ext === 'webp',
        default      => false,
    };
}

/** Detects the *real* type from the file bytes, ignoring the client-supplied type. */
function upload_detect_mime(string $path): string
{
    $finfo = new finfo(FILEINFO_MIME_TYPE);
    $mime  = $finfo->file($path);

    return is_string($mime) ? strtolower($mime) : '';
}

function upload_validate_bytes(string $sourcePath, int $declaredSize): int
{
    if ($declaredSize <= 0 || $declaredSize > UPLOAD_MAX_BYTES) {
        throw new UploadRejected('Ukuran file harus antara 1 byte dan 2 MB.');
    }

    if (!is_file($sourcePath) || !is_readable($sourcePath)) {
        throw new UploadRejected('File tidak dapat dibaca oleh server.');
    }

    $realSize = filesize($sourcePath);
    if ($realSize === false || $realSize <= 0 || $realSize > UPLOAD_MAX_BYTES) {
        throw new UploadRejected('Ukuran file harus antara 1 byte dan 2 MB.');
    }

    return $realSize;
}

/**
 * Validates and re-encodes an image that is already on disk (the PHP tmp upload
 * usually, or a fixture in tests).
 *
 * @return string the random filename that was stored
 */
function upload_store_image_file(string $sourcePath, string $originalName, int $declaredSize, string $kind): string
{
    // Fail closed when the server cannot re-encode images (GD missing).
    if (!function_exists('imagecreatefromstring') || !function_exists('imagewebp')) {
        error_log('Upload: GD is not available, refusing to store raw images.');
        throw new UploadRejected('Pemrosesan gambar tidak tersedia di server. Hubungi administrator.');
    }

    upload_validate_bytes($sourcePath, $declaredSize);

    // 1. Extension allowlist (client name only decides whether we even look further).
    $ext = upload_client_extension($originalName);
    if ($ext === '' || !upload_mime_allowed_for_ext($ext)) {
        throw new UploadRejected('Format file tidak diizinkan. Gunakan JPG, PNG, atau WebP.');
    }

    // 2. Real MIME type from the file signature, not from $_FILES['type'].
    $mime = upload_detect_mime($sourcePath);
    if (!in_array($mime, UPLOAD_ALLOWED_MIME, true)) {
        throw new UploadRejected('Isi file bukan gambar JPG, PNG, atau WebP yang valid.');
    }

    // 3. Extension must agree with the detected content (blocks shell.php.jpg tricks).
    if (!upload_extension_matches_mime($ext, $mime)) {
        throw new UploadRejected('Ekstensi file tidak cocok dengan isi file.');
    }

    // 4. Dimension / pixel limits are checked from the header BEFORE decoding.
    $info = @getimagesize($sourcePath);
    if (!is_array($info) || !isset($info[0], $info[1], $info['mime'])) {
        throw new UploadRejected('Gambar tidak valid atau rusak.');
    }

    $width  = (int) $info[0];
    $height = (int) $info[1];

    if (strtolower((string) $info['mime']) !== $mime) {
        throw new UploadRejected('Gambar tidak valid atau rusak.');
    }

    if ($width < UPLOAD_MIN_SIDE || $height < UPLOAD_MIN_SIDE) {
        throw new UploadRejected('Resolusi gambar terlalu kecil (minimum ' . UPLOAD_MIN_SIDE . ' px).');
    }

    if ($width > UPLOAD_MAX_SIDE || $height > UPLOAD_MAX_SIDE || ($width * $height) > UPLOAD_MAX_PIXELS) {
        throw new UploadRejected('Resolusi gambar terlalu besar (maksimum ' . UPLOAD_MAX_SIDE . ' px per sisi, 16 MP).');
    }

    // 5. Decode and re-encode. The original bytes never reach the storage area.
    $raw = file_get_contents($sourcePath);
    if ($raw === false || $raw === '') {
        throw new UploadRejected('Gambar tidak valid atau rusak.');
    }

    $image = @imagecreatefromstring($raw);
    unset($raw);

    if ($image === false) {
        throw new UploadRejected('Gambar tidak valid atau rusak.');
    }

    // Re-check after decoding: the parser, not the header, has the last word.
    $width  = imagesx($image);
    $height = imagesy($image);
    if ($width < UPLOAD_MIN_SIDE || $height < UPLOAD_MIN_SIDE
        || $width > UPLOAD_MAX_SIDE || $height > UPLOAD_MAX_SIDE
        || ($width * $height) > UPLOAD_MAX_PIXELS) {
        imagedestroy($image);
        throw new UploadRejected('Resolusi gambar tidak diizinkan.');
    }

    $image = upload_downscale($image, $kind);

    [$outExt, $outMime] = upload_output_format($mime);
    $dir   = upload_ensure_dir($kind);
    $final = $dir . DIRECTORY_SEPARATOR . bin2hex(random_bytes(16)) . '.' . $outExt;

    // Write to a dot-prefixed temp file first, then rename atomically.
    $tmp = $dir . DIRECTORY_SEPARATOR . '.tmp-' . bin2hex(random_bytes(8));

    try {
        $written = match ($outExt) {
            'webp'  => imagewebp($image, $tmp, 82),
            'png'   => imagepng($image, $tmp, 6),
            default => imagejpeg($image, $tmp, 85),
        };

        if (!$written || !is_file($tmp)) {
            throw new UploadRejected('Gambar gagal diproses. Silakan coba file lain.');
        }

        // The stored bytes must be a plain image according to finfo as well.
        if (upload_detect_mime($tmp) !== $outMime) {
            throw new UploadRejected('Gambar gagal diproses. Silakan coba file lain.');
        }

        @chmod($tmp, 0640);

        if (!rename($tmp, $final)) {
            throw new UploadRejected('Gambar gagal disimpan. Silakan coba lagi.');
        }
    } catch (Throwable $e) {
        if (is_file($tmp)) {
            @unlink($tmp);
        }
        imagedestroy($image);

        if ($e instanceof UploadRejected) {
            throw $e;
        }

        error_log('Upload: processing failed: ' . $e->getMessage());
        throw new UploadRejected('Gambar gagal diproses. Silakan coba file lain.');
    }

    imagedestroy($image);

    return basename($final);
}

/** @param GdImage $image */
function upload_downscale(GdImage $image, string $kind): GdImage
{
    $box   = $kind === 'product' ? UPLOAD_PRODUCT_BOX : UPLOAD_AVATAR_BOX;
    $width = imagesx($image);
    $height = imagesy($image);
    $scale = min(1.0, $box / max($width, $height));

    if ($scale >= 1.0) {
        return $image;
    }

    $newWidth  = max(1, (int) round($width * $scale));
    $newHeight = max(1, (int) round($height * $scale));
    $resized   = imagescale($image, $newWidth, $newHeight, IMG_BICUBIC_FIXED);

    if ($resized === false) {
        return $image;
    }

    return $resized;
}

/** @return array{0: string, 1: string} [extension, mime] chosen by the server */
function upload_output_format(string $sourceMime): array
{
    if ((imagetypes() & IMG_WEBP) === IMG_WEBP) {
        return ['webp', 'image/webp'];
    }

    // Fallback keeps transparency for PNG/WebP sources instead of turning it black.
    if ($sourceMime === 'image/png' || $sourceMime === 'image/webp') {
        return ['png', 'image/png'];
    }

    return ['jpg', 'image/jpeg'];
}

/**
 * Full pipeline for one $_FILES entry.
 *
 * @param array<string, mixed> $file
 */
function upload_store_image(array $file, string $kind): string
{
    $error = $file['error'] ?? UPLOAD_ERR_NO_FILE;
    if (!is_int($error)) {
        throw new UploadRejected('File tidak dapat diproses.');
    }

    if ($error !== UPLOAD_ERR_OK) {
        throw new UploadRejected(upload_error_message($error));
    }

    $tmpName = $file['tmp_name'] ?? '';
    $name    = $file['name'] ?? '';
    $size    = $file['size'] ?? 0;

    if (!is_string($tmpName) || $tmpName === '' || !is_uploaded_file($tmpName)) {
        throw new UploadRejected('File tidak dapat diproses.');
    }

    if (!is_string($name) || !is_numeric($size)) {
        throw new UploadRejected('File tidak dapat diproses.');
    }

    return upload_store_image_file($tmpName, $name, (int) $size, $kind);
}

/** A stored filename is exactly 32 hex chars + a server-chosen extension. */
function upload_filename_is_valid(string $filename): bool
{
    return preg_match('/\A[a-f0-9]{32}\.(?:webp|png|jpg)\z/', $filename) === 1;
}

/** Absolute path of an existing stored image, or null. Blocks traversal by construction. */
function upload_stored_path(string $kind, ?string $filename): ?string
{
    if (!is_string($filename) || !upload_filename_is_valid($filename) || !isset(UPLOAD_KIND_DIRS[$kind])) {
        return null;
    }

    $base = realpath(upload_dir($kind));
    if ($base === false) {
        return null;
    }

    $path = realpath($base . DIRECTORY_SEPARATOR . $filename);
    if ($path === false || !is_file($path)) {
        return null;
    }

    // Belt and braces: the resolved path must stay inside the storage directory.
    $prefix = rtrim($base, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
    if (!str_starts_with($path, $prefix)) {
        return null;
    }

    return $path;
}

/** Resolves media.php input ("type" = avatars|products) to a safe absolute path. */
function upload_media_path(string $type, string $filename): ?string
{
    $kind = array_search($type, UPLOAD_KIND_DIRS, true);
    if ($kind === false) {
        return null;
    }

    return upload_stored_path($kind, $filename);
}

function upload_media_mime(string $path): string
{
    return match (strtolower(pathinfo($path, PATHINFO_EXTENSION))) {
        'webp'  => 'image/webp',
        'png'   => 'image/png',
        default => 'image/jpeg',
    };
}

/** Public URL for a stored image, or null when the value is empty/invalid. */
function upload_public_url(string $kind, ?string $filename): ?string
{
    if (!is_string($filename) || !upload_filename_is_valid($filename) || !isset(UPLOAD_KIND_DIRS[$kind])) {
        return null;
    }

    return '/media.php?type=' . rawurlencode(UPLOAD_KIND_DIRS[$kind])
        . '&f=' . rawurlencode($filename);
}

/** Deletes an old file; silently ignores unknown/traversal names. */
function upload_delete(string $kind, ?string $filename): void
{
    $path = upload_stored_path($kind, $filename);
    if ($path !== null) {
        @unlink($path);
    }
}
