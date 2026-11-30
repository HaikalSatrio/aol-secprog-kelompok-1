<?php
/**
 * Section 3 - file upload security tests.
 *
 * Every "attack" fixture below is a file a pentester would realistically send.
 * A passing run means the upload pipeline rejects it or neutralises it.
 */

declare(strict_types=1);

/** Builds a PNG chunk with a correct CRC32. */
function png_chunk(string $type, string $data): string
{
    return pack('N', strlen($data)) . $type . $data . pack('N', crc32($type . $data));
}

/**
 * Header-only PNG (no IDAT) with attacker-chosen dimensions.
 * getimagesize() reads IHDR, so this simulates a decompression bomb without
 * allocating gigabytes of RAM in the test suite.
 */
function png_header_only(int $width, int $height): string
{
    return "\x89PNG\r\n\x1a\n"
        . png_chunk('IHDR', pack('NNCCCCC', $width, $height, 8, 6, 0, 0, 0))
        . png_chunk('IEND', '');
}

echo "\n== Upload validation: happy path ==\n";

test('valid JPEG avatar is re-encoded to WebP, resized and randomly named', function () {
    fresh_dir(upload_dir('avatar'));

    $bytes = gd_bytes('jpeg', 800, 600);
    $src   = fixture('valid-avatar.jpg', $bytes);

    $name = upload_store_image_file($src, 'my-holiday-photo.jpg', strlen($bytes), 'avatar');

    ok(upload_filename_is_valid($name), 'stored name must be random hex + allowed extension');
    ok(!str_contains($name, 'holiday'), 'original filename must not leak into storage');
    same('webp', pathinfo($name, PATHINFO_EXTENSION));

    $path = upload_stored_path('avatar', $name);
    ok($path !== null && is_file($path), 'file must exist inside storage/avatars');

    same('image/webp', upload_detect_mime($path), 'stored bytes must be a real WebP');
    [$w, $h] = gd_size($path);
    same(512, $w, 'avatar longest side must be scaled to the 512 px box');
    same(384, $h);
});

test('product photo is scaled to the 1200 px box', function () {
    fresh_dir(upload_dir('product'));

    $bytes = gd_bytes('png', 2000, 1000);
    $src   = fixture('valid-product.png', $bytes);

    $name = upload_store_image_file($src, 'product.png', strlen($bytes), 'product');
    [$w, $h] = gd_size(upload_stored_path('product', $name));

    same(1200, $w);
    same(600, $h);
});

test('WebP source is accepted and stored as WebP', function () {
    fresh_dir(upload_dir('avatar'));

    $bytes = gd_bytes('webp', 300, 300);
    $src   = fixture('valid.webp', $bytes);

    $name = upload_store_image_file($src, 'photo.webp', strlen($bytes), 'avatar');
    same('image/webp', upload_detect_mime(upload_stored_path('avatar', $name)));
});

test('small image inside the box keeps its resolution', function () {
    fresh_dir(upload_dir('avatar'));

    $bytes = gd_bytes('png', 200, 150);
    $src   = fixture('small.png', $bytes);

    $name = upload_store_image_file($src, 'small.png', strlen($bytes), 'avatar');
    [$w, $h] = gd_size(upload_stored_path('avatar', $name));

    same(200, $w);
    same(150, $h);
});

test('no leftover temp files in the storage directory', function () {
    $leftovers = glob(upload_dir('avatar') . '/.tmp-*');
    same([], $leftovers === false ? [] : $leftovers);
});

echo "\n== Upload validation: polyglot / PHP payloads ==\n";

test('PNG with appended PHP payload is re-encoded and the payload is destroyed', function () {
    fresh_dir(upload_dir('avatar'));

    // Benign PHP marker: no dangerous function names, so endpoint AV does not
    // block the fixture, while still proving the payload cannot survive.
    $payload = gd_bytes('png', 300, 300) . '<?php echo 1; ?>';
    $src     = fixture('polyglot.png', $payload);

    // Sanity check: the fixture really looks like a PNG to libmagic.
    same('image/png', upload_detect_mime($src));

    $name   = upload_store_image_file($src, 'polyglot.png', strlen($payload), 'avatar');
    $stored = (string) file_get_contents(upload_stored_path('avatar', $name));

    ok(!str_contains($stored, '<?php'), 'PHP code must not survive re-encoding');
    ok(!str_contains($stored, 'echo 1'), 'payload string must not survive re-encoding');
    same('image/webp', upload_detect_mime(upload_stored_path('avatar', $name)));
});

test('JPEG with appended PHP payload is neutralised', function () {
    fresh_dir(upload_dir('avatar'));

    $payload = gd_bytes('jpeg', 400, 300) . "\n<?php echo 1; ?>";
    $src     = fixture('polyglot.jpg', $payload);
    $name    = upload_store_image_file($src, 'avatar.jpg', strlen($payload), 'avatar');

    $stored = (string) file_get_contents(upload_stored_path('avatar', $name));
    ok(!str_contains($stored, '<?php'));
    ok(!str_contains($stored, 'echo 1'));
});

test('PHP file renamed to .jpg is rejected because the content is not an image', function () {
    fresh_dir(upload_dir('avatar'));

    $payload = "<?php echo 1; ?>";
    $src     = fixture('shell.jpg', $payload);

    $e = throws(UploadRejected::class, fn () => upload_store_image_file($src, 'shell.jpg', strlen($payload), 'avatar'));
    contains('bukan gambar', $e->getMessage());
});

test('PHP payload with double extension .php.jpg is rejected', function () {
    $payload = "<?php echo 1; ?>";
    $src     = fixture('double.php.jpg', $payload);

    throws(UploadRejected::class, fn () => upload_store_image_file($src, 'double.php.jpg', strlen($payload), 'avatar'));
});

test('PHP extension is rejected even when the bytes are a valid image', function () {
    fresh_dir(upload_dir('avatar'));

    $payload = gd_bytes('png', 100, 100);
    $src     = fixture('valid-but-php.png', $payload);

    $e = throws(UploadRejected::class, fn () => upload_store_image_file($src, 'shell.php', strlen($payload), 'avatar'));
    contains('Format file tidak diizinkan', $e->getMessage());
});

echo "\n== Upload validation: extension / MIME / signature ==\n";

test('real MIME is used, so a fake Content-Type / extension cannot pass', function () {
    $text = str_repeat('A', 1000);
    $src  = fixture('cat.jpg', $text);

    $e = throws(UploadRejected::class, fn () => upload_store_image_file($src, 'cat.jpg', strlen($text), 'avatar'));
    contains('bukan gambar', $e->getMessage());
});

test('extension must match the detected image type (JPEG named .png)', function () {
    $bytes = gd_bytes('jpeg', 120, 120);
    $src   = fixture('mismatch.png', $bytes);

    $e = throws(UploadRejected::class, fn () => upload_store_image_file($src, 'mismatch.png', strlen($bytes), 'avatar'));
    contains('tidak cocok', $e->getMessage());
});

test('GIF is not on the allowlist', function () {
    $image = imagecreatetruecolor(50, 50);
    ob_start();
    imagegif($image);
    $bytes = (string) ob_get_clean();
    imagedestroy($image);

    $src = fixture('anim.gif', $bytes);
    throws(UploadRejected::class, fn () => upload_store_image_file($src, 'anim.gif', strlen($bytes), 'avatar'), 'gif must be rejected');
});

test('SVG (script carrier) is rejected', function () {
    $svg = '<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>';
    $src = fixture('xss.svg', $svg);

    $e = throws(UploadRejected::class, fn () => upload_store_image_file($src, 'xss.svg', strlen($svg), 'avatar'));
    contains('Format file tidak diizinkan', $e->getMessage());
});

test('ZIP renamed to .jpg is rejected', function () {
    $zip = "PK\x03\x04" . str_repeat("\x00", 200);
    $src = fixture('archive.jpg', $zip);

    throws(UploadRejected::class, fn () => upload_store_image_file($src, 'archive.jpg', strlen($zip), 'avatar'));
});

test('file without extension is rejected', function () {
    $bytes = gd_bytes('png', 100, 100);
    $src   = fixture('noext', $bytes);

    throws(UploadRejected::class, fn () => upload_store_image_file($src, 'noext', strlen($bytes), 'avatar'));
});

test('null byte in the filename is rejected', function () {
    $bytes = gd_bytes('png', 100, 100);
    $src   = fixture('nullbyte.png', $bytes);

    throws(UploadRejected::class, fn () => upload_store_image_file($src, "evil\0.png", strlen($bytes), 'avatar'));
});

test('file size must be between 1 byte and 2 MB', function () {
    $bytes = gd_bytes('jpeg', 100, 100);
    $src   = fixture('too-big.jpg', $bytes . str_repeat("\x00", 2 * 1024 * 1024));

    $e = throws(UploadRejected::class, fn () => upload_store_image_file($src, 'too-big.jpg', filesize($src), 'avatar'));
    contains('2 MB', $e->getMessage());

    $empty = fixture('empty.jpg', '');
    throws(UploadRejected::class, fn () => upload_store_image_file($empty, 'empty.jpg', 0, 'avatar'));
});

echo "\n== Upload validation: dimensions and decompression bombs ==\n";

test('image narrower/taller than the minimum is rejected', function () {
    $bytes = gd_bytes('png', 8, 8);
    $src   = fixture('tiny.png', $bytes);

    throws(UploadRejected::class, fn () => upload_store_image_file($src, 'tiny.png', strlen($bytes), 'avatar'));
});

test('image wider than 4096 px is rejected from the header', function () {
    $bytes = png_header_only(5000, 100);
    $src   = fixture('wide.png', $bytes);

    $e = throws(UploadRejected::class, fn () => upload_store_image_file($src, 'wide.png', strlen($bytes), 'avatar'));
    contains('Resolusi gambar terlalu besar', $e->getMessage());
});

test('decompression bomb (4050 x 4050, > 16 MP) is rejected', function () {
    $bytes = png_header_only(4050, 4050);
    $src   = fixture('bomb.png', $bytes);

    $e = throws(UploadRejected::class, fn () => upload_store_image_file($src, 'bomb.png', strlen($bytes), 'avatar'));
    contains('Resolusi gambar terlalu besar', $e->getMessage());
});

echo "\n== Upload validation: path traversal and filenames ==\n";

test('traversal in the client filename cannot control the stored path', function () {
    fresh_dir(upload_dir('avatar'));

    $bytes = gd_bytes('png', 100, 100);
    $src   = fixture('traversal.png', $bytes);

    $name = upload_store_image_file($src, '../../../../public/uploads/avatars/evil.png', strlen($bytes), 'avatar');

    ok(upload_filename_is_valid($name), 'stored name must still follow the random pattern');
    ok(!str_contains($name, '..') && !str_contains($name, '/'), 'stored name must not contain path separators');
    ok(is_file(upload_dir('avatar') . DIRECTORY_SEPARATOR . $name), 'file must land inside storage/avatars');
    ok(!file_exists(PROJECT_ROOT . '/public/uploads/avatars/evil.png'), 'nothing may be written into the public upload folder');
});

test('media resolver rejects traversal, absolute paths and wrong extensions', function () {
    fresh_dir(upload_dir('avatar'));

    $bytes = gd_bytes('png', 100, 100);
    $src   = fixture('media.png', $bytes);
    $name  = upload_store_image_file($src, 'media.png', strlen($bytes), 'avatar');

    ok(upload_media_path('avatars', $name) !== null, 'valid name must resolve');

    same(null, upload_media_path('avatars', '../avatars/' . $name));
    same(null, upload_media_path('avatars', '..\\..\\' . $name));
    same(null, upload_media_path('avatars', $name . '.php'));
    same(null, upload_media_path('avatars', 'shell.php'));
    same(null, upload_media_path('avatars', 'C:\\Windows\\win.ini'));
    same(null, upload_media_path('avatars', ''));
    same(null, upload_media_path('../../etc', $name));
    same(null, upload_media_path('products', $name), 'a file from avatars must not resolve as products');
});

test('upload_delete only deletes files inside the storage area', function () {
    fresh_dir(upload_dir('avatar'));

    $victim = fixture('victim.txt', 'do not delete me');
    upload_delete('avatar', '../../tests/tmp/fixtures/victim.txt');
    ok(is_file($victim), 'traversal filename must not delete arbitrary files');

    upload_delete('avatar', null);
    upload_delete('avatar', 'shell.php');

    $bytes = gd_bytes('png', 100, 100);
    $src   = fixture('deletable.png', $bytes);
    $name  = upload_store_image_file($src, 'deletable.png', strlen($bytes), 'avatar');
    ok(is_file(upload_dir('avatar') . '/' . $name));
    upload_delete('avatar', $name);
    ok(!is_file(upload_dir('avatar') . '/' . $name), 'own file must be deleted');
});

echo "\n== Upload plumbing: \$_FILES error codes and is_uploaded_file ==\n";

test('PHP upload error codes are mapped to safe messages', function () {
    $e = throws(UploadRejected::class, fn () => upload_store_image(['error' => UPLOAD_ERR_INI_SIZE, 'tmp_name' => '', 'name' => 'x.jpg', 'size' => 0], 'avatar'));
    contains('2 MB', $e->getMessage());

    $e = throws(UploadRejected::class, fn () => upload_store_image(['error' => UPLOAD_ERR_NO_FILE, 'tmp_name' => '', 'name' => 'x.jpg', 'size' => 0], 'avatar'));
    contains('Tidak ada file', $e->getMessage());
});

test('a path that is not a real HTTP upload is rejected', function () {
    $bytes = gd_bytes('jpeg', 50, 50);
    $src   = fixture('not-uploaded.jpg', $bytes);

    $e = throws(UploadRejected::class, fn () => upload_store_image([
        'error'    => UPLOAD_ERR_OK,
        'tmp_name' => $src,
        'name'     => 'not-uploaded.jpg',
        'size'     => strlen($bytes),
    ], 'avatar'));
    contains('tidak dapat diproses', $e->getMessage());
});

test('array-style file field (avatar[]) is rejected', function () {
    $bytes = gd_bytes('jpeg', 50, 50);
    $src   = fixture('array-field.jpg', $bytes);

    $e = throws(UploadRejected::class, fn () => upload_store_image([
        'error'    => [UPLOAD_ERR_OK],
        'tmp_name' => [$src],
        'name'     => ['array-field.jpg'],
        'size'     => [strlen($bytes)],
    ], 'avatar'));
    contains('tidak dapat diproses', $e->getMessage());
});
