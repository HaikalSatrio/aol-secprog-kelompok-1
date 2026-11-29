<?php
/**
 * Section 3 - profile ownership / IDOR / mass assignment tests.
 *
 * These tests call the same functions the controllers use, but with the
 * "attacker" payloads a pentester would send, and then inspect the database.
 */

declare(strict_types=1);

echo "\n== Profile: ownership and IDOR ==\n";

test('a user can update their own profile', function () {
    $pdo = test_pdo();

    $result = profile_update($pdo, 1, [
        'name'  => '  Budi   Santoso  ',
        'phone' => '+62 812-3456-7890',
        'bio'   => "Halo, saya Budi.\nSuka keamanan web.",
    ]);

    ok($result['ok'], 'update must succeed: ' . implode(' ', $result['errors']));
    same('Budi Santoso', $result['user']['name'], 'whitespace must be normalised');
    same('+62 812-3456-7890', $result['user']['phone']);
    contains('Halo, saya Budi.', (string) $result['user']['bio']);

    $row = $pdo->query('SELECT name FROM users WHERE id = 1')->fetch();
    same('Budi Santoso', $row['name'], 'database must be updated');
});

test('another user row is never touched (IDOR attempt)', function () {
    $pdo = test_pdo();

    $before = $pdo->query('SELECT name, phone, bio FROM users WHERE id = 2')->fetch();

    $result = profile_update($pdo, 1, [
        'id'      => 2,
        'user_id' => 2,
        'name'    => 'Hacked Administrator',
        'phone'   => '+62 895-0000-0000',
        'bio'     => 'pwned',
    ]);

    ok($result['ok'], 'own update must still succeed');
    same(1, (int) $result['user']['id'], 'only the session user may be updated');

    $after = $pdo->query('SELECT name, phone, bio FROM users WHERE id = 2')->fetch();
    same($before, $after, 'user id 2 must be byte-identical');
});

test('updating a non-existent user fails without creating rows', function () {
    $pdo = test_pdo();

    $result = profile_update($pdo, 999, ['name' => 'Ghost']);
    ok(!$result['ok']);
    same(3, (int) $pdo->query('SELECT COUNT(*) FROM users')->fetchColumn());
});

echo "\n== Profile: mass assignment ==\n";

test('role, status, email, password and avatar cannot be changed through the profile form', function () {
    $pdo = test_pdo();

    $before = $pdo->query('SELECT role, status, email, password, avatar FROM users WHERE id = 1')->fetch();

    $result = profile_update($pdo, 1, [
        'name'     => 'John Customer',
        'role'     => 'admin',
        'status'   => 'active',
        'email'    => 'attacker@evil.test',
        'password' => 'plaintext',
        'avatar'   => 'shell.php',
        'is_admin' => 1,
    ]);
    ok($result['ok']);

    $after = $pdo->query('SELECT role, status, email, password, avatar FROM users WHERE id = 1')->fetch();
    same($before, $after, 'non-allowlisted columns must stay unchanged');
    same('customer', $after['role'], 'privilege escalation via mass assignment must fail');
});

echo "\n== Profile: input validation ==\n";

test('empty or too long names are rejected', function () {
    $pdo = test_pdo();

    $r = profile_update($pdo, 1, ['name' => '   ']);
    ok(!$r['ok']);
    contains('wajib diisi', implode(' ', $r['errors']));

    $r = profile_update($pdo, 1, ['name' => str_repeat('a', 101)]);
    ok(!$r['ok']);
    contains('100 karakter', implode(' ', $r['errors']));

    $r = profile_update($pdo, 1, ['name' => str_repeat('a', 100)]);
    ok($r['ok'], 'exactly 100 characters must be accepted');
});

test('array payloads (name[]=x) are rejected instead of coerced', function () {
    $pdo = test_pdo();

    $r = profile_update($pdo, 1, ['name' => ['x'], 'phone' => ['y'], 'bio' => ['z']]);
    ok(!$r['ok']);
    same(3, count($r['errors']), 'each array field must produce one error');
});

test('phone must look like a phone number', function () {
    $pdo = test_pdo();

    ok(!profile_update($pdo, 1, ['name' => 'A', 'phone' => '0812abc'])[  'ok' ], 'letters must be rejected');
    ok(!profile_update($pdo, 1, ['name' => 'A', 'phone' => '12345'])['ok'], 'fewer than 7 digits must be rejected');
    ok(!profile_update($pdo, 1, ['name' => 'A', 'phone' => '+62 812 3456 7890 0000'])['ok'], 'over 20 characters must be rejected');

    $r = profile_update($pdo, 1, ['name' => 'A', 'phone' => '081234567890']);
    ok($r['ok'], 'plain Indonesian mobile number must be accepted');

    $r = profile_update($pdo, 1, ['name' => 'A', 'phone' => '']);
    ok($r['ok'], 'empty phone clears the field');
    same(null, $r['user']['phone']);
});

test('bio is limited to 500 characters and keeps line breaks', function () {
    $pdo = test_pdo();

    $r = profile_update($pdo, 1, ['name' => 'A', 'bio' => str_repeat('b', 501)]);
    ok(!$r['ok']);
    contains('500 karakter', implode(' ', $r['errors']));

    $r = profile_update($pdo, 1, ['name' => 'A', 'bio' => "Baris 1\n\n\n\nBaris 2"]);
    ok($r['ok']);
    same("Baris 1\n\nBaris 2", $r['user']['bio'], 'excess blank lines must be collapsed');
});

test('control characters are stripped, invalid UTF-8 is rejected', function () {
    $pdo = test_pdo();

    $r = profile_update($pdo, 1, ['name' => "Bu\x00di\x1F"]);
    ok($r['ok']);
    same('Budi', $r['user']['name']);

    $r = profile_update($pdo, 1, ['name' => "\xFF\xFE"]);
    ok(!$r['ok'], 'invalid UTF-8 must be rejected');
});

echo "\n== Profile: avatar binding ==\n";

test('avatar filename must follow the server-generated pattern', function () {
    $pdo = test_pdo();

    throws(InvalidArgumentException::class, fn () => profile_set_avatar($pdo, 1, '../../shell.php'));
    throws(InvalidArgumentException::class, fn () => profile_set_avatar($pdo, 1, 'shell.php'));

    $valid = bin2hex(random_bytes(16)) . '.webp';
    profile_set_avatar($pdo, 1, $valid);

    same($valid, $pdo->query('SELECT avatar FROM users WHERE id = 1')->fetchColumn());
    same(null, $pdo->query('SELECT avatar FROM users WHERE id = 2')->fetchColumn(), 'other users are untouched');
});

echo "\n== Profile: account lookup ==\n";

test('profile lookup reports status and handles unknown ids', function () {
    $pdo = test_pdo();

    same(null, profile_find_user($pdo, 0));
    same(null, profile_find_user($pdo, 999));

    $suspended = profile_find_user($pdo, 3);
    ok($suspended !== null);
    same('suspended', $suspended['status'], 'controller must be able to block suspended accounts');
});
