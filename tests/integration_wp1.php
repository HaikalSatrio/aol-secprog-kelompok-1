<?php
/**
 * Integration test WP1 — dijalankan terhadap stack ShopSecure lokal.
 *
 * Prasyarat:
 *   - web berjalan (default http://localhost:8090)
 *   - database dapat diakses (default 127.0.0.1:3307)
 *   - migrasi 001_auth_session.sql sudah diterapkan
 *
 * Contoh:
 *   WP1_BASE_URL=http://localhost:8090 \
 *   WP1_DB_HOST=127.0.0.1 WP1_DB_PORT=3307 WP1_DB_USER=secprog_user WP1_DB_PASS=... \
 *   php tests/integration_wp1.php
 *
 * Tidak ada kredensial yang ditulis di file ini.
 */

declare(strict_types=1);

$base = rtrim(getenv('WP1_BASE_URL') ?: 'http://localhost:8090', '/');
$idleUrl = getenv('WP1_IDLE_URL') ?: '';
$absUrl = getenv('WP1_ABS_URL') ?: '';

$pass = 0;
$fail = 0;
$skip = 0;
$results = [];

function check(string $id, string $desc, bool $ok, string $detail = ''): void
{
    global $pass, $fail, $results;
    if ($ok) {
        $pass++;
        $results[] = sprintf('PASS   %-22s %s', $id, $desc);
    } else {
        $fail++;
        $results[] = sprintf('FAIL   %-22s %s%s', $id, $desc, $detail !== '' ? ' — ' . $detail : '');
    }
}

function skipped(string $id, string $desc, string $why): void
{
    global $skip, $results;
    $skip++;
    $results[] = sprintf('BLOCKED %-21s %s — %s', $id, $desc, $why);
}

// ------------------------------------------------------------------ HTTP client
final class Http
{
    public string $jar;

    public function __construct(public string $base, ?string $jar = null)
    {
        $this->jar = $jar ?: tempnam(sys_get_temp_dir(), 'wp1jar');
        file_put_contents($this->jar, '');
    }

    /** @return array{status:int,body:string,headers:string} */
    public function request(string $method, string $path, array|string|null $data = null, array $headers = []): array
    {
        $ch = curl_init($this->base . $path);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HEADER         => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_COOKIEJAR      => $this->jar,
            CURLOPT_COOKIEFILE     => $this->jar,
            CURLOPT_TIMEOUT        => 20,
            CURLOPT_CUSTOMREQUEST  => $method,
            CURLOPT_HTTPHEADER     => $headers,
        ]);
        if ($data !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, is_array($data) ? http_build_query($data) : $data);
        }
        $raw = (string) curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $headerSize = (int) curl_getinfo($ch, CURLINFO_HEADER_SIZE);
        curl_close($ch);

        return [
            'status'  => $status,
            'headers' => substr($raw, 0, $headerSize),
            'body'    => substr($raw, $headerSize),
        ];
    }

    public function get(string $path): array
    {
        return $this->request('GET', $path);
    }

    public function post(string $path, array|string $data): array
    {
        return $this->request('POST', $path, $data);
    }

    public function csrf(string $page): ?string
    {
        $res = $this->get($page);
        if (preg_match('/name="csrf_token" value="([A-Za-z0-9]+)"/', $res['body'], $m) === 1) {
            return $m[1];
        }
        return null;
    }

    public function login(string $email, string $password, string $page = '/login.php'): array
    {
        $token = $this->csrf($page);
        if ($token === null) {
            return ['status' => 0, 'body' => 'no-csrf-token', 'headers' => ''];
        }
        return $this->post('/actions/do_login.php', [
            'csrf_token' => $token,
            'email'      => $email,
            'password'   => $password,
        ]);
    }

    public function isAuthenticated(): bool
    {
        $res = $this->get('/index.php');
        return str_contains($res['body'], 'Logout');
    }
}

// ------------------------------------------------------------------ database
function db(): ?PDO
{
    static $pdo = null;
    static $failed = false;
    if ($pdo instanceof PDO) {
        return $pdo;
    }
    if ($failed) {
        return null;
    }
    $host = getenv('WP1_DB_HOST') ?: '127.0.0.1';
    $port = getenv('WP1_DB_PORT') ?: '3307';
    $name = getenv('WP1_DB_NAME') ?: 'aol_secprog';
    $user = getenv('WP1_DB_USER') ?: '';
    $pass = getenv('WP1_DB_PASS') ?: '';
    try {
        $pdo = new PDO("mysql:host=$host;port=$port;dbname=$name;charset=utf8mb4", $user, $pass, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
        return $pdo;
    } catch (Throwable $e) {
        $failed = true;
        return null;
    }
}

function q(string $sql, array $params = []): array
{
    $pdo = db();
    if (!$pdo) {
        return [];
    }
    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
    return $stmt->fetchAll();
}

function reset_limits(): void
{
    $pdo = db();
    if ($pdo) {
        $pdo->exec('DELETE FROM login_attempts');
    }
}

/** Password seed dibaca dari komentar seed.sql (tidak di-hardcode di test). */
function seed_password(string $role): ?string
{
    $sql = @file_get_contents(__DIR__ . '/../database/seed.sql');
    if (!is_string($sql)) {
        return null;
    }
    $map = ['admin' => 'Admin', 'seller' => 'Seller', 'customer' => 'Customer'];
    $label = $map[$role] ?? null;
    if ($label === null) {
        return null;
    }
    if (preg_match('/' . preg_quote($label, '/') . ':\s+\S+\s+\/\s+(\S+)/', $sql, $m) === 1) {
        return $m[1];
    }
    return null;
}

function unique_email(string $tag): string
{
    return $tag . '.' . bin2hex(random_bytes(4)) . '@wp1test.local';
}

$dbReady = db() !== null;
$stamp = bin2hex(random_bytes(3));

// ============================================================ 1. REGISTRASI
reset_limits();
$strongPw = 'quiet-meadow-lantern-42x';

$cust = new Http($base);
$emailCust = unique_email('cust');
$token = $cust->csrf('/register.php');
$res = $cust->post('/actions/do_register.php', [
    'csrf_token' => $token, 'name' => 'Customer Test', 'email' => $emailCust,
    'password' => $strongPw, 'role' => 'customer',
]);
check('REG-CUSTOMER', 'Registrasi customer berhasil', $res['status'] === 302 && str_contains($res['headers'], '/login.php'),
    'status=' . $res['status']);
if ($dbReady) {
    $row = q('SELECT role FROM users WHERE email = ?', [$emailCust]);
    check('REG-CUSTOMER-DB', 'Role tersimpan = customer', ($row[0]['role'] ?? '') === 'customer');
}

$seller = new Http($base);
$emailSeller = unique_email('seller');
$token = $seller->csrf('/register.php');
$res = $seller->post('/actions/do_register.php', [
    'csrf_token' => $token, 'name' => 'Seller Test', 'email' => $emailSeller,
    'password' => $strongPw, 'role' => 'seller',
]);
check('REG-SELLER', 'Registrasi seller berhasil', $res['status'] === 302 && str_contains($res['headers'], '/login.php'));
if ($dbReady) {
    $row = q('SELECT role FROM users WHERE email = ?', [$emailSeller]);
    check('REG-SELLER-DB', 'Role tersimpan = seller', ($row[0]['role'] ?? '') === 'seller');
}

// role admin harus ditolak
$emailAdmin = unique_email('admin');
$token = $cust->csrf('/register.php');
$res = $cust->post('/actions/do_register.php', [
    'csrf_token' => $token, 'name' => 'Admin Test', 'email' => $emailAdmin,
    'password' => $strongPw, 'role' => 'admin',
]);
$adminCreated = $dbReady ? count(q('SELECT id FROM users WHERE email = ?', [$emailAdmin])) : 0;
check('REG-ROLE-ADMIN', 'Registrasi role=admin ditolak', $adminCreated === 0,
    'user dibuat=' . $adminCreated);

// kebijakan password
$emailShort = unique_email('short');
$token = $cust->csrf('/register.php');
$res = $cust->post('/actions/do_register.php', [
    'csrf_token' => $token, 'name' => 'Short Pw', 'email' => $emailShort,
    'password' => 'Short123!', 'role' => 'customer',
]);
$shortCreated = $dbReady ? count(q('SELECT id FROM users WHERE email = ?', [$emailShort])) : 0;
check('POLICY-LENGTH', 'Password < 15 karakter ditolak saat registrasi', $shortCreated === 0,
    'user dibuat=' . $shortCreated);

$emailCommon = unique_email('common');
$token = $cust->csrf('/register.php');
$res = $cust->post('/actions/do_register.php', [
    'csrf_token' => $token, 'name' => 'Common Pw', 'email' => $emailCommon,
    'password' => 'passwordpassword', 'role' => 'customer',
]);
$commonCreated = $dbReady ? count(q('SELECT id FROM users WHERE email = ?', [$emailCommon])) : 0;
check('POLICY-COMMON', 'Password umum ditolak saat registrasi', $commonCreated === 0,
    'user dibuat=' . $commonCreated);

// ============================================================ 2. CSRF
$noCsrf = new Http($base);
$res = $noCsrf->post('/actions/do_login.php', ['email' => 'a@b.c', 'password' => 'x']);
check('CSRF-LOGIN', 'Login tanpa token CSRF ditolak (403)', $res['status'] === 403, 'status=' . $res['status']);

$noCsrf->get('/login.php');
$res = $noCsrf->post('/actions/do_logout.php', []);
check('CSRF-LOGOUT', 'Logout tanpa token CSRF ditolak', in_array($res['status'], [400, 403], true),
    'status=' . $res['status']);

// ============================================================ 3. LOGIN
reset_limits();
$adminPw = seed_password('admin');
if ($adminPw === null) {
    skipped('LOGIN-SEED', 'Login kredensial seed', 'password seed tidak dapat dibaca');
} else {
    $admin = new Http($base);
    $res = $admin->login('admin@shopsecure.com', $adminPw);
    check('LOGIN-SEED', 'Login kredensial seed berhasil', $res['status'] === 302 && str_contains($res['headers'], '/index.php'),
        'status=' . $res['status']);
    check('LOGIN-SEED-NAV', 'Navigasi menampilkan status login', $admin->isAuthenticated());

    if ($dbReady) {
        $row = q('SELECT password FROM users WHERE email = ?', ['admin@shopsecure.com']);
        $hash = $row[0]['password'] ?? '';
        check('HASH-MIGRATION', 'Hash seed di-upgrade ke Argon2id setelah login',
            str_starts_with($hash, '$argon2id$'), 'prefix=' . substr($hash, 0, 10));
    }

    // logout
    $token = $admin->csrf('/index.php');
    $res = $admin->post('/actions/do_logout.php', ['csrf_token' => $token]);
    check('LOGOUT', 'Logout mengarahkan ke /login.php', $res['status'] === 302 && str_contains($res['headers'], '/login.php'));
    check('LOGOUT-INVALIDATED', 'Session tidak valid setelah logout', !$admin->isAuthenticated());
}

// respons generik: email tidak dikenal vs password salah
reset_limits();
$a = new Http($base);
$resUnknown = $a->login('nobody-' . $stamp . '@wp1test.local', 'SomeWrongPass!123');
reset_limits();
$b = new Http($base);
$resWrong = $b->login('admin@shopsecure.com', 'SomeWrongPass!123');
check('AUTH-GENERIC-UNKNOWN', 'Email tidak dikenal ditolak', $resUnknown['status'] === 302 && !$a->isAuthenticated());
check('AUTH-GENERIC-WRONG', 'Password salah ditolak', $resWrong['status'] === 302 && !$b->isAuthenticated());

$pdoReady = $dbReady;
if ($pdoReady) {
    $expected = 'Email atau password tidak valid.';
    check('AUTH-GENERIC-MSG', 'Tidak ada pesan pembeda pada respons',
        str_contains($resUnknown['headers'], 'Location: /login.php')
        && str_contains($resWrong['headers'], 'Location: /login.php')
        && str_contains($a->get('/login.php')['body'], $expected)
        && str_contains($b->get('/login.php')['body'], $expected));
}

// akun suspended: pesan harus generik
if ($dbReady) {
    $emailSuspend = unique_email('susp');
    $s = new Http($base);
    $token = $s->csrf('/register.php');
    $s->post('/actions/do_register.php', [
        'csrf_token' => $token, 'name' => 'Susp Test', 'email' => $emailSuspend,
        'password' => $strongPw, 'role' => 'customer',
    ]);
    $pdo = db();
    $pdo->prepare('UPDATE users SET status = ? WHERE email = ?')->execute(['suspended', $emailSuspend]);

    reset_limits();
    $s2 = new Http($base);
    $resSusp = $s2->login($emailSuspend, $strongPw);
    check('AUTH-SUSPENDED', 'Akun suspended dengan password benar tetap ditolak',
        $resSusp['status'] === 302 && !$s2->isAuthenticated());
    check('AUTH-SUSPENDED-GENERIC', 'Respons suspended identik dengan kredensial salah',
        str_contains($resSusp['headers'], 'Location: /login.php')
        && str_contains($s2->get('/login.php')['body'], 'Email atau password tidak valid.'));

    $pdo->prepare('UPDATE users SET status = ? WHERE email = ?')->execute(['active', $emailSuspend]);
}

// ============================================================ 4. MALFORMED / SQLi
reset_limits();
$m = new Http($base);
$token = $m->csrf('/login.php');
$res = $m->post('/actions/do_login.php', [
    'csrf_token' => $token,
    'email' => ['array@example.com'],
    'password' => 'x',
]);
check('MALFORMED-ARRAY', 'email berupa array ditolak tanpa error 500',
    in_array($res['status'], [302, 400, 403], true), 'status=' . $res['status']);

reset_limits();
$m2 = new Http($base);
$res = $m2->post('/actions/do_login.php', [
    'csrf_token' => $m2->csrf('/login.php') ?? '',
    'email' => str_repeat('a', 5000),
    'password' => 'x',
]);
check('MALFORMED-OVERSIZE', 'Payload email berlebih ditolak', in_array($res['status'], [302, 400, 403], true),
    'status=' . $res['status']);

reset_limits();
$sqli = new Http($base);
$res = $sqli->login("admin@shopsecure.com' OR '1'='1", "x' OR '1'='1");
check('SQLI-LOGIN', 'Percobaan SQL injection pada login gagal', !$sqli->isAuthenticated());

if ($dbReady) {
    $res = $sqli->login('admin@shopsecure.com', "x' OR 1=1 -- ");
    check('SQLI-LOGIN-PW', 'SQL injection pada field password gagal', !$sqli->isAuthenticated());
}

// ============================================================ 5. SESSION
reset_limits();
$fix = new Http($base);
// Kirim cookie secara eksplisit agar fixture berlaku pada setiap host lokal.
$chosen = 'attackerchosen' . str_repeat('0', 20);
$loginForm = $fix->request('GET', '/login.php', null, ['Cookie: SHOPSESSID=' . $chosen]);
preg_match('/^Set-Cookie: SHOPSESSID=([^;\r\n]+)/mi', $loginForm['headers'], $before);
preg_match('/name="csrf_token" value="([a-f0-9]{64})"/', $loginForm['body'], $token);
$res = $fix->post('/actions/do_login.php', [
    'csrf_token' => $token[1] ?? '', 'email' => 'admin@shopsecure.com', 'password' => $adminPw ?? '',
]);
preg_match('/^Set-Cookie: SHOPSESSID=([^;\r\n]+)/mi', $res['headers'], $after);
check('SESSION-FIXATION', 'Session ID pilihan penyerang tidak dipertahankan',
    $loginForm['status'] === 200 && isset($before[1], $after[1])
    && $before[1] !== $chosen && $after[1] !== $before[1] && $after[1] !== $chosen
    && $res['status'] === 302 && $fix->isAuthenticated());

$oldSessionBlocked = true;
foreach ([$chosen, $before[1] ?? ''] as $oldSid) {
    $oldResponse = (new Http($base))->request('GET', '/change-password.php', null, ['Cookie: SHOPSESSID=' . $oldSid]);
    $oldSessionBlocked = $oldSessionBlocked && $oldSid !== '' && $oldResponse['status'] === 302
        && str_contains($oldResponse['headers'], 'Location: /login.php');
}
check('SESSION-FIXATION-REUSE', 'Session ID lama tidak terautentikasi', $oldSessionBlocked);

// cookie attributes
$cookieRes = (new Http($base))->get('/login.php');
$setCookie = preg_match('/^Set-Cookie:.*SHOPSESSID.*$/mi', $cookieRes['headers'], $scm) === 1 ? $scm[0] : '';
check('COOKIE-HTTPONLY', 'Cookie session memiliki HttpOnly', stripos($setCookie, 'HttpOnly') !== false, $setCookie);
check('COOKIE-SAMESITE', 'Cookie session memiliki SameSite=Lax', stripos($setCookie, 'SameSite=Lax') !== false, $setCookie);
check('COOKIE-NOSECURE-HTTP', 'Secure tidak dipasang pada HTTP lokal', stripos($setCookie, 'Secure') === false, $setCookie);

// ============================================================ 6. OTORISASI
reset_limits();
$custHttp = new Http($base);
$res = $custHttp->login($emailCust, $strongPw);
check('LOGIN-NEW-CUSTOMER', 'Login customer hasil registrasi berhasil', $custHttp->isAuthenticated());

$res = $custHttp->get('/views/seller/index.php');
check('AUTHZ-CUSTOMER-SELLER', 'Customer ditolak (403) dari area seller', $res['status'] === 403,
    'status=' . $res['status']);

$res = $custHttp->get('/change-password.php');
check('AUTHZ-CHANGEPW-PAGE', 'Halaman ganti password dapat diakses user login', $res['status'] === 200,
    'status=' . $res['status']);

$anon = new Http($base);
$res = $anon->get('/change-password.php');
check('AUTHZ-CHANGEPW-ANON', 'Anonim diarahkan ke login dari ganti password',
    $res['status'] === 302 && str_contains($res['headers'], '/login.php'));

$res = $anon->get('/views/admin/index.php');
$adminBroken = str_contains($res['body'], 'admin_security.php');
check('WP5-ADMIN-FILE', 'Admin dashboard masih gagal karena admin_security.php hilang (pre-existing WP5)',
    $adminBroken, 'status=' . $res['status'] . ' broken=' . ($adminBroken ? 'ya' : 'tidak'));

// ============================================================ 7. RATE LIMIT
if (!$dbReady) {
    skipped('RATE-ACCOUNT', 'Rate limit per akun', 'database tidak tersedia');
    skipped('RATE-IP', 'Rate limit per IP', 'database tidak tersedia');
    skipped('RATE-CONCURRENT', 'Rate limit konkuren', 'database tidak tersedia');
} else {
    $emailRl = unique_email('rl');
    $rl = new Http($base);
    $token = $rl->csrf('/register.php');
    $rl->post('/actions/do_register.php', [
        'csrf_token' => $token, 'name' => 'RL Test', 'email' => $emailRl,
        'password' => $strongPw, 'role' => 'customer',
    ]);
    reset_limits();

    for ($i = 0; $i < 10; $i++) {
        $h = new Http($base);
        $h->login($emailRl, 'WrongPass!' . $i);
    }
    $bucket = q("SELECT attempt_count FROM login_attempts WHERE scope='account' LIMIT 1");
    $h = new Http($base);
    $resBlocked = $h->login($emailRl, $strongPw);
    check('RATE-ACCOUNT', 'Percobaan ke-11 diblokir walau password benar',
        $resBlocked['status'] === 302 && !$h->isAuthenticated(),
        'attempt_count=' . ($bucket[0]['attempt_count'] ?? 'n/a'));

    // Geser waktu mulai fixture agar jalur expiry produksi benar-benar dipakai.
    db()->exec("UPDATE login_attempts SET window_started_at = NOW() - INTERVAL 901 SECOND WHERE scope='account'");
    $h = new Http($base);
    $h->login($emailRl, $strongPw);
    check('RATE-NO-PERMA-LOCK', 'Tidak ada lockout permanen setelah window/bucket direset', $h->isAuthenticated());

    // per-IP
    reset_limits();
    for ($i = 0; $i < 20; $i++) {
        $h = new Http($base);
        $h->login('ip' . $i . '-' . $stamp . '@wp1test.local', 'WrongPass!x');
    }
    $h = new Http($base);
    $h->login($emailRl, $strongPw);
    check('RATE-IP', 'Throttle per IP aktif dan tidak membuat bucket akun baru setelah batas IP',
        !$h->isAuthenticated() && count(q("SELECT id FROM login_attempts WHERE scope='account'")) === 20);

    // 30 sesi independen dengan kredensial fixture yang benar. Hitung hasil
    // admission aktual melalui redirect sukses, bukan counter saja.
    reset_limits();
    $target = $emailRl;
    $multi = curl_multi_init();
    $handles = [];

    for ($i = 0; $i < 30; $i++) {
        $worker = new Http($base);
        $token = $worker->csrf('/login.php');
        if ($token === null) {
            continue;
        }
        $ch = curl_init($base . '/actions/do_login.php');
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HEADER         => true,
            CURLOPT_POST           => true,
            CURLOPT_TIMEOUT        => 30,
            CURLOPT_COOKIEFILE     => $worker->jar,
            CURLOPT_COOKIEJAR      => $worker->jar,
            CURLOPT_POSTFIELDS     => http_build_query([
                'csrf_token' => $token, 'email' => $target, 'password' => $strongPw,
            ]),
        ]);
        curl_multi_add_handle($multi, $ch);
        $handles[] = $ch;
    }

    $admitted = 0;
    $denied = 0;
    $unexpected = 0;
    do {
        $status = curl_multi_exec($multi, $running);
        if ($running) {
            curl_multi_select($multi, 1.0);
        }
    } while ($running > 0 && $status === CURLM_OK);
    foreach ($handles as $ch) {
        $response = (string) curl_multi_getcontent($ch);
        $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        if (str_contains($response, 'Fatal error') || str_contains($response, 'Stack trace')
            || str_contains($response, 'tidak tersedia')) {
            $unexpected++;
        } elseif ($code === 302 && preg_match('/^Location: \/index\.php\r?$/mi', $response)) {
            $admitted++;
        } elseif ($code === 302 && preg_match('/^Location: \/login\.php\r?$/mi', $response)) {
            $denied++;
        } else {
            $unexpected++;
        }
        curl_multi_remove_handle($multi, $ch);
        curl_close($ch);
    }
    curl_multi_close($multi);

    $bucket = q("SELECT attempt_count FROM login_attempts WHERE scope='account' LIMIT 1");
    $count = (int) ($bucket[0]['attempt_count'] ?? -1);
    check('RATE-CONCURRENT-BOUND', 'Tepat 10 login berhasil dari 30 request konkuren',
        count($handles) === 30 && $count === 10 && $admitted === 10 && $denied === 20,
        "counter=$count admitted=$admitted denied=$denied");

    $h = new Http($base);
    $h->login($emailRl, $strongPw);
    check('RATE-CONCURRENT-BLOCKED', 'Password benar tetap diblokir setelah banjir paralel',
        !$h->isAuthenticated());

    check('RATE-CONCURRENT-NO-500', 'Seluruh request konkuren menerima respons login yang terdefinisi',
        $unexpected === 0, 'unexpected=' . $unexpected);
}

// ============================================================ 8. GANTI PASSWORD & REVOKE
if (!$dbReady) {
    skipped('PASSWORD-CHANGE', 'Ganti password + revoke', 'database tidak tersedia');
} else {
    reset_limits();
    $s1 = new Http($base);
    $s2 = new Http($base);
    $s1->login($emailCust, $strongPw);
    $s2->login($emailCust, $strongPw);
    check('SESSION-MULTI', 'Dua sesi independen aktif',
        $s1->isAuthenticated() && $s2->isAuthenticated());

    $newPw = 'bright-orbit-canyon-77q';
    $token = $s1->csrf('/change-password.php');
    $res = $s1->post('/actions/do_change_password.php', [
        'csrf_token' => $token,
        'current_password' => $strongPw,
        'new_password' => $newPw,
        'confirm_password' => $newPw,
    ]);
    check('PASSWORD-CHANGE', 'Ganti password berhasil dan redirect ke login',
        $res['status'] === 302 && str_contains($res['headers'], '/login.php'));

    check('REVOKE-INITIATOR', 'Sesi yang memulai perubahan ikut tidak valid', !$s1->isAuthenticated());
    check('REVOKE-OTHER', 'Sesi lain tidak valid setelah ganti password', !$s2->isAuthenticated());

    reset_limits();
    $oldLogin = new Http($base);
    $oldLogin->login($emailCust, $strongPw);
    check('PASSWORD-OLD-REJECTED', 'Password lama tidak dapat dipakai lagi', !$oldLogin->isAuthenticated());

    reset_limits();
    $newLogin = new Http($base);
    $newLogin->login($emailCust, $newPw);
    check('PASSWORD-NEW-ACCEPTED', 'Password baru dapat dipakai login', $newLogin->isAuthenticated());

    // suspension mengakhiri sesi aktif
    $pdo = db();
    $pdo->prepare('UPDATE users SET status = ? WHERE email = ?')->execute(['suspended', $emailCust]);
    check('SUSPEND-INVALIDATE', 'Suspensi mengakhiri sesi aktif pada request berikutnya',
        !$newLogin->isAuthenticated());
    $pdo->prepare('UPDATE users SET status = ? WHERE email = ?')->execute(['active', $emailCust]);

    // perubahan role tanpa bump: role baru langsung berlaku (DB sumber kebenaran)
    reset_limits();
    $roleTest = new Http($base);
    $roleTest->login($emailCust, $newPw);
    $pdo->prepare('UPDATE users SET role = ? WHERE email = ?')->execute(['seller', $emailCust]);
    $res = $roleTest->get('/views/seller/index.php');
    check('ROLE-CHANGE-NO-STALE', 'Perubahan role langsung berlaku tanpa perlu re-login',
        $res['status'] === 200, 'status=' . $res['status']);

    // perubahan role + bump session_version: sesi berakhir
    $pdo->prepare('UPDATE users SET session_version = session_version + 1, role = ? WHERE email = ?')
        ->execute(['customer', $emailCust]);
    check('ROLE-CHANGE-REVOKE', 'Perubahan role disertai bump session_version mengakhiri sesi',
        !$roleTest->isAuthenticated());
}

// ============================================================ 9. TIMEOUT
if ($idleUrl === '') {
    skipped('SESSION-IDLE', 'Idle timeout 30 menit', 'instance dengan timeout pendek tidak disediakan');
} else {
    reset_limits();
    $idle = new Http(rtrim($idleUrl, '/'));
    $idle->login('admin@shopsecure.com', $adminPw ?? '');
    $okBefore = $idle->isAuthenticated();
    sleep(4);
    $afterIdle = !$idle->isAuthenticated();
    $notice = $idle->get('/login.php');
    $noticeShown = str_contains($notice['body'], 'Sesi Anda telah berakhir');
    check('SESSION-IDLE', 'Idle timeout mengakhiri sesi dan menampilkan notifikasi',
        $okBefore && $afterIdle && $noticeShown,
        'before=' . (int) $okBefore . ' after=' . (int) $afterIdle . ' notice=' . (int) $noticeShown);
}

if ($absUrl === '') {
    skipped('SESSION-ABSOLUTE', 'Absolute timeout 8 jam', 'instance dengan timeout pendek tidak disediakan');
} else {
    reset_limits();
    $abs = new Http(rtrim($absUrl, '/'));
    $abs->login('admin@shopsecure.com', $adminPw ?? '');
    $okBefore = $abs->isAuthenticated();
    // Refresh sesi agar idle timeout tidak ikut terpicu; yang diuji hanya batas absolut.
    $abs->get('/index.php');
    sleep(5);
    $afterAbs = !$abs->isAuthenticated();
    $notice = $abs->get('/login.php');
    $noticeShown = str_contains($notice['body'], 'Sesi Anda telah berakhir');
    check('SESSION-ABSOLUTE', 'Absolute timeout mengakhiri sesi walau sesi aktif',
        $okBefore && $afterAbs && $noticeShown,
        'before=' . (int) $okBefore . ' after=' . (int) $afterAbs . ' notice=' . (int) $noticeShown);
}

// ============================================================ 10. SELLER CRUD REGRESSION
$sellerPw = seed_password('seller');
if ($sellerPw === null || !$dbReady) {
    skipped('SELLER-CRUD', 'Regresi CRUD seller', 'kredensial seed/DB tidak tersedia');
} else {
    reset_limits();
    $sh = new Http($base);
    $sellerDestination = '/views/seller/edit.php?id=1';
    $sellerGuest = $sh->get($sellerDestination);
    $sellerLogin = $sh->login('seller@shopsecure.com', $sellerPw);
    check('SELLER-LOGIN', 'Login seller seed berhasil dan tujuan edit produk dipulihkan',
        $sellerGuest['status'] === 302 && str_contains($sellerGuest['headers'], 'Location: /login.php')
        && $sellerLogin['status'] === 302 && str_contains($sellerLogin['headers'], 'Location: ' . $sellerDestination)
        && $sh->isAuthenticated() && str_contains($sh->get($sellerDestination)['body'], '/actions/do_update_product.php'));

    $page = $sh->get('/views/seller/index.php');
    check('SELLER-PAGE', 'Dashboard seller dapat diakses', $page['status'] === 200, 'status=' . $page['status']);

    $token = null;
    if (preg_match_all('/name="csrf_token" value="([A-Za-z0-9]+)"/', $page['body'], $m) > 0) {
        $token = $m[1][0];
    }

    $pname = 'WP1 Regression Product ' . $stamp;
    $res = $sh->post('/actions/do_add_product.php', [
        'csrf_token' => $token, 'name' => $pname, 'description' => 'regression',
        'category_id' => '1', 'price' => '12345.00', 'stock' => '7',
    ]);
    $row = q('SELECT id FROM products WHERE name = ?', [$pname]);
    $pid = (int) ($row[0]['id'] ?? 0);
    check('SELLER-CREATE', 'Seller dapat menambah produk', $res['status'] === 302 && $pid > 0);

    $res = $sh->post('/actions/do_update_product.php', [
        'csrf_token' => $token, 'id' => (string) $pid, 'name' => $pname . ' v2',
        'description' => 'updated', 'category_id' => '1', 'price' => '13000.00', 'stock' => '9',
    ]);
    $row = q('SELECT price, stock FROM products WHERE id = ?', [$pid]);
    check('SELLER-UPDATE', 'Seller dapat mengubah produk', $res['status'] === 302
        && (float) ($row[0]['price'] ?? 0) === 13000.0 && (int) ($row[0]['stock'] ?? 0) === 9);

    // Gunakan produk sungguhan dengan pemilik kedua dan bandingkan seluruh row.
    $secondSeller = q('SELECT id FROM users WHERE email = ? AND role = ?', [$emailSeller, 'seller']);
    $fixture = db()->prepare(
        'INSERT INTO products (seller_id, category_id, name, description, price, stock) VALUES (?, 1, ?, ?, 123, 2)'
    );
    $foreignName = 'Foreign WP1 Fixture ' . $stamp;
    $fixture->execute([(int) ($secondSeller[0]['id'] ?? 0), $foreignName, 'Private edit fixture']);
    $foreignId = (int) db()->lastInsertId();
    $foreignBefore = q('SELECT * FROM products WHERE id = ?', [$foreignId]);
    $foreignPage = $sh->get('/views/seller/edit.php?id=' . $foreignId);
    $res = $sh->post('/actions/do_update_product.php', [
        'csrf_token' => $token, 'id' => (string) $foreignId, 'name' => 'nope',
        'description' => '', 'category_id' => '1', 'price' => '1', 'stock' => '1',
    ]);
    $foreignAfterUpdate = q('SELECT * FROM products WHERE id = ?', [$foreignId]);
    $delete = $sh->post('/actions/do_delete_product.php', ['csrf_token' => $token, 'id' => (string) $foreignId]);
    check('SELLER-IDOR-NOOP', 'Seller lain tidak boleh membaca form edit, mengubah, atau menghapus produk',
        $foreignBefore !== [] && str_contains($foreignPage['body'], 'Product not found or access denied.')
        && !str_contains($foreignPage['body'], $foreignName)
        && $res['status'] === 302 && $delete['status'] === 302
        && $foreignAfterUpdate === $foreignBefore && q('SELECT * FROM products WHERE id = ?', [$foreignId]) === $foreignBefore,
        'read=' . $foreignPage['status'] . ' update=' . $res['status'] . ' delete=' . $delete['status']);

    // SQLi pada id
    $res = $sh->post('/actions/do_delete_product.php', ['csrf_token' => $token, 'id' => '1 OR 1=1']);
    check('SELLER-SQLI-ID', 'ID non-integer ditolak (tidak ada penghapusan massal)',
        str_contains($res['body'], 'Invalid product ID') && q('SELECT id FROM products WHERE id = 1') !== []);

    $res = $sh->post('/actions/do_delete_product.php', ['csrf_token' => $token, 'id' => (string) $pid]);
    check('SELLER-DELETE', 'Seller dapat menghapus produknya sendiri',
        $res['status'] === 302 && q('SELECT id FROM products WHERE id = ?', [$pid]) === []);

    // CSRF pada seller action
    $res = $sh->post('/actions/do_delete_product.php', ['id' => '1']);
    check('SELLER-CSRF', 'Aksi seller tanpa CSRF ditolak', in_array($res['status'], [400, 403], true),
        'status=' . $res['status']);
}

// ============================================================ 11. AUDIT REDACTION
if (!function_exists('shell_exec')) {
    skipped('AUDIT-REDACTION', 'Redaksi log audit', 'shell_exec tidak tersedia');
} else {
    $logs = (string) @shell_exec('docker compose logs --no-color web 2>/dev/null');
    if ($logs === '') {
        skipped('AUDIT-REDACTION', 'Redaksi log audit', 'log container tidak dapat dibaca');
    } else {
        $hasAudit = str_contains($logs, '[auth_audit]');
        $leaks = [];
        foreach ([$strongPw, $newPw ?? '', $adminPw ?? '', 'passwordpassword'] as $secret) {
            if ($secret !== '' && str_contains($logs, $secret)) {
                $leaks[] = 'plaintext password ditemukan';
            }
        }
        if (preg_match('/\$(2y|argon2id)\$/', $logs) === 1) {
            $leaks[] = 'hash password ditemukan di log';
        }
        check('AUDIT-EMITTED', 'Event audit autentikasi tercatat', $hasAudit);
        check('AUDIT-REDACTION', 'Log tidak memuat password/hash', $leaks === [], implode('; ', $leaks));
    }
}

// ============================================================ OUTPUT
echo implode(PHP_EOL, $results) . PHP_EOL;
echo PHP_EOL . sprintf('TOTAL: %d PASS, %d FAIL, %d BLOCKED', $pass, $fail, $skip) . PHP_EOL;
exit($fail === 0 ? 0 : 1);
