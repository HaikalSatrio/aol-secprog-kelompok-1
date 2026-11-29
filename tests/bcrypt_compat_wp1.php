<?php
/**
 * Uji kompatibilitas bcrypt (WP1) — dijalankan pada instance dengan
 * AUTH_FORCE_BCRYPT=1 agar jalur fallback bcrypt benar-benar dieksekusi
 * walau runtime mendukung Argon2id.
 *
 * Prasyarat:
 *   - instance web dengan AUTH_FORCE_BCRYPT=1 (mis. port 8093)
 *   - database yang sama dengan instance tersebut
 *
 * Contoh:
 *   WP1_BASE_URL=http://localhost:8093 \
 *   WP1_DB_HOST=127.0.0.1 WP1_DB_PORT=3307 WP1_DB_USER=... WP1_DB_PASS=... \
 *   php tests/bcrypt_compat_wp1.php
 */

declare(strict_types=1);

$base = rtrim(getenv('WP1_BASE_URL') ?: 'http://localhost:8093', '/');

$pass = 0;
$fail = 0;
$results = [];

function check(string $id, string $desc, bool $ok, string $detail = ''): void
{
    global $pass, $fail, $results;
    if ($ok) {
        $pass++;
        $results[] = sprintf('PASS   %-24s %s', $id, $desc);
    } else {
        $fail++;
        $results[] = sprintf('FAIL   %-24s %s%s', $id, $desc, $detail !== '' ? ' — ' . $detail : '');
    }
}

final class Client
{
    private string $jar;

    public function __construct(private string $base)
    {
        $this->jar = tempnam(sys_get_temp_dir(), 'wp1bc');
        file_put_contents($this->jar, '');
    }

    /** @return array{status:int,headers:string,body:string} */
    public function request(string $method, string $path, ?array $data = null): array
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
        ]);
        if ($data !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($data));
        }
        $raw = (string) curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $size = (int) curl_getinfo($ch, CURLINFO_HEADER_SIZE);
        curl_close($ch);

        return ['status' => $status, 'headers' => substr($raw, 0, $size), 'body' => substr($raw, $size)];
    }

    public function get(string $path): array
    {
        return $this->request('GET', $path);
    }

    public function post(string $path, array $data): array
    {
        return $this->request('POST', $path, $data);
    }

    public function csrf(string $page): ?string
    {
        $res = $this->get($page);
        return preg_match('/name="csrf_token" value="([A-Za-z0-9]+)"/', $res['body'], $m) === 1 ? $m[1] : null;
    }

    public function register(string $name, string $email, string $password, string $role = 'customer'): array
    {
        return $this->post('/actions/do_register.php', [
            'csrf_token' => $this->csrf('/register.php') ?? '',
            'name' => $name, 'email' => $email, 'password' => $password, 'role' => $role,
        ]);
    }

    public function login(string $email, string $password): array
    {
        return $this->post('/actions/do_login.php', [
            'csrf_token' => $this->csrf('/login.php') ?? '',
            'email' => $email, 'password' => $password,
        ]);
    }

    public function isAuthenticated(): bool
    {
        return str_contains($this->get('/index.php')['body'], 'Logout');
    }
}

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
    try {
        $pdo = new PDO(
            sprintf('mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4',
                getenv('WP1_DB_HOST') ?: '127.0.0.1',
                getenv('WP1_DB_PORT') ?: '3307',
                getenv('WP1_DB_NAME') ?: 'aol_secprog'),
            getenv('WP1_DB_USER') ?: '',
            getenv('WP1_DB_PASS') ?: '',
            [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]
        );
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

$tag = bin2hex(random_bytes(4));
$dbOk = db() !== null;
reset_limits();
// Password 72 byte yang tidak memicu blocklist/pola pengulangan.
$long72 = 'Q7x!' . bin2hex(random_bytes(34));
$long73 = $long72 . 'Z';

// ---------------------------------------------------- 1. bcrypt aktif di instance
if ($dbOk) {
    // Bukti tidak langsung: password 73 byte ditolak pada registrasi berarti
    // guard 72 byte (hanya aktif untuk bcrypt) sedang berlaku.
    $c = new Client($base);
    $email = 'bcrypt.long.' . $tag . '@wp1test.local';
    $res = $c->register('Bcrypt Long', $email, $long73);
    $created = count(q('SELECT id FROM users WHERE email = ?', [$email]));
    check('BCRYPT-73-REJECTED', 'Registrasi password 73 byte ditolak pada mode bcrypt',
        $created === 0 && $res['status'] === 302, 'user=' . $created);
} else {
    check('BCRYPT-73-REJECTED', 'Registrasi password 73 byte ditolak pada mode bcrypt', false, 'DB tidak tersedia');
}

// ---------------------------------------------------- 2. 72 byte tetap diterima
if ($dbOk) {
    $c = new Client($base);
    $email = 'bcrypt.72.' . $tag . '@wp1test.local';
    $c->register('Bcrypt 72', $email, $long72);
    $rows = q('SELECT password FROM users WHERE email = ?', [$email]);
    $hash = (string) ($rows[0]['password'] ?? '');
    check('BCRYPT-72-ACCEPTED', 'Password 72 byte diterima dan di-hash bcrypt',
        $hash !== '' && str_starts_with($hash, '$2y$') && password_verify($long72, $hash),
        'prefix=' . substr($hash, 0, 4));
    check('BCRYPT-72-NO-TRUNCATION', 'Password 71 byte berbeda tidak lolos verifikasi',
        !password_verify(substr($long72, 0, 71), $hash));
}

// ---------------------------------------------------- 3. legacy >72 byte tidak di-upgrade
if ($dbOk) {
    $pdo = db();
    // Simulasi hash legacy: dibuat dari 72 byte pertama password panjang.
    $legacyHash = password_hash($long72, PASSWORD_BCRYPT, ['cost' => 4]);
    $email = 'bcrypt.legacy.long.' . $tag . '@wp1test.local';
    $pdo->prepare('INSERT INTO users (name, email, password, role, status) VALUES (?,?,?,?,?)')
        ->execute(['Legacy Long', $email, $legacyHash, 'customer', 'active']);

    reset_limits();
    $c = new Client($base);
    $c->login($email, $long72 . 'ZZZ'); // 75 byte, prefix 72 byte sama
    check('LEGACY-LONG-LOGIN', 'Kredensial legacy >72 byte tetap dapat login', $c->isAuthenticated());

    $rows = q('SELECT password FROM users WHERE email = ?', [$email]);
    check('LEGACY-LONG-NO-REHASH', 'Hash legacy ambigu TIDAK di-upgrade otomatis',
        (string) ($rows[0]['password'] ?? '') === $legacyHash);
}

// ---------------------------------------------------- 4. legacy pendek di-upgrade
if ($dbOk) {
    $pdo = db();
    $legacyHash = password_hash('legacy-passphrase-1', PASSWORD_BCRYPT, ['cost' => 4]);
    $email = 'bcrypt.legacy.short.' . $tag . '@wp1test.local';
    $pdo->prepare('INSERT INTO users (name, email, password, role, status) VALUES (?,?,?,?,?)')
        ->execute(['Legacy Short', $email, $legacyHash, 'customer', 'active']);

    reset_limits();
    $c = new Client($base);
    $c->login($email, 'legacy-passphrase-1');
    check('LEGACY-SHORT-LOGIN', 'Kredensial legacy pendek dapat login', $c->isAuthenticated());

    $rows = q('SELECT password FROM users WHERE email = ?', [$email]);
    $newHash = (string) ($rows[0]['password'] ?? '');
    $info = password_get_info($newHash);
    check('LEGACY-SHORT-REHASH', 'Hash legacy pendek di-upgrade ke cost yang dikonfigurasi',
        $newHash !== $legacyHash && ($info['options']['cost'] ?? 0) === 12,
        'cost=' . ($info['options']['cost'] ?? 'n/a'));
    check('LEGACY-SHORT-VERIFY', 'Hash hasil upgrade tetap memverifikasi password lama',
        password_verify('legacy-passphrase-1', $newHash));
}

echo implode(PHP_EOL, $results) . PHP_EOL;
echo PHP_EOL . sprintf('TOTAL: %d PASS, %d FAIL', $pass, $fail) . PHP_EOL;
exit($fail === 0 ? 0 : 1);
