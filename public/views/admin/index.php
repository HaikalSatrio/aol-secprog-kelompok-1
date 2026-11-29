<?php
require_once __DIR__ . '/../../../app/includes/admin_security.php';
admin_bootstrap();

/** @var PDO $pdo */

function admin_get_enum(string $key, array $allowed): string
{
    $v = $_GET[$key] ?? '';
    return is_string($v) && in_array($v, $allowed, true) ? $v : '';
}

function admin_get_page(): int
{
    $p = filter_var($_GET['page'] ?? 1, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 100000]]);
    return $p === false ? 1 : $p;
}

function admin_url(array $q): string
{
    return '/views/admin/index.php?' . http_build_query($q);
}

const PER_PAGE = 25;
$tab = admin_get_enum('tab', ['dashboard', 'transactions', 'audit']) ?: 'dashboard';
$nonce = admin_csp_nonce();
$currentAdminId = (int) $_SESSION['user']['id'];

$flash = $_SESSION['admin_flash'] ?? null;
unset($_SESSION['admin_flash']);

$page = admin_get_page();
$offset = ($page - 1) * PER_PAGE;

// ---------------------------------------------------------------- data per tab
if ($tab === 'dashboard') {
    $roleFilter = admin_get_enum('role', ['admin', 'seller', 'customer']);
    $statusFilter = admin_get_enum('status', ['active', 'suspended']);
    $where = [];
    $params = [];
    if ($roleFilter !== '') { $where[] = 'role = :role'; $params['role'] = $roleFilter; }
    if ($statusFilter !== '') { $where[] = 'status = :status'; $params['status'] = $statusFilter; }
    $stmt = $pdo->prepare('SELECT id, name, email, role, status, created_at FROM users'
        . ($where ? ' WHERE ' . implode(' AND ', $where) : '') . ' ORDER BY id ASC');
    $stmt->execute($params);
    $users = $stmt->fetchAll();

    $categories = $pdo->query('SELECT id, name, description, created_at FROM categories ORDER BY name ASC')->fetchAll();
    $counts = $pdo->query("SELECT COUNT(*) AS total, SUM(status = 'active') AS active, SUM(status = 'suspended') AS suspended FROM users")->fetch();
    $totalOrders = (int) $pdo->query('SELECT COUNT(*) FROM orders')->fetchColumn();
    try {
        $denials = (int) $pdo->query("SELECT COUNT(*) FROM audit_logs WHERE status = 'denied' AND created_at >= (NOW() - INTERVAL 1 DAY)")->fetchColumn();
    } catch (PDOException $e) {
        $denials = null;
    }
    $reauthOk = admin_has_recent_reauth();
    $reauthLeft = admin_reauth_remaining_seconds();
}

if ($tab === 'transactions') {
    $txStatuses = ['pending', 'paid', 'shipped', 'completed', 'cancelled'];
    $txFilter = admin_get_enum('status', $txStatuses);
    $summary = $pdo->query("SELECT COUNT(*) AS total_orders, COALESCE(SUM(CASE WHEN status <> 'cancelled' THEN total_amount END), 0) AS revenue FROM orders")->fetch();
    $byStatus = [];
    foreach ($pdo->query('SELECT status, COUNT(*) AS c FROM orders GROUP BY status')->fetchAll() as $row) {
        $byStatus[$row['status']] = (int) $row['c'];
    }
    $where = $txFilter !== '' ? 'WHERE o.status = :status' : '';
    $c = $pdo->prepare("SELECT COUNT(*) FROM orders o $where");
    if ($txFilter !== '') { $c->bindValue(':status', $txFilter); }
    $c->execute();
    $totalRows = (int) $c->fetchColumn();

    $s = $pdo->prepare(
        "SELECT o.id, o.total_amount, o.status, o.created_at, u.name AS customer_name, u.email AS customer_email,
                (SELECT COALESCE(SUM(oi.quantity), 0) FROM order_items oi WHERE oi.order_id = o.id) AS item_count
         FROM orders o JOIN users u ON u.id = o.customer_id $where ORDER BY o.id DESC LIMIT :limit OFFSET :offset"
    );
    if ($txFilter !== '') { $s->bindValue(':status', $txFilter); }
    $s->bindValue(':limit', PER_PAGE, PDO::PARAM_INT);
    $s->bindValue(':offset', $offset, PDO::PARAM_INT);
    $s->execute();
    $orders = $s->fetchAll();

    $detail = null;
    $items = [];
    $orderIdParam = filter_var($_GET['order_id'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
    if ($orderIdParam !== false) {
        $d = $pdo->prepare('SELECT o.id, o.total_amount, o.status, o.shipping_address, o.created_at, u.name AS customer_name, u.email AS customer_email FROM orders o JOIN users u ON u.id = o.customer_id WHERE o.id = :id');
        $d->execute(['id' => $orderIdParam]);
        $detail = $d->fetch() ?: null;
        if ($detail) {
            $i = $pdo->prepare('SELECT p.name AS product_name, s.name AS seller_name, oi.quantity, oi.price_per_unit FROM order_items oi JOIN products p ON p.id = oi.product_id JOIN users s ON s.id = p.seller_id WHERE oi.order_id = :id');
            $i->execute(['id' => $orderIdParam]);
            $items = $i->fetchAll();
        }
    }
    $pagerQuery = ['tab' => 'transactions'] + ($txFilter !== '' ? ['status' => $txFilter] : []);
}

if ($tab === 'audit') {
    $groups = ['authz', 'admin.user', 'admin.category', 'admin.reauth', 'admin.security'];
    $logStatus = admin_get_enum('status', ['success', 'denied', 'failed']);
    $groupFilter = admin_get_enum('action_group', $groups);
    $actorId = filter_var($_GET['actor_id'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
    $where = [];
    $params = [];
    if ($logStatus !== '') { $where[] = 'status = :status'; $params['status'] = $logStatus; }
    if ($groupFilter === 'admin.security') {
        $where[] = "(action LIKE 'admin.method.%' OR action LIKE 'admin.origin.%' OR action LIKE 'admin.csrf.%' OR action LIKE 'admin.mass_assignment.%')";
    } elseif ($groupFilter !== '') {
        $where[] = 'action LIKE :grp';
        $params['grp'] = $groupFilter . '.%';
    }
    if ($actorId !== false) { $where[] = 'actor_user_id = :actor'; $params['actor'] = $actorId; }
    $whereSql = $where ? 'WHERE ' . implode(' AND ', $where) : '';

    $tableMissing = false;
    $logs = [];
    $totalRows = 0;
    try {
        $c = $pdo->prepare("SELECT COUNT(*) FROM audit_logs $whereSql");
        $c->execute($params);
        $totalRows = (int) $c->fetchColumn();
        $s = $pdo->prepare(
            "SELECT id, actor_user_id, actor_email, actor_role, action, target_type, target_id, status, details,
                    ip_address, user_agent, request_method, request_path, created_at
             FROM audit_logs $whereSql ORDER BY id DESC LIMIT :limit OFFSET :offset"
        );
        foreach ($params as $k => $v) { $s->bindValue(':' . $k, $v); }
        $s->bindValue(':limit', PER_PAGE, PDO::PARAM_INT);
        $s->bindValue(':offset', $offset, PDO::PARAM_INT);
        $s->execute();
        $logs = $s->fetchAll();
    } catch (PDOException $e) {
        error_log('Audit log view failed: ' . $e->getMessage());
        $tableMissing = true;
    }
    $pagerQuery = ['tab' => 'audit'];
    if ($logStatus !== '') { $pagerQuery['status'] = $logStatus; }
    if ($groupFilter !== '') { $pagerQuery['action_group'] = $groupFilter; }
    if ($actorId !== false) { $pagerQuery['actor_id'] = $actorId; }
}

$totalPages = isset($totalRows) ? max(1, (int) ceil($totalRows / PER_PAGE)) : 1;
$titles = ['dashboard' => 'Admin Dashboard', 'transactions' => 'Monitoring Transaksi', 'audit' => 'Security Audit Log'];
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= e($titles[$tab]) ?> - ShopSecure</title>
    <style nonce="<?= e($nonce) ?>">
:root { --bg:#f4f6fa; --card:#fff; --ink:#1c2430; --muted:#5b6575; --line:#d9dfe8; --brand:#1f4fd8; --ok:#157347; --bad:#b42318; --warn:#9a6700; }
* { box-sizing: border-box; }
body { margin:0; font-family: system-ui, Segoe UI, Arial, sans-serif; background:var(--bg); color:var(--ink); line-height:1.45; }
.topbar { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:.75rem; background:#101828; padding:.75rem 1.25rem; }
.topbar a, .topbar span { color:#e6ebf5; text-decoration:none; margin-right:1rem; }
.topbar a.active { font-weight:700; text-decoration:underline; }
.who { display:flex; align-items:center; gap:.5rem; }
.inline { display:inline; margin:0; }
main { max-width:1200px; margin:1.5rem auto; padding:0 1rem; }
h1 { margin-top:0; }
section, .card { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:1rem 1.25rem; margin-bottom:1.25rem; }
.cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:1rem; margin-bottom:1.25rem; }
.cards .card { margin:0; }
.cards .num { font-size:1.8rem; font-weight:700; }
.muted { color:var(--muted); font-size:.9rem; }
table { width:100%; border-collapse:collapse; font-size:.92rem; }
th, td { border:1px solid var(--line); padding:.5rem; text-align:left; vertical-align:top; word-break:break-word; }
th { background:#eef2f8; }
input[type=text], input[type=password], select { padding:.35rem .5rem; border:1px solid var(--line); border-radius:6px; }
button { padding:.4rem .8rem; border:0; border-radius:6px; background:var(--brand); color:#fff; cursor:pointer; }
button[disabled] { background:#9aa5b8; cursor:not-allowed; }
button.danger { background:var(--bad); }
.flash { padding:.7rem 1rem; border-radius:8px; border:1px solid var(--line); }
.flash-success { background:#e7f6ee; border-color:#9bd3b3; }
.flash-error { background:#fdecea; border-color:#f1aeb5; }
.flash-info { background:#e8f0fe; border-color:#aac4f8; }
.badge { display:inline-block; padding:.1rem .5rem; border-radius:999px; font-size:.8rem; border:1px solid var(--line); }
.badge-success, .badge-active, .badge-completed, .badge-paid { color:var(--ok); }
.badge-denied, .badge-failed, .badge-suspended, .badge-cancelled { color:var(--bad); }
.badge-pending, .badge-shipped { color:var(--warn); }
.filters { display:flex; gap:.75rem; flex-wrap:wrap; align-items:end; margin-bottom:.75rem; }
.pager { margin-top:.75rem; display:flex; gap:1rem; }
    </style>
    <script nonce="<?= e($nonce) ?>">
document.addEventListener('submit', function (event) {
    var form = event.target;
    if (form && form.hasAttribute && form.hasAttribute('data-confirm') && !window.confirm(form.getAttribute('data-confirm'))) {
        event.preventDefault();
    }
});
    </script>
</head>
<body>
<header class="topbar">
    <nav>
        <a href="/index.php">Home</a>
        <a href="<?= e(admin_url(['tab' => 'dashboard'])) ?>" <?= $tab === 'dashboard' ? 'class="active"' : '' ?>>Kelola User &amp; Kategori</a>
        <a href="<?= e(admin_url(['tab' => 'transactions'])) ?>" <?= $tab === 'transactions' ? 'class="active"' : '' ?>>Monitoring Transaksi</a>
        <a href="<?= e(admin_url(['tab' => 'audit'])) ?>" <?= $tab === 'audit' ? 'class="active"' : '' ?>>Security Audit Log</a>
        <a href="/profile.php">Profile</a>
    </nav>
    <div class="who">
        <span>Admin: <?= e($_SESSION['user']['name'] ?? '') ?></span>
        <form action="/actions/do_logout.php" method="POST" class="inline">
            <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
            <button type="submit">Logout</button>
        </form>
    </div>
</header>
<main>
    <?php if (is_array($flash) && isset($flash['message'])):
        $ft = in_array($flash['type'] ?? '', ['success', 'error', 'info'], true) ? $flash['type'] : 'info'; ?>
        <p class="flash flash-<?= e($ft) ?>" role="status"><?= e((string) $flash['message']) ?></p>
    <?php endif; ?>

<?php if ($tab === 'dashboard'): ?>
    <h1>Admin Dashboard</h1>
    <p>Kelola akun pengguna dan kategori produk.</p>

    <div class="cards">
        <div class="card"><div class="muted">Total User</div><div class="num"><?= e((string) (int) $counts['total']) ?></div>
            <div class="muted">Aktif <?= e((string) (int) $counts['active']) ?> / Suspended <?= e((string) (int) $counts['suspended']) ?></div></div>
        <div class="card"><div class="muted">Total Kategori</div><div class="num"><?= e((string) count($categories)) ?></div></div>
        <div class="card"><div class="muted">Total Order</div><div class="num"><?= e((string) $totalOrders) ?></div></div>
        <div class="card"><div class="muted">Akses Ditolak (24 jam)</div>
            <div class="num"><?= $denials === null ? 'N/A' : e((string) $denials) ?></div>
            <?php if ($denials === null): ?><div class="muted">Tabel audit_logs belum dibuat.</div><?php endif; ?></div>
    </div>

    <section aria-labelledby="reauth-heading">
        <h2 id="reauth-heading">Verifikasi Ulang (Step-Up)</h2>
        <?php if ($reauthOk): ?>
            <p>Tindakan sensitif <strong>terbuka</strong> (sisa <?= e((string) $reauthLeft) ?> detik).</p>
            <form action="/actions/admin/do_reauth.php" method="POST">
                <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
                <input type="hidden" name="mode" value="lock">
                <button type="submit">Kunci Kembali</button>
            </form>
        <?php else: ?>
            <p>Ubah role/status user dan hapus kategori memerlukan konfirmasi password admin (berlaku 5 menit).</p>
            <form action="/actions/admin/do_reauth.php" method="POST" autocomplete="off">
                <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
                <input type="hidden" name="mode" value="unlock">
                <label>Password admin
                    <input type="password" name="admin_password" maxlength="4096" required autocomplete="current-password">
                </label>
                <button type="submit">Verifikasi</button>
            </form>
        <?php endif; ?>
    </section>

    <section aria-labelledby="users-heading">
        <h2 id="users-heading">Kelola User</h2>
        <p>Ubah role atau status akun. Akun yang di-suspend langsung kehilangan akses pada request berikutnya.</p>

        <form method="GET" action="/views/admin/index.php" class="filters">
            <input type="hidden" name="tab" value="dashboard">
            <label>Role
                <select name="role">
                    <option value="">Semua</option>
                    <?php foreach (['admin', 'seller', 'customer'] as $r): ?>
                        <option value="<?= e($r) ?>" <?= $roleFilter === $r ? 'selected' : '' ?>><?= e(ucfirst($r)) ?></option>
                    <?php endforeach; ?>
                </select>
            </label>
            <label>Status
                <select name="status">
                    <option value="">Semua</option>
                    <?php foreach (['active', 'suspended'] as $s): ?>
                        <option value="<?= e($s) ?>" <?= $statusFilter === $s ? 'selected' : '' ?>><?= e(ucfirst($s)) ?></option>
                    <?php endforeach; ?>
                </select>
            </label>
            <button type="submit">Filter</button>
        </form>

        <table>
            <thead><tr><th>ID</th><th>Nama</th><th>Email</th><th>Role</th><th>Status</th><th>Dibuat</th><th>Aksi</th></tr></thead>
            <tbody>
            <?php if (!$users): ?>
                <tr><td colspan="7">Tidak ada user.</td></tr>
            <?php else: foreach ($users as $user): ?>
                <tr>
                    <td><?= e((string) $user['id']) ?></td>
                    <td><?= e($user['name']) ?></td>
                    <td><?= e($user['email']) ?></td>
                    <td><?= e($user['role']) ?></td>
                    <td><span class="badge badge-<?= e($user['status']) ?>"><?= e($user['status']) ?></span></td>
                    <td><?= e($user['created_at']) ?></td>
                    <td>
                    <?php if ((int) $user['id'] === $currentAdminId): ?>
                        <em>Akun yang sedang digunakan tidak dapat diubah.</em>
                    <?php else: ?>
                        <form action="/actions/admin/do_update_user.php" method="POST">
                            <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
                            <input type="hidden" name="user_id" value="<?= e((string) $user['id']) ?>">
                            <label>Role
                                <select name="role" required>
                                    <?php foreach (['customer', 'seller', 'admin'] as $r): ?>
                                        <option value="<?= e($r) ?>" <?= $user['role'] === $r ? 'selected' : '' ?>><?= e(ucfirst($r)) ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </label>
                            <label>Status
                                <select name="status" required>
                                    <?php foreach (['active', 'suspended'] as $s): ?>
                                        <option value="<?= e($s) ?>" <?= $user['status'] === $s ? 'selected' : '' ?>><?= e(ucfirst($s)) ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </label>
                            <button type="submit" <?= $reauthOk ? '' : 'disabled' ?>>Simpan</button>
                            <?php if (!$reauthOk): ?><div class="muted">Verifikasi ulang diperlukan.</div><?php endif; ?>
                        </form>
                    <?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; endif; ?>
            </tbody>
        </table>
        <p class="muted"><strong>Catatan:</strong> Penghapusan fisik user tidak disediakan (ON DELETE CASCADE pada produk/pesanan). Gunakan suspend untuk mempertahankan riwayat transaksi.</p>
    </section>

    <section aria-labelledby="categories-heading">
        <h2 id="categories-heading">Kelola Kategori</h2>

        <h3>Tambah Kategori</h3>
        <form action="/actions/admin/do_add_category.php" method="POST">
            <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
            <label>Nama kategori <input type="text" name="name" maxlength="100" required></label>
            <label>Deskripsi <input type="text" name="description" maxlength="255"></label>
            <button type="submit">Tambah Kategori</button>
        </form>

        <h3>Daftar Kategori</h3>
        <table>
            <thead><tr><th>ID</th><th>Ubah</th><th>Hapus</th></tr></thead>
            <tbody>
            <?php if (!$categories): ?>
                <tr><td colspan="3">Belum ada kategori.</td></tr>
            <?php else: foreach ($categories as $category): ?>
                <tr>
                    <td><?= e((string) $category['id']) ?></td>
                    <td>
                        <form action="/actions/admin/do_update_category.php" method="POST">
                            <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
                            <input type="hidden" name="category_id" value="<?= e((string) $category['id']) ?>">
                            <label>Nama <input type="text" name="name" maxlength="100" value="<?= e($category['name']) ?>" required></label>
                            <label>Deskripsi <input type="text" name="description" maxlength="255" value="<?= e($category['description'] ?? '') ?>"></label>
                            <button type="submit">Update</button>
                        </form>
                    </td>
                    <td>
                        <form action="/actions/admin/do_delete_category.php" method="POST" data-confirm="Hapus kategori ini? Produk terkait akan menjadi tanpa kategori.">
                            <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
                            <input type="hidden" name="category_id" value="<?= e((string) $category['id']) ?>">
                            <button type="submit" class="danger" <?= $reauthOk ? '' : 'disabled' ?>>Hapus</button>
                        </form>
                    </td>
                </tr>
            <?php endforeach; endif; ?>
            </tbody>
        </table>
        <p class="muted">Menghapus kategori mengatur category_id produk terkait menjadi NULL (foreign key database).</p>
    </section>

<?php elseif ($tab === 'transactions'): ?>
    <h1>Monitoring Transaksi</h1>
    <p class="muted">Halaman hanya-baca. Admin tidak dapat mengubah pesanan dari sini.</p>

    <div class="cards">
        <div class="card"><div class="muted">Total Order</div><div class="num"><?= e((string) (int) $summary['total_orders']) ?></div></div>
        <div class="card"><div class="muted">Pendapatan (non-cancelled)</div><div class="num">Rp <?= e(number_format((float) $summary['revenue'], 0, ',', '.')) ?></div></div>
        <?php foreach ($txStatuses as $s): ?>
            <div class="card"><div class="muted"><?= e(ucfirst($s)) ?></div><div class="num"><?= e((string) ($byStatus[$s] ?? 0)) ?></div></div>
        <?php endforeach; ?>
    </div>

    <?php if ($orderIdParam !== false): ?>
    <section>
        <h2>Detail Order #<?= e((string) $orderIdParam) ?></h2>
        <?php if (!$detail): ?>
            <p>Order tidak ditemukan.</p>
        <?php else: ?>
            <p>Customer: <?= e($detail['customer_name']) ?> (<?= e($detail['customer_email']) ?>)<br>
               Status: <span class="badge badge-<?= e($detail['status']) ?>"><?= e($detail['status']) ?></span><br>
               Total: Rp <?= e(number_format((float) $detail['total_amount'], 0, ',', '.')) ?><br>
               Dibuat: <?= e($detail['created_at']) ?><br>
               Alamat kirim: <?= e($detail['shipping_address']) ?></p>
            <table>
                <thead><tr><th>Produk</th><th>Seller</th><th>Qty</th><th>Harga Satuan</th><th>Subtotal</th></tr></thead>
                <tbody>
                <?php foreach ($items as $it): ?>
                    <tr>
                        <td><?= e($it['product_name']) ?></td>
                        <td><?= e($it['seller_name']) ?></td>
                        <td><?= e((string) $it['quantity']) ?></td>
                        <td>Rp <?= e(number_format((float) $it['price_per_unit'], 0, ',', '.')) ?></td>
                        <td>Rp <?= e(number_format((float) $it['price_per_unit'] * (int) $it['quantity'], 0, ',', '.')) ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        <?php endif; ?>
    </section>
    <?php endif; ?>

    <section>
        <h2>Daftar Order</h2>
        <form method="GET" action="/views/admin/index.php" class="filters">
            <input type="hidden" name="tab" value="transactions">
            <label>Status
                <select name="status">
                    <option value="">Semua</option>
                    <?php foreach ($txStatuses as $s): ?>
                        <option value="<?= e($s) ?>" <?= $txFilter === $s ? 'selected' : '' ?>><?= e(ucfirst($s)) ?></option>
                    <?php endforeach; ?>
                </select>
            </label>
            <button type="submit">Filter</button>
        </form>
        <table>
            <thead><tr><th>ID</th><th>Customer</th><th>Item</th><th>Total</th><th>Status</th><th>Dibuat</th><th>Detail</th></tr></thead>
            <tbody>
            <?php if (!$orders): ?>
                <tr><td colspan="7">Tidak ada order.</td></tr>
            <?php else: foreach ($orders as $o): ?>
                <tr>
                    <td><?= e((string) $o['id']) ?></td>
                    <td><?= e($o['customer_name']) ?><br><span class="muted"><?= e($o['customer_email']) ?></span></td>
                    <td><?= e((string) $o['item_count']) ?></td>
                    <td>Rp <?= e(number_format((float) $o['total_amount'], 0, ',', '.')) ?></td>
                    <td><span class="badge badge-<?= e($o['status']) ?>"><?= e($o['status']) ?></span></td>
                    <td><?= e($o['created_at']) ?></td>
                    <td><a href="<?= e(admin_url(['tab' => 'transactions', 'order_id' => $o['id']])) ?>">Lihat</a></td>
                </tr>
            <?php endforeach; endif; ?>
            </tbody>
        </table>
        <div class="pager">
            <?php if ($page > 1): ?><a href="<?= e(admin_url($pagerQuery + ['page' => $page - 1])) ?>">&laquo; Sebelumnya</a><?php endif; ?>
            <span>Halaman <?= e((string) $page) ?> / <?= e((string) $totalPages) ?></span>
            <?php if ($page < $totalPages): ?><a href="<?= e(admin_url($pagerQuery + ['page' => $page + 1])) ?>">Berikutnya &raquo;</a><?php endif; ?>
        </div>
    </section>

<?php else: /* audit */ ?>
    <h1>Security Audit Log</h1>
    <p class="muted">Log bersifat append-only: tidak ada fitur ubah/hapus log melalui antarmuka web. Hanya admin yang dapat melihat halaman ini.</p>

    <?php if ($tableMissing): ?>
        <p class="flash flash-error">Tabel audit_logs belum tersedia. Import <code>database/audit_logs.sql</code> terlebih dahulu.</p>
    <?php else: ?>
    <section>
        <form method="GET" action="/views/admin/index.php" class="filters">
            <input type="hidden" name="tab" value="audit">
            <label>Status
                <select name="status">
                    <option value="">Semua</option>
                    <?php foreach (['success', 'denied', 'failed'] as $s): ?>
                        <option value="<?= e($s) ?>" <?= $logStatus === $s ? 'selected' : '' ?>><?= e($s) ?></option>
                    <?php endforeach; ?>
                </select>
            </label>
            <label>Kelompok aksi
                <select name="action_group">
                    <option value="">Semua</option>
                    <?php foreach ($groups as $g): ?>
                        <option value="<?= e($g) ?>" <?= $groupFilter === $g ? 'selected' : '' ?>><?= e($g) ?></option>
                    <?php endforeach; ?>
                </select>
            </label>
            <label>Actor ID <input type="text" name="actor_id" maxlength="10" inputmode="numeric" value="<?= e($actorId === false ? '' : (string) $actorId) ?>"></label>
            <button type="submit">Filter</button>
        </form>

        <table>
            <thead><tr><th>ID</th><th>Waktu</th><th>Actor</th><th>Aksi</th><th>Target</th><th>Status</th><th>IP</th><th>Request</th><th>User-Agent</th><th>Detail</th></tr></thead>
            <tbody>
            <?php if (!$logs): ?>
                <tr><td colspan="10">Belum ada log.</td></tr>
            <?php else: foreach ($logs as $l): ?>
                <tr>
                    <td><?= e((string) $l['id']) ?></td>
                    <td><?= e($l['created_at']) ?></td>
                    <td><?= e((string) ($l['actor_user_id'] ?? '-')) ?><br><?= e($l['actor_email'] ?? '') ?><br><span class="muted"><?= e($l['actor_role']) ?></span></td>
                    <td><?= e($l['action']) ?></td>
                    <td><?= e(trim(($l['target_type'] ?? '') . ' ' . ($l['target_id'] ?? ''))) ?></td>
                    <td><span class="badge badge-<?= e($l['status']) ?>"><?= e($l['status']) ?></span></td>
                    <td><?= e($l['ip_address']) ?></td>
                    <td><?= e($l['request_method']) ?> <?= e($l['request_path']) ?></td>
                    <td><?= e($l['user_agent'] ?? '') ?></td>
                    <td><?= e($l['details'] ?? '') ?></td>
                </tr>
            <?php endforeach; endif; ?>
            </tbody>
        </table>
        <div class="pager">
            <?php if ($page > 1): ?><a href="<?= e(admin_url($pagerQuery + ['page' => $page - 1])) ?>">&laquo; Sebelumnya</a><?php endif; ?>
            <span>Halaman <?= e((string) $page) ?> / <?= e((string) $totalPages) ?></span>
            <?php if ($page < $totalPages): ?><a href="<?= e(admin_url($pagerQuery + ['page' => $page + 1])) ?>">Berikutnya &raquo;</a><?php endif; ?>
        </div>
    </section>
    <?php endif; ?>
<?php endif; ?>
</main>
</body>
</html>
