<?php
/**
 * Profile page: display + edit + avatar upload.
 *
 * Identity: only $_SESSION['user']['id'] is used. There is no ?id= or ?user_id=
 * parameter, so a pentester cannot ask this page for somebody else's profile.
 */

require_once __DIR__ . '/../app/includes/auth.php';
require_once __DIR__ . '/../app/includes/security.php';
require_once __DIR__ . '/../app/includes/flash.php';
require_once __DIR__ . '/../app/includes/upload.php';
require_once __DIR__ . '/../app/includes/profile_service.php';
require_once __DIR__ . '/../app/config/database.php';

/** @var PDO $pdo */

require_login();

$userId = (int) $_SESSION['user']['id'];
$user   = profile_find_user($pdo, $userId);

if ($user === null || $user['status'] !== 'active') {
    // Akun tidak lagi aktif: akhiri sesi lewat helper WP1 agar cookie sesi
    // dihapus, sesi kosong dibuat ulang, dan notifikasi ditampilkan.
    auth_end_session('account_not_active');
    header('Location: /login.php');
    exit;
}

$flash     = flash_take();
$csrf      = csrf_token();
$avatarUrl = upload_public_url('avatar', $user['avatar'] ?? null);
$role      = (string) $user['role'];
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>User Profile - ShopSecure</title>
    <style>
        .avatar { width: 128px; height: 128px; border-radius: 50%; object-fit: cover; border: 1px solid #ccc; }
        .avatar-empty { display: flex; align-items: center; justify-content: center; text-align: center;
                        background: #f2f2f2; color: #666; font-size: 12px; }
        .flash { padding: 8px 12px; border-radius: 4px; margin: 12px 0; }
        .flash-success { background: #e6f4ea; border: 1px solid #b7dfc2; }
        .flash-error { background: #fdecea; border: 1px solid #f5c2bd; }
        fieldset { margin: 12px 0; }
        label { display: block; margin-top: 8px; }
    </style>
</head>
<body>
    <header>
        <nav>
            <a href="/index.php">Home</a> |
            <strong>Profile</strong>
            <?php if ($role === 'seller'): ?>
                | <a href="/views/seller/index.php">Seller Dashboard</a>
            <?php elseif ($role === 'admin'): ?>
                | <a href="/views/admin/index.php">Admin Dashboard</a>
            <?php endif; ?>
            | <form action="/actions/do_logout.php" method="POST" style="display:inline">
                <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>">
                <button type="submit">Logout</button>
            </form>
        </nav>
        <hr>
    </header>

    <main>
        <h2>User Profile</h2>

        <?php if ($flash !== null): ?>
            <p class="flash flash-<?= $flash['type'] === 'success' ? 'success' : 'error' ?>" role="status">
                <?= e($flash['message']) ?>
            </p>
        <?php endif; ?>

        <section>
            <?php if ($avatarUrl !== null): ?>
                <img class="avatar" src="<?= e($avatarUrl) ?>" alt="Foto profil <?= e($user['name']) ?>" width="128" height="128">
            <?php else: ?>
                <div class="avatar avatar-empty" aria-hidden="true">Belum ada foto</div>
            <?php endif; ?>

            <dl>
                <dt>Nama</dt>
                <dd><?= e($user['name']) ?></dd>
                <dt>Email</dt>
                <dd><?= e($user['email']) ?></dd>
                <dt>Role</dt>
                <dd><?= e($role) ?></dd>
                <dt>No HP</dt>
                <dd><?= e($user['phone'] ?? '-') ?></dd>
                <dt>Bio</dt>
                <dd><?= nl2br(e($user['bio'] ?? '-')) ?></dd>
            </dl>
        </section>

        <hr>

        <h3>Edit Profil</h3>
        <form action="/actions/do_update_profile.php" method="POST" autocomplete="off">
            <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>">
            <div>
                <label for="name">Nama</label>
                <input id="name" type="text" name="name" maxlength="100" required
                       value="<?= e($user['name']) ?>">
            </div>
            <div>
                <label for="phone">No HP</label>
                <input id="phone" type="tel" name="phone" maxlength="20"
                       placeholder="+6281234567890" value="<?= e($user['phone'] ?? '') ?>">
            </div>
            <div>
                <label for="bio">Bio</label>
                <textarea id="bio" name="bio" rows="4" maxlength="500"><?= e($user['bio'] ?? '') ?></textarea>
            </div>
            <button type="submit">Simpan Profil</button>
        </form>

        <hr>

        <h3>Ganti Foto Profil</h3>
        <form action="/actions/do_update_photo.php" method="POST" enctype="multipart/form-data">
            <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>">
            <div>
                <label for="avatar">Pilih file foto</label>
                <input id="avatar" type="file" name="avatar" required
                       accept="image/jpeg,image/png,image/webp">
                <small>JPG, PNG, atau WebP. Maksimal 2 MB, resolusi maksimal 4096 x 4096 px.
                    Foto akan diperkecil dan diolah ulang oleh server.</small>
            </div>
            <button type="submit">Upload Foto</button>
        </form>
    </main>
</body>
</html>
