<?php
/**
 * Profile read/write logic.
 *
 * Ownership rule: the user id ALWAYS comes from the session, never from the
 * request. There is no user_id/id parameter anywhere in this module, which
 * removes the IDOR surface instead of patching it.
 *
 * Field rule: only name, phone and bio are writable. role, status, email,
 * password and id are simply not part of the UPDATE statement, so mass
 * assignment attempts are ignored by construction.
 */

declare(strict_types=1);

require_once __DIR__ . '/upload.php';

/** @return array<string, mixed>|null */
function profile_find_user(PDO $pdo, int $userId): ?array
{
    if ($userId <= 0) {
        return null;
    }

    $stmt = $pdo->prepare(
        'SELECT id, name, email, role, avatar, phone, bio, status, created_at
           FROM users
          WHERE id = :id
          LIMIT 1'
    );
    $stmt->execute(['id' => $userId]);
    $row = $stmt->fetch();

    return is_array($row) ? $row : null;
}

/**
 * Removes control characters and normalises whitespace.
 * Returns null when the value is not valid UTF-8.
 */
function profile_clean_text(string $value, bool $allowNewlines): ?string
{
    $pattern = $allowNewlines
        ? '/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u'
        : '/[\x00-\x1F\x7F]/u';

    $clean = preg_replace($pattern, '', $value);
    if ($clean === null) {
        return null;
    }

    if ($allowNewlines) {
        $clean = preg_replace("/\n{3,}/", "\n\n", $clean);
    } else {
        $clean = preg_replace('/\s+/u', ' ', $clean);
    }

    if ($clean === null) {
        return null;
    }

    return trim($clean);
}

/** @param array<string, mixed> $input */
function profile_validate_input(array $input): array
{
    $errors = [];
    $values = ['name' => '', 'phone' => null, 'bio' => null];

    // --- name -------------------------------------------------------------
    $rawName = $input['name'] ?? '';
    if (!is_string($rawName)) {
        $errors[] = 'Nama tidak valid.';
    } else {
        $name = profile_clean_text($rawName, false);
        if ($name === null) {
            $errors[] = 'Nama mengandung karakter yang tidak didukung.';
        } else {
            $values['name'] = $name;
            if ($name === '') {
                $errors[] = 'Nama wajib diisi.';
            } elseif (mb_strlen($name, 'UTF-8') > 100) {
                $errors[] = 'Nama maksimal 100 karakter.';
            }
        }
    }

    // --- phone (optional) -------------------------------------------------
    $rawPhone = $input['phone'] ?? '';
    if (!is_string($rawPhone)) {
        $errors[] = 'Nomor HP tidak valid.';
    } else {
        $phone = profile_clean_text($rawPhone, false);
        if ($phone === null) {
            $errors[] = 'Nomor HP mengandung karakter yang tidak didukung.';
        } elseif ($phone !== '') {
            if (preg_match('/\A\+?[0-9][0-9\s\-]{4,19}\z/', $phone) !== 1) {
                $errors[] = 'Nomor HP hanya boleh berisi angka, spasi, tanda hubung, dan awalan +.';
            } elseif (preg_match_all('/[0-9]/', $phone) < 7) {
                $errors[] = 'Nomor HP minimal 7 digit.';
            } else {
                $values['phone'] = $phone;
            }
        }
    }

    // --- bio (optional) ---------------------------------------------------
    $rawBio = $input['bio'] ?? '';
    if (!is_string($rawBio)) {
        $errors[] = 'Bio tidak valid.';
    } else {
        $bio = profile_clean_text($rawBio, true);
        if ($bio === null) {
            $errors[] = 'Bio mengandung karakter yang tidak didukung.';
        } elseif ($bio !== '') {
            if (mb_strlen($bio, 'UTF-8') > 500) {
                $errors[] = 'Bio maksimal 500 karakter.';
            } else {
                $values['bio'] = $bio;
            }
        }
    }

    return ['values' => $values, 'errors' => $errors];
}

/**
 * Updates the profile of $userId (session id). Extra POST keys are ignored.
 *
 * @param array<string, mixed> $input
 * @return array{ok: bool, errors: list<string>, user: array<string, mixed>|null}
 */
function profile_update(PDO $pdo, int $userId, array $input): array
{
    $validated = profile_validate_input($input);

    if ($validated['errors'] !== []) {
        return ['ok' => false, 'errors' => $validated['errors'], 'user' => null];
    }

    $values = $validated['values'];

    try {
        $stmt = $pdo->prepare(
            'UPDATE users
                SET name = :name,
                    phone = :phone,
                    bio = :bio
              WHERE id = :id'
        );
        $stmt->execute([
            'name'  => $values['name'],
            'phone' => $values['phone'],
            'bio'   => $values['bio'],
            'id'    => $userId,
        ]);
    } catch (PDOException $e) {
        error_log('Profile update failed: ' . $e->getMessage());

        return ['ok' => false, 'errors' => ['Profil belum dapat disimpan. Silakan coba lagi.'], 'user' => null];
    }

    $user = profile_find_user($pdo, $userId);
    if ($user === null) {
        return ['ok' => false, 'errors' => ['Profil tidak ditemukan.'], 'user' => null];
    }

    return ['ok' => true, 'errors' => [], 'user' => $user];
}

/** Sets the avatar filename for one user; the caller owns the old file cleanup. */
function profile_set_avatar(PDO $pdo, int $userId, string $filename): void
{
    if (!upload_filename_is_valid($filename)) {
        throw new InvalidArgumentException('Invalid stored filename.');
    }

    $stmt = $pdo->prepare('UPDATE users SET avatar = :avatar WHERE id = :id');
    $stmt->execute(['avatar' => $filename, 'id' => $userId]);
}
