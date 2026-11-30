<?php
/**
 * One-shot flash messages for the Post/Redirect/Get pattern.
 *
 * Kept in its own file so this feature does not touch app/includes/security.php
 * (owned by the authentication section). Only the message text is stored, never
 * raw user input.
 *
 * Sesi selalu dibangun lewat bootstrap terpusat WP1 (app/includes/session.php);
 * file ini tidak pernah memanggil session_start() secara langsung.
 */

require_once __DIR__ . '/session.php';

function flash_set(string $type, string $message): void
{
    session_bootstrap();

    $_SESSION['flash'] = ['type' => $type, 'message' => $message];
}

/** @return array{type: string, message: string}|null */
function flash_take(): ?array
{
    session_bootstrap();

    $flash = $_SESSION['flash'] ?? null;
    unset($_SESSION['flash']);

    if (!is_array($flash) || !isset($flash['type'], $flash['message'])) {
        return null;
    }

    return ['type' => (string) $flash['type'], 'message' => (string) $flash['message']];
}
