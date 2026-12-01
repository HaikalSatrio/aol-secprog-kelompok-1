<?php

const AUTH_AUDIT_CONTEXT_WHITELIST = [
    'user_id', 'email_masked', 'ip', 'reason', 'required_roles', 'role',
    'path', 'method', 'scope', 'role_from', 'role_to', 'status_from', 'status_to',
];


function auth_audit_scrub(string $value): string
{
    $value = preg_replace('/[\x00-\x1F\x7F]+/', ' ', $value) ?? '';
    $value = trim($value);
    if (mb_strlen($value, 'UTF-8') > 200) {
        $value = mb_substr($value, 0, 200, 'UTF-8');
    }
    return $value;
}

function auth_mask_email(?string $email): string
{
    if (!is_string($email) || $email === '') {
        return '';
    }
    $at = strrpos($email, '@');
    if ($at === false) {
        return '***';
    }
    $local = substr($email, 0, $at);
    $domain = substr($email, $at);
    $first = mb_substr($local, 0, 1, 'UTF-8');
    return $first . '***' . $domain;
}

/**
 * @param array<string,mixed> $context
 */
function auth_audit(string $action, string $status, array $context = []): void
{
    $safeStatus = in_array($status, ['success', 'failed', 'denied', 'blocked'], true) ? $status : 'failed';

    $safe = [];
    foreach (AUTH_AUDIT_CONTEXT_WHITELIST as $key) {
        if (!array_key_exists($key, $context)) {
            continue;
        }
        $value = $context[$key];
        if (is_scalar($value)) {
            $safe[$key] = auth_audit_scrub((string) $value);
        } elseif (is_array($value)) {
            $safe[$key] = array_map(
                static fn ($v) => is_scalar($v) ? auth_audit_scrub((string) $v) : null,
                array_slice($value, 0, 10)
            );
        }
    }

    // Jangan mencatat alamat IP mentah pada fallback log bila tidak diperlukan.
    if (isset($safe['ip']) && $safe['ip'] !== '') {
        $safe['ip_hash'] = substr(hash('sha256', (string) $safe['ip']), 0, 16);
        unset($safe['ip']);
    }

    if (function_exists('audit_event')) {
        try {
            $reflection = new ReflectionFunction('audit_event');
            if ($reflection->getNumberOfParameters() >= 3) {
                audit_event($action, $safeStatus, $safe);
            } else {
                audit_event($action, $safe + ['status' => $safeStatus]);
            }
            return;
        } catch (Throwable $e) {
            error_log('[auth] audit_event gagal, memakai fallback: ' . $e->getMessage());
        }
    }

    $line = [
        'event'  => auth_audit_scrub($action),
        'status' => $safeStatus,
        'context' => $safe,
        'ts'     => gmdate('c'),
    ];

    error_log('[auth_audit] ' . json_encode($line, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
}
