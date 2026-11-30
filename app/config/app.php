<?php
/**
 * Application environment configuration (Section 2).
 *
 * Security defaults:
 * - APP_ENV defaults to "production".
 * - APP_DEBUG defaults to false and is forced off in production.
 * - APP_URL must be configured explicitly in production. When it is absent,
 *   a Host header is only used if it is listed in APP_ALLOWED_HOSTS. This
 *   prevents Host-header injection into password-reset links.
 */

require_once __DIR__ . '/env.php';

if (!defined('APP_CONFIG_LOADED')) {
    define('APP_CONFIG_LOADED', true);

    env_load(dirname(__DIR__, 2) . '/.env');

    function app_normalize_url(string $url): string
    {
        $url = trim($url);
        if ($url === '') {
            return '';
        }

        $parts = parse_url($url);
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            return '';
        }

        $scheme = strtolower((string) $parts['scheme']);
        if (!in_array($scheme, ['http', 'https'], true)) {
            return '';
        }
        if (isset($parts['user']) || isset($parts['pass'])) {
            return '';
        }

        $host = (string) $parts['host'];
        $port = isset($parts['port']) ? ':' . (int) $parts['port'] : '';
        if (preg_match('/\A[A-Za-z0-9.\-]+(?::[0-9]{1,5})?\z/', $host . $port) !== 1) {
            return '';
        }

        $path = (string) ($parts['path'] ?? '');
        if ($path !== '' && preg_match('#\A/[A-Za-z0-9._~!$&\'()*+,;=:@%/-]*\z#', $path) !== 1) {
            return '';
        }

        return $scheme . '://' . $host . $port . rtrim($path, '/');
    }

    function app_request_is_https(): bool
    {
        if (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off') {
            return true;
        }
        return (int) ($_SERVER['SERVER_PORT'] ?? 0) === 443;
    }

    /**
     * Return the request Host only when it is explicitly allowlisted.
     * An empty allowlist means "do not trust the Host header at all".
     */
    function app_request_host(): string
    {
        $host = $_SERVER['HTTP_HOST'] ?? '';
        if (!is_string($host) || preg_match('/\A[A-Za-z0-9.\-]+(?::[0-9]{1,5})?\z/', $host) !== 1) {
            return '';
        }

        $allowed = APP_ALLOWED_HOSTS;
        if ($allowed === []) {
            return '';
        }

        return in_array(strtolower($host), array_map('strtolower', $allowed), true) ? $host : '';
    }

    function app_base_url(): string
    {
        if (APP_URL !== '') {
            return APP_URL;
        }

        $host = app_request_host();
        if ($host === '') {
            static $warned = false;
            if (!$warned) {
                $warned = true;
                error_log('[app] APP_URL/APP_ALLOWED_HOSTS not configured; falling back to localhost');
            }
            return (app_request_is_https() ? 'https' : 'http') . '://localhost';
        }

        return (app_request_is_https() ? 'https' : 'http') . '://' . $host;
    }

    function app_is_local_host(): bool
    {
        $host = strtolower((string) ($_SERVER['HTTP_HOST'] ?? ''));
        $host = preg_replace('/:\d+$/', '', $host) ?? '';
        return in_array($host, ['localhost', '127.0.0.1', '::1'], true);
    }

    $appEnv = strtolower(trim((string) (getenv('APP_ENV') ?: 'production')));
    if (!in_array($appEnv, ['production', 'staging', 'local', 'development', 'test'], true)) {
        $appEnv = 'production';
    }
    define('APP_ENV', $appEnv);

    $appDebug = filter_var(getenv('APP_DEBUG') ?: '0', FILTER_VALIDATE_BOOLEAN);
    // Never render technical details in production, even if APP_DEBUG was set.
    define('APP_DEBUG', $appDebug && APP_ENV !== 'production');

    define('APP_URL', app_normalize_url((string) (getenv('APP_URL') ?: '')));
    define('APP_ALLOWED_HOSTS', array_values(array_filter(array_map(
        static fn ($value) => strtolower(trim((string) $value)),
        explode(',', (string) (getenv('APP_ALLOWED_HOSTS') ?: ''))
    ))));

    $timezone = trim((string) (getenv('APP_TIMEZONE') ?: 'UTC'));
    if (!in_array($timezone, timezone_identifiers_list(), true)) {
        error_log('[app] invalid APP_TIMEZONE; using UTC');
        $timezone = 'UTC';
    }
    define('APP_TIMEZONE', $timezone);
    date_default_timezone_set(APP_TIMEZONE);

    require_once dirname(__DIR__) . '/includes/errors.php';
    app_error_bootstrap();
}
