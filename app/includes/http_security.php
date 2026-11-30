<?php
/**
 * HTTP security headers + per-request CSP nonce (Section 2).
 *
 * CSP notes:
 * - Scripts are restricted to same-origin files or a nonce. Inline event
 *   handlers (onclick/onsubmit) are intentionally NOT allowed.
 * - Styles allow 'unsafe-inline' because several existing views use style=""
 *   attributes and inline <style> blocks. Script execution remains locked down.
 * - The CSP header is not set in .htaccess for PHP responses: a static header
 *   would overwrite the per-request nonce. Apache only sets the non-CSP headers
 *   as defence in depth for static files.
 */

require_once __DIR__ . '/../config/app.php';

if (!function_exists('csp_nonce')) {
    function csp_nonce(): string
    {
        static $nonce = null;
        return $nonce ??= base64_encode(random_bytes(18));
    }
}

if (!function_exists('http_security_default_csp')) {
    function http_security_default_csp(): string
    {
        $nonce = csp_nonce();
        $csp = "default-src 'self'; "
            . "base-uri 'none'; "
            . "object-src 'none'; "
            . "frame-ancestors 'none'; "
            . "form-action 'self'; "
            . "script-src 'self' 'nonce-{$nonce}'; "
            . "style-src 'self' 'unsafe-inline'; "
            . "img-src 'self' data: blob:; "
            . "font-src 'self'; "
            . "connect-src 'self'; "
            . "media-src 'self'; "
            . "manifest-src 'self'; "
            . "worker-src 'none'";

        if (app_request_is_https()) {
            $csp .= "; upgrade-insecure-requests";
        }

        return $csp;
    }
}

if (!function_exists('http_security_headers')) {
    /**
     * @param array{csp?:string,cache?:string} $options
     */
    function http_security_headers(array $options = []): void
    {
        if (PHP_SAPI === 'cli' || headers_sent()) {
            return;
        }

        header_remove('X-Powered-By');
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: DENY');
        header('Referrer-Policy: no-referrer');
        header('Permissions-Policy: accelerometer=(), ambient-light-sensor=(), autoplay=(), camera=(), display-capture=(), encrypted-media=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), picture-in-picture=(), publickey-credentials-get=(), screen-wake-lock=(), usb=(), xr-spatial-tracking=()');
        header('Cross-Origin-Opener-Policy: same-origin');
        header('Cross-Origin-Resource-Policy: same-origin');
        header('Cross-Origin-Embedder-Policy: require-corp');
        header('X-Permitted-Cross-Domain-Policies: none');
        header('Cache-Control: ' . ($options['cache'] ?? 'no-store, max-age=0, must-revalidate'));
        header('Pragma: no-cache');
        header('Content-Security-Policy: ' . ($options['csp'] ?? http_security_default_csp()));

        if (app_request_is_https() && !app_is_local_host()) {
            header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
        }
    }
}
