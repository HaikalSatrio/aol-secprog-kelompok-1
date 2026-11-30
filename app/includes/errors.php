<?php
/**
 * Central error handling (Section 2).
 *
 * - Technical errors are written to the server log.
 * - Clients only receive a generic message (unless APP_DEBUG is explicitly
 *   enabled in a non-production environment).
 * - display_errors is always off for web requests.
 */

if (!function_exists('app_log_line')) {
    function app_log_line(string $type, string $message, string $file = '', int $line = 0, string $class = ''): void
    {
        $message = preg_replace('/[\x00-\x1F\x7F]+/', ' ', $message) ?? '';
        $lineData = [
            'type'    => $type,
            'class'   => $class,
            'message' => mb_substr($message, 0, 500, 'UTF-8'),
            'file'    => $file,
            'line'    => $line,
            'ts'      => gmdate('c'),
        ];
        error_log('[app] ' . json_encode($lineData, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }
}

if (!function_exists('app_log_exception')) {
    function app_log_exception(Throwable $e): void
    {
        // Deliberately log no stack arguments; they can contain credentials.
        app_log_line('exception', $e->getMessage(), $e->getFile(), $e->getLine(), $e::class);
    }
}

if (!function_exists('app_error_bootstrap')) {
    function app_error_bootstrap(): void
    {
        static $bootstrapped = false;
        if ($bootstrapped) {
            return;
        }
        $bootstrapped = true;

        // CLI tools and tests need normal PHP error output.
        if (PHP_SAPI === 'cli') {
            return;
        }

        error_reporting(E_ALL);
        ini_set('display_errors', '0');
        ini_set('display_startup_errors', '0');
        ini_set('log_errors', '1');
        ini_set('html_errors', '0');
        header_remove('X-Powered-By');

        set_exception_handler('app_handle_exception');
        register_shutdown_function('app_handle_shutdown');
    }
}

if (!function_exists('app_handle_exception')) {
    function app_handle_exception(Throwable $e): void
    {
        app_log_exception($e);

        if (!headers_sent()) {
            http_response_code(500);
            header('Content-Type: text/html; charset=UTF-8');
            header('Cache-Control: no-store, max-age=0');
            header('X-Content-Type-Options: nosniff');
            header('X-Frame-Options: DENY');
            header('Referrer-Policy: no-referrer');
            if (function_exists('http_security_headers')) {
                http_security_headers([
                    'csp' => "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
                ]);
            }
        }

        $debug = defined('APP_DEBUG') && APP_DEBUG;
        echo '<!doctype html><html lang="id"><head><meta charset="utf-8">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1">'
            . '<title>Terjadi kesalahan</title></head><body>'
            . '<h1>Terjadi kesalahan</h1>'
            . '<p>Permintaan Anda tidak dapat diproses. Silakan coba lagi nanti.</p>';

        if ($debug) {
            $detail = $e::class . ': ' . $e->getMessage() . ' @ ' . $e->getFile() . ':' . $e->getLine();
            echo '<pre>' . htmlspecialchars($detail, ENT_QUOTES, 'UTF-8') . '</pre>';
        }

        echo '</body></html>';
    }
}

if (!function_exists('app_handle_shutdown')) {
    function app_handle_shutdown(): void
    {
        $error = error_get_last();
        if (!is_array($error) || !in_array($error['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR], true)) {
            return;
        }

        app_log_line('fatal', (string) ($error['message'] ?? ''), (string) ($error['file'] ?? ''), (int) ($error['line'] ?? 0));

        if (headers_sent()) {
            return;
        }

        http_response_code(500);
        header('Content-Type: text/html; charset=UTF-8');
        header('Cache-Control: no-store, max-age=0');
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: DENY');
        header('Referrer-Policy: no-referrer');
        if (function_exists('http_security_headers')) {
            http_security_headers([
                'csp' => "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            ]);
        }
        echo '<!doctype html><html lang="id"><head><meta charset="utf-8"><title>Terjadi kesalahan</title></head>'
            . '<body><h1>Terjadi kesalahan</h1><p>Permintaan Anda tidak dapat diproses.</p></body></html>';
    }
}

if (!function_exists('app_fail')) {
    /**
     * Stop the request with a safe public message while keeping details in logs.
     */
    function app_fail(string $publicMessage, int $status = 500, ?Throwable $e = null): never
    {
        if ($e !== null) {
            app_log_exception($e);
        }

        if (PHP_SAPI === 'cli') {
            fwrite(STDERR, $publicMessage . PHP_EOL);
            exit(1);
        }

        if (!headers_sent()) {
            http_response_code($status);
            header('Content-Type: text/html; charset=UTF-8');
            header('Cache-Control: no-store, max-age=0');
            header('X-Content-Type-Options: nosniff');
            header('X-Frame-Options: DENY');
            header('Referrer-Policy: no-referrer');
            if (function_exists('http_security_headers')) {
                http_security_headers([
                    'csp' => "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
                ]);
            }
        }

        echo '<!doctype html><html lang="id"><head><meta charset="utf-8">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1">'
            . '<title>Layanan tidak tersedia</title></head><body>'
            . '<h1>Layanan tidak tersedia</h1><p>'
            . htmlspecialchars($publicMessage, ENT_QUOTES, 'UTF-8')
            . '</p></body></html>';
        exit;
    }
}
