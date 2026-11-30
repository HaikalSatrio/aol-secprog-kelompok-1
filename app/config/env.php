<?php
/**
 * Minimal .env loader (Section 2).
 *
 * Read once from the project root so XAMPP/Laragon deployments can keep
 * credentials outside the web root without requiring Docker or Composer.
 *
 * Rules:
 * - Real process environment variables always win (Docker/CI keep working).
 * - Only KEY=VALUE lines are accepted; "export KEY=VALUE" is tolerated.
 * - Values may be single/double quoted. Inline comments are stripped unless
 *   they are inside quotes.
 * - The file must never live inside public/ (checked by the caller/tests).
 */

if (!function_exists('env_load')) {
    /**
     * Parse a .env file and expose its values through getenv()/$_ENV/$_SERVER.
     */
    function env_load(string $path): void
    {
        if (!is_file($path) || !is_readable($path)) {
            return;
        }

        // Best-effort permission warning. Never echo the file or its contents.
        if (PHP_OS_FAMILY !== 'Windows') {
            $perms = @fileperms($path);
            if ($perms !== false && (($perms & 0o077) !== 0)) {
                error_log('[env] warning: .env is readable by group/others; use chmod 600');
            }
        }

        $lines = @file($path, FILE_IGNORE_NEW_LINES);
        if (!is_array($lines)) {
            error_log('[env] warning: unable to read .env');
            return;
        }

        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '' || str_starts_with($line, '#')) {
                continue;
            }
            if (str_starts_with($line, 'export ')) {
                $line = trim(substr($line, 7));
            }
            if (!str_contains($line, '=')) {
                continue;
            }

            [$key, $value] = explode('=', $line, 2);
            $key = trim($key);
            if (preg_match('/\A[A-Z_][A-Z0-9_]*\z/i', $key) !== 1) {
                continue;
            }

            $value = trim($value);
            $quote = '';
            if (strlen($value) >= 2 && ($value[0] === '"' || $value[0] === "'")) {
                $quote = $value[0];
                if (substr($value, -1) === $quote) {
                    $value = substr($value, 1, -1);
                    if ($quote === '"') {
                        $value = stripcslashes($value);
                    }
                }
            }

            if ($quote === '') {
                // Strip an unquoted " # comment" suffix.
                $hash = strpos($value, ' #');
                if ($hash !== false) {
                    $value = rtrim(substr($value, 0, $hash));
                }
            }

            // Environment wins over .env.
            if (getenv($key) !== false) {
                continue;
            }

            putenv($key . '=' . $value);
            $_ENV[$key] = $value;
            $_SERVER[$key] = $value;
        }
    }
}
