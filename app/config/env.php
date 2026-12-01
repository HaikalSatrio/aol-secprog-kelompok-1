<?php


if (!function_exists('env_load')) {
   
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
