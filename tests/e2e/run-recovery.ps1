# HTTP-level Section 2 tests (Windows / PowerShell).
#
#   $env:PHP_BIN  = "C:\xampp\php\php.exe"
#   $env:NODE_BIN = "C:\Program Files\nodejs\node.exe"
#   pwsh -File tests/e2e/run-recovery.ps1
#
# Starts the PHP built-in server against a throw-away SQLite database, runs the
# account-recovery client, then verifies the database state.

$ErrorActionPreference = 'Stop'

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$php = if ($env:PHP_BIN) { $env:PHP_BIN } else { 'php' }
$node = if ($env:NODE_BIN) { $env:NODE_BIN } else { 'node' }
$port = if ($env:E2E_RECOVERY_PORT) { [int] $env:E2E_RECOVERY_PORT } else { 8898 }
$tmp = Join-Path $root 'tests\tmp'
$db = Join-Path $tmp 'recovery.sqlite'
$mailLog = Join-Path $tmp 'recovery-mail.log'
$fixtures = Join-Path $tmp 'e2e-recovery-fixtures.json'

New-Item -ItemType Directory -Force -Path $tmp | Out-Null

$env:DB_DSN = "sqlite:$db"
$env:APP_ENV = 'local'
$env:APP_DEBUG = '0'
$env:APP_URL = "http://127.0.0.1:$port"
$env:APP_ALLOWED_HOSTS = "127.0.0.1:$port,localhost:$port"
$env:AUTH_HASH_KEY = 'test-only-hmac-key-0123456789abcdef'
$env:AUTH_RATE_LIMIT_ENABLED = '0'
$env:AUTH_FORCE_BCRYPT = '1'
$env:AUTH_BCRYPT_COST = '4'
$env:PASSWORD_RESET_TRANSPORT = 'log'
$env:PASSWORD_RESET_MAIL_LOG = $mailLog
$env:UPLOAD_STORAGE_PATH = (Join-Path $tmp 'recovery-storage')

& $php (Join-Path $PSScriptRoot 'recovery-setup.php')
if ($LASTEXITCODE -ne 0) { throw 'recovery-setup.php failed' }

$log = Join-Path $tmp 'recovery-server.log'
$docroot = '"' + (Join-Path $root 'public') + '"'
$server = Start-Process -FilePath $php `
    -ArgumentList @('-S', "127.0.0.1:$port", '-t', $docroot) `
    -PassThru -WindowStyle Hidden `
    -RedirectStandardOutput $log -RedirectStandardError "$log.err"

try {
    $ready = $false
    for ($i = 0; $i -lt 50; $i++) {
        Start-Sleep -Milliseconds 200
        try {
            $response = Invoke-WebRequest -Uri "http://127.0.0.1:$port/forgot-password.php" -UseBasicParsing -TimeoutSec 2
            if ($response.StatusCode -eq 200) { $ready = $true; break }
        } catch {
            # server not up yet
        }
    }

    if (-not $ready) { throw "PHP dev server did not start; see $log" }

    & $node (Join-Path $PSScriptRoot 'recovery-client.mjs') "http://127.0.0.1:$port" $fixtures
    $httpExit = $LASTEXITCODE

    & $php (Join-Path $PSScriptRoot 'verify-recovery.php')
    $dbExit = $LASTEXITCODE

    exit ([Math]::Max($httpExit, $dbExit))
} finally {
    if ($server -and -not $server.HasExited) {
        Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
    }
}
