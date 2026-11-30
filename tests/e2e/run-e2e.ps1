# HTTP-level security tests (Windows / PowerShell).
#
#   $env:PHP_BIN = "C:\path\to\php.exe"
#   $env:NODE_BIN = "C:\path\to\node.exe"
#   pwsh -File tests/e2e/run-e2e.ps1
#
# Starts the PHP built-in server against a fresh aol_secprog_e2e database, runs the
# attacker client, then verifies the database and the storage directory.

$ErrorActionPreference = 'Stop'

$root    = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$php     = if ($env:PHP_BIN) { $env:PHP_BIN } else { 'php' }
$node    = if ($env:NODE_BIN) { $env:NODE_BIN } else { 'node' }
$port    = if ($env:E2E_PORT) { [int] $env:E2E_PORT } else { 8899 }
$tmp     = Join-Path $root 'tests\tmp'
$storage = Join-Path $tmp 'e2e-storage'
$fixtures = Join-Path $tmp 'e2e-fixtures'

New-Item -ItemType Directory -Force -Path $tmp | Out-Null

& $php (Join-Path $PSScriptRoot 'setup.php')
if ($LASTEXITCODE -ne 0) { throw 'setup.php failed' }

$env:UPLOAD_STORAGE_PATH = $storage

$log = Join-Path $tmp 'e2e-server.log'
$server = Start-Process -FilePath $php `
    -ArgumentList @('-S', "127.0.0.1:$port", '-t', (Join-Path $root 'public')) `
    -PassThru -WindowStyle Hidden `
    -RedirectStandardOutput $log -RedirectStandardError "$log.err"

try {
    $ready = $false
    for ($i = 0; $i -lt 50; $i++) {
        Start-Sleep -Milliseconds 200
        try {
            $response = Invoke-WebRequest -Uri "http://127.0.0.1:$port/login.php" -UseBasicParsing -TimeoutSec 2
            if ($response.StatusCode -eq 200) { $ready = $true; break }
        } catch {
            # server not up yet
        }
    }

    if (-not $ready) { throw "PHP dev server did not start; see $log" }

    & $node (Join-Path $PSScriptRoot 'client.mjs') "http://127.0.0.1:$port" $fixtures
    $httpExit = $LASTEXITCODE

    & $php (Join-Path $PSScriptRoot 'verify.php')
    $dbExit = $LASTEXITCODE
    if ($httpExit -eq 0 -and $dbExit -eq 0) {
        & $php (Join-Path $PSScriptRoot '..\order_flow.php')
        $dbExit = $LASTEXITCODE
    }

    exit ([Math]::Max($httpExit, $dbExit))
} finally {
    if ($server -and -not $server.HasExited) {
        Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
    }
}
