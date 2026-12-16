# ============================================================================
# deploy_test.ps1 - Heartbeat watchdog diagnostic deploy + test
#
# Usage:
#   .\deploy_test.ps1                    -> build + VM deploy
#   .\deploy_test.ps1 -DeployOnly        -> deploy only (no build)
#   .\deploy_test.ps1 -Test              -> deploy + inject + verify
# ============================================================================
param(
    [switch]$DeployOnly,
    [switch]$Test
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$buildDir = Join-Path $root "build\src\Samples\Release"

Write-Host "=== Heartbeat Watchdog Deploy ===" -ForegroundColor Cyan

# 1. Build
if (-not $DeployOnly) {
    Write-Host "[*] Build..." -ForegroundColor Yellow
    $buildScript = Join-Path $root "build.ps1"
    & powershell -ExecutionPolicy Bypass -File $buildScript
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[!] Build failed (ko_samples link error - process open?)" -ForegroundColor Yellow
    }
}

# 2. Binary check
$koInject = Join-Path $buildDir "ko_inject.exe"
$payload = Join-Path $buildDir "payload.dll"
if (-not (Test-Path $koInject)) { Write-Error "ko_inject.exe not found: $koInject"; exit 1 }
if (-not (Test-Path $payload))  { Write-Error "payload.dll not found: $payload"; exit 1 }

$koInjectSize = (Get-Item $koInject).Length
$payloadSize = (Get-Item $payload).Length
Write-Host "[+] ko_inject.exe : $koInjectSize bytes" -ForegroundColor Green
Write-Host "[+] payload.dll   : $payloadSize bytes" -ForegroundColor Green

# 3. VM deploy (shared folder)
$vmDest = "C:\ko_bypass"
Write-Host "[*] Deploying to VM ($vmDest)..." -ForegroundColor Yellow

if (Test-Path "\\vmware-host\Shared Folders") {
    $sharedDir = "\\vmware-host\Shared Folders\ko_bypass"
    if (-not (Test-Path $sharedDir)) { New-Item -ItemType Directory -Path $sharedDir -Force | Out-Null }
    Copy-Item $koInject $sharedDir -Force
    Copy-Item $payload $sharedDir -Force
    Write-Host "[+] Deployed: $sharedDir" -ForegroundColor Green
}
else {
    Write-Host "[!] Shared folder not found - copy manually:" -ForegroundColor Yellow
    Write-Host "    $koInject -> VM:$vmDest\ko_inject.exe"
    Write-Host "    $payload -> VM:$vmDest\payload.dll"
}

# 4. Test reference
if ($Test) {
    Write-Host @"

=== VM COMMANDS ===
    cd C:\ko_bypass
    .\ko_inject.exe <PID> payload.dll --verify
    .\ko_inject.exe KnightOnLine.exe payload.dll --verify

=== LOG FILES ===
    C:\ko_payload.log       -> [HB] ticks, [WRK] worker, [GUI] pump
    C:\ko_diag.log          -> ManualMap + suspend/resume
    C:\ko_driver_trace.log  -> opcode trace
"@ -ForegroundColor Cyan
}

Write-Host ""
Write-Host "[+] Deploy complete." -ForegroundColor Green