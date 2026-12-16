# ============================================================================
# deploy_test.ps1 — Heartbeat watchdog diagnostic deploy + test
#
# Kullanım:
#   .\deploy_test.ps1                    → build + VM'e deploy (ko_inject + payload)
#   .\deploy_test.ps1 -DeployOnly        → sadece deploy (build yok)
#   .\deploy_test.ps1 -Test              → deploy + inject + verify
# ============================================================================
param(
    [switch]$DeployOnly,
    [switch]$Test
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$buildDir = Join-Path $root "build\src\Samples\Release"
$vmDest = "C:\ko_bypass"

Write-Host "=== Heartbeat Watchboard Deploy ===" -ForegroundColor Cyan

# 1. Build
if (-not $DeployOnly) {
    Write-Host "[*] Build..." -ForegroundColor Yellow
    $buildScript = Join-Path $root "build.ps1"
    & powershell -ExecutionPolicy Bypass -File $buildScript
    if ($LASTEXITCODE -ne 0) {
        # ko_samples link hatası olabilir (process açık), payload+ko_inject kontrol et
        Write-Host "[!] Build failed (ko_samples muhtemelen link edilemedi — process açık)" -ForegroundColor Yellow
    }
}

# 2. Binary kontrol
$koInject = Join-Path $buildDir "ko_inject.exe"
$payload = Join-Path $buildDir "payload.dll"
if (-not (Test-Path $koInject)) { Write-Error "ko_inject.exe bulunamadi: $koInject"; exit 1 }
if (-not (Test-Path $payload))  { Write-Error "payload.dll bulunamadi: $payload"; exit 1 }

$koInjectSize = (Get-Item $koInject).Length
$payloadSize = (Get-Item $payload).Length
Write-Host "[+] ko_inject.exe : $koInjectSize bytes" -ForegroundColor Green
Write-Host "[+] payload.dll   : $payloadSize bytes" -ForegroundColor Green

# 3. VM'e deploy (shared folder veya Copy-VMFile)
Write-Host "[*] VM'e deploy ediliyor ($vmDest)..." -ForegroundColor Yellow

# Varsayılan: shared folder C:\ko_bypass (VM içinde)
# Alternatif: Copy-VMFile -Name "VM adı" -SourcePath ... -DestinationPath ...
if (Test-Path "\\vmware-host\Shared Folders") {
    # VMware shared folder
    $sharedDir = "\\vmware-host\Shared Folders\ko_bypass"
    if (-not (Test-Path $sharedDir)) { New-Item -ItemType Directory -Path $sharedDir -Force | Out-Null }
    Copy-Item $koInject $sharedDir -Force
    Copy-Item $payload $sharedDir -Force
    Write-Host "[+] Deploy: $sharedDir" -ForegroundColor Green
}
else {
    Write-Host "[!] Shared folder yok — manuel kopyala:" -ForegroundColor Yellow
    Write-Host "    $koInject → VM:$vmDest\ko_inject.exe"
    Write-Host "    $payload → VM:$vmDest\payload.dll"
}

# 4. Test (eğer -Test verildiyse)
if ($Test) {
    Write-Host "[*] Inject + verify..." -ForegroundColor Yellow
    # VM içinde çalıştır (ko_inject <pid> <dll> --verify)
    # Veya host'ta: $pid = Get-Process KnightOnLine | Select -Expand Id
    Write-Host @"

=== VM ICINDE CALISTIR ===
    cd C:\ko_bypass
    .\ko_inject.exe <PID> payload.dll --verify

    veya process adıyla:
    .\ko_inject.exe KnightOnLine.exe payload.dll --verify

=== LOG KONTROL ===
    C:\ko_payload.log  → [HB] tick'ler, [WRK] worker, [GUI] pump
    C:\ko_diag.log     → ManualMap + suspend/resume
    C:\ko_driver_trace.log → opcode trace
"@ -ForegroundColor Cyan
}

Write-Host ""
Write-Host "[+] Deploy tamamlandi." -ForegroundColor Green