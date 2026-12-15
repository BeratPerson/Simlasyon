# ============================================================================
# build.ps1 — Knight Online XIGNCODE3 bypass toolkit build script
#
# Kullanım:
#   .\build.ps1              → Release build
#   .\build.ps1 -Debug       → Debug build
#   .\build.ps1 -Clean       → Clean + rebuild
#   .\build.ps1 -Tests       → Build + run tests
#   .\build.ps1 -X64         → x64 build (varsayılan: Win32/x86)
# ============================================================================
param(
    [switch]$Debug,
    [switch]$Clean,
    [switch]$Tests,
    [switch]$X64
)

$ErrorActionPreference = "Stop"

# CMake bul (VS 2026 bundled veya PATH'te)
$cmakePaths = @(
    "C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe",
    "C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
)
$cmake = $null
foreach ($p in $cmakePaths) {
    if (Test-Path $p) { $cmake = $p; break }
}
if (-not $cmake) {
    $cmd = Get-Command cmake -ErrorAction SilentlyContinue
    if ($cmd) { $cmake = $cmd.Source }
    else { Write-Error "cmake not found. Install VS 2026 or CMake."; exit 1 }
}

$root = $PSScriptRoot
$buildDir = Join-Path $root "build"
$arch = if ($X64) { "x64" } else { "Win32" }
$config = if ($Debug) { "Debug" } else { "Release" }

Write-Host "=== KOBypass Build ===" -ForegroundColor Cyan
Write-Host "  CMake:   $cmake"
Write-Host "  Arch:    $arch"
Write-Host "  Config:  $config"
Write-Host "  Build:   $buildDir"
Write-Host ""

# Clean
if ($Clean -and (Test-Path $buildDir)) {
    Write-Host "[*] Cleaning build directory..." -ForegroundColor Yellow
    Remove-Item -Recurse -Force $buildDir
}

# Configure
if (-not (Test-Path (Join-Path $buildDir "CMakeCache.txt"))) {
    Write-Host "[*] Configuring..." -ForegroundColor Yellow
    & $cmake -S $root -B $buildDir -A $arch 2>&1 | ForEach-Object { Write-Host "  $_" }
    if ($LASTEXITCODE -ne 0) { Write-Error "CMake configure failed"; exit 1 }
}

# Build
Write-Host "[*] Building ($config)..." -ForegroundColor Yellow
& $cmake --build $buildDir --config $config 2>&1 | ForEach-Object {
    if ($_ -match "error|warning C|->") { Write-Host "  $_" }
}
if ($LASTEXITCODE -ne 0) { Write-Error "Build failed"; exit 1 }

Write-Host ""
Write-Host "[+] Build succeeded." -ForegroundColor Green
Write-Host "  ko_inject:   $buildDir\src\Samples\$config\ko_inject.exe"
Write-Host "  ko_samples:  $buildDir\src\Samples\$config\ko_samples.exe"
Write-Host "  payload.dll: $buildDir\src\Samples\$config\payload.dll"
Write-Host "  xignrecon:   $buildDir\src\Dalga\$config\xignrecon.exe"
if ($Tests) {
    Write-Host "  xign_tests: $buildDir\src\Tests\$config\xign_tests.exe"
}

# Tests
if ($Tests) {
    Write-Host ""
    Write-Host "[*] Running tests..." -ForegroundColor Yellow
    $testExe = Join-Path $buildDir "src\Tests\$config\xign_tests.exe"
    if (Test-Path $testExe) {
        & $testExe
    } else {
        Write-Warning "Test exe not found: $testExe"
    }
}