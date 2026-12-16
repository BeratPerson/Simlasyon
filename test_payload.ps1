# ============================================================================
# test_payload.ps1 — payload izolasyon testi: zararsiz 32-bit target'ta
# (sleeper PowerShell) manual map → ko_payload.log kaniti.
# Amaç: "BlackBone map + DllMain mi bozuk, yoksa xigncode mu engelliyor?"
# Elevated calistir (attach admin gerektirir). UTF-8 BOM sart.
# ============================================================================
$ErrorActionPreference = "Continue"
$root = "C:\Users\berat\Desktop\Simlasyon"
$bin  = "$root\build\src\Samples\Release"
$payload = "$bin\payload.dll"
$out = "$root\lab_out"

New-Item -ItemType Directory -Force -Path $out | Out-Null
$logFile = "$out\test_log.txt"
[System.IO.File]::WriteAllText($logFile, "", [System.Text.Encoding]::UTF8)

function L($msg) {
    $ts = Get-Date -Format "HH:mm:ss"
    [System.IO.File]::AppendAllText($logFile, "$ts  $msg`r`n", [System.Text.Encoding]::UTF8)
    Write-Host "$ts  $msg"
}

L "=== PAYLOAD IZOLASYON TESTI ==="

# --- 0. Eski loglari temizle ---
foreach ($lf in @("C:\ko_payload.log", "$env:TEMP\ko_payload.log")) {
    if (Test-Path $lf) { Remove-Item $lf -Force; L "Eski log silindi: $lf" }
}

# --- 1. 32-bit sleeper target baslat ---
$sleeper = Start-Process "C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe" `
    -ArgumentList '-NoProfile','-Command','Start-Sleep 300' -PassThru
L "Sleeper target PID: $($sleeper.Id)"
Start-Sleep 3

# --- 2. Inject ---
L "Inject: $payload → PID $($sleeper.Id)"
$injTxt = & "$bin\ko_inject.exe" $sleeper.Id $payload 2>&1 | Out-String
L "ko_inject EXIT CODE: $LASTEXITCODE"
[System.IO.File]::AppendAllText("$out\test_inject.txt", $injTxt, [System.Text.Encoding]::UTF8)
$injTxt -split "`n" | ForEach-Object { L "  $($_.TrimEnd())" }

$base = "0"
if ($injTxt -match "Base:\s*(0x[0-9A-Fa-f]+)") { $base = $Matches[1]; L "MappedBase: $base" }

# --- 3. 8 sn bekle (DllMain + worker + ilk HB tick'leri) ---
Start-Sleep 8

# --- 4. Payload log kontrol (UTF-16LE) ---
$logFound = $false
foreach ($lf in @("C:\ko_payload.log", "$env:TEMP\ko_payload.log")) {
    if (Test-Path $lf) {
        $logFound = $true
        L "KO_PAYLOAD LOG BULUNDU: $lf"
        $plog = [System.Text.Encoding]::Unicode.GetString([System.IO.File]::ReadAllBytes($lf))
        $plog -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 40 | ForEach-Object { L "  $($_.Trim())" }
    } else { L "log YOK: $lf" }
}
if (-not $logFound) { L "[!] LOG YOK — payload DllMain calismamis (BlackBone/map sorunu)" }

# --- 4b. Diag log (ko_inject ManualMap NTSTATUS kaniti) ---
if (Test-Path "C:\ko_diag.log") {
    L "DIAG LOG: C:\ko_diag.log"
    $diag = [System.Text.Encoding]::Unicode.GetString([System.IO.File]::ReadAllBytes("C:\ko_diag.log"))
    $diag -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 12 | ForEach-Object { L "  $($_.Trim())" }
}

# --- 5. Verify ---
L "Verify (base=$base)..."
$vTxt = & "$bin\ko_inject.exe" $sleeper.Id --verify-only payload.dll $base 2>&1 | Out-String
[System.IO.File]::AppendAllText("$out\test_verify.txt", $vTxt, [System.Text.Encoding]::UTF8)
$vTxt -split "`n" | ForEach-Object { L "  $($_.TrimEnd())" }

# --- 6. Target'i öldür ---
Stop-Process -Id $sleeper.Id -Force -ErrorAction SilentlyContinue
L "Sleeper olduruldu."
L "=== TEST TAMAMLANDI ==="