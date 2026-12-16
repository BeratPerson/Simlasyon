# ============================================================================
# live_test.ps1 — CANLI OYUN TESTI (v4): modules → charinfo → inject → GUI/log
#
# Akis:
#   1) KnightOnLine.exe PID bekle (varsa arguman, yoksa 120 sn tarama)
#   2) ko_inject --modules   (LdrList/Sections/PEHeaders karsilastirmasi)
#   3) ko_inject --charinfo  (KO offset dogrulama — remote okuma)
#   4) ko_inject <pid> payload.dll  (inject)
#   5) 12 sn bekle → ko_payload.log (GUI + KO okuma + HB tick)
#   6) Verify + canlilik
#
# Elevated calistir. UTF-8 BOM sart.
# ============================================================================
param([int]$KoPid = 0)

$ErrorActionPreference = "Continue"
$root = "C:\Users\berat\Desktop\Simlasyon"
$bin  = "$root\build\src\Samples\Release"
$payload = "$bin\payload.dll"
$out = "$root\lab_out"

New-Item -ItemType Directory -Force -Path $out | Out-Null
$logFile = "$out\live_test.txt"
[System.IO.File]::WriteAllText($logFile, "", [System.Text.Encoding]::UTF8)
function L($msg) {
    $ts = Get-Date -Format "HH:mm:ss"
    [System.IO.File]::AppendAllText($logFile, "$ts  $msg`r`n", [System.Text.Encoding]::UTF8)
    Write-Host "$ts  $msg"
}
function ReadU16($path) {
    if (Test-Path $path) { return [System.Text.Encoding]::Unicode.GetString([System.IO.File]::ReadAllBytes($path)) }
    return $null
}

L "=== CANLI OYUN TESTI v4 ==="

# --- 0. Eski loglari temizle ---
foreach ($lf in @("C:\ko_payload.log", "C:\ko_diag.log", "$env:TEMP\ko_payload.log")) {
    if (Test-Path $lf) { Remove-Item $lf -Force; L "Eski log silindi: $lf" }
}

# --- 1. PID bul ---
if ($KoPid -eq 0) {
    $p = Get-Process | Where-Object { $_.Name -match "^KnightOnLine$|^KnightOnline$" } | Select-Object -First 1
    if ($p) { $KoPid = $p.Id; L "Oyun bulundu: PID $KoPid" }
}
if ($KoPid -eq 0) {
    L "PID verilmedi/bulunamadi — KnightOnLine.exe 120 sn bekleniyor..."
    for ($i = 0; $i -lt 60; $i++) {
        $p = Get-Process | Where-Object { $_.Name -match "^KnightOnLine$|^KnightOnline$" } | Select-Object -First 1
        if ($p) { $KoPid = $p.Id; L "Oyun yakalandi: PID $KoPid"; break }
        Start-Sleep 2
    }
}
if ($KoPid -eq 0) { L "[!] Oyun bulunamadi — cikis"; exit 1 }

# --- 2. Moduller ---
L "2) Modül dökümü (LdrList/Sections/PEHeaders)..."
& "$bin\ko_inject.exe" $KoPid --modules 2>&1 | Out-File "$out\live_modules.txt" -Encoding utf8
$mTxt = Get-Content "$out\live_modules.txt" -Raw
L "  $($mTxt.Length) chars"
$mTxt -split "`n" | Where-Object { $_ -match "===|x3|xem|knightonline|ntdll" } | ForEach-Object { L "  $($_.Trim())" }

# --- 3. Charinfo (remote KO okuma) ---
L "3) Charinfo (KO 2640 offset chain)..."
& "$bin\ko_inject.exe" $KoPid --charinfo 2>&1 | Out-File "$out\live_charinfo.txt" -Encoding utf8
$cTxt = Get-Content "$out\live_charinfo.txt" -Raw
$cTxt -split "`n" | ForEach-Object { L "  $($_.Trim())" }
L "  charinfo EXIT: $LASTEXITCODE"

# --- 4. Inject ---
L "4) Inject: payload.dll → PID $KoPid"
& "$bin\ko_inject.exe" $KoPid $payload 2>&1 | Out-File "$out\live_inject.txt" -Encoding utf8
$iTxt = Get-Content "$out\live_inject.txt" -Raw
$iTxt -split "`n" | ForEach-Object { L "  $($_.Trim())" }
L "  inject EXIT: $LASTEXITCODE"

# --- 5. Diag log (NTSTATUS kaniti) ---
if (Test-Path "C:\ko_diag.log") {
    L "5) ko_diag.log:"
    $d = [System.Text.Encoding]::UTF8.GetString([System.IO.File]::ReadAllBytes("C:\ko_diag.log"))
    $d -split "`r?`n" | Where-Object { $_.Trim() } | ForEach-Object { L "  $($_.Trim())" }
}

# --- 6. Payload log (GUI + HB) ---
L "6) 12 sn bekleniyor (DllMain + GUI + HB)..."
Start-Sleep 12
$pTxt = ReadU16 "C:\ko_payload.log"
if (-not $pTxt) { $pTxt = ReadU16 "$env:TEMP\ko_payload.log" }
if ($pTxt) {
    L "  ko_payload.log:"
    $pTxt -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 45 | ForEach-Object { L "  $($_.Trim())" }
    L "  ...(son 5)"
    $pTxt -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 5 | ForEach-Object { L "  $($_.Trim())" }
} else { L "  [!] ko_payload.log YOK" }

# --- 7. Canlilik ---
$alive = Get-Process -Id $KoPid -ErrorAction SilentlyContinue
L "7) Canlilik: $(if ($alive) {'EVET (PID $KoPid)'} else {'HAYIR'})"
L "=== TAMAMLANDI ==="