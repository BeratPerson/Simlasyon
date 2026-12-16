# ============================================================================
# verify_now.ps1 — oyun ACIKKEN canli dogrulama: modules → inject → log → verify
# PID 14924 (kullanici baslatti). Elevated. UTF-8 BOM.
# ============================================================================
$ErrorActionPreference = "Continue"
$root = "C:\Users\berat\Desktop\Simlasyon"
$bin  = "$root\build\src\Samples\Release"
$payload = "$bin\payload.dll"
$out = "$root\lab_out"
$koPid = 14924

$logFile = "$out\verify_now.txt"
[System.IO.File]::WriteAllText($logFile, "", [System.Text.Encoding]::UTF8)
function L($msg) {
    $ts = Get-Date -Format "HH:mm:ss"
    [System.IO.File]::AppendAllText($logFile, "$ts  $msg`r`n", [System.Text.Encoding]::UTF8)
    Write-Host "$ts  $msg"
}

L "=== CANLI VERIFY (PID $koPid) ==="

$alive = Get-Process -Id $koPid -ErrorAction SilentlyContinue
if (-not $alive) { L "[!] PID $koPid bulunamadi — cikis"; exit 1 }

# --- 1. Modul domku (BlackBone kernel-PEB okuması) ---
L "1) Modül dökümü..."
& "$bin\ko_inject.exe" $koPid --modules 2>&1 | Out-File "$out\modules_now.txt" -Encoding utf8
$modTxt = Get-Content "$out\modules_now.txt" -Raw
L "  modules_now.txt: $($modTxt.Length) chars"
$modTxt -split "`n" | Select-Object -First 3 | ForEach-Object { L "  $($_.Trim())" }
$modTxt -split "`n" | Where-Object { $_ -match "x3|xign|hunter|xem" } | ForEach-Object { L "  XIGN: $($_.Trim())" }

# --- 2. Inject ---
L "2) Inject: payload.dll"
& "$bin\ko_inject.exe" $koPid $payload 2>&1 | Out-File "$out\inject_now.txt" -Encoding utf8
$inj = Get-Content "$out\inject_now.txt" -Raw
$inj -split "`n" | ForEach-Object { L "  $($_.TrimEnd())" }

# --- 3. 20 sn bekle ---
L "3) 20 sn bekleniyor (DllMain + worker + HB)..."
Start-Sleep -Seconds 20

# --- 4. Payload log + base ---
$base = "0"
if ($inj -match "Base:\s*(0x[0-9A-Fa-f]+)") { $base = $Matches[1] }
foreach ($lf in @("C:\ko_payload.log", "$env:TEMP\ko_payload.log")) {
    if (Test-Path $lf) {
        L "4) ko_payload.log BULUNDU: $lf"
        $plog = [System.Text.Encoding]::Unicode.GetString([System.IO.File]::ReadAllBytes($lf))
        if ($base -eq "0" -and $plog -match "Base=0x([0-9A-Fa-f]+)") { $base = "0x" + $Matches[1] }
        $plog -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 20 | ForEach-Object { L "  $($_.Trim())" }
        L "  ...(son 6)"
        $plog -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 6 | ForEach-Object { L "  $($_.Trim())" }
        break
    } else { L "4) log YOK: $lf" }
}
L "   MappedBase: $base"

# --- 5. Verify ---
L "5) Verify (base=$base)..."
& "$bin\ko_inject.exe" $koPid --verify-only payload.dll $base 2>&1 | Out-File "$out\verify_now2.txt" -Encoding utf8
Get-Content "$out\verify_now2.txt" | ForEach-Object { L "  $($_.TrimEnd())" }

# --- 6. JSON ---
$rep = "$env:TEMP\ko_verify_report.json"
if (Test-Path $rep) {
    L "6) Verify JSON:"
    Get-Content $rep | ForEach-Object { L "  $($_.Trim())" }
}

# --- 7. Canlilik ---
$alive2 = Get-Process -Id $koPid -ErrorAction SilentlyContinue
L "7) Canlilik: $(if ($alive2) {'EVET (PID $koPid)'} else {'HAYIR'})"
L "=== TAMAMLANDI ==="