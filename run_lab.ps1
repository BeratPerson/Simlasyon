# ============================================================================
# run_lab.ps1 v2 — launcher-aware: tüm KnightOnLine process'lerini tara,
# modül sayısı > 0 olanı (gerçek oyun) seç.
# ============================================================================
$ErrorActionPreference = "Continue"
$root = "C:\Users\berat\Desktop\Simlasyon"
$bin  = "$root\build\src\Samples\Release"
$ko   = "C:\NTTGame\KnightOnlineEn\KnightOnLine.exe"
$launcher = "C:\NTTGame\KnightOnlineEn\Launcher.exe"
$payload = "$bin\payload.dll"
$out = "$root\lab_out"

New-Item -ItemType Directory -Force -Path $out | Out-Null
$logFile = "$out\run_log.txt"
[System.IO.File]::WriteAllText($logFile, "", [System.Text.Encoding]::UTF8)

function L($msg) {
    $ts = Get-Date -Format "HH:mm:ss"
    [System.IO.File]::AppendAllText($logFile, "$ts  $msg`r`n", [System.Text.Encoding]::UTF8)
    Write-Host "$ts  $msg"
}

L "=== LAB RUN v2 BASLADI ==="

# --- 1. Tüm mevcut KnightOnLine/xldr process'lerini öldür (temiz başlangıç) ---
Get-Process | Where-Object { $_.ProcessName -match "KnightOnLine|xldr" } | ForEach-Object {
    L "Killed old: $($_.ProcessName) PID $($_.Id)"
    Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
}
Start-Sleep 2

# --- 2. Launcher ile başlat ---
L "Launcher baslatiliyor: $launcher"
$lp = Start-Process -FilePath $launcher -WorkingDirectory (Split-Path $launcher) -PassThru
L "Launcher PID: $($lp.Id)"

# --- 3. Gerçek oyun process'ini bekle (modül sayısı > 0) ---
L "Gerçek oyun process'i bekleniyor (90 sn)..."
$koPid = 0
for ($i = 0; $i -lt 90; $i++) {
    Start-Sleep -Seconds 1
    $procs = Get-Process | Where-Object { $_.ProcessName -match "KnightOnLine" }
    foreach ($p in $procs) {
        # Modül sayısı kontrolü — gerçek oyun > 20 modül olur
        $modCount = 0
        try { $modCount = $p.Modules.Count } catch { $modCount = -1 }
        if ($modCount -gt 20) {
            $koPid = $p.Id
            L "GERCEK OYUN PID: $koPid (modul: $modCount, ${i}. sn)"
            break
        }
    }
    if ($koPid) { break }
}
if (-not $koPid) {
    L "[!] 90 sn'de gercek oyun bulunamadi, KnightOnLine process'lerini listele"
    Get-Process | Where-Object { $_.ProcessName -match "Knight|xldr" } | ForEach-Object {
        $mc = 0; try { $mc = $_.Modules.Count } catch {}
        L "  $($_.ProcessName) PID $($_.Id) modules=$mc"
    }
    L "=== CIKIS ==="
    exit 1
}

# --- 4. Modül dökümü ---
& "$bin\ko_inject.exe" $koPid --modules 2>&1 | Out-File "$out\modules.txt" -Encoding utf8
$modTxt = Get-Content "$out\modules.txt" -Raw
L "Modül sayısı: $(($modTxt -split "`n" | Where-Object { $_ -match '0x' }).Count)"
$modTxt -split "`n" | Where-Object { $_ -match "x3|xign|hunter| xem" } | ForEach-Object { L "  XIGN: $_" }

# --- 5. Inject ---
L "Inject: $payload"
& "$bin\ko_inject.exe" $koPid $payload 2>&1 | Out-File "$out\inject.txt" -Encoding utf8
$inj = Get-Content "$out\inject.txt" -Raw
$inj -split "`n" | ForEach-Object { L "  $($_.TrimEnd())" }

$base = "0"
if ($inj -match "Base:\s*(0x[0-9A-Fa-f]+)") { $base = $Matches[1]; L "MappedBase: $base" }

# --- 6. 15 sn bekle ---
L "15 sn bekleniyor (payload HB)..."
Start-Sleep -Seconds 15

# --- 7. Payload log ---
foreach ($lf in @("C:\ko_payload.log", "$env:TEMP\ko_payload.log")) {
    if (Test-Path $lf) {
        L "ko_payload.log BULUNDU: $lf"
        Get-Content $lf | Select-Object -Last 20 | ForEach-Object { L "  $_" }
    } else { L "ko_payload.log YOK: $lf" }
}

# --- 8. Verify ---
L "Verify (base=$base)..."
& "$bin\ko_inject.exe" $koPid --verify-only payload.dll $base 2>&1 | Out-File "$out\verify.txt" -Encoding utf8
Get-Content "$out\verify.txt" | ForEach-Object { L "  $($_.TrimEnd())" }

# --- 9. JSON ---
$rep = "$env:TEMP\ko_verify_report.json"
if (Test-Path $rep) {
    L "Verify JSON:"
    Get-Content $rep | ForEach-Object { L "  $_" }
}

# --- 10. Driver trace ---
if (Test-Path "C:\ko_driver_trace.log") {
    L "ko_driver_trace.log VAR:"
    Get-Content "C:\ko_driver_trace.log" | Select-Object -Last 20 | ForEach-Object { L "  $_" }
} else { L "ko_driver_trace.log YOK" }

# --- 11. Canlılık ---
$alive = Get-Process -Id $koPid -ErrorAction SilentlyContinue
L "Canlilik: $(if ($alive) {'EVET'} else {'HAYIR'})"
L "=== LAB RUN v2 TAMAMLANDI ==="