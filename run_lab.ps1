# ============================================================================
# run_lab.ps1 v3 — launcher-aware + DOGRU gercek-oyun tespiti:
#   v2 hatalari: (a) filter "-match KnightOnLine" → xldr loader da eslesti,
#   (b) Modules.Count > 20 → loader 26 modulle gecti,
#   (c) inject loader fazina yapildi → map fail + loader öldü.
#   v3: ProcessName tam "KnightOnLine" + modul > 40 + PENCERE + 10sn stabillik.
# Elevated calistir. UTF-8 BOM sart.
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

L "=== LAB RUN v3 BASLADI ==="

# --- 1. Temizlik: eski Knight/xldr process'leri ---
Get-Process | Where-Object { $_.ProcessName -match "KnightOnLine|xldr" } | ForEach-Object {
    L "Killed old: $($_.ProcessName) PID $($_.Id)"
    Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
}
Start-Sleep 2

# --- 2. Eski payload loglarini temizle ---
foreach ($lf in @("C:\ko_payload.log", "$env:TEMP\ko_payload.log")) {
    if (Test-Path $lf) { Remove-Item $lf -Force; L "Eski log silindi: $lf" }
}

# --- 3. Launcher ile baslat ---
L "Launcher baslatiliyor: $launcher"
$lp = Start-Process -FilePath $launcher -WorkingDirectory (Split-Path $launcher) -PassThru
L "Launcher PID: $($lp.Id)"

# --- 4. Gercek oyunu bekle: ProcessName == KnightOnLine (xldr HARIC),
#         modul > 40, pencere var, 10 sn ayni PID stabil ---
L "Gercek oyun bekleniyor (150 sn)..."
$koPid = 0
$stablePid = 0
$stableSince = 0
for ($i = 0; $i -lt 75; $i++) {
    Start-Sleep -Seconds 2
    $cands = Get-Process | Where-Object { $_.ProcessName -ieq "KnightOnLine" }
    $best = $null
    foreach ($p in $cands) {
        $mc = 0; try { $mc = $p.Modules.Count } catch { $mc = -1 }
        $win = ($p.MainWindowHandle -ne 0)
        if ($mc -gt 40 -and $win) { $best = $p; L "  aday: PID $($p.Id) modul=$mc pencere=EVET (${i}x2sn)"; break }
        else { L "  gorundu: PID $($p.Id) modul=$mc pencere=$(if($win){'EVET'}else{'hayir'})" }
    }
    if ($best) {
        if ($stablePid -eq $best.Id) {
            $stableSince += 2
            if ($stableSince -ge 10) { $koPid = $best.Id; L "STABIL GERCEK OYUN PID: $koPid"; break }
        } else {
            $stablePid = $best.Id; $stableSince = 0
        }
    } else {
        $stablePid = 0; $stableSince = 0
    }
}
if (-not $koPid) {
    L "[!] 150 sn'de gercek oyun bulunamadi — process durumu:"
    Get-Process | Where-Object { $_.ProcessName -match "Knight|xldr|Launcher" } | ForEach-Object {
        $mc = 0; try { $mc = $_.Modules.Count } catch {}
        L "  $($_.ProcessName) PID $($_.Id) modules=$mc win=$($_.MainWindowHandle -ne 0)"
    }
    L "=== CIKIS ==="
    exit 1
}

# --- 5. Modül dökümü (xigncode'un gercek adini bul) ---
& "$bin\ko_inject.exe" $koPid --modules 2>&1 | Out-File "$out\modules.txt" -Encoding utf8
$modTxt = Get-Content "$out\modules.txt" -Raw
$modCount = ($modTxt -split "`n" | Where-Object { $_ -match '^\s+0x' }).Count
L "Modül sayısı: $modCount"
$modTxt -split "`n" | Where-Object { $_ -match "x3|xign|hunter| xem|nxs" } | ForEach-Object { L "  XIGN-CANDIDATE: $($_.Trim())" }
$modTxt -split "`n" | Select-Object -First 6 | ForEach-Object { L "  ILK: $($_.Trim())" }

# --- 6. Inject ---
L "Inject: $payload"
& "$bin\ko_inject.exe" $koPid $payload 2>&1 | Out-File "$out\inject.txt" -Encoding utf8
$inj = Get-Content "$out\inject.txt" -Raw
$inj -split "`n" | ForEach-Object { L "  $($_.TrimEnd())" }

$base = "0"
if ($inj -match "Base:\s*(0x[0-9A-Fa-f]+)") { $base = $Matches[1]; L "MappedBase (inject.txt): $base" }

# --- 7. 20 sn bekle (DllMain + worker + HB tick'leri) ---
L "20 sn bekleniyor..."
Start-Sleep -Seconds 20

# --- 8. Payload log + base fallback (ko_inject base satirini yazmiyorsa) ---
foreach ($lf in @("C:\ko_payload.log", "$env:TEMP\ko_payload.log")) {
    if (Test-Path $lf) {
        L "ko_payload.log BULUNDU: $lf"
        $pbytes = [System.IO.File]::ReadAllBytes($lf)
        $plog = [System.Text.Encoding]::Unicode.GetString($pbytes)
        if ($base -eq "0" -and $plog -match "Base=0x([0-9A-Fa-f]+)") {
            $base = "0x" + $Matches[1]; L "MappedBase (payload log): $base"
        }
        $plog -split "`r?`n" | Select-Object -First 22 | ForEach-Object { L "  $($_.Trim())" }
        L "  ...(son 8)"
        $plog -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 8 | ForEach-Object { L "  $($_.Trim())" }
    } else { L "ko_payload.log YOK: $lf" }
}

# --- 9. Verify ---
L "Verify (base=$base)..."
& "$bin\ko_inject.exe" $koPid --verify-only payload.dll $base 2>&1 | Out-File "$out\verify.txt" -Encoding utf8
Get-Content "$out\verify.txt" | ForEach-Object { L "  $($_.TrimEnd())" }

# --- 10. JSON ---
$rep = "$env:TEMP\ko_verify_report.json"
if (Test-Path $rep) {
    L "Verify JSON:"
    Get-Content $rep | ForEach-Object { L "  $($_.Trim())" }
}

# --- 11. Driver trace ---
if (Test-Path "C:\ko_driver_trace.log") {
    L "ko_driver_trace.log VAR:"
    Get-Content "C:\ko_driver_trace.log" | Select-Object -Last 20 | ForEach-Object { L "  $_" }
} else { L "ko_driver_trace.log YOK (driver yok — beklenen)" }

# --- 12. Canlilik (oyun CALISIR BIRAKILIR — kullanici login olabilir) ---
$alive = Get-Process -Id $koPid -ErrorAction SilentlyContinue
L "Canlilik: $(if ($alive) {'EVET (PID $koPid)'} else {'HAYIR'})"
L "=== LAB RUN v3 TAMAMLANDI ==="