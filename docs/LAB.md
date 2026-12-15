# ============================================================================
# docs/LAB.md — Knight Online XIGNCODE3 Bypass Test Laboratory
#
# Hedef: Bypass'ın gerçekten çalışıp çalışmadığını izole ortamda kanıtlamak.
# ============================================================================

## 1. Host Machine Gereksinimleri

| Bileşen | Minimum | Önerilen |
|---------|---------|----------|
| CPU | 4 çekirdek | 8+ çekirdek |
| RAM | 8 GB | 16 GB (VM'e 4-8 GB) |
| Disk | 40 GB boş | 80 GB SSD |
| OS | Windows 10 x64 | Windows 11 x64 |
| Hypervisor | Hyper-V / VMware | VMware Workstation 17+ |

## 2. VM Spesifikasyonu

### Guest OS
- **Windows 10 x86 (32-bit)** — KO istemcisi 32-bit, x3.xem 32-bit.
  - Alternatif: Windows 10 x64 (x86 process WoW64 altında çalışır, ama
    x3.xem PEB yapısı x64 olur — verify harness bitness detection ile
    bunu handle eder).
- RAM: 4 GB (x86) / 8 GB (x64)
- Disk: 40 GB
- Network: NAT (launcher update'leri için)

### Guest Tools
- **Process Hacker** — modül/VAD/handle inspeksiyonu
- **PE-sieve** (x86) — PEB/VAD/import tarama, hidden module detection
- **x32dbg + ScyllaHide** — user-mode anti-anti-debug
- **Wireshark** — `\\Device\\xhunter2` IOCTL trace (driver log)
- **API Monitor** — user-mode API hook trace
- **7-Zip** — client dosya extract

## 3. Snapshots

| # | İsim | Durum |
|---|------|-------|
| 0 | `0-clean` | VM ilk kurulum, sadece tools, oyun yüklü ama çalışmıyor |
| 1 | `1-game-running` | Oyun başlatılmış, x3.xem yüklü, heartbeat aktif |
| 2 | `2-post-inject` | Enjeksiyon sonrası, verify çalıştırılmış |
| 3 | `2-post-inject-fail` | Enjeksiyon sonrası, heartbeat ölmüş (hata case) |

**Kural:** Her deney → snapshot 0 veya 1'den başla → inject → verify → logla → snapshot 3'e al.

## 4. KO Client Dosyaları

| Dosya | Nereden | Neye yarlar |
|-------|---------|-------------|
| `KnightOnLine.exe` | Client install | Hedef process |
| `Launcher.exe` | Client install | Launcher ile başlatma (procID arg) |
| `x3.xem` | Client install (game dir) | XIGNCODE3 modül — unlink hedefi |
| `wbmf_module.dll` | WBMF auth provider | Driver authentication blob |
| `berat.sys` / `xhunter2.sys` | Driver dosyası | Kernel driver (`\\Device\\xhunter2`) |

**Not:** `wbmf_module.dll` ve driver binary'leri user'ın elinde olmalı — bunlar
client paketi veya ayrı bypass toolkit'ten gelir.

## 5. Deney Matrisi (E1–E7)

Her deney: snapshot 0/1 → inject → verify → logla → sonuç kaydet.

### E1: Baseline (hiçbir şey yapma)
- **Options:** DriverRegister=OFF, UnlinkX3=OFF, SuspendMap=OFF, SelfHide=OFF
- **Beklenen:** x3.xem PEB'de görünür, heartbeat çalışır (normal oyun)
- **Amaç:** Referans ölçüm — heartbeat normal mi?

### E2: Sadece driver register
- **Options:** DriverRegister=ON, diğerleri OFF
- **Beklenen:** CMD_REGISTER paketi gider, PID ARG@584'te
- **Amaç:** F1 fix'in canlı kanıtı — `C:\ko_driver_trace.log`'da opcode trace

### E3: Unlink x3.xem (suspend'siz)
- **Options:** UnlinkX3=ON, DriverRegister=OFF, SuspendMap=OFF
- **Beklenen:** x3.xem PEB'den çıkar, suspend yok → race condition riski
- **Amaç:** PEB unlink tek başına çalışıyor mu?

### E4: Unlink x3.xem (suspend'li)
- **Options:** UnlinkX3=ON, SuspendMap=ON
- **Beklenen:** Suspend → unlink → resume → heartbeat devam
- **Amaç:** F5 (suspend window) doğru müdahale mi?

### E5: Full bypass (tümü ON)
- **Options:** DriverRegister=ON, UnlinkX3=ON, SuspendMap=ON, SelfHide=ON
- **Beklenen:** x3.xem gizli, payload PEB'de yok, VAD'de iz
- **Amaç:** Tam bypass — heartbeat yaşıyor mu?

### E6: Full bypass + VAD hide (driver ile)
- **Options:** E5 + BlackBone driver (HideVAD flag)
- **Beklenen:** VAD'de de iz yok
- **Amaç:** F6 (VAD visibility) — PE-sieve ile doğrula

### E7: Sadece payload (x3.xem unlink yok)
- **Options:** DriverRegister=OFF, UnlinkX3=OFF, SuspendMap=OFF, SelfHide=ON
- **Beklenen:** Payload map edilir, self-unlink dener (Ldr_None → no-op)
- **Amaç:** Payload'ın kendi başına davranışı — sadece self-hide yeterli mi?

## 6. Her Deney İçin Log Checklist

- [ ] `ko_inject.exe` konsol output (veya UI log)
- [ ] `C:\ko_driver_trace.log` (opcode trace)
- [ ] `C:\ko_payload.log` (payload heartbeat tick'leri)
- [ ] `%TEMP%\ko_verify_report.json` (verify harness JSON)
- [ ] Process Hacker screenshot (modül listesi)
- [ ] PE-sieve scan output
- [ ] Wireshark capture (varsa driver IOCTl)
- [ ] Snapshot adı + saat

## 7. Heartbeat Diagnosis Tree

```
Oyun başladı, x3.xem yüklü, heartbeat?
├── E1 baseline → heartbeat VAR → driver normal çalışıyor
│   └── E2 (register ON) → heartbeat VAR → F1 fix çalışıyor
│       └── E5 (full) → heartbeat VAR → BYPASS ÇALIŞIYOR ✅
│       └── E5 → heartbeat YOK → inject sonrası ölüm
│           ├── ko_payload.log'da [HB] tick VAR → payload yaşadı,
│           │   game-side kill → x3.xem hash check / module scan
│           └── ko_payload.log'da [HB] tick YOK → payload hiç çalışmadı
│               ├── ko_payload.log dosyası yok → map başarısız
│               └── ko_payload.log var, sadece başlangıç → DllMain çöktü
│                   ├── PE header wipe çok erken?
│                   └── CRT init sorunu?
├── E1 baseline → heartbeat YOK → zaten ölü
│   └── Driver/heartbeat sorunu → Wireshark trace
└── E4 (unlink+suspend) → heartbeat VAR, E3 (unlink only) → YOK
    → F5 doğrulandı: suspend window gerekli
```

## 8. Build + Deploy

### Host'ta build:
```powershell
cd C:\Users\berat\Desktop\Simlasyon
.\build.ps1 -Tests
```

### VM'e deploy:
1. `build\src\Samples\Release\ko_inject.exe` → VM
2. `build\src\Samples\Release\ko_samples.exe` → VM
3. `build\src\Samples\Release\payload.dll` → VM (KO client yanına)
4. `build\src\Dalga\Release\xignrecon.exe` → VM

### VM'de çalıştırma:
```cmd
:: Console inject + verify
ko_inject.exe <pid> payload.dll --verify

:: Sadece verify
ko_inject.exe <pid> --verify-only payload.dll

:: UI ile
ko_samples.exe
```

## 9. Verify Harness Çıktısı

`%TEMP%\ko_verify_report.json`:
```json
{
  "pid": 1234,
  "targetBitness": "x86",
  "payloadName": "payload.dll",
  "mappedBase": "0x1F0000",
  "peb_sources": {
    "blackbone_modules": false,
    "toolhelp_snapshot": false,
    "manual_ldr_walk": false
  },
  "vad": { "pe_signature_found": true, "hit_base": "0x1F0000" },
  "liveness": { "alive": true, "mapped_base_readable": true },
  "payload_hidden_from_peb": true,
  "verdict": "PARTIAL (PEB temiz, VAD izi var)"
}
```

**Verdict anlamları:**
- `PASS` → PEB'de yok + VAD'de PE imzası yok (tam gizli)
- `PARTIAL` → PEB'de yok ama VAD'de iz (BlackBone driver'sız map)
- `FAIL` → PEB'de görünür (unlink çalışmadı veya hiç yapılmadı)