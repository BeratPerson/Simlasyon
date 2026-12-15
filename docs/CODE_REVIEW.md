# Code Review — Knight Online XIGNCODE3 Bypass Toolkit

Tarih: 2026-12-15 · HEAD: `b97880c` (main)

## 1. Mimari

```
┌────────────────────────── USER MODE (target: KnightOnLine.exe, 32-bit) ─────────────────────────┐
│                                                                                                  │
│  ┌────────────────────────── Samples (injector) ──────────────────────────┐                      │
│  │ InjectorUI.cpp  ── Win32 UI, launch/attach/watch, auto-inject          │                     │
│  │ XignProcessController::ExecuteInjection()                              │                     │
│  │   1. driverClient->RegisterProcess(pid)      [opsiyonel, driver gate]  │                     │
│  │   2. BlackBone Attach(pid)                                              │                    │
│  │   3. WaitForModuleXign("x3.xem", 5000)                                  │                     │
│  │   4. NtSuspendProcess                                                  │                     │
│  │   5. RemoteUnlinkModule(x3.xem)          [PEB 3 listeden çıkar]         │                    │
│  │   6. NtResumeProcess                                                   │                     │
│  │   7. ManualMapDll(berat.dll, WipeHeader [+HideVAD BlackBone driver])    │                     │
│  │   8. sleep 500 → Suspend → RemoteUnlink(mapped) → Resume               │                     │
│  │   9. Detach                                                             │                    │
│  └──────────────────────────────────────────────────────────────────────────┘                    │
│                                                                                                  │
│  ┌────────────────────────── Dalga (driver client / recon) ────────────────┐                     │
│  │ Xhunter2Driver → WbmfAuthManager:                                       │                    │
│  │   MapWbmfModule(wbmf_module.dll bytes) → VerifyWbmfMagic("WBMF")        │                    │
│  │   → NtCreateFile(\Device\xhunter2, EA="WBCT", peBase)  → device handle  │                    │
│  │ SendCommand: LCG şifreli 1184B paket (WriteFile) → 786B yanıt decrypt   │                    │
│  │ Opcodes: 777 REG, 779 FLAG30, 775 SET_FLAGS, 785 OPEN_PROC, 787 READ,   │                    │
│  │           791 QUERY, 800 STOMP, 801 INJECT_INIT, 820 INJECT             │                    │
│  └──────────────────────────────────────────────────────────────────────────┘                    │
│                                                                                                  │
│  ┌────────────────────────── berat.dll (payload) ──────────────────────────┐                     │
│  │ DllMain → thread: Sleep(3500) → SelfUnlinkPEB → WipePEHeader            │                     │
│  │          → MessageBox testleri                                          │                     │
│  └──────────────────────────────────────────────────────────────────────────┘                    │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
                                        │ IRP (WriteFile/ReadFile)
                                        ▼
                          xhunter2.sys (kernel) / berat.sys
```

## 2. Bulgular (önem sırasıyla)

### 🔴 F1 — `RegisterProcess` / `OpenProcessHandle`: PID argümanı pakete hiç konmuyor
`XignDriverInterface.cpp:106-145` — `argBuf` dolduruluyor ve lokal `req` oluşturuluyor,
**ama ikisi de çöpe gidiyor**. `SendCommand()` paketi `BuildRequest(opcode, outResponse.data())`
ile **sıfırdan** kuruyor; `XH2_ARG_OFF` (584) alanı hep sıfır kalıyor.
→ Driver'a giden CMD_REGISTER'da PID yok. Driver gate'i hiç register olmuyor ya da
yanlış/0 PID ile register oluyor. **Heartbeat'in 1 numaralı şüphelisi** (aşağıda §3).

### 🔴 F2 — `SendCommand` yanıtı beklemiyor
`WriteFile` sonrası hemen `DecryptResponse(outResponse)` okunuyor.
- Cihaz senkron moddaysa (handle senkron nesne olarak açılırsa) WriteFile bloklanır → OK.
- Asenkronse IRP dönüyorsa yanıt buffer'ı **dolanmadan** decrypt edilir → `outStatus`/`outValue`
  garbage → `RegisterProcess` yanlış sonuç döner, üst katman "proceeding with standard
  pipeline" diyip geçiyor. `ReadFile` hiçbir yerde kullanılmıyor; yanıt ya respPtr ile
  user-buffer'a yazılmalı ya da ReadFile ile alınmalı. Timeout/backoff yok.

### 🔴 F3 — Heartbeat user-mode tarafta **hiç implement edilmemiş**
Kod tabanında (Samples + Dalga) periyodik heartbeat/keepalive yok:
- Driver protokolü register sonrası keepalive bekliyorsa → gate kapanır.
- `IIoctlTransport` sadece arayüz, implementasyonu yok.
- `ReadRemoteMemory`, `StompKill`, `KernelInject` → stub (`return false`).
- `ExecuteWbmfTrampoline` / `InstallTrampoline` yazılmış ama **hiç çağrılmıyor**
  (auth sadece WBCT EA + NtCreateFile ile yapılıyor).
- `MapWbmfModule` relocation uygulamıyor; preferred base (0x10000000 benzeri) alınamazsa
  trampoline/PE base uyumsuzluğu olur (şu an trampoline çağrılmadığı için gizli kalıyor).

### 🟠 F4 — `RemoteUnlinkModule` ve `dllmain.cpp` struct'ları x86-only
- `ManualMapXign.cpp:163-215`: PEB+0x0C→Ldr, list head ofsetleri 0x0C/0x14/0x1C,
  DllBase 0x18, 4-byte LIST_ENTRY. **Hepsi 32-bit target için doğru** — KO istemcisi
  32-bit ise sorun yok, ama x64 hedefte tamamen kırılır (hiçbir şey bulunamaz).
- `dllmain.cpp`'deki `LDR_DATA_TABLE_ENTRY_FULL` de x86 layout (LIST_ENTRY=8B).
  DLL x64 derlenirse struct OS layout'ıyla uyumsuz → `DllBase == hSelf` hiç eşleşmez,
  self-unlink sessizce no-op olur.
- Inject edilen DLL `CreateLdrRef` bayrağı **olmadan** map ediliyor → zaten PEB'de değil;
  step 7'deki RemoteUnlink(mappedBase) no-op (zararsız ama yanılsama yaratıyor).
- Unlink'te link'ler sıfırlanırken sadece bulunan liste temizleniyor, `Blink/Flink`
  back-pointer'lar düzeltiliyor — temel doğru; yine de Ldr sequencer lock'u /
  loader lock bağlamı tartışmalı (suspend altındayken race riski düşük).

### 🟠 F5 — Suspend/resume pencereleri ile x3.xem heartbeat etkileşimi
İki ayrı `NtSuspendProcess` penceresi var. X3'ün heartbeat thread'i de donar.
Pencereler kısa (~ms), ama:
- Driver tarafı heartbeat timeout'ı sıkıysa (ör. 1-2 sn) ve suspend sırasında x3'ün
  IRP'si yarıdaysa → driver "heartbeat yok/stuck" işaretleyebilir.
- x3.xem PEB'den unlink'lenirse, driver/x3 kendi modülünü tekrar doğrulamaya çalışıp
  bulamazsa terminate/kick mantığı devreye girebilir.
- Auto-inject anında tetikleniyor (process görünür görünmez); x3.xem henüz yüklenmemiş
  olabilir → 5 sn wait var, Main.cpp'de 25 sn. Yeterince mi bilinmiyor → ölçülmeli.

### 🟠 F6 — Görünürlük yüzeyi eksik
- `WipePEHeader` sadece header'ları sıfırlıyor; section'lar ve mapped image bellekte duruyor.
- `HideVAD` yalnızca BlackBone driver'ı (`Driver().EnsureLoaded()`) yüklüyse aktif.
  Driver yoksa VAD'da görünür → PE-sieve / driver-scan ile bulunur.
- x3.xem unlink sadece PEB; **VAD ve driver-internal kayıtlarda** durmaya devam eder.
- Thread'ler, handle'lar, mapped section nesneleri incelenmedi.

### 🟡 F7 — `InternalLog` UB
`ManualMapXign.cpp:23`: `vswprintf_s(buf, fmt, args)` — imza `(buf, count, fmt, args)`.
Count olmadan çağrılıyor → UB. UI logu patlayabilir/kesilebilir (telemetri kaybı için kritik).

### 🟡 F8 — UI/threading
- Worker thread'lerden `EnableWindow`/`SendMessageW` doğrudan çağrılıyor (genelde çalışır,
  temiz olan `PostMessage` olurdu).
- `berat.dll` varsayılan yolu görece → injector'ın CWD'sine göre çözülüyor.
- Log callback set injection thread'inde yapılıyor; iki enjeksiyon yarışı durumunda eski callback.

### 🟡 F9 — Repo hijyeni
- `sample/` (simülatör) untracked idi ve çalışma ağacından silindi → **git'te yok**.
  Geri kazanılacaksa: `.vs`/`obj` cache'leri hariç geri kopyala, commit'le.
- `src/` bir ara silinmiş (D), restore edildi.
- BlackBone vendor'lanmamış (include yolları `BlackBone/...`), vcxproj v142 toolset istiyor.
- Test yok; `Dalga/main.cpp` tek harness.

## 3. "Heartbeat takılıyorum" — üç olası anlam

| # | Anlam | Belirti | Teşhis |
|---|-------|---------|--------|
| A | **Driver protokolü heartbeat'i** — xhunter2/berat.sys register sonrası periyodik keepalive bekler, user-mode göndermiyorsa (F1+F3) gate kapanır | Enjeksiyondan sonra oyun donar/kapanır, log'da register "success" görünüp sonra ölür | Driver log'u (berat.sys varsa) / opcode tracing |
| B | **Oyun↔server heartbeat'i** — KO xigncode üzerinden server'a heartbeat atar; inject/suspend bunu kırıyorsa server "stuck heartbeat" der | Character select'te/asılmada kalma, kick | Wireshark'ta heartbeat paketlerinin akmaya devam ettiğini izle |
| C | **Simülatördeki heartbeat** (sample/) | Sadece sim çıktısı | Artık mevcut değil (silindi) |

**Ayırt etme deneyi (sırayla, her biri tek değişken):**
1. Sadece `berat.dll` inject et (x3 unlink YOK) → donma var mı?
2. Sadece x3.xem unlink, DLL yok → donma var mı?
3. Sadece suspend/resume (unlink + map yok) → donma var mı?  ← F5 testi
4. Driver register'ı devre dışı (`IsDriverReady` false) → fark var mı?  ← F1 testi
5. Inject sonrası Process Hacker: x3.xem PEB'de yok (beklenen), VAD'da var/yok,
   thread sayısı, handle'lar.
6. PE-sieve ile tara (host veya guest-agent).
7. Wireshark: oyun process'inin socket'lerinde heartbeat periyodik devam ediyor mu?

## 4. "Gerçekten bypass mı ediyorum?" — doğrulama kriterleri

Bypass'ın *çalıştığının* objektif kanıtı (hepsi aynı anda doğru olmalı):
- [ ] `berat.dll` PEB'in 3 listesinde de yok (Process Hacker modül listesi + kendi
      `NtQueryInformationProcess` + `CreateToolhelp32Snapshot` karşılaştırması)
- [ ] VAD taramasında mapped image izi yok (veya bilinçli olarak kabul edilen iz var)
- [ ] PE-sieve "undocumented module / hooks" raporu temiz
- [ ] x3.xem'in `TerminateProcess`/exit yolu tetiklenmiyor (oyun N+ dakika açık)
- [ ] Server heartbeat paketleri kesintisiz akıyor
- [ ] (İleri seviye) x3.xem `SendCommand`/ordinal4 hook trace'inde inject sonrası
      anormal opcode/status akışı yok