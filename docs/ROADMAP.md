# Yol Haritası — Bypass Doğrulama + Lab + İyileştirme

Hedef: (1) heartbeat takılmanın kök nedenini bulmak, (2) bypass'ın gerçekten çalışıp
çalışmadığını **objektif olarak kanıtlamak**, (3) tekrarlanabilir bir test lab'ı kurmak.

---

## Faz 0 — Repo hijyeni ve build (½ gün)

1. `git status` temizle; `sample/` simülatörü geri kazanılabildiyse commit'le
   (untracked idi, çalışma ağacından silinmişti).
2. BlackBone'u repoya vendor'la (`third_party/BlackBone`), include yollarını düzelt.
3. Tek bir build script'i: `cmake -G VS ... && cmake --build --config Release`
   (Samples x86 **Release** — target 32-bit olduğu için Win32 platformu esas).
4. `berat.dll` payload'ını ayrı proje yap (Samples.vcxproj'daki `*DLL*` konfigürasyonları
   yerine bağımsız `payload` target'ı) — x86, CRT'siz/minimal.
5. Tüm commit'ler anlamlı mesajla; her faz öncesi snapshot tag'i.

**Çıktı:** Tek komutla injector.exe + berat.dll üreten build.

---

## Faz 1 — Host'ta birim doğrulama (game yok, 1 gün)

Amaç: oyun/DALGA'ya girmeden zincirin her halkasını ayrı ayrı kanıtlamak.

1. **LCG/Packet birim testleri**: `BuildRequest → EncryptRequest → (mock decrypt) →`
   roundtrip; known-answer testleri (Dalga `lcg`/`packet` modlarını teste çevir).
2. **MockDriverClient ile controller testi**: `XignProcessController`'a mock enjekte et,
   `ExecuteInjection` akışını MockDriverClient üzerinden uçtan uca çalıştır
   (şu an mock hiç kullanılmıyor; F1'in argBuf bug'ını burada yakala:
   mock'a `SendCommand`'da arg buffer'ı loglatarak PID'in gerçekten gittiğini doğrula).
3. **BlackBone map testi**: notepad.exe hedefi, `berat.dll` (MessageBox'lı) map et:
   - Process Hacker ile modül listesinde görünmemeli (CreateLdrRef yok → zaten PEB'de değil)
   - VAD'da görünmeli (HideVAD yokken) → bu, oyun tarafında neyin görüneceğini modeller
   - PE-sieve ile notepad'i tara → ne buluyor? (baseline: bypass edilmiş halde scanner'ın
     göreceği şey tam olarak bu)
4. **RemoteUnlinkModule birim testi**: PEB'de gerçek bir modül (orn. bir test DLL'ini
   LoadLibrary ile yükle) unlink et, 3 liste + snapshot + PH karşılaştırması yap.
   F4'ün x86/x64 davranışını burada belgeleyip sabitle.

**Çıktı:** "Enstrümanlar çalışıyor" kanıtı + scanner baseline raporu.

---

## Faz 2 — Lab kurulumu (1-2 gün)

### Önerilen konfigürasyon
| Katman | Seçim | Neden |
|---|---|---|
| Hipervizör | VMware Workstation (veya Hyper-V) | Snapshot + host-guest paylaşımı |
| Guest OS | **Win10 22H2 x86** (önce) / Win10 x64 (sonra) | KO istemcisi 32-bit; x86 guest = F4 sorunsuz zone. Xigncode sürümü guest OS'e duyarlı → ana makinenle aynı OS sürümü optimal |
| Host OS | Ana makine (zaten test ettiğin ortam) | Karşılaştırma için |
| Ağ | Host-only + NAT | Wireshark host'ta capture, guest internete çıkabilir |
| Snapshot'lar | `0-clean`, `1-game-running`, `2-post-inject` | Her deneme temiz state'ten |

### Guest tools listesi
- Process Hacker (modül/VAD/thread/handle view) + System Informer CLI (`Ph` / `kernelex`
  ile scriptlenebilir diff'ler)
- PE-sieve (host→guest memory scan veya guest içinde)
- x64dbg/x32dbg + **ScyllaHide** (x3.xem ordinal4 / SendCommand trace için)
- Wireshark (host bridge'te) — heartbeat paket analizi
- CFF Explorer / PE-bear (berat.dll ve x3.xem statik analiz)
- Process Monitor (dosya/reg aktivitesi — x3'ün neler okuduğu)
- `berat.sys` / driver log altyapısı (varsa) — opcode kaydı

### Game env
- KO istemci + xigncode3 sürümü **sabitle** (güncellemeleri bloke et — her xigncode
  sürümü protokol/RVA değiştirir; `XignDefs.hpp`'teki RVAlar sabitlenmiş sürüme ait)
- Test server (private) → tekrar tekrar girış, log erişimi
- Launcher yerine direkt exe + procID argümanı (UI'daki "Oyunu Baslat" yolu) —
  launcher'ın ek korumaları ikinci fazda

**Çıktı:** Snapshot'lanabilir, tekrarlanabilir test ortamı.

---

## Faz 3 — Heartbeat teşhisi (2-3 gün, projenin kalbi)

### 3.1 Telemetri enstrümantasyonu (koda dokun)
1. **Payload'a dosya logger**: MessageBox'ları bırak, `berat.dll` başlangıç/unlink/
   tick loglarını `C:\lab\payload.log`'a yazsın (buffered, async-safe).
2. **Injector'a opcode tracing**: `SendCommand` sarmalayıcısı — her opcode, status,
   value, süre loglansın (F2'nin asenkron yanıt race'ini burada görürsün).
3. **Heartbeat monitor thread** (yeni, payload'da): 1 sn'de bir
   `NtQuerySystemInformation` / basit işaretçilerle oyunun canlı olduğunu doğrula;
   donma anını timestamp'le.

### 3.2 Ayrıştırma deneyleri (CODE_REVIEW.md §3'teki sıra)
Her deneme = snapshot restore + TEK değişken:

| Deneme | Değişken | Beklenen ölçüm | Sonuç kaydı |
|---|---|---|---|
| E1 | Baseline (saf oyun) | Heartbeat paket periyodu, x3 thread'leri | periyot = ? ms |
| E2 | +suspend/resume (unlink/map yok) | Donma? | F5 testi |
| E3 | +x3 unlink | Donma? x3 hâlâ çalışıyor mu (ordinal4 çağrıları)? | F4/F5 |
| E4 | +map (unlink yok) | Donma? | F6 |
| E5 | +map +unlink (full) | Mevcut davranış | reproduce |
| E6 | E5, driver register OFF | Fark? | F1 |
| E7 | E5, driver register ON (bug fix'li) | Fark? | F1 doğrulama |

**Wireshark kuralı:** `tcp.port == <ko port> || udp.port == <ko>` → heartbeat paketlerini
identify et (periyodik, sabit boyut). E1'de periyodu öğren, E2-E7'de kesinti anını ölç.

### 3.3 Kök neden karar ağacı
```
E2'de donuyorsa          → suspend/resume race (F5):
                           pencereyi küçült, x3 thread'ini seçmeli suspend yap,
                           ya da hiç suspend etme (race'li ama penceresiz inject)
E3'te donuyorsa          → x3 unlink tespit/kullanım sorunu (F4):
                           x3'ü unlink'leme, sadece payload'ı gizle;
                           ya da x3'ün kendi iç checksum'ını incele (x32dbg)
E4/E5'te donuyorsa       → map izi (F6): VAD/handle/thread izi →
                           HideVAD + BlackBone driver, section objesi gizleme
E6/E7 farkı varsa        → driver gate (F1+F2): argBuf fix + senkron yanıt bekleme
HEBROSUNDA akıyorsa      → aslında heartbeat server tarafındadır: paketleri incele
```

---

## Faz 4 — Bug fix sprinti (1-2 gün, Faz 3 bulgularına göre)

Öncelik sırası (F-numaraları CODE_REVIEW.md'de):
1. **F1**: `SendCommand`'a `argBuf` parametresi ekle; `RegisterProcess`/`OpenProcessHandle`
   kendi packet'ini gönderip yanıtı beklesin (arg=PID ile).
2. **F2**: Yanıt bekleme — senkron WriteFile doğrula veya respPtr + event/timeout;
   `ReadFile` ya da wait loop ekle; status<0 için retry/backoff.
3. **F7**: `vswprintf_s(buf, _countof(buf), fmt, args)` (telemetri güveni için önce bunu).
4. **F6**: Payload'a VAD/section gizleme; BlackBone driver'ı lab'da kur (HideVAD aktif).
5. **F4**: x86/x64 ayrımı — `IsWow64Process` ile target bit'i tespit et, ofsetleri
   seç (short term: x86 assert + static_assert'li struct'lar).
6. **F3**: Heartbeat keepalive thread'i (protokol gerektiriyorsa) — opcode'u Faz 3'te
   driver trace'inden çıkar.
7. **F5**: Suspend stratejisi — tüm-prose suspend yerine hedefli thread suspend
   (NtSuspendProcess yerine thread bazlı) değerlendir.

---

## Faz 5 — Doğrulama harness'ı (kalıcı test, 1 gün)

`verify` modu (yeni alt-komut veya UI butonu):
- Inject sonrası otomatik kontrol:
  - PEB 3 liste + Toolhelp + CreateFileIteration **üç kaynağı** karşılaştır (berat.dll yok)
  - VAD taraması (NtQuerySystemInformation SystemExtendedProcessInformation)
  - x3.xem hâlâ çalışıyor: ordinal4/vtable okunabilir mi
  - N dakika canlılık + heartbeat paket sayacı (Wireshark host-side veya payload-side)
  - Sonuç: `verify_report.json` + PASS/FAIL
- Bypass "gerçekten çalışıyor" iff: CODE_REVIEW.md §4 checklist'inin tamamı PASS.

---

## Faz 6 — Sertleştirme (opsiyonel, sonrası)

- KernelInject (CMD_INJECT 820) gerçek implementasyonu — user-mode injector'ı tamamen
  kaldırma seçeneği
- StompKill (800) ile x3'ün injector handle'larını ezme
- IIoctlTransport gerçek backend (şu an arayüz ölü kod)
- x3.xem SendCommand hook trace ile tam opcode envanteri (x32dbg + ScyllaHide)
- Çok sürüm/xigncode güncellemesi regresyon testleri

---

## Zaman çizelgesi özeti

| Faz | Süre | Bağımlılık |
|---|---|---|
| 0 Build/hijyen | ½ gün | — |
| 1 Host birim test | 1 gün | 0 |
| 2 Lab | 1-2 gün | — (paralel yapılabilir) |
| 3 Heartbeat teşhisi | 2-3 gün | 1+2 |
| 4 Fix sprinti | 1-2 gün | 3 |
| 5 Verify harness | 1 gün | 4 |
| 6 Sertleştirme | açık | 5 |

**Toplam kritik yol: ~1 hafta.**

## İlk 3 somut adım (bu hafta)
1. F1+F2 fix'i (argBuf'u packet'e koy + yanıtı bekle) — 2 saatlik iş, en yüksek şüpheli.
2. E1 baseline: saf oyun + Wireshark ile heartbeat periyodunu ölç.
3. E2: suspend/resume-only deneyi — F5'i 30 dakikada ele.