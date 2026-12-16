# KO XIGNCODE Heartbeat Protokolü — Capture Analizi + Responder

> Kanıt: `capture.pcapng` (54 MB, 273.85 sn), `185.157.40.5:15001` ↔ `192.168.178.34`
> Analiz: tshark + `lab_out/hb_analyze.py` / `hb_deep.py` / `hb_extract.py`
> Uygulama: `src/Samples/Payload/HbProto.hpp` (saf parser) + `HbResponder.hpp` (ws2_32 hook)
> Testler: `xign_tests` T10–T13 (capture'dan çıkarılan gerçek frame'ler üzerinde)

## 1. Wire Framing

Tüm KO oyun socket trafiği (15001) tek bir frame ailesini paylaşır:

```
aa 55 | uint16 LE (toplamLen − 6) | type | gövde... | 55 aa
```

| Frame | Header | Toplam | Yön | Periyot |
|---|---|---|---|---|
| Keepalive | `aa55 1100 01` | 23 B | C→S | 10.000 s |
| Keepalive-ack | `aa55 1100 02` | 23 B | S→C | her keepalive'e |
| Oyun pkt | `aa55 2100 01` vb. | 39–103 B | iki yönlü | трафик |
| **XIGNCODE HB** | **`aa55 1102 01`** | **535 B** | S→C challenge, C→S yanıt | ~60 s |
| 30s sync | `aa55 b101 01` | 439–487 B | S→C | 30 s |

Doğrulama: `len` alanı + 6 = toplam (23→0x11, 39→0x21, 439→0x1b1, 535→0x211 ✓).
**Tuzak:** 5. bayt (type) sabit `01` değil — S→C keepalive-ack `02` taşıyor
(t=184.702'deki 462 B payload aslında 439 B sync + `aa55 1100 02` keepalive-ack
birleşimi). `LooksLikeHeader` type'ı kontrol etmez; frame kimliği len+trailer'dan.

## 2. Disconnect Kuralı (bypass'ın çekirdek bulgusu)

```
t=155.365  S→C  535B challenge          t=155.842  C→S  535B yanıt (0.48 s)  ✓
t=216.475  S→C  535B challenge          t=216.851  C→S  535B yanıt (0.38 s)  ✓
t=217.478  S→C  535B challenge          ── YANIT YOK ──
t=247.535  S→C  FIN,ACK  (+30.057 s)    t=247.559  RST → socket öldü
```

- Challenge'ı 535 B olarak **yanıtlayan** istemci yaşıyor; yanıt vermeyen
  sunucu tarafınca **30.06 s** sonunda öldürülüyor.
- Yanıt gövdesi (bayt 5–526, 527 B) tamamen şifreli: req1^req2, req1^resp1
  XOR'ları rastgele (tüm baytlar non-zero, tekrar eden imza yok) → düz echo
  değil, LCG/benzeri keystream ile şifrelenmiş nonce taşıyıcı.
- Ama sunucu davranışı **yanıt-varlığı** üzerine kurulu: geç gelen/30 s içinde
  gelen yanıt disconnect'i engelliyor. → **ECHO modu** (challenge'ın birebir
  aynısı 535 B geri) liveness kanıtı olarak yeterli; gövde imzası REENCRYPT
  modu (LCG, bkz. `dalga_core` LcgCrypto) gelecek çalışmada.

## 3. Responder Mimarisi (payload tarafı)

```
KnightOnLine.exe (x86)
 └─ payload.dll (manual-map)
     ├─ HbResponder::Install()          [WorkerThread, gizlemeden sonra]
     │    ├─ ws2_32.dll export directory'den recv/WSARecv/send çözümü
     │    └─ prologue inline hook (FF 25 jmp [slot], 6 B) + RX trampoline
     ├─ DetRecv / DetWSARecv            [game thread'i içinde]
     │    └─ HbProto::WalkFrames → 535 B frame? → BuildEchoResponse → send()
     └─ MonitorThread tick              [hb(ch=N resp=N) sayacı]
```

- **Neden recv hook'u:** challenge'ı ilk okuyan game/x3'tür; hook onu
  aynı buffer'da görür → yanıt < 1 ms gider (capture'daki 0.38 s'lik
  x3 gecikmesi yerine). x3 yaşarsa challenge'ı o okur, hook yine görür.
- **Per-socket FrameFeeder:** challenge iki recv'e bölünürse (örn. 200+335)
  reassembly; `kMaxSockets=8`, 120 sn sessiz slot sıfırlama.
- **Resync:** şifreli gövde içinde rastgele `aa55` pattern'leri sahte header
  üretir → trailer doğrulaması eler; sahte header dev len ile arkayı
  bloklarsa buffer'da gerçek frame aranıp atlanır (T13).
- **Kapanış:** `PAYLOAD_HB_RESPONDER=0` derleme define'ı; runtime `Uninstall()`
  mevcut (hook restore + trampoline free).

### Hook güvenlik notları
- Stolen byte taraması: ilk 6–20 B'de `E8/E9/EB` (rel jmp/call) varsa hook
  reddedilir (ws2_32 recv prologue'u `mov edi,edi; push...` → güvenli).
- `g_oRecv`/`g_oWSARecv`, target patch'i yazılmadan **önce** yayınlanır
  (patch→assign penceresinde null detour crash'i olmaması için).
- Overlap WSARecv taranmaz (buffer'lar ancak sonra dolar) — sync çağrılar.

## 4. Bilinen Eksikler / Sonraki Adımlar

1. **REENCRYPT modu:** gövde LCG ile çözülemezse sunucu pasif-imza kontrolü
   yaparsa echo yetmez. Aday: `dalga_core` `LcgCrypto` + `PacketBuilder`
   (LCG_INIT_MUL/ADDEND sabitleri `XignDefs.hpp`'ta).
2. **Sadece 535 B eşiği:** şu an yalnızca tam 535 B frame'e yanıt verilir;
   varyant uzunluk (527 B gövde kayması) gözlenirse `IsHbFrame` genişletilir.
3. **Çoklu socket:** yalnızca challenge taşıyan socket'e yanıt gider —
   doğru davranış, ama log'da socket id görünsün (debug kolaylığı).
4. **Canlı doğrulama:** inject → 5+ dk oyunda kal → `C:\ko_payload.log`'da
   `[HBR] HB #0 challenge → echo 535B` + tick'te `hb(ch=5 resp=5)` beklenir;
   pcap'te challenge→echo gecikmesi < 5 ms ve FIN olmamalı.