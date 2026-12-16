// ============================================================================
// HbProto.hpp — Knight Online XIGNCODE wire protokolü: saf frame parser
//
// capture.pcapng analizi (2026-12-16, 185.157.40.5:15001, 273.85s kayıt):
//
//   Framing (tüm KO oyun socket trafiği):
//     aa 55 | uint16 LE (toplamLen - 6) | type | govde... | 55 aa
//     toplamLen = len alanı + 6
//       23B  keepalive   : aa55 1100 01 ... 55aa  (16B gövde, 10s'de bir C->S)
//       23B  keepalive-ack: aa55 1100 02 ... 55aa (S->C, type=02!)
//       39B  oyun pkt    : aa55 2100 01 ... 55aa
//       535B XIGNCODE HB : aa55 1102 01 ... 55aa  (challenge S->C, yanıt C->S)
//       407-487B sync    : aa55 b101 01 ... 55aa  (30s'de bir, keepalive'e cevap)
//     NOT: 5. bayt (type) sabit 01 DEĞİL — S->C keepalive-ack 02 taşıyor
//     (capture t=184.702, 462B payload'ın 2. frame'i). LooksLikeHeader bu
//     yüzden type'ı kontrol etmez; frame kimliği len + trailer'dan gelir.
//
//   XIGNCODE heartbeat kuralı (capture kanıtı):
//     - Sunucu ~60sn'de bir 535B challenge atar (155.365s, 216.475s, 217.478s)
//     - İstemci normalde 0.38-0.48s içinde 535B yanıt verir (155.842s, 216.851s)
//     - Yanıt gelmezse sunucu tam 30.06s sonra FIN,ACK → disconnect
//       (217.478s challenge → yanıt yok → 247.535s FIN)
//     - Yanıt gövdesi tamamen şifreli (req^resp rastgele) — ama disconnect
//       kuralı yanıt-varlığı üzerine kurulu.
//
//   Bu dosya: Windows/winsock bağımlılığı OLMAYAN saf parser (birim
//   testlenebilir). Hook + thread katmanı: HbResponder.hpp.
// ============================================================================
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace HbProto
{
    constexpr size_t kHeaderLen = 5;
    constexpr size_t kTrailerLen = 2;
    constexpr size_t kMinFrameLen = kHeaderLen + kTrailerLen;   // 7
    constexpr uint16_t kHbFrameLen = 535;                       // aa55 11 02 01 ... 55aa
    constexpr uint8_t kMagic0 = 0xAA;
    constexpr uint8_t kMagic1 = 0x55;
    constexpr uint8_t kTypeByte = 0x01;
    constexpr uint8_t kTrail0 = 0x55;
    constexpr uint8_t kTrail1 = 0xAA;

    // Header'ın ilk 5 baytı frame başlangıcı gibi görünüyor mu?
    // (aa 55 | len16 LE | type) — type kontrol EDİLMEZ (01/02 görüldü).
    inline bool LooksLikeHeader(const uint8_t* b)
    {
        return b[0] == kMagic0 && b[1] == kMagic1;
    }

    // Frame'in toplam uzunluğu = len alanı + 6.
    // Kanıt (capture): 23B  → len=0x0011(17) +6 = 23  ✓
    //                  535B → len=0x0211(529) +6 = 535 ✓
    //                  439B → len=0x01b1(433) +6 = 439 ✓
    inline uint16_t FrameTotal(const uint8_t* b)
    {
        uint16_t lenField = (uint16_t)((uint8_t)b[2] | ((uint8_t)b[3] << 8));
        return (uint16_t)(lenField + 6);
    }

    // Trailer kontrolü: b[total-2..total-1] == 55 aa
    inline bool HasValidTrailer(const uint8_t* b, uint16_t total)
    {
        return total >= kMinFrameLen &&
               b[total - 2] == kTrail0 && b[total - 1] == kTrail1;
    }

    // Tam bir XIGNCODE HB frame'i mi? (535B, geçerli header+trailer)
    inline bool IsHbFrame(const uint8_t* b, size_t avail)
    {
        return avail >= kHbFrameLen &&
               LooksLikeHeader(b) &&
               FrameTotal(b) == kHbFrameLen &&
               HasValidTrailer(b, kHbFrameLen);
    }

    // ========================================================================
    // WalkFrames — buffer'da ardışık frame'leri gez.
    //
    //   onFrame(offset, total) her TAM frame için çağrılır.
    //   Kural: header geçerli + trailer geçerli → frame.
    //          trailer geçersiz  → 1 bayt ilerle (resync; şifreli gövde
    //          içinde rastgele aa55... pattern'lerine karşı koruma).
    //          frame buffer'a sığmıyor → dur (kalan bayt eksik parçadır,
    //          FrameFeeder bir sonrakiFeed'de tamamlar).
    //
    //   Dönüş: tüketilen bayt sayısı (ilk eksik frame'in başına kadar).
    // ========================================================================
    template<typename Fn>
    size_t WalkFrames(const uint8_t* buf, size_t len, Fn&& onFrame)
    {
        size_t pos = 0;
        while (pos + kHeaderLen <= len)
        {
            if (!LooksLikeHeader(buf + pos))
            {
                ++pos;
                continue;
            }

            uint16_t total = FrameTotal(buf + pos);
            if (total < kMinFrameLen)
            {
                ++pos;
                continue;
            }

            if (pos + total > len)
            {
                // Eksik frame VEYA sahte header (şifreli gövdeden çıkan
                // rastgele aa55 + dev len). Ayrıma kuralı: buffer'da bu
                // pozisyondan sonra KENDİSİNDEN TAM BİR frame var mı?
                //   var → sahte header, oraya atla (dev len arkasını
                //         bloklamasın)
                //   yok → gerçek eksik frame, dur (feeder tail tutacak)
                size_t q = pos + 1;
                bool found = false;
                while (q + kHeaderLen <= len)
                {
                    if (LooksLikeHeader(buf + q))
                    {
                        uint16_t t2 = FrameTotal(buf + q);
                        if (t2 >= kMinFrameLen && q + t2 <= len &&
                            HasValidTrailer(buf + q, t2))
                        { found = true; break; }
                    }
                    ++q;
                }
                if (found) { pos = q; continue; }
                break;   // gerçek eksik frame
            }

            if (!HasValidTrailer(buf + pos, total))
            {
                ++pos;   // sahte header (şifreli gövde içinden) — resync
                continue;
            }

            onFrame(pos, total);
            pos += total;
        }
        return pos;
    }

    // ========================================================================
    // FrameFeeder — per-socket reassembly.
    //
    // recv() çağrıları frame sınırlarına oturmaz: challenge ikiye bölünebilir,
    // keepalive + challenge birleşik gelebilir. Feed her recv çıktısını
    // kuyruğa ekler, WalkFrames ile tam frame'leri üretir, artanı saklar.
    // ========================================================================
    class FrameFeeder
    {
    public:
        // 535B HB frame + birleşik keepalive/sync için bol pay.
        static constexpr size_t kMaxTail = 1200;
        static constexpr size_t kChunk  = 16 * 1024;   // dev recv'leri parça işle

        void Reset() { m_tailLen = 0; }
        size_t TailLen() const { return m_tailLen; }

        template<typename Fn>
        void Feed(const uint8_t* data, size_t len, Fn&& onFrame)
        {
            if (len == 0) return;

            // buf = tail + yeni veri. kMaxTail + kChunk: her iterasyonda
            // en fazla kChunk bayt eklenir ve WalkFrames sonrası kalan
            // (tail) en fazla kMaxTail olur → taşma yok.
            uint8_t buf[kMaxTail + kChunk];
            size_t have = m_tailLen;
            if (have)
                std::memcpy(buf, m_tail, have);

            size_t off = 0;
            for (;;)
            {
                size_t chunk = (len - off < kChunk) ? (len - off) : kChunk;
                std::memcpy(buf + have, data + off, chunk);
                have += chunk;
                off  += chunk;

                size_t consumed = WalkFrames(buf, have, [&](size_t foff, uint16_t ftotal) {
                    onFrame(buf + foff, ftotal);
                });

                if (consumed < have)
                {
                    std::memmove(buf, buf + consumed, have - consumed);
                    have -= consumed;
                }
                else
                {
                    have = 0;
                }

                if (off >= len)
                    break;
            }

            // Kalan partial tail'i sakla (kMaxTail aşımını korumaya al:
            // bundle'dan gelen 65541B'lık "frame" desync sayılır)
            if (have > kMaxTail)
            {
                std::memmove(buf, buf + (have - kMaxTail), kMaxTail);
                have = kMaxTail;
            }
            std::memcpy(m_tail, buf, have);
            m_tailLen = have;
        }

    private:
        uint8_t m_tail[kMaxTail]{};
        size_t  m_tailLen{ 0 };
    };

    // ========================================================================
    // BuildEchoResponse — 535B challenge → 535B yanıt.
    //
    // ECHO modu: yanıt frame'i = challenge frame'i (header + gövde + trailer).
    // Sunucu disconnect kuralı yanıt-varlığı üzerine kurulu (capture kanıtı:
    // challenge 217.478s → yanıtsız 30.06s → FIN). Gövde şifreli olduğundan
    // gerçek x3.xem imzası üretilemez; echo, liveness kanıtı olarak yeterli.
    // (Gelecek: REENCRYPT modu — LCG keystream ile gövde yeniden şifreleme.)
    // ========================================================================
    inline size_t BuildEchoResponse(const uint8_t* reqFrame, uint8_t* out535)
    {
        std::memcpy(out535, reqFrame, kHbFrameLen);
        return kHbFrameLen;
    }

    // ========================================================================
    // Hex yardımcı (test + log)
    // ========================================================================
    inline int HexVal(char c)
    {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    inline size_t FromHex(const char* hex, uint8_t* out, size_t cap)
    {
        size_t n = 0;
        while (hex[0] && hex[1] && n < cap)
        {
            int h = HexVal(hex[0]), l = HexVal(hex[1]);
            if (h < 0 || l < 0) break;
            out[n++] = (uint8_t)((h << 4) | l);
            hex += 2;
        }
        return n;
    }
}