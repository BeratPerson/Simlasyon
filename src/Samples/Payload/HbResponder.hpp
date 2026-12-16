// ============================================================================
// HbResponder.hpp — XIGNCODE heartbeat responder (payload tarafı, x86)
//
// Capture kanıtı (bkz. HbProto.hpp başlığı):
//   Sunucu 15001/oyun socket'ine ~60sn'de bir 535B challenge atıyor
//   (aa55 1102 01 ... 55aa). İstemci 0.38-0.48s içinde 535B yanıt veremezse
//   sunucu 30.06s sonra FIN atıyor → disconnect. Yanıt gövdesi şifreli;
//   disconnect kuralı yanıt-varlığı üzerine kurulu → ECHO yanıtı yeterli.
//
// Strateji — recv/WSARecv inline hook (export prologue):
//   - ws2_32.dll export'ları PE export directory'den çözılır (yeni import
//     bağımlılığı yok; payload manual-map ile geliyor).
//   - recv + WSARecv prologue'una 6 bytes jmp [slot] detour'u.
//   - Detour: orijinali çağır → gelen buffer'da HbProto::WalkFrames ile
//     535B frame ara → bulunca BuildEchoResponse → send(sock, echo, 535).
//   - Per-socket FrameFeeder: challenge iki recv'e bölünürse (örn. 300+235)
//     reassembly ile tam frame oluşunca yanıt ver.
//   - Yanıt inline (recv içinde) verildiği için watchdog gerekmez; sadece
//     challenge/yanıt sayaçları + log.
//
// Hook yerleşimi (x86):
//   trampoline: [stolen N bytes][FF 25 00000000][slot S1 = T+N]
//               [slot D  = detour]
//   target:     [FF 25][addr slot D]        (jmp dword ptr [slot D])
//   Detour orijinali trampoline üzerinden çağırır; stolen byte'lar
//   trampoline'da çalışır, S1 üzerinden T+N'e döner.
//   Stolen byte güvenliği: 6..16 baytta E8/E9/EB (rel jmp/call) taraması;
//   varsa hook reddedilir — ws2_32 recv prologue'u genelde `mov edi,edi;
//   push ...` olduğundan güvenlidir.
// ============================================================================
#pragma once

#include <windows.h>
#include <winsock2.h>
#include <ws2def.h>
#include <cstdint>
#include <cstddef>
#include <cstdarg>
#include "HbProto.hpp"

namespace HbResponder
{
    using FnLog = void (*)(const wchar_t*);

    // ------------------------------------------------------------------
    // İstatistikler (payload monitor'ü okuyabilir)
    // ------------------------------------------------------------------
    struct Stats
    {
        volatile LONG challenges;    // görülen 535B HB frame
        volatile LONG responses;     // gönderilen echo yanıtı
        volatile LONG recvHits;      // detour'a gelen recv çağrısı (hb içeren)
        volatile LONG wsarecvHits;
        volatile LONG feedResets;    // stale socket slot resetleri
    };
    static Stats g_stats{};

    // ------------------------------------------------------------------
    // ws2_32 export çözümü (manual-map payload için GetProcAddress'e
    // güvenmemek adına PE export directory'sinden)
    // ------------------------------------------------------------------
    using FnRecv = int(WINAPI*)(SOCKET, char*, int, int);
    using FnWSARecv = int(WINAPI*)(SOCKET, WSABUF*, DWORD, LPDWORD, LPDWORD,
                                   LPWSAOVERLAPPED,
                                   LPWSAOVERLAPPED_COMPLETION_ROUTINE);
    using FnSend = int(WINAPI*)(SOCKET, const char*, int, int);

    static FnRecv g_oRecv = nullptr;        // trampoline üzerinden
    static FnWSARecv g_oWSARecv = nullptr;
    static FnSend g_send = nullptr;         // yanıt gönderimi için
    static FnLog  g_log = nullptr;

    static FARPROC FindExport(HMODULE hMod, const char* name)
    {
        auto dos = (const IMAGE_DOS_HEADER*)hMod;
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
        auto nt = (const IMAGE_NT_HEADERS*)((const uint8_t*)hMod + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;

        auto& dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (!dd.VirtualAddress || !dd.Size) return nullptr;

        auto* ed = (const IMAGE_EXPORT_DIRECTORY*)((const uint8_t*)hMod + dd.VirtualAddress);
        auto* names = (const DWORD*)((const uint8_t*)hMod + ed->AddressOfNames);
        auto* ords = (const WORD*)((const uint8_t*)hMod + ed->AddressOfNameOrdinals);
        auto* funcs = (const DWORD*)((const uint8_t*)hMod + ed->AddressOfFunctions);

        for (DWORD i = 0; i < ed->NumberOfNames; ++i)
        {
            const char* n = (const char*)((const uint8_t*)hMod + names[i]);
            if (_stricmp(n, name) == 0)
                return (FARPROC)((const uint8_t*)hMod + funcs[ords[i]]);
        }
        return nullptr;
    }

    // ------------------------------------------------------------------
    // Per-socket state: reassembly feeder + son challenge zamanı
    // ------------------------------------------------------------------
    static constexpr int kMaxSockets = 8;
    struct SockState
    {
        SOCKET s{ INVALID_SOCKET };
        HbProto::FrameFeeder feeder;
        ULONGLONG lastSeen{ 0 };
    };
    static SockState g_socks[kMaxSockets];

    static void HbLog(const wchar_t* fmt, ...)
    {
        if (!g_log) return;
        wchar_t buf[512] = {};
        va_list args;
        va_start(args, fmt);
        _vsnwprintf_s(buf, _countof(buf), _TRUNCATE, fmt, args);
        va_end(args);
        g_log(buf);
    }

    static SockState* FindSock(SOCKET s)
    {
        ULONGLONG now = GetTickCount64();
        for (int i = 0; i < kMaxSockets; ++i)
        {
            if (g_socks[i].s == s)
            {
                g_socks[i].lastSeen = now;
                return &g_socks[i];
            }
        }
        // Boş slot
        for (int i = 0; i < kMaxSockets; ++i)
        {
            if (g_socks[i].s == INVALID_SOCKET)
            {
                g_socks[i].s = s;
                g_socks[i].feeder.Reset();
                g_socks[i].lastSeen = now;
                return &g_socks[i];
            }
        }
        // Dolu: 120 sn sessiz kalanı sıfırla (socket kapanmış olabilir)
        for (int i = 0; i < kMaxSockets; ++i)
        {
            if (now - g_socks[i].lastSeen > 120000)
            {
                g_socks[i].s = s;
                g_socks[i].feeder.Reset();
                g_socks[i].lastSeen = now;
                InterlockedIncrement(&g_stats.feedResets);
                return &g_socks[i];
            }
        }
        return nullptr;
    }

    // ------------------------------------------------------------------
    // Frame tarama: buffer'daki 535B HB frame'lerine echo yanıtı ver
    // ------------------------------------------------------------------
    static void ScanAndRespond(SOCKET s, const uint8_t* buf, size_t len)
    {
        if (len < HbProto::kMinFrameLen) return;

        // Hızlı eleme: frame magic'i yoksa WalkFrames'e hiç girme
        bool maybe = false;
        for (size_t i = 0; i + 1 < len; ++i)
            if (buf[i] == 0xAA && buf[i + 1] == 0x55) { maybe = true; break; }
        if (!maybe) return;

        InterlockedIncrement(&g_stats.recvHits);

        SockState* st = FindSock(s);
        if (!st) return;

        st->feeder.Feed(buf, len, [&](const uint8_t* frame, uint16_t total) {
            if (total != HbProto::kHbFrameLen) return;      // keepalive/sync/oyun
            if (!HbProto::IsHbFrame(frame, total)) return;  // trailer doğrula

            InterlockedIncrement(&g_stats.challenges);

            uint8_t echo[HbProto::kHbFrameLen];
            size_t n = HbProto::BuildEchoResponse(frame, echo);

            int sent = g_send ? g_send(s, (const char*)echo, (int)n, 0) : -1;
            int err = (sent < 0) ? (int)WSAGetLastError() : 0;
            InterlockedIncrement(&g_stats.responses);
            HbLog(L"[HBR] HB #%ld challenge → echo %dB (sent=%d err=%d)",
                  InterlockedAdd(&g_stats.responses, 0) - 1, (int)n, sent, err);
            });
        (void)st;
    }

    // ------------------------------------------------------------------
    // Detour'lar
    // ------------------------------------------------------------------
    static int WINAPI DetRecv(SOCKET s, char* buf, int len, int flags)
    {
        int r = g_oRecv(s, buf, len, flags);
        if (r > 0)
            ScanAndRespond(s, (const uint8_t*)buf, (size_t)r);
        return r;
    }

    static int WINAPI DetWSARecv(SOCKET s, WSABUF* bufs, DWORD count,
                                 LPDWORD bytesRecv, LPDWORD flags,
                                 LPWSAOVERLAPPED ov,
                                 LPWSAOVERLAPPED_COMPLETION_ROUTINE cb)
    {
        int r = g_oWSARecv(s, bufs, count, bytesRecv, flags, ov, cb);
        // Yalnızca senkron çağrılarda buffer'ları tara (overlap'te sonra dolar)
        if (r == 0 && (!flags || !(*flags & WSA_FLAG_OVERLAPPED)) && bufs && count)
        {
            for (DWORD i = 0; i < count; ++i)
            {
                if (bufs[i].len && bufs[i].buf)
                    ScanAndRespond(s, (const uint8_t*)bufs[i].buf, bufs[i].len);
            }
            InterlockedIncrement(&g_stats.wsarecvHits);
        }
        return r;
    }

    // ------------------------------------------------------------------
    // Inline hook yerleşimi (x86, 6 bytes)
    // ------------------------------------------------------------------
    #if !defined(_M_IX86)
    #error "HbResponder: x86 (Win32) hedef gerekli — payload Win32 process'e enjekte ediliyor."
    #endif

    struct HookState
    {
        void* target{ nullptr };
        void* trampoline{ nullptr };
        void* original{ nullptr };     // trampoline başı (orijinal çağrı için)
        uint8_t stolen[24]{};
        size_t stolenLen{ 0 };
        DWORD oldProtect{ 0 };
        bool active{ false };
    };
    static HookState g_hookRecv{}, g_hookWSARecv{};

    // Stolen byte güvenliği: [start, start+max) içinde rel jmp/call (E8/E9)
    // veya short jmp (EB) varsa unsafe. N = güvenli uzunluk (6..max).
    static size_t SafeStolenLen(const uint8_t* code, size_t max)
    {
        for (size_t n = 6; n <= max; ++n)
        {
            bool safe = true;
            for (size_t i = 0; i < n; ++i)
            {
                uint8_t b = code[i];
                if (b == 0xE8 || b == 0xE9 || b == 0xEB) { safe = false; break; }
            }
            if (safe) return n;
        }
        return 0;
    }

    static bool PlaceHook(void* target, void** ppDetour, HookState* out,
                          void** ppOriginalBeforePatch, const wchar_t* name)
    {
        uint8_t* t = (uint8_t*)target;

        size_t n = SafeStolenLen(t, 20);
        if (!n)
        {
            HbLog(L"[HBR] %s: hook REDDEDILDI (stolen bytes guvenli degil)", name);
            return false;
        }

        // Trampoline layout:
        //   [0..n)              stolen bytes
        //   [n]   FF 25 00000000  jmp [S1]
        //   [n+6] S1 = T + n     (orijinal devam adresi)
        //   [n+10] D = detour    (target patch slotu)
        const size_t kTrampSz = 64;
        uint8_t* tramp = (uint8_t*)VirtualAlloc(nullptr, kTrampSz,
                                                 MEM_COMMIT | MEM_RESERVE,
                                                 PAGE_EXECUTE_READWRITE);
        if (!tramp)
        {
            HbLog(L"[HBR] %s: VirtualAlloc basarisiz (err=%lu)", name, GetLastError());
            return false;
        }

        memcpy(tramp, t, n);
        tramp[n] = 0xFF; tramp[n + 1] = 0x25;
        memset(tramp + n + 2, 0, 4);
        *(uintptr_t*)(tramp + n + 6) = (uintptr_t)(t + n);       // S1
        *(uintptr_t*)(tramp + n + 10) = (uintptr_t)(*ppDetour);  // D

        DWORD oldProt = 0;
        if (!VirtualProtect(t, 6, PAGE_EXECUTE_READWRITE, &oldProt))
        {
            HbLog(L"[HBR] %s: VirtualProtect(target) basarisiz (err=%lu)", name, GetLastError());
            VirtualFree(tramp, 0, MEM_RELEASE);
            return false;
        }

        // KRİTİK sıra: original pointer, patch yazılmadan ÖNCE yayınlanır.
        // Aksi halde PlaceHook dönüp atanana kadar başka thread detour'a
        // girip null g_oRecv/g_oWSARecv çağırabilir.
        if (ppOriginalBeforePatch)
            *ppOriginalBeforePatch = tramp;

        // Target patch: FF 25 [addr D]
        t[0] = 0xFF; t[1] = 0x25;
        *(uintptr_t*)(t + 2) = (uintptr_t)(tramp + n + 10);

        DWORD oldTmp = 0;
        VirtualProtect(t, 6, oldProt, &oldTmp);   // restore (flush dahil)
        FlushInstructionCache(GetCurrentProcess(), t, 6);

        out->target = target;
        out->trampoline = tramp;
        out->original = tramp;
        memcpy(out->stolen, tramp, n);   // stolen byte kopyası (unhook için)
        out->stolenLen = n;
        out->oldProtect = oldProt;
        out->active = true;

        HbLog(L"[HBR] %s: hook kuruldu (target=0x%p tramp=0x%p stolen=%zuB)",
              name, target, tramp, n);
        return true;
    }

    static void RemoveHook(HookState* h)
    {
        if (!h->active) return;
        uint8_t* t = (uint8_t*)h->target;
        DWORD oldProt = 0;
        VirtualProtect(t, 6, PAGE_EXECUTE_READWRITE, &oldProt);
        memcpy(t, h->stolen, h->stolenLen < 6 ? h->stolenLen : 6);
        DWORD tmp = 0;
        VirtualProtect(t, 6, oldProt, &tmp);
        FlushInstructionCache(GetCurrentProcess(), t, 6);
        if (h->trampoline) VirtualFree(h->trampoline, 0, MEM_RELEASE);
        h->active = false;
    }

    // ------------------------------------------------------------------
    // Install / Uninstall
    // ------------------------------------------------------------------
    static bool Install(FnLog log)
    {
        g_log = log;

        HMODULE ws2 = GetModuleHandleW(L"ws2_32.dll");
        if (!ws2) ws2 = LoadLibraryW(L"ws2_32.dll");
        if (!ws2)
        {
            HbLog(L"[HBR] ws2_32.dll bulunamadi");
            return false;
        }

        FARPROC eRecv = FindExport(ws2, "recv");
        FARPROC eWSARecv = FindExport(ws2, "WSARecv");
        FARPROC eSend = FindExport(ws2, "send");
        if (!eRecv || !eWSARecv || !eSend)
        {
            HbLog(L"[HBR] export cozumu basarisiz (recv=%p WSARecv=%p send=%p)",
                  eRecv, eWSARecv, eSend);
            return false;
        }
        g_send = (FnSend)eSend;

        // Detour → trampoline bağı PlaceHook içinde patch'ten ÖNCE yazılır
        // (bkz. PlaceHook: "KRİTİK sıra").
        bool okR = PlaceHook((void*)eRecv, (void**)&DetRecv, &g_hookRecv,
                             (void**)&g_oRecv, L"recv");
        bool okW = PlaceHook((void*)eWSARecv, (void**)&DetWSARecv, &g_hookWSARecv,
                             (void**)&g_oWSARecv, L"WSARecv");

        if (!okR && !okW)
        {
            HbLog(L"[HBR] HICBIR hook kurulamadi");
            return false;
        }

        HbLog(L"[HBR] responder aktif (recv=%s WSARecv=%s send=%p)",
              okR ? "hook" : "raw", okW ? "hook" : "raw", eSend);
        return true;
    }

    static void Uninstall()
    {
        if (g_hookWSARecv.active) g_oWSARecv = nullptr;
        if (g_hookRecv.active) g_oRecv = nullptr;
        RemoveHook(&g_hookRecv);
        RemoveHook(&g_hookWSARecv);
        for (int i = 0; i < kMaxSockets; ++i) g_socks[i].s = INVALID_SOCKET;
        HbLog(L"[HBR] responder kapatildi");
    }
}
// __END__