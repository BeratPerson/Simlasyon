// ============================================================================
// ko_payload — Knight Online inject payload (x86)
//
// ROADMAP Faz 3 telemetri:
//   - MessageBox testleri yerine dosya logger (C:\ko_payload.log, fallback %TEMP%)
//   - F4 fix: self-unlink x86/x64 PEB layout seçimli (runtime bitness)
//   - PE header wipe (PAYLOAD_WIPE_PE ile, varsayılan açık)
//   - Liveness/heartbeat monitor: 1 sn'de bir tick logu + sayfa okunabilirlik
//     kontrolü → "heartbeat takılıyor mu" sorusunun payload tarafı kanıtı
//
// Derleme tanımları:
//   PAYLOAD_UI_TESTS   → MessageBox zincirini geri açar (eski Test1/Test2)
//   PAYLOAD_WIPE_PE=0  → header wipe'ı kapat
//   PAYLOAD_DELAY_MS   → attach sonrası bekleme (varsayılan 3500)
//   PAYLOAD_LOG_PATH   → log yolu (varsayılan C:\ko_payload.log, yoksa %TEMP%)
// ============================================================================
// NOT: winsock2, windows.h'tan ÖNCE gelmeli (winsock.h çakışması C4005/C2011)
#include <winsock2.h>
#include <windows.h>
#include <winternl.h>
#include <cstdint>
#include <cstdio>
#include <cstdarg>
#include "../KOSymbols.h"
#include "HbProto.hpp"
#include "HbResponder.hpp"

#ifndef PAYLOAD_DELAY_MS
#define PAYLOAD_DELAY_MS 3500
#endif

#ifndef PAYLOAD_LOG_PATH
#define PAYLOAD_LOG_PATH L"C:\\ko_payload.log"
#endif

#ifndef PAYLOAD_WIPE_PE
#define PAYLOAD_WIPE_PE 1
#endif

// ============================================================================
// Logger — tek thread yazar (worker), monitor ayrı satır yazar; basit
// CreateFileW/WriteFile + her satırda reopen (payload kısa ömürlü, yavaş
// olmasında sorun yok; heartbeat tick'leri 1 Hz).
// ============================================================================
static wchar_t g_logPath[MAX_PATH] = PAYLOAD_LOG_PATH;
static CRITICAL_SECTION g_logCs;
static BOOL g_logCsInit = FALSE;

static void LogInit()
{
    if (g_logCsInit) return;
    InitializeCriticalSection(&g_logCs);
    g_logCsInit = TRUE;

    // C:\ yazilabilirligini DOSRUDAN dene (eski kod dosya varligina bakti:
    // ilk calismada dosya yok → hep %TEMP%'e dusuyordu)
    HANDLE hTest = CreateFileW(g_logPath, FILE_APPEND_DATA,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                               OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hTest == INVALID_HANDLE_VALUE)
    {
        // C:\ yazma izni yoksa %TEMP%'e düş
        wchar_t tmp[MAX_PATH] = {};
        if (GetTempPathW(MAX_PATH, tmp))
        {
            g_logPath[0] = 0;
            wcsncat_s(g_logPath, tmp, MAX_PATH);
            wcsncat_s(g_logPath, L"ko_payload.log", MAX_PATH);
        }
    }
    else
    {
        CloseHandle(hTest);
    }
}

static void LogWrite(const wchar_t* fmt, ...)
{
    if (!g_logCsInit) return;
    EnterCriticalSection(&g_logCs);

    wchar_t line[1024] = {};
    va_list args;
    va_start(args, fmt);
    _vsnwprintf_s(line, _countof(line), _TRUNCATE, fmt, args);
    va_end(args);

    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t prefixed[1100];
    swprintf_s(prefixed, _countof(prefixed),
               L"[%02d:%02d:%02d.%03d] %ls\r\n",
               st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, line);

    HANDLE h = CreateFileW(g_logPath, FILE_APPEND_DATA,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE)
    {
        DWORD written = 0;
        WriteFile(h, prefixed, (DWORD)(wcslen(prefixed) * sizeof(wchar_t)), &written, nullptr);
        CloseHandle(h);
    }
    LeaveCriticalSection(&g_logCs);
}

// ============================================================================
// KO karakter okuma — in-process, __try/__except guard'lı
//
// Chain: peb->ImageBaseAddress (main module) + KO_RVA_PTR_CHR → CPlayerMySelf*
//        → alanlar (isim, level, HP/MP, gold, ...)
// NOT: GetModuleHandleW("KnightOnLine.exe") PEB Ldr listesine bakar; xigncode
//      onu gizlediğinden base'i PEB'in ImageBaseAddress alanından alıyoruz
//      (PEB okunabilir kalır, sadece Ldr listesi boş).
// ============================================================================
struct CharInfo
{
    bool    ChainOk{ false };   // CPlayerMySelf* okunabildi mi
    bool    Alive{ false };     // HP/LEVEL makul mü (oyuna giriş kanıtı)
    uintptr_t Base{ 0 };        // main module base
    uintptr_t Chr{ 0 };         // CPlayerMySelf*
    char    Name[32]{ 0 };
    int32_t Level{ 0 }, Hp{ 0 }, MaxHp{ 0 }, Mp{ 0 }, MaxMp{ 0 };
    int32_t Gold{ 0 }, Np{ 0 }, Zone{ 0 }, Id{ 0 };
};

// Guard'lı okuma: okunamayan adres → false (AV yutmaz)
static bool SafeRead(uintptr_t addr, void* dst, size_t size)
{
    if (!addr || !dst || !size) return false;
    __try
    {
        CopyMemory(dst, (LPCVOID)addr, size);
        return true;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return false;
    }
}

template<typename T>
static bool SafeReadV(uintptr_t addr, T& out)
{
    return SafeRead(addr, &out, sizeof(T));
}

// Main module base: PEB.ImageBaseAddress (PEB gizli Ldr listesiyle etkilenmez)
static uintptr_t GetMainModuleBase()
{
    PPEB peb = nullptr;
#ifdef _WIN64
    peb = (PPEB)__readgsqword(0x60);
#else
    peb = (PPEB)__readfsdword(0x30);
#endif
    if (!peb) return 0;

    uintptr_t base = 0;
#ifdef _WIN64
    SafeReadV((uintptr_t)peb + 0x10, base);   // PEB64.ImageBaseAddress +0x10
#else
    SafeReadV((uintptr_t)peb + 0x08, base);   // PEB32.ImageBaseAddress +0x08
#endif
    return base;
}

// Karakter bilgisini oku (her çağırmada taze)
static CharInfo ReadCharacter()
{
    CharInfo ci;
    ci.Base = GetMainModuleBase();
    if (!ci.Base)
    {
        LogWrite(L"[KO] ! Main module base okunamadi (PEB.ImageBaseAddress)");
        return ci;
    }

    // CPlayerMySelf* chain
    uintptr_t chr = 0;
    if (!SafeReadV(ci.Base + KOSymbols::KO_RVA_PTR_CHR, chr) || !chr)
    {
        LogWrite(L"[KO] ! CHR chain fail: base=0x%p +0x%X okunamadi/NULL",
                 (void*)ci.Base, KOSymbols::KO_RVA_PTR_CHR);
        return ci;
    }
    ci.Chr = chr;
    ci.ChainOk = true;

    const auto& o = KOSymbols::KO;

    SafeReadV(chr + o.ID,     ci.Id);
    SafeReadV(chr + o.LEVEL,  ci.Level);
    SafeReadV(chr + o.HP,     ci.Hp);
    SafeReadV(chr + o.MAXHP,  ci.MaxHp);
    SafeReadV(chr + o.MP,     ci.Mp);
    SafeReadV(chr + o.MAXMP,  ci.MaxMp);
    SafeReadV(chr + o.GOLD,   ci.Gold);
    SafeReadV(chr + o.NP,     ci.Np);
    SafeReadV(chr + o.ZONE,   ci.Zone);

    // İsim: MSVC std::string — buf ptr @ NAME, size @ NAME_LEN
    uintptr_t nameBuf = 0;
    uint32_t nameLen = 0;
    if (SafeReadV(chr + o.NAME, nameBuf) && SafeReadV(chr + o.NAME_LEN, nameLen) &&
        nameBuf && nameLen > 0 && nameLen < 31)
    {
        char tmp[32] = {};
        if (SafeRead(nameBuf, tmp, nameLen))
        {
            tmp[nameLen] = 0;
            strncpy_s(ci.Name, _countof(ci.Name), tmp, _TRUNCATE);
        }
    }

    // Alive sezgisi: level 1-255 arası + HP>0 (oyuna giriş yapmış karakter)
    ci.Alive = (ci.Level > 0 && ci.Level < 256) && (ci.Hp > 0);

    return ci;
}

// Write test: HP adresine aynı değer geri yaz (zararsız, write path kanıtı)
static bool WriteTest(CharInfo& ci)
{
    if (!ci.ChainOk) return false;
    const auto& o = KOSymbols::KO;

    int32_t hp = 0;
    if (!SafeReadV(ci.Chr + o.HP, hp))
    {
        LogWrite(L"[KO] WriteTest: HP okunamadi");
        return false;
    }

    __try
    {
        CopyMemory((LPVOID)(ci.Chr + o.HP), &hp, sizeof(hp));
        LogWrite(L"[KO] WriteTest OK: chr+0x%X (0x%p) <- HP=%d (ayni deger)",
                 o.HP, (void*)(ci.Chr + o.HP), hp);
        return true;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        LogWrite(L"[KO] WriteTest: yazma exception (0x%08X)", GetExceptionCode());
        return false;
    }
}

// ============================================================================
// PEB yapıları — x86/x64 (F4/F6: dllmain.cpp'deki tek-layout struct hatası)
// ============================================================================
#pragma pack(push, 8)
struct LdrEntry32
{
    LIST_ENTRY InLoadOrderLinks;         // 0x00
    LIST_ENTRY InMemoryOrderLinks;       // 0x08
    LIST_ENTRY InInitializationOrderLinks; // 0x10
    PVOID DllBase;                       // 0x18
    PVOID EntryPoint;                    // 0x1C
    ULONG SizeOfImage;                   // 0x20
    UNICODE_STRING FullDllName;          // 0x24
    UNICODE_STRING BaseDllName;          // 0x2C
};

struct LdrEntry64
{
    LIST_ENTRY InLoadOrderLinks;         // 0x00
    LIST_ENTRY InMemoryOrderLinks;       // 0x10
    LIST_ENTRY InInitializationOrderLinks; // 0x20
    PVOID DllBase;                       // 0x30
    PVOID EntryPoint;                    // 0x38
    ULONG SizeOfImage;                   // 0x40
    ULONG Align;                         // 0x44
    UNICODE_STRING FullDllName;          // 0x48
    UNICODE_STRING BaseDllName;          // 0x58
};
#pragma pack(pop)

struct PebOffsets
{
    SIZE_T Ldr;
    SIZE_T ListHead[3];
    SIZE_T EntryLink[3];
    SIZE_T DllBase;
    SIZE_T PtrSize;
    BOOL   Is64;
};

static PebOffsets GetPebOffsets(BOOL is64)
{
    if (is64)
        return { 0x18, { 0x10, 0x20, 0x30 }, { 0x00, 0x10, 0x20 }, 0x30, sizeof(void*), TRUE };
    return { 0x0C, { 0x0C, 0x14, 0x1C }, { 0x00, 0x08, 0x10 }, 0x18, sizeof(void*), FALSE };
}

// ============================================================================
// SelfUnlinkPEB — 3 listeden de çıkar, back-pointer'ları onar
// ============================================================================
static BOOL SelfUnlinkPEB(HMODULE hSelf)
{
    if (!hSelf) return FALSE;

    PPEB peb = nullptr;
#ifdef _WIN64
    peb = (PPEB)__readgsqword(0x60);
#else
    peb = (PPEB)__readfsdword(0x30);
#endif
    if (!peb || !peb->Ldr) return FALSE;

    // Runtime bitness: IsWow64Process — 32-bit process x64 OS'ta WOW64 → x86 PEB.
    // (GetNativeSystemInfo YANLIT: x64 OS'ta hep AMD64 doner → x86 PEB'e x64
    //  offset'ler → liste walk'inda SONSUZ DONGU — izolasyon testinde kanitli)
    BOOL is64 = TRUE;
#ifndef _WIN64
    {
        BOOL isWow = FALSE;
        typedef BOOL(WINAPI* PFNIsWow64Process)(HANDLE, PBOOL);
        auto pIsWow64 = (PFNIsWow64Process)GetProcAddress(
            GetModuleHandleW(L"kernel32.dll"), "IsWow64Process");
        if (pIsWow64)
        {
            pIsWow64(GetCurrentProcess(), &isWow);
            is64 = !isWow;
        }
        else
        {
            SYSTEM_INFO si;
            GetNativeSystemInfo(&si);
            is64 = (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64);
        }
    }
#endif

    PebOffsets off = GetPebOffsets(is64);
    BYTE* ldr = (BYTE*)peb->Ldr;
    LogWrite(L"[*] SelfUnlinkPEB: peb=0x%p ldr=0x%p is64=%d", (void*)peb, (void*)ldr, is64 ? 1 : 0);
    BOOL unlinked = FALSE;

    for (int li = 0; li < 3; ++li)
    {
        PLIST_ENTRY listHead = (PLIST_ENTRY)(ldr + off.ListHead[li]);
        PLIST_ENTRY entry = listHead->Flink;
        int guard = 0;

        // guard: yanlis offset yuzunden sonsuz dongu olursa thread'i kurtar
        while (entry != listHead && guard++ < 4096)
        {
            PLIST_ENTRY next = entry->Flink;
            BYTE* entryBase = (BYTE*)entry - off.EntryLink[li];

            PVOID dllBase = nullptr;
            if (off.Is64)
                dllBase = ((LdrEntry64*)entryBase)->DllBase;
            else
                dllBase = ((LdrEntry32*)entryBase)->DllBase;

            if (dllBase == hSelf)
            {
                // Bu link'ü listeden çıkar
                PLIST_ENTRY flink = entry->Flink;
                PLIST_ENTRY blink = entry->Blink;
                if (flink && blink)
                {
                    flink->Blink = blink;
                    blink->Flink = flink;
                }
                entry->Flink = entry->Blink = nullptr;
                unlinked = TRUE;
                LogWrite(L"[+] SelfUnlink: liste[%d] temizlendi (is64=%d)", li, is64);
                break;
            }
            entry = next;
        }
    }

    if (!unlinked)
        LogWrite(L"[!] SelfUnlink: entry bulunamadi (Ldr_None ile map edilmis olabilir — beklenen)");
    return unlinked;
}

// ============================================================================
// WipePEHeader
// ============================================================================
static void WipePEHeader(HMODULE hSelf)
{
    if (!hSelf) return;

    __try
    {
        // BlackBone WipeHeader flag'i header sayfasini zaten sildi:
        // zero + PAGE_NOACCESS + MEM_DECOMMIT → dogrudan okuma AV atar.
        // Once VirtualProtect ile re-commit (icerik sifirdir), sonra oku.
        DWORD oldProt = 0;
        if (!VirtualProtect(hSelf, 0x1000, PAGE_EXECUTE_READWRITE, &oldProt))
        {
            LogWrite(L"[!] WipePE: VirtualProtect basarisiz (err=%lu)", GetLastError());
            return;
        }

        PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)hSelf;
        if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        {
            VirtualProtect(hSelf, 0x1000, oldProt, &oldProt);
            LogWrite(L"[+] PE header zaten wipe edilmis (BlackBone WipeHeader) — re-commit+restore OK");
            return;
        }

        PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE*)hSelf + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE)
        {
            VirtualProtect(hSelf, 0x1000, oldProt, &oldProt);
            return;
        }

        DWORD size = nt->OptionalHeader.SizeOfHeaders;
        if (size)
        {
            ZeroMemory(hSelf, size);
            LogWrite(L"[+] PE header wipe tamamlandi (%lu byte)", size);
        }
        VirtualProtect(hSelf, 0x1000, oldProt, &oldProt);
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        LogWrite(L"[!] PE header wipe exception yutti (0x%08X)", GetExceptionCode());
    }
}

// ============================================================================
// Liveness / heartbeat monitor — 1 Hz tick + sayfa okunabilirlik + modül sayacı
// + watchdog (drift, GUI health, suspend penceresi)
// ============================================================================
static void MonitorThread(HMODULE /*hSelf*/)
{
    LogWrite(L"[*] Monitor thread basladi (1 Hz tick).");
    ULONGLONG startTick = GetTickCount64();
    ULONGLONG lastTick = startTick;
    int consecutiveFail = 0;

    for (int tick = 0;; ++tick)
    {
        Sleep(1000);
        ULONGLONG now = GetTickCount64();
        ULONGLONG drift = (now - lastTick) - 1000;
        lastTick = now;

        // Kendi kod sayfası okunabilir mi? (unload/trim belirtisi)
        // NOT: hSelf+0 BlackBone WipeHeader ile DECOMMIT edilmis olabilir
        // (zero + PAGE_NOACCESS + MEM_DECOMMIT) → kendi .text'imizi probe et
        BOOL readable = TRUE;
        __try
        {
            volatile uint8_t probe = *(volatile uint8_t*)&MonitorThread;
            (void)probe;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            readable = FALSE;
        }

        // Process modül sayısı (PEB yaşam göstergesi)
        DWORD modCount = 0;
        PPEB peb = (PPEB)__readfsdword(0x30); // x86 payload
        if (peb && peb->Ldr)
        {
            // InLoadOrder listesi uzunluğu
            PLIST_ENTRY head = (PLIST_ENTRY)((BYTE*)peb->Ldr + 0x0C);
            PLIST_ENTRY e = head->Flink;
            int guard = 0;
            while (e != head && guard++ < 2048) { modCount++; e = e->Flink; }
        }

        // Watchdog: drift kontrolü (suspend penceresi, timer starvation, vb.)
        if (drift > 2000)
        {
            LogWrite(L"[HB] !! DRIFT: tick %d → %llu ms (beklenen 1000). Suspend/starvation supheli.",
                     tick, (unsigned long long)drift);
        }

        // Watchdog: consecutive fail (3+ kez readable=false veya modCount=0 → exit)
        if (!readable || modCount == 0)
        {
            consecutiveFail++;
            LogWrite(L"[HB] !! FAIL #%d: readable=%d modCount=%lu", consecutiveFail, readable ? 1 : 0, modCount);
        }
        else
        {
            consecutiveFail = 0;
        }

        LogWrite(L"[HB] tick=%d uptime=%llus modules=%lu readable=%d drift=%llums hb(ch=%ld resp=%ld)",
                 tick, (now - startTick) / 1000, modCount, readable ? 1 : 0,
                 (unsigned long long)drift,
                 InterlockedAdd(&HbResponder::g_stats.challenges, 0) - 1,
                 InterlockedAdd(&HbResponder::g_stats.responses, 0) - 1);

        if (consecutiveFail >= 3)
        {
            LogWrite(L"[HB] !! 3 KEZ ARKA ARKA BASARISIZ — monitor thread cikis yapiyor");
            break;
        }
    }
    LogWrite(L"[*] Monitor thread cikti.");
}

#ifdef PAYLOAD_UI_TESTS
static void UiTestThread(HMODULE hSelf)
{
    Sleep(3000);
    LogWrite(L"[*] UI test: MessageBox 1");
    MessageBoxW(nullptr, L" DLL calisiyor - Test 1", L"BYPASS", MB_OK);
    Sleep(10000);
    LogWrite(L"[*] UI test: MessageBox 2");
    MessageBoxW(nullptr, L"10 saniye gecti - Test 2", L"BYPASS", MB_OK);
}
#endif

// ============================================================================
// Karakter GUI paneli — WS_POPUP tool window, 500ms timer ile taze okuma
//
//   [F1] taze oku   [F2] write test (HP geri yaz)   [ESC] kapat
//
// Manual-map uyumu: hInstance = DLL module handle (GetModuleHandleW calismaz),
// WndProc .text'te (header wipe'dan etkilenmez), MT CRT.
// ============================================================================
static const wchar_t* GUI_CLASS = L"KoPayloadCharPanel";
static const UINT_PTR GUI_TIMER = 1;
static CharInfo g_char;
static bool g_writeTestArmed = false;

static void FormatCharLine(CharInfo& ci, wchar_t* out, size_t cap)
{
    if (!ci.ChainOk)
    {
        _snwprintf_s(out, cap, _TRUNCATE,
            L"KO BYPASS — CHAR PANEL\r\n\r\n"
            L"Base   : 0x%08X\r\n"
            L"ChrPtr : (bulunamadi — chain fail)\r\n\r\n"
            L"Oyuna giris yapmayi dene veya F1'e bas.",
            (unsigned)ci.Base);
        return;
    }

    _snwprintf_s(out, cap, _TRUNCATE,
        L"KO BYPASS — CHAR PANEL          [%s]\r\n"
        L"----------------------------------------\r\n"
        L"Name   : %-24S\r\n"
        L"Level  : %-6d\r\n"
        L"HP     : %d / %d\r\n"
        L"MP     : %d / %d\r\n"
        L"Gold   : %d\r\n"
        L"NP     : %d\r\n"
        L"Zone   : %d\r\n"
        L"----------------------------------------\r\n"
        L"Base   : 0x%08X   Chr: 0x%08X\r\n"
        L"[F1] refresh  [F2] write-test  [ESC] close\r\n",
        ci.Alive ? L"IN-GAME" : L"NO-CHAR",
        ci.Name,
        ci.Level,
        ci.Hp, ci.MaxHp,
        ci.Mp, ci.MaxMp,
        ci.Gold, ci.Np, ci.Zone,
        (unsigned)ci.Base, (unsigned)ci.Chr);
}

static LRESULT CALLBACK GuiWndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    switch (msg)
    {
    case WM_CREATE:
        SetTimer(hWnd, GUI_TIMER, 500, nullptr);
        LogWrite(L"[GUI] Panel olusturuldu (500ms refresh).");
        return 0;

    case WM_TIMER:
        if (wParam == GUI_TIMER)
        {
            g_char = ReadCharacter();

            if (g_writeTestArmed)
            {
                g_writeTestArmed = false;
                WriteTest(g_char);
            }

            InvalidateRect(hWnd, nullptr, TRUE);
            return 0;
        }
        break;

    case WM_KEYDOWN:
        if (wParam == VK_F1)
        {
            g_char = ReadCharacter();
            LogWrite(L"[GUI] F1: refresh (chain=%d name=%S lvl=%d hp=%d)",
                     g_char.ChainOk ? 1 : 0, g_char.Name, g_char.Level, g_char.Hp);
            InvalidateRect(hWnd, nullptr, TRUE);
        }
        else if (wParam == VK_F2)
        {
            g_writeTestArmed = true;
            LogWrite(L"[GUI] F2: write-test sonraki tick'te uygulanacak.");
        }
        else if (wParam == VK_ESCAPE)
        {
            LogWrite(L"[GUI] ESC: panel kapatiliyor.");
            DestroyWindow(hWnd);
        }
        return 0;

    case WM_PAINT:
    {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hWnd, &ps);

        wchar_t text[1024] = {};
        FormatCharLine(g_char, text, _countof(text));

        RECT rc;
        GetClientRect(hWnd, &rc);
        SetBkMode(hdc, TRANSPARENT);
        DrawTextW(hdc, text, -1, &rc, DT_LEFT | DT_TOP | DT_NOCLIP);

        EndPaint(hWnd, &ps);
        return 0;
    }

    case WM_DESTROY:
        KillTimer(hWnd, GUI_TIMER);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

static void GuiThread(HMODULE hSelf)
{
    LogWrite(L"[*] GUI thread basladi.");

    // İlk okuma (pencere açılmadan önce — loga düşsün)
    g_char = ReadCharacter();
    LogWrite(L"[KO] Ilk okuma: base=0x%p chr=0x%p chain=%d name=%S lvl=%d hp=%d/%d",
             (void*)g_char.Base, (void*)g_char.Chr, g_char.ChainOk ? 1 : 0,
             g_char.Name, g_char.Level, g_char.Hp, g_char.MaxHp);

    HINSTANCE hInst = (HINSTANCE)hSelf;   // manual-map: GetModuleHandleW calismaz

    WNDCLASSEXW wc = { sizeof(wc) };
    wc.lpfnWndProc   = GuiWndProc;
    wc.hInstance     = hInst;
    wc.lpszClassName = GUI_CLASS;
    wc.hCursor       = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512)); // IDC_ARROW
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);

    if (!RegisterClassExW(&wc))
    {
        LogWrite(L"[-] GUI: RegisterClassExW basarisiz (err=%lu)", GetLastError());
        return;
    }

    HWND hWnd = CreateWindowExW(
        WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
        GUI_CLASS, L"KO Bypass — Char Panel",
        WS_POPUP,
        40, 40, 420, 320,
        nullptr, nullptr, hInst, nullptr);

    if (!hWnd)
    {
        LogWrite(L"[-] GUI: CreateWindowExW basarisiz (err=%lu)", GetLastError());
        return;
    }

    ShowWindow(hWnd, SW_SHOWNORMAL);
    UpdateWindow(hWnd);
    LogWrite(L"[+] GUI: pencere gorunur (hwnd=0x%p).", (void*)hWnd);

    // Watchdog: GetMessage loop health (her 10 sn'de bir timestamp)
    ULONGLONG lastMsgPump = GetTickCount64();
    int msgPumpCount = 0;

    // Message loop — payload yaşam döngüsü (worker da burada kalır artık)
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0)
    {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);

        msgPumpCount++;

        // Her 10 saniyede bir pump logla (drift/suspend kontrolü)
        ULONGLONG now = GetTickCount64();
        if (now - lastMsgPump > 10000)
        {
            LogWrite(L"[GUI] pump #%d, son 10s'de %d mesaj (drift=%llums)",
                     msgPumpCount, msgPumpCount, (unsigned long long)(now - lastMsgPump));
            lastMsgPump = now;
            msgPumpCount = 0;
        }
    }

    LogWrite(L"[*] GUI: message loop cikti (toplam %d mesaj).", msgPumpCount);
}

// ============================================================================
static DWORD WINAPI WorkerThread(LPVOID param)
{
    HMODULE hSelf = (HMODULE)param;
    ULONGLONG t0 = GetTickCount64();

    LogInit();
    LogWrite(L"==================================================");
    LogWrite(L"[*] ko_payload calisti (PID=%lu, TID=%lu)", GetCurrentProcessId(), GetCurrentThreadId());
    LogWrite(L"[*] Base=0x%p, delay=%dms, wipePE=%d", hSelf, PAYLOAD_DELAY_MS, PAYLOAD_WIPE_PE);

    // XignCode init + hash check dongusunun gecmesini bekle
    Sleep(PAYLOAD_DELAY_MS);
    LogWrite(L"[*] Sleep %d ms tamamlandi (%llums) — gizleme asamasina geciliyor",
             PAYLOAD_DELAY_MS, (unsigned long long)(GetTickCount64() - t0));

    __try
    {
        SelfUnlinkPEB(hSelf);

#if PAYLOAD_WIPE_PE
        WipePEHeader(hSelf);
#endif

        LogWrite(L"[+] Gizleme tamamlandi, monitor + worker baslatiliyor");

        // ------------------------------------------------------------------
        // XIGNCODE HB responder (F3 ağ tarafı — capture kanıtı HbProto.hpp):
        // ws2_32 recv/WSARecv hook'la; sunucunun 535B challenge'ına echo
        // yanıt ver, 30sn'de bir FIN/disconnect'i önle.
        // PAYLOAD_HB_RESPONDER=0 ile derleme zamanında kapatılabilir.
        // ------------------------------------------------------------------
#ifndef PAYLOAD_HB_RESPONDER
#define PAYLOAD_HB_RESPONDER 1
#endif
#if PAYLOAD_HB_RESPONDER
        {
            bool hbOk = HbResponder::Install([](const wchar_t* line) {
                LogWrite(L"%ls", line);
            });
            LogWrite(L"[+] HB responder: %s", hbOk ? "AKTIF" : "KURULAMADI (loga bak)");
        }
#endif

        // Monitor thread
        HANDLE hMon = CreateThread(nullptr, 0,
            [](LPVOID p) -> DWORD { MonitorThread((HMODULE)p); return 0; },
            hSelf, 0, nullptr);
        if (hMon) CloseHandle(hMon);

        // Karakter GUI paneli (message loop bu thread'de yaşar)
        HANDLE hGui = CreateThread(nullptr, 0,
            [](LPVOID p) -> DWORD { GuiThread((HMODULE)p); return 0; },
            hSelf, 0, nullptr);
        if (hGui) CloseHandle(hGui);
        else LogWrite(L"[-] GUI: CreateThread basarisiz (err=%lu)", GetLastError());

#ifdef PAYLOAD_UI_TESTS
        HANDLE hUi = CreateThread(nullptr, 0,
            [](LPVOID p) -> DWORD { UiTestThread((HMODULE)p); return 0; },
            hSelf, 0, nullptr);
        if (hUi) CloseHandle(hUi);
#endif

        // Worker burada yaşar (payload yaşam döngüsü)
        LogWrite(L"[+] Payload aktif. GUI + monitor calisiyor.");
        for (int wt = 0;; ++wt)
        {
            Sleep(60000); // 60 sn
            LogWrite(L"[WRK] worker tick #%d (uptime=%llus)", wt + 1,
                     (GetTickCount64() - (ULONGLONG)hSelf) / 1000);
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        LogWrite(L"[!] Worker exception yutti (0x%08X)", GetExceptionCode());
    }
    return 0;
}

// ============================================================================
extern "C" BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved)
{
    (void)lpReserved;

    if (ul_reason_for_call == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(hModule);

        // Erken kanit: DllMain calisti mi? (worker thread olse bile iz birak)
        LogInit();
        LogWrite(L"==================================================");
        LogWrite(L"[+] DllMain ATTACH (hModule=0x%p, tid=%lu, pid=%lu)",
                 hModule, GetCurrentThreadId(), GetCurrentProcessId());
        LogWrite(L"[*] DllMain → WorkerThread olusturuluyor...");

        HANDLE hThread = CreateThread(nullptr, 0, WorkerThread, hModule, 0, nullptr);
        if (hThread)
        {
            LogWrite(L"[+] Worker thread olusturuldu (TID=%lu)", GetThreadId(hThread));
            CloseHandle(hThread);
        }
        else
        {
            LogWrite(L"[-] DllMain: CreateThread BASARISIZ (err=%lu)", GetLastError());
        }
    }
    return TRUE;
}