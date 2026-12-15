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
#include <windows.h>
#include <winternl.h>
#include <cstdint>
#include <cstdio>
#include <cstdarg>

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
    InitializeCriticalSection(&g_logCs);
    g_logCsInit = TRUE;

    DWORD n = GetFileAttributesW(g_logPath);
    if (n == INVALID_FILE_ATTRIBUTES)
    {
        // C:\ yazma izni yoksa %TEMP%'e düş
        wchar_t tmp[MAX_PATH] = {};
        if (GetTempPathW(MAX_PATH, tmp))
        {
            wcsncat_s(g_logPath, tmp, MAX_PATH);
            wcsncat_s(g_logPath, L"ko_payload.log", MAX_PATH);
        }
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

    // Runtime bitness: bu DLL'in kendisi 64-bit mi?
    BOOL is64 = FALSE;
#if defined(_WIN64)
    is64 = TRUE;
#else
    {
        SYSTEM_INFO si;
        GetNativeSystemInfo(&si);
        is64 = (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64);
    }
#endif

    PebOffsets off = GetPebOffsets(is64);
    BYTE* ldr = (BYTE*)peb->Ldr;
    BOOL unlinked = FALSE;

    for (int li = 0; li < 3; ++li)
    {
        PLIST_ENTRY listHead = (PLIST_ENTRY)(ldr + off.ListHead[li]);
        PLIST_ENTRY entry = listHead->Flink;

        while (entry != listHead)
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
        PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)hSelf;
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;

        PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE*)hSelf + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return;

        DWORD size = nt->OptionalHeader.SizeOfHeaders;
        if (!size) return;

        DWORD oldProt = 0;
        if (VirtualProtect(hSelf, size, PAGE_EXECUTE_READWRITE, &oldProt))
        {
            ZeroMemory(hSelf, size);
            VirtualProtect(hSelf, size, oldProt, &oldProt);
            LogWrite(L"[+] PE header wipe tamamlandi (%lu byte)", size);
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        LogWrite(L"[!] PE header wipe exception yutti (0x%08X)", GetExceptionCode());
    }
}

// ============================================================================
// Liveness / heartbeat monitor — 1 Hz tick + sayfa okunabilirlik + modül sayacı
// ============================================================================
static void MonitorThread(HMODULE hSelf)
{
    LogWrite(L"[*] Monitor thread basladi (1 Hz tick).");
    ULONGLONG startTick = GetTickCount64();

    for (int tick = 0;; ++tick)
    {
        Sleep(1000);

        // Kendi kod sayfası okunabilir mi? (unload/trim belirtisi)
        BOOL readable = TRUE;
        __try
        {
            volatile uint8_t probe = *(volatile uint8_t*)hSelf;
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

        LogWrite(L"[HB] tick=%d uptime=%llus modules=%lu readable=%d",
                 tick, (GetTickCount64() - startTick) / 1000, modCount, readable ? 1 : 0);

        if (!readable)
        {
            LogWrite(L"[HB] !! SAYFA OKUNAMIYOR — payload unload/trim edilmis olabilir");
            break;
        }
        if (modCount == 0)
        {
            LogWrite(L"[HB] !! MODUL SAYISI 0 — PEB okanamıyor veya surec oluyor");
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
static DWORD WINAPI WorkerThread(LPVOID param)
{
    HMODULE hSelf = (HMODULE)param;
    LogInit();
    LogWrite(L"==================================================");
    LogWrite(L"[*] ko_payload calisti (PID=%lu, TID=%lu)", GetCurrentProcessId(), GetCurrentThreadId());
    LogWrite(L"[*] Base=0x%p, delay=%dms, wipePE=%d", hSelf, PAYLOAD_DELAY_MS, PAYLOAD_WIPE_PE);

    // XignCode init + hash check dongusunun gecmesini bekle
    Sleep(PAYLOAD_DELAY_MS);

    __try
    {
        SelfUnlinkPEB(hSelf);

#if PAYLOAD_WIPE_PE
        WipePEHeader(hSelf);
#endif

        LogWrite(L"[+] Gizleme tamamlandi, monitor + worker baslatiliyor");

        // Monitor thread
        HANDLE hMon = CreateThread(nullptr, 0,
            [](LPVOID p) -> DWORD { MonitorThread((HMODULE)p); return 0; },
            hSelf, 0, nullptr);
        if (hMon) CloseHandle(hMon);

#ifdef PAYLOAD_UI_TESTS
        HANDLE hUi = CreateThread(nullptr, 0,
            [](LPVOID p) -> DWORD { UiTestThread((HMODULE)p); return 0; },
            hSelf, 0, nullptr);
        if (hUi) CloseHandle(hUi);
#endif

        // Worker burada yaşar (payload yaşam döngüsü)
        LogWrite(L"[+] Payload aktif. Bu satirdan sonra sadece [HB] tick'leri.");
        for (;;) Sleep(60000);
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

        HANDLE hThread = CreateThread(nullptr, 0, WorkerThread, hModule, 0, nullptr);
        if (hThread) CloseHandle(hThread);
    }
    return TRUE;
}