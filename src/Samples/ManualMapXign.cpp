#include "ManualMapXign.h"
#include "BlackBone/Misc/Utils.h"
#include <iostream>
#include <cstdarg>
#include <cstdio>
#include <chrono>
#include <thread>
#include <tlhelp32.h>
#include <winternl.h>
#include <string>

using namespace blackbone;

static FnLogCallback g_logCb = nullptr;

void SetXignLogCallback(FnLogCallback cb)
{
    g_logCb = cb;
}

static void InternalLog(const wchar_t* fmt, ...)
{
    if (!g_logCb) return;
    wchar_t buf[2048] = {};
    va_list args;
    va_start(args, fmt);
    // F7 fix: vswprintf_s requires the buffer size as the second argument.
    vswprintf_s(buf, _countof(buf), fmt, args);
    va_end(args);
    g_logCb(L"%s", buf);
}

// ============================================================================
// Diag dosya logu — PS 2>&1 stream karışmasında kaybolan satırlar (özellikle
// MapImage NTSTATUS'ı) için bağımsız kanıt: her satır C:\ko_diag.log'a da
// yazılır (append, reopen'lı — inject kısa ömürlü).
// ============================================================================
static void DiagLog(const wchar_t* fmt, ...)
{
    wchar_t buf[2048] = {};
    va_list args;
    va_start(args, fmt);
    vswprintf_s(buf, _countof(buf), fmt, args);
    va_end(args);

    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t line[2200];
    swprintf_s(line, _countof(line), L"[%02d:%02d:%02d.%03d] %s\r\n",
               st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, buf);

    static FILE* f = nullptr;
    if (!f) _wfopen_s(&f, L"C:\\ko_diag.log", L"a, ccs=UTF-8");
    if (f) { fwprintf(f, L"%s", line); fflush(f); }
    fwprintf(stdout, L"%s", line);   // stdout'a da bas (setvbuf _IONBF)
}

DWORD FindProcessByName(const wchar_t* procName)
{
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe = { sizeof(pe) };
    DWORD foundPid = 0;

    if (Process32FirstW(hSnap, &pe))
    {
        do
        {
            if (_wcsicmp(pe.szExeFile, procName) == 0)
            {
                foundPid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(hSnap, &pe));
    }
    CloseHandle(hSnap);
    return foundPid;
}

bool WaitForModuleXign(Process& proc, const wchar_t* modName, DWORD timeoutMs)
{
    auto start = std::chrono::steady_clock::now();
    DWORD lastLoggedSec = 0;

    while (true)
    {
        auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start).count();

        // LdrList once; PEB gizliyse/x3 listede degilse Sections taramasi
        // (PID 13604 kaniti: x3.xem @ 0x68D50000 yalnizca Sections'ta gorundu)
        auto mod = proc.modules().GetModule(modName);
        if (!mod)
            mod = proc.modules().GetModule(modName, Sections);

        if (mod)
        {
            InternalLog(L"[+] '%s' modulu bellekte yakalandi! Taban Adresi: 0x%p, Boyut: 0x%X (%lld ms sonra)",
                modName, (void*)mod->baseAddress, mod->size, elapsedMs);
            return true;
        }

        if (elapsedMs > (long long)timeoutMs)
        {
            InternalLog(L"[!] '%s' modulu icin zaman asimi doldu (%lu ms).", modName, timeoutMs);
            return false;
        }

        DWORD currentSec = static_cast<DWORD>(elapsedMs / 1000);
        if (currentSec != lastLoggedSec && currentSec > 0 && (currentSec % 2 == 0))
        {
            lastLoggedSec = currentSec;
            InternalLog(L"[*] '%s' bekleniyor... (Gecen sure: %lu sn / %lu sn)", modName, currentSec, timeoutMs / 1000);
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(300));
    }
}

// ============================================================================
// F5 instrumentasyonu: suspend/resume pencere süreleri loglanır.
// ============================================================================
static std::chrono::steady_clock::time_point g_suspendStart{};
static bool g_suspendActive = false;

bool SuspendProcessXign(Process& proc)
{
    static auto NtSuspendProcess = (NTSTATUS(NTAPI*)(HANDLE))GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "NtSuspendProcess");
    if (!NtSuspendProcess)
    {
        InternalLog(L"[-] NtSuspendProcess adresi ntdll.dll icinde bulunamadi!");
        return false;
    }

    NTSTATUS status = NtSuspendProcess(proc.core().handle());
    if (NT_SUCCESS(status))
    {
        g_suspendActive = true;
        g_suspendStart = std::chrono::steady_clock::now();
        InternalLog(L"[+] NtSuspendProcess basarili. Surec donduruldu.");
        return true;
    }

    InternalLog(L"[-] NtSuspendProcess basarisiz (STATUS: 0x%08X)!", status);
    return false;
}

bool ResumeProcessXign(Process& proc)
{
    static auto NtResumeProcess = (NTSTATUS(NTAPI*)(HANDLE))GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "NtResumeProcess");
    if (!NtResumeProcess)
    {
        InternalLog(L"[-] NtResumeProcess adresi ntdll.dll icinde bulunamadi!");
        return false;
    }

    NTSTATUS status = NtResumeProcess(proc.core().handle());
    if (NT_SUCCESS(status))
    {
        if (g_suspendActive)
        {
            auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - g_suspendStart).count();
            g_suspendActive = false;
            InternalLog(L"[+] NtResumeProcess basarili. Suspend penceresi: %lld ms", (long long)ms);
        }
        else
        {
            InternalLog(L"[+] NtResumeProcess basarili.");
        }
        return true;
    }

    InternalLog(L"[-] NtResumeProcess basarisiz (STATUS: 0x%08X)!", status);
    return false;
}

// ============================================================================
// XignCode heartbeat thread bypass (user-mode, driversiz)
//
// x3.xem periyodik bütünlük taramasını kendi thread'leri üzerinde koşar.
// Start address'leri x3.xem aralığında olan thread'ler (Thread32First/Next +
// NtQueryInformationThread class 9) NtSuspendThread ile dondurulur → map
// penceresi heartbeat'siz geçer → resume.
//
// Not — NtSuspendProcess'ten farkı: process suspend tüm thread'leri (game
// thread'leri dahil) dondurur; heartbeat freeze SADECE xign thread'lerini
// durdurur, oyun akışı devam eder. Watchdog riski düşük çünkü pencere ~50ms.
//
// Resume'te ref-count dikkati: NtSuspendThread her çağrıda count++ eder;
// Suspend'de döndürülen count değeriyle resume edilir (1 kez NtResumeThread
// 2 kere NtSuspendThread'e denk gelirse count yanlış olur → her TID için
// suspend-count saklanır, resume'da o kadar kez NtResumeThread çağrılır).
// ============================================================================
namespace
{
    // winternl.h'de olmayan enum — Windows SDK'da da tanımlı değil (yalnızca
    // wdm.h / PSDK içi). 9 = ThreadQuerySetWin32StartAddress.
    enum : int { XIGN_ThreadQuerySetWin32StartAddress = 9 };

    using FnNtQueryInformationThread = NTSTATUS(NTAPI*)(
        HANDLE, int, PVOID, ULONG, PULONG);
    using FnNtSuspendThread = NTSTATUS(NTAPI*)(HANDLE, PULONG);
    using FnNtResumeThread = NTSTATUS(NTAPI*)(HANDLE, PULONG);

    struct XignThreadEntry
    {
        HANDLE hThread;
        ULONG  SuspendCount;
    };
    std::vector<XignThreadEntry> g_xignThreads;   // resume için
}

XignThreads SuspendXignThreads(blackbone::Process& proc, uintptr_t x3base, uintptr_t x3size)
{
    XignThreads xt;
    g_xignThreads.clear();

    if (!x3base)
    {
        DiagLog(L"[-] HB: x3.xem base yok — heartbeat freeze atlandi.");
        return xt;
    }

    static auto NtQueryInformationThread = (FnNtQueryInformationThread)GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread");
    static auto NtSuspendThread = (FnNtSuspendThread)GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "NtSuspendThread");
    if (!NtQueryInformationThread || !NtSuspendThread)
    {
        DiagLog(L"[-] HB: NtQueryInformationThread/NtSuspendThread bulunamadi.");
        return xt;
    }

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hSnap == INVALID_HANDLE_VALUE)
    {
        DiagLog(L"[-] HB: Thread32Snapshot basarisiz (err=%lu).", GetLastError());
        return xt;
    }

    THREADENTRY32 te = { sizeof(te) };
    bool snapOk = Thread32First(hSnap, &te);
    while (snapOk)
    {
        if (te.th32OwnerProcessID == GetCurrentProcessId() ||
            te.th32OwnerProcessID == proc.core().pid())
        {
            // Hedef process'in thread'i (proc.core().pid() esas; GetCurrentProcessId
            // sleeper testinde kendisi olabilir)
            HANDLE hT = OpenThread(THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION,
                                   FALSE, te.th32ThreadID);
            if (hT)
            {
                uintptr_t startAddr = 0;
                if (NT_SUCCESS(NtQueryInformationThread(hT, XIGN_ThreadQuerySetWin32StartAddress,
                                                        &startAddr, sizeof(startAddr), nullptr)))
                {
                    if (startAddr >= x3base && startAddr < x3base + x3size)
                    {
                        ULONG count = 0;
                        NTSTATUS st = NtSuspendThread(hT, &count);
                        if (NT_SUCCESS(st))
                        {
                            xt.Tids.push_back(te.th32ThreadID);
                            g_xignThreads.push_back({ hT, count });
                            xt.Suspended++;
                            DiagLog(L"[+] HB: thread TID=%lu start=0x%p donduruldu (count=%lu).",
                                te.th32ThreadID, (void*)startAddr, count);
                        }
                        else
                        {
                            DiagLog(L"[!] HB: TID=%lu suspend fail (0x%08X).",
                                te.th32ThreadID, st);
                            CloseHandle(hT);
                            continue;
                        }
                    }
                    else CloseHandle(hT);
                }
                else CloseHandle(hT);
            }
        }
        snapOk = Thread32Next(hSnap, &te);
    }
    CloseHandle(hSnap);

    DiagLog(L"[*] HB: heartbeat freeze tamam — %d thread donduruldu "
            "(x3.xem 0x%p..0x%p).", xt.Suspended, (void*)x3base, (void*)(x3base + x3size));
    InternalLog(L"[*] HB: %d xign thread donduruldu.", xt.Suspended);
    return xt;
}

void ResumeXignThreads(blackbone::Process& proc, const XignThreads& xt)
{
    (void)proc;
    static auto NtResumeThread = (FnNtResumeThread)GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "NtResumeThread");
    if (!NtResumeThread)
    {
        DiagLog(L"[-] HB: NtResumeThread bulunamadi — TID'ler elle resume edilmeli!");
        return;
    }

    int resumed = 0;
    for (auto& e : g_xignThreads)
    {
        for (ULONG i = 0; i < e.SuspendCount; ++i)
            NtResumeThread(e.hThread, nullptr);
        CloseHandle(e.hThread);
        resumed++;
    }
    DiagLog(L"[+] HB: %d thread resume edildi.", resumed);
    InternalLog(L"[+] HB: %d xign thread resume edildi.", resumed);
    g_xignThreads.clear();
}

// ============================================================================
// F4 fix: hedef bitness tespiti + bitness-bazlı PEB ofsetleri
// ============================================================================
TargetBitness DetectTargetBitness(HANDLE processHandle)
{
    // Önce IsWow64Process2 (Win10+): processMachine == I386 → 32-bit hedef
    using FnWow64Process2 = BOOL(WINAPI*)(HANDLE, USHORT*, USHORT*);
    static auto pWow64Process2 = (FnWow64Process2)GetProcAddress(
        GetModuleHandleW(L"kernel32.dll"), "IsWow64Process2");

    if (pWow64Process2)
    {
        USHORT procMachine = 0, nativeMachine = 0;
        if (pWow64Process2(processHandle, &procMachine, &nativeMachine))
        {
            if (nativeMachine == 0 || nativeMachine == IMAGE_FILE_MACHINE_AMD64)
            {
                // 64-bit OS
                return procMachine == IMAGE_FILE_MACHINE_I386 ? TargetBitness::X86
                                                              : TargetBitness::X64;
            }
            return TargetBitness::X86; // 32-bit OS → her şey x86
        }
    }

    // Fallback: IsWow64Process (yalnızca x64 OS'tan çağrılabilirdi; eski yol)
    using FnWow64Process = BOOL(WINAPI*)(HANDLE, BOOL*);
    static auto pWow64Process = (FnWow64Process)GetProcAddress(
        GetModuleHandleW(L"kernel32.dll"), "IsWow64Process");
    if (pWow64Process)
    {
        BOOL isWow = FALSE;
        if (pWow64Process(processHandle, &isWow))
            return isWow ? TargetBitness::X86 : TargetBitness::X64;
    }

    // Hiçbiri yok: injector x86 ise hedefi x86 varsay (KO istemcisi 32-bit)
#ifdef _WIN64
    return TargetBitness::X64;
#else
    return TargetBitness::X86;
#endif
}

namespace
{
    struct LdrOffsets
    {
        DWORD PebLdr;              // PEB -> Ldr
        DWORD ListHead[3];         // InLoadOrder / InMemoryOrder / InInitializationOrder
        DWORD EntryLink[3];        // entry içindeki karşılıkları
        DWORD DllBase;             // LDR_DATA_TABLE_ENTRY -> DllBase
        DWORD BaseDllName;         // LDR_DATA_TABLE_ENTRY -> BaseDllName (UNICODE_STRING)
        DWORD PtrSize;
    };

    constexpr LdrOffsets OffsetsX86 = {
        0x0C, { 0x0C, 0x14, 0x1C }, { 0x00, 0x08, 0x10 }, 0x18, 0x2C, 4
    };

    constexpr LdrOffsets OffsetsX64 = {
        0x18, { 0x10, 0x20, 0x30 }, { 0x00, 0x10, 0x20 }, 0x30, 0x58, 8
    };
}

bool RemoteUnlinkModule(Process& proc, uintptr_t modBase, const wchar_t* nameTag)
{
    if (!modBase)
    {
        InternalLog(L"[!] RemoteUnlinkModule: Gecersiz base address (0x0).");
        return false;
    }

    const LdrOffsets off = DetectTargetBitness(proc.core().handle()) == TargetBitness::X86
                               ? OffsetsX86 : OffsetsX64;

    InternalLog(L"[*] RemoteUnlinkModule: hedef %s, PEB.Ldr +0x%X, DllBase +0x%X",
        DetectTargetBitness(proc.core().handle()) == TargetBitness::X86 ? L"x86" : L"x64",
        off.PebLdr, off.DllBase);

    PROCESS_BASIC_INFORMATION pbi = {};
    ULONG rl = 0;
    static auto NtQIP = (NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG))GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");

    if (!NtQIP || NtQIP(proc.core().handle(), 0, &pbi, sizeof(pbi), &rl) != 0 || !pbi.PebBaseAddress)
    {
        InternalLog(L"[-] RemoteUnlinkModule: NtQueryInformationProcess basarisiz.");
        return false;
    }

    uintptr_t peb = reinterpret_cast<uintptr_t>(pbi.PebBaseAddress);
    uintptr_t ldrPtr = 0;
    SIZE_T rd = 0;

    if (!ReadProcessMemory(proc.core().handle(), (LPCVOID)(peb + off.PebLdr), &ldrPtr, sizeof(ldrPtr), &rd) || !ldrPtr)
    {
        InternalLog(L"[-] RemoteUnlinkModule: PEB_LDR_DATA okunamadi.");
        return false;
    }

    InternalLog(L"[*] Remote PEB taraniyor (PEB: 0x%p, Ldr: 0x%p, Hedef Base: 0x%p)...",
        (void*)peb, (void*)ldrPtr, (void*)modBase);

    bool any = false;
    for (int li = 0; li < 3; ++li)
    {
        uintptr_t listHead = ldrPtr + off.ListHead[li];
        uintptr_t current = 0;

        if (!ReadProcessMemory(proc.core().handle(), (LPCVOID)listHead, &current, sizeof(current), &rd) || !current)
            continue;

        int guard = 0;
        while (current != listHead && current != 0 && guard++ < 512)
        {
            uintptr_t entryBase = current - off.EntryLink[li];

            uintptr_t readBase = 0;
            if (!ReadProcessMemory(proc.core().handle(), (LPCVOID)(entryBase + off.DllBase),
                                   &readBase, sizeof(readBase), &rd))
                break;

            if (readBase == modBase)
            {
                uintptr_t flink = 0, blink = 0;
                ReadProcessMemory(proc.core().handle(), (LPCVOID)(current + 0), &flink, sizeof(flink), &rd);
                ReadProcessMemory(proc.core().handle(), (LPCVOID)(current + off.PtrSize), &blink, sizeof(blink), &rd);

                SIZE_T bw = 0;
                WriteProcessMemory(proc.core().handle(), (LPVOID)(blink + 0), &flink, sizeof(flink), &bw);
                WriteProcessMemory(proc.core().handle(), (LPVOID)(flink + off.PtrSize), &blink, sizeof(blink), &bw);

                std::vector<uint8_t> zero(off.PtrSize * 2, 0);
                WriteProcessMemory(proc.core().handle(), (LPVOID)current, zero.data(), zero.size(), &bw);

                any = true;
                InternalLog(L"    [+] Liste[%d] (base 0x%p) uzerinden '%s' (0x%p) unlinked.",
                    li, (void*)entryBase, nameTag, (void*)modBase);
                break;
            }

            if (!ReadProcessMemory(proc.core().handle(), (LPCVOID)(current + 0), &current, sizeof(current), &rd))
                break;
        }
    }
    return any;
}

uintptr_t ManualMapDll(Process& proc, const wchar_t* dllPath)
{
    DiagLog(L"[*] ManualMap: Haritalama baslatiliyor (DLL: %s)...", dllPath);

    eLoadFlags flags = eLoadFlags::WipeHeader;
    if (NT_SUCCESS(Driver().EnsureLoaded()))
        flags |= eLoadFlags::HideVAD;
    else
    {
        DiagLog(L"[!] BlackBone driver yok — HideVAD devre disi. VAD'da gorunur olacak (F6).");
        InternalLog(L"[!] BlackBone driver yok — HideVAD devre disi. VAD'da gorunur olacak (F6).");
    }

    // Teşhis: modül cache ön-isıtma — ntdll PEB'de gizliyse Sections/PEHeaders
    // taramasıyla bul (CreateWorkerThread'in GetModule(ntdll, Sections) çağrısı
    // cache'ten bulmalı). Sonuçları diag loguna yaz.
    {
        auto m32 = proc.modules().GetModule(L"ntdll.dll", Sections, mt_mod32);
        auto m64 = proc.modules().GetModule(L"ntdll.dll", Sections, mt_mod64);
        DiagLog(L"[*] Pre-warm ntdll: mod32=%s mod64=%s",
            m32 ? (L"0x" + std::to_wstring((uint64_t)m32->baseAddress)).c_str() : L"YOK",
            m64 ? (L"0x" + std::to_wstring((uint64_t)m64->baseAddress)).c_str() : L"YOK");
        if (!m32)
        {
            auto m32ph = proc.modules().GetModule(L"ntdll.dll", PEHeaders, mt_mod32);
            DiagLog(L"[*] Pre-warm ntdll PEHeaders mod32: %s",
                m32ph ? (L"0x" + std::to_wstring((uint64_t)m32ph->baseAddress)).c_str() : L"YOK");
        }
    }

    auto t0 = std::chrono::steady_clock::now();
    auto image = proc.mmap().MapImage(dllPath, flags);
    auto t1 = std::chrono::steady_clock::now();
    auto mapMs = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();

    if (!image)
    {
        DiagLog(L"[-] MapImage basarisiz! NTSTATUS: 0x%08X (%lld ms)",
            image.status, (long long)mapMs);
        DiagLog(L"[-] Aciklama: %s", Utils::GetErrorDescription(image.status).c_str());
        InternalLog(L"[-] MapImage basarisiz! NTSTATUS: 0x%08X (detay: C:\\ko_diag.log)", image.status);
        return 0;
    }

    auto modInfo = image.result();
    uintptr_t base = static_cast<uintptr_t>(modInfo->baseAddress);
    DiagLog(L"[+] Manual Map tamamlandi. Base: 0x%p, Boyut: 0x%X (%lld ms)",
        (void*)base, modInfo->size, (long long)mapMs);
    InternalLog(L"[+] Manual Map tamamlandi. Base: 0x%p, Boyut: 0x%X (%lld ms)",
        (void*)base, modInfo->size, (long long)mapMs);

    return base;
}

// ============================================================================
// Bellekten map (SkySeal): düz PE diskte değil — unseal edilmiş buffer map'lenir
// ============================================================================
uintptr_t ManualMapDllBuffer(Process& proc, const void* image, size_t size)
{
    DiagLog(L"[*] ManualMap: bellekten haritalama (boyut: 0x%X)...", (unsigned)size);

    eLoadFlags flags = eLoadFlags::WipeHeader;
    if (NT_SUCCESS(Driver().EnsureLoaded()))
        flags |= eLoadFlags::HideVAD;
    else
    {
        DiagLog(L"[!] BlackBone driver yok — HideVAD devre disi. VAD'da gorunur olacak (F6).");
        InternalLog(L"[!] BlackBone driver yok — HideVAD devre disi. VAD'da gorunur olacak (F6).");
    }

    auto t0 = std::chrono::steady_clock::now();
    // asImage=false: buffer normal PE layout'ta (section'lar değil, disk imajı)
    auto image_res = proc.mmap().MapImage(size, const_cast<void*>(image), false, flags);
    auto t1 = std::chrono::steady_clock::now();
    auto mapMs = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();

    if (!image_res)
    {
        DiagLog(L"[-] MapImage(buffer) basarisiz! NTSTATUS: 0x%08X (%lld ms)",
            image_res.status, (long long)mapMs);
        DiagLog(L"[-] Aciklama: %s", Utils::GetErrorDescription(image_res.status).c_str());
        InternalLog(L"[-] MapImage(buffer) basarisiz! NTSTATUS: 0x%08X (detay: C:\\ko_diag.log)", image_res.status);
        return 0;
    }

    auto modInfo = image_res.result();
    uintptr_t base = static_cast<uintptr_t>(modInfo->baseAddress);
    DiagLog(L"[+] Manual Map (bellek) tamamlandi. Base: 0x%p, Boyut: 0x%X (%lld ms)",
        (void*)base, modInfo->size, (long long)mapMs);
    InternalLog(L"[+] Manual Map (bellek) tamamlandi. Base: 0x%p, Boyut: 0x%X (%lld ms)",
        (void*)base, modInfo->size, (long long)mapMs);

    return base;
}

// ============================================================================
// Verify harness
// ============================================================================
namespace
{
    // C) BlackBone'dan bağımsız manuel Ldr yürüyüşü
    bool ManualLdrContains(Process& proc, const wchar_t* name, TargetBitness bits)
    {
        const LdrOffsets off = bits == TargetBitness::X86 ? OffsetsX86 : OffsetsX64;
        HANDLE h = proc.core().handle();
        SIZE_T rd = 0;

        PROCESS_BASIC_INFORMATION pbi = {};
        ULONG rl = 0;
        static auto NtQIP = (NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG))GetProcAddress(
            GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
        if (!NtQIP || NtQIP(h, 0, &pbi, sizeof(pbi), &rl) != 0 || !pbi.PebBaseAddress)
            return false;

        uintptr_t peb = reinterpret_cast<uintptr_t>(pbi.PebBaseAddress);
        uintptr_t ldrPtr = 0;
        if (!ReadProcessMemory(h, (LPCVOID)(peb + off.PebLdr), &ldrPtr, sizeof(ldrPtr), &rd) || !ldrPtr)
            return false;

        uintptr_t listHead = ldrPtr + off.ListHead[0]; // InLoadOrder yeterli
        uintptr_t current = 0;
        if (!ReadProcessMemory(h, (LPCVOID)listHead, &current, sizeof(current), &rd))
            return false;

        int guard = 0;
        while (current != listHead && current != 0 && guard++ < 1024)
        {
            uintptr_t entry = current - off.EntryLink[0];

            UNICODE_STRING baseName = {};
            if (ReadProcessMemory(h, (LPCVOID)(entry + off.BaseDllName),
                                  &baseName, sizeof(baseName), &rd))
            {
                if (baseName.Length && baseName.Length <= 512 && baseName.Buffer)
                {
                    std::vector<wchar_t> buf(baseName.Length / sizeof(wchar_t) + 1, 0);
                    if (ReadProcessMemory(h, baseName.Buffer, buf.data(), baseName.Length, &rd))
                    {
                        if (_wcsicmp(buf.data(), name) == 0)
                            return true;
                    }
                }
            }

            if (!ReadProcessMemory(h, (LPCVOID)current, &current, sizeof(current), &rd))
                break;
        }
        return false;
    }

    // B) Toolhelp snapshot (OS'un hedef PEB'ini okuduğu bağımsız kaynak)
    bool ToolhelpContains(DWORD pid, const wchar_t* name)
    {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (snap == INVALID_HANDLE_VALUE) return false;

        MODULEENTRY32W me = { sizeof(me) };
        bool found = false;
        if (Module32FirstW(snap, &me))
        {
            do
            {
                if (_wcsicmp(me.szModule, name) == 0) { found = true; break; }
            } while (Module32NextW(snap, &me));
        }
        CloseHandle(snap);
        return found;
    }

    // D) VAD taraması: executable region'larda MZ/PE imzası (VirtualQueryEx tabanlı;
    //    bu BlackBone sürümünde VAD enumerasyon API'si yok)
    void VadScan(HANDLE hProc, uintptr_t mappedBase, VerifyReport& report)
    {
        MEMORY_BASIC_INFORMATION mbi = {};
        uintptr_t addr = 0;

        while (VirtualQueryEx(hProc, (LPCVOID)addr, &mbi, sizeof(mbi)) == sizeof(mbi))
        {
            uintptr_t regionBase = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
            uintptr_t next = regionBase + mbi.RegionSize;

            bool exec = (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ |
                                        PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;

            if (exec && mbi.RegionSize >= 0x1000)
            {
                if (mappedBase && mappedBase >= regionBase && mappedBase < next)
                {
                    report.VadMappedRegionFound = true;
                    report.VadHitBase = regionBase;
                    return;
                }

                // MZ + PE imzası kontrolü (sadece makul boyutlu region'lar)
                if (mbi.RegionSize <= 64u * 1024u * 1024u)
                {
                    uint8_t head[0x400] = {};
                    SIZE_T rd = 0;
                    if (ReadProcessMemory(hProc, (LPCVOID)regionBase, head, sizeof(head), &rd) &&
                        rd >= 0x40 && head[0] == 'M' && head[1] == 'Z')
                    {
                        uint32_t lfanew = *reinterpret_cast<uint32_t*>(&head[0x3C]);
                        if (lfanew + 4 < sizeof(head) &&
                            std::memcmp(&head[lfanew], "PE\0\0", 4) == 0)
                        {
                            report.VadPeSignatureFound = true;
                            report.VadHitBase = regionBase;
                            return;
                        }
                    }
                }
            }

            if (next <= addr) break;
            addr = next;
        }
    }

    void WriteJsonReport(DWORD pid, const VerifyOptions& opts, VerifyReport& rep, TargetBitness bits)
    {
        std::wstring path = opts.ReportPath;
        if (path.empty())
        {
            wchar_t tmp[MAX_PATH] = {};
            GetTempPathW(MAX_PATH, tmp);
            path = std::wstring(tmp) + L"ko_verify_report.json";
        }

        // Not: "ccs=UTF-8" akışına fprintf (char) yazmak UCRT'de invalid-parameter
        // → __fastfail(0xC0000409) ile patlıyor (validate_stream_is_ansi_if_required).
        // Çözüm: JSON'u wide buffer'da kur, UTF-8'e çevir, binary modda fwrite.
        wchar_t json[4096] = {};
        swprintf(json, _countof(json),
            L"{\n"
            L"  \"pid\": %lu,\n"
            L"  \"targetBitness\": \"%s\",\n"
            L"  \"payloadName\": \"%ls\",\n"
            L"  \"mappedBase\": \"0x%llX\",\n"
            L"  \"peb_sources\": {\n"
            L"    \"blackbone_modules\": %s,\n"
            L"    \"toolhelp_snapshot\": %s,\n"
            L"    \"manual_ldr_walk\": %s\n"
            L"  },\n"
            L"  \"vad\": { \"pe_signature_found\": %s, \"mapped_region_found\": %s, \"hit_base\": \"0x%llX\" },\n"
            L"  \"liveness\": { \"alive\": %s, \"mapped_base_readable\": %s },\n"
            L"  \"payload_hidden_from_peb\": %s,\n"
            L"  \"verdict\": \"%s\"\n"
            L"}\n",
            pid,
            bits == TargetBitness::X86 ? L"x86" : L"x64",
            opts.PayloadName.c_str(),
            (unsigned long long)opts.MappedBase,
            rep.InBlackBoneModules ? L"true" : L"false",
            rep.InToolhelpSnapshot ? L"true" : L"false",
            rep.InManualLdrWalk ? L"true" : L"false",
            rep.VadPeSignatureFound ? L"true" : L"false",
            rep.VadMappedRegionFound ? L"true" : L"false",
            (unsigned long long)rep.VadHitBase,
            rep.ProcessAlive ? L"true" : L"false",
            rep.MappedBaseReadable ? L"true" : L"false",
            rep.PayloadHidden ? L"true" : L"false",
            (rep.PayloadHidden && !rep.VadPeSignatureFound) ? L"PASS"
                : rep.PayloadHidden ? L"PARTIAL (PEB temiz, VAD izi var)"
                : L"FAIL (PEB'de gorunur)");

        int utf8Len = WideCharToMultiByte(CP_UTF8, 0, json, -1, nullptr, 0, nullptr, nullptr);
        if (utf8Len <= 0) return;

        std::string utf8(static_cast<size_t>(utf8Len), '\0');
        WideCharToMultiByte(CP_UTF8, 0, json, -1, utf8.data(), utf8Len, nullptr, nullptr);

        FILE* f = nullptr;
        _wfopen_s(&f, path.c_str(), L"wb");
        if (!f) return;
        fwrite(utf8.data(), 1, utf8.size(), f);
        fclose(f);
        rep.ReportFilePath = path;
    }
}

bool VerifyTargetProcess(Process& proc, const VerifyOptions& opts, VerifyReport& report)
{
    auto bits = DetectTargetBitness(proc.core().handle());
    auto name = opts.PayloadName.empty() ? L"payload.dll" : opts.PayloadName.c_str();
    DWORD pid = proc.core().pid();

    InternalLog(L"[*] VERIFY basladi (PID: %lu, bitness: %s, payload: %s)",
        pid, bits == TargetBitness::X86 ? L"x86" : L"x64", name);

    // A) BlackBone module list
    report.InBlackBoneModules = proc.modules().GetModule(name) != nullptr;

    // B) Toolhelp
    report.InToolhelpSnapshot = ToolhelpContains(pid, name);

    // C) Manuel Ldr
    report.InManualLdrWalk = ManualLdrContains(proc, name, bits);

    // D) VAD
    VadScan(proc.core().handle(), opts.MappedBase, report);

    // Canlılık
    {
        HANDLE hProbe = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (hProbe)
        {
            DWORD code = 0;
            report.ProcessAlive = GetExitCodeProcess(hProbe, &code) && code == STILL_ACTIVE;
            CloseHandle(hProbe);
        }

        if (opts.MappedBase)
        {
            uint16_t magic = 0;
            SIZE_T rd = 0;
            report.MappedBaseReadable = ReadProcessMemory(proc.core().handle(),
                (LPCVOID)opts.MappedBase, &magic, 2, &rd) && rd == 2;
        }
    }

    report.PayloadHidden = !report.InBlackBoneModules && !report.InToolhelpSnapshot &&
                           !report.InManualLdrWalk;

    InternalLog(L"[*] A) BlackBone modulleri : %s", report.InBlackBoneModules ? L"VAR" : L"yok");
    InternalLog(L"[*] B) Toolhelp snapshot   : %s", report.InToolhelpSnapshot ? L"VAR" : L"yok");
    InternalLog(L"[*] C) Manuel Ldr yuruyusu : %s", report.InManualLdrWalk ? L"VAR" : L"yok");
    InternalLog(L"[*] D) VAD PE imzasi       : %s", report.VadPeSignatureFound ? L"VAR" : L"yok");
    InternalLog(L"[*] D2) VAD mapped region  : %s%s",
        report.VadMappedRegionFound ? L"VAR @ 0x" : L"yok",
        report.VadMappedRegionFound ? L"" : L"");
    if (report.VadMappedRegionFound || report.VadPeSignatureFound)
        InternalLog(L"    VAD hit base: 0x%p", (void*)report.VadHitBase);
    InternalLog(L"[*] Canlilik: %s, MappedBase okunabilir: %s",
        report.ProcessAlive ? L"EVET" : L"HAYIR",
        report.MappedBaseReadable ? L"EVET" : L"HAYIR/bilinmiyor");

    WriteJsonReport(pid, opts, report, bits);
    InternalLog(L"[+] Rapor: %s", report.ReportFilePath.c_str());

    // Verdict: gizlilik + (biliniyorsa) mapped region varlığı + okunabilirlik
    const wchar_t* verdict;
    if (!report.PayloadHidden)
        verdict = L"FAIL (PEB'de gorunur)";
    else if (opts.MappedBase && !report.VadMappedRegionFound)
        verdict = L"SUSPICIOUS (PEB'de yok ama VAD region'i da yok — map kaybolmus?)";
    else if (opts.MappedBase && !report.MappedBaseReadable)
        verdict = L"PARTIAL (region var ama okunamiyor — trim/unload supheli)";
    else if (!report.VadPeSignatureFound && (report.VadMappedRegionFound || !opts.MappedBase))
        verdict = L"PASS (PEB temiz, VAD'de PE imzasi yok)";
    else
        verdict = L"PARTIAL (PEB temiz, VAD izi var)";
    InternalLog(L"[*] VERDICT: %s", verdict);

    return report.PayloadHidden;
}