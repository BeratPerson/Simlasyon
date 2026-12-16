#include "XignProcessController.hpp"
#include "ManualMapXign.h"
#include "SkySeal.hpp"
#include "BlackBone/Process/Process.h"
#include "BlackBone/ManualMap/MMap.h"
#include "BlackBone/DriverControl/DriverControl.h"
#include "kernel/XignDriverInterface.hpp"
#include <windows.h>
#include <cstdarg>
#include <cstdio>
#include <thread>
#include <chrono>
#include <tlhelp32.h>

using namespace blackbone;

namespace XignSamples
{
    XignProcessController::XignProcessController(std::shared_ptr<Xign::IDriverClient> driverClient)
        : m_driverClient(std::move(driverClient))
    {
        if (!m_driverClient)
        {
            m_driverClient = std::make_shared<Xign::Xhunter2Driver>();
        }
    }

    XignProcessController::~XignProcessController()
    {
        ShutdownDriver();
    }

    void XignProcessController::SetLogCallback(LogCallback callback)
    {
        m_logCallback = std::move(callback);
    }

    void XignProcessController::SetDriverClient(std::shared_ptr<Xign::IDriverClient> driverClient)
    {
        m_driverClient = std::move(driverClient);
    }

    std::shared_ptr<Xign::IDriverClient> XignProcessController::GetDriverClient() const
    {
        return m_driverClient;
    }

    void XignProcessController::SetTraceCallback(TraceCallback callback)
    {
        m_traceCallback = std::move(callback);
    }

    // Xhunter2Driver ise opcode trace'i bağla (her çağrıda idempotent yeniden
    // kurulum). Options gate callback içinde uygulanır — trace callback'i
    // driver'a koşulsuz bağlı kalır, karar SetOptions ile anında değişebilir.
    // F2 race teşhisi: trace ayrıca dosyaya da yazılır (C:\ko_driver_trace.log)
    // çünkü UI log callback'i worker thread'lerden çağrıldığında thread-safe değil.
    void XignProcessController::AttachTraceIfNeeded()
    {
        if (m_traceAttached) return;

        auto drv = std::dynamic_pointer_cast<Xign::Xhunter2Driver>(m_driverClient);
        if (!drv) return;

        drv->SetTraceCallback([this](const Xign::Xhunter2Driver::CommandTrace& tr) {
            if (!m_options.TraceDriverCommands) return;

            Log(L"    [TRACE] op=%-4u st=%-6d val=0x%llX %s%s (%.1f ms)",
                tr.opcode, tr.status, (unsigned long long)tr.value,
                tr.transportOk ? "ok " : "ERR",
                tr.responseLooksEmpty ? "EMPTY" : "resp",
                tr.elapsedMs);

            // File-sink
            static FILE* f = nullptr;
            if (!f) _wfopen_s(&f, L"C:\\ko_driver_trace.log", L"a, ccs=UTF-8");
            if (f)
            {
                fwprintf(f, L"    [DRV] opcode=%lu ok=%d status=%d value=0x%llX empty=%d %.1fms\n",
                    tr.opcode, tr.transportOk ? 1 : 0, tr.status,
                    (unsigned long long)tr.value, tr.responseLooksEmpty ? 1 : 0,
                    tr.elapsedMs);
            }

            if (m_traceCallback)
            {
                DriverCommandTrace dt{ tr.opcode, tr.status, tr.value,
                                       tr.transportOk, tr.responseLooksEmpty, tr.elapsedMs };
                m_traceCallback(dt);
            }
        });

        m_traceAttached = true;
    }

    void XignProcessController::Log(const wchar_t* fmt, ...)
    {
        if (!m_logCallback) return;
        wchar_t buf[2048] = {};
        va_list args;
        va_start(args, fmt);
        _vsnwprintf_s(buf, _countof(buf), _TRUNCATE, fmt, args);
        va_end(args);
        m_logCallback(buf);
    }

    bool XignProcessController::InitializeDriver(const std::vector<uint8_t>& wbmfBytes, const std::wstring& deviceName)
    {
        if (!m_driverClient) return false;
        Log(L"[*] Initializing driver interface...");
        bool ok = m_driverClient->Open(wbmfBytes, deviceName);
        if (ok)
        {
            Log(L"[+] Driver interface initialized successfully.");
        }
        else
        {
            Log(L"[-] Driver initialization failed or bypassed by environment.");
        }
        return ok;
    }

    void XignProcessController::ShutdownDriver()
    {
        if (m_driverClient && m_driverClient->IsReady())
        {
            Log(L"[*] Shutting down driver interface...");
            m_driverClient->Close();
            Log(L"[+] Driver interface closed.");
        }
    }

    bool XignProcessController::IsDriverReady() const
    {
        return m_driverClient && m_driverClient->IsReady();
    }

    InjectionResult XignProcessController::ExecuteInjection(uint32_t pid, const std::wstring& dllPath)
    {
        InjectionResult result;
        result.FailedStep = InjectionStep::ValidatingInputs;

        auto totalStart = std::chrono::steady_clock::now();

        // Step 1: Validate file path
        std::wstring absDllPath = dllPath;
        wchar_t pathBuf[MAX_PATH] = {};
        DWORD pathLen = GetFullPathNameW(dllPath.c_str(), MAX_PATH, pathBuf, nullptr);
        if (pathLen && pathLen < MAX_PATH)
        {
            absDllPath = pathBuf;
        }

        DWORD attr = GetFileAttributesW(absDllPath.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES)
        {
            result.LastWin32Error = GetLastError();
            result.StatusMessage = L"Target DLL file not found: " + absDllPath;
            Log(L"[-] %s", result.StatusMessage.c_str());
            return result;
        }

        Log(L"==================================================");
        Log(L"[*] ENJEKSIYON ZAMANLAMASI BASLATILDI (PID: %lu)", pid);
        Log(L"[*] Target DLL: %s", absDllPath.c_str());
        Log(L"[*] Options: register=%d unlinkX3=%d suspendForMap=%d selfHide=%d trace=%d",
            m_options.DriverRegister, m_options.UnlinkX3, m_options.SuspendForMap,
            m_options.PayloadSelfHide, m_options.TraceDriverCommands);

        AttachTraceIfNeeded();

        // Step 2: Driver registration if active (F1: PID artık pakete konuyor)
        if (m_options.DriverRegister && IsDriverReady())
        {
            result.FailedStep = InjectionStep::DriverRegistration;
            Log(L"[*] Registering PID with driver gate...");

            if (m_driverClient->RegisterProcess(pid))
            {
                Log(L"[+] Driver PID registration succeeded.");
            }
            else
            {
                Log(L"[!] Driver PID registration returned non-success; proceeding with standard pipeline.");
            }
        }
        else if (m_options.DriverRegister)
        {
            Log(L"[*] Driver gate not ready (no device); skipping register (E4 baseline).");
        }

        // Step 3: Attach to process
        result.FailedStep = InjectionStep::AttachingProcess;
        Process proc;
        NTSTATUS attachStatus = proc.Attach(pid);
        if (!NT_SUCCESS(attachStatus))
        {
            result.LastNtStatus = attachStatus;
            result.LastWin32Error = GetLastError();
            result.StatusMessage = L"Failed to attach to target process.";
            Log(L"[-] %s (NTSTATUS: 0x%08X)", result.StatusMessage.c_str(), attachStatus);
            return result;
        }
        Log(L"[+] Attached to process. Handle: 0x%p", proc.core().handle());

        // Step 4: Module timing check
        result.FailedStep = InjectionStep::WaitingAntiCheatModule;
        Log(L"[*] Checking for x3.xem module...");
        bool x3Found = WaitForModuleXign(proc, L"x3.xem", m_options.X3ModuleTimeoutMs);
        uintptr_t x3base = 0;
        if (x3Found)
        {
            auto x3mod = proc.modules().GetModule(L"x3.xem");
            if (!x3mod)
                x3mod = proc.modules().GetModule(L"x3.xem", Sections);
            if (x3mod)
            {
                x3base = static_cast<uintptr_t>(x3mod->baseAddress);
                Log(L"[+] Found x3.xem @ 0x%p (size: 0x%X)", (void*)x3mod->baseAddress, x3mod->size);
            }
        }

        // Step 4b: Heartbeat freeze — x3.xem thread'lerini dondur (driversiz
        // user-mode bypass). Map penceresi heartbeat'siz geçer; resume map +
        // unlink sonrası yapılır.
        XignThreads hb;
        if (x3base)
        {
            auto x3mod2 = proc.modules().GetModule(L"x3.xem");
            if (!x3mod2) x3mod2 = proc.modules().GetModule(L"x3.xem", Sections);
            uintptr_t x3size = x3mod2 ? x3mod2->size : 0x540000;   // bilinen boyut fallback
            Log(L"[*] HB: heartbeat freeze deneniyor (x3.xem thread'leri, size=0x%X)...", (unsigned)x3size);
            hb = SuspendXignThreads(proc, x3base, x3size);
        }

        // Step 5: Process synchronization (sadece UnlinkX3 gerekliyse suspend)
        if (m_options.UnlinkX3 && x3Found)
        {
            result.FailedStep = InjectionStep::SuspendingProcess;
            Log(L"[*] Suspending target threads for PEB synchronization...");
            if (!SuspendProcessXign(proc))
            {
                result.StatusMessage = L"Failed to suspend process threads.";
                Log(L"[-] %s", result.StatusMessage.c_str());
                proc.Detach();
                return result;
            }

            result.FailedStep = InjectionStep::UnlinkingPeb;
            RemoteUnlinkModule(proc, x3base, L"x3.xem");

            result.FailedStep = InjectionStep::ResumingProcess;
            Log(L"[*] Resuming process for loader RPC execution...");
            ResumeProcessXign(proc);
        }

        // Step 6: Perform Manual Map
        result.FailedStep = InjectionStep::MappingImage;

        // .kosk → Skycryptor sealed payload: ECIES decapsulate + AES decrypt
        // (bellekte) → MapImage(size, buffer). Düz PE diske hiç inmez.
        uintptr_t mappedBase = 0;
        {
            size_t dot = absDllPath.find_last_of(L'.');
            std::wstring ext = (dot != std::wstring::npos &&
                                dot + 1 > absDllPath.find_last_of(L'\\'))
                                 ? absDllPath.substr(dot) : std::wstring();
            if (_wcsicmp(ext.c_str(), L".kosk") == 0)
            {
                Log(L"[*] Sealed payload (.kosk) — unseal + bellek map...");
                std::vector<uint8_t> plain;
                std::wstring uerr;
                mappedBase = 0;
                if (SkySeal::UnsealFile(absDllPath, plain, uerr))
                {
                    Log(L"[+] Unseal OK: %zu B duz PE (disk artefakti yok)", plain.size());
                    mappedBase = ManualMapDllBuffer(proc, plain.data(), plain.size());
                }
                else
                {
                    result.StatusMessage = L"SkySeal unseal failed: " + uerr;
                    Log(L"[-] %s", result.StatusMessage.c_str());
                }
            }
            else
            {
                Log(L"[*] Executing BlackBone manual map...");
                mappedBase = ManualMapDll(proc, absDllPath.c_str());
            }
        }

        // HB resume: map bitti (başarılı/başarısız fark etmez) — dondurulan
        // xign thread'leri hemen uysun, suspend penceresi kısa kalsın
        if (hb.Suspended > 0)
        {
            Log(L"[*] HB: xign thread'leri resume ediliyor...");
            ResumeXignThreads(proc, hb);
        }

        if (!mappedBase)
        {
            result.StatusMessage = L"ManualMapDll failed to map image.";
            Log(L"[-] %s", result.StatusMessage.c_str());
            proc.Detach();
            return result;
        }

        result.MappedBase = mappedBase;
        Log(L"[+] Image mapped successfully at: 0x%p", (void*)mappedBase);

        // Step 7: Post-mapping cleanup (mapped base PEB'deyse unlink —
        // MapImage Ldr_None ile map ediyorsa zaten PEB'de değildir, no-op)
        if (m_options.PayloadSelfHide)
        {
            result.FailedStep = InjectionStep::PostMappingCleanup;
            std::this_thread::sleep_for(std::chrono::milliseconds(500));

            bool suspended = false;
            if (m_options.SuspendForMap)
                suspended = SuspendProcessXign(proc);

            RemoteUnlinkModule(proc, mappedBase, L"injected.dll");

            if (suspended)
                ResumeProcessXign(proc);
        }

        // Step 8: Detach
        result.FailedStep = InjectionStep::DetachingProcess;
        proc.Detach();
        Log(L"[*] Process detached safely.");

        // Step 9: Post-inject monitoring (xign thread resume verification)
        if (hb.Suspended > 0)
        {
            Log(L"[*] HB: Post-inject thread verification basliyor (3 sn bekleme)...");
            std::this_thread::sleep_for(std::chrono::seconds(3));

            // Hedef process'in thread'lerini tekrar say (xign thread'ler resume oldu mu?)
            int totalThreads = 0;
            int xignThreads = 0;
            HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if (hSnap != INVALID_HANDLE_VALUE)
            {
                THREADENTRY32 te = { sizeof(te) };
                bool snapOk = Thread32First(hSnap, &te);
                while (snapOk)
                {
                    if (te.th32OwnerProcessID == pid)
                    {
                        totalThreads++;

                        // Xign thread mi? (start address x3.xem aralığında mı?)
                        HANDLE hT = OpenThread(THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION,
                                               FALSE, te.th32ThreadID);
                        if (hT)
                        {
                            uintptr_t startAddr = 0;
                            enum : int { XIGN_ThreadQuerySetWin32StartAddress = 9 };
                            using FnNtQueryInformationThread = NTSTATUS(NTAPI*)(HANDLE, int, PVOID, ULONG, PULONG);
                            static auto NtQueryInformationThread = (FnNtQueryInformationThread)GetProcAddress(
                                GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread");
                            if (NtQueryInformationThread &&
                                NT_SUCCESS(NtQueryInformationThread(hT, XIGN_ThreadQuerySetWin32StartAddress,
                                                                    &startAddr, sizeof(startAddr), nullptr)))
                            {
                                if (x3base && startAddr >= x3base && startAddr < x3base + 0x540000)
                                {
                                    xignThreads++;
                                    // Not: Suspend count kontrolü için class 15 (Win10 20H1+)
                                    // veya class 0 (ThreadBasicInformation) kullanılabilir,
                                    // ama şimdilik sadece thread varlığı kanıtlansın.
                                }
                            }
                            CloseHandle(hT);
                        }
                    }
                    snapOk = Thread32Next(hSnap, &te);
                }
                CloseHandle(hSnap);
            }

            Log(L"[*] HB: Post-inject thread durumu: %d total, %d xign-range "
                L"(freeze: %d, resume: %d)",
                totalThreads, xignThreads, hb.Suspended, hb.Suspended);

            if (xignThreads == 0)
            {
                Log(L"[!] HB: !! XIGN THREAD BULUNAMADI — x3.xem base yok veya thread'ler exit etmis");
            }
            else if (xignThreads != (int)hb.Suspended)
            {
                Log(L"[!] HB: !! Thread sayisi eslesmedi (freeze=%d, gorulen=%d) — "
                    L"yeni xign thread spawn olmus olabilir (normal)", hb.Suspended, xignThreads);
            }
            else
            {
                Log(L"[+] HB: Thread sayisi tutarli — resume basarili");
            }
        }

        auto totalMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - totalStart).count();

        result.Success = true;
        result.FailedStep = InjectionStep::Completed;
        result.StatusMessage = L"Injection completed successfully.";
        Log(L"[+] %s (toplam: %lld ms)", result.StatusMessage.c_str(), (long long)totalMs);

        return result;
    }
}