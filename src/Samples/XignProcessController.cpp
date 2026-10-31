#include "XignProcessController.hpp"
#include "ManualMapXign.h"
#include "BlackBone/Process/Process.h"
#include "BlackBone/ManualMap/MMap.h"
#include "BlackBone/DriverControl/DriverControl.h"
#include "kernel/XignDriverInterface.hpp"
#include <windows.h>
#include <cstdarg>
#include <thread>
#include <chrono>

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

        Log(L"[*] Starting injection sequence on PID: %lu", pid);
        Log(L"[*] Target DLL: %s", absDllPath.c_str());

        // Step 2: Driver registration if active
        if (IsDriverReady())
        {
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
        bool x3Found = WaitForModuleXign(proc, L"x3.xem", 5000);
        if (x3Found)
        {
            auto x3mod = proc.modules().GetModule(L"x3.xem");
            if (x3mod)
            {
                Log(L"[+] Found x3.xem @ 0x%p (size: 0x%X)", (void*)x3mod->baseAddress, x3mod->size);
            }
        }

        // Step 5: Process synchronization
        result.FailedStep = InjectionStep::SuspendingProcess;
        Log(L"[*] Suspending target threads for PEB synchronization...");
        if (!SuspendProcessXign(proc))
        {
            result.StatusMessage = L"Failed to suspend process threads.";
            Log(L"[-] %s", result.StatusMessage.c_str());
            proc.Detach();
            return result;
        }

        if (x3Found)
        {
            result.FailedStep = InjectionStep::UnlinkingPeb;
            auto x3mod = proc.modules().GetModule(L"x3.xem");
            if (x3mod)
            {
                uintptr_t x3base = static_cast<uintptr_t>(x3mod->baseAddress);
                RemoteUnlinkModule(proc, x3base, L"x3.xem");
            }
        }

        result.FailedStep = InjectionStep::ResumingProcess;
        Log(L"[*] Resuming process for loader RPC execution...");
        ResumeProcessXign(proc);

        // Step 6: Perform Manual Map
        result.FailedStep = InjectionStep::MappingImage;
        Log(L"[*] Executing BlackBone manual map...");
        uintptr_t mappedBase = ManualMapDll(proc, absDllPath.c_str());
        if (!mappedBase)
        {
            result.StatusMessage = L"ManualMapDll failed to map image.";
            Log(L"[-] %s", result.StatusMessage.c_str());
            proc.Detach();
            return result;
        }

        result.MappedBase = mappedBase;
        Log(L"[+] Image mapped successfully at: 0x%p", (void*)mappedBase);

        // Step 7: Post-mapping cleanup
        result.FailedStep = InjectionStep::PostMappingCleanup;
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
        SuspendProcessXign(proc);
        RemoteUnlinkModule(proc, mappedBase, L"injected.dll");
        ResumeProcessXign(proc);

        // Step 8: Detach
        result.FailedStep = InjectionStep::DetachingProcess;
        proc.Detach();
        Log(L"[*] Process detached safely.");

        result.Success = true;
        result.FailedStep = InjectionStep::Completed;
        result.StatusMessage = L"Injection completed successfully.";
        Log(L"[+] %s", result.StatusMessage.c_str());

        return result;
    }
}
