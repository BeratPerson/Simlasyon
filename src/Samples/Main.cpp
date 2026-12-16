// ============================================================================
// ko_inject — konsol enjektör + verify harness
//
// Kullanım:
//   ko_inject <pid> <dll.yaml>                     → inject et
//   ko_inject <pid> <dll> --verify [mappedBase]    → inject + doğrula
//   ko_inject <pid> --verify-only <dllAdi> [base]  → sadece doğrula
// ============================================================================
#include <Windows.h>
#include <iostream>
#include <string>
#include <thread>
#include <chrono>

#include "BlackBone/Process/Process.h"
#include "ManualMapXign.h"
#include "XignProcessController.hpp"
#include "GameMemory.h"

#pragma comment(lib, "comdlg32.lib")

using namespace blackbone;

static void ConsoleLogRaw(const wchar_t* fmt, ...)
{
    wchar_t buf[2048] = {};
    va_list args;
    va_start(args, fmt);
    vswprintf_s(buf, _countof(buf), fmt, args);
    va_end(args);
    std::wcout << buf << std::endl;
}

int wmain(int argc, wchar_t* argv[])
{
    SetXignLogCallback(ConsoleLogRaw);

    if (argc < 2)
    {
        std::wcout << L"Kullanim:\n"
                   L"  ko_inject <pid> <dll>                     inject\n"
                   L"  ko_inject <pid> <dll> --verify [base]     inject + verify\n"
                   L"  ko_inject <pid> --verify-only <dllAdi> [base]  sadece verify\n"
                   L"  ko_inject <pid> --modules                 modül listesi dökümü\n";
        return 1;
    }

    DWORD pid = _wtoi(argv[1]);
    if (!pid)
    {
        // argv[1] process adı olabilir
        pid = FindProcessByName(argv[1]);
        if (!pid) { std::wcerr << L"[-] Process bulunamadi: " << argv[1] << L"\n"; return 1; }
        std::wcout << L"[+] '" << argv[1] << L"' → PID " << pid << L"\n";
    }

    // --- Modül döküm modu: ko_inject <pid> --modules ---
    if (argc > 2 && wcscmp(argv[2], L"--modules") == 0)
    {
        blackbone::Process proc;
        if (!NT_SUCCESS(proc.Attach(pid)))
        {
            std::wcerr << L"[-] Attach basarisiz (PID: " << pid << L")\n";
            return 3;
        }
        const auto& mods = proc.modules().GetAllModules();
        std::wcout << L"=== PID " << pid << L" modul listesi ("
                   << mods.size() << L" modul) ===\n";
        for (const auto& [key, mod] : mods)
        {
            if (!mod) continue;
            std::wcout << L"  0x" << std::hex << std::uppercase
                       << static_cast<uint64_t>(mod->baseAddress) << L"\t"
                       << L"0x" << mod->size << L"\t"
                       << mod->name.c_str() << L"\n";
        }
        proc.Detach();
        return 0;
    }

    XignSamples::XignProcessController controller;
    controller.SetLogCallback([](const wchar_t* m) { ConsoleLogRaw(L"%s", m); });

    // --- Inject modu ---
    bool doInject = argc > 2 && wcscmp(argv[2], L"--verify-only") != 0;
    bool doVerify = false;
    std::wstring dllPath, payloadName;
    uintptr_t mappedBase = 0;

    if (doInject)
    {
        dllPath = argv[2];
        for (int i = 3; i < argc; ++i)
        {
            if (wcscmp(argv[i], L"--verify") == 0) doVerify = true;
            else mappedBase = _wtoi64(argv[i]);
        }
    }
    else // verify-only: ko_inject <pid> --verify-only <dllAdi> [base]
    {
        doVerify = true;
        payloadName = argc > 3 ? argv[3] : L"payload.dll";
        if (argc > 4) mappedBase = _wtoi64(argv[4]);
    }

    if (doInject)
    {
        XignSamples::InjectionOptions opts;
        // Varsayılanlar UI ile aynı; komut satırında ayarlamak için burası genişletilebilir
        auto result = controller.ExecuteInjection(pid, dllPath);
        if (!result.Success)
        {
            std::wcerr << L"[-] Inject basarisiz: " << result.StatusMessage << L"\n";
            return 2;
        }
        mappedBase = result.MappedBase;
        // payload adı: dllPath'in basename'i
        wchar_t name[MAX_PATH] = {};
        if (GetFileAttributesW(dllPath.c_str()) != INVALID_FILE_ATTRIBUTES)
        {
            wcscpy_s(name, dllPath.c_str());
            wchar_t* slash = wcsrchr(name, L'\\');
            if (slash) memmove_s(name, sizeof(name), slash + 1, (wcslen(slash + 1) + 1) * sizeof(wchar_t));
        }
        payloadName = name;
    }

    if (!doVerify)
        return 0;

    // --- Verify ---
    std::this_thread::sleep_for(std::chrono::seconds(2));
    Process proc;
    if (!NT_SUCCESS(proc.Attach(pid)))
    {
        std::wcerr << L"[-] Verify: attach basarisiz\n";
        return 3;
    }

    VerifyOptions vopts;
    vopts.MappedBase = mappedBase;
    vopts.PayloadName = payloadName.empty() ? L"payload.dll" : payloadName;
    VerifyReport vrep;

    bool hidden = VerifyTargetProcess(proc, vopts, vrep);
    proc.Detach();

    std::wcout << L"\n=== VERIFY SONUCU: " << (hidden ? L"PASS" : L"FAIL") << L" ===\n";
    return hidden ? 0 : 4;
}