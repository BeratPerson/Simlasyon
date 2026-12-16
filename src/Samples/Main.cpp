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
#include "KOSymbols.h"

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
    // Korumali stdout: process map sonrasi crash olsa bile (MExcept/terminate)
    // onceki satirlar flush edilmis olsun — blok buffering kaybi olmesin
    setvbuf(stdout, nullptr, _IONBF, 0);
    setvbuf(stderr, nullptr, _IONBF, 0);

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

        // Teşhis: LdrList boşsa (xigncode PEB gizleme) Sections/PEHeaders taraması
        // kaç modül buluyor? İsimler düzgün mü? (WOW64 section-name layout fix'i
        // doğrulaması için)
        for (auto [tag, search] : { std::pair<const wchar_t*, eModSeachType>{ L"LdrList", LdrList },
                                     { L"Sections", Sections }, { L"PEHeaders", PEHeaders } })
        {
            const auto& mods = proc.modules().GetAllModules(search);
            std::wcout << L"=== PID " << pid << L" [" << tag << L"] ("
                       << mods.size() << L" modul) ===\n";
            int shown = 0;
            for (const auto& [key, mod] : mods)
            {
                if (!mod) continue;
                if (shown++ < 12 ||
                    mod->name.find(L"ntdll") != std::wstring::npos ||
                    mod->name.find(L"kernel32") != std::wstring::npos)
                {
                    std::wcout << L"  0x" << std::hex << std::uppercase
                               << static_cast<uint64_t>(mod->baseAddress) << L"\t"
                               << L"0x" << mod->size << L"\t"
                               << mod->name.c_str() << L"\n";
                }
            }
            if (shown > 12) std::wcout << L"  ... (toplam " << shown << L", ilk 12 + ntdll/kernel32)\n";
            std::wcout << L"\n";
        }

        proc.Detach();
        return 0;
    }

    // --- Karakter okuma modu: ko_inject <pid> --charinfo ---
    if (argc > 2 && wcscmp(argv[2], L"--charinfo") == 0)
    {
        blackbone::Process proc;
        if (!NT_SUCCESS(proc.Attach(pid)))
        {
            std::wcerr << L"[-] Attach basarisiz (PID: " << pid << L")\n";
            return 3;
        }

        auto mainMod = proc.modules().GetMainModule();
        if (!mainMod)
        {
            std::wcerr << L"[-] Main module bulunamadi (PEB.ImageBaseAddress?)\n";
            proc.Detach();
            return 4;
        }

        uintptr_t base = static_cast<uintptr_t>(mainMod->baseAddress);
        std::wcout << L"[*] Main module: " << mainMod->name.c_str()
                   << L" @ 0x" << std::hex << std::uppercase << base << L"\n";

        GameMemory gm(proc);

        // CPlayerMySelf* chain
        uintptr_t chr = 0;
        if (!gm.Read<uintptr_t>(base + KOSymbols::KO_RVA_PTR_CHR, chr) || !chr)
        {
            std::wcerr << L"[-] CHR chain fail: 0x" << std::hex << base
                       << L" + 0x" << KOSymbols::KO_RVA_PTR_CHR << L" okunamadi/NULL\n";
            proc.Detach();
            return 5;
        }
        std::wcout << L"[+] CPlayerMySelf* = 0x" << chr << L"\n";

        const auto& o = KOSymbols::KO;
        int32_t id = 0, lvl = 0, hp = 0, mhp = 0, mp = 0, mmp = 0, gold = 0, np = 0, zone = 0;
        gm.Read<int32_t>(chr + o.ID, id);
        gm.Read<int32_t>(chr + o.LEVEL, lvl);
        gm.Read<int32_t>(chr + o.HP, hp);
        gm.Read<int32_t>(chr + o.MAXHP, mhp);
        gm.Read<int32_t>(chr + o.MP, mp);
        gm.Read<int32_t>(chr + o.MAXMP, mmp);
        gm.Read<int32_t>(chr + o.GOLD, gold);
        gm.Read<int32_t>(chr + o.NP, np);
        gm.Read<int32_t>(chr + o.ZONE, zone);

        // İsim: MSVC std::string
        uintptr_t nameBuf = 0; uint32_t nameLen = 0;
        std::string name;
        if (gm.Read<uintptr_t>(chr + o.NAME, nameBuf) &&
            gm.Read<uint32_t>(chr + o.NAME_LEN, nameLen) &&
            nameBuf && nameLen > 0 && nameLen < 64)
        {
            std::vector<char> buf(nameLen + 1, 0);
            if (gm.ReadString(nameBuf, buf.data(), nameLen + 1))
                name = std::string(buf.data()).c_str();
        }

        std::wcout << L"=== CHARINFO (PID " << pid << L") ===\n"
                   L"  Name  : " << (name.empty() ? L"(okunamadi)" : std::wstring(name.begin(), name.end()).c_str()) << L"\n"
                   L"  ID    : " << id << L"\n"
                   L"  Level : " << lvl << L"\n"
                   L"  HP    : " << hp << L" / " << mhp << L"\n"
                   L"  MP    : " << mp << L" / " << mmp << L"\n"
                   L"  Gold  : " << gold << L"\n"
                   L"  NP    : " << np << L"\n"
                   L"  Zone  : " << zone << L"\n";

        proc.Detach();
        return (lvl > 0 && lvl < 256) ? 0 : 6;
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