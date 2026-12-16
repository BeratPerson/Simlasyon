// ============================================================================
// ko_seal — Skycryptor sealed payload packer
//
// Kullanım:
//   ko_seal <payload.dll> [-o payload.kosk] [-k sk.txt]
//
// Çıktı:
//   payload.kosk  — AES-256-CBC sarılı PE + ECIES capsule (XIGNCODE görürse
//                   yalnızca rastgele blob; düz PE diskte yok)
//   sk.txt        — secp256k1 private key (hex, 64 char)
//                   Üretimde: injector'a gömülür (KO_SK env / sk.txt fallback)
//
// Akış: inject sırasında ko_inject .kosk uzantısını görür → unseal →
//       MapImage(size, buffer) — bellekten map, disk artefaktı kalmaz.
// ============================================================================
#include <Windows.h>
#include <cstdio>
#include <string>

#include "SkySeal.hpp"

static void Usage()
{
    std::wprintf(L"Kullanim:\n"
                 L"  ko_seal <payload.dll> [-o payload.kosk] [-k sk.txt]\n"
                 L"\n"
                 L"  payload.dll  seal edilecek PE (x86 payload)\n"
                 L"  -o           cikti .kosk yolu (vars: <girdi>.kosk)\n"
                 L"  -k           private key hex cikisi (vars: sk.txt, girdi yaninda)\n");
}

int wmain(int argc, wchar_t* argv[])
{
    if (argc < 2 || wcscmp(argv[1], L"-?") == 0)
    {
        Usage();
        return argc < 2 ? 1 : 0;
    }

    std::wstring in = argv[1];
    std::wstring outKosk, outSk;

    for (int i = 2; i < argc; ++i)
    {
        if (wcscmp(argv[i], L"-o") == 0 && i + 1 < argc) outKosk = argv[++i];
        else if (wcscmp(argv[i], L"-k") == 0 && i + 1 < argc) outSk = argv[++i];
        else { std::wprintf(L"[-] Bilinmeyen arguman: %s\n", argv[i]); return 2; }
    }

    if (outKosk.empty()) outKosk = in + L".kosk";
    if (outSk.empty())
    {
        // girdiDosya.kosk yanina sk.txt
        size_t dot = in.find_last_of(L'\\');
        outSk = (dot == std::wstring::npos ? std::wstring(L".\\") : in.substr(0, dot + 1)) + L"sk.txt";
    }

    std::string err;
    if (!SkySeal::SealFile(in, outKosk, outSk, err))
    {
        std::fwprintf(stderr, L"[-] Seal basarisiz: %hs\n", err.c_str());
        return 3;
    }

    // Özet
    std::vector<uint8_t> blob, sk32, plain;
    SkySeal::ReadWholeFile(outKosk, blob);
    std::vector<uint8_t> rawSk;
    SkySeal::ReadWholeFile(outSk, rawSk);
    std::string hex(rawSk.begin(), rawSk.end());

    std::wprintf(L"[+] Seal tamamlandi\n"
                 L"    girdi   : %s\n"
                 L"    kosk    : %s (%zu B)\n"
                 L"    sk.txt  : %s\n"
                 L"    privkey : %s\n"
                 L"\n"
                 L"    Inject: ko_inject <pid> %s\n",
                 in.c_str(), outKosk.c_str(), blob.size(),
                 outSk.c_str(), hex.c_str(), outKosk.c_str());
    return 0;
}