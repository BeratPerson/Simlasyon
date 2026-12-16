#pragma once
#include <Windows.h>
#include <string>
#include <vector>
#include "BlackBone/Process/Process.h"

// Loglama Callback türü
typedef void (*FnLogCallback)(const wchar_t* fmt, ...);

// Log callback ata
void SetXignLogCallback(FnLogCallback cb);

// Süreç arama
DWORD FindProcessByName(const wchar_t* procName);

// XignCode modülünü bekle
bool WaitForModuleXign(blackbone::Process& proc, const wchar_t* modName, DWORD timeoutMs);

// Uzaktan PEB'den modül çıkar
bool RemoteUnlinkModule(blackbone::Process& proc, uintptr_t modBase, const wchar_t* nameTag);

// ============================================================================
// XignCode heartbeat thread bypass (user-mode, driversız)
//
// x3.xem periyodik bütünlük taramasını kendi thread'leri üzerinde koşar.
// Start address'leri x3.xem aralığında olan thread'ler bulunur, NtSuspendThread
// ile dondurulur → map penceresi heartbeat'siz geçer → resume.
// Watchdog riski: suspend penceresi kısa tutulur (map ~18ms).
// ============================================================================
struct XignThreads
{
    DWORD Suspended{ 0 };
    std::vector<DWORD> Tids;
};

XignThreads SuspendXignThreads(blackbone::Process& proc, uintptr_t x3base, uintptr_t x3size);
void ResumeXignThreads(blackbone::Process& proc, const XignThreads& xt);

// Hedef process bitness tespiti (F4 fix: unlink ofsetleri x86/x64 ayrımı)
enum class TargetBitness { X86, X64 };
TargetBitness DetectTargetBitness(HANDLE processHandle);

// Manual Map ile DLL enjekte et
uintptr_t ManualMapDll(blackbone::Process& proc, const wchar_t* dllPath);

// Bellekten manual map (SkySeal .kosk unseal sonrası — düz PE diskte yok)
uintptr_t ManualMapDllBuffer(blackbone::Process& proc, const void* image, size_t size);

// Suspend/resume (instrumented — pencere süreleri loglanır, F5 teşhisi)
bool SuspendProcessXign(blackbone::Process& proc);
bool ResumeProcessXign(blackbone::Process& proc);

// ============================================================================
// Verify harness (ROADMAP Faz 5) — "bypass gerçekten çalışıyor mu?"
//
// Bağımsız kaynaklardan modül envanteri çıkarır ve çapraz karşılaştırır:
//   A) BlackBone module list (PEB Ldr tabanlı)
//   B) CreateToolhelp32Snapshot Module32 (hedefin PEB'ini OS'tan okur)
//   C) Manuel Ldr yürüyüşü (ReadProcessMemory, BlackBone'dan bağımsız)
//   D) VAD taraması (executable region'larda MZ/PE imzası)
// plus: process canlılık + mappedBase okunabilirliği.
// Sonuç: konsol + JSON rapor dosyası.
// ============================================================================
struct VerifyOptions
{
    uintptr_t MappedBase{ 0 };      // inject edilen DLL'in base'i (0 = atla)
    std::wstring PayloadName{};     // beklenen payload adı (ör. L"payload.dll")
    std::wstring ReportPath{};      // JSON rapor (boş = %TEMP%\ko_verify_report.json)
    DWORD LivenessSeconds{ 3 };     // canlılık izleme süresi
};

struct VerifyReport
{
    // A/B/C: PEB kaynaklarında bulunma durumu
    bool InBlackBoneModules{ false };
    bool InToolhelpSnapshot{ false };
    bool InManualLdrWalk{ false };
    // D: VAD'de PE-imzalı executable region bulundu mu
    bool VadPeSignatureFound{ false };
    uintptr_t VadHitBase{ 0 };
    // D2: mappedBase'in kendisi bir VAD region'ında mı (WipeHeader sonrası
    //     MZ aramak işe yaramaz — region varlığı kanıtı)
    bool VadMappedRegionFound{ false };
    // Canlılık
    bool ProcessAlive{ false };
    bool MappedBaseReadable{ false };
    // Özet
    bool PayloadHidden{ false };    // A==B==C==false
    std::wstring ReportFilePath{};
};

bool VerifyTargetProcess(blackbone::Process& proc, const VerifyOptions& opts, VerifyReport& report);