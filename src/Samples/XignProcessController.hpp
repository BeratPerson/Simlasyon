#pragma once
#include <cstdint>
#include <vector>
#include <memory>
#include <functional>
#include "interface/IDriverClient.hpp"

namespace XignSamples
{
    // Tek satırlık driver opcode trace kaydı (Faz 3 telemetri)
    struct DriverCommandTrace
    {
        uint32_t Opcode;
        int32_t Status;
        uint64_t Value;
        bool TransportOk;
        bool ResponseEmpty;
        double ElapsedMs;
    };

    using TraceCallback = std::function<void(const DriverCommandTrace&)>;
    enum class InjectionStep
    {
        Idle,
        ValidatingInputs,
        AttachingProcess,
        WaitingMainModule,
        WaitingAntiCheatModule,
        SuspendingProcess,
        UnlinkingPeb,
        ResumingProcess,
        DriverRegistration,
        MappingImage,
        PostMappingCleanup,
        DetachingProcess,
        Completed,
        Failed
    };

    struct InjectionResult
    {
        bool Success{ false };
        InjectionStep FailedStep{ InjectionStep::Idle };
        uint32_t LastWin32Error{ 0 };
        int32_t LastNtStatus{ 0 };
        uintptr_t MappedBase{ 0 };
        uint32_t MappedSize{ 0 };
        std::wstring StatusMessage{};
    };

    // Enjeksiyon davranış anahtarları (E1-E7 ayrıştırma deneyleri için)
    struct InjectionOptions
    {
        bool DriverRegister{ true };   // CMD_REGISTER gate (F1)
        bool UnlinkX3{ true };         // x3.xem PEB unlink
        bool SuspendForMap{ true };    // map öncesi suspend penceresi
        bool PayloadSelfHide{ true };  // mapped base PEB unlink (no-op eğer Ldr_None)
        uint32_t X3ModuleTimeoutMs{ 5000 };
        bool   TraceDriverCommands{ true }; // opcode tracing
    };

    using LogCallback = std::function<void(const wchar_t* message)>;

    class XignProcessController
    {
    public:
        using LogFn = std::function<void(const wchar_t* message)>;

        explicit XignProcessController(std::shared_ptr<Xign::IDriverClient> driverClient = nullptr);
        ~XignProcessController();

        void SetLogCallback(LogFn callback);
        void SetTraceCallback(TraceCallback callback);
        void SetDriverClient(std::shared_ptr<Xign::IDriverClient> driverClient);
        std::shared_ptr<Xign::IDriverClient> GetDriverClient() const;
        void SetOptions(const InjectionOptions& opts) { m_options = opts; }
        const InjectionOptions& Options() const { return m_options; }

        bool InitializeDriver(const std::vector<uint8_t>& wbmfBytes, const std::wstring& deviceName = L"");
        void ShutdownDriver();
        bool IsDriverReady() const;

        InjectionResult ExecuteInjection(uint32_t pid, const std::wstring& dllPath);

    private:
        void Log(const wchar_t* fmt, ...);
        void AttachTraceIfNeeded();

        std::shared_ptr<Xign::IDriverClient> m_driverClient;
        LogFn m_logCallback;
        TraceCallback m_traceCallback;
        InjectionOptions m_options;
        bool m_traceAttached{ false };
    };
}