#pragma once
#include "XignDefs.hpp"
#include "interface/IDriverClient.hpp"
#include "kernel/WbmfAuth.hpp"
#include <vector>
#include <string>
#include <cstdint>
#include <memory>
#include <functional>

namespace Xign
{
    class Xhunter2Driver : public IDriverClient
    {
    public:
        // Per-command trace: opcode, full (pre-encrypt) request, status, value,
        // transport ok, elapsed ms. Wired from the injector for opcode tracing
        // (ROADMAP Faz 3 telemetri).
        struct CommandTrace
        {
            uint32_t opcode;
            const uint8_t* request;   // XH2_REQ_SZ bytes, pre-encrypt
            size_t requestSize;
            int32_t status;
            uint64_t value;
            bool transportOk;
            bool responseLooksEmpty;  // F2 guard: response buffer all-zero
            double elapsedMs;
        };
        using TraceFn = std::function<void(const CommandTrace&)>;

        // Test seam: replaces the WriteFile transport. Receives the assembled
        // request (respPtr already points at `response`), may fill `response`.
        // Returns transport-level success. Used by unit tests to prove the PID
        // actually lands at XH2_ARG_OFF (F1 regression test).
        using TransportFn = std::function<bool(const std::vector<uint8_t>& request,
                                               std::vector<uint8_t>& response)>;

        Xhunter2Driver();
        explicit Xhunter2Driver(std::unique_ptr<IWbmfAuth> authManager);
        ~Xhunter2Driver() override;

        // IDriverClient implementation
        bool Open(const std::vector<uint8_t>& authBlob, const std::wstring& deviceName = DEFAULT_XHUNTER_DEVICE) override;
        void Close() override;
        bool IsReady() const override;

        bool SendCommand(uint32_t opcode,
                         const std::vector<uint8_t>& inPayload,
                         const std::vector<uint8_t>& args,
                         std::vector<uint8_t>& outResponse,
                         int32_t& outStatus,
                         uint64_t& outValue) override;

        bool RegisterProcess(uint32_t pid) override;
        bool OpenProcessHandle(uint32_t pid, uint64_t& outHandle) override;

        // Legacy / Convenience methods
        bool AuthenticateAndOpen(const std::vector<uint8_t>& wbmfDllBytes,
                                 const std::wstring& deviceName = DEFAULT_XHUNTER_DEVICE)
        {
            return Open(wbmfDllBytes, deviceName);
        }

        bool IsOpen() const { return IsReady(); }
        bool RegisterPidGate(uint32_t pid) { return RegisterProcess(pid); }
        bool OpenProtectedProcess(uint32_t pid, uint64_t& outHandle) { return OpenProcessHandle(pid, outHandle); }

        // Extended ops. NOTE: argument layouts for READ_MEM/STOMP/INJECT are
        // best-guess from the opcode table — VERIFY against a live driver trace
        // (see docs/ROADMAP.md Faz 3/6) before trusting them.
        bool ReadRemoteMemory(uint64_t procHandle, uint64_t address, uint32_t size, std::vector<uint8_t>& out);
        bool StompKill(uint64_t handle);
        bool KernelInject(uint64_t pid, const std::vector<uint8_t>& shellcode);

        void SetTraceCallback(TraceFn fn) { m_trace = std::move(fn); }
        void SetTransport(TransportFn fn) { m_transport = std::move(fn); }

    private:
        bool Transceive(uint32_t opcode, const std::vector<uint8_t>& inPayload,
                        const std::vector<uint8_t>& args,
                        std::vector<uint8_t>& outResponse,
                        int32_t& outStatus, uint64_t& outValue);

        std::unique_ptr<IWbmfAuth> m_authManager;
#ifdef _WIN32
        void* m_handle = nullptr;
#endif
        bool m_open = false;
        uint64_t m_wbmfBase = 0;
        size_t m_wbmfSize = 0;
        TraceFn m_trace;
        TransportFn m_transport;
    };
}