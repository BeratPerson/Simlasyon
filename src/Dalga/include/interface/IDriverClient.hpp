#pragma once
#include <cstdint>
#include <vector>
#include <string>
#include <functional>
#include <memory>

namespace Xign
{
    class IDriverClient
    {
    public:
        virtual ~IDriverClient() = default;

        virtual bool Open(const std::vector<uint8_t>& authBlob, const std::wstring& deviceName) = 0;
        virtual void Close() = 0;
        virtual bool IsReady() const = 0;

        // `inPayload` = WBCC blob (536 B) placed at XH2_WBCC_OFF.
        // `args`      = opcode arguments placed at XH2_ARG_OFF (F1 fix: this is
        //               where the PID for CMD_REGISTER / CMD_OPEN_PROC must go).
        virtual bool SendCommand(uint32_t opcode,
                                 const std::vector<uint8_t>& inPayload,
                                 const std::vector<uint8_t>& args,
                                 std::vector<uint8_t>& outResponse,
                                 int32_t& outStatus,
                                 uint64_t& outValue) = 0;

        virtual bool RegisterProcess(uint32_t pid) = 0;
        virtual bool OpenProcessHandle(uint32_t pid, uint64_t& outHandle) = 0;
    };
}