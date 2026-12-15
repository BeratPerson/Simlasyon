#pragma once
#include <vector>
#include <cstdint>
#include "XignDefs.hpp"

namespace Xign
{
    class AxHunterPacketBuilder
    {
    public:
        // Builds a full XH2_REQ_SZ request. `args` (if provided) is copied to
        // XH2_ARG_OFF (584). F1 fix: RegisterProcess/OpenProcessHandle must put
        // the PID here — previously the arg buffer was built and discarded.
        static std::vector<uint8_t> BuildRequest(uint32_t opcode, uint64_t respPtr,
                                                 const std::vector<uint8_t>& args = {});
        static bool EncryptRequest(std::vector<uint8_t>& buf);
        static bool DecryptResponse(std::vector<uint8_t>& buf);
        static std::vector<uint8_t> MakeWbcc(uint64_t peBase);

        // Convenience: pack a single u32 argument (PID etc.) into an arg block.
        static std::vector<uint8_t> MakeArgsU32(uint32_t value, size_t totalSize = XH2_REQ_SZ - XH2_ARG_OFF);
    private:
        static void LcgEncryptBuffer(uint8_t* data, size_t len, uint32_t sk);
        static void LcgDecryptBuffer(uint8_t* data, size_t len);
    };
}