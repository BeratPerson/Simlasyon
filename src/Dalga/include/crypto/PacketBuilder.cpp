#include "PacketBuilder.hpp"
#include "XignDefs.hpp"
#include <cstring>
#include <algorithm>

namespace Xign
{
    std::vector<uint8_t> AxHunterPacketBuilder::BuildRequest(uint32_t opcode, uint64_t respPtr,
                                                             const std::vector<uint8_t>& args)
    {
        std::vector<uint8_t> req(XH2_REQ_SZ, 0);
        *reinterpret_cast<uint32_t*>(&req[24]) = static_cast<uint32_t>(XH2_REQ_SZ);
        *reinterpret_cast<uint32_t*>(&req[28]) = XHUNTER2_MAGIC_XOR ^ XHUNTER2_SEED_KEY;
        *reinterpret_cast<uint32_t*>(&req[32]) = XHUNTER2_SEED_KEY;
        *reinterpret_cast<uint32_t*>(&req[XH2_OPCODE_OFF]) = opcode;
        std::memcpy(&req[XH2_RESP_PTR_OFF], &respPtr, sizeof(respPtr));

        if (!args.empty())
        {
            const size_t cap = XH2_REQ_SZ - XH2_ARG_OFF;
            std::memcpy(&req[XH2_ARG_OFF], args.data(), (std::min)(args.size(), cap));
        }
        return req;
    }

    std::vector<uint8_t> AxHunterPacketBuilder::MakeArgsU32(uint32_t value, size_t totalSize)
    {
        std::vector<uint8_t> a(totalSize, 0);
        if (totalSize >= sizeof(value))
            std::memcpy(a.data(), &value, sizeof(value));
        return a;
    }

    bool AxHunterPacketBuilder::EncryptRequest(std::vector<uint8_t>& buf)
    {
        if (buf.size() < XH2_REQ_SZ) return false;
        uint32_t sk = *reinterpret_cast<uint32_t*>(&buf[32]);
        LcgEncryptBuffer(buf.data() + 36, buf.size() - 36, sk);
        return true;
    }

    bool AxHunterPacketBuilder::DecryptResponse(std::vector<uint8_t>& buf)
    {
        if (buf.size() < XH2_RESP_SZ) return false;
        LcgDecryptBuffer(buf.data() + 36, buf.size() - 36);
        return true;
    }

    std::vector<uint8_t> AxHunterPacketBuilder::MakeWbcc(uint64_t peBase)
    {
        std::vector<uint8_t> b(XH2_WBCC_LEN, 0);
        std::memcpy(&b[0], "WBCC", 4);
        *reinterpret_cast<uint16_t*>(&b[4]) = static_cast<uint16_t>(XH2_WBCC_LEN);
        *reinterpret_cast<uint16_t*>(&b[6]) = 1;
        std::memcpy(&b[16], &peBase, sizeof(peBase));
        return b;
    }

    void AxHunterPacketBuilder::LcgEncryptBuffer(uint8_t* data, size_t len, uint32_t sk)
    {
        uint32_t s = LCG_INIT_ADDEND - (LCG_INIT_MUL * (sk ^ LCG_XOR_KEY));
        for (size_t i = 0; i < len; ++i)
        {
            s = (s * LCG_STEP_MUL) + LCG_STEP_ADD;
            data[i] ^= static_cast<uint8_t>((s >> 23) & 0xFF);
        }
    }

    void AxHunterPacketBuilder::LcgDecryptBuffer(uint8_t* data, size_t len)
    {
        uint32_t s = LCG_INIT_ADDEND - (LCG_INIT_MUL * (XHUNTER2_SEED_KEY ^ LCG_DECRYPT_XOR));
        for (size_t i = 0; i < len; ++i)
        {
            s = (s * LCG_STEP_MUL) + LCG_STEP_ADD;
            data[i] ^= static_cast<uint8_t>((s >> 23) & 0xFF);
        }
    }
}