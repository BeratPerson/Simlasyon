// ============================================================================
// xign_tests — birim testler (ROADMAP Faz 1)
//
// Kapsam:
//   T1  LCG roundtrip + keystream determinism
//   T2  PacketBuilder: header alanlari (size@24, magic@28, seed@32, opcode@36,
//       respPtr@40) + WBCC yerlesimi
//   T3  F1 REGRESSION: RegisterProcess → CMD_REGISTER paketi ARG@584'e PID
//       koyuyor mu? (TransportFn seam ile yakalanir — eski kodda PID hiç yoktu)
//   T4  F1 REGRESSION: OpenProcessHandle → CMD_OPEN_PROC args'ında PID
//   T5  RegisterProcess opcode sirasi: 777 → 779 → 775
//   T6  Encrypt/Decrypt roundtrip (packet seviyesi)
//   T7  WbmfAuth::BuildEaBuffer yapisi (WBCT, EA basligi)
//   T8  MockDriverClient kaydi + IsPidRegistered akisi
//   T9  Xhunter2Driver::IsReady transport-only mod
// ============================================================================
#include <cstdio>
#include <cstring>
#include <vector>
#include <string>
#include <functional>

#include "XignDefs.hpp"
#include "crypto/LcgCrypto.hpp"
#include "crypto/PacketBuilder.hpp"
#include "kernel/XignDriverInterface.hpp"
#include "mock/MockDriverClient.hpp"

using namespace Xign;

// ============================================================================
// Minimal test framework
// ============================================================================
static int g_pass = 0, g_fail = 0;
static const char* g_currentTest = "";

#define TEST(name) static void name()
#define RUN(name) do { \
    g_currentTest = #name; \
    int before = g_fail; \
    printf("  %-52s ", #name); \
    try { name(); } catch (...) { printf("EXCEPTION\n"); g_fail++; } \
    if (g_fail == before) { g_pass++; printf("[PASS]\n"); } \
} while (0)

#define CHECK(cond) do { if (!(cond)) { \
    printf("[FAIL]\n    %s:%d: %s\n", __FILE__, __LINE__, #cond); g_fail++; return; } } while (0)

#define CHECK_EQ(a, b) do { \
    auto _a = (a); auto _b = (b); \
    if (!(_a == _b)) { \
        printf("[FAIL]\n    %s:%d: %s == %s\n", __FILE__, __LINE__, #a, #b); \
        printf("    got: 0x%llX  want: 0x%llX\n", \
            (unsigned long long)(uint64_t)_a, (unsigned long long)(uint64_t)_b); \
        g_fail++; return; \
    } } while (0)

static uint32_t rd32(const std::vector<uint8_t>& v, size_t off)
{
    uint32_t x;
    std::memcpy(&x, v.data() + off, 4);
    return x;
}

static uint64_t rd64(const std::vector<uint8_t>& v, size_t off)
{
    uint64_t x;
    std::memcpy(&x, v.data() + off, 8);
    return x;
}

// ============================================================================
// T1 — LCG
// ============================================================================
TEST(t1_lcg_roundtrip)
{
    const char* msg = "berat_TEST_PACKET_DATA_FILLER";
    size_t len = std::strlen(msg);
    uint32_t seed = XHUNTER2_SEED_KEY;

    auto enc = LcgKeystream::Crypt(reinterpret_cast<const uint8_t*>(msg), len, seed);
    auto dec = LcgKeystream::Crypt(enc.data(), enc.size(), seed);

    CHECK_EQ(enc.size(), len);
    CHECK(std::memcmp(dec.data(), msg, len) == 0);
}

TEST(t1_lcg_determinism)
{
    auto a = LcgKeystream(0x41414141).Generate(64);
    auto b = LcgKeystream(0x41414141).Generate(64);
    CHECK(a == b);

    auto c = LcgKeystream(0x41414142).Generate(64);
    CHECK(!(a == c)); // farklı seed → farklı keystream
}

// ============================================================================
// T2 — PacketBuilder header
// ============================================================================
TEST(t2_packet_header)
{
    uint64_t respPtr = 0x00007FF6ABCDEF00;
    auto pkt = AxHunterPacketBuilder::BuildRequest(CMD_REGISTER, respPtr);

    CHECK_EQ(pkt.size(), (size_t)XH2_REQ_SZ);
    CHECK_EQ(rd32(pkt, 24), (uint32_t)XH2_REQ_SZ);
    CHECK_EQ(rd32(pkt, 28), XHUNTER2_MAGIC_XOR ^ XHUNTER2_SEED_KEY);
    CHECK_EQ(rd32(pkt, 32), XHUNTER2_SEED_KEY);
    CHECK_EQ(rd32(pkt, XH2_OPCODE_OFF), CMD_REGISTER);
    CHECK_EQ(rd64(pkt, XH2_RESP_PTR_OFF), respPtr);

    // arg alanı sıfır olmalı (args verilmedi)
    for (size_t i = XH2_ARG_OFF; i < pkt.size(); ++i)
        CHECK_EQ(pkt[i], (uint8_t)0);
}

TEST(t2_packet_wbcc)
{
    auto wbcc = AxHunterPacketBuilder::MakeWbcc(0x1FF00000000);
    CHECK_EQ(wbcc.size(), (size_t)XH2_WBCC_LEN);
    // "WBCC" magic: 'W'|'B'<<8|'C'<<16|'C'<<24
    uint32_t wbccMagic = (uint32_t)'W' | ((uint32_t)'B' << 8) |
                         ((uint32_t)'C' << 16) | ((uint32_t)'C' << 24);
    CHECK_EQ(rd32(wbcc, 0), wbccMagic);
    CHECK_EQ(rd64(wbcc, 16), (uint64_t)0x1FF00000000);
}

// ============================================================================
// T3/T4/T5 — F1 regression: transport seam ile gerçek paketi yakala
// ============================================================================
struct CapturedPacket
{
    uint32_t opcode;
    std::vector<uint8_t> raw; // decrypt edilmiş (pre-encrypt hali rekonstrükte)
};

// Xhunter2Driver'a transport bağla: gelen (encrypted) paketi kaydet,
// respPtr'e sahte yanıt yaz.
struct TransportHarness
{
    std::vector<std::vector<uint8_t>> packets;

    Xhunter2Driver::TransportFn Make()
    {
        return [this](const std::vector<uint8_t>& req, std::vector<uint8_t>& resp) -> bool {
            packets.push_back(req);
            // Sahte yanıt: status=0, value=0xBEEF — plain yaz, sonra encrypt et
            // (Transceive DecryptResponse çağırıyor; gerçek driver da encrypted döner)
            resp.assign(XH2_RESP_SZ, 0);
            int32_t status = 0;
            uint64_t value = 0xBEEF;
            std::memcpy(resp.data() + 36, &status, 4);
            std::memcpy(resp.data() + 40, &value, 8);
            // Encrypt: Transceive DecryptResponse çağırıyor (LCG_DECRYPT_XOR ile);
            // transport yanıtını aynı key ile encrypt etmeli ki decrypt geri çözebilsin.
            uint32_t sk = *reinterpret_cast<const uint32_t*>(req.data() + 32);
            uint32_t s = LCG_INIT_ADDEND - (LCG_INIT_MUL * (XHUNTER2_SEED_KEY ^ LCG_DECRYPT_XOR));
            for (size_t i = 36; i < resp.size(); ++i)
            {
                s = (s * LCG_STEP_MUL) + LCG_STEP_ADD;
                resp[i] ^= static_cast<uint8_t>((s >> 23) & 0xFF);
            }
            return true;
        };
    }
};

static std::vector<uint8_t> DecryptForInspect(const std::vector<uint8_t>& req)
{
    auto copy = req;
    // Request EncryptRequest ile LCG_XOR_KEY ile encrypt ediliyor;
    // aynı keystream ile decrypt ediyoz.
    uint32_t sk = rd32(copy, 32);
    uint32_t s = LCG_INIT_ADDEND - (LCG_INIT_MUL * (sk ^ LCG_XOR_KEY));
    for (size_t i = 36; i < copy.size(); ++i)
    {
        s = (s * LCG_STEP_MUL) + LCG_STEP_ADD;
        copy[i] ^= (uint8_t)((s >> 23) & 0xFF);
    }
    return copy;
}

TEST(t3_f1_register_pid_in_args)
{
    Xhunter2Driver drv;
    TransportHarness h;
    drv.SetTransport(h.Make());
    drv.SetTraceCallback(nullptr);

    // RegisterProcess doğrudan Transceive çağırıyor; Open olmadan da
    // transport modunda çalışmalı (IsReady transport-only).
    const uint32_t pid = 0x0000ABCD;
    bool ok = drv.RegisterProcess(pid);
    CHECK(ok);
    CHECK_EQ(h.packets.size(), (size_t)3); // REGISTER + FLAG30 + SET_FLAGS

    // İlk paket: CMD_REGISTER, arg@584 == pid  ← F1 regression
    auto p0 = DecryptForInspect(h.packets[0]);
    CHECK_EQ(rd32(p0, XH2_OPCODE_OFF), CMD_REGISTER);
    CHECK_EQ(rd32(p0, XH2_ARG_OFF), pid);
}

TEST(t4_f1_openproc_pid_in_args)
{
    Xhunter2Driver drv;
    TransportHarness h;
    drv.SetTransport(h.Make());

    uint64_t handle = 0;
    bool ok = drv.OpenProcessHandle(0x4321, handle);
    CHECK(ok);
    CHECK_EQ(h.packets.size(), (size_t)1);

    auto p0 = DecryptForInspect(h.packets[0]);
    CHECK_EQ(rd32(p0, XH2_OPCODE_OFF), CMD_OPEN_PROC);
    CHECK_EQ(rd32(p0, XH2_ARG_OFF), (uint32_t)0x4321);
    CHECK_EQ(handle, (uint64_t)0xBEEF); // sahte yanıttan gelen value
}

TEST(t5_register_opcode_sequence)
{
    Xhunter2Driver drv;
    TransportHarness h;
    drv.SetTransport(h.Make());

    drv.RegisterProcess(777);
    CHECK_EQ(h.packets.size(), (size_t)3);

    auto p0 = DecryptForInspect(h.packets[0]);
    auto p1 = DecryptForInspect(h.packets[1]);
    auto p2 = DecryptForInspect(h.packets[2]);
    CHECK_EQ(rd32(p0, XH2_OPCODE_OFF), CMD_REGISTER);   // 777
    CHECK_EQ(rd32(p1, XH2_OPCODE_OFF), CMD_FLAG_30);    // 779
    CHECK_EQ(rd32(p2, XH2_OPCODE_OFF), CMD_SET_FLAGS);  // 775
}

// ============================================================================
// T6 — Encrypt/Decrypt roundtrip (driver'un kendisi gibi davran)
// ============================================================================
TEST(t6_encrypt_decrypt_roundtrip)
{
    uint64_t respPtr = 0xDEADBEEFCAFE0000;
    auto args = AxHunterPacketBuilder::MakeArgsU32(9999);
    auto req = AxHunterPacketBuilder::BuildRequest(CMD_READ_MEM, respPtr, args);
    auto wbcc = AxHunterPacketBuilder::MakeWbcc(0x200000000);
    std::memcpy(&req[XH2_WBCC_OFF], wbcc.data(), XH2_WBCC_LEN);

    auto plain = req; // kopya üstünde encrypt
    CHECK(AxHunterPacketBuilder::EncryptRequest(req));

    // Encrypt opcode+Wbcc+args bölgesini değiştirmeli
    bool changed = false;
    for (size_t i = XH2_OPCODE_OFF; i < req.size(); ++i)
        if (req[i] != plain[i]) { changed = true; break; }
    CHECK(changed);

    // Decrypt geri getirmeli — ama DecryptResponse LCG_DECRYPT_XOR kullanır,
    // EncryptRequest LCG_XOR_KEY kullanır. Request→response farklı yönlendirme.
    // Test: manual LCG decrypt (encrypt ile aynı keystream) ile geri çözelim.
    uint32_t sk = *reinterpret_cast<uint32_t*>(plain.data() + 32);
    uint32_t s = LCG_INIT_ADDEND - (LCG_INIT_MUL * (sk ^ LCG_XOR_KEY));
    for (size_t i = 36; i < req.size(); ++i)
    {
        s = (s * LCG_STEP_MUL) + LCG_STEP_ADD;
        req[i] ^= static_cast<uint8_t>((s >> 23) & 0xFF);
    }
    CHECK_EQ(rd32(req, XH2_OPCODE_OFF), CMD_READ_MEM);
    CHECK_EQ(rd32(req, XH2_ARG_OFF), (uint32_t)9999);
}

// ============================================================================
// T7 — WbmfAuth EA buffer
// ============================================================================
TEST(t7_ea_buffer_structure)
{
    auto ea = WbmfAuth::BuildEaBuffer(0x1FF00000000);

    CHECK(ea.size() >= 13 + 4);
    CHECK_EQ(ea[5], (uint8_t)5);           // EaNameLength = "WBCT\0" (buf[4]=Flags, buf[5]=EaNameLength)
    // EaName @ 8..12 (after NextEntryOffset@0, Flags@4, EaNameLength@5, EaValueLength@6)
    CHECK_EQ(rd32(ea, 8), (uint32_t)'W' | ((uint32_t)'B' << 8) |
                          ((uint32_t)'C' << 16) | ((uint32_t)'T' << 24));
    // Değer içinde WBCT magic + peBase
    CHECK_EQ(rd32(ea, 13), (uint32_t)'W' | ((uint32_t)'B' << 8) |
                          ((uint32_t)'C' << 16) | ((uint32_t)'T' << 24));
    CHECK_EQ(rd64(ea, 13 + 16), (uint64_t)0x1FF00000000);
}

// ============================================================================
// T8 — MockDriverClient
// ============================================================================
TEST(t8_mock_record_and_register)
{
    MockDriverClient mock;
    CHECK(!mock.IsReady());

    std::vector<uint8_t> blob(64, 0x41);
    CHECK(mock.Open(blob, L"\\Device\\xhunter2"));
    CHECK(mock.IsReady());

    std::vector<uint8_t> resp;
    int32_t st; uint64_t val;
    auto args = AxHunterPacketBuilder::MakeArgsU32(555);
    CHECK(mock.SendCommand(CMD_REGISTER, {}, args, resp, st, val));
    CHECK_EQ(st, 0);
    CHECK_EQ(mock.History().size(), (size_t)1);
    CHECK_EQ(mock.History()[0].opcode, CMD_REGISTER);
    CHECK_EQ(rd32(mock.History()[0].args, 0), (uint32_t)555);

    CHECK(mock.OpenProcessHandle(555, val) == false); // register'dan önce → başarısız
    CHECK(mock.IsPidRegistered(555) == false);
    CHECK(mock.RegisterProcess(555));
    CHECK(mock.IsPidRegistered(555));
    CHECK(mock.OpenProcessHandle(555, val));
    CHECK(val & 0x8000000000000000ULL);
}

// ============================================================================
// T9 — Transport-only IsReady
// ============================================================================
TEST(t9_transport_only_ready)
{
    Xhunter2Driver drv;
    CHECK(!drv.IsReady()); // ne device ne transport var

    TransportHarness h;
    drv.SetTransport(h.Make());
    CHECK(drv.IsReady()); // transport yeterli
}

// ============================================================================
int main()
{
    printf("=== xign_tests ===\n");
    RUN(t1_lcg_roundtrip);
    RUN(t1_lcg_determinism);
    RUN(t2_packet_header);
    RUN(t2_packet_wbcc);
    RUN(t3_f1_register_pid_in_args);
    RUN(t4_f1_openproc_pid_in_args);
    RUN(t5_register_opcode_sequence);
    RUN(t6_encrypt_decrypt_roundtrip);
    RUN(t7_ea_buffer_structure);
    RUN(t8_mock_record_and_register);
    RUN(t9_transport_only_ready);
    printf("=== %d passed, %d failed ===\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}