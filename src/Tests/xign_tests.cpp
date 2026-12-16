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
// T10-T13 — HbProto: capture.pcapng'den çıkarılan gerçek frame'ler üzerinde
// wire protokolü doğrulaması (XIGNCODE HB responder, ROADMAP F3 ağ tarafı)
// ============================================================================
#include "../Samples/Payload/HbProto.hpp"

// capture.pcapng 185.157.40.5:15001 — ham frame'ler (lab_out/hb_frames.txt)
static const char* kHexReq1 =
    "aa55110201a1d676cb9d4a8e005706b1663085ee0a8099000ab705a8c5ba003ca8795bd5a8d0e540"
    "edfc4f900455b7ea75564cbc7b5e3ecc44faf028364be00894ca9ac6f5fadd594f8eee87ffba6404cf2f963cdb88"
    "9278187910a3ad8f7375b1118bd295e909f2b1c17692394a729134d72706aca75375e217b501f47915b648d7e63e22"
    "e7e575247bb5b1907d2631764169dfe241df4536dcfc69eceed246e83ac54c1ac73fed8cd567579683fa590520f00a"
    "72ec7cbbdaffef90183d96fc3772050767ff94448214ba09c5ba9ad57a5c297f62b344f70d37e56ea274e092b33d9a"
    "48051932f5e5576358146f1351e1b27e61ba6710d3cdc550fc4156a7ff914188e9dd1b22c68cf251705d07ee854508"
    "3ef0878e2f840b348d2885eb5bacef246bdda2f97ed117c7e25148520ba2b4807fc0717386b5ebd9ecd9dc042dc419"
    "0aa5c99f936db038428fbd091b9f83fb49fb8b2c34efd6b0e83351e7d7a78d8d6646b3bce304d095d190feef780ac8"
    "6910c44c564d74ec504280a7f7d71916f0cc8e99c697582cbe7a0163f9db1eea2500461e22e9461c8b19c6c14a3950"
    "26913edc59be6592a50f25db07b49954092fb09316c97205453a912715c6e70969a87f495fbffad6330e97b6b4acd2"
    "a63bad476685d9fdbffb390ebb4ebb9fbf7ca89324e05ef847257ba23152f79370ed7d0562b36dbe5f795f8d3d3eb9"
    "dbe7f5b80b7ea27d96dba171a91c7d83365ec46419a9b98155aa";

static const char* kHexK23 =
    "aa55110001dcc72f9d93d73fee8161968fe8aa7cc255aa";

static const char* kHexF39 =
    "aa552100015656c7c53dfde7d7abe621afb3481b1b83354e2e5dc2b7853b57c37be453183255aa";

// 462B TCP payload = 439B sync frame + 23B keepalive (capture: t=184.702)
static const char* kHexSync462 =
    "aa55b1010115c6c85cfe67a876471d68d5743e9de6feb09162edd4b904bbc3ac233b12fa98e472395f5b95d3f53b7"
    "b5f3f8183814d93dc48de761b585ba0e3fb52a845703c7f95f3de512986c7136b0292a387298086efbcaf7fd7e349"
    "4f53b1f3158af6fc9565d6202e6c37cfe5a2e9b354812ffbccc74d27fb31b1ce466a00e374f6816e01c846b569c67"
    "cf81550c5d3cf0e6320d2379e2a2c9a1bf3e8fc7943d561c371deddd6faa44399324ace81b9a40e03b7c247dd1623"
    "179273771148722945e9fa1cc5f395f418f6c33b64bc301f3cd30b8658c323da8b286513b786de385e46f9e053abd"
    "1c479715340a9baa50da25da7cc07989345338e2df53c969e2b9f17c1f155a832076ba7d9701df41b92d81ddd601f"
    "8bce7b1ce69bdc39255ce49dbaf587799b5866f0f596532814b1539bcb91b8d4f5dbb1c3d5917841320b569e4c139"
    "06b0f6cfc11d0735b2917423c58723c215318c03b0df026e38c939af79a1e237e385b77f02abf4f422785bdfef7e2"
    "6b4b247a4b0f8664a20ec530372b843d24b9932836aeea6baa75055e87efe452d33b4cb7876732aff16ef69f7d874"
    "f838814f363aa7a57f62a1300590d3640467955aaaa5511000209dc95b40004e33a8f683e7db0b47c9e55aa";

// t10 — WalkFrames: tek frame (23B) + birleşik frame'ler (439+23 = 462B)
TEST(t10_walk_frames)
{
    uint8_t k23[64]; size_t n23 = HbProto::FromHex(kHexK23, k23, sizeof(k23));
    CHECK_EQ(n23, (size_t)23);
    CHECK_EQ(HbProto::FrameTotal(k23), (uint16_t)23);

    int count = 0; uint16_t total0 = 0;
    HbProto::WalkFrames(k23, n23, [&](size_t off, uint16_t total) {
        CHECK_EQ(off, (size_t)0);
        total0 = total; ++count;
    });
    CHECK_EQ(count, 1);
    CHECK_EQ(total0, (uint16_t)23);

    // 462B = 439B sync + 23B keepalive → 2 frame, sırayla
    uint8_t sync[512]; size_t nSync = HbProto::FromHex(kHexSync462, sync, sizeof(sync));
    CHECK_EQ(nSync, (size_t)462);
    CHECK_EQ(HbProto::FrameTotal(sync), (uint16_t)439);

    count = 0;
    uint16_t totals[4] = {};
    HbProto::WalkFrames(sync, nSync, [&](size_t off, uint16_t total) {
        totals[count] = total;
        ++count;
    });
    CHECK_EQ(count, 2);
    CHECK_EQ(totals[0], (uint16_t)439);
    CHECK_EQ(totals[1], (uint16_t)23);
}

// t11 — FrameFeeder: 535B challenge iki parça halinde gelir (200 + 335)
TEST(t11_feeder_reassembly)
{
    uint8_t req[600]; size_t n = HbProto::FromHex(kHexReq1, req, sizeof(req));
    CHECK_EQ(n, (size_t)535);
    CHECK_EQ(HbProto::FrameTotal(req), (uint16_t)535);

    HbProto::FrameFeeder feeder;

    // Parça 1: 200B — frame eksik, frame üretilmemeli
    int count = 0;
    feeder.Feed(req, 200, [&](const uint8_t*, uint16_t) { ++count; });
    CHECK_EQ(count, 0);
    CHECK(feeder.TailLen() > 0);

    // Parça 2: kalan 335B → tam frame oluşmalı
    feeder.Feed(req + 200, 335, [&](const uint8_t* frame, uint16_t total) {
        CHECK_EQ(total, (uint16_t)535);
        CHECK(memcmp(frame, req, 535) == 0);
        ++count;
    });
    CHECK_EQ(count, 1);

    // Üç parça daha agresif: 7 + 528 (header tamam ama trailer eksik) + tam
    HbProto::FrameFeeder f2;
    count = 0;
    f2.Feed(req, 7, [](const uint8_t*, uint16_t) {});      // sadece header+1
    f2.Feed(req + 7, 521, [](const uint8_t*, uint16_t) {}); // 528'e kadar
    CHECK_EQ(f2.TailLen() > 0 ? 1 : 0, 1);                  // hâlâ partial
    f2.Feed(req + 528, 7, [&](const uint8_t*, uint16_t) { ++count; });
    CHECK_EQ(count, 1);

    // keepalive + 39B frame birleşik tek recv → 2 frame
    uint8_t ka39[64]; size_t nka = HbProto::FromHex(kHexK23, ka39, sizeof(ka39));
    uint8_t f39[64]; size_t nf39 = HbProto::FromHex(kHexF39, f39, sizeof(f39));
    uint8_t both[128];
    memcpy(both, ka39, nka);
    memcpy(both + nka, f39, nf39);
    HbProto::FrameFeeder f3;
    count = 0;
    f3.Feed(both, nka + nf39, [&](const uint8_t*, uint16_t) { ++count; });
    CHECK_EQ(count, 2);
    CHECK_EQ(f3.TailLen(), (size_t)0);
}

// t12 — IsHbFrame + BuildEchoResponse: gerçek REQ1 üzerinde
TEST(t12_echo_response)
{
    uint8_t req[600]; size_t n = HbProto::FromHex(kHexReq1, req, sizeof(req));
    CHECK(HbProto::IsHbFrame(req, n));

    uint8_t echo[535] = {};
    size_t en = HbProto::BuildEchoResponse(req, echo);
    CHECK_EQ(en, (size_t)535);
    CHECK(memcmp(echo, req, 535) == 0);   // ECHO modu: birebir
    CHECK(HbProto::IsHbFrame(echo, en));

    // keepalive 23B HB frame sayılmamalı
    uint8_t k23[64]; size_t n23 = HbProto::FromHex(kHexK23, k23, sizeof(k23));
    CHECK(!HbProto::IsHbFrame(k23, n23));
}

// t13 — Resync: şifreli gövde içinde sahte aa55 header pattern'i
TEST(t13_resync_garbage)
{
    // Gerçek 535B gövdesi rastgele → içinde "aa55" geçen yerler sahte
    // header sayılabilir. WalkFrames trailer doğrulasıyla atlamalı.
    uint8_t req[600]; size_t n = HbProto::FromHex(kHexReq1, req, sizeof(req));

    // Garbage + frame + garbage
    uint8_t stream[1024];
    size_t slen = 0;
    memset(stream, 0xC3, 9);                       // başta garbage
    stream[9] = 0xAA; stream[10] = 0x55; slen = 11; // sahte başlangıç (trailer yok)
    memcpy(stream + slen, req, n); slen += n;
    memset(stream + slen, 0x5A, 5); slen += 5;      // sonda garbage

    int count = 0;
    HbProto::WalkFrames(stream, slen, [&](size_t off, uint16_t total) {
        CHECK_EQ(total, (uint16_t)535);
        CHECK(memcmp(stream + off, req, 535) == 0);
        ++count;
    });
    CHECK_EQ(count, 1);   // sahte aa55 frame sayılmadı, gerçek frame bulundu

    // Sahte header: geçerli len ama GEÇİRSİZ trailer → atlanmalı
    uint8_t fake[9] = { 0xAA, 0x55, 0x03, 0x00, 0x01, 0x41, 0x42, 0x43, 0x44 };
    CHECK_EQ(HbProto::FrameTotal(fake), (uint16_t)9);       // 3 + 6
    CHECK(!HbProto::HasValidTrailer(fake, 9));              // 43 44 ≠ 55 aa
    int fc = 0;
    HbProto::WalkFrames(fake, 9, [&](size_t, uint16_t) { ++fc; });
    CHECK_EQ(fc, 0);

    // Eksik frame: geçerli header+trailer ama buffer yarıyor → frame değil
    uint8_t partial[7] = { 0xAA, 0x55, 0x03, 0x00, 0x01, 0x41, 0x42 };
    CHECK_EQ(HbProto::FrameTotal(partial), (uint16_t)9);    // 9 > 7 → beklenir
    fc = 0;
    HbProto::WalkFrames(partial, 7, [&](size_t, uint16_t) { ++fc; });
    CHECK_EQ(fc, 0);
}

// ============================================================================
// T14-T15 — SkySeal: Skycryptor (cryptomagic) ECIES capsule + AES-256-CBC
// sealed payload roundtrip (diskte düz PE kalmaması, ROADMAP F6/Skycryptor)
// ============================================================================
#include "../Samples/SkySeal.hpp"

TEST(t14_seal_unseal_roundtrip)
{
    // Sahte PE: 4 KB deterministik "random" gövde
    std::vector<uint8_t> plain(4096);
    uint32_t s = 0x12345678;
    for (auto& b : plain) { s = s * 1664525u + 1013904223u; b = uint8_t(s >> 24); }
    plain[0] = 'M'; plain[1] = 'Z';   // MZ imzası

    std::vector<uint8_t> blob, sk32, out;
    std::string err;
    CHECK(SkySeal::SealBuffer(plain.data(), plain.size(), blob, sk32, err));
    CHECK_EQ(blob.size() > plain.size(), true);   // capsule+IV+padding maliyeti
    CHECK_EQ(sk32.size(), (size_t)32);
    // private key > 0 (tümü sıfır olamaz)
    bool nonzero = false;
    for (auto b : sk32) nonzero |= (b != 0);
    CHECK_EQ(nonzero, true);

    // hex roundtrip (sk.txt yolu)
    std::vector<uint8_t> fromHex;
    CHECK(SkySeal::FromHex(SkySeal::ToHex(sk32.data(), sk32.size()), fromHex));
    CHECK(fromHex == sk32);

    // Unseal
    CHECK(SkySeal::UnsealBuffer(blob.data(), blob.size(), sk32.data(), out, err));
    CHECK_EQ(out.size(), plain.size());
    CHECK_EQ(memcmp(out.data(), plain.data(), plain.size()), 0);

    // İki ayrı seal farklı capsule üretir (random ephemeral keypair)
    std::vector<uint8_t> blob2, sk32b, out2;
    CHECK(SkySeal::SealBuffer(plain.data(), plain.size(), blob2, sk32b, err));
    CHECK(blob != blob2);
    CHECK(SkySeal::UnsealBuffer(blob2.data(), blob2.size(), sk32b.data(), out2, err));
    CHECK_EQ(out2, plain);
}

TEST(t15_seal_tamper_and_badkey)
{
    std::vector<uint8_t> plain(1024);
    for (size_t i = 0; i < plain.size(); ++i) plain[i] = uint8_t(i * 7 + 3);

    std::vector<uint8_t> blob, sk32, out;
    std::string err;
    CHECK(SkySeal::SealBuffer(plain.data(), plain.size(), blob, sk32, err));

    // 1) ciphertext ortasında 1 bayt flip → SHA-256 mismatch yakalar
    std::vector<uint8_t> tampered = blob;
    tampered[tampered.size() / 2] ^= 0xFF;
    CHECK(!SkySeal::UnsealBuffer(tampered.data(), tampered.size(), sk32.data(), out, err));

    // 2) yanlış private key → decapsulate farklı simetrik key → pad/sha fail
    std::vector<uint8_t> wrongKey(32, 0);
    wrongKey[31] = 1;
    CHECK(!SkySeal::UnsealBuffer(blob.data(), blob.size(), wrongKey.data(), out, err));

    // 3) bozuk magic
    std::vector<uint8_t> badMagic = blob;
    badMagic[0] = 'X';
    CHECK(!SkySeal::UnsealBuffer(badMagic.data(), badMagic.size(), sk32.data(), out, err));

    // 4) truncated blob
    CHECK(!SkySeal::UnsealBuffer(blob.data(), blob.size() - 20, sk32.data(), out, err));

    // 5) FromHex reddi: tek karakterlik uzunluk + geçersiz char
    std::vector<uint8_t> hx;
    CHECK(!SkySeal::FromHex("abc", hx));
    CHECK(!SkySeal::FromHex("zz", hx));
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
    RUN(t10_walk_frames);
    RUN(t11_feeder_reassembly);
    RUN(t12_echo_response);
    RUN(t13_resync_garbage);
    RUN(t14_seal_unseal_roundtrip);
    RUN(t15_seal_tamper_and_badkey);
    printf("=== %d passed, %d failed ===\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}