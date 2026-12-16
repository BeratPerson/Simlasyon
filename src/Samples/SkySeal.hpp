#pragma once
// ============================================================================
// SkySeal — Skycryptor (cryptomagic) ile şifreli payload hattı
//
//   ko_seal:  payload.dll
//               → ECIES encapsulate (secp256k1, cryptomagic) → capsule + 32B key
//               → AES-256-CBC (PKCS7) + SHA-256 bütünlük → payload.kosk
//               → private key hex → sk.txt
//
//   injector: payload.kosk + sk.txt
//               → ECIES decapsulate → AES decrypt → SHA-256 doğrula
//               → MapImage(size, buffer) — düz PE DİSKE İNMEZ
//
// XIGNCODE açısı: diskte/imajda yalnızca rastgele görünen .kosk blob'ı durur;
// private key olmadan decapsulate edilemez, simetrik key yalnızca hedef
// process'in belleğinde (map anı) düz PE olarak açılır.
//
// Biçim (.kosk):
//   [0x00] "KOSK" magic          (4 B)
//   [0x04] u32le version = 1     (4 B)
//   [0x08] SHA-256(plaintext)    (32 B)
//   [0x28] u32le capsuleLen
//   [0x2C] capsule (cryptomagic serileştirimi: ~107 B)
//   [+16] IV (AES-CBC)
//   [+]   ciphertext (AES-256-CBC + PKCS7)
//
// Bağımlılık: skycryptor (cryptomagic C API) + mbedcrypto. Header-only;
// testler SealBuffer/UnsealBuffer'ı doğrudan kullanır.
// ============================================================================
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#include <Windows.h>

#include <mbedtls/cipher.h>
#include <mbedtls/sha256.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>

#include "Proxy_C.h"   // cryptomagic C API (third_party/cryptomagic/include)

namespace SkySeal
{
    inline constexpr uint32_t kVersion = 1;
    inline constexpr size_t   kHeaderSize = 4 + 4 + 32 + 4;  // magic+ver+sha+capLen
    inline constexpr size_t   kSymKeyLen = 32;               // AES-256
    inline constexpr size_t   kIvLen = 16;

    // ---------------------------------------------------------------- helpers
    inline void WriteU32LE(std::vector<uint8_t>& v, uint32_t x)
    {
        v.push_back(uint8_t(x));
        v.push_back(uint8_t(x >> 8));
        v.push_back(uint8_t(x >> 16));
        v.push_back(uint8_t(x >> 24));
    }

    inline bool ReadU32LE(const uint8_t* p, uint32_t& x)
    {
        x = uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
        return true;
    }

    inline void Sha256(const uint8_t* data, size_t len, uint8_t out[32])
    {
        mbedtls_sha256_context ctx;
        mbedtls_sha256_init(&ctx);
        mbedtls_sha256_starts(&ctx, 0);
        mbedtls_sha256_update(&ctx, data, len);
        mbedtls_sha256_finish(&ctx, out);
        mbedtls_sha256_free(&ctx);
    }

    inline std::vector<uint8_t> RandomBytes(size_t n)
    {
        std::vector<uint8_t> out(n);
        mbedtls_ctr_drbg_context drbg;
        mbedtls_entropy_context entropy;
        mbedtls_ctr_drbg_init(&drbg);
        mbedtls_entropy_init(&entropy);
        mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, nullptr, 0);
        mbedtls_ctr_drbg_random(&drbg, out.data(), n);
        mbedtls_ctr_drbg_free(&drbg);
        mbedtls_entropy_free(&entropy);
        return out;
    }

    inline std::string ToHex(const uint8_t* p, size_t n)
    {
        static const char* d = "0123456789abcdef";
        std::string s;
        s.reserve(n * 2);
        for (size_t i = 0; i < n; ++i)
        {
            s.push_back(d[p[i] >> 4]);
            s.push_back(d[p[i] & 0xF]);
        }
        return s;
    }

    // Boşluk/CR/LF tolere eder; uzunluk 1..64 çift hex char (32B'a kadar).
    inline bool FromHex(const std::string& hex, std::vector<uint8_t>& out)
    {
        std::string h;
        h.reserve(hex.size());
        for (char c : hex)
            if (c != ' ' && c != '\r' && c != '\n' && c != '\t') h.push_back(c);
        if (h.empty() || h.size() % 2 || h.size() > kSymKeyLen * 2) return false;
        out.assign(h.size() / 2, 0);
        for (size_t i = 0; i < out.size(); ++i)
        {
            int hi = -1, lo = -1;
            for (int c = 0; c < 16; ++c)
            {
                if (h[i * 2] == "0123456789abcdef"[c]) hi = c;
                if (h[i * 2 + 1] == "0123456789abcdef"[c]) lo = c;
            }
            if (hi < 0 || lo < 0) return false;
            out[i] = uint8_t((hi << 4) | lo);
        }
        return true;
    }

    // --------------------------------------------------------------- AES-CBC
    inline std::vector<uint8_t> AesCbcEncrypt(
        const uint8_t key[kSymKeyLen], const uint8_t iv[kIvLen],
        const uint8_t* plain, size_t plainLen)
    {
        // PKCS7 padding (manuel — mbedtls finish CBC'de padding eklemez)
        size_t pad = 16 - (plainLen % 16);
        std::vector<uint8_t> padded(plainLen + pad, uint8_t(pad));
        memcpy(padded.data(), plain, plainLen);

        std::vector<uint8_t> out(padded.size() + 16);
        size_t outLen = 0;
        mbedtls_cipher_context_t ctx;
        mbedtls_cipher_init(&ctx);
        const mbedtls_cipher_info_t* info =
            mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_256_CBC);
        mbedtls_cipher_setup(&ctx, info);
        mbedtls_cipher_setkey(&ctx, key, 256, MBEDTLS_ENCRYPT);
        mbedtls_cipher_setiv(&ctx, iv, kIvLen, nullptr);
        mbedtls_cipher_update(&ctx, padded.data(), padded.size(), out.data(), &outLen);
        size_t fl = 0;
        mbedtls_cipher_finish(&ctx, out.data() + outLen, &fl);
        outLen += fl;
        mbedtls_cipher_free(&ctx);
        out.resize(outLen);
        return out;
    }

    inline bool AesCbcDecrypt(
        const uint8_t key[kSymKeyLen], const uint8_t iv[kIvLen],
        const uint8_t* ct, size_t ctLen,
        std::vector<uint8_t>& out, std::string& err)
    {
        if (ctLen == 0 || ctLen % 16) { err = "ciphertext length not block-aligned"; return false; }
        out.assign(ctLen, 0);
        size_t outLen = 0;
        mbedtls_cipher_context_t ctx;
        mbedtls_cipher_init(&ctx);
        const mbedtls_cipher_info_t* info =
            mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_256_CBC);
        mbedtls_cipher_setup(&ctx, info);
        mbedtls_cipher_setkey(&ctx, key, 256, MBEDTLS_DECRYPT);
        mbedtls_cipher_setiv(&ctx, iv, kIvLen, nullptr);
        mbedtls_cipher_update(&ctx, ct, ctLen, out.data(), &outLen);
        size_t fl = 0;
        mbedtls_cipher_finish(&ctx, out.data() + outLen, &fl);
        outLen += fl;
        mbedtls_cipher_free(&ctx);
        out.resize(outLen);

        // PKCS7 pad strip
        uint8_t pad = out.back();
        if (pad == 0 || pad > 16 || pad > out.size()) { err = "bad PKCS7 padding"; out.clear(); return false; }
        for (size_t i = out.size() - pad; i < out.size(); ++i)
            if (out[i] != pad) { err = "bad PKCS7 padding bytes"; out.clear(); return false; }
        out.resize(out.size() - pad);
        return true;
    }

    // ------------------------------------------------------------ seal/unseal
    // payload.dll → .kosk blob + 32B private key (hex'e ko_seal çevirir)
    inline bool SealBuffer(const uint8_t* plain, size_t plainLen,
                           std::vector<uint8_t>& out,
                           std::vector<uint8_t>& privateKey32,
                           std::string& err)
    {
        privateKey32.assign(kSymKeyLen, 0);
        if (plainLen < 2) { err = "input too small"; return false; }

        proxylib_init();
        void* cm = proxylib_new();
        void* sk = proxylib_generate_private_key(cm);
        void* pk = proxylib_get_public_key(sk);

        char* symKey = nullptr;
        int symKeyLen = 0;
        void* capsule = proxylib_encapsulate(cm, pk, &symKey, &symKeyLen);

        char* capBytes = nullptr;
        int capLen = 0;
        proxylib_capsule_to_bytes(capsule, &capBytes, &capLen);

        char* skBytes = nullptr;
        int skBytesLen = 0;
        proxylib_private_key_to_bytes(sk, &skBytes, &skBytesLen);

        // private key: sağa hizala (mbedtls_mpi_size leading-zero yiyebilir)
        if (skBytesLen > (int)kSymKeyLen) skBytesLen = (int)kSymKeyLen;
        memcpy(privateKey32.data() + (kSymKeyLen - skBytesLen), skBytes, skBytesLen);
        free(skBytes);

        auto iv = RandomBytes(kIvLen);
        auto ct = AesCbcEncrypt((const uint8_t*)symKey, iv.data(), plain, plainLen);

        uint8_t sha[32];
        Sha256(plain, plainLen, sha);

        out.clear();
        out.insert(out.end(), { 'K', 'O', 'S', 'K' });
        WriteU32LE(out, kVersion);
        out.insert(out.end(), sha, sha + 32);
        WriteU32LE(out, uint32_t(capLen));
        out.insert(out.end(), (const uint8_t*)capBytes, (const uint8_t*)capBytes + capLen);
        out.insert(out.end(), iv.begin(), iv.end());
        out.insert(out.end(), ct.begin(), ct.end());

        free(symKey);
        free(capBytes);
        proxylib_capsule_free(capsule);
        proxylib_public_key_free(pk);
        proxylib_private_key_free(sk);
        proxylib_clear(cm);
        return true;
    }

    // .kosk blob + 32B private key → düz PE
    inline bool UnsealBuffer(const uint8_t* blob, size_t blobLen,
                             const uint8_t privateKey[kSymKeyLen],
                             std::vector<uint8_t>& out,
                             std::string& err)
    {
        if (blobLen < kHeaderSize + 4 + 16 + 16) { err = "blob too small"; return false; }
        if (memcmp(blob, "KOSK", 4) != 0) { err = "bad magic"; return false; }
        uint32_t ver = 0;
        ReadU32LE(blob + 4, ver);
        if (ver != kVersion) { err = "unsupported version"; return false; }

        uint32_t capLen = 0;
        ReadU32LE(blob + 40, capLen);
        size_t capOff = 44;
        if (capLen < 16 || capOff + capLen + kIvLen + 16 > blobLen)
        { err = "truncated blob"; return false; }

        auto iv = blob + capOff + capLen;
        const uint8_t* ct = iv + kIvLen;
        size_t ctLen = blobLen - (capOff + capLen + kIvLen);

        proxylib_init();
        void* cm = proxylib_new();
        void* sk = proxylib_private_key_from_bytes(cm, (const char*)privateKey, (int)kSymKeyLen);
        void* capsule = proxylib_capsule_from_bytes(cm, (char*)blob + capOff, (int)capLen);

        char* symKey = nullptr;
        int symKeyLen = 0;
        proxylib_decapsulate(cm, capsule, sk, &symKey, &symKeyLen);

        std::vector<uint8_t> plain;
        bool ok = false;
        if (symKeyLen == (int)kSymKeyLen)
            ok = AesCbcDecrypt((const uint8_t*)symKey, iv, ct, ctLen, plain, err);
        else
            err = "unexpected symmetric key length";

        free(symKey);
        proxylib_capsule_free(capsule);
        proxylib_private_key_free(sk);
        proxylib_clear(cm);

        if (ok)
        {
            uint8_t sha[32];
            Sha256(plain.data(), plain.size(), sha);
            if (memcmp(sha, blob + 8, 32) != 0)
            { err = "SHA-256 mismatch (corrupted or tampered)"; plain.clear(); return false; }
        }
        out = std::move(plain);
        return ok;
    }

    // ------------------------------------------------------------- dosya katmanı
    inline bool ReadWholeFile(const std::wstring& path, std::vector<uint8_t>& out)
    {
        FILE* f = nullptr;
        if (_wfopen_s(&f, path.c_str(), L"rb") != 0 || !f) return false;
        fseek(f, 0, SEEK_END);
        long n = ftell(f);
        fseek(f, 0, SEEK_SET);
        if (n <= 0) { fclose(f); return false; }
        out.resize(size_t(n));
        size_t rd = fread(out.data(), 1, size_t(n), f);
        fclose(f);
        out.resize(rd);
        return rd == size_t(n);
    }

    inline bool WriteWholeFile(const std::wstring& path, const uint8_t* data, size_t len)
    {
        FILE* f = nullptr;
        if (_wfopen_s(&f, path.c_str(), L"wb") != 0 || !f) return false;
        fwrite(data, 1, len, f);
        fclose(f);
        return true;
    }

    // Private key arama: KO_SK env (hex) → <exe dizini>\sk.txt → .\sk.txt
    inline bool FindPrivateKey(std::vector<uint8_t>& key32, std::wstring& err)
    {
        wchar_t envBuf[256] = {};
        if (GetEnvironmentVariableW(L"KO_SK", envBuf, 256))
        {
            std::string hexA(envBuf);   // ASCII hex
            std::vector<uint8_t> k;
            if (FromHex(hexA, k))
            {
                key32.assign(kSymKeyLen, 0);
                memcpy(key32.data() + (kSymKeyLen - k.size()), k.data(), k.size());
                return true;
            }
            err = "KO_SK env hex parse failed";
            return false;
        }

        wchar_t exePath[MAX_PATH] = {};
        DWORD n = GetModuleFileNameW(nullptr, exePath, MAX_PATH);
        std::wstring candidates[2];
        if (n)
        {
            std::wstring dir(exePath);
            size_t slash = dir.find_last_of(L"\\/");
            if (slash != std::wstring::npos) dir.resize(slash);
            candidates[0] = dir + L"\\sk.txt";
        }
        candidates[1] = L"sk.txt";
        for (const auto& c : candidates)
        {
            std::vector<uint8_t> raw;
            if (ReadWholeFile(c, raw))
            {
                std::string hexA(raw.begin(), raw.end());   // ASCII hex
                std::vector<uint8_t> k;
                if (FromHex(hexA, k))
                {
                    key32.assign(kSymKeyLen, 0);
                    memcpy(key32.data() + (kSymKeyLen - k.size()), k.data(), k.size());
                    return true;
                }
            }
        }
        err = "private key not found (KO_SK env or sk.txt next to exe)";
        return false;
    }

    // ko_seal: dosya → .kosk + sk.txt
    inline bool SealFile(const std::wstring& dllPath,
                         const std::wstring& outKosk,
                         const std::wstring& outSkHex,
                         std::string& err)
    {
        std::vector<uint8_t> plain, blob, sk32;
        if (!ReadWholeFile(dllPath, plain)) { err = "cannot read input: " + dllPath; return false; }
        if (!SealBuffer(plain.data(), plain.size(), blob, sk32, err)) return false;
        if (!WriteWholeFile(outKosk, blob.data(), blob.size())) { err = "cannot write: " + outKosk; return false; }
        std::string hex = ToHex(sk32.data(), sk32.size());
        if (!WriteWholeFile(outSkHex, (const uint8_t*)hex.c_str(), hex.size()))
        { err = "cannot write: " + outSkHex; return false; }
        return true;
    }

    // injector: .kosk dosyası → düz PE (key: KO_SK env / sk.txt)
    inline bool UnsealFile(const std::wstring& koskPath,
                           std::vector<uint8_t>& out,
                           std::wstring& err)
    {
        std::vector<uint8_t> blob, key32;
        if (!ReadWholeFile(koskPath, blob)) { err = L"cannot read " + koskPath; return false; }
        std::string errA;
        if (!UnsealBuffer(blob.data(), blob.size(), key32.data(), out, errA))
        { err = L"unseal: " + std::wstring(errA.begin(), errA.end()); return false; }
        return true;
    }
} // namespace SkySeal