// ============================================================================
// KOSymbols.h — Knight Online (patch 2640) karakter offset haritası
//
// Kaynak: KiraAmora61/KO-2640-Offset-Map (ko-2640-offsets.txt, ImageBase 0x400000)
// Not: Offset'ler 2640 build'e özgül. Farklı client build'inde AoB re-scan
//      gerekir. KO_PTR_CHR = 0x011299D0 (VA) → RVA 0xD299D0.
//
// Kullanım:
//   payload.cpp  → in-process okuma (PEB.ImageBaseAddress + RVA)
//   ko_inject    → remote okuma   (--charinfo, BlackBone memory().Read)
// ============================================================================
#pragma once
#include <cstdint>

namespace KOSymbols
{
    // Main module (KnightOnLine.exe) ImageBase
    constexpr uint32_t KO_IMAGE_BASE = 0x00400000;

    // CPlayerMySelf* pointer: mainModule + 0xD299D0 (VA 0x011299D0)
    constexpr uint32_t KO_RVA_PTR_CHR = 0x011299D0 - KO_IMAGE_BASE;

    // CPlayerMySelf alan ofsetleri (VA ofsetleri, RVA değil)
    struct KOCharOffsets
    {
        uint32_t ID;         // +0x6A0
        uint32_t NAME;       // +0x6A4  MSVC std::string (buf ptr)
        uint32_t NAME_LEN;   // +0x6B4  std::string size (buf+0x10)
        uint32_t LEVEL;      // +0x6D0
        uint32_t MAXHP;      // +0x6D4
        uint32_t HP;         // +0x6D8
        uint32_t MAXMP;      // +0xD5C
        uint32_t MP;         // +0xD60
        uint32_t GOLD;       // +0xD6C
        uint32_t EXP;        // +0xD78
        uint32_t NP;         // +0xD80
        uint32_t ZONE;       // +0xE00
    };

    constexpr KOCharOffsets KO = {
        0x6A0,  // ID
        0x6A4,  // NAME
        0x6B4,  // NAME_LEN
        0x6D0,  // LEVEL
        0x6D4,  // MAXHP
        0x6D8,  // HP
        0xD5C,  // MAXMP
        0xD60,  // MP
        0xD6C,  // GOLD
        0xD78,  // EXP
        0xD80,  // NP
        0xE00   // ZONE
    };
}