cmake_minimum_required(VERSION 3.20)
project(KOBypass LANGUAGES C CXX)

# ============================================================================
# Knight Online XIGNCODE3 bypass toolkit — root build
#
# Targets:
#   dalga_core   - Xhunter2 driver client / WBMF auth / LCG crypto (static lib)
#   xignrecon    - Dalga recon CLI (was src/Dalga/main.cpp)
#   ko_samples   - BlackBone injector UI (InjectorUI.cpp)
#   ko_inject    - Console injector + verify harness (Main.cpp)
#   ko_payload   - Injected payload DLL (payload.cpp, x86)
#   xign_tests   - Unit tests (no external framework)
#
# Recommended:
#   cmake -S . -B build -A Win32
#   cmake --build build --config Release
# ============================================================================

if(NOT MSVC)
    message(FATAL_ERROR "MSVC toolchain required (BlackBone).")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# BlackBone vendored at third_party/Blackbone (DarthTon/Blackbone, clone 2026-12)
set(BLACKBONE_ROOT ${CMAKE_CURRENT_SOURCE_DIR}/third_party/Blackbone/src)

add_subdirectory(third_party/Blackbone/src/Blackbone blackbone)

# BlackBone'u MT (static CRT) ile derle — enjektör/payload tarafı da MT kullanıyor
set_property(TARGET BlackBone PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

# BlackBone is a static lib whose internal includes assume ${BLACKBONE_ROOT}
# as the include root (includes look like "BlackBone/Process/Process.h").
# INTERFACE lib: include path + BlackBone static lib + DIA GUIDs + ole32.
add_library(BlackBoneIncludes INTERFACE)
target_include_directories(BlackBoneIncludes INTERFACE ${BLACKBONE_ROOT})
target_link_libraries(BlackBoneIncludes INTERFACE BlackBone)
# diaguids: PDBHelper.cpp CLSID_DiaSource/IID_IDiaDataSource GUID'lerini extern
# bekler. Vendor'lı lib'ler: 3rd_party/DIA/lib/diaguids.lib (x86) ve
# 3rd_party/DIA/lib/amd64/diaguids.lib (x64).
if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    target_link_libraries(BlackBoneIncludes INTERFACE
        "${BLACKBONE_ROOT}/3rd_party/DIA/lib/amd64/diaguids.lib" ole32)
else()
    target_link_libraries(BlackBoneIncludes INTERFACE
        "${BLACKBONE_ROOT}/3rd_party/DIA/lib/diaguids.lib" ole32)
endif()

# ============================================================================
# Skycryptor (cryptomagic) — ECIES-KEM: secp256k1 capsule + 32B simetrik key
#
#   mbedcrypto  - mbedtls 2.7.5 kaynaktan static (ecp/sha256/pkcs5/aes/cipher)
#   skycryptor  - cryptomagic C++ kaynaklari (Proxy_C API + ECPoint/ECScalar)
#
# Kullanim: payload.dll "seal" (ko_seal) → capsule + AES-256-CBC sarilir
# (.kosk). Injector private key ile decapsulate edip duz PE'yi DISKE
# INMEZ, bellekten MapImage(size, buffer) ile map eder.
# ============================================================================
set(MBEDTLS_ROOT ${CMAKE_CURRENT_SOURCE_DIR}/third_party/mbedtls)
set(SKYCRYPTOR_ROOT ${CMAKE_CURRENT_SOURCE_DIR}/third_party/cryptomagic)

# mbedtls: library/*.c toplanir (net_sockets/ssl obj'leri sadece referans
# edilirse çekilir; static lib'de zararsiz). Config: include/mbedtls/config.h
file(GLOB MBEDTLS_CRYPTO_SRC ${MBEDTLS_ROOT}/library/*.c)
add_library(mbedcrypto STATIC ${MBEDTLS_CRYPTO_SRC})
target_include_directories(mbedcrypto PUBLIC
    ${MBEDTLS_ROOT}/include
    ${MBEDTLS_ROOT}/library)
if(MSVC)
    target_compile_options(mbedcrypto PRIVATE /w)   # vendor: warning sessiz
    target_compile_definitions(mbedcrypto PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()

add_library(skycryptor STATIC
    ${SKYCRYPTOR_ROOT}/src/Proxy_C.cpp
    ${SKYCRYPTOR_ROOT}/src/ECPoint.cpp
    ${SKYCRYPTOR_ROOT}/src/ECScalar.cpp
    ${SKYCRYPTOR_ROOT}/src/Hasher.cpp
    ${SKYCRYPTOR_ROOT}/src/MBED_TLS_VersionInfo.cpp
    ${SKYCRYPTOR_ROOT}/src/VersionInfoMap.cpp
    ${SKYCRYPTOR_ROOT}/src/ProxyLibException.cpp)
target_include_directories(skycryptor PUBLIC
    ${SKYCRYPTOR_ROOT}/include
    ${SKYCRYPTOR_ROOT}/src
    ${SKYCRYPTOR_ROOT}/src/include)
target_link_libraries(skycryptor PUBLIC mbedcrypto)

add_subdirectory(src/Dalga)
add_subdirectory(src/Samples)

option(KO_BUILD_TESTS "Build unit tests" ON)
if(KO_BUILD_TESTS)
    add_subdirectory(src/Tests)
endif()