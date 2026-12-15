# Dalga — Xhunter2 driver client / WBMF auth / LCG crypto
cmake_minimum_required(VERSION 3.20)

set(XIGN_CORE_SOURCES
    include/kernel/XignDriverInterface.cpp
    include/kernel/WbmfAuth.cpp
    include/crypto/PacketBuilder.cpp
    include/crypto/LcgCrypto.cpp
)

add_library(dalga_core STATIC ${XIGN_CORE_SOURCES})

target_include_directories(dalga_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(dalga_core PUBLIC ntdll)

set_property(TARGET dalga_core PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

if(MSVC)
    target_compile_options(dalga_core PRIVATE /W4 /permissive-)
endif()

# Recon CLI (formerly the only target)
add_executable(xignrecon main.cpp)
target_link_libraries(xignrecon PRIVATE dalga_core)
set_property(TARGET xignrecon PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
if(MSVC)
    target_compile_options(xignrecon PRIVATE /W4 /permissive-)
endif()