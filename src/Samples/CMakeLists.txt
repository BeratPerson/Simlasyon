# Samples — BlackBone injector (UI + console) + manual-map payload
#
# Targets:
#   ko_samples  - Win32 UI injector (InjectorUI.cpp, WinMain)
#   ko_inject   - Console injector + verify harness (Main.cpp)
#   ko_payload  - Injected payload DLL (dllmain.cpp, x86, CRT minimal)
#
# Not: vcxproj'da Main.cpp/ManualMap.cpp/dllmain.cpp ExcludedFromBuild idi;
# CMake'de her hedef kendi kaynak listesini verir.

cmake_minimum_required(VERSION 3.20)

set(SAMPLES_COMMON_SOURCES
    ManualMapXign.cpp
    XignProcessController.cpp
)

# BlackBone include kökü ${BLACKBONE_ROOT} (root CMakeLists'te ayarlanır);
# buradan ek olarak Dalga include'ları ve kendi dizinimiz lazım.
set(SAMPLES_INCLUDES
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/../Dalga/include
)

# ---------------------------------------------------------------------------
# ko_samples — Win32 UI injector
# ---------------------------------------------------------------------------
add_executable(ko_samples WIN32
    InjectorUI.cpp
    GameMemory.cpp
    ${SAMPLES_COMMON_SOURCES}
)

target_include_directories(ko_samples PRIVATE ${SAMPLES_INCLUDES})
target_link_libraries(ko_samples PRIVATE
    BlackBoneIncludes
    dalga_core
    skycryptor
    comdlg32
)
set_property(TARGET ko_samples PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
set_property(TARGET ko_samples PROPERTY WIN32_EXECUTABLE TRUE)

if(MSVC)
    target_compile_options(ko_samples PRIVATE /W4 /permissive- /Zi)
    target_link_options(ko_samples PRIVATE "/DEBUG:FULL")
endif()

# ---------------------------------------------------------------------------
# ko_inject — Console injector + verify harness
# ---------------------------------------------------------------------------
add_executable(ko_inject
    Main.cpp
    GameMemory.cpp
    ${SAMPLES_COMMON_SOURCES}
)

target_include_directories(ko_inject PRIVATE ${SAMPLES_INCLUDES})
target_link_libraries(ko_inject PRIVATE
    BlackBoneIncludes
    dalga_core
    skycryptor
)
set_property(TARGET ko_inject PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

if(MSVC)
    target_compile_options(ko_inject PRIVATE /W4 /permissive- /Zi)
    target_link_options(ko_inject PRIVATE "/DEBUG:FULL")
endif()

# ---------------------------------------------------------------------------
# ko_payload — injected payload DLL (berat.dll karşılığı)
# x86 (Win32 hedef process). CRT'siz/minimal: DllMain + kendi worker thread'i.
# ---------------------------------------------------------------------------
add_library(ko_payload SHARED
    Payload/payload.cpp
)

target_include_directories(ko_payload PRIVATE ${SAMPLES_INCLUDES})
target_link_libraries(ko_payload PRIVATE user32 gdi32 ws2_32)

# HB responder recv hook'u — A/B test: -DKO_PAYLOAD_HB_RESPONDER=OFF ile
# derlenen payload HB hook'suz gidip oyun açılıyor mu? (x3 timeout teorisi B
# vs recv hook teorisi A ayrımı)
option(KO_PAYLOAD_HB_RESPONDER "payload.cpp: ws2_32 recv/WSARecv HB responder hook" ON)
if(NOT KO_PAYLOAD_HB_RESPONDER)
    target_compile_definitions(ko_payload PRIVATE PAYLOAD_HB_RESPONDER=0)
endif()
set_property(TARGET ko_payload PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
set_target_properties(ko_payload PROPERTIES OUTPUT_NAME "payload" PREFIX "")

if(MSVC)
    target_compile_options(ko_payload PRIVATE /W4 /permissive- /Zi)
    target_link_options(ko_payload PRIVATE "/DEBUG:FULL")
    # Not: payload x86 CRT'siz hedeflenmişti (ROADMAP Faz 0.4) ama dllmain'de
    # __try/__except + CRT sembol bağımlılığı var; şimdilik normal CRT ile
    # link ediliyor. Gerçek minimal-CRT geçişi payload'ı yeniden yazınca gelecek.
endif()

# ---------------------------------------------------------------------------
# ko_seal — Skycryptor sealed payload packer (payload.dll → .kosk + sk.txt)
# ---------------------------------------------------------------------------
add_executable(ko_seal SealTool.cpp)

target_link_libraries(ko_seal PRIVATE skycryptor)
set_property(TARGET ko_seal PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

if(MSVC)
    target_compile_options(ko_seal PRIVATE /W4 /permissive-)
endif()