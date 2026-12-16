# Unit tests — bağımsız minimal framework (gtest bağımlılığı yok)
cmake_minimum_required(VERSION 3.20)

add_executable(xign_tests
    xign_tests.cpp
    ${CMAKE_SOURCE_DIR}/src/Samples/ManualMapXign.cpp
    ${CMAKE_SOURCE_DIR}/src/Samples/GameMemory.cpp
)
target_link_libraries(xign_tests PRIVATE dalga_core BlackBoneIncludes skycryptor)
set_property(TARGET xign_tests PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
if(MSVC)
    target_compile_options(xign_tests PRIVATE /W3 /permissive-)
endif()

add_test(NAME xign_tests COMMAND xign_tests)