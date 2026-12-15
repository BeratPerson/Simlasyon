// LOCAL PATCH (KOBypass): MASM-less fallback for Syscall*.asm.
// The BlackBone static library contains no callers of syscall_stub —
// only BlackBoneTest/Samples do — so a stub is link-safe. If real
// syscalls are ever needed from this build, install the VS "C++ MASM"
// component and reconfigure (CMake will pick the .asm automatically).
#include "Syscall.h"

extern "C" void* syscall_stub()
{
    return nullptr;
}