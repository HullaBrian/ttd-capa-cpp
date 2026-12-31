#ifndef CODESCAN_DISCOVERYPASS_HPP
#define CODESCAN_DISCOVERYPASS_HPP

#include "TraceSession.hpp"
#include "Region.hpp"

#include "../parallelreplay.hpp"

namespace discovery {
    // Finds every memory region the program created at runtime, from the memory-management system
    // calls the trace recorded.
    //
    // The calls are taken from the engine's kernel-transition events rather than from breakpoints
    // on ntdll's wrappers, so one made by a direct or indirect syscall -- the usual way for a
    // loader to step around hooks in ntdll -- is seen exactly like one made through
    // VirtualAlloc. Only the syscall *numbers* come from ntdll.
    //
    // `is64` is the recorded process's own width, which settles how syscall arguments are read.
    // Sets `stopped` and returns nothing when `cancelled` asked for it. Throws std::bad_alloc.
    MemoryRegions discoverRegions(ttd::TraceSession& session, bool is64,
                                  ttdcapa::CancelPredicate const& cancelled, bool& stopped);
}

#endif
