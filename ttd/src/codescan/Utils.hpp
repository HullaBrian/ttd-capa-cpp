#ifndef CODESCAN_UTILS_HPP
#define CODESCAN_UTILS_HPP

#include "TraceSession.hpp"

#include <chrono>
#include <string>
#include <windows.h>

#include <TTD/IReplayEngine.h>
#include <TTD/IReplayEngineStl.h>
#include <TTD/ErrorReporting.h>

// Small helpers shared by the code-scan subsystem: position formatting and stage timing.
namespace ttd {
    // Renders "<sequence>:<steps>" in lowercase hex, matching what WinDbg's !tt takes.
    std::string positionToString(TTD::Replay::Position const& position);

    // Wall-clock for one stage, reported to the log when it goes out of scope.
    //
    // Replay passes dominate everything else on a large recording, and the way a tool ends up
    // slow is doing one pass per item without that ever being a deliberate decision. Timing the
    // stage boundaries is what makes that visible -- so these lines exist to be read, not just
    // to decorate the output: if one stage grows with the region count, it is replaying per
    // region again.
    class StageTimer {
    public:
        explicit StageTimer(char const* stageName);
        ~StageTimer();
        StageTimer(StageTimer const&) = delete;
        StageTimer& operator=(StageTimer const&) = delete;

    private:
        char const* m_stage;
        std::chrono::steady_clock::time_point m_started;
    };
}

std::string wideToUTF8(const std::wstring& wstr);

#endif
