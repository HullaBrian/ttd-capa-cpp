#include "Utils.hpp"

#include "../log.hpp"

#include <format>
#include <string>
#include <windows.h>

#include <TTD/IReplayEngine.h>
#include <TTD/IReplayEngineStl.h>
#include <TTD/ErrorReporting.h>

ttd::StageTimer::StageTimer(char const* stageName)
    : m_stage(stageName)
    , m_started(std::chrono::steady_clock::now())
{}

ttd::StageTimer::~StageTimer() {
    auto const elapsed = std::chrono::steady_clock::now() - this->m_started;
    auto const ms = std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count();
    ttdcapa::log::dbg() << std::format("[+] {} took {} ms\n", this->m_stage, ms);
}

std::string ttd::positionToString(TTD::Replay::Position const& position) {
    return std::format(
        "{:x}:{:x}",
        static_cast<uint64_t>(position.Sequence),
        static_cast<uint64_t>(position.Steps)
    );
}

std::string wideToUTF8(const std::wstring& wstr) {
    if (wstr.empty()) return {};
    int needed = ::WideCharToMultiByte(CP_UTF8, 0, wstr.data(), static_cast<int>(wstr.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, wstr.data(), static_cast<int>(wstr.size()), out.data(), needed, nullptr, nullptr);
    return out;
}
