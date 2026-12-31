#ifndef TTDCAPA_PARALLELREPLAY_HPP
#define TTDCAPA_PARALLELREPLAY_HPP

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

#include <TTD/IReplayEngine.h>
#include <TTD/IReplayEngineStl.h>

// Replaying a trace on every core.
//
// The engine cuts a recording into chunks -- each one a contiguous stretch of a single guest
// thread -- and, unless told to run them in sequence, replays them concurrently. Callbacks then
// arrive on many host threads at once and out of trace order, but within a chunk they are in order
// and on one host thread, and the thread-continuity-break callback marks where a chunk ends. The
// cuts come from the recording, not from the replay mode, so a callback's thread view answers
// exactly as it would in a sequential replay.
//
// Every pass here is therefore written the same way: collect into a PerThread, merge by position.
namespace ttdcapa {
    using CancelPredicate = std::function<bool()>;

    // Replays the whole trace on `cursor`, whose watchpoints, callbacks and event mask the caller
    // has already set. `cancelled`, which may be empty, is polled on the calling thread. Returns
    // false when it stopped the replay.
    bool replayWholeTrace(TTD::Replay::ICursorView* cursor, CancelPredicate const& cancelled,
                          TTD::Replay::ReplayFlags flags = TTD::Replay::ReplayFlags::None);

    // Shares `items` independent pieces of work between worker threads. A seek costs around 15 ms
    // however near it is, and separate cursors seek concurrently, so this is what makes a pass
    // with many positions to visit affordable. `makeWorker` runs once on each worker -- the place
    // to create a cursor -- and the function it returns is called with each item index.
    // `cancelled` is polled on the calling thread as items complete. Returns false when cancelled;
    // an exception on a worker is rethrown here once all have stopped.
    bool forEachParallel(size_t items, CancelPredicate const& cancelled,
                         std::function<std::function<void(size_t)>()> const& makeWorker);

    // One T per thread that calls local(), so a replay's callbacks share nothing and take no lock
    // per event. each() visits them all once the replay is over.
    template <typename T>
    class PerThread {
        public:
            PerThread() : m_id(nextId()) {}
            PerThread(PerThread const&) = delete;
            PerThread& operator=(PerThread const&) = delete;

            T& local() {
                thread_local Slot slot;
                if (slot.owner == this->m_id) return *slot.value;

                std::thread::id const self = std::this_thread::get_id();
                std::lock_guard<std::mutex> const guard(this->m_mutex);

                T* mine = nullptr;
                for (auto& [thread, value] : this->m_all) {
                    if (thread == self) mine = value.get();
                }
                if (mine == nullptr) {
                    this->m_all.emplace_back(self, std::make_unique<T>());
                    mine = this->m_all.back().second.get();
                }
                slot = Slot{ this->m_id, mine };
                return *mine;
            }

            template <typename F>
            void each(F&& visit) {
                for (auto& [thread, value] : this->m_all) visit(*value);
            }

        private:
            // Ids are never reused, so a slot left behind by a destroyed object matches nothing
            struct Slot {
                uint64_t owner = 0;
                T* value = nullptr;
            };

            static uint64_t nextId() {
                static std::atomic<uint64_t> counter{ 0 };
                return ++counter;
            }

            uint64_t const m_id;
            std::mutex m_mutex;
            std::vector<std::pair<std::thread::id, std::unique_ptr<T>>> m_all;
    };
}

#endif
