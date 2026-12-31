#include "parallelreplay.hpp"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <exception>

namespace ttdcapa {
    namespace {
        constexpr std::chrono::milliseconds kCancelPollInterval{ 50 };
        // More cursors than this gain little, and each one holds its own cache
        constexpr size_t kMaxWorkers = 16;
    }

    bool replayWholeTrace(TTD::Replay::ICursorView* cursor, CancelPredicate const& cancelled,
                          TTD::Replay::ReplayFlags flags) {
        cursor->SetReplayFlags(flags);
        cursor->SetPosition(TTD::Replay::Position::Min);

        if (!cancelled) {
            cursor->ReplayForward();
            return true;
        }

        std::mutex mutex;
        std::condition_variable finished;
        bool done = false;

        // The replay gets a thread of its own so that this one can poll the host, which then hears
        // from us on the thread it called in on, even across a stretch with no events
        std::thread replay([&] {
            cursor->ReplayForward();
            std::lock_guard<std::mutex> const guard(mutex);
            done = true;
            finished.notify_one();
        });

        bool stopped = false;
        std::exception_ptr failure;
        std::unique_lock<std::mutex> lock(mutex);
        while (!finished.wait_for(lock, kCancelPollInterval, [&] { return done; })) {
            lock.unlock();
            try {
                stopped = stopped || cancelled();
            } catch (...) {
                failure = std::current_exception();
                stopped = true;
            }
            // Repeated on every poll: an interrupt that lands before the replay starts is lost
            if (stopped) cursor->InterruptReplay();
            lock.lock();
        }
        lock.unlock();
        replay.join();

        if (failure) std::rethrow_exception(failure);
        return !stopped;
    }

    bool forEachParallel(size_t items, CancelPredicate const& cancelled,
                         std::function<std::function<void(size_t)>()> const& makeWorker) {
        if (items == 0) return true;

        size_t const hardware = (std::max<size_t>)(1, std::thread::hardware_concurrency());
        size_t const workers = (std::min)({ items, hardware, kMaxWorkers });

        std::atomic<size_t> next{ 0 };
        std::atomic<bool> stop{ false };
        std::mutex mutex;
        std::condition_variable finished;
        size_t running = 0;
        bool progressed = false;
        std::exception_ptr failure;

        auto body = [&] {
            std::exception_ptr error;
            try {
                std::function<void(size_t)> const work = makeWorker();
                for (size_t item = next++; item < items && !stop; item = next++) {
                    work(item);
                    if (!cancelled) continue;
                    std::lock_guard<std::mutex> const guard(mutex);
                    progressed = true;
                    finished.notify_one();
                }
            } catch (...) {
                error = std::current_exception();
                stop = true;
            }
            std::lock_guard<std::mutex> const guard(mutex);
            if (error && !failure) failure = error;
            --running;
            finished.notify_one();
        };

        bool stopped = false;
        {
            std::vector<std::jthread> pool;
            pool.reserve(workers);
            std::unique_lock<std::mutex> lock(mutex);
            for (size_t worker = 0; worker < workers; ++worker) {
                try {
                    pool.emplace_back(body);
                    ++running;
                } catch (...) {
                    if (pool.empty()) throw;
                    break;  // the threads there are will do all of it
                }
            }
            // The host is asked as items complete, and at least every interval while none do
            while (running != 0) {
                finished.wait_for(lock, kCancelPollInterval, [&] { return running == 0 || progressed; });
                if (running == 0) break;
                progressed = false;
                lock.unlock();
                try {
                    if (!stopped && cancelled && cancelled()) {
                        stopped = true;
                        stop = true;
                    }
                } catch (...) {
                    std::lock_guard<std::mutex> const guard(mutex);
                    if (!failure) failure = std::current_exception();
                    stop = true;
                }
                lock.lock();
            }
        }

        if (failure) std::rethrow_exception(failure);
        return !stopped;
    }
}
