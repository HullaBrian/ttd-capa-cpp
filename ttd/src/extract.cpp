#include "extract.hpp"

#include "abi.hpp"
#include "log.hpp"
#include "parallelreplay.hpp"
#include "ttd_pe_utils.hpp"
#include "ttdutils.hpp"
#include "win32meta.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>  // S_OK, HRESULT

#include <TTD/IReplayEngineStl.h>
#include <TTD/IReplayEngineRegisters.h>
#include <TTD/ErrorReporting.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <map>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace ttdcapa {
    namespace {
        // Calls whose return we haven't seen yet, per thread. Each carries the [Out]
        // dereferences we deliberately postponed until the callee has run, and the [In]
        // strings the entry could not read.
        struct InFlight {
            uint64_t ret_addr = 0;
            // Where the return address sat at the export's entry. A return matches a call only
            // at the same slot, and a return that matches a call deeper in the list proves
            // every call above it was unwound (an exception, longjmp) and will never return.
            uint64_t ret_slot = 0;
            CallRecord* call = nullptr;
            uint64_t order = 0;               // among its chunk's calls and boundary returns
            GuestArch arch = GuestArch::X64;  // must match the entry pass to re-read correctly
            std::vector<PendingOut> pending;
            // Parameters the metadata types as strings that read back as nothing at the
            // call. The thread view a callback gets answers at ThreadLocal fidelity and
            // accumulates as the replay runs, so a buffer this thread had not touched yet
            // is invisible at the entry and visible later -- and a callee that reads its
            // own string argument, which is the normal reason to pass one, is exactly what
            // makes it visible. By the return we are standing past that read, on the same
            // thread, with the same view, and ask again for the cost of a read.
            std::vector<uint16_t> unread_strings;
        };

        // One return, as the callback saw it.
        struct Return {
            uint64_t target = 0;
            uint64_t pc = 0;
            uint64_t sp = 0;

            // Which slot the return address is being popped from. The callback can stand before
            // the `ret` or after it; after it, the program counter is already the return address
            // and the slot is one word below the stack.
            uint64_t slot(GuestArch arch) const {
                return this->pc == this->target ? this->sp - (arch == GuestArch::X64 ? 8 : 4) : this->sp;
            }
            bool matches(InFlight const& f) const {
                return f.ret_addr == this->target && f.ret_slot == this->slot(f.arch);
            }
        };

        // Whether `ret` returns from a call in `stack`, leaving that call on top if so.
        bool unwindTo(std::vector<InFlight>& stack, Return const& ret, size_t& unwound) {
            if (stack.empty()) {
                return false;
            }
            InFlight const& top = stack.back();
            if (ret.matches(top)) {
                return true;
            }
            if (top.ret_slot >= ret.slot(top.arch)) {
                return false;
            }
            // The top call's frame lies below this return's: if a call further down is the one
            // returning, everything above it was unwound. Search only then -- a return from an
            // unrecorded function, the common case, costs one comparison. Matching a specific call
            // rather than popping every frame below the stack pointer keeps a switch to another
            // stack (a fiber) from discarding calls that are still running.
            for (size_t k = stack.size() - 1; k-- > 0;) {
                if (ret.matches(stack[k])) {
                    unwound += stack.size() - 1 - k;
                    stack.resize(k + 1);
                    return true;
                }
            }
            return false;
        }

        // Answers "not an export's entry" for nearly every address that is not one, from one bit.
        class EntryFilter {
        public:
            template <typename Map>
            explicit EntryFilter(Map const& exports) : bits_(size_t{ 1 } << (kIndexBits - 6)) {
                for (auto const& entry : exports) {
                    size_t const i = index(entry.first);
                    bits_[i >> 6] |= 1ull << (i & 63);
                }
            }
            bool mayContain(uint64_t va) const {
                size_t const i = index(va);
                return (bits_[i >> 6] >> (i & 63)) & 1;
            }

        private:
            static constexpr int kIndexBits = 21;  // 256 KB, a few percent full on a large process
            static size_t index(uint64_t va) {
                return static_cast<size_t>((va * 0x9E3779B97F4A7C15ull) >> (64 - kIndexBits));
            }
            std::vector<uint64_t> bits_;
        };

        // A call instruction whose export entry, if it has one, has not been reached yet.
        struct ArmedCall {
            TTD::Replay::Position position{};
            uint64_t fall_through = 0;
            uint64_t target = 0;
        };

        struct SweptCall {
            TTD::Replay::Position position{};
            CallRecord record;
        };

        // What the sweep saw of one chunk: a contiguous stretch of a single guest thread, which
        // the engine replays on one host thread (see parallelreplay.hpp). Everything that begins
        // and ends inside it is settled on the spot. A call can straddle the boundary, though, and
        // the chunk before may well be replayed later than this one, so whatever could belong to
        // it is kept here for joinChunks() to match up.
        struct Chunk {
            uint64_t utid = 0;
            TTD::Replay::Position start{};
            std::deque<SweptCall> calls;  // a deque, because InFlight points into it
            std::vector<InFlight> in_flight;
            uint64_t order = 0;

            bool armed = false;
            ArmedCall call;

            // Export entries reached before the chunk's first call or return: the previous chunk
            // may have ended between a call and the entry it was heading for. Fully captured, as
            // the thread will never stand here again, but recorded only if the call turns up.
            struct EarlyEntry {
                uint64_t va = 0;
                bool return_stub = false;
                CallRecord record;
                InFlight frame;
            };
            std::deque<EarlyEntry> early;
            bool event_seen = false;

            // Returns that may belong to a call an earlier chunk made
            struct BoundaryReturn {
                Return ret;
                TTD::Replay::Position position{};
                uint64_t value = 0;
                uint64_t order = 0;
            };
            std::vector<BoundaryReturn> returns;

            // The frames that were already on a stack when the chunk began all sit at or above
            // `floor`, and as one of them returns everything up to it is gone, so the floor rises
            // with each. That leaves about as many candidates as the stack was deep. A thread can
            // have several stacks (WoW64 code has two), told apart by distance; mistaking one for
            // two only keeps returns that then match nothing.
            struct Stack {
                uint64_t low = 0;
                uint64_t high = 0;
                uint64_t floor = 0;
            };
            std::vector<Stack> stacks;

            Stack& stackAt(uint64_t sp) {
                constexpr uint64_t kReach = 0x10000;
                for (size_t i = stacks.size(); i-- > 0;) {
                    Stack& stack = stacks[i];
                    if (sp + kReach >= stack.low && sp <= stack.high + kReach) {
                        stack.low = (std::min)(stack.low, sp);
                        stack.high = (std::max)(stack.high, sp);
                        if (i + 1 != stacks.size()) std::swap(stack, stacks.back());
                        return stacks.back();
                    }
                }
                // The callback may stand on either side of the return address being popped
                return stacks.emplace_back(Stack{ sp, sp, sp - 16 });
            }

            // Whether a return may be from a frame older than the chunk
            bool reachesBack(uint64_t sp) {
                Stack& stack = stackAt(sp);
                if (sp < stack.floor) {
                    return false;
                }
                stack.floor = sp;
                return true;
            }
        };

        // Fills in what a call returned. `src` is a view standing at the return, on its thread.
        size_t readAtReturn(InFlight const& frame, MemorySource const& src, DecodeOptions const& opt) {
            CallRecord& call = *frame.call;
            size_t strings = 0;
            // Free of charge: we are already here, on the right thread,
            // with a view that has since watched the callee read the string.
            for (uint16_t pi : frame.unread_strings) {
                if (pi < call.params.size()
                    && recoverString(src, opt, call.params[pi], /*accept_truncated=*/false)) {
                    // Deliberately not marked from_return, although this read
                    // happens at the return. That flag exists so a consumer can
                    // tell a pre-call value from a post-call one, and every
                    // parameter reaching here is [In]: the callee does not write
                    // it, so the bytes are the caller's input and describe the
                    // moment of the call. Reading them later is how we recovered
                    // the value, not when it became true. Marking them would put
                    // an '@ret' on every recovered string argument in the
                    // timeline and read as "this was an output".
                    ++strings;
                }
            }
            // The payoff of a time-travel trace: [Out] parameters can be
            // rendered filled in, which a live debugger can't easily do.
            // Pointer width has to match the entry pass, so it is carried
            // over rather than re-derived here.
            if (!frame.pending.empty()) {
                resolvePendingOuts(frame.pending, src, frame.arch, opt, call.params);
            }
            if (strings != 0 || !frame.pending.empty()) {
                call.args = toCapaArgs(call.params);
            }
            return strings;
        }

        // Whether the code at an export does nothing but return, at most setting a constant
        // return value first: `ret`, `ret n`, `xor eax,eax; ret`, `mov eax,imm; ret` and the like.
        //
        // The linker folds functions with identical code into one copy, so a stub like this is
        // usually shared with functions that are not exported (rpcrt4!RpcAsyncRegisterInfo is
        // the same `xor eax,eax; ret` as the virtual method CALL::Cancel). A call through a
        // function pointer that lands there might have meant any of them, and the export table
        // only names one.
        bool isReturnStub(uint8_t const* b, size_t n) {
            size_t i = 0;
            auto has = [&](size_t k) { return i + k <= n; };
            if (has(1) && b[i] == 0x48) ++i;  // REX.W
            if (has(2) && (b[i] == 0x33 || b[i] == 0x31 || b[i] == 0x32 || b[i] == 0x30) && b[i + 1] == 0xC0) {
                i += 2;  // xor eax,eax / xor al,al
            } else if (has(5) && b[i] == 0xB8) {
                i += 5;  // mov eax,imm32
            } else if (has(2) && b[i] == 0xB0) {
                i += 2;  // mov al,imm8
            } else if (has(3) && b[i] == 0x83 && b[i + 1] == 0xC8 && b[i + 2] == 0xFF) {
                i += 3;  // or eax,-1
            } else if (i != 0) {
                return false;  // a REX prefix on anything else
            }
            return (has(1) && b[i] == 0xC3) || (has(3) && b[i] == 0xC2);
        }

        std::string formatPosition(TTD::Replay::Position const& position) {
            char buffer[40];
            std::snprintf(buffer, sizeof(buffer), "%llX:%llX",
                          static_cast<unsigned long long>(position.Sequence),
                          static_cast<unsigned long long>(position.Steps));
            return buffer;
        }

        // The inverse, for the recovery pass: it navigates back to positions the sweep
        // already wrote down rather than carrying a second copy of every one of them
        // through a report that holds millions of calls.
        bool parsePosition(std::string const& text, TTD::Replay::Position& out) {
            size_t const colon = text.find(':');
            if (colon == std::string::npos) {
                return false;
            }
            char* end = nullptr;
            unsigned long long const seq = std::strtoull(text.c_str(), &end, 16);
            if (end != text.c_str() + colon) {
                return false;
            }
            unsigned long long const steps = std::strtoull(text.c_str() + colon + 1, &end, 16);
            if (end == text.c_str() + colon + 1) {
                return false;
            }
            out = TTD::Replay::Position{ static_cast<TTD::SequenceId>(seq),
                                         static_cast<TTD::Replay::StepCount>(steps) };
            return true;
        }

        // One string parameter the sweep could not read, and where to stand to try again.
        struct StringMiss {
            uint64_t sequence = 0;  // sort key, so that misses at one position share a seek
            uint64_t steps = 0;
            size_t call_index = 0;
            uint16_t param_index = 0;
            bool at_return = false;  // the position above is the call's return, not the call
        };

        // What the recovery pass settled, and whether the host stopped it partway. The count
        // alone cannot say: a pass that recovered nothing and one cancelled before its first
        // seek both report zero, and only one of them produced a complete report.
        struct Recovery {
            size_t recovered = 0;
            bool cancelled = false;
        };

        // Re-read the string parameters the sweep's thread view could not see.
        //
        // The sweep reads arguments inside a call/return callback, where the only memory
        // view available answers at ThreadLocal fidelity: it knows what this thread
        // touched near this position and little else. A caller's string argument sitting
        // in a heap buffer filled long before the call is invisible there, so the report
        // would show the pointer and drop the string -- and capa, which matches on the
        // string, would never see it either. The bytes are in the trace the whole time; a
        // cursor parked at the same position and asked at GloballyConservative returns
        // them. So settle the misses here, each position on whichever worker's cursor is free.
        Recovery recoverMissedStrings(TTD::Replay::UniqueReplayEngine& engine,
                                      DecodeOptions const& opt, Report& out,
                                      std::function<bool()> const& cancelled) {
            std::vector<StringMiss> misses;
            for (size_t ci = 0; ci < out.process.calls.size(); ++ci) {
                CallRecord const& call = out.process.calls[ci];
                if (!call.metadata) {
                    continue;  // heuristic capture has no parameter types to trust
                }
                for (size_t pi = 0; pi < call.params.size(); ++pi) {
                    DecodedArg const& arg = call.params[pi];
                    if (!isPlainStringKind(arg.kind) || arg.has_str
                        || arg.raw < kMinStringAddr) {
                        continue;  // MAKEINTRESOURCE-style ids and null land here
                    }
                    // An [Out] string is only populated once the callee has run, so the
                    // return is where it was read and where it has to be read again. When
                    // there is no return position the call never returned -- still in flight
                    // at the end of the trace, the process died inside it, or the return went
                    // unmatched -- and the call position is the one place that buffer is
                    // guaranteed *not* to hold the callee's output. Reading there anyway
                    // would record whatever the buffer held from its previous use and file it
                    // as the out-parameter's value, so skip it: an unread parameter is
                    // honest, a stale one is not.
                    //
                    // This also skips an [In,Out] string on a never-returning call, where the
                    // caller's input really is at the call position and could legitimately be
                    // read. DecodedArg records is_out and has no is_in, so the two cannot be
                    // told apart here; the loss is a handful of parameters per trace (25 of
                    // 91,455 calls on beacon_x6401 never returned) and the alternative is a
                    // wrong value.
                    if (arg.is_out && call.return_position.empty()) {
                        continue;
                    }
                    std::string const& where =
                        arg.is_out ? call.return_position : call.position;
                    TTD::Replay::Position pos;
                    if (!parsePosition(where, pos)) {
                        continue;
                    }
                    misses.push_back(StringMiss{ static_cast<uint64_t>(pos.Sequence),
                                                 static_cast<uint64_t>(pos.Steps), ci,
                                                 static_cast<uint16_t>(pi), arg.is_out });
                }
            }
            if (misses.empty()) {
                return Recovery{};
            }

            std::sort(misses.begin(), misses.end(), [](StringMiss const& a, StringMiss const& b) {
                return a.sequence != b.sequence ? a.sequence < b.sequence : a.steps < b.steps;
            });

            log::dbg() << "[+] Recovering " << misses.size()
                       << " string parameter(s) the sweep could not read...\n";

            // One seek serves every miss at the same position, and seeks are the whole cost here
            std::vector<size_t> groups;  // index of each position's first miss
            for (size_t i = 0; i < misses.size(); ++i) {
                if (i == 0 || misses[i].sequence != misses[i - 1].sequence || misses[i].steps != misses[i - 1].steps) {
                    groups.push_back(i);
                }
            }

            Recovery result;
            std::vector<uint8_t> recovered(misses.size(), 0);
            result.cancelled = !forEachParallel(groups.size(), cancelled, [&]() -> std::function<void(size_t)> {
                auto cursor = std::make_shared<TTD::Replay::UniqueCursor>(engine->NewCursor());
                return [&, cursor](size_t group) {
                    size_t const first = groups[group];
                    size_t const last = group + 1 < groups.size() ? groups[group + 1] : misses.size();
                    (*cursor)->SetPosition(
                        TTD::Replay::Position{ static_cast<TTD::SequenceId>(misses[first].sequence),
                                               static_cast<TTD::Replay::StepCount>(misses[first].steps) });
                    MemorySource const src{ cursor->get(), TTD::Replay::QueryMemoryPolicy::GloballyConservative };
                    for (size_t i = first; i < last; ++i) {
                        // Two misses of one call are different parameters, so nothing is shared
                        DecodedArg& arg = out.process.calls[misses[i].call_index].params[misses[i].param_index];
                        if (recoverString(src, opt, arg)) {
                            // Where the read happened is part of the answer: an [Out] parameter was
                            // read past the callee's write, and a consumer that cannot tell a
                            // pre-call value from a post-call one will attribute it to the wrong
                            // moment. recoverString does not set this itself because it is also used
                            // for [In] parameters read at the call, where it must stay false.
                            arg.from_return = misses[i].at_return;
                            recovered[i] = 1;
                        }
                    }
                };
            });

            std::vector<size_t> changed;
            for (size_t i = 0; i < misses.size(); ++i) {
                if (recovered[i]) {
                    ++result.recovered;
                    changed.push_back(misses[i].call_index);
                }
            }

            // capa matches against `args`, not `params`, so a string recovered here is
            // only evidence once it lands there too. Rebuild each touched call once.
            std::sort(changed.begin(), changed.end());
            changed.erase(std::unique(changed.begin(), changed.end()), changed.end());
            for (size_t ci : changed) {
                CallRecord& call = out.process.calls[ci];
                call.args = toCapaArgs(call.params);
            }
            return result;
        }
    }  // namespace

    Status extractReport(ExtractConfig const& config, Report& out) {
        if (config.trace.empty()) return Status::InvalidArgument;

        DecodeOptions decode_opt;
        decode_opt.max_buffer = config.max_buffer;
        if (!config.no_metadata) {
            std::string err;
            if (win32meta::loadIndex(config.win32_index, err)) {
                log::dbg() << "[+] Loaded Win32 metadata for " << win32meta::index().functionCount()
                           << " functions\n";
            } else {
                log::err() << "[!] " << err << "; falling back to heuristic argument capture\n";
            }
        }

        auto [engine, hr] = TTD::Replay::MakeReplayEngine();
        if (hr != S_OK || !engine) {
            log::err() << "[-] Failed to create replay engine: 0x" << std::hex << hr << std::dec << "\n";
            return Status::EngineFailed;
        }

        // A failed Initialize leaves the engine with no trace behind it, so every subsequent
        // query reads back zeroes -- stop here rather than emitting a confidently empty report.
        if (!initializeTTDEngine(engine, config.trace.wstring(), config.rebuild_index)) {
            return Status::EngineFailed;
        }

        out.trace_path = config.trace;
        // Deliberately not gated on sys.System.ProcessorArchitecture: that field comes from
        // GetSystemInfo() on the recording machine, so a 32-bit process recorded on an x64 box
        // reports AMD64. The guest's real width comes from each module's PE header while
        // resolving exports, below.
        TTD::SystemInfo const& sys = engine->GetSystemInfo();
        out.process.pid = static_cast<uint64_t>(sys.ProcessId);

        TTD::Replay::UniqueCursor inspection_cursor{ engine->NewCursor() };

        // File-scope facts: hashes, imports/exports/sections, strings, and the thread list.
        // This is also what settles the trace's architecture, from the main module's PE
        // headers -- the only place the *guest's* width is recorded.
        initializeReport(out, engine, inspection_cursor, config.sample.wstring());

        // x86 and x64 are the two conventions decodeArgs knows. An ARM64 trace would
        // otherwise be read as x64 all the way through -- registers reinterpreted from a
        // context that never held them -- and produce a confidently wrong report rather
        // than an error.
        if (out.arch != "x86" && out.arch != "x64") {
            log::err() << "[-] Unsupported trace architecture: " << out.arch << "\n";
            return Status::UnsupportedArch;
        }

        std::unordered_map<uint64_t, ResolvedExport> exports =
            resolveTraceModuleExports(engine);
        size_t exports32 = 0;
        for (auto const& entry : exports) {
            if (!entry.second.is64) ++exports32;
        }
        log::dbg() << "[+] Resolved " << exports.size()
                   << " exported module functions across execution ("
                   << exports32 << " in 32-bit modules)\n";

        // Thread plumbing, which is not a call the program made. Every thread enters its start
        // routine by a call from kernel32!BaseThreadInitThunk (or, with no kernel32, from
        // ntdll!RtlUserThreadStart), and that call reaches an export whenever the start
        // address is one -- which a sample spoofing its thread starts arranges on purpose:
        // wmplayer's threads all start at kernelbase!DebugActiveProcessStop. Recorded, each
        // start looked like one API call enclosing everything the thread went on to do. So
        // calls made from inside these two functions are not recorded, and neither is the
        // call into BaseThreadInitThunk itself. The one exception is RtlExitUserThread, which
        // they call once the start routine returns: the thread ending is an event of its own,
        // and it encloses nothing.
        std::vector<std::pair<uint64_t, uint64_t>> thread_start_code;  // [lo, hi)
        std::vector<uint64_t> thread_start_entries;                   // BaseThreadInitThunk
        {
            TTD::Replay::ModuleLoadedEvent const* loads = engine->GetModuleLoadedEventList();
            size_t const load_count = engine->GetModuleLoadedEventCount();
            for (auto const& [va, resolved] : exports) {
                bool const thunk = resolved.api == "BaseThreadInitThunk" && resolved.module == L"kernel32";
                bool const start = resolved.api == "RtlUserThreadStart" && resolved.module == L"ntdll";
                if (!thunk && !start) {
                    continue;
                }
                if (thunk) {
                    thread_start_entries.push_back(va);
                }
                // Without a function table (a 32-bit image) the call it makes lies within its
                // first few dozen bytes on every build seen; the cap keeps the functions laid
                // out after it from being swept in.
                uint64_t end = va + 0x40;
                for (size_t i = 0; i < load_count; ++i) {
                    uint64_t const lo = static_cast<uint64_t>(loads[i].pModule->Address);
                    if (va >= lo && va < lo + loads[i].pModule->Size) {
                        inspection_cursor->SetPosition(loads[i].Position);
                        getFunctionEnd(&inspection_cursor, loads[i].pModule->Address, va, end);
                        break;
                    }
                }
                thread_start_code.emplace_back(va, end);
            }
        }
        auto from_thread_start = [&](uint64_t return_address) {
            for (auto const& [lo, hi] : thread_start_code) {
                if (return_address >= lo && return_address < hi) return true;
            }
            return false;
        };

        struct Shard {
            std::deque<Chunk> chunks;
            bool in_chunk = false;
            std::unordered_map<uint64_t, bool> return_stub;  // export VA -> isReturnStub, on demand
            uint64_t events_seen = 0;
            size_t thread_starts = 0;      // thread-start calls left out
            size_t unwound = 0;            // recorded calls an exception or longjmp unwound past
            size_t strings_at_return = 0;  // strings the entry missed and the return recovered
        };
        PerThread<Shard> shards;
        EntryFilter const entry_filter(exports);
        std::atomic<uint64_t> recorded{ 0 };
        std::atomic<bool> limit_hit{ false };
        std::atomic<bool> out_of_memory{ false };

        TTD::Replay::UniqueCursor sweep{ engine->NewCursor() };

        auto chunk_of = [](Shard& shard, TTD::Replay::IThreadView const* thread) -> Chunk& {
            if (!shard.in_chunk) {
                Chunk& chunk = shard.chunks.emplace_back();
                chunk.utid = static_cast<uint64_t>(thread->GetThreadInfo().UniqueId);
                chunk.start = thread->GetPosition();
                shard.in_chunk = true;
            }
            return shard.chunks.back();
        };

        // Captures a call from the export entry it reached: the arguments, into `rec`, and what is
        // left to read at the return, into `frame`. `regs` are the thread's registers at the
        // export's entry, so the arguments are read as the API receives them, whatever a thunk in
        // between did.
        auto capture_call = [&](ResolvedExport const& target, TTD::Replay::RegisterContext const& regs,
                                TTD::Replay::IThreadView const* thread, CallRecord& rec, InFlight& frame) {
            rec.tid = static_cast<uint64_t>(thread->GetThreadInfo().UniqueId);
            rec.module = target.module;
            rec.api = target.api;
            std::vector<PendingOut>& pending = frame.pending;
            std::vector<uint16_t>& unread_strings = frame.unread_strings;

            auto const* ctx = reinterpret_cast<AMD64_CONTEXT const*>(&regs);

            // The target module's PE header decided this; in a WoW64 trace the
            // 32-bit and 64-bit halves alternate call by call.
            CallFrame call_frame;
            call_frame.arch = target.is64 ? GuestArch::X64 : GuestArch::X86;
            call_frame.thread = thread;
            if (call_frame.arch == GuestArch::X64) {
                call_frame.x64 = ctx;
            } else {
                call_frame.x86 = reinterpret_cast<X86_NT5_CONTEXT const*>(&regs);
            }

                                    win32meta::FuncSig const* sig = win32meta::index().lookup(rec.api);
            // decodeArgs declines a signature it cannot lay out for this
            // architecture, in which case the heuristic path below is still
            // better than parameters read from the wrong offsets.
            if (sig != nullptr && !sig->unsupported()
                && decodeArgs(*sig, call_frame, decode_opt, rec.params, pending)) {
                // We know the real arity, so capture exactly that many arguments
                // -- no stale RDX/R8/R9 residue masquerading as parameters.
                rec.args = toCapaArgs(rec.params);
                rec.metadata = true;
                // [Out] is deliberately excluded: decodeArgs already deferred every
                // [Out] pointer above kMinDerefAddr into `pending`, which is the same
                // threshold as kMinStringAddr, so an [Out] string listed here would be
                // read a second time at the return by resolvePendingOuts -- from the
                // same view, at the same position, through the same readAnsiString --
                // and immediately overwritten with the identical answer. That was 1,103
                // duplicated string reads of 2,400 on beacon_x6401, and it also made
                // the count below report those parameters as recoveries this mechanism
                // was responsible for when the [Out] pass had them covered either way.
                for (size_t pi = 0; pi < rec.params.size(); ++pi) {
                    DecodedArg const& p = rec.params[pi];
                    if (isPlainStringKind(p.kind) && !p.has_str && !p.is_out
                        && p.raw >= kMinStringAddr) {
                        unread_strings.push_back(static_cast<uint16_t>(pi));
                    }
                }
            } else {
                rec.params.clear();
                pending.clear();
                unread_strings.clear();

                if (call_frame.arch == GuestArch::X86) {
                    // Nothing arrives in registers on x86, so the heuristic has to
                    // read the stack even without --with-stack-args. Four words
                    // keeps it comparable to the x64 fallback's four registers.
                    int const words = config.with_stack_args ? 8 : 4;
                    for (int k = 0; k < words; ++k) {
                        uint64_t const addr =
                            static_cast<uint64_t>(call_frame.x86->Esp) + 4 + static_cast<uint64_t>(k) * 4;
                        uint32_t v = 0;
                        if (thread->QueryMemoryBuffer(TTD::GuestAddress{ addr },
                                                      TTD::BufferView{ &v, sizeof(v) })
                                .Memory.Size == sizeof(v)) {
                            rec.args.push_back(captureCallArg(thread, v));
                        }
                    }
                } else {
                    rec.args.push_back(captureCallArg(thread, ctx->Rcx));
                    rec.args.push_back(captureCallArg(thread, ctx->Rdx));
                    rec.args.push_back(captureCallArg(thread, ctx->R8));
                    rec.args.push_back(captureCallArg(thread, ctx->R9));

                    if (config.with_stack_args) {  // stack slots past the register arguments
                        for (int k = 0; k < 4; ++k) {
                            uint64_t const slot = ctx->Rsp + 0x28 + static_cast<uint64_t>(k) * 8;
                            uint64_t v = 0;
                            if (thread->QueryMemoryBuffer(TTD::GuestAddress{ slot },
                                                          TTD::BufferView{ &v, sizeof(v) })
                                    .Memory.Size == sizeof(v)) {
                                rec.args.push_back(captureCallArg(thread, v));
                            }
                        }
                    }
                }
            }
            frame.arch = call_frame.arch;
            frame.call = &rec;
        };

        // A thread starting is not a call the program made; see thread_start_code.
        auto is_thread_start = [&](uint64_t fall_through, uint64_t va, std::string const& api) {
            return (from_thread_start(fall_through) && api != "RtlExitUserThread")
                || std::find(thread_start_entries.begin(), thread_start_entries.end(), va)
                       != thread_start_entries.end();
        };

        // The call instruction's side of a record. Only a call that reached the export by a jump
        // can have meant another function folded onto the same code; a direct call names its
        // target itself.
        auto attribute_call = [](CallRecord& rec, ArmedCall const& call, uint64_t va, bool return_stub) {
            rec.position = formatPosition(call.position);
            rec.via = call.target != va ? call.target : 0;
            rec.ambiguous = rec.via != 0 && return_stub;
        };

        // What an API call is, and why it is not decided at the call instruction.
        //
        // A call used to be recorded when the `call` landed on an export's entry. Every route
        // into an API that ends in a jump was invisible to that: a sample's own stubs (one
        // wmplayer sample redirected ntdll's export table to thunks it wrote just past the
        // image), a return-address-spoofing gadget, and Windows' own Control Flow Guard
        // dispatcher, through which CFG-compiled code calls any function pointer -- so the gap
        // was on every trace, not only a hostile one. Special-casing each route is a treadmill.
        //
        // Instead, execution of every export's entry is watched, and a call is *the first
        // export entry a thread reaches after a `call`, before that thread's next call or
        // return, with that call's return address on top of the stack*. However the caller
        // got there, the API's first instruction runs; the return-address check is what keeps
        // out entries that are not calls: the same sample *jumps* to a gadget that starts at
        // kernelbase!DebugActiveProcess 23,276 times, a wrapper tail-jumps into a second export
        // (fwbase!FwAlloc into firewallapi!FwAlloc), and some exports are labels in the middle
        // of another function. On wmplayer this agrees exactly with WinDbg's TTD.Calls for every
        // function checked.
        auto on_call_return = [&](TTD::GuestAddress target, TTD::GuestAddress fall_through,
                                  TTD::Replay::IThreadView const* thread) noexcept {
            try {
                Shard& shard = shards.local();
                Chunk& chunk = chunk_of(shard, thread);
                ++shard.events_seen;
                chunk.event_seen = true;

                // Any call or return ends the window in which an export entry can belong to the
                // previous call; a call opens the next one.
                chunk.armed = static_cast<uint64_t>(fall_through) != 0;
                uint64_t const sp = static_cast<uint64_t>(thread->GetStackPointer());
                if (chunk.armed) {
                    chunk.call = ArmedCall{ thread->GetPosition(), static_cast<uint64_t>(fall_through),
                                            static_cast<uint64_t>(target) };
                    chunk.stackAt(sp);
                    return;
                }

                Return const ret{ static_cast<uint64_t>(target),
                                  static_cast<uint64_t>(thread->GetProgramCounter()), sp };
                bool const reaches_back = chunk.reachesBack(sp);
                if (unwindTo(chunk.in_flight, ret, shard.unwound)) {
                    InFlight const& frame = chunk.in_flight.back();
                    frame.call->ret = thread->GetBasicReturnValue();
                    frame.call->has_ret = true;
                    // Write down where the call returned: a consumer then has its whole interval
                    // and can tell a nested call from a neighbouring one exactly, rather than
                    // guessing from a step threshold and silently dropping real events on a busy
                    // thread.
                    frame.call->return_position = formatPosition(thread->GetPosition());
                    shard.strings_at_return += readAtReturn(frame, thread, decode_opt);
                    chunk.in_flight.pop_back();
                } else if (reaches_back) {
                    chunk.returns.push_back({ ret, thread->GetPosition(), thread->GetBasicReturnValue(), chunk.order++ });
                }
            } catch (...) {
                out_of_memory = true;
                sweep->InterruptReplay();
            }
        };

        auto on_entry = [&](TTD::Replay::ICursorView::MemoryWatchpointResult const& watchpoint,
                            TTD::Replay::IThreadView const* thread) noexcept -> bool {
            if (watchpoint.AccessType != TTD::Replay::DataAccessType::Execute) {
                return false;
            }
            try {
                // This runs for every instruction of every module with exports. Outside the short
                // window after a call an export can only be reached by a jump, and inside it most
                // instructions are no export's entry; both have to be settled at once.
                Shard& shard = shards.local();
                if (shard.in_chunk && !shard.chunks.back().armed && shard.chunks.back().event_seen) {
                    return false;
                }
                uint64_t const va = static_cast<uint64_t>(watchpoint.Address);
                if (!entry_filter.mayContain(va)) {
                    return false;
                }
                Chunk& chunk = chunk_of(shard, thread);
                auto const it = exports.find(va);
                if (it == exports.end()) {
                    return false;
                }
                TTD::Replay::RegisterContext const regs = thread->GetCrossPlatformContext();
                bool const is64 = it->second.is64;
                uint64_t const sp = is64 ? reinterpret_cast<AMD64_CONTEXT const*>(&regs)->Rsp
                                         : reinterpret_cast<X86_NT5_CONTEXT const*>(&regs)->Esp;
                size_t const width = is64 ? 8 : 4;
                uint64_t ret = 0;
                if (thread->QueryMemoryBuffer(TTD::GuestAddress{ sp }, TTD::BufferView{ &ret, width })
                        .Memory.Size != width
                    || (chunk.armed && ret != chunk.call.fall_through)) {
                    return false;  // the stack moved since the call: not the called function's entry
                }

                auto is_stub = [&] {
                    auto [stub, fresh] = shard.return_stub.try_emplace(va, false);
                    if (fresh) {
                        uint8_t code[8] = {};
                        size_t const got = thread->QueryMemoryBuffer(TTD::GuestAddress{ va },
                                                                     TTD::BufferView{ code, sizeof(code) })
                                               .Memory.Size;
                        stub->second = isReturnStub(code, got);
                    }
                    return stub->second;
                };

                if (!chunk.armed) {
                    chunk.stackAt(sp);
                    Chunk::EarlyEntry& early = chunk.early.emplace_back();
                    early.va = va;
                    early.return_stub = is_stub();
                    early.frame.ret_addr = ret;
                    early.frame.ret_slot = sp;
                    capture_call(it->second, regs, thread, early.record, early.frame);
                    return false;
                }

                chunk.armed = false;
                if (is_thread_start(ret, va, it->second.api)) {
                    ++shard.thread_starts;
                    return false;
                }
                if (config.max_calls != 0 && recorded++ >= config.max_calls) {
                    // Nothing more can be recorded, and the rest of the replay would cost as much as
                    // the part that was useful.
                    limit_hit = true;
                    sweep->InterruptReplay();
                    return false;
                }

                SweptCall& swept = chunk.calls.emplace_back();
                swept.position = chunk.call.position;
                attribute_call(swept.record, chunk.call, va, chunk.call.target != va && is_stub());
                InFlight frame;
                frame.ret_addr = ret;
                frame.ret_slot = sp;
                frame.order = chunk.order++;
                capture_call(it->second, regs, thread, swept.record, frame);
                chunk.in_flight.push_back(std::move(frame));
            } catch (...) {
                out_of_memory = true;
                sweep->InterruptReplay();
            }
            return false;  // observe only
        };

        auto on_chunk_end = [&]() noexcept {
            try {
                shards.local().in_chunk = false;
            } catch (...) {
                out_of_memory = true;
            }
        };

        // One watchpoint per module, not per export. The engine's cost goes up steeply with the
        // number of ranges -- tens of thousands of them took it 2 to 4 times as long as a couple of
        // dozen -- so it is cheaper to be called for every instruction in those modules and turn
        // nearly all of them away on the first test in on_entry.
        std::vector<std::pair<uint64_t, uint64_t>> watched;  // [lo, hi), sorted, never overlapping
        {
            std::vector<std::pair<uint64_t, uint64_t>> images;
            TTD::Replay::ModuleLoadedEvent const* loads = engine->GetModuleLoadedEventList();
            for (size_t i = 0; i < engine->GetModuleLoadedEventCount(); ++i) {
                uint64_t const lo = static_cast<uint64_t>(loads[i].pModule->Address);
                images.emplace_back(lo, lo + loads[i].pModule->Size);
            }
            std::sort(images.begin(), images.end());

            std::vector<uint64_t> entries;
            entries.reserve(exports.size());
            for (auto const& entry : exports) {
                entries.push_back(entry.first);
            }
            std::sort(entries.begin(), entries.end());
            for (uint64_t const va : entries) {
                if (!watched.empty() && va < watched.back().second) {
                    continue;
                }
                auto image = std::upper_bound(images.begin(), images.end(), std::make_pair(va, ~0ull));
                std::pair<uint64_t, uint64_t> range{ va, va + 1 };  // an export outside its own image
                if (image != images.begin() && va < std::prev(image)->second) {
                    range = *std::prev(image);
                }
                if (!watched.empty()) {
                    range.first = (std::max)(range.first, watched.back().second);
                }
                watched.push_back(range);
            }
        }
        for (auto const& [lo, hi] : watched) {
            if (!sweep->AddMemoryWatchpoint(TTD::Replay::MemoryWatchpointData{
                    .Address = TTD::GuestAddress{ lo },
                    .Size = hi - lo,
                    .AccessMask = TTD::Replay::DataAccessMask::Execute,
                })) {
                // Silent loss here would read exactly like a quiet trace, so say it.
                log::err() << "[!] The engine refused a watchpoint on the module at 0x" << std::hex << lo
                           << std::dec << "; calls into it are not recorded\n";
            }
        }
        sweep->SetMemoryWatchpointCallback(on_entry);
        sweep->SetEventMask(TTD::Replay::EventMask::MemoryWatchpoint);
        sweep->SetCallReturnCallback(on_call_return);
        sweep->SetThreadContinuityBreakCallback(on_chunk_end);
        log::dbg() << "[+] Beginning execution sweep...\n";
        // Without ReplayAllSegmentsWithoutFiltering the engine only replays segments it
        // thinks can hit an event, and a call/return callback alone doesn't qualify --
        // the sweep then completes instantly having seen nothing. "The first N calls" is a
        // question about order, so only a limit makes the replay sequential.
        bool const cancelled = !replayWholeTrace(
            sweep.get(), config.cancelled,
            TTD::Replay::ReplayFlags::ReplayAllSegmentsWithoutFiltering
                | (config.max_calls != 0 ? TTD::Replay::ReplayFlags::ReplaySegmentsSequentially
                                         : TTD::Replay::ReplayFlags::None));
        if (out_of_memory) {
            throw std::bad_alloc();
        }

        uint64_t events_seen = 0;
        size_t thread_starts = 0;
        size_t unwound = 0;
        size_t strings_at_return = 0;
        std::map<uint64_t, std::vector<Chunk*>> chunks_by_thread;
        shards.each([&](Shard& shard) {
            events_seen += shard.events_seen;
            thread_starts += shard.thread_starts;
            unwound += shard.unwound;
            strings_at_return += shard.strings_at_return;
            for (Chunk& chunk : shard.chunks) {
                chunks_by_thread[chunk.utid].push_back(&chunk);
            }
        });

        // Join the calls that straddle chunks: walk each guest thread's chunks in order, with the
        // calls still in flight carried from one to the next.
        struct LateReturn {
            InFlight frame;
            TTD::Replay::Position position{};
            Chunk const* chunk = nullptr;
        };
        std::vector<LateReturn> late;  // each chunk's together, in order
        for (auto& [utid, chunks] : chunks_by_thread) {
            std::sort(chunks.begin(), chunks.end(), [](Chunk const* a, Chunk const* b) { return a->start < b->start; });
            std::vector<InFlight> in_flight;
            ArmedCall const* armed = nullptr;
            for (Chunk* chunk : chunks) {
                if (armed != nullptr) {
                    for (Chunk::EarlyEntry& early : chunk->early) {
                        if (early.frame.ret_addr != armed->fall_through) {
                            continue;
                        }
                        if (is_thread_start(early.frame.ret_addr, early.va, early.record.api)) {
                            ++thread_starts;
                        } else {
                            SweptCall& swept = chunk->calls.emplace_back(SweptCall{ armed->position, std::move(early.record) });
                            attribute_call(swept.record, *armed, early.va, early.return_stub);
                            early.frame.call = &swept.record;
                            in_flight.push_back(std::move(early.frame));
                        }
                        armed = nullptr;
                        break;
                    }
                }
                if (chunk->event_seen) {
                    armed = nullptr;
                }
                if (chunk->armed) {
                    armed = &chunk->call;
                }

                auto next = chunk->in_flight.begin();
                for (Chunk::BoundaryReturn const& boundary : chunk->returns) {
                    for (; next != chunk->in_flight.end() && next->order < boundary.order; ++next) {
                        in_flight.push_back(std::move(*next));
                    }
                    if (!unwindTo(in_flight, boundary.ret, unwound)) {
                        continue;
                    }
                    InFlight frame = std::move(in_flight.back());
                    in_flight.pop_back();
                    frame.call->ret = boundary.value;
                    frame.call->has_ret = true;
                    frame.call->return_position = formatPosition(boundary.position);
                    if (!frame.pending.empty() || !frame.unread_strings.empty()) {
                        late.push_back({ std::move(frame), boundary.position, chunk });
                    }
                }
                std::move(next, chunk->in_flight.end(), std::back_inserter(in_flight));
            }
        }

        // What those returned still has to be read, which takes going back: the pointers were in
        // another chunk when the replay stood at the return. A thread view knows what its thread
        // has touched since the chunk began, and a cursor that seeks to the return knows less, so
        // this replays the chunk up to there and reads where the sweep would have.
        if (!late.empty() && !cancelled) {
            std::vector<size_t> groups;  // index of each chunk's first
            for (size_t i = 0; i < late.size(); ++i) {
                if (i == 0 || late[i].chunk != late[i - 1].chunk) {
                    groups.push_back(i);
                }
            }
            std::atomic<size_t> strings{ 0 };
            forEachParallel(groups.size(), {}, [&]() -> std::function<void(size_t)> {
                auto cursor = std::make_shared<TTD::Replay::UniqueCursor>(engine->NewCursor());
                return [&, cursor](size_t group) {
                    size_t next = groups[group];
                    size_t const last = group + 1 < groups.size() ? groups[group + 1] : late.size();
                    auto on_return = [&](TTD::GuestAddress, TTD::GuestAddress fall_through,
                                         TTD::Replay::IThreadView const* thread) noexcept {
                        if (next == last || static_cast<uint64_t>(fall_through) != 0
                            || thread->GetPosition() != late[next].position) {
                            return;
                        }
                        try {
                            strings += readAtReturn(late[next].frame, thread, decode_opt);
                        } catch (...) {
                            out_of_memory = true;
                        }
                        if (++next == last) {
                            (*cursor)->InterruptReplay();
                        }
                    };
                    (*cursor)->SetCallReturnCallback(on_return);
                    (*cursor)->SetReplayFlags(TTD::Replay::ReplayFlags::ReplayOnlyCurrentThread
                                              | TTD::Replay::ReplayFlags::ReplaySegmentsSequentially
                                              | TTD::Replay::ReplayFlags::ReplayAllSegmentsWithoutFiltering);
                    (*cursor)->SetPositionOnThread(
                        static_cast<TTD::Replay::UniqueThreadId>(late[next].chunk->utid), late[next].chunk->start);
                    (*cursor)->ReplayForward();
                    (*cursor)->SetCallReturnCallback(nullptr, 0);
                };
            });
            if (out_of_memory) {
                throw std::bad_alloc();
            }
            strings_at_return += strings;
            log::dbg() << "[+] Read the results of " << late.size() << " call(s) that spanned replay chunks\n";
        }

        std::vector<SweptCall*> ordered;
        shards.each([&](Shard& shard) {
            for (Chunk& chunk : shard.chunks) {
                for (SweptCall& swept : chunk.calls) {
                    ordered.push_back(&swept);
                }
            }
        });
        std::sort(ordered.begin(), ordered.end(), [](SweptCall const* a, SweptCall const* b) {
            return a->position != b->position ? a->position < b->position : a->record.tid < b->record.tid;
        });
        if (config.max_calls != 0 && ordered.size() > config.max_calls) {
            ordered.resize(static_cast<size_t>(config.max_calls));
        }

        size_t via_jump = 0;   // calls whose target was not the export they reached
        size_t ambiguous = 0;  // calls through a pointer that landed on a return stub
        out.process.calls.reserve(out.process.calls.size() + ordered.size());
        for (SweptCall* swept : ordered) {
            CallRecord& rec = out.process.calls.emplace_back(std::move(swept->record));
            rec.seq = out.process.calls.size() - 1;
            via_jump += rec.via != 0;
            ambiguous += rec.ambiguous;
        }

        if (cancelled) {
            log::err() << "[!] Sweep cancelled after " << out.process.calls.size() << " call(s)\n";
            return Status::Cancelled;
        }
        if (limit_hit) {
            log::err() << "[!] Reached the call limit (" << config.max_calls << ")\n";
        }
        log::err() << "[+] Recorded " << out.process.calls.size() << " API calls from "
                   << events_seen << " call/return events\n";
        if (via_jump != 0) {
            // Calls the old call-site matching could not see: the call landed on a thunk, a
            // dispatcher or a gadget, and the export was reached by a jump from there.
            log::err() << "[+] " << via_jump
                       << " of those reached the export by a jump from where the call landed\n";
        }
        log::err() << "[+] " << thread_starts << " thread start(s) left out\n";
        if (ambiguous != 0) {
            log::err() << "[+] " << ambiguous
                       << " call(s) landed on a return stub other functions may share; marked ambiguous\n";
        }
        if (unwound != 0) {
            log::err() << "[+] " << unwound << " call(s) were unwound and never returned\n";
        }
        if (strings_at_return != 0) {
            // The larger half of the string recovery, and free: read at each call's return,
            // inside the sweep, with no seek to pay for. Worth its own line -- the seeking
            // pass below reports only its own remainder, and a log showing that number alone
            // credits the mechanism with a fraction of what it actually recovers.
            log::err() << "[+] Recovered " << strings_at_return
                       << " string argument(s) at their call's return\n";
        }

        auto const recover_start = std::chrono::steady_clock::now();
        Recovery const recovery =
            config.recover_strings
                ? recoverMissedStrings(engine, decode_opt, out, config.cancelled)
                : Recovery{};
        if (recovery.recovered != 0) {
            auto const ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - recover_start)
                                .count();
            log::err() << "[+] Recovered " << recovery.recovered
                       << " string argument(s) the sweep's thread view could not read ("
                       << ms << " ms)\n";
        }
        if (recovery.cancelled) {
            // Cancelled is cancelled, whichever pass was running: ttdcapa.h promises a
            // cancelled pass returns TTDCAPA_E_CANCELLED and produces no output, and the
            // sweep above already behaves that way. Returning Ok here instead would hand the
            // host a report it stopped asking for and call it complete, with some strings
            // silently missing and nothing to tell them from strings the trace never
            // recorded. What was recovered before the stop is still in `out`, as documented.
            log::err() << "[!] String recovery cancelled after " << recovery.recovered
                       << " string(s)\n";
            return Status::Cancelled;
        }
        return Status::Ok;
    }
}  // namespace ttdcapa
