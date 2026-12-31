#include "DiscoveryPass.hpp"
#include "Utils.hpp"

#include "../log.hpp"
#include "../ttd_pe_utils.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <format>
#include <functional>
#include <iterator>
#include <memory>
#include <new>
#include <optional>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include <windows.h>

#include <TTD/IReplayEngine.h>
#include <TTD/IReplayEngineRegisters.h>
#include <TTD/IReplayEngineStl.h>

namespace discovery {
    namespace {
        using namespace TTD;
        using namespace TTD::Replay;

        constexpr uint64_t PageSize = 0x1000;
        constexpr uint64_t AllocationGranularity = 0x10000;
        constexpr uint64_t CurrentProcess = ~0ull;
        // What the kernel wrote is recorded within a few sequences of the call that wrote it
        constexpr uint64_t KernelWriteWindow = 4;
        // How far past its return a call's out-parameters are still searched for, in steps. Short,
        // because they are usually stack slots and a much later read belongs to another variable.
        constexpr uint64_t ReadbackSteps = 0x2000;

        enum class Operation { Allocate, Map, Protect, Free, Unmap };

        struct SyscallSpec {
            char const* name;
            Operation operation;
            // 1-based argument indexes; 0 for one the call does not have
            int process;
            int base;
            int size;
            int allocationType;
            int protection;  // the free type, for a free
        };

        constexpr SyscallSpec Specs[] = {
            { "NtAllocateVirtualMemory",   Operation::Allocate, 1, 2, 4, 5, 6 },
            { "NtAllocateVirtualMemoryEx", Operation::Allocate, 1, 2, 3, 4, 5 },
            { "NtMapViewOfSection",        Operation::Map,      2, 3, 7, 9, 10 },
            { "NtMapViewOfSectionEx",      Operation::Map,      2, 3, 5, 6, 7 },
            { "NtProtectVirtualMemory",    Operation::Protect,  1, 2, 3, 0, 4 },
            { "NtFreeVirtualMemory",       Operation::Free,     1, 2, 3, 0, 4 },
            { "NtUnmapViewOfSection",      Operation::Unmap,    1, 2, 0, 0, 0 },
            { "NtUnmapViewOfSectionEx",    Operation::Unmap,    1, 2, 0, 0, 0 },
        };

        // Where a base or a size came from. Everything after Request is the kernel's own answer.
        enum class Source : uint8_t { None, Request, Recorded, Kernel };

        // A base or size the call passes by reference: the kernel reads the request from the slot
        // and writes back what it did.
        struct OutParam {
            uint64_t slot = 0;
            uint64_t requested = 0;
            bool requestKnown = false;
            uint64_t value = 0;
            Source source = Source::None;

            bool resolved() const { return this->source > Source::Request; }
        };

        struct Call {
            SyscallSpec const* spec = nullptr;
            Position at{};
            Position nextSyscall = Position::Max;  // on the same thread
            UniqueThreadId thread{};
            uint32_t protection = 0;
            uint32_t allocationType = 0;
            OutParam base;
            OutParam size;
            uint64_t returnPc = 0;
            Position returnedAt = Position::Invalid;
            std::optional<int32_t> status;
            // The request alone determines what the kernel answered
            bool settled = false;

            bool failed() const { return this->status && *this->status < 0; }
        };

        // One out-parameter to learn, by its owning call
        struct SlotRef {
            size_t call = 0;
            bool isSize = false;
            uint64_t address = 0;
        };

        struct SlotAnswer {
            Position at{};
            uint64_t value = 0;
            Source source = Source::None;
        };

        struct ReturnSeen {
            Position at{};
            int32_t status = 0;
            bool seen = false;
        };

        // The kernel rounds every base and size it hands back to pages, so a value that is not page
        // granular is the caller's own request, still sitting in the slot
        bool pageGranular(uint64_t value) { return value != 0 && value % PageSize == 0; }

        template <typename TView, typename... TPolicy>
        bool readGuest(TView const* view, uint64_t address, void* out, size_t size, TPolicy... policy) {
            return view->QueryMemoryBuffer(GuestAddress{ address }, BufferView{ out, size }, policy...).Memory.Size == size;
        }

        template <typename TView, typename... TPolicy>
        bool readPointer(TView const* view, uint64_t address, uint32_t width, uint64_t& out, TPolicy... policy) {
            out = 0;
            return readGuest(view, address, &out, width, policy...);
        }

        uint64_t readArgument(IThreadView const* thread, RegisterContext const& registers, bool is64, int index) {
            uint64_t value = 0;
            if (index <= 0) return 0;
            if (!is64) {
                // The stub's own return address and its caller's sit below the arguments
                auto const& context = reinterpret_cast<X86_NT5_CONTEXT const&>(registers);
                readPointer(thread, context.Esp + 4ull + 4ull * static_cast<uint64_t>(index), 4, value);
                return value;
            }
            auto const& context = reinterpret_cast<AMD64_CONTEXT const&>(registers);
            switch (index) {
                case 1: return context.R10;
                case 2: return context.Rdx;
                case 3: return context.R8;
                case 4: return context.R9;
                default:
                    readPointer(thread, context.Rsp + 0x28 + 8ull * static_cast<uint64_t>(index - 5), 8, value);
                    return value;
            }
        }

        // Where the thread resumes once the kernel is done, or 0 if that cannot be told
        uint64_t returnAddress(IThreadView const* thread, RegisterContext const& registers, bool is64) {
            if (!is64) {
                uint64_t pc = 0;
                readPointer(thread, reinterpret_cast<X86_NT5_CONTEXT const&>(registers).Esp, 4, pc);
                return pc;
            }
            uint64_t const pc = static_cast<uint64_t>(thread->GetProgramCounter());
            uint8_t code[2] = {};
            if (!readGuest(thread, pc, code, sizeof(code))) return 0;
            bool const entersKernel = (code[0] == 0x0F && (code[1] == 0x05 || code[1] == 0x34))  // syscall, sysenter
                                   || (code[0] == 0xCD && code[1] == 0x2E);                      // int 2e
            return entersKernel ? pc + sizeof(code) : 0;
        }

        // The syscall number an ntdll stub loads, following one jump if the export was hooked
        std::optional<uint32_t> stubNumber(ICursorView const* cursor, uint64_t address, bool is64, bool followJump = true) {
            constexpr auto policy = QueryMemoryPolicy::GloballyAggressive;
            uint8_t code[8] = {};
            if (!readGuest(cursor, address, code, sizeof(code), policy)) return std::nullopt;

            uint32_t operand = 0;
            if (is64 && code[0] == 0x4C && code[1] == 0x8B && code[2] == 0xD1 && code[3] == 0xB8) {
                std::memcpy(&operand, code + 4, sizeof(operand));  // mov r10, rcx; mov eax, imm32
                return operand & 0xFFFF;
            }
            if (!is64 && code[0] == 0xB8) {
                std::memcpy(&operand, code + 1, sizeof(operand));  // mov eax, imm32
                return operand & 0xFFFF;
            }
            if (!followJump || code[0] != 0xFF || code[1] != 0x25) return std::nullopt;

            std::memcpy(&operand, code + 2, sizeof(operand));  // jmp [target]
            uint64_t const pointer = is64
                ? address + 6 + static_cast<int64_t>(static_cast<int32_t>(operand)) : operand;
            uint64_t target = 0;
            if (!readPointer(cursor, pointer, is64 ? 8 : 4, target, policy) || target == 0) return std::nullopt;
            return stubNumber(cursor, target, is64, false);
        }

        using SyscallTable = std::unordered_map<uint32_t, SyscallSpec const*>;

        // Numbers differ between Windows builds, so they are read from the stubs of every ntdll the
        // trace loaded. A WoW64 process has a 32-bit and a 64-bit one that share a numbering, so
        // either can supply what the other is missing.
        SyscallTable readSyscallTable(ttd::TraceSession& session) {
            IReplayEngine* engine = session.getEngine();
            size_t const loadCount = engine->GetModuleLoadedEventCount();
            ModuleLoadedEvent const* loads = engine->GetModuleLoadedEventList();

            SyscallTable table;
            std::array<bool, std::size(Specs)> known{};
            size_t missing = known.size();

            UniqueCursor cursor = session.NewCursor();
            cursor->SetDefaultMemoryPolicy(QueryMemoryPolicy::GloballyAggressive);

            // As loaded first, before the program had a chance to hook anything. The end of the
            // trace is the fallback, for pages only touched later on.
            for (bool const atLoad : { true, false }) {
                for (size_t i = 0; i < loadCount && missing != 0; ++i) {
                    Module const* ntdll = loads[i].pModule;
                    if (_wcsicmp(GetModuleBaseName(ntdll->pName, ntdll->NameLength), L"ntdll.dll") != 0) continue;

                    cursor->SetPosition(atLoad ? loads[i].Position : engine->GetLastPosition());
                    std::vector<std::pair<uint64_t, std::string>> exports;
                    bool is64 = true;
                    if (!ttdcapa::getModuleExports(&cursor, ntdll->Address, exports, &is64)) continue;

                    for (auto const& [va, name] : exports) {
                        for (size_t s = 0; s < std::size(Specs); ++s) {
                            if (known[s] || name != Specs[s].name) continue;
                            if (std::optional<uint32_t> const number = stubNumber(cursor.get(), va, is64)) {
                                table.emplace(*number, &Specs[s]);
                                known[s] = true;
                                --missing;
                            }
                        }
                    }
                }
            }

            for (size_t s = 0; s < std::size(Specs); ++s) {
                // The Ex variants do not exist on older systems, so missing one is ordinary
                bool const optional = std::string_view(Specs[s].name).ends_with("Ex");
                if (!known[s] && !optional) {
                    ttdcapa::log::err() << std::format("[!] No syscall number found for {}; its calls are not tracked\n", Specs[s].name);
                }
            }
            return table;
        }

        // What the kernel did with a request that named its own base: it only rounds outward
        bool deriveRange(Call const& call, uint64_t& base, uint64_t& size) {
            if (call.spec->operation == Operation::Map) return false;
            if (!call.base.requestKnown || !call.size.requestKnown) return false;
            uint64_t const requested = call.base.requested;
            uint64_t const end = requested + call.size.requested;
            if (requested == 0 || end <= requested || end > UINT64_MAX - (PageSize - 1)) return false;

            uint64_t alignment = PageSize;
            if (call.spec->operation == Operation::Allocate) {
                if ((call.allocationType & (MEM_COMMIT | MEM_RESERVE)) == 0) return false;  // MEM_RESET and the like
                if ((call.allocationType & MEM_RESERVE) != 0) alignment = AllocationGranularity;
            }
            base = requested & ~(alignment - 1);
            size = ((end + PageSize - 1) & ~(PageSize - 1)) - base;
            return true;
        }

        // Every memory call the process made on itself, in trace order
        std::vector<Call> censusCalls(ttd::TraceSession& session, SyscallTable const& table, bool is64,
                                      ttdcapa::CancelPredicate const& cancelled, bool& stopped) {
            uint32_t const pointerSize = is64 ? 8 : 4;

            struct Shard {
                std::vector<Call> calls;
                std::unordered_map<UniqueThreadId, std::vector<Position>> syscalls;
            };
            ttdcapa::PerThread<Shard> shards;
            std::atomic<bool> outOfMemory{ false };

            auto readOutParam = [&](IThreadView const* thread, uint64_t slot) {
                OutParam param{ .slot = slot };
                if (slot != 0) param.requestKnown = readPointer(thread, slot, pointerSize, param.requested);
                return param;
            };

            auto onGap = [&](GapKind, GapEventType type, IThreadView const* thread) noexcept -> bool {
                if (type != GapEventType::KernelCall) return false;
                try {
                    Shard& shard = shards.local();
                    UniqueThreadId const tid = thread->GetThreadInfo().UniqueId;
                    shard.syscalls[tid].push_back(thread->GetPosition());

                    RegisterContext const registers = thread->GetCrossPlatformContext();
                    uint32_t const number = is64
                        ? static_cast<uint32_t>(reinterpret_cast<AMD64_CONTEXT const&>(registers).Rax)
                        : reinterpret_cast<X86_NT5_CONTEXT const&>(registers).Eax & 0xFFFF;
                    auto const entry = table.find(number);
                    if (entry == table.end()) return false;
                    SyscallSpec const& spec = *entry->second;

                    auto argument = [&](int index) { return readArgument(thread, registers, is64, index); };
                    // Another process's memory is not in this trace
                    if (argument(spec.process) != (is64 ? CurrentProcess : 0xFFFFFFFFull)) return false;

                    Call call;
                    call.spec = &spec;
                    call.at = thread->GetPosition();
                    call.thread = tid;
                    call.protection = static_cast<uint32_t>(argument(spec.protection));
                    call.allocationType = static_cast<uint32_t>(argument(spec.allocationType));
                    call.returnPc = returnAddress(thread, registers, is64);
                    if (spec.operation == Operation::Unmap) {
                        call.base.value = argument(spec.base);  // by value, unlike all the others
                    } else {
                        // Decommitting leaves the allocation in place
                        if (spec.operation == Operation::Free && (call.protection & MEM_RELEASE) == 0) return false;
                        call.base = readOutParam(thread, argument(spec.base));
                        call.size = readOutParam(thread, argument(spec.size));
                    }
                    shard.calls.push_back(call);
                } catch (...) {
                    outOfMemory = true;
                    return true;
                }
                return false;
            };

            UniqueCursor cursor = session.NewCursor();
            cursor->SetGapEventCallback(onGap);
            cursor->SetGapKindMask(GapKindMask::All);
            cursor->SetGapEventMask(GapEventMask::KernelCall);
            cursor->SetEventMask(EventMask::Gap);
            // Gaps alone do not make the engine visit a segment: without this flag it reports none.
            // For the same reason this pass carries no watchpoint, which would make the engine
            // visit only what the watchpoint needs and silently miss calls everywhere else.
            stopped = !ttdcapa::replayWholeTrace(cursor.get(), cancelled, ReplayFlags::ReplayAllSegmentsWithoutFiltering);
            if (outOfMemory) throw std::bad_alloc();

            std::vector<Call> calls;
            std::unordered_map<UniqueThreadId, std::vector<Position>> syscalls;
            size_t total = 0;
            shards.each([&](Shard& shard) {
                calls.insert(calls.end(), shard.calls.begin(), shard.calls.end());
                for (auto const& [tid, positions] : shard.syscalls) {
                    std::vector<Position>& all = syscalls[tid];
                    all.insert(all.end(), positions.begin(), positions.end());
                    total += positions.size();
                }
            });
            std::sort(calls.begin(), calls.end(), [](Call const& a, Call const& b) { return a.at < b.at; });
            for (auto& [tid, positions] : syscalls) std::sort(positions.begin(), positions.end());
            for (Call& call : calls) {
                std::vector<Position> const& positions = syscalls[call.thread];
                auto const next = std::upper_bound(positions.begin(), positions.end(), call.at);
                if (next != positions.end()) call.nextSyscall = *next;
            }

            ttdcapa::log::dbg() << std::format("[+] Found {} memory call(s) among {} system call(s)\n", calls.size(), total);
            return calls;
        }

        // Fills in each call's status, and the bases and sizes the requests do not settle.
        //
        // The engine does not record the kernel's writes where they happen. They surface as a
        // mismatch when the thread resumes, or once the program next touches the slot, so this
        // watches the slots and takes the earliest access that shows what the kernel left there.
        void resolveResults(ttd::TraceSession& session, std::vector<Call>& calls, bool is64,
                            ttdcapa::CancelPredicate const& cancelled, bool& stopped) {
            uint32_t const pointerSize = is64 ? 8 : 4;

            // Every call's slots are listed, so that a slot a later call reuses is seen to change
            // hands, but only those with something left to learn are watched
            std::vector<SlotRef> refs;
            std::vector<uint64_t> slots;
            std::vector<uint64_t> returnPcs;
            std::unordered_map<UniqueThreadId, std::vector<size_t>> callsByThread;
            for (size_t i = 0; i < calls.size(); ++i) {
                Call const& call = calls[i];
                callsByThread[call.thread].push_back(i);
                if (call.returnPc != 0) returnPcs.push_back(call.returnPc);
                for (bool const isSize : { false, true }) {
                    uint64_t const slot = isSize ? call.size.slot : call.base.slot;
                    if (slot == 0) continue;
                    refs.push_back({ i, isSize, slot });
                    if (!call.settled) slots.push_back(slot);
                }
            }
            auto sortUnique = [](std::vector<uint64_t>& values) {
                std::sort(values.begin(), values.end());
                values.erase(std::unique(values.begin(), values.end()), values.end());
            };
            sortUnique(slots);
            sortUnique(returnPcs);

            std::vector<std::vector<size_t>> refsBySlot(slots.size());  // each in trace order, as `calls` is
            for (size_t i = 0; i < refs.size(); ++i) {
                auto const slot = std::lower_bound(slots.begin(), slots.end(), refs[i].address);
                if (slot != slots.end() && *slot == refs[i].address) refsBySlot[slot - slots.begin()].push_back(i);
            }

            struct Shard {
                std::vector<SlotAnswer> answers;
                std::vector<ReturnSeen> returns;
            };
            ttdcapa::PerThread<Shard> shards;
            std::atomic<bool> outOfMemory{ false };

            auto onReturn = [&](Shard& shard, uint64_t pc, Position const& at, IThreadView const* thread) {
                auto const mine = callsByThread.find(thread->GetThreadInfo().UniqueId);
                if (mine == callsByThread.end()) return;
                auto const after = std::upper_bound(mine->second.begin(), mine->second.end(), at,
                    [&](Position const& position, size_t call) { return position < calls[call].at; });
                if (after == mine->second.begin()) return;
                size_t const index = *std::prev(after);
                if (calls[index].returnPc != pc) return;

                ReturnSeen& seen = shard.returns[index];
                if (seen.seen && !(at < seen.at)) return;
                RegisterContext const registers = thread->GetCrossPlatformContext();
                seen = ReturnSeen{ at, static_cast<int32_t>(is64
                    ? static_cast<uint32_t>(reinterpret_cast<AMD64_CONTEXT const&>(registers).Rax)
                    : reinterpret_cast<X86_NT5_CONTEXT const&>(registers).Eax), true };
            };

            auto onSlot = [&](Shard& shard, size_t slot, DataAccessType type, Position const& at, IThreadView const* thread) {
                bool const kernel = type == DataAccessType::DataMismatch || type == DataAccessType::NewData;
                std::vector<size_t> const& owners = refsBySlot[slot];
                auto const after = std::upper_bound(owners.begin(), owners.end(), at,
                    [&](Position const& position, size_t ref) { return position < calls[refs[ref].call].at; });
                if (after == owners.begin()) return;
                size_t const index = *std::prev(after);
                SlotRef const& ref = refs[index];
                Call const& call = calls[ref.call];
                if (call.thread != thread->GetThreadInfo().UniqueId) return;

                bool const nearCall = static_cast<uint64_t>(at.Sequence) - static_cast<uint64_t>(call.at.Sequence) <= KernelWriteWindow;
                if (!nearCall && (kernel || !(at < call.nextSyscall))) return;

                // Only something earlier replaces an answer, except that the kernel's own value
                // also replaces a program access at the same position
                SlotAnswer& answer = shard.answers[index];
                if (answer.source != Source::None && !(at < answer.at)
                    && !(kernel && answer.source != Source::Kernel && at == answer.at)) return;

                uint64_t value = 0;
                bool const got = readPointer(thread, ref.address, pointerSize, value);
                if (kernel) {
                    if (got) answer = SlotAnswer{ at, value, Source::Kernel };
                    return;
                }
                // A read shows what is there. A write shows only what replaced it, unless the value
                // is neither empty nor the one the program had put there for the call.
                OutParam const& param = ref.isSize ? call.size : call.base;
                bool const read = type == DataAccessType::Read;
                bool const shown = got && (read || (value != 0 && !(param.requestKnown && value == param.requested)));
                answer = SlotAnswer{ at, value, shown ? Source::Recorded : Source::Request };
            };

            auto onAccess = [&](ICursorView::MemoryWatchpointResult const& hit, IThreadView const* thread) noexcept -> bool {
                try {
                    Shard& shard = shards.local();
                    if (shard.returns.empty()) {
                        shard.answers.resize(refs.size());
                        shard.returns.resize(calls.size());
                    }
                    uint64_t const address = static_cast<uint64_t>(hit.Address);
                    Position const at = thread->GetPosition();
                    if (hit.AccessType == DataAccessType::Execute) {
                        onReturn(shard, address, at, thread);
                        return false;
                    }
                    uint64_t const end = address + (std::max<uint64_t>)(hit.Size, 1);
                    auto slot = std::upper_bound(slots.begin(), slots.end(), address);
                    if (slot != slots.begin() && *std::prev(slot) + pointerSize > address) --slot;
                    for (; slot != slots.end() && *slot < end; ++slot) {
                        onSlot(shard, static_cast<size_t>(slot - slots.begin()), hit.AccessType, at, thread);
                    }
                } catch (...) {
                    outOfMemory = true;
                    return true;
                }
                return false;
            };

            UniqueCursor cursor = session.NewCursor();
            bool accepted = true;
            for (uint64_t const slot : slots) {
                accepted &= cursor->AddMemoryWatchpoint(MemoryWatchpointData{
                    .Address = GuestAddress{ slot },
                    .Size = pointerSize,
                    .AccessMask = DataAccessMask::DataMismatch | DataAccessMask::NewData |
                                  DataAccessMask::Read | DataAccessMask::Write | DataAccessMask::Overwrite,
                });
            }
            for (uint64_t const pc : returnPcs) {
                accepted &= cursor->AddMemoryWatchpoint(MemoryWatchpointData{
                    .Address = GuestAddress{ pc },
                    .Size = 1,
                    .AccessMask = DataAccessMask::Execute,
                });
            }
            if (!accepted) {
                ttdcapa::log::err() << "[!] The engine refused some watchpoints on the memory calls' results; "
                                       "some regions may be approximate\n";
            }
            cursor->SetMemoryWatchpointCallback(onAccess);
            cursor->SetEventMask(EventMask::MemoryWatchpoint);
            stopped = !ttdcapa::replayWholeTrace(cursor.get(), cancelled);
            if (outOfMemory) throw std::bad_alloc();
            if (stopped) return;

            std::vector<SlotAnswer> answers(refs.size());
            shards.each([&](Shard const& shard) {
                for (size_t i = 0; i < shard.answers.size(); ++i) {
                    SlotAnswer const& answer = shard.answers[i];
                    if (answer.source == Source::None) continue;
                    if (answers[i].source == Source::None || answer.at < answers[i].at) answers[i] = answer;
                }
                for (size_t i = 0; i < shard.returns.size(); ++i) {
                    ReturnSeen const& seen = shard.returns[i];
                    if (!seen.seen || (calls[i].status && !(seen.at < calls[i].returnedAt))) continue;
                    calls[i].status = seen.status;
                    calls[i].returnedAt = seen.at;
                }
            });
            for (size_t i = 0; i < refs.size(); ++i) {
                Call& call = calls[refs[i].call];
                if (call.settled || answers[i].source <= Source::Request || !pageGranular(answers[i].value)) continue;
                OutParam& param = refs[i].isSize ? call.size : call.base;
                param.value = answers[i].value;
                param.source = answers[i].source;
            }
        }

        // The last resort for one out-parameter: memory queries that search the fragment around the
        // return and then the whole trace, then a replay of the calling thread up to its first read
        // of a value the kernel could have written.
        bool searchOutParam(ICursorView* cursor, Call const& call, uint32_t pointerSize, OutParam& param) {
            cursor->SetPositionOnThread(call.thread, call.status ? call.returnedAt : call.at);
            uint64_t value = 0;
            bool found = false;
            for (QueryMemoryPolicy const policy : { QueryMemoryPolicy::InFragmentAggressive, QueryMemoryPolicy::GloballyAggressive }) {
                found = readPointer(cursor, param.slot, pointerSize, value, policy) && pageGranular(value);
                if (found) break;
            }

            if (!found) {
                auto onRead = [&](ICursorView::MemoryWatchpointResult const&, IThreadView const* thread) noexcept -> bool {
                    found = readPointer(thread, param.slot, pointerSize, value) && pageGranular(value);
                    return found;
                };
                MemoryWatchpointData const watch{
                    .Address = GuestAddress{ param.slot },
                    .Size = pointerSize,
                    .AccessMask = DataAccessMask::Read,
                    .ThreadId = call.thread,
                };
                cursor->AddMemoryWatchpoint(watch);
                cursor->SetMemoryWatchpointCallback(onRead);
                cursor->SetEventMask(EventMask::MemoryWatchpoint);
                // Confined to the calling thread, so the step budget is not spent elsewhere
                cursor->SetReplayFlags(ReplayFlags::ReplayOnlyCurrentThread | ReplayFlags::ReplaySegmentsSequentially);
                cursor->ReplayForward(Position::Max, static_cast<StepCount>(ReadbackSteps));
                cursor->SetMemoryWatchpointCallback(nullptr, 0);
                cursor->RemoveMemoryWatchpoint(watch);
            }

            if (found) {
                param.value = value;
                param.source = Source::Recorded;
            }
            return found;
        }

        // Whatever half of the answer is still missing, taken from the request.
        //
        // A size is measured from the base it goes with: the kernel's from the base it returned,
        // the caller's from the base it asked for. The two are not interchangeable across the
        // rounding, so mixing them would land a page short or a page long.
        bool completeFromRequest(Call& call) {
            uint64_t base = 0, size = 0;
            bool const derived = deriveRange(call, base, size);
            if (!call.base.resolved()) {
                if (!derived) return false;
                call.base.value = base;
            }
            if (!call.size.resolved()) {
                if (derived) {
                    if (base + size <= call.base.value) return false;
                    call.size.value = base + size - call.base.value;
                } else if (call.size.requestKnown && call.size.requested != 0) {
                    // No base was named, so the size counts from whichever one the kernel chose
                    call.size.value = (call.size.requested + PageSize - 1) & ~(PageSize - 1);
                } else {
                    return false;
                }
            }
            return true;
        }

        // An image the loader mapped is not something the program made at runtime
        bool overlapsModule(IReplayEngine* engine, uint64_t base, uint64_t size) {
            size_t const count = engine->GetModuleLoadedEventCount();
            ModuleLoadedEvent const* loads = engine->GetModuleLoadedEventList();
            for (size_t i = 0; i < count; ++i) {
                uint64_t const moduleBase = static_cast<uint64_t>(loads[i].pModule->Address);
                if (base < moduleBase + loads[i].pModule->Size && moduleBase < base + size) return true;
            }
            return false;
        }
    }

    MemoryRegions discoverRegions(ttd::TraceSession& session, bool is64,
                                  ttdcapa::CancelPredicate const& cancelled, bool& stopped) {
        SyscallTable const table = readSyscallTable(session);
        if (table.empty()) {
            ttdcapa::log::err() << "[-] No memory system call numbers could be read from ntdll; "
                                   "no runtime memory can be found\n";
            return {};
        }

        std::vector<Call> calls;
        {
            ttd::StageTimer timer("System call census");
            calls = censusCalls(session, table, is64, cancelled, stopped);
        }
        if (stopped || calls.empty()) return {};

        for (Call& call : calls) {
            switch (call.spec->operation) {
                case Operation::Unmap:
                    call.settled = true;
                    break;
                case Operation::Free:
                    // With no size it frees the whole allocation, which is all there is to know
                    call.settled = true;
                    call.base.value = call.base.requested;
                    call.size.value = call.size.requested;
                    break;
                default:
                    // Settling these here leaves far fewer slots to watch, and they are busy stack
                    // addresses. Large pages round to more than a page, so those are looked up.
                    call.settled = (call.allocationType & MEM_LARGE_PAGES) == 0
                        && deriveRange(call, call.base.value, call.size.value);
                    break;
            }
        }

        {
            ttd::StageTimer timer("Memory call results");
            resolveResults(session, calls, is64, cancelled, stopped);
            if (stopped) return {};

            std::vector<Call*> unresolved;
            for (Call& call : calls) {
                if (!call.settled && !call.failed() && !(call.base.resolved() && call.size.resolved())) {
                    unresolved.push_back(&call);
                }
            }
            uint32_t const pointerSize = is64 ? 8 : 4;
            stopped = !ttdcapa::forEachParallel(unresolved.size(), cancelled, [&]() -> std::function<void(size_t)> {
                auto cursor = std::make_shared<UniqueCursor>(session.NewCursor());
                return [&, cursor](size_t item) {
                    for (OutParam* param : { &unresolved[item]->base, &unresolved[item]->size }) {
                        if (param->slot != 0 && !param->resolved()) searchOutParam(cursor->get(), *unresolved[item], pointerSize, *param);
                    }
                };
            });
            if (stopped) return {};
        }

        std::vector<AddressEvent> events;
        size_t failed = 0, loaderViews = 0;
        for (Call& call : calls) {
            Operation const operation = call.spec->operation;
            if (call.failed()) {
                ++failed;
                continue;
            }
            if (operation == Operation::Free || operation == Operation::Unmap) {
                // Ending a region takes proof that the call went through
                if (call.status && call.base.value != 0) {
                    events.push_back({ AddressEvent::Kind::Release, call.at, call.base.value, call.size.value });
                }
                continue;
            }

            if (operation == Operation::Protect && (call.protection & ExecutableProtectionMask) == 0) continue;
            bool const complete = call.settled || (call.base.resolved() && call.size.resolved());
            if (!complete) {
                bool const approximated = completeFromRequest(call);
                ttdcapa::log::err() << std::format(
                    "[!] [{}] Could not read back what {} returned; {}\n", ttd::positionToString(call.at), call.spec->name,
                    approximated ? std::format("using the request, {:#x}+{:#x}", call.base.value, call.size.value)
                                 : std::string("skipping it"));
                if (!approximated) continue;
            }
            if (operation == Operation::Protect) {
                events.push_back({ AddressEvent::Kind::Protect, call.at, call.base.value, call.size.value, call.protection });
                continue;
            }
            if (operation == Operation::Map && overlapsModule(session.getEngine(), call.base.value, call.size.value)) {
                ++loaderViews;
                continue;
            }
            events.push_back({ AddressEvent::Kind::Allocate, call.at, call.base.value, call.size.value, call.protection });
        }
        ttdcapa::log::dbg() << std::format("[+] Left out {} failed call(s) and {} module view(s)\n", failed, loaderViews);

        MemoryRegions regions = buildRegions(std::move(events));
        ttdcapa::log::err() << std::format("[+] Tracking {} memory region(s)\n", regions.size());
        return regions;
    }
}
