#ifndef CODESCAN_REGION_HPP
#define CODESCAN_REGION_HPP

#include <cstddef>
#include <cstdint>
#include <map>
#include <vector>

#include <TTD/IReplayEngine.h>

namespace discovery {
    enum class Classification { Data, Executable };

    // Every PAGE_EXECUTE* protection constant lives in this nibble
    inline constexpr uint32_t ExecutableProtectionMask = 0xF0;
    // PAGE_EXECUTE_READ, spelled out so that this header stays free of <windows.h>
    inline constexpr uint32_t ExecuteReadProtection = 0x20;

    struct Region {
        uint64_t base = 0;
        uint64_t size = 0;
        uint32_t protection = 0;
        Classification classification() const {
            return (protection & ExecutableProtectionMask) ? Classification::Executable : Classification::Data;
        }
        bool isExecutable() const { return this->classification() == Classification::Executable; }
        uint64_t end() const { return this->base + this->size; }
    };

    // Used to track EVERY memory region in the trace. Regions never overlap.
    class MemoryRegions {
        public:
            using Map = std::map<uint64_t, Region>;

            // Adds a region. Returns false if it overlaps one that is already tracked.
            bool addRegion(Region r);
            // Checks if a given chunk of memory overlaps with any existing region
            bool overlapsExisting(uint64_t base, uint64_t size) const;

            bool empty() const { return this->m_byBase.empty(); }
            size_t size() const { return this->m_byBase.size(); }

            // Iteration is ordered by base address, for write collection and reporting loops
            Map::const_iterator begin() const { return this->m_byBase.begin(); }
            Map::const_iterator end() const { return this->m_byBase.end(); }
        private:
            // Maps base address to tracked memory regions
            Map m_byBase;
    };

    // One change the program made to its address space, in whole pages
    struct AddressEvent {
        enum class Kind { Allocate, Protect, Release };

        Kind kind = Kind::Allocate;
        TTD::Replay::Position at{};
        uint64_t base = 0;
        uint64_t size = 0;  // 0 on a release: the whole region holding `base`
        uint32_t protection = 0;
    };

    // Plays the events in trace order and returns what the program had allocated.
    //
    // A commit inside a live reservation, or a view over one, is the same region: it takes the
    // union of the ranges and of the protections, since VirtualAlloc reserves and commits in
    // separate calls and only the commit names the protection the code will run under. A region
    // counts as executable if it was at any point in its life.
    //
    // The result is keyed by address, not by lifetime, because the scan follows an address range
    // through the whole trace. Where the program reused an address after freeing it, executable
    // regions win over data, and executable ones that overlap are scanned as one range.
    MemoryRegions buildRegions(std::vector<AddressEvent> events);
}

#endif
