#include "Region.hpp"

#include <algorithm>
#include <iterator>
#include <utility>

using namespace discovery;

namespace {
    using RegionMap = MemoryRegions::Map;  // by base; the regions in one never overlap

    // The first region reaching past `low`, so walking on from it visits the overlapping ones
    template <typename TMap>
    auto firstReaching(TMap& regions, uint64_t low) {
        auto it = regions.upper_bound(low);
        if (it != regions.begin() && std::prev(it)->second.end() > low) --it;
        return it;
    }

    // Adds a region, absorbing every one it overlaps
    void absorb(RegionMap& regions, Region region) {
        // Growing backwards cannot reach a further region: the one absorbed did not overlap it
        for (auto it = firstReaching(regions, region.base); it != regions.end() && it->first < region.end();) {
            Region const& part = it->second;
            uint64_t const end = (std::max)(region.end(), part.end());
            region.base = (std::min)(region.base, part.base);
            region.size = end - region.base;
            region.protection |= part.protection;
            it = regions.erase(it);
        }
        regions.emplace(region.base, region);
    }

    // A partial release leaves the rest of the region in use, so only whole ones end
    void release(RegionMap& live, std::vector<Region>& released, AddressEvent const& event) {
        uint64_t const end = event.base + (std::max<uint64_t>)(event.size, 1);
        for (auto it = firstReaching(live, event.base); it != live.end() && it->first < end;) {
            Region const& region = it->second;
            if (event.size != 0 && !(event.base <= region.base && region.end() <= end)) {
                ++it;
                continue;
            }
            released.push_back(region);
            it = live.erase(it);
        }
    }
}

bool MemoryRegions::addRegion(Region region) {
    if (region.size == 0) return false;
    if (this->overlapsExisting(region.base, region.size)) return false;

    this->m_byBase[region.base] = region;
    return true;
}

bool MemoryRegions::overlapsExisting(uint64_t base, uint64_t size) const {
    if (size == 0) return false;

    auto const it = firstReaching(this->m_byBase, base);
    return it != this->m_byBase.end() && it->first < base + size;
}

MemoryRegions discovery::buildRegions(std::vector<AddressEvent> events) {
    std::stable_sort(events.begin(), events.end(), [](AddressEvent const& a, AddressEvent const& b) {
        return a.at < b.at;
    });

    RegionMap live;
    std::vector<Region> all;
    for (AddressEvent const& event : events) {
        switch (event.kind) {
            case AddressEvent::Kind::Allocate:
                if (event.size != 0) absorb(live, Region{ event.base, event.size, event.protection });
                break;
            case AddressEvent::Kind::Release:
                release(live, all, event);
                break;
            case AddressEvent::Kind::Protect:
                if ((event.protection & ExecutableProtectionMask) == 0) break;  // never takes it away
                for (auto it = firstReaching(live, event.base);
                     it != live.end() && it->first < event.base + event.size; ++it) {
                    it->second.protection |= event.protection;
                }
                break;
        }
    }
    for (auto const& [base, region] : live) all.push_back(region);

    RegionMap executable;
    for (Region const& region : all) {
        if (region.isExecutable()) absorb(executable, region);
    }

    MemoryRegions regions;
    for (auto const& [base, region] : executable) regions.addRegion(region);
    for (Region const& region : all) {
        if (!region.isExecutable()) regions.addRegion(region);
    }
    return regions;
}
