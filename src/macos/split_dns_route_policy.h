#pragma once

#include <algorithm>
#include <cstdint>
#include <functional>
#include <optional>
#include <string_view>
#include <vector>

namespace neoroute::dns_routes {

// Network-number order: 192.0.2.1 == 0xc0000201, independent of CPU byte order.
using IPv4 = std::uint32_t;
inline constexpr std::size_t maxBatch = 64;
inline constexpr std::size_t maxPolicyRanges = 4096;

inline std::optional<unsigned> decimal(std::string_view text, unsigned limit) {
    if (text.empty() || text.size() > 3 || (text.size() > 1 && text.front() == '0')) return {};
    unsigned n = 0;
    for (char c : text) {
        if (c < '0' || c > '9') return {};
        n = n * 10 + unsigned(c - '0');
    }
    if (n > limit) return {};
    return n;
}

inline std::optional<IPv4> parseIPv4(std::string_view text) {
    IPv4 address = 0;
    for (unsigned i = 0; i != 4; ++i) {
        const auto dot = text.find('.');
        if ((dot == text.npos) != (i == 3)) return {};
        const auto octet = decimal(text.substr(0, dot), 255);
        if (!octet) return {};
        address = (address << 8) | *octet;
        if (i != 3) text.remove_prefix(dot + 1);
    }
    return address;
}

struct Cidr {
    IPv4 network;
    IPv4 mask;
    bool contains(IPv4 ip) const noexcept { return (ip & mask) == network; }
};

inline std::optional<Cidr> parseCidr(std::string_view text) {
    const auto slash = text.find('/');
    if (slash == text.npos) return {};
    const auto ip = parseIPv4(text.substr(0, slash));
    const auto bits = decimal(text.substr(slash + 1), 32);
    if (!ip || !bits) return {};
    const IPv4 mask = *bits == 0 ? 0u : (IPv4{0xffffffffu} << (32 - *bits));
    if ((*ip & mask) != *ip) return {}; // reject host bits rather than broadening policy
    return Cidr{*ip, mask};
}

enum class Path { unknown, direct, vpn };
struct Callbacks {
    // `verify` must classify using trusted current-generation state, not just
    // whether an address is reachable. Unknown includes conflicts/read failures.
    std::function<Path(IPv4)> verify;
    std::function<bool(IPv4)> install;
};

class Policy {
public:
    // Both sets are required inputs, possibly explicitly empty; absent sets are
    // invalid. The server address must be the current numeric IPv4 endpoint.
    using Ranges = std::vector<std::string_view>;
    static std::optional<Policy> create(const std::optional<Ranges>& protectedRanges,
                                        const std::optional<Ranges>& excludedRanges,
                                        std::string_view vpnServer) {
        const auto ip = parseIPv4(vpnServer);
        if (!ip || forbidden(*ip) || !protectedRanges || !excludedRanges ||
            protectedRanges->size() > maxPolicyRanges ||
            excludedRanges->size() > maxPolicyRanges - protectedRanges->size()) return {};
        Policy result(*ip);
        for (const auto* ranges : {&*protectedRanges, &*excludedRanges}) {
            for (auto item : *ranges) {
                const auto cidr = parseCidr(item);
                if (!cidr) return {};
                result.bypass_.push_back(*cidr);
            }
        }
        return result;
    }

    // False means withhold the entire positive DNS answer. Installations before
    // a later failure may remain; installer owns journaling/rollback. Caller
    // must keep the same session generation valid until the answer is emitted.
    bool authorize(const std::vector<IPv4>& batch, const Callbacks& cb) const {
        if (batch.size() > maxBatch || !cb.verify || !cb.install) return false;
        struct Entry { IPv4 ip; Path expected; Path initial; };
        std::vector<Entry> plan;
        try {
            for (const auto ip : batch) {
                if (std::any_of(plan.begin(), plan.end(), [ip](auto e) { return e.ip == ip; })) continue;
                // Never offer special destinations to the installer or caller.
                if (forbidden(ip)) return false;
                const auto expected = mustBypass(ip) ? Path::direct : Path::vpn;
                plan.push_back({ip, expected, Path::unknown});
            }
            for (auto& e : plan) {
                e.initial = cb.verify(e.ip);
                if (e.initial != Path::direct && e.initial != Path::vpn) return false;
                if (e.expected == Path::direct && e.initial != Path::direct) return false;
            }
            for (const auto& e : plan) {
                if (e.initial != e.expected && !cb.install(e.ip)) return false;
            }
            // Revalidate all addresses, including bypass routes and existing VPN
            // routes, in case earlier installs changed their effective path.
            for (const auto& e : plan) if (cb.verify(e.ip) != e.expected) return false;
            return true;
        } catch (...) {
            return false;
        }
    }

private:
    explicit Policy(IPv4 server) : server_(server) {}
    bool mustBypass(IPv4 ip) const {
        return ip == server_ || std::any_of(bypass_.begin(), bypass_.end(),
                                            [ip](auto c) { return c.contains(ip); });
    }
    static bool forbidden(IPv4 ip) {
        const auto first = ip >> 24;
        return first == 0 || first == 127 || first >= 224 || (ip >> 16) == 0xa9fe;
    }
    IPv4 server_;
    std::vector<Cidr> bypass_;
};

} // namespace neoroute::dns_routes
