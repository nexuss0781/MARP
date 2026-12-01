// e4g_reference.hpp — E4-G independent references (clean-room, gate-only).
// References transcribed from MARP2-E4 §4.2, §4.4–§4.6 and §4.8; never
// compiled into or linked by the E4 library.
#ifndef MARP_V2_E4G_REFERENCE_HPP
#define MARP_V2_E4G_REFERENCE_HPP

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <vector>

#include "mapr/e1_gear.hpp"
#include "e4g_common.hpp"

namespace marp::v2::e4g {

__extension__ typedef unsigned __int128 u128;

inline u64 reference_ilog2_q24(u64 x) {
    if (x == 0u) return 0u;
    unsigned msb = 0;
    while ((x >> msb) > 1u) ++msb;
    u128 m = (msb <= 62u) ? (static_cast<u128>(x) << (62u - msb))
                            : (static_cast<u128>(x) >> 1u);
    u64 frac = 0;
    for (int bit = 0; bit < 24; ++bit) {
        m = (m * m) >> 62u;
        frac <<= 1u;
        if (m >= (static_cast<u128>(1) << 63u)) {
            m >>= 1u;
            frac |= 1u;
        }
    }
    return (static_cast<u64>(msb) << 24u) | frac;
}

inline u64 reference_h0_q24_from_counts(std::span<const u64, 256> counts) {
    u128 n = 0;
    for (const u64 c : counts) n += c;
    if (n == 0u) return 0u;
    u128 total = n * static_cast<u128>(reference_ilog2_q24(static_cast<u64>(n)));
    for (const u64 c : counts) {
        if (c != 0u) total -= static_cast<u128>(c) * reference_ilog2_q24(c);
    }
    return static_cast<u64>(total / n);
}

inline u64 reference_h0_q24(std::span<const u8> bytes) {
    std::array<u64, 256> counts{};
    for (const u8 b : bytes) ++counts[b];
    return reference_h0_q24_from_counts(std::span<const u64, 256>(counts));
}

inline u64 reference_zero_frac_q24(std::span<const u8> bytes) {
    if (bytes.empty()) return 0u;
    u64 zeros_count = 0;
    for (const u8 b : bytes) if (b == 0u) ++zeros_count;
    return static_cast<u64>((static_cast<u128>(zeros_count) << 24u) / bytes.size());
}

// §4.5 boundaries, byte-buffer transcription. Gear state resets on every cut.
inline std::vector<u64> reference_boundaries(std::span<const u8> bytes, u64 target) {
    const u64 mask = target - 1u;
    const u64 min_chunk = target / 4u;
    const u64 max_chunk = target * 4u;
    const auto& table = mapr::gear_table();
    std::vector<u64> out{0u};
    const u64 length = static_cast<u64>(bytes.size());
    if (length == 0u) return out;
    u64 start = 0u;
    u64 h = 0u;
    for (u64 i = 0; i < length; ++i) {
        h = (h << 1u) + table[bytes[static_cast<std::size_t>(i)]];
        const u64 len = i + 1u - start;
        if ((len >= min_chunk && (h & mask) == 0u) || len >= max_chunk) {
            if (i + 1u < length) out.push_back(i + 1u);
            start = i + 1u;
            h = 0u;
        }
    }
    out.push_back(length);
    return out;
}

inline std::vector<u64> reference_change_points(std::span<const u8> bytes) {
    const u64 length = static_cast<u64>(bytes.size());
    constexpr u64 kWindow = 4096u;
    constexpr u64 kHop = 2048u;
    std::vector<u64> candidates;
    if (length < 2u * kWindow) return candidates;
    const u64 cap = length / kHop + 16u;
    for (u64 i = kWindow; i + kWindow <= length; i += kHop) {
        const auto left = bytes.subspan(static_cast<std::size_t>(i - kWindow),
                                        static_cast<std::size_t>(kWindow));
        const auto right = bytes.subspan(static_cast<std::size_t>(i),
                                         static_cast<std::size_t>(kWindow));
        const u64 hl = reference_h0_q24(left);
        const u64 hr = reference_h0_q24(right);
        const u64 zl = reference_zero_frac_q24(left);
        const u64 zr = reference_zero_frac_q24(right);
        const u64 dh = hl > hr ? hl - hr : hr - hl;
        const u64 dz = zl > zr ? zl - zr : zr - zl;
        if (dh >= (1ull << 24u) || dz >= (1ull << 22u)) {
            if (candidates.size() >= cap) break;
            candidates.push_back(i);
        }
    }
    std::vector<u64> kept;
    for (const u64 offset : candidates) {
        if (!kept.empty() && offset - kept.back() < 2048u) continue;
        kept.push_back(offset);
    }
    return kept;
}

struct RefTree {
    std::vector<std::vector<u64>> sets;
};

inline void reference_build(const RefTree& ref, std::size_t j, u64 a, u64 b, u32 depth,
                            std::vector<std::array<u64, 4>>& out) {
    out.push_back({a, b, depth, static_cast<u64>(j)});
    if (j == 0u) return;
    std::vector<u64> inner;
    for (const u64 x : ref.sets[j - 1u]) if (x > a && x < b) inner.push_back(x);
    if (inner.empty()) {
        reference_build(ref, j - 1u, a, b, depth + 1u, out);
        return;
    }
    u64 prev = a;
    for (const u64 x : inner) {
        reference_build(ref, j - 1u, prev, x, depth + 1u, out);
        prev = x;
    }
    reference_build(ref, j - 1u, prev, b, depth + 1u, out);
}

inline std::vector<std::array<u64, 4>> reference_tree(const RefTree& ref, u64 length) {
    if (length <= kSingleLeafMax) return {{{0u, length, 0u, 0u}}};
    std::vector<std::array<u64, 4>> out;
    reference_build(ref, ref.sets.size() - 1u, 0u, length, 0u, out);
    return out;
}

inline u64 reference_smallest_period(std::span<const u8> bytes) {
    const std::size_t n = bytes.size();
    if (n == 0u) return 0u;
    std::vector<std::size_t> pi(n, 0u);
    for (std::size_t i = 1; i < n; ++i) {
        std::size_t j = pi[i - 1u];
        while (j > 0u && bytes[i] != bytes[j]) j = pi[j - 1u];
        if (bytes[i] == bytes[j]) ++j;
        pi[i] = j;
    }
    const std::size_t period = n - pi[n - 1u];
    for (std::size_t i = period; i < n; ++i) {
        if (bytes[i] != bytes[i - period]) return static_cast<u64>(n);
    }
    return static_cast<u64>(period);
}

inline RefTree reference_tree_sets(std::span<const u8> bytes) {
    RefTree ref;
    ref.sets.reserve(kScales.size());
    for (const u64 scale : kScales) {
        ref.sets.push_back(reference_boundaries(bytes, scale));
    }
    auto cp = reference_change_points(bytes);
    auto& finest = ref.sets.front();
    finest.insert(finest.end(), cp.begin(), cp.end());
    std::sort(finest.begin(), finest.end());
    finest.erase(std::unique(finest.begin(), finest.end()), finest.end());
    return ref;
}

}  // namespace marp::v2::e4g

#endif  // MARP_V2_E4G_REFERENCE_HPP
