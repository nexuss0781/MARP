#include "mapr/e6/e6_classify.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <unordered_map>
#include <unordered_set>

#include "mapr/e4/e4_probe.hpp"
#include "size_boundary.hpp"

namespace marp::v2 {
namespace {

// As in E4, the weighted entropy sums need more than 64 bits before division.
__extension__ using Wide = unsigned __int128;
constexpr u64 q = u64{1} << 24;

enum Class : u8 {
    Opaque, Sparse, LowEntropy, PeriodicResidual, Textual, NumericPlane,
    CodeLike, TokenStream,
};

u64 fraction(u64 count, u64 n) {
    return BigInt(count).shl(24).value().divmod(BigInt(n)).value().first
        .to_u64_checked().value();
}

struct ConditionalCounts {
    std::unordered_map<u32, u64> joint;
    std::unordered_map<u32, u64> context;
    u64 total = 0;

    void add(u32 prefix, u8 next) {
        ++joint[(prefix << 8) | next];
        ++context[prefix];
        ++total;
    }

    static Wide weighted_log(const std::unordered_map<u32, u64>& counts) {
        Wide sum = 0;
        for (const auto& [key, count] : counts) {
            static_cast<void>(key);
            sum += Wide{count} * ilog2_q24(count);
        }
        return sum;
    }

    Wide numerator() const { return weighted_log(context) - weighted_log(joint); }
    u64 entropy() const { return total == 0 ? 0 : static_cast<u64>(numerator() / total); }
};

u64 order_one(std::span<const u8> bytes) {
    ConditionalCounts counts;
    for (std::size_t i = 1; i < bytes.size(); ++i) counts.add(bytes[i - 1], bytes[i]);
    return counts.entropy();
}

u64 order_two(std::span<const u8> bytes) {
    ConditionalCounts counts;
    const auto add_window = [&counts](std::span<const u8> window) {
        for (std::size_t i = 2; i < window.size(); ++i) {
            counts.add((u32{window[i - 2]} << 8) | window[i - 1], window[i]);
        }
    };
    if (bytes.size() <= kExactMaxBytes) {
        add_window(bytes);
    } else {
        for (u32 j = 0; j < kSampleWindows; ++j) {
            const Wide span = bytes.size() - kSampleWindowBytes;
            const auto off = static_cast<std::size_t>(j * span / (kSampleWindows - 1));
            add_window(bytes.subspan(off, kSampleWindowBytes));
        }
    }
    return counts.entropy();
}

bool stride_gain_at_least_half(std::span<const u8> bytes, u64 h0) {
    // E4's pair estimator per column, aggregated before division. Ignore a
    // stride with no pairs, and discard the trailing incomplete row as in E4.
    for (const auto stride : kStrideSet) {
        const auto rows = bytes.size() / stride;
        if (rows < 2) continue;
        ConditionalCounts column;
        Wide sum = 0;
        for (std::size_t j = 0; j < stride; ++j) {
            for (std::size_t k = 1; k < rows; ++k) {
                const auto i = j + k * stride;
                column.add(bytes[i - stride], bytes[i]);
            }
            sum += column.numerator();
            column.joint.clear();
            column.context.clear();
            column.total = 0;
        }
        const auto h = static_cast<u64>(sum / (stride * (rows - 1)));
        if (h0 >= h && h0 - h >= q / 2) return true;
    }
    return false;
}

bool diverse(std::span<const u8> bytes) {
    const auto required = (std::min<std::size_t>(bytes.size(), 4096) + 1) / 2;
    std::unordered_set<u32> distinct;
    u32 window = 0;
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        window = (window << 8) | bytes[i];
        if (i >= 3 && distinct.insert(window).second && distinct.size() >= required) return true;
    }
    return false;
}

struct Window {
    u64 lo, hi;
    bool operator==(const Window&) const = default;
};

struct WindowHash {
    std::size_t operator()(const Window& w) const noexcept {
        auto key = w.lo ^ (w.hi + 0x9e3779b97f4a7c15ULL);
        key = (key ^ (key >> 30)) * 0xbf58476d1ce4e5b9ULL;
        key = (key ^ (key >> 27)) * 0x94d049bb133111ebULL;
        return static_cast<std::size_t>(key ^ (key >> 31));
    }
};

u64 repeat16(std::span<const u8> bytes) {
    if (bytes.size() < 16) return 0;
    std::unordered_set<Window, WindowHash> distinct;
    const auto positions = bytes.size() - 15;
    for (std::size_t i = 0; i < positions; ++i) {
        Window key{};
        std::memcpy(&key.lo, bytes.data() + i, 8);
        std::memcpy(&key.hi, bytes.data() + i + 8, 8);
        distinct.insert(key);
    }
    return fraction(positions - distinct.size(), positions);
}

}  // namespace

std::uint8_t classify_atom(std::span<const std::uint8_t> bytes) {
    const u64 n = bytes.size();
    if (n == 0) return Opaque;

    std::array<u64, 256> counts{};
    for (u8 b : bytes) ++counts[b];
    if (fraction(counts[0], n) >= q / 2) return Sparse;

    const u64 h1 = order_one(bytes);
    if (h1 * 10 >= 79 * q) return Opaque;

    u64 printable = counts[9] + counts[10] + counts[13];
    std::array<u64, 8> ones{};
    for (u32 b = 0; b < counts.size(); ++b) {
        if (b >= 0x20 && b <= 0x7e) printable += counts[b];
        for (u32 bit = 0; bit < ones.size(); ++bit) {
            if ((b >> bit) & 1) ones[bit] += counts[b];
        }
    }
    if (fraction(printable, n) * 10 >= 9 * q && diverse(bytes)) return Textual;

    u64 skew = 0;
    for (u64 count : ones) {
        const u64 zeros = n - count;
        skew = std::max(skew, std::max(zeros, count) - std::min(zeros, count));
    }
    const u64 h0 = h0_q24_from_counts(counts);
    if (fraction(skew, n) >= q / 2 && (h0 <= 4 * q || stride_gain_at_least_half(bytes, h0))) {
        return NumericPlane;
    }
    if (h0 <= 4 * q) return LowEntropy;

    const u64 repeated = repeat16(bytes);
    if (repeated * 20 >= q && order_two(bytes) <= 6 * q) return CodeLike;
    if (repeated >= q / 4 && smallest_period(bytes) == n) return PeriodicResidual;
    if (h1 * 2 <= 13 * q && repeated * 10 >= q) return TokenStream;
    return Opaque;
}

}  // namespace marp::v2

namespace marp::v2::e6_detail {
u64 atom_estimate(std::span<const u8> bytes) {
    // A fixed provisional mapping is permitted. Use the final classifier as
    // the shared decision list, then compute the Appendix A model entropy.
    const u64 n = bytes.size();
    const auto klass = classify_atom(bytes);
    const auto rounded = [n](u64 h) { return (h * n + q - 1) / q; };
    u64 payload = n * 8;
    switch (klass) {
        case Sparse: payload = std::min(payload, 1 + rounded(h0_q24(bytes))); break;
        case LowEntropy: payload = rounded(h0_q24(bytes)); break;
        case Textual: payload = rounded(order_one(bytes)); break;
        case CodeLike: payload = rounded(order_two(bytes)); break;
        case NumericPlane: {
            u64 h = 0;
            for (u32 bit = 0; bit < 8; ++bit) {
                std::array<u64, 256> counts{};
                for (u8 b : bytes) ++counts[(b >> bit) & 1];
                h += h0_q24_from_counts(counts);
            }
            payload = rounded(h);
            break;
        }
        case TokenStream: {
            // Non-overlapping four-byte tokens, plus literal trailing bytes.
            std::unordered_map<u32, u64> counts;
            for (std::size_t i = 0; i + 4 <= bytes.size(); i += 4) {
                u32 token = 0;
                for (std::size_t j = 0; j < 4; ++j) token = (token << 8) | bytes[i + j];
                ++counts[token];
            }
            const u64 tokens = n / 4;
            const auto total = Wide{tokens} * ilog2_q24(tokens) - ConditionalCounts::weighted_log(counts);
            payload = static_cast<u64>((total + q - 1) / q) + (n % 4) * 8;
            break;
        }
        default: break;
    }
    return payload + ((klass == Opaque || klass == Textual) ? 128 : 64);
}
}  // namespace marp::v2::e6_detail
