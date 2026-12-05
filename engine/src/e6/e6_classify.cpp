#include "mapr/e6/e6_classify.hpp"
#include "mapr/e6/e6_classify_detail.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "mapr/e4/e4_probe.hpp"

namespace marp::v2::e6_classify_detail {
namespace {

#if !defined(__SIZEOF_INT128__)
#error "C17 CLASSIFY requires a 128-bit integer intermediate"
#endif

__extension__ using Wide = unsigned __int128;

constexpr std::uint64_t kQ24 = std::uint64_t{1} << 24u;

using U8 = std::uint8_t;
using U32 = std::uint32_t;
using U64 = std::uint64_t;

[[nodiscard]] U64 as_u64(std::size_t value) noexcept {
    return static_cast<U64>(value);
}

[[nodiscard]] U64 ratio_q24(U64 numerator, U64 denominator) noexcept {
    if (denominator == 0u) return 0u;
    return static_cast<U64>((static_cast<Wide>(numerator) << 24u) /
                            static_cast<Wide>(denominator));
}

[[nodiscard]] Wide entropy_term(std::span<const U64> counts) noexcept {
    Wide total = 0;
    for (const U64 count : counts) {
        if (count != 0u) {
            total += static_cast<Wide>(count) * static_cast<Wide>(ilog2_q24(count));
        }
    }
    return total;
}

[[nodiscard]] U64 entropy_from_sorted(std::vector<U64>& keys) noexcept {
    if (keys.empty()) return 0u;
    std::sort(keys.begin(), keys.end());
    Wide total = 0;
    std::size_t begin = 0u;
    while (begin < keys.size()) {
        std::size_t end = begin + 1u;
        while (end < keys.size() && keys[end] == keys[begin]) ++end;
        const U64 count = as_u64(end - begin);
        total += static_cast<Wide>(count) * static_cast<Wide>(ilog2_q24(count));
        begin = end;
    }
    return static_cast<U64>(total);
}

[[nodiscard]] U64 order_one(std::span<const U8> bytes) noexcept {
    if (bytes.size() < 2u) return 0u;
    std::array<U64, 256> context{};
    std::array<U64, 65'536> joint{};
    for (std::size_t i = 0u; i + 1u < bytes.size(); ++i) {
        const std::size_t first = static_cast<std::size_t>(bytes[i]);
        const std::size_t second = static_cast<std::size_t>(bytes[i + 1u]);
        ++context[first];
        ++joint[(first << 8u) | second];
    }
    const Wide numerator =
        entropy_term(std::span<const U64>(context.data(), context.size())) -
        entropy_term(std::span<const U64>(joint.data(), joint.size()));
    return static_cast<U64>(numerator / static_cast<Wide>(bytes.size() - 1u));
}

void add_order_two(std::span<const U8> bytes, std::array<U64, 65'536>& context,
                   std::vector<U64>& triple) {
    for (std::size_t i = 0u; i + 2u < bytes.size(); ++i) {
        const U64 first = static_cast<U64>(bytes[i]);
        const U64 second = static_cast<U64>(bytes[i + 1u]);
        const U64 third = static_cast<U64>(bytes[i + 2u]);
        ++context[static_cast<std::size_t>((first << 8u) | second)];
        triple.push_back((first << 16u) | (second << 8u) | third);
    }
}

[[nodiscard]] U64 order_two(std::span<const U8> bytes) {
    if (bytes.size() < 3u) return 0u;

    std::array<U64, 65'536> context{};
    std::vector<U64> triple;
    const U64 length = as_u64(bytes.size());
    if (length <= kExactMaxBytes) {
        triple.reserve(bytes.size() - 2u);
        add_order_two(bytes, context, triple);
    } else {
        const U64 window_size = kSampleWindowBytes;
        triple.reserve(static_cast<std::size_t>(kSampleWindows) *
                       (static_cast<std::size_t>(window_size) - 2u));
        const U64 available = length - window_size;
        for (U32 sample = 0u; sample < kSampleWindows; ++sample) {
            const Wide numerator = static_cast<Wide>(sample) * static_cast<Wide>(available);
            const auto offset = static_cast<std::size_t>(
                numerator / static_cast<Wide>(kSampleWindows - 1u));
            add_order_two(bytes.subspan(offset, static_cast<std::size_t>(window_size)),
                          context, triple);
        }
    }

    const Wide numerator =
        entropy_term(std::span<const U64>(context.data(), context.size())) -
        static_cast<Wide>(entropy_from_sorted(triple));
    const U64 observations = as_u64(triple.size());
    return observations == 0u ? 0u : static_cast<U64>(numerator / observations);
}

[[nodiscard]] U64 diversity(std::span<const U8> bytes) {
    if (bytes.size() < 4u) return 0u;
    std::vector<U32> tokens;
    tokens.reserve(bytes.size() - 3u);
    for (std::size_t i = 0u; i + 3u < bytes.size(); ++i) {
        const U32 token = (static_cast<U32>(bytes[i]) << 24u) |
                          (static_cast<U32>(bytes[i + 1u]) << 16u) |
                          (static_cast<U32>(bytes[i + 2u]) << 8u) |
                          static_cast<U32>(bytes[i + 3u]);
        tokens.push_back(token);
    }
    std::sort(tokens.begin(), tokens.end());
    std::size_t distinct = 0u;
    for (std::size_t i = 0u; i < tokens.size(); ++i) {
        if (i == 0u || tokens[i] != tokens[i - 1u]) ++distinct;
    }
    const U64 denominator = std::min<U64>(as_u64(bytes.size()), 4096u);
    return ratio_q24(as_u64(distinct), denominator);
}

[[nodiscard]] U64 stride_entropy(std::span<const U8> bytes, U32 stride) {
    const U64 length = as_u64(bytes.size());
    const U64 rows = length / static_cast<U64>(stride);
    if (rows < 2u) return 0u;

    const U64 observations = static_cast<U64>(stride) * (rows - 1u);
    std::vector<U64> context;
    std::vector<U64> pair;
    context.reserve(static_cast<std::size_t>(observations));
    pair.reserve(static_cast<std::size_t>(observations));
    for (U64 column = 0u; column < static_cast<U64>(stride); ++column) {
        for (U64 row = 0u; row + 1u < rows; ++row) {
            const std::size_t at = static_cast<std::size_t>(column + row * stride);
            const U64 first = static_cast<U64>(bytes[at]);
            const U64 second = static_cast<U64>(bytes[at + stride]);
            context.push_back((column << 8u) | first);
            pair.push_back((column << 16u) | (first << 8u) | second);
        }
    }
    const U64 context_entropy = entropy_from_sorted(context);
    const U64 pair_entropy = entropy_from_sorted(pair);
    return static_cast<U64>((static_cast<Wide>(context_entropy) - pair_entropy) /
                            static_cast<Wide>(observations));
}

[[nodiscard]] U64 stride_gain(std::span<const U8> bytes, U64 h0) {
    U64 best = 0u;
    for (const U32 stride : kStrideSet) {
        const U64 measured = stride_entropy(bytes, stride);
        if (h0 >= measured) {
            const U64 gain = h0 - measured;
            if (gain > best) best = gain;
        }
    }
    return best;
}

struct Window16 {
    U64 lo = 0u;
    U64 hi = 0u;

    [[nodiscard]] bool operator<(const Window16& other) const noexcept {
        return lo < other.lo || (lo == other.lo && hi < other.hi);
    }
};

[[nodiscard]] U64 window_word(std::span<const U8> bytes, std::size_t begin) noexcept {
    U64 word = 0u;
    for (std::size_t i = 0u; i < 8u; ++i) {
        word = (word << 8u) | static_cast<U64>(bytes[begin + i]);
    }
    return word;
}

[[nodiscard]] U64 repeat16(std::span<const U8> bytes) {
    if (bytes.size() < 16u) return 0u;
    const std::size_t count = bytes.size() - 15u;
    std::vector<Window16> windows;
    windows.reserve(count);
    for (std::size_t i = 0u; i < count; ++i) {
        windows.push_back(Window16{window_word(bytes, i), window_word(bytes, i + 8u)});
    }
    std::sort(windows.begin(), windows.end());
    std::size_t distinct = 0u;
    for (std::size_t i = 0u; i < windows.size(); ++i) {
        if (i == 0u || windows[i].lo != windows[i - 1u].lo ||
            windows[i].hi != windows[i - 1u].hi) {
            ++distinct;
        }
    }
    const U64 matches = as_u64(windows.size() - distinct);
    return ratio_q24(matches, as_u64(windows.size()));
}

}  // namespace

Statistics statistics(std::span<const std::uint8_t> payload) {
    Statistics out;
    out.length = as_u64(payload.size());
    if (payload.empty()) return out;

    std::array<U64, 256> counts{};
    std::array<U64, 8> ones{};
    for (const U8 byte : payload) {
        ++counts[byte];
        for (U32 bit = 0u; bit < ones.size(); ++bit) {
            if (((static_cast<U32>(byte) >> bit) & 1u) != 0u) ++ones[bit];
        }
    }

    out.h0_q24 = h0_q24(payload);
    out.h1_q24 = order_one(payload);
    out.h2_q24 = order_two(payload);
    out.h2_sampled = as_u64(payload.size()) > kExactMaxBytes;
    out.zero_q24 = ratio_q24(counts[0], out.length);

    U64 printable = counts[9] + counts[10] + counts[13];
    for (U32 byte = 0u; byte < counts.size(); ++byte) {
        if (byte >= 0x20u && byte <= 0x7eu) printable += counts[byte];
    }
    out.printable_q24 = ratio_q24(printable, out.length);
    out.diversity_q24 = diversity(payload);

    U64 greatest_skew = 0u;
    for (const U64 count : ones) {
        const U64 zeros = out.length - count;
        const U64 distance = count >= zeros ? count - zeros : zeros - count;
        if (distance > greatest_skew) greatest_skew = distance;
    }
    out.skew_q24 = ratio_q24(greatest_skew, out.length);
    out.stride_gain_q24 = stride_gain(payload, out.h0_q24);
    out.repeat16_q24 = repeat16(payload);
    out.period = smallest_period(payload);
    return out;
}

std::uint8_t classify_statistics(const Statistics& values) noexcept {
    constexpr U64 kOpaque = 0u;
    constexpr U64 kSparse = 1u;
    constexpr U64 kLowEntropy = 2u;
    constexpr U64 kPeriodicResidual = 3u;
    constexpr U64 kTextual = 4u;
    constexpr U64 kNumericPlane = 5u;
    constexpr U64 kCodeLike = 6u;
    constexpr U64 kTokenStream = 7u;

    if (values.length == 0u) return static_cast<std::uint8_t>(kOpaque);
    if (values.zero_q24 >= kQ24 / 2u) return static_cast<std::uint8_t>(kSparse);
    if (values.h1_q24 * 10u >= 79u * kQ24) return static_cast<std::uint8_t>(kOpaque);
    if (values.printable_q24 * 10u >= 9u * kQ24 &&
        values.diversity_q24 >= kQ24 / 2u) {
        return static_cast<std::uint8_t>(kTextual);
    }
    if (values.skew_q24 >= kQ24 / 2u &&
        (values.h0_q24 <= 4u * kQ24 || values.stride_gain_q24 >= kQ24 / 2u)) {
        return static_cast<std::uint8_t>(kNumericPlane);
    }
    if (values.h0_q24 <= 4u * kQ24) return static_cast<std::uint8_t>(kLowEntropy);
    if (values.h2_q24 <= 6u * kQ24 && values.repeat16_q24 * 20u >= kQ24) {
        return static_cast<std::uint8_t>(kCodeLike);
    }
    if (values.repeat16_q24 >= kQ24 / 4u && values.period == values.length) {
        return static_cast<std::uint8_t>(kPeriodicResidual);
    }
    if (values.h1_q24 * 2u <= 13u * kQ24 && values.repeat16_q24 * 10u >= kQ24) {
        return static_cast<std::uint8_t>(kTokenStream);
    }
    return static_cast<std::uint8_t>(kOpaque);
}

}  // namespace marp::v2::e6_classify_detail

namespace marp::v2 {

std::uint8_t classify_atom(std::span<const std::uint8_t> payload) {
    return e6_classify_detail::classify_statistics(e6_classify_detail::statistics(payload));
}

}  // namespace marp::v2
