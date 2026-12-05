#include "classify_cases.hpp"

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <stdexcept>

#include "mapr/e4/e4_segment.hpp"

namespace e6g {
namespace {
using Bytes = std::vector<std::uint8_t>;

[[nodiscard]] std::uint64_t next(std::uint64_t& state) noexcept {
    auto value = (state += 0x9e3779b97f4a7c15ULL);
    value = (value ^ (value >> 30u)) * 0xbf58476d1ce4e5b9ULL;
    value = (value ^ (value >> 27u)) * 0x94d049bb133111ebULL;
    return value ^ (value >> 31u);
}

[[nodiscard]] Bytes triples_cycle() {
    // A De Bruijn order-3 cycle over 88 symbols. Its order-2 conditional
    // entropy is bounded, while the later non-periodic suffix supplies the
    // residual witness's repeat density without giving the whole string a
    // finite period.
    constexpr unsigned alphabet = 88u;
    std::array<unsigned, 4> word{};
    Bytes cycle;
    cycle.reserve(alphabet * alphabet * alphabet);
    const auto emit = [&](const auto& self, unsigned length, unsigned period) -> void {
        if (length == word.size()) {
            if (3u % period == 0u) {
                for (unsigned i = 1u; i <= period; ++i) {
                    const unsigned symbol = word[i];
                    cycle.push_back(static_cast<std::uint8_t>(
                        symbol < 44u ? symbol : 255u - (symbol - 44u)));
                }
            }
            return;
        }
        word[length] = word[length - period];
        self(self, length + 1u, period);
        for (unsigned symbol = word[length - period] + 1u; symbol < alphabet; ++symbol) {
            word[length] = symbol;
            self(self, length + 1u, length);
        }
    };
    emit(emit, 1u, 1u);
    return cycle;
}

}  // namespace

std::vector<std::uint8_t> signature(unsigned klass) {
    if (klass >= 8u) throw std::invalid_argument("unknown class");
    Bytes out(kat_size);
    std::uint64_t state = 0x4d4152502d45362dULL;
    for (unsigned i = 0u; i < out.size(); ++i) {
        const std::uint64_t value = next(state);
        switch (klass) {
            case 0u: out[i] = static_cast<std::uint8_t>(value); break;
            case 1u: break;
            case 2u: out[i] = (i & 1u) != 0u ? 0x01u : 0xfeu; break;
            case 3u: out[i] = static_cast<std::uint8_t>(value); break;
            case 4u: out[i] = static_cast<std::uint8_t>(32u + value % 95u); break;
            case 5u:
                out[i] = (i & 1u) != 0u
                             ? static_cast<std::uint8_t>(0x80u | (value & 127u))
                             : static_cast<std::uint8_t>(0x80u);
                break;
            case 6u: out[i] = static_cast<std::uint8_t>((i % 32u) * 131u + 17u); break;
            case 7u: {
                const auto symbol = static_cast<std::uint8_t>(value % 88u);
                out[i] = static_cast<std::uint8_t>(symbol ^ ((symbol & 1u) << 7u));
                break;
            }
            default: break;
        }
    }
    if (klass == 3u || klass == 7u) {
        // Historical 4 KiB attempts. The bounded repeated run is deliberately
        // retained as defect evidence; it is not an official KAT row.
        const unsigned count = klass == 3u ? 2048u : 768u;
        for (unsigned i = 0u; i < count; ++i) out[1024u + i] = out[i % 1024u];
    }
    return out;
}

std::vector<std::uint8_t> extended_signature(unsigned klass) {
    if (klass != 3u && klass != 7u) throw std::invalid_argument("not an extended class");
    const auto cycle = triples_cycle();
    const std::size_t count = klass == 3u ? 330'000u : 100'000u;
    Bytes out;
    out.reserve(cycle.size() + count);
    for (const auto byte : cycle) out.push_back(byte);
    for (std::size_t i = 0u; i < count; ++i) out.push_back(cycle[200u + i]);
    if (out.back() == out.front()) out.back() ^= 1u;
    return out;
}

bool kat_h2_bound() {
    // The official defect proof uses the E4 fixed-point logarithm. For every
    // count c <= 4096, c^4 fits in 2^48, so this check can compare the
    // quarter-bit bin using integer bit width only.
    constexpr auto q = std::uint64_t{1} << 24u;
    for (std::uint64_t count = 1u; count <= kat_size; ++count) {
        const auto expected = static_cast<std::uint64_t>(
            std::bit_width(count * count * count * count) - 1u);
        if (marp::v2::ilog2_q24(count) / (q / 4u) != expected) return false;
    }
    constexpr auto linear_count = kat_size - 2u;
    constexpr auto upper_q24 =
        (kat_size * 4u * q + linear_count - 1u) / linear_count + q / 2u;
    return upper_q24 < 6u * q;
}

}  // namespace e6g
