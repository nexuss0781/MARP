#include "classify_cases.hpp"

#include <array>
#include <bit>
#include <cstddef>
#include <stdexcept>

#include "mapr/e4/e4_segment.hpp"

namespace e6g {
namespace {
using Bytes = std::vector<std::uint8_t>;

std::uint64_t next(std::uint64_t& state) {
    auto z = (state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

Bytes triples_cycle() {
    // De Bruijn order 3: emit Lyndon words with period dividing 3.
    constexpr unsigned alphabet = 88;
    std::array<unsigned, 4> word{};
    Bytes cycle;
    cycle.reserve(alphabet * alphabet * alphabet);
    const auto emit = [&](const auto& self, unsigned t, unsigned p) -> void {
        if (t == word.size()) {
            if (3 % p == 0) {
                for (unsigned i = 1; i <= p; ++i) {
                    const auto symbol = word[i];
                    cycle.push_back(static_cast<std::uint8_t>(symbol < 44 ? symbol : 255 - (symbol - 44)));
                }
            }
            return;
        }
        word[t] = word[t - p];
        self(self, t + 1, p);
        for (auto j = word[t - p] + 1; j < alphabet; ++j) {
            word[t] = j;
            self(self, t + 1, t);
        }
    };
    emit(emit, 1, 1);
    return cycle;
}
}  // namespace

std::vector<std::uint8_t> signature(unsigned klass) {
    if (klass >= 8) throw std::invalid_argument("unknown class");
    Bytes out(kat_size);
    std::uint64_t state = 0x4d4152502d45362dULL;
    for (unsigned i = 0; i < out.size(); ++i) {
        const auto r = next(state);
        switch (klass) {
            case 0: out[i] = static_cast<std::uint8_t>(r); break;
            case 1: break;
            case 2: out[i] = (i & 1) ? 0x01 : 0xfe; break;
            case 3: out[i] = static_cast<std::uint8_t>(r); break;
            case 4: out[i] = static_cast<std::uint8_t>(32 + r % 95); break;
            case 5: out[i] = (i & 1) ? static_cast<std::uint8_t>(0x80 | (r & 127)) : 0x80; break;
            case 6: out[i] = static_cast<std::uint8_t>((i % 32) * 131 + 17); break;
            case 7: out[i] = static_cast<std::uint8_t>(r % 88 ^ ((r % 88 & 1) << 7)); break;
        }
    }
    if (klass == 3 || klass == 7) {
        // Deliberately blocked KAT attempts: repeat bounded runs, then break
        // the period using an exact fresh suffix from the original stream.
        const unsigned count = klass == 3 ? 2048 : 768;
        for (unsigned i = 0; i < count; ++i) out[1024 + i] = out[i % 1024];
    }
    return out;
}

std::vector<std::uint8_t> extended_signature(unsigned klass) {
    if (klass != 3 && klass != 7) throw std::invalid_argument("not a blocked class");
    const auto cycle = triples_cycle();
    const std::size_t count = klass == 3 ? 330'000 : 100'000;
    Bytes out;
    out.reserve(cycle.size() + count);
    for (const auto b : cycle) out.push_back(b);
    // Both get sufficient Repeat16; only class 3 gets >= 25%. Start the
    // appended slice at a nonzero offset and end at a different symbol from
    // the beginning to rule out finite-string border periods for class 3.
    for (std::size_t i = 0; i < count; ++i) out.push_back(cycle[200 + i]);
    if (out.back() == out.front()) out.back() ^= 1;
    return out;
}

bool kat_h2_bound() {
    // For every possible count c, verify that E4's fixed-point log falls in
    // the same quarter-bit bin as log2(c), using c^4 <= 2^48 exactly.
    constexpr auto q = std::uint64_t{1} << 24;
    for (std::uint64_t c = 1; c <= kat_size; ++c) {
        const auto expected = static_cast<std::uint64_t>(std::bit_width(c * c * c * c) - 1);
        if (marp::v2::ilog2_q24(c) / (q / 4) != expected) return false;
    }
    // Each log error has magnitude < 1/4; allow both sums a quarter bit.
    // Cyclic H2 <= log2(4096)/3, and removing two trigrams cannot
    // increase the *unnormalised* conditional entropy. See the report.
    constexpr auto linear_count = kat_size - 2;
    constexpr auto upper_q24 = (kat_size * 4 * q + linear_count - 1) / linear_count + q / 2;
    return upper_q24 < 6 * q;
}

}  // namespace e6g
