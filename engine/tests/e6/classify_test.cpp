#include <array>
#include <cstdint>
#include <iostream>
#include <span>
#include <vector>

#include "classify_cases.hpp"
#include "mapr/e6/e6_classify.hpp"
#include "mapr/e6/e6_classify_detail.hpp"

namespace {

using marp::v2::classify_atom;
using marp::v2::e6_classify_detail::Statistics;
using marp::v2::e6_classify_detail::statistics;

bool expect(bool condition, const char* message) {
    if (!condition) std::cerr << "FAIL: " << message << '\n';
    return condition;
}

}  // namespace

int main() {
    bool ok = true;
    constexpr std::uint64_t q24 = std::uint64_t{1} << 24u;

    // Surface and exact half-boundary coverage for SPARSE.
    const std::array<std::uint8_t, 2> sparse_at_half{0u, 255u};
    const std::array<std::uint8_t, 3> below_half{0u, 255u, 255u};
    const Statistics half_stats = statistics(sparse_at_half);
    const Statistics below_stats = statistics(below_half);
    ok &= expect(classify_atom(std::span<const std::uint8_t>{}) == 0u,
                 "empty spans are OPAQUE");
    ok &= expect(half_stats.zero_q24 == q24 / 2u, "SPARSE threshold is exact at one half");
    ok &= expect(below_stats.zero_q24 < q24 / 2u,
                 "SPARSE threshold rejects a fraction below one half");
    ok &= expect(classify_atom(sparse_at_half) == 1u, "half-zero payload is SPARSE");
    ok &= expect(classify_atom(below_half) == 2u, "below-half two-symbol payload is LOW_ENTROPY");

    // Every official signature and the two retained 4 KiB defect attempts.
    const std::array<unsigned, 8> four_kib_expected{0u, 1u, 2u, 6u, 4u, 5u, 6u, 6u};
    for (unsigned klass = 0u; klass < four_kib_expected.size(); ++klass) {
        const std::vector<std::uint8_t> payload = e6g::signature(klass);
        const std::uint8_t first = classify_atom(payload);
        const std::uint8_t second = classify_atom(payload);
        ok &= expect(first == four_kib_expected[klass] && second == first,
                     "4 KiB signature decision or purity");
        if (first != four_kib_expected[klass]) {
            std::cerr << "4 KiB signature " << klass << " returned " << +first << '\n';
        }
    }

    const std::array<unsigned, 2> extended_classes{3u, 7u};
    for (const unsigned klass : extended_classes) {
        const std::vector<std::uint8_t> payload = e6g::extended_signature(klass);
        const std::uint8_t first = classify_atom(payload);
        const std::uint8_t second = classify_atom(payload);
        ok &= expect(first == klass && second == first, "extended KAT decision or purity");
        if (first != klass) {
            std::cerr << "extended signature " << klass << " returned " << +first << '\n';
        }
    }

    // The remaining exact threshold witnesses exercise the measurements used
    // by TEXTUAL, NUMERIC_PLANE, CODE_LIKE, PERIODIC_RESIDUAL, and TOKEN_STREAM.
    const std::vector<std::uint8_t> textual = e6g::signature(4u);
    const Statistics textual_stats = statistics(textual);
    ok &= expect(textual_stats.printable_q24 * 10u >= 9u * q24,
                 "TEXTUAL printable threshold");
    ok &= expect(textual_stats.diversity_q24 >= q24 / 2u, "TEXTUAL diversity threshold");

    const std::vector<std::uint8_t> numeric = e6g::signature(5u);
    const Statistics numeric_stats = statistics(numeric);
    ok &= expect(numeric_stats.skew_q24 >= q24 / 2u, "NUMERIC_PLANE skew threshold");
    ok &= expect(numeric_stats.h0_q24 <= 4u * q24 ||
                     numeric_stats.stride_gain_q24 >= q24 / 2u,
                 "NUMERIC_PLANE entropy or stride threshold");

    const std::vector<std::uint8_t> code = e6g::signature(6u);
    const Statistics code_stats = statistics(code);
    ok &= expect(code_stats.h2_q24 <= 6u * q24 && code_stats.repeat16_q24 * 20u >= q24,
                 "CODE_LIKE thresholds");

    const std::vector<std::uint8_t> periodic = e6g::extended_signature(3u);
    const Statistics periodic_stats = statistics(periodic);
    ok &= expect(periodic_stats.repeat16_q24 >= q24 / 4u &&
                     periodic_stats.period == periodic_stats.length,
                 "PERIODIC_RESIDUAL thresholds");

    const std::vector<std::uint8_t> token = e6g::extended_signature(7u);
    const Statistics token_stats = statistics(token);
    ok &= expect(token_stats.h1_q24 * 2u <= 13u * q24 &&
                     token_stats.repeat16_q24 * 10u >= q24,
                 "TOKEN_STREAM thresholds");

    ok &= expect(e6g::kat_h2_bound(), "4 KiB H2 bound proof");
    return ok ? 0 : 1;
}
