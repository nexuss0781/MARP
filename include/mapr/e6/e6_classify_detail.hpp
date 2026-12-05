#pragma once

#include <cstdint>
#include <span>

namespace marp::v2::e6_classify_detail {

// C17-only diagnostic surface. The public C17 API is classify_atom(); this
// record exists so the isolated C17 gate can print the exact integer evidence
// used by that function without a second, potentially divergent implementation.
// It is not a selector, planner, wire, or plugin interface.
struct Statistics {
    std::uint64_t length = 0;
    std::uint64_t h0_q24 = 0;
    std::uint64_t h1_q24 = 0;
    std::uint64_t h2_q24 = 0;
    std::uint64_t zero_q24 = 0;
    std::uint64_t printable_q24 = 0;
    std::uint64_t diversity_q24 = 0;
    std::uint64_t skew_q24 = 0;
    std::uint64_t stride_gain_q24 = 0;
    std::uint64_t repeat16_q24 = 0;
    std::uint64_t period = 0;
    bool h2_sampled = false;
};

[[nodiscard]] Statistics statistics(std::span<const std::uint8_t> payload);
[[nodiscard]] std::uint8_t classify_statistics(const Statistics& values) noexcept;

}  // namespace marp::v2::e6_classify_detail
