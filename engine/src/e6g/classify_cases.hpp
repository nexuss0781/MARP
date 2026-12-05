#pragma once

#include <cstdint>
#include <vector>

namespace e6g {

inline constexpr unsigned kat_size = 4096u;

[[nodiscard]] std::vector<std::uint8_t> signature(unsigned klass);
[[nodiscard]] std::vector<std::uint8_t> extended_signature(unsigned klass);
[[nodiscard]] bool kat_h2_bound();

}  // namespace e6g
