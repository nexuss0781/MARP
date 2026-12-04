#pragma once

#include <cstdint>
#include <vector>

namespace e6g {

inline constexpr unsigned kat_size = 4096;
std::vector<std::uint8_t> signature(unsigned klass);
std::vector<std::uint8_t> extended_signature(unsigned klass);
bool kat_h2_bound();

}  // namespace e6g
