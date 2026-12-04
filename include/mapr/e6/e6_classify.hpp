#pragma once

#include <cstdint>
#include <span>

namespace marp::v2 {

// MARP2-E6 §4.7–4.8. Empty spans are not atoms; return OPAQUE for them.
[[nodiscard]] std::uint8_t classify_atom(std::span<const std::uint8_t> payload);

}  // namespace marp::v2
