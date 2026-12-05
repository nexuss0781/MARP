#pragma once

#include <cstdint>
#include <span>

namespace marp::v2 {

// MARP2-E6 §4.7–4.8. Empty spans are not atoms: this total function returns
// OPAQUE for them. E3 rejects empty atoms before classification; C17 does not
// make an empty span part of the atom domain.
[[nodiscard]] std::uint8_t classify_atom(std::span<const std::uint8_t> payload);

}  // namespace marp::v2
