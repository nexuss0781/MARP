#pragma once

#include "mapr/e2/e2_term.hpp"
#include "mapr/e4/e4_measure.hpp"

namespace marp::v2::e6_detail {

// Link-time platform adapter. The gate's implementation asks a separate
// program to call E3 encoded_size; no wire operation lives in this component.
MeasureResult<BigInt> size_only(const Ir& ir);
u64 atom_estimate(std::span<const u8> payload);

}  // namespace marp::v2::e6_detail
