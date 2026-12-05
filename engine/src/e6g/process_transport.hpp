#pragma once

#include "mapr/e2/e2_term.hpp"
#include "mapr/e4/e4_measure.hpp"

namespace e6g {

// C16's only E3-facing operation. The process executable is a separate binary
// that imports E3 encoded_size and never sees the E4 Source ABI.
[[nodiscard]] marp::v2::MeasureResult<marp::v2::BigInt> size_request(
    const marp::v2::Ir& ir);

}  // namespace e6g
