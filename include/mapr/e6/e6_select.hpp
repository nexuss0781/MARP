// MARP2-E6 C16 SELECT public surface.
#pragma once

#include "mapr/e5/e5_structure.hpp"

namespace marp::v2 {

struct SelectionInput {
    const CandidateSet& candidates;
    const std::vector<Segment>& tree;
    const Provenance& provenance;
    const Policy& policy;
    // Provenance contains a digest, not the source bytes. Exact verification
    // requires a source; a missing source must fail closed.
    const Source* source = nullptr;
};

// The E2 Result surface has no Io or Mismatch codes. Callers needing those
// distinctions should use the checked entry points.
Result<Ir> select(const SelectionInput& input);
BigInt estimate_bits(const Ir& ir);
MeasureResult<Ir> select_checked(const SelectionInput& input);
MeasureResult<BigInt> estimate_bits_checked(const Ir& ir);

}  // namespace marp::v2
