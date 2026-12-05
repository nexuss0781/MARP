// MARP v2 — E6 SELECT — C16.
//
// C16 chooses only among exact, re-verified alternatives. It neither verifies
// by choosing nor owns source discovery, planning, wire I/O, or plugins.
#pragma once

#include <vector>

#include "mapr/e5/e5_structure.hpp"

namespace marp::v2 {

struct SelectionInput {
    const CandidateSet& candidates;
    const std::vector<Segment>& tree;
    const Provenance& provenance;
    const Policy& policy;
    // Additive C16 field: frozen E4 Provenance contains a digest, not the bytes
    // needed for exact alternative verification. A null source fails closed.
    const Source* source = nullptr;
};

// Normative C16 entry points. The checked adapters below preserve E4 Io and
// Mismatch; the E2 Result wrapper maps those codes to Invalid because E2's
// frozen Code enum has no Io/Mismatch values.
[[nodiscard]] Result<Ir> select(const SelectionInput& input);
[[nodiscard]] BigInt estimate_bits(const Ir& ir);

// Additive checked entry points for callers that need the E4 error taxonomy.
[[nodiscard]] MeasureResult<Ir> select_checked(const SelectionInput& input);
[[nodiscard]] MeasureResult<BigInt> estimate_bits_checked(const Ir& ir);

}  // namespace marp::v2
