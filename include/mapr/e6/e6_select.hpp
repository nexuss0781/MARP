#pragma once

#include "mapr/e5/e5_structure.hpp"
#include "mapr/e6/e6_classify.hpp"
#include "mapr/e6/e6_plugin.hpp"

namespace marp::v2 {

struct SelectionInput {
    const CandidateSet& candidates;
    const std::vector<Segment>& tree;
    const Provenance& provenance;
    const Policy& policy;
    // Frozen E4 Provenance contains the digest, not the source. Verification
    // needs the original byte source; absent source fails closed.
    const Source* source = nullptr;
};

enum class RunBlock { None, InputEnvelope, BeamCombinations, WireTie };

struct RunOptions {
    u32 threads = 1;
    u64 memory_cap = 128ull << 20;
    RunBlock* blocked_reason = nullptr;  // Optional, observational; never read by selection.
};

Result<Ir> select(const SelectionInput& input);
BigInt estimate_bits(const Ir& ir);
Result<Ir> run(Source& source, const Policy& policy);
Result<Ir> run(Source& source, const Policy& policy, const RunOptions& options);

// Additive checked entry points: E2 Code has no Io or Mismatch values.
MeasureResult<Ir> select_checked(const SelectionInput& input, const RunOptions& options = {});
MeasureResult<BigInt> estimate_bits_checked(const Ir& ir);
MeasureResult<Ir> run_checked(Source& source, const Policy& policy, const RunOptions& options = {});

}  // namespace marp::v2
