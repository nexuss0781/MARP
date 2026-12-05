// C16-only adapter declarations. The implementation of size_only lives in the
// gate transport and crosses a process boundary to an E3 encoded_size worker.
// No E3 header or symbol enters e6_select.o.
#pragma once

#include <cstdint>

#include "mapr/e6/e6_select.hpp"

namespace marp::v2::e6_detail {

[[nodiscard]] MeasureResult<BigInt> size_only(const Ir& ir);

struct SelectionDiagnostics {
    std::uint64_t beam_width = 0;
    std::uint64_t max_beam_size = 0;
    std::uint64_t candidates_seen = 0;
    std::uint64_t alternatives_admitted = 0;
    std::uint64_t alternatives_pruned = 0;
    std::uint64_t cost_cache_hits = 0;
    std::uint64_t atom_chunks_used = 0;
    bool combination_budget_exhausted = false;
    bool unresolved_tie = false;
};

// Deterministic test hook for exercising resource boundaries without changing
// the frozen effort mapping used by select(). A false override flag means the
// production-derived budget is used.
struct SelectionTestLimits {
    bool override_atom_budget = false;
    std::uint64_t atom_budget = 0;
    bool override_combination_budget = false;
    std::uint64_t combination_budget = 0;
};

[[nodiscard]] MeasureResult<Ir> select_checked_with_diagnostics(
    const SelectionInput& input, SelectionDiagnostics* diagnostics,
    const SelectionTestLimits* test_limits = nullptr);

}  // namespace marp::v2::e6_detail
