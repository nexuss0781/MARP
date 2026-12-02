// MARP v2 — E5 STRUCTURE — C12 GRAMMAR.
//
// Normative sources:
//   SPECS/COMPONENTS/e5-structure/SPECS.md §4.1–4.6, §5.1, §5.5–5.6, §8, §9
//   SPECS/SPECS-V2.md §6.4
//
// C12 induces Re-Pair-style phrase structure over byte tokens and, as a
// proposal source only, over the eight bit planes.  Every rule is desugared
// into the existing E2 algebra (`Concat`, `Repeat`, shared DAG structure) and
// verified against a fresh read of the source before it is returned.
//
// `induce(Source&, const Segment&, const Policy&)` is the required gate-isolation
// shape.  E4's frozen `Policy` carries only `effort`; the budget-bearing
// overload is additive and is what the gate uses for forced-tiny-budget rows.
// `discover()` remains E5's only public entry point and is implemented when
// C13–C15 land; C12 does not pretend to be the whole of E5.
#pragma once

#include "mapr/e5/e5_structure.hpp"

namespace marp::v2 {

// Effort-derived budget (E5 §4.3 defaults at effort 5).
[[nodiscard]] E5Result<std::vector<Candidate>> induce(Source& source,
                                                      const Segment& segment,
                                                      const Policy& policy);

// Explicit-budget form used for deterministic budget-exhaustion tests.
[[nodiscard]] E5Result<std::vector<Candidate>> induce(Source& source,
                                                      const Segment& segment,
                                                      const Budget& budget);

// Shared exact predicate (E5 §4.2) exposed for gate/E5-G negative tests.
// Re-checks range containment, WF, canonicality, length, and a fresh source
// read against `eval_stream`.  It does not trust `candidate.verified`.
[[nodiscard]] E5Result<bool> verify_candidate(Source& source,
                                              const Candidate& candidate);

// Instrumented forms.  `stats` is written on every call, including errors, and
// never changes the returned candidate set.
[[nodiscard]] E5Result<std::vector<Candidate>> induce(Source& source,
                                                      const Segment& segment,
                                                      const Policy& policy,
                                                      GrammarStats& stats);
[[nodiscard]] E5Result<std::vector<Candidate>> induce(Source& source,
                                                      const Segment& segment,
                                                      const Budget& budget,
                                                      GrammarStats& stats);

}  // namespace marp::v2