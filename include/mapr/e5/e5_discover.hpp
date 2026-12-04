// MARP v2 — E5 STRUCTURE — integrated `discover()` entry point.
//
// Normative sources:
//   SPECS/COMPONENTS/e5-structure/SPECS.md §4.1–4.6, §5, §8, §9, §11, §12.4
//
// `discover` is E5's only public entry point (E5 §8).  It runs the four
// sub-components in the fixed order of §5 — grammar (C12), transforms (C13),
// generators (C14), reference index (C15) — over the segments E4 handed it,
// sharing one budget ledger and one verifier, and returns the candidate set of
// §4.4 order.  It never selects, never classifies an atom, never writes wire,
// never translates to MAU, and never links E3/E6/E7.
//
// Readings recorded for E5-G (REPORT/E5/E5-GATE-REPORT.md §6):
//
//   D1  `discover` takes the segments to search, not the whole input, exactly as
//       §8 declares.  E4 owns segmentation; E5 owns what is proposed inside a
//       measured region.  The gate chooses the regions it measures (§12.4
//       step 3).
//   D2  The ledger of §4.3 is per encode run.  `discover` gives each remaining
//       source a *fair share* of what is left — `remaining / sources_left`,
//       recomputed from the counters the sub-components report — so a large
//       first region cannot starve the rest.  The share is a function of the
//       source list and the counters only, never of scheduling, so the result
//       is identical at one and four threads.
//   D3  Thread count chooses *which* pure per-source pass runs where.  Each
//       source is searched independently (no shared mutable index, §11); the
//       merge is serial and sorted by §4.4.  Index insertion happens in the
//       serial merge, in the §11 order (segment begin, then candidate key), and
//       every index query uses the snapshot taken before that source's own
//       insertions, so a source can only reference *earlier* sources.
//   D4  A sub-component that reports `Limit` (its own candidate cap) is not a
//       failure: the verified candidates it did return are kept, the overflow is
//       counted, and discovery continues with the next source (§5.6, §9).
//       `Io` and `Invalid` are surfaced as the result code — an unreadable
//       source is not silently skipped.
//   D5  Every returned candidate is verified.  C12's shared
//       `verify_candidate(Source&, const Candidate&)` is the single predicate
//       (§4.2, §5.5); `discover` re-applies it to every candidate it merges, so
//       no sub-component can hand out an unverified candidate through this
//       entry point.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "mapr/e5/e5_structure.hpp"

namespace marp::v2 {

// ---------------------------------------------------------------------------
// Options and instrumentation
// ---------------------------------------------------------------------------

// Resource bounds that are this implementation's, not the specification's.
// Every one of them is a deterministic ceiling; none changes what a candidate
// denotes.
struct DiscoveryOptions {
    Policy policy{};                    // effort 5 by default (§4.3, §12.4)
    u32 threads = 1;                    // worker count; 0 is treated as 1
    Budget budget{};                    // §4.3 defaults
    bool use_index = true;              // C15 exact + near proposals
    u32 index_near_max = 8;             // near bases requested per source
    u64 index_insert_max = 4096;        // verified candidates offered to C15
    u64 source_budget_bytes = 0;        // 0 = no cap; bounds Σ processed lengths
};

// Deterministic instrumentation of one discovery run.  Counters never influence
// a candidate; they record work, hits, and drops (§12.4 step 9).
struct DiscoveryStats {
    u64 sources = 0;                    // segments handed to discover()
    u64 sources_processed = 0;          // segments actually searched
    u64 sources_after_budget = 0;       // segments skipped because the ledger was empty
    u64 bytes_processed = 0;            // Σ (segment.end - segment.begin) searched

    u64 grammar_rules_used = 0;
    u64 grammar_tokens_used = 0;
    u64 transform_trials = 0;
    u64 generator_trials = 0;
    u64 index_candidates_used = 0;

    u64 bitplane_planes_attempted = 0;
    u64 bitplane_rules = 0;
    u64 bitplane_rules_discarded = 0;
    u64 bitplane_candidates = 0;

    u64 transform_family_candidates[7] = {0, 0, 0, 0, 0, 0, 0};
    u64 transform_family_trials[7] = {0, 0, 0, 0, 0, 0, 0};
    u64 generator_family_candidates[6] = {0, 0, 0, 0, 0, 0};
    u64 generator_family_trials[6] = {0, 0, 0, 0, 0, 0};

    u64 grammar_candidates = 0;
    // Pre-cap verified grammar candidates: the number C12 actually produced for
    // the source, even when its own candidate cap returned `Limit`.  The
    // `grammar_candidates` field above is the post-cap count.
    u64 grammar_candidates_verified = 0;
    u64 transform_candidates = 0;
    u64 generator_candidates = 0;
    u64 index_exact_hits = 0;
    u64 index_near_hits = 0;
    u64 index_entries = 0;
    u64 index_inserted = 0;
    u64 index_refused = 0;
    u64 index_near_dropped = 0;

    u64 candidates_verified = 0;        // before the run cap and dedup
    u64 candidates = 0;                 // returned
    u64 dropped_candidates = 0;
    u64 duplicate_candidates = 0;       // removed by the §4.4 key dedup
    u64 cap_dropped = 0;                // removed by the §4.3 candidate cap

    bool budget_exhausted = false;      // any sub-component hit the ledger
    bool candidate_cap_exceeded = false;
    bool index_limit = false;           // C15 refused an insertion (Limit)
    bool source_cap_reached = false;    // source_budget_bytes stopped the run

    // One deterministic structural note per bounded search, sorted.
    std::vector<std::string> notes;
};

// ---------------------------------------------------------------------------
// discover (E5 §8)
// ---------------------------------------------------------------------------

[[nodiscard]] E5Result<CandidateSet> discover(Source& source,
                                             const std::vector<Segment>& segments,
                                             const Policy& policy);

[[nodiscard]] E5Result<CandidateSet> discover(Source& source,
                                             const std::vector<Segment>& segments,
                                             const Policy& policy,
                                             DiscoveryStats& stats);

[[nodiscard]] E5Result<CandidateSet> discover_with(
    Source& source, const std::vector<Segment>& segments,
    const DiscoveryOptions& options, DiscoveryStats& stats);

// The §4.4 total order, exposed so gates and tests can compare candidate sets
// without re-deriving the key.
[[nodiscard]] bool discovery_candidate_less(const Candidate& a, const Candidate& b);

// True when the candidate's fragment root is a structural node (§4.5): every
// kind counts except `Atom`, `Empty`, and a plain `Concat` of residuals.
[[nodiscard]] bool structural_root(const Candidate& candidate);

}  // namespace marp::v2
