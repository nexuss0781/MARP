// MARP v2 — E5 STRUCTURE — shared candidate surface.
//
// Normative sources:
//   SPECS/COMPONENTS/e5-structure/SPECS.md §4.1–4.4, §8, §9
//
// This header is the common vocabulary of C12–C15.  It declares candidates,
// witnesses, origins, the budget ledger and the deterministic candidate order.
// It deliberately contains no selector, atom classifier, wire encoder, MAU
// translation, or E3/E6/E7 dependency.
//
// Result type: MARP2-E5 writes `Result<T>` for its public surface.  E2's
// `marp::v2::Result<T>` has only Ok/Invalid/Limit and is frozen; E5's error
// taxonomy additionally requires `Io`.  The project's existing result type with
// that exact code set is E4's `MeasureResult<T>` (Ok/Io/Invalid/Limit/Mismatch),
// so E5 realises the spec-level `Result<T>` as `E5Result<T>` =
// `MeasureResult<T>`.  The call shape, value semantics, and `.ok()` / `.code()`
// / `.value()` surface are unchanged; `Mismatch` is never produced by C12.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "mapr/e2/e2_term.hpp"
#include "mapr/e4/e4_measure.hpp"
#include "mapr/e4/e4_segment.hpp"

namespace marp::v2 {

// ---------------------------------------------------------------------------
// Candidate (E5 §4.1)
// ---------------------------------------------------------------------------

enum class Origin : u8 {
    Grammar = 0,
    Transform = 1,
    Generator = 2,
    IndexExact = 3,
    IndexNear = 4,
};

struct Witness {
    BigInt a_begin, b_begin, len;          // source ranges; a may be empty
    u8 morph = 0;                          // 0 if none
    u32 param = 0;                         // stride, predictor param, generator id
    std::array<u8, 32> sha256{};           // digest of the witness inputs
};

struct Candidate {
    Segment where;                         // exact source range
    Ir fragment;                           // well-formed, canonical, exact
    Origin origin = Origin::Grammar;
    u8 family = 0;                         // sub-family id, see E5 §4.6
    Witness witness;                       // exact evidence; zeroed if unused
    bool verified = false;                 // true only after full byte compare
    u64 est_bits = 0;                      // E6 cost estimate input; never a claim
};

// ---------------------------------------------------------------------------
// Budget ledger (E5 §4.3)
// ---------------------------------------------------------------------------

struct Budget {
    u64 grammar_rules = u64{1} << 16;
    u64 grammar_tokens = u64{1} << 24;
    u64 transform_trials = u64{1} << 20;
    u64 generator_trials = u64{1} << 18;
    u64 index_candidates = u64{1} << 16;
    u64 candidates = u64{1} << 20;
};

// Effort 5 is the normative default.  E6 §5.6 requires effort to scale the
// grammar/candidate budgets but the parent gives no exact formula, so C12 uses
// the narrow deterministic reading recorded in REPORT/E5/C12-GRAMMAR-REPORT.md:
// one binary order per effort step away from 5, saturating at one unit.
[[nodiscard]] Budget budget_for_effort(u8 effort) noexcept;

// ---------------------------------------------------------------------------
// CandidateSet (E5 §8) — used by discover() once C13–C15 land.  C12 returns the
// per-source vector directly, as its gate-isolation entry point requires.
// ---------------------------------------------------------------------------

struct CandidateSet {
    std::vector<Candidate> items;
    u64 grammar_rules = 0;
    u64 grammar_tokens = 0;
    u64 transform_trials = 0;
    u64 generator_trials = 0;
    u64 index_exact_hits = 0;
    u64 index_near_hits = 0;
    u64 dropped_candidates = 0;
    bool budget_exhausted = false;
};

// ---------------------------------------------------------------------------
// C12 instrumentation (gate/evidence support)
// ---------------------------------------------------------------------------
//
// `induce` returns only the candidate vector by contract.  The gate needs the
// ledger counters and the bit-plane discard reasons, so they are exposed through
// an additive out-parameter overload.  No counter influences a candidate.
struct GrammarStats {
    u64 grammar_rules_used = 0;
    u64 grammar_tokens_used = 0;
    u64 candidates = 0;             // returned after the candidate cap
    u64 candidates_verified = 0;    // verified before the candidate cap
    u64 dropped_candidates = 0;
    u64 bitplane_planes_attempted = 0;
    u64 bitplane_rules = 0;
    u64 bitplane_rules_discarded = 0;
    u64 bitplane_candidates = 0;
    bool budget_exhausted = false;
    // One deterministic, structural reason per plane (or budget stop), sorted.
    std::vector<std::string> bitplane_discard_reasons;
};

// E5's spec-level Result, realised with the project's Io-capable result type.
template <typename T>
using E5Result = MeasureResult<T>;

}  // namespace marp::v2