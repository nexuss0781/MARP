// MARP v2 — E5 STRUCTURE — C13 TRANSFORM.
//
// Normative sources:
//   SPECS/COMPONENTS/e5-structure/SPECS.md §4.1–4.6, §5.2, §5.5–5.6, §8, §9
//   SPECS/SPECS-V2.md §6.5
//
// C13 proposes exact byte-level transforms for one measured segment:
//
//   family 0  transpose / stride reshape     Interleave(Slice rows, s)
//   family 1  endianness / bit reversal      Morph(SWAP16/32/64, BIT_REVERSE8,
//                                                    REVERSE_BITS)
//   family 2  inversion / rotation           Morph(INVERT8, ROTL8/ROTR8, k)
//   family 3  whole-segment reversal         Morph(REVERSE_BYTES)
//   family 4  XOR against a reference        Xor(A, Atom(B xor A))
//   family 5  delta / predictor residual     Predictor(DELTA8/STRIDE_*, residual)
//   family 6  alignment / long exact match   shared node / Slice
//
// A transform is accepted only when `B = g(A)` holds byte-exactly over the
// whole range (E5-I7).  C13 never selects, classifies, writes wire, or
// translates to MAU, and never links E3/E6/E7.
//
// `find_transforms(Source&, const Segment&, const Policy&)` is the required
// gate-isolation shape.  E4's frozen `Policy` carries only `effort`; the
// budget-bearing overload is additive and is what the gate uses for forced-tiny
// budget rows, exactly as C12 does.  The `stats` overload exposes the
// per-source trial ledger without changing the returned candidate set.
#pragma once

#include "mapr/e5/e5_structure.hpp"

namespace marp::v2 {

// Deterministic transform instrumentation (E5 §4.3 / §5.6 evidence support).
// Counters never influence a candidate; they record work and drop reasons.
struct TransformStats {
    u64 trials = 0;              // transform_trials consumed, in order
    u64 candidates = 0;          // returned after the candidate cap
    u64 candidates_verified = 0; // verified before the candidate cap
    u64 dropped_candidates = 0;  // failed candidates, never returned
    u64 family_trials[7] = {0, 0, 0, 0, 0, 0, 0};
    u64 family_candidates[7] = {0, 0, 0, 0, 0, 0, 0};
    u64 family_dropped[7] = {0, 0, 0, 0, 0, 0, 0};
    bool budget_exhausted = false;
    bool candidate_cap_exceeded = false;
};

[[nodiscard]] E5Result<std::vector<Candidate>> find_transforms(
    Source& source, const Segment& segment, const Policy& policy);

// Explicit-budget form used for deterministic budget-exhaustion tests.
[[nodiscard]] E5Result<std::vector<Candidate>> find_transforms(
    Source& source, const Segment& segment, const Budget& budget);

// Instrumented forms.  `stats` is written on every call, including errors, and
// never changes the returned candidate set.
[[nodiscard]] E5Result<std::vector<Candidate>> find_transforms(
    Source& source, const Segment& segment, const Policy& policy,
    TransformStats& stats);
[[nodiscard]] E5Result<std::vector<Candidate>> find_transforms(
    Source& source, const Segment& segment, const Budget& budget,
    TransformStats& stats);

// Shared exact predicate is C12's `verify_candidate(Source&, const Candidate&)`
// (E5 §4.2, §5.5); C13 deliberately reuses it rather than forking a verifier.

}  // namespace marp::v2