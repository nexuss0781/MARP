// MARP v2 — E5 STRUCTURE — C14 GENERATE.
//
// Normative sources:
//   SPECS/COMPONENTS/e5-structure/SPECS.md §4.1–4.6, §5.3, §5.5–5.6, §6, §8, §9
//   SPECS/SPECS-V2.md §3.5 (LFSR), §3.6 (predictors), §6.6
//
// C14 synthesises generator candidates for one measured segment from the closed
// catalogue only (E5-I6):
//
//   family 0  Zero            Zero(n)
//   family 1  periodic tile   Repeat(child, q, r), p < n, p from E4
//   family 2  Lfsr            Lfsr(conn, init, n)
//   family 3  Affine          Affine(start, step, n)
//   family 4  Predictor       Predictor(pid, param, Atom(residual))
//   family 5  grammar stream  the desugared C12 candidate (Concat / Repeat)
//
// Every candidate is canonicalised with E2 `canon` and passes C12's shared
// `verify_candidate` predicate (E5 §4.2/§5.5) before it is returned; a failed
// candidate is dropped and counted, never returned.  C14 never chooses a root
// term, never compares candidates by cost, never assigns an atom `klass`, never
// writes wire, never translates to MAU, and never links E3/E6/E7.
//
// `generate(Source&, const Segment&, const Policy&)` is the required
// gate-isolation shape.  E4's frozen `Policy` carries only `effort`; the
// budget-bearing overload is additive and is what the gate uses for the
// forced-tiny-budget rows, exactly as C12 and C13 do.  The `stats` overload
// exposes the per-source trial ledger without changing the returned candidate
// set.
//
// E4 readings (E5 §5.3 "minimal period p from E4", "exact affine check from
// E4"):
//
//   * the period is E4's `smallest_period`, re-read and re-checked with E4's
//     `verify_period`;
//   * the LFSR recurrence is E4's `berlekamp_massey` (the routine behind E4's
//     `BitComplexity` observation) over the MSB-first bit sequence;
//   * E4 exposes its §4.8 `AffineFit` predicate only through the full `probe`
//     set, whose eight `BitComplexity` planes cost O(n^2 / 64) word operations
//     per range.  C14 therefore evaluates the identical §4.8 predicate on the
//     range it already holds; the C14 gate calls E4's `probe` on every fixture
//     and requires the reading to agree.  A candidate is verified by expansion
//     either way (E5-I1), so no reading can admit a false candidate.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "mapr/e5/e5_structure.hpp"

namespace marp::v2 {

// ---------------------------------------------------------------------------
// Catalogue constants (E5 §5.3)
// ---------------------------------------------------------------------------

// `Lfsr` synthesis (Berlekamp–Massey over the MSB-first bit sequence) is
// attempted only on ranges of at most 64 KiB; above it only the pinned
// `(conn, init)` catalogue is tried.  Every candidate is exact-verified either
// way.
inline constexpr u64 kLfsrSynthesisMaxBytes = 64ull << 10;

// The largest linear complexity C14 will synthesise (E5 §5.3: "<= 64"), which
// is also the width of the E2 LFSR state.
inline constexpr u32 kLfsrMaxComplexity = 64u;

// The largest range C14 will materialise.  This is a resource bound, not a
// catalogue rule: E4's period probe needs an 8n-byte prefix table, so the cap
// keeps that table at 128 MiB — the same order as E4's own
// `kMaxProbeRangeBytes`.  A range above the cap is reported as `Limit` (E5 §9);
// a range at or below it is synthesised exactly as §5.3 defines.
inline constexpr u64 kMaxGenerateBytes = 16ull << 20;

// One pinned `(conn, init)` pair of the above-bound catalogue (E5 §5.3).
struct PinnedLfsr {
    u64 conn = 0;
    u64 init = 0;
};

// The pinned catalogue in search order: SPECS-V2 §3.5's F07 stream and the
// eight E2 §12.3 `L-KAT` pairs, verbatim.  No pair is generated at runtime: the
// catalogue is a compile-time constant (E5-I6).  A pair whose `init` is zero is
// skipped by the search because `Lfsr(conn, 0, n)` denotes the all-zero stream,
// which is family 0's `Zero(n)`.
[[nodiscard]] std::span<const PinnedLfsr> pinned_lfsr_catalogue() noexcept;

// ---------------------------------------------------------------------------
// Instrumentation (E5 §4.3 / §5.6 evidence support)
// ---------------------------------------------------------------------------

// Deterministic generator instrumentation.  Counters never influence a
// candidate; they record work, E4 readings, and drop reasons.
struct GeneratorStats {
    u64 trials = 0;               // generator_trials consumed, in order
    u64 candidates = 0;           // returned after the candidate cap
    u64 candidates_verified = 0;  // verified before the candidate cap
    u64 dropped_candidates = 0;   // failed candidates, never returned
    u64 family_trials[6] = {0, 0, 0, 0, 0, 0};
    u64 family_candidates[6] = {0, 0, 0, 0, 0, 0};
    u64 family_dropped[6] = {0, 0, 0, 0, 0, 0};

    // E4 readings of the range.
    u64 e4_period_reads = 0;      // ranges measured with E4 `smallest_period`
    u64 period = 0;               // E4's smallest period p of the range
    bool period_verified = false; // E4 `verify_period` re-read agreed

    // The E4 §4.8 affine reading of the range.
    bool affine_proposed = false;
    u8 affine_start = 0;
    u8 affine_step = 0;

    // LFSR ledger (family 2).
    u64 lfsr_bm_runs = 0;             // Berlekamp–Massey passes on the range
    u64 lfsr_screen_rejects = 0;      // exact windowed complexity rejections
    u64 lfsr_complexity_rejects = 0;  // full-pass complexity above 64
    u64 lfsr_solve_failures = 0;      // no E2 state realises the recurrence
    u64 lfsr_jump_ahead = 0;          // E2 jump-ahead state derivations
    u64 pinned_trials = 0;            // pinned catalogue pairs tried
    u32 lfsr_complexity = 0;          // full-pass linear complexity, 0 if none

    u64 grammar_candidates = 0;       // C12 candidates re-tagged into family 5

    bool budget_exhausted = false;
    bool candidate_cap_exceeded = false;
    // One deterministic structural reason per absent family or bounded search,
    // sorted.  Evidence only.
    std::vector<std::string> notes;
};

[[nodiscard]] E5Result<std::vector<Candidate>> generate(Source& source,
                                                        const Segment& segment,
                                                        const Policy& policy);

// Explicit-budget form used for deterministic budget-exhaustion tests.
[[nodiscard]] E5Result<std::vector<Candidate>> generate(Source& source,
                                                        const Segment& segment,
                                                        const Budget& budget);

// Instrumented forms.  `stats` is written on every call, including errors, and
// never changes the returned candidate set.
[[nodiscard]] E5Result<std::vector<Candidate>> generate(Source& source,
                                                        const Segment& segment,
                                                        const Policy& policy,
                                                        GeneratorStats& stats);
[[nodiscard]] E5Result<std::vector<Candidate>> generate(Source& source,
                                                        const Segment& segment,
                                                        const Budget& budget,
                                                        GeneratorStats& stats);

// The shared exact predicate is C12's `verify_candidate(Source&, const
// Candidate&)` (E5 §4.2, §5.5); C14 deliberately reuses it rather than forking
// a verifier.

}  // namespace marp::v2
