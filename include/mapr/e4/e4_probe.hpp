// MARP v2 — E4 MEASURE — C11 PROBE
//
// What can be measured, exactly and reproducibly, inside one segment:
//
//   * one `Observation` per probe kind, each carrying its exact `where` range
//     (a `Segment`), the kind, and the kind's exact integer fields;
//   * every value a pure integer function of the bytes in `where` and of the
//     parameters recorded in the observation itself;
//   * nothing else.  No term, candidate, node, atom, dictionary, or index is
//     built, named, or returned — E4 observes, E5/E6 conclude.
//
// Normative sources:
//   SPECS/COMPONENTS/e4-measure/SPECS.md §4.2, §4.7, §4.8, §4.9, §4.10,
//                                        §5.3, §5.4, §6, §9, §10, §11
//   SPECS/SPECS-V2.md                  §6.3 (M2), §12.4
//   SPECS/COMPONENTS-V2.md             §6 C11
//
// Locked readings (each is a reading of the normative text; the report records
// why the narrow one was chosen):
//
//   R1  `Period` reports the smallest `p` with `b[i] = b[i-p]` for all `i >= p`,
//       `verified = true` on success.  A verified period that is not a true
//       period is `Invalid` (E4 §9), not "unverified": an unverified reading is
//       unrepresentable in an `Observation`, so `probe()` reports the code.
//   R2  `Repeat16` counts a position `i` only when the same 16 bytes occurred at
//       a position `j < i` *and both windows lie wholly inside the same range*
//       (`span = N - 15` positions).
//   R3  `Stride` compares `H0` with the aggregate order-1 entropy *under*
//       `i mod s` — `H0 − H1` with the aggregate ΔH1 formula of §4.8's "lowers H0
//       by >= 0.5 bit", computed over the `s` columns' pair counts — and reports
//       the best stride only when that improvement is `>= 2^23` (0.5 bit); ties
//       choose the smallest stride.  Reading the improvement as `H0 − H(s)` with
//       `H(s)` the column entropy is the narrow reading: an `H(s) ≈ 0` column
//       entropy would select a stride for a ramp, which is not "lowering H0".
//   R4  `H1`/`H2` are conditionals in the §4.2 sense over the range's own
//       positions: contexts are taken over `[0, n)` with the `k`-byte context of
//       position `i` using the bytes before `i` (position `i` is *not* counted
//       in its own context count), which is the standard k-gram estimator the
//       §4.2 counts describe.
//   R5  `BitComplexity` runs Berlekamp–Massey over GF(2) on each bit plane in
//       bit order (byte `j`, bit `7 - plane`), and the digest is the lowercase
//       hex rendering of the 32-bit connection polynomial, repeated to 32 bytes.
//
// Scope discipline (E4 §2.2, §10):
//   * E4 MUST NOT link E2–E7.  E1 (arithmetic, SHA-256, gear) and C09/C10
//     (identity, segments, change-point evidence) are the only providers.
//   * No file name, extension, media type, clock, locale, random device,
//     environment variable, address, or thread count reaches any value here.
//   * Observation locality (E4-I2): bytes outside `where` cannot change an
//     observation.  The one exception is `ChangePoint`, whose authority is the
//     C10 evidence range `E` (E4-I13), and which this component *copies* rather
//     than recomputes.
//
// Error model (E4 §9): every fallible operation returns `MeasureResult<T>`; no
// exception crosses this boundary and nothing terminates the process.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "mapr/e4/e4_measure.hpp"
#include "mapr/e4/e4_segment.hpp"

namespace marp::v2 {

// ---------------------------------------------------------------------------
// Fixed point (E4 §4.2) — C10's integer routines, re-exported for probe use
// ---------------------------------------------------------------------------

// `ilog2_q24`, `h0_q24_from_counts`, `h0_q24` and `zero_frac_q24` are declared by
// `e4_segment.hpp` (C10), because they are §4.2 functions of a count vector or a
// byte range rather than of a segment.  C11 uses those exact definitions instead
// of owning a second, possibly divergent, copy: §4.2's KATs are pinned once, and
// a probe cannot disagree with the gate about what `H0_q24` means.

// ---------------------------------------------------------------------------
// ProbeKind (E4 §4.7) — the ordinal is part of the §5.4 merge order
// ---------------------------------------------------------------------------

enum class ProbeKind : u8 {
    H0 = 0,
    H1 = 1,
    H2 = 2,
    Runs = 3,
    Period = 4,
    Repeat16 = 5,
    Skew = 6,
    BitComplexity = 7,
    AffineFit = 8,
    QuadraticFit = 9,
    Stride = 10,
    ChangePoint = 11,
};

inline constexpr u32 kProbeKindCount = 12u;

[[nodiscard]] constexpr const char* probe_kind_name(ProbeKind kind) noexcept {
    switch (kind) {
        case ProbeKind::H0: return "H0";
        case ProbeKind::H1: return "H1";
        case ProbeKind::H2: return "H2";
        case ProbeKind::Runs: return "Runs";
        case ProbeKind::Period: return "Period";
        case ProbeKind::Repeat16: return "Repeat16";
        case ProbeKind::Skew: return "Skew";
        case ProbeKind::BitComplexity: return "BitComplexity";
        case ProbeKind::AffineFit: return "AffineFit";
        case ProbeKind::QuadraticFit: return "QuadraticFit";
        case ProbeKind::Stride: return "Stride";
        case ProbeKind::ChangePoint: return "ChangePoint";
    }
    return "Unknown";
}

[[nodiscard]] constexpr u32 probe_kind_ordinal(ProbeKind kind) noexcept {
    return static_cast<u32>(kind);
}

// ---------------------------------------------------------------------------
// Observation (E4 §4.7)
// ---------------------------------------------------------------------------

// Field use per kind (a field a kind does not use is zero, never omitted):
//
//   kind            value            aux              period  digest  verified
//   H0              H0_q24           N                zero    zero    false
//   H1              H1_q24           N                zero    zero    false
//   H2              H2_q24           N                zero    zero    sampled ranges
//   Runs            run_count        max_run          zero    zero    false
//   Period          0                0                p       zero    true
//   Repeat16        density_q24      match_count      zero    zero    false
//   Skew            ones_q24         N                zero    zero    false
//   BitComplexity   linear complexity 0              zero    poly     false
//   AffineFit       1|0              a | (s<<8)       zero    zero    true|false
//   QuadraticFit    1|0              d2               zero    zero    true|false
//   Stride          H_q24 (H1 agg.)  stride (0 = none) zero   zero    false
//   ChangePoint     §4.8 constant    offset `b`       zero    zero    E verified
//
// `param` is the plane for `Skew`/`BitComplexity`, the window for `H2`/`Repeat16`
// (0 on the exact path), and 0 otherwise.  `sampled`/`sample_count` are set only
// by the §4.9 sample path.
struct Observation {
    Segment where{};
    ProbeKind kind = ProbeKind::H0;
    u64 value = 0;
    u64 aux = 0;
    BigInt period{};
    std::array<u8, 32> digest{};
    bool verified = false;
    bool sampled = false;
    u32 sample_count = 0;
    u32 param = 0;
};

[[nodiscard]] inline bool same_observation(const Observation& a, const Observation& b) noexcept {
    if (a.where != b.where || a.kind != b.kind || a.value != b.value || a.aux != b.aux ||
        a.period != b.period || a.verified != b.verified || a.sampled != b.sampled ||
        a.sample_count != b.sample_count || a.param != b.param) {
        return false;
    }
    for (std::size_t i = 0; i < a.digest.size(); ++i) {
        if (a.digest[i] != b.digest[i]) return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Constants (E4 §4.8, §4.9, §4.10) — format constants, pinned for the gate
// ---------------------------------------------------------------------------

// §4.9: `H2` and `Repeat16` are exact up to 2 MiB and sampled above it.
inline constexpr u64 kExactMaxBytes = 2ull << 20;
inline constexpr u32 kSampleWindows = 16;
inline constexpr u64 kSampleWindowBytes = 64ull << 10;

// §4.8 Stride: the fixed set, and the 0.5-bit (2^23) improvement rule.
inline constexpr std::array<u32, 9> kStrideSet = {2, 3, 4, 8, 16, 32, 64, 256, 4096};
inline constexpr u64 kStrideImproveQ24 = 1ull << 23;

// E4 §9 `Limit`: the largest range a single probe will materialise.  §12.3's
// corpus is under 20 MiB and the gate's largest leaf is far below this; the cap
// exists so that a hostile or accidental 2^60-byte segment is a reported `Limit`
// instead of an allocation failure.  It is a resource bound, not a probe rule: a
// range at or below the cap is measured exactly as §4.8 defines.
inline constexpr u64 kMaxProbeRangeBytes = 128ull << 20;

// §4.10 effort table.  Effort 0–2: no H2, no Repeat16, 2 bit planes, strides
// {2,4,8}.  Effort 3–9: all probes, 8 bit planes, all nine strides.  The small
// stride set is a subset of the fixed set, so a value never depends on effort.
inline constexpr u32 kSmallStrideSetCount = 3u;  // {2, 4, 8}

struct StrideBudget {
    std::array<u32, 9> strides{};
    u32 count = 0;
};

[[nodiscard]] MeasureResult<u32> probe_plane_count(u8 effort) noexcept;
[[nodiscard]] MeasureResult<bool> probe_uses_heavy_probes(u8 effort) noexcept;  // H2, Repeat16
[[nodiscard]] MeasureResult<StrideBudget> probe_stride_set(u8 effort) noexcept;

// ---------------------------------------------------------------------------
// Change-point evidence (E4 §4.5.1, E4-I13) and the C11 handover type
// ---------------------------------------------------------------------------

// One `ChangePoint` observation, plus the read-only C10 tuple it repeats.  The
// observation is the `Observation`; the tuple is carried alongside so the gate
// corpus can record `evidence_begin`/`evidence_end` without re-deriving anything
// (E4 §4.7: "the evidence range `E` is recorded separately in the gate corpus").
struct ChangePointRecord {
    Observation observation{};
    ChangeEvidence evidence{};
};

// ---------------------------------------------------------------------------
// probe (E4 §5.3, §8) — the normative entry point
// ---------------------------------------------------------------------------

// One observation per probe kind the effort selects, in `ProbeKind` ordinal
// order (which is also §5.4's merge order for a single segment), each with
// `where = segment`.
//
// Precondition: `segment` lies inside `source` (else `Invalid`), and the segment
// is addressable with 64-bit offsets (else `Invalid`; this implementation's
// ranges are `u64`, widened into `BigInt` at the boundary).
//
// Postcondition: every returned observation distributes over `where` and the
// recorded `param` only.  `Period` is present only when verified (R1).  A
// `Segment` whose `begin` is a recorded change point also yields a
// `ChangePoint` observation, whose `verified` is C10's `verified` for the tuple
// and whose evidence is available through `probe_changepoint`.
[[nodiscard]] MeasureResult<std::vector<Observation>> probe(Source& source, const Segment& segment,
                                                            const Policy& policy);

// The same as `probe`, with C10's §4.5.1 tuples supplied by the caller.
//
// This is the batch entry point: `probe` must ask C10 for the change-point
// evidence itself, which is one pass over the whole input, so calling `probe`
// once per leaf costs `O(leaves · L)`.  A caller that measures many segments
// (the gate, E4-G) obtains the tuples once and passes them here.  Correctness is
// identical: the tuple is still C10's, still read-only, and still the only thing
// a `ChangePoint` observation repeats.
[[nodiscard]] MeasureResult<std::vector<Observation>> probe_with_evidence(
    Source& source, const Segment& segment, const Policy& policy,
    std::span<const ChangeEvidence> evidence);

// The same, for a `ChangePoint`-bearing segment: the observation plus the C10
// tuple.  `Invalid` when the segment's `begin` is not an inserted change point of
// `source` (a `ChangePoint` observation without evidence would not be
// reproducible, E4-I13).
[[nodiscard]] MeasureResult<ChangePointRecord> probe_changepoint(Source& source,
                                                                 const Segment& segment,
                                                                 const Policy& policy);

// All observations for every leaf, merged exactly as §5.4 requires: by segment
// begin offset, then `ProbeKind` ordinal, then `param`.  `leaves` must be the
// exact partition produced by C10 (`Invalid` otherwise, so a merge can never
// describe a segment set that does not cover the input).  `threads == 0` means
// one worker.
[[nodiscard]] MeasureResult<std::vector<Observation>> probe_all(
    Source& source, std::span<const Segment> leaves, const Policy& policy, u32 threads = 1);

// §5.3: full byte verification of a `Period` observation.
//
// Returns `true` iff `b[i] = b[i-p]` for every `i >= p` inside `obs.where`, with
// `p = obs.period`, `p >= 1`, and `p <= N`.  `Invalid` when the observation is
// not a `Period`, when `where` is outside the source, when the segment does not
// fit the recorded range, or when `p > N`.  The check is a full-range pairwise
// scan: it reads every byte of the range and compares it with the byte `p`
// earlier, so a `true` is a proof against the recorded bytes, not a heuristic
// score.
[[nodiscard]] MeasureResult<bool> verify_period(Source& source, const Observation& obs);

// ---------------------------------------------------------------------------
// Derived helpers that the tests and the gate pin independently
// ---------------------------------------------------------------------------

// Smallest `p` with `b[i] = b[i-p]` for all `i >= p`, over `bytes`; `p = N`
// (the "no nontrivial period" value) is always a valid answer because the scan
// with `p = N` compares no pairs.  O(N^2) worst case, O(N) memory: exact, no
// heuristic, no floating point.  `bytes.empty()` returns 0.
[[nodiscard]] u64 smallest_period(std::span<const u8> bytes);

// Berlekamp–Massey over GF(2): the linear complexity of `bits`, one bit per
// input byte (`bits[i] != 0` is the bit; bit order is the caller's, and C11
// passes bit `7 - plane` of each byte).  The connection polynomial is returned
// as 64-bit words in the same bit order the algorithm uses: bit `j` of word
// `j / 64` is `C_j`, with `C_0 = 1` and `C(x) = 1 + C_1 x + … + C_L x^L`.
//
// The discrepancy is a parity of a 64-bit-word dot product, so the cost is
// `O(N·L/64)` word operations rather than `O(N·L)` — the same exact algorithm,
// 64 bits at a time.  E4 §11 asks for `O(8N)`; that bound is only achievable for
// bounded linear complexity, and the report records the measured cost model
// (`§6 Limitations`) rather than claiming a bound the algorithm does not have.
struct BmResult {
    u32 linear_complexity = 0;
    std::vector<u64> polynomial;   // C, bit j = C_j; never empty (C_0 = 1)
};

[[nodiscard]] BmResult berlekamp_massey(std::span<const u8> bits);

// `BitComplexity` over one plane of a recorded range (E4 §4.8).
//
// `probe` reports this same polynomial's digest, so exposing it changes no
// observation: it exists so a gate or a test can check the polynomial by its
// defining recurrence — `Σ_{j=0..L} C_j·s[i−j] = 0` for every `i >= L` — instead
// of only trusting the complexity number.  `plane` must be 0..7 (`Invalid`
// otherwise), and `where` must lie inside the source.
[[nodiscard]] MeasureResult<BmResult> bit_complexity(Source& source, const Segment& where,
                                                     u32 plane);

// The 32-byte `BitComplexity` digest (E4 §4.8: "the SHA-256 prefix of the
// connection polynomial"): SHA-256 over the polynomial's little-endian word
// bytes with trailing zero words stripped, so the zero polynomial (the
// all-zero input, `L = 0`) renders as the empty string and every polynomial has
// exactly one digest.
[[nodiscard]] std::array<u8, 32> bit_complexity_digest(std::span<const u64> polynomial);

// §4.8 `Runs`: number of maximal equal-byte runs, and the longest one.
struct RunStats {
    u64 run_count = 0;
    u64 max_run = 0;
};

[[nodiscard]] RunStats run_stats(std::span<const u8> bytes) noexcept;

// ---------------------------------------------------------------------------
// Rendering (evidence only; pure functions of their argument)
// ---------------------------------------------------------------------------

// `observation_text` is one tab-free, byte-reproducible line:
//   kind=<name>;begin=<dec>;end=<dec>;depth=<dec>;level=<dec>;value=<dec>;
//   aux=<dec>;period=<dec>;digest=<64 hex>;verified=<0|1>;sampled=<0|1>;
//   sample_count=<dec>;param=<dec>;sample=<o0,o1,…>
// The `sample=` field is the §4.9 window list the observation's own `where`
// length and `sample_count` imply (empty on the exact path), so the offsets are
// recorded with the observation without adding a field E4 §4.7 does not name.
// `observations_digest` is the SHA-256 of those lines in §5.4 merge order, so a
// whole probe pass is one comparable value.
[[nodiscard]] std::string observation_text(const Observation& obs);
[[nodiscard]] std::string sample_offsets_text(std::span<const u64> offsets);
[[nodiscard]] std::string observations_digest(std::span<const Observation> observations);

}  // namespace marp::v2
