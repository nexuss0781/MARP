// MARP v2 — E4 MEASURE — C11 PROBE (implementation).
//
// Every number here is an integer function of two things: the bytes inside the
// observation's `where` range, and the parameters the observation records.  The
// implementation is written so that this is visible in the code rather than
// asserted in a comment:
//
//   * one range reader (`RangeReader`) is the only way this file touches the
//     source; it reads exactly `[begin, end)` once and refuses anything outside
//     it;
//   * one scratch arena (`Scratch`) is reused across segments, so the probes are
//     allocation-stable and a 16 000-leaf input does not churn memory;
//   * no probe writes a boundary, a segment, or anything C10 reads;
//   * no probe consults a file name, a clock, a locale, a random device, an
//     address, or a thread count — the parallel entry point partitions *which*
//     leaf a worker measures, never *what* a measurement is;
//   * the merge is a serial sort in §5.4 order (segment begin, `ProbeKind`
//     ordinal, `param`), so completion order cannot reach the result;
//   * integers only: no `double`, no `float`, no `std::log2`, and every division
//     is the single floor of §4.2's fixed-point formula.
//
// The probes whose specification admits a choice are documented at their
// definitions: `H1`/`H2` (context convention, header reading R4), `Repeat16`
// (span, R2), `Stride` (aggregate formula, R3), `BitComplexity` (bit order and
// digest, R5).  `Period` is settled by the text (E4 §4.8, §9; R1).

#include "mapr/e4/e4_probe.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <limits>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "mapr/e1_sha256.hpp"

namespace marp::v2 {

namespace {

// E4 §4.2 requires a 128-bit intermediate for fixed-point sums; the project
// builds with `-pedantic -Werror`, so the extension type is spelled the way C10
// spells it.
#if !defined(__SIZEOF_INT128__)
#error "C11 PROBE requires a 128-bit unsigned intermediate (MARP2-E4 §4.2)"
#endif
__extension__ typedef unsigned __int128 u128;

constexpr std::size_t kReadBlock = 64u * 1024u;

// ---------------------------------------------------------------------------
// Range reader — the only door to the bytes
// ---------------------------------------------------------------------------

// Reads exactly `[begin, begin + length)` once, in fixed blocks, and keeps it.
// `span()` is that range and nothing else; every probe below iterates it.  A
// failed or short read is `Io`; a range outside the source is `Invalid` (E4 §9).
class RangeReader {
public:
    [[nodiscard]] MeasureCode open(Source& source, u64 begin, u64 length) {
        begin_ = begin;
        length_ = 0u;
        bytes_.clear();
        if (length > kMaxProbeRangeBytes) return MeasureCode::Limit;

        const std::optional<u64> size = source.size().to_u64_checked();
        if (!size.has_value()) return MeasureCode::Invalid;
        if (begin > *size) return MeasureCode::Invalid;
        if (length > *size - begin) return MeasureCode::Invalid;

        bytes_.resize(static_cast<std::size_t>(length));
        u64 pos = begin;
        u64 left = length;
        std::size_t at = 0;
        while (left > 0u) {
            const std::size_t want = static_cast<std::size_t>(std::min<u64>(left, kReadBlock));
            if (source.read(BigInt(pos), std::span<u8>(bytes_.data() + at, want)) !=
                MeasureCode::Ok) {
                bytes_.clear();
                return MeasureCode::Io;
            }
            pos += static_cast<u64>(want);
            left -= static_cast<u64>(want);
            at += want;
        }
        length_ = length;
        return MeasureCode::Ok;
    }

    [[nodiscard]] u64 begin() const noexcept { return begin_; }
    [[nodiscard]] u64 length() const noexcept { return length_; }
    [[nodiscard]] std::span<const u8> span() const noexcept {
        return std::span<const u8>(bytes_.data(), bytes_.size());
    }

private:
    std::vector<u8> bytes_;
    u64 begin_ = 0;
    u64 length_ = 0;
};

// ---------------------------------------------------------------------------
// Scratch — one arena, reused across segments
// ---------------------------------------------------------------------------

// A count table with a generation stamp, so "reset" is O(1) instead of
// O(entries) and the summation walks only the keys that were touched.
//
// Reuse across segments is a performance property, never a semantic one: a key
// whose stamp is not the current generation reads as zero before it is counted,
// so a value cannot depend on which segment ran before it (E4-I3).  The
// `touched` list is in first-touch order, which is *not* sorted — the caller
// must only use it for summation, where order cannot matter (§4.2).
class StampedCounts {
public:
    void begin(std::size_t capacity) {
        if (values_.size() < capacity) {
            values_.resize(capacity, 0u);
            stamps_.resize(capacity, 0u);
        }
        ++generation_;
        if (generation_ == 0u) {  // wrapped: start a clean generation
            std::fill(stamps_.begin(), stamps_.end(), 0u);
            generation_ = 1u;
        }
        touched_.clear();
    }

    void add(std::size_t key) {
        if (stamps_[key] != generation_) {
            stamps_[key] = generation_;
            values_[key] = 0u;
            touched_.push_back(static_cast<u32>(key));
        }
        ++values_[key];
    }

    [[nodiscard]] u128 entropy_term() const noexcept {
        u128 total = 0;
        for (const u32 key : touched_) {
            const u64 c = values_[key];
            if (c == 0u) continue;
            total += static_cast<u128>(c) * static_cast<u128>(ilog2_q24(c));
        }
        return total;
    }

    [[nodiscard]] std::size_t distinct() const noexcept { return touched_.size(); }

private:
    std::vector<u64> values_;
    std::vector<u32> stamps_;
    std::vector<u32> touched_;
    u32 generation_ = 0u;
};

// Every buffer a probe needs, allocated once per worker.
struct Scratch {
    StampedCounts joint;          // H1: 65 536 bigram counts
    StampedCounts context;        // H1: 256 context counts
    std::unordered_map<u64, u64> stride_pair_map;     // Stride: (column, a, b)
    std::unordered_map<u64, u64> stride_context_map;  // Stride: (column, a)
    std::vector<u8> plane;        // BitComplexity: one bit plane
    std::vector<u8> window;       // sampled paths: one 64 KiB window
    std::unordered_map<u64, u64> h2_context;
    std::unordered_map<u64, u64> h2_triple;
};

// ---------------------------------------------------------------------------
// §4.2 order-1 and order-2 conditional entropies
// ---------------------------------------------------------------------------
//
// Text (E4 §4.2):
//
//   H1_q24 = floor( ( Σ_c n_c·ilog2(n_c) − Σ_{c,b} n_{c,b}·ilog2(n_{c,b}) ) / N )
//   H2_q24 = floor( ( Σ_{c,b} n_{c,b}·ilog2(n_{c,b}) − Σ_{c,b,d} n_{c,b,d}·ilog2(n_{c,b,d}) ) / N )
//
// Header reading R4 fixes what the counts are: over the range's own positions,
// `n_c` is the number of positions sharing context `c`, and the joint counts are
// the (context, next byte) pairs.  So `H1` is the bigram estimator with
// `N = n - 1` and `H2` is the trigram estimator with `N = n - 2`; both are
// exactly the conditional entropy of the next byte given the context, floored
// once at the end.  `H0` (C10) is the `k = 0` member of the same family.

[[nodiscard]] inline u128 entropy_term(std::span<const u64> counts) noexcept {
    u128 total = 0;
    for (const u64 c : counts) {
        if (c == 0u) continue;
        total += static_cast<u128>(c) * static_cast<u128>(ilog2_q24(c));
    }
    return total;
}

// Sparse count table for the 2^24 trigram space: §11 requires `O(observed)`.
[[nodiscard]] inline u128 entropy_term(const std::unordered_map<u64, u64>& counts) noexcept {
    u128 total = 0;
    for (const auto& entry : counts) {
        const u64 c = entry.second;
        if (c == 0u) continue;
        total += static_cast<u128>(c) * static_cast<u128>(ilog2_q24(c));
    }
    return total;
}

[[nodiscard]] u64 h1_q24(std::span<const u8> bytes, Scratch& scratch) {
    if (bytes.size() < 2u) return 0u;
    scratch.joint.begin(1u << 16u);
    scratch.context.begin(1u << 8u);
    for (std::size_t i = 0; i + 1u < bytes.size(); ++i) {
        const std::size_t c = bytes[i];
        const std::size_t b = bytes[i + 1u];
        scratch.joint.add((c << 8u) | b);
        scratch.context.add(c);
    }
    const u128 numerator = scratch.context.entropy_term() - scratch.joint.entropy_term();
    const u64 n = static_cast<u64>(bytes.size()) - 1u;
    return static_cast<u64>(numerator / static_cast<u128>(n));
}

[[nodiscard]] u64 h2_q24(std::span<const u8> bytes, Scratch& scratch) {
    if (bytes.size() < 3u) return 0u;
    auto& context = scratch.h2_context;
    auto& triple = scratch.h2_triple;
    context.clear();
    triple.clear();
    const std::size_t n = bytes.size() - 2u;
    context.reserve(n);
    triple.reserve(n);
    for (std::size_t i = 0; i + 2u < bytes.size(); ++i) {
        const u64 c = bytes[i];
        const u64 b = bytes[i + 1u];
        const u64 d = bytes[i + 2u];
        ++context[(c << 8u) | b];
        ++triple[(c << 16u) | (b << 8u) | d];
    }
    const u128 numerator = entropy_term(context) - entropy_term(triple);
    return static_cast<u64>(numerator / static_cast<u128>(n));
}

// ---------------------------------------------------------------------------
// §4.8 Runs
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// §4.8 Repeat16
// ---------------------------------------------------------------------------

// A position counts when the same 16 bytes occurred at a strictly earlier
// position of the *same* range (header reading R2).  "At least one earlier
// occurrence" is exactly "not the first occurrence of its key", so
// `match_count = span − distinct_windows`, where `span = n − 15` and the keys are
// the exact 16 bytes: the equality of the 128-bit key *is* the exact comparison
// §4.8 asks for, so a bucket collision in the hash table cannot manufacture a
// match.
struct RepeatStats {
    u64 match_count = 0;
    u64 density_q24 = 0;
};

struct Key16 {
    u64 lo = 0;
    u64 hi = 0;
    [[nodiscard]] bool operator==(const Key16& other) const noexcept {
        return lo == other.lo && hi == other.hi;
    }
};

struct Key16Hash {
    [[nodiscard]] std::size_t operator()(const Key16& k) const noexcept {
        u64 x = k.lo ^ (k.hi * 0x9E3779B97F4A7C15ull);
        x ^= x >> 30u;
        x *= 0xBF58476D1CE4E5B9ull;
        x ^= x >> 27u;
        x *= 0x94D049BB133111EBull;
        x ^= x >> 31u;
        return static_cast<std::size_t>(x);
    }
};

[[nodiscard]] RepeatStats repeat16(std::span<const u8> bytes) {
    RepeatStats out;
    constexpr std::size_t kKey = 16u;
    if (bytes.size() < kKey) return out;
    const u64 span = static_cast<u64>(bytes.size()) - kKey + 1u;

    std::unordered_set<Key16, Key16Hash> seen;
    seen.reserve(static_cast<std::size_t>(std::min<u64>(span, 1ull << 22u)));
    for (std::size_t i = 0; i + kKey <= bytes.size(); ++i) {
        Key16 key;
        std::memcpy(&key.lo, bytes.data() + i, 8u);
        std::memcpy(&key.hi, bytes.data() + i + 8u, 8u);
        if (!seen.insert(key).second) ++out.match_count;
    }
    out.density_q24 =
        static_cast<u64>((static_cast<u128>(out.match_count) << 24u) / static_cast<u128>(span));
    return out;
}

// ---------------------------------------------------------------------------
// §4.8 Skew — the one fraction of each bit plane
// ---------------------------------------------------------------------------

// Plane 0 is the most significant bit of each byte (R5), so `Skew(param = p)` is
// the fraction of ones at bit `7 - p`, in Q24, floored.
[[nodiscard]] u64 skew_ones_q24(std::span<const u8> bytes, u32 plane) {
    if (bytes.empty()) return 0u;
    const u32 pos = 7u - plane;
    u64 ones = 0u;
    for (const u8 b : bytes) {
        if (((b >> pos) & 1u) != 0u) ++ones;
    }
    return static_cast<u64>((static_cast<u128>(ones) << 24u) / static_cast<u128>(bytes.size()));
}

// ---------------------------------------------------------------------------
// §4.8 AffineFit / QuadraticFit — exact predicates, never regressions
// ---------------------------------------------------------------------------

// `b[i] = (a + i·s) mod 256` for every `i`.  `a` is `b[0]`; `s` is forced by the
// first step, so there is no free parameter to estimate.  A one-byte range has no
// step to contradict, so it fits with `s = 0` (the smallest step, reported
// deterministically).  The empty range fits nothing.
struct AffineFit {
    bool fits = false;
    u8 a = 0;
    u8 step = 0;
};

[[nodiscard]] AffineFit affine_fit(std::span<const u8> bytes) {
    AffineFit out;
    if (bytes.empty()) return out;
    out.a = bytes[0];
    out.step = bytes.size() >= 2u ? static_cast<u8>(bytes[1] - bytes[0]) : u8{0};
    out.fits = true;
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        const unsigned want =
            (static_cast<unsigned>(out.a) + static_cast<unsigned>(i % 256u) *
                                                static_cast<unsigned>(out.step)) %
            256u;
        if (bytes[i] != static_cast<u8>(want)) {
            out.fits = false;
            break;
        }
    }
    return out;
}

// Constant second difference (mod 256) over every admissible index.  Fewer than
// three bytes have no second difference, so they do not fit; three bytes have
// exactly one and fit trivially.
struct QuadraticFit {
    bool fits = false;
    u8 d2 = 0;
};

[[nodiscard]] QuadraticFit quadratic_fit(std::span<const u8> bytes) {
    QuadraticFit out;
    if (bytes.size() < 3u) return out;
    const auto second = [&bytes](std::size_t i) -> u8 {
        return static_cast<u8>(static_cast<unsigned>(bytes[i + 2u]) +
                               (256u - ((2u * static_cast<unsigned>(bytes[i + 1u])) % 256u)) +
                               static_cast<unsigned>(bytes[i]));
    };
    out.d2 = second(0);
    out.fits = true;
    for (std::size_t i = 1; i + 2u < bytes.size(); ++i) {
        if (second(i) != out.d2) {
            out.fits = false;
            break;
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// §4.8 Stride
// ---------------------------------------------------------------------------

// Header reading R3, spelled out:
//
//   * the range is read as `s` interleaved columns, `col_j = x[j], x[j+s],
//     x[j+2s], …` for `m = floor(n/s)` blocks.  The *aggregate order-1 entropy
//     under `i mod s`* is the order-1 entropy of the merged sequence whose
//     context is `(column, previous byte)`:
//
//         H(s) = floor( ( Σ_{j,a} n_{j,a}·ilog2(n_{j,a})
//                        − Σ_{j,a,b} n_{j,a,b}·ilog2(n_{j,a,b}) ) / N(s) )
//         N(s) = s·(m − 1)
//
//     where `n_{j,a}` counts the pairs in column `j` whose first byte is `a` and
//     `n_{j,a,b}` the pairs `(a, b)` at distance `s` inside column `j`.  Summing
//     over column-conditional counts is what makes this a conditional entropy:
//     the two sums share the same key space, every column has exactly `m−1`
//     pairs, so `Σ_{j,a} n_{j,a} = Σ_{j,a,b} n_{j,a,b} = N(s)` and the value is
//     non-negative and at most 24 bits.  A *constant* column contributes
//     `n·ilog2(n)` to both sums and therefore exactly 0 — which is why a range
//     built at stride `s` reports `H(s) = 0`.
//
//     An earlier reading used pair counts that dropped the column from the key.
//     That is not a conditional entropy (its two sums have different key
//     spaces), and it can go *negative* — for a 64-byte tiled range at stride 64
//     the pair keys are more balanced than the columns.  The implementation and
//     the gate reference both use the column-conditional form; the report
//     records the discarded reading and why it was rejected (§5, R3).
//
//   * the comparison is against `H0` of the same range (C10's `h0_q24`).
//   * §4.8: "no stride is reported if the improvement is below `2^23`".  The
//     improvement is `H0 − H(s)` in Q24 and the gate value is `kStrideImproveQ24`.
//     The candidate set is scanned in ascending order and a candidate must be
//     *strictly* better than the current best, so ties choose the smallest
//     stride.  Both quantities are exact integers, so the comparison is exact.
//   * "no stride is reported" is `aux = 0` (0 is not in the set, so it cannot be
//     confused with a reported stride), with `value = H0`, the base of the
//     comparison.
struct StrideResult {
    u64 best_h_q24 = 0;
    u32 best_stride = 0;
};

[[nodiscard]] u64 stride_entropy(std::span<const u8> bytes, u64 s, Scratch& scratch) {
    const u64 n = static_cast<u64>(bytes.size());
    const u64 m = n / s;
    if (m < 2u) return 0u;

    // Sparse: at most `N(s)` distinct keys on either side, and never the
    // `256·s·256` dense table that stride 4096 would imply.
    auto& pair = scratch.stride_pair_map;
    auto& context = scratch.stride_context_map;
    pair.clear();
    context.clear();
    pair.reserve(static_cast<std::size_t>(std::min<u64>(s * (m - 1u), 1ull << 18u)));
    context.reserve(static_cast<std::size_t>(std::min<u64>(s * 256u, 1ull << 18u)));
    for (u64 j = 0; j < s; ++j) {
        for (u64 k = 0; k + 1u < m; ++k) {
            const std::size_t at = static_cast<std::size_t>(j + k * s);
            const u64 a = bytes[at];
            const u64 b = bytes[at + static_cast<std::size_t>(s)];
            ++pair[(j << 16u) | (a << 8u) | b];
            ++context[(j << 8u) | a];
        }
    }
    const u64 total = s * (m - 1u);
    const u128 numerator = entropy_term(context) - entropy_term(pair);
    return static_cast<u64>(numerator / static_cast<u128>(total));
}

// ---------------------------------------------------------------------------
// Observation construction helpers
// ---------------------------------------------------------------------------

[[nodiscard]] Observation base_observation(const Segment& where, ProbeKind kind) {
    Observation obs;
    obs.where = where;
    obs.kind = kind;
    return obs;
}

// `length > 2 MiB` is the precondition; the arithmetic is
// `floor(j·(N − 65 536) / 15)` in 128 bits, so it cannot overflow, and every
// offset is inside `[0, N − 65 536]`, i.e. a full window fits.
[[nodiscard]] std::vector<u64> sample_offsets(u64 length) {
    std::vector<u64> out;
    if (length <= kExactMaxBytes) return out;
    out.reserve(kSampleWindows);
    const u64 span = length - kSampleWindowBytes;
    for (u32 j = 0; j < kSampleWindows; ++j) {
        const u128 num = static_cast<u128>(j) * static_cast<u128>(span);
        out.push_back(static_cast<u64>(num / static_cast<u128>(kSampleWindows - 1u)));
    }
    return out;
}

// The `where` of a `Segment` as `(begin, end)`, refusing anything unaddressable
// or outside the source (E4 §9 `Invalid`).
[[nodiscard]] MeasureResult<std::pair<u64, u64>> segment_range(const Segment& segment,
                                                             Source& source) {
    const std::optional<u64> begin = segment.begin.to_u64_checked();
    const std::optional<u64> end = segment.end.to_u64_checked();
    if (!begin.has_value() || !end.has_value()) return MeasureCode::Invalid;
    if (*begin > *end) return MeasureCode::Invalid;
    const std::optional<u64> size = source.size().to_u64_checked();
    if (!size.has_value()) return MeasureCode::Invalid;
    if (*end > *size) return MeasureCode::Invalid;  // segment outside the input
    return std::pair<u64, u64>{*begin, *end};
}

// ---------------------------------------------------------------------------
// The probe set over one already-loaded range
// ---------------------------------------------------------------------------

// `bytes` is `[0, length)` of `where`.  `planes`, `strides` and `heavy` come from
// the effort (§4.10); every value below is a pure function of `bytes`, the
// segment, and those parameters.
[[nodiscard]] MeasureCode probe_range(Source& source, const Segment& where, u64 begin,
                                      const u8* bytes, u64 length, u32 planes,
                                      std::span<const u32> strides, bool heavy,
                                      Scratch& scratch, std::vector<Observation>& out) {
    const std::span<const u8> span(bytes, static_cast<std::size_t>(length));

    // H0 — order-0 entropy of the range (C10's §4.2 routine).  `aux = N`.
    {
        Observation obs = base_observation(where, ProbeKind::H0);
        obs.value = h0_q24(span);
        obs.aux = length;
        out.push_back(obs);
    }
    // H1 — order-1 conditional entropy.  `aux = N`.
    {
        Observation obs = base_observation(where, ProbeKind::H1);
        obs.value = h1_q24(span, scratch);
        obs.aux = length;
        out.push_back(obs);
    }
    // H2 — order-2 conditional entropy: exact up to 2 MiB, sampled above it with
    // 16 windows of 64 KiB whose counts are aggregated (§4.9).
    if (heavy) {
        Observation obs = base_observation(where, ProbeKind::H2);
        obs.aux = length;
        if (length <= kExactMaxBytes) {
            obs.value = h2_q24(span, scratch);
        } else {
            const std::vector<u64> offsets = sample_offsets(length);
            if (offsets.size() != kSampleWindows) return MeasureCode::Invalid;
            auto& context = scratch.h2_context;
            auto& triple = scratch.h2_triple;
            context.clear();
            triple.clear();
            if (scratch.window.size() < kSampleWindowBytes) {
                scratch.window.resize(static_cast<std::size_t>(kSampleWindowBytes));
            }
            for (const u64 off : offsets) {
                if (off + kSampleWindowBytes > length) return MeasureCode::Invalid;
                if (source.read(BigInt(begin + off),
                                std::span<u8>(scratch.window.data(),
                                              static_cast<std::size_t>(kSampleWindowBytes))) !=
                    MeasureCode::Ok) {
                    return MeasureCode::Io;
                }
                for (u64 i = 0; i + 2u < kSampleWindowBytes; ++i) {
                    const u64 c = scratch.window[static_cast<std::size_t>(i)];
                    const u64 b = scratch.window[static_cast<std::size_t>(i + 1u)];
                    const u64 d = scratch.window[static_cast<std::size_t>(i + 2u)];
                    ++context[(c << 8u) | b];
                    ++triple[(c << 16u) | (b << 8u) | d];
                }
            }
            const u64 n = static_cast<u64>(kSampleWindows) * (kSampleWindowBytes - 2u);
            const u128 numerator = entropy_term(context) - entropy_term(triple);
            obs.value = static_cast<u64>(numerator / static_cast<u128>(n));
            obs.sampled = true;
            obs.sample_count = kSampleWindows;
            obs.param = static_cast<u32>(kSampleWindowBytes);
        }
        out.push_back(obs);
    }
    // Runs — run count, longest run.  The empty range has neither.
    {
        const RunStats runs = run_stats(span);
        Observation obs = base_observation(where, ProbeKind::Runs);
        obs.value = runs.run_count;
        obs.aux = runs.max_run;
        out.push_back(obs);
    }
    // Period — the smallest `p`, reported only when the full check passes.  An
    // empty range has no pairs to violate, so `p = N = 0` is the honest answer
    // and the check is empty (§4.8's "`p = N` is reported verified").
    {
        const u64 p = smallest_period(span);
        Observation obs = base_observation(where, ProbeKind::Period);
        obs.period = BigInt(p);
        obs.verified = true;
        out.push_back(std::move(obs));
    }
    // Repeat16 — exact 16-byte keys inside the range; sampled above 2 MiB.
    // §4.10's table gives Repeat16 to effort 3-9 only, so it shares `heavy`.
    if (heavy) {
        Observation obs = base_observation(where, ProbeKind::Repeat16);
        if (length <= kExactMaxBytes) {
            const RepeatStats stats = repeat16(span);
            obs.value = stats.density_q24;
            obs.aux = stats.match_count;
        } else {
            const std::vector<u64> offsets = sample_offsets(length);
            if (offsets.size() != kSampleWindows) return MeasureCode::Invalid;
            if (scratch.window.size() < kSampleWindowBytes) {
                scratch.window.resize(static_cast<std::size_t>(kSampleWindowBytes));
            }
            u64 matches = 0;
            u64 spans = 0;
            for (const u64 off : offsets) {
                if (off + kSampleWindowBytes > length) return MeasureCode::Invalid;
                if (source.read(BigInt(begin + off),
                                std::span<u8>(scratch.window.data(),
                                              static_cast<std::size_t>(kSampleWindowBytes))) !=
                    MeasureCode::Ok) {
                    return MeasureCode::Io;
                }
                // Each window is measured on its own bytes: a 16-byte key must
                // never be assembled across the gap between two windows, because
                // §4.8 counts only windows that lie inside the same range.
                const RepeatStats stats = repeat16(std::span<const u8>(
                    scratch.window.data(), static_cast<std::size_t>(kSampleWindowBytes)));
                matches += stats.match_count;
                spans += kSampleWindowBytes - 15u;
            }
            obs.value = static_cast<u64>((static_cast<u128>(matches) << 24u) /
                                         static_cast<u128>(spans));
            obs.aux = matches;
            obs.sampled = true;
            obs.sample_count = kSampleWindows;
            obs.param = static_cast<u32>(kSampleWindowBytes);
        }
        out.push_back(obs);
    }
    // Skew — one observation per plane, `param = plane`, `aux = N`.
    for (u32 plane = 0; plane < planes; ++plane) {
        Observation obs = base_observation(where, ProbeKind::Skew);
        obs.value = skew_ones_q24(span, plane);
        obs.aux = length;
        obs.param = plane;
        out.push_back(obs);
    }
    // BitComplexity — Berlekamp–Massey per plane; `value = L`, digest = poly.
    if (scratch.plane.size() < span.size()) scratch.plane.resize(span.size(), 0u);
    for (u32 plane = 0; plane < planes; ++plane) {
        const u32 pos = 7u - plane;
        for (std::size_t i = 0; i < span.size(); ++i) {
            scratch.plane[i] = ((span[i] >> pos) & 1u) != 0u ? u8{1} : u8{0};
        }
        const BmResult bm = berlekamp_massey(
            std::span<const u8>(scratch.plane.data(), span.size()));
        Observation obs = base_observation(where, ProbeKind::BitComplexity);
        obs.value = bm.linear_complexity;
        obs.digest = bit_complexity_digest(std::span<const u64>(bm.polynomial));
        obs.param = plane;
        out.push_back(obs);
    }
    // AffineFit / QuadraticFit — exact predicates over the whole range.
    {
        const AffineFit fit = affine_fit(span);
        Observation obs = base_observation(where, ProbeKind::AffineFit);
        obs.value = fit.fits ? 1u : 0u;
        obs.aux = static_cast<u64>(fit.a) | (static_cast<u64>(fit.step) << 8u);
        obs.verified = fit.fits;
        out.push_back(obs);
    }
    {
        const QuadraticFit fit = quadratic_fit(span);
        Observation obs = base_observation(where, ProbeKind::QuadraticFit);
        obs.value = fit.fits ? 1u : 0u;
        obs.aux = fit.d2;
        obs.verified = fit.fits;
        out.push_back(obs);
    }
    // Stride — the best `s` of the effort's set when it lowers H0 by >= 2^23.
    {
        const u64 h0 = h0_q24(span);
        u64 best_h = h0;
        u32 best_s = 0u;
        u64 best_gain = 0u;
        for (const u32 s : strides) {
            // A candidate with fewer than two blocks has no pair at all: it is not
            // measured, so it cannot be "best".  (Treating its absent entropy as
            // zero would report a stride for a three-byte range.)
            if (length / s < 2u) continue;
            const u64 h = stride_entropy(span, s, scratch);
            if (h0 <= h) continue;               // cannot be an improvement
            const u64 gain = h0 - h;
            if (gain < kStrideImproveQ24) continue;  // §4.8: below 0.5 bit
            // Strictly greater, so an equal gain from a larger stride does not
            // displace the smaller one: ties choose the smallest stride.
            if (best_s == 0u || gain > best_gain) {
                best_gain = gain;
                best_h = h;
                best_s = s;
            }
        }
        Observation obs = base_observation(where, ProbeKind::Stride);
        obs.value = best_s == 0u ? h0 : best_h;
        obs.aux = static_cast<u64>(best_s);
        out.push_back(obs);
    }
    return MeasureCode::Ok;
}

// `b[i] = b[i-p]` for every `i >= p` over `bytes`; `p` in `[1, n]`.
[[nodiscard]] bool period_holds(std::span<const u8> bytes, u64 p) noexcept {
    const u64 n = static_cast<u64>(bytes.size());
    if (p == 0u || p > n) return false;
    for (u64 i = p; i < n; ++i) {
        if (bytes[static_cast<std::size_t>(i)] !=
            bytes[static_cast<std::size_t>(i - p)]) {
            return false;
        }
    }
    return true;
}

// §5.4 merge order: segment begin, then `ProbeKind` ordinal, then `param`.
[[nodiscard]] bool merge_before(const Observation& a, const Observation& b) noexcept {
    if (a.where.begin != b.where.begin) return a.where.begin < b.where.begin;
    if (a.kind != b.kind) return probe_kind_ordinal(a.kind) < probe_kind_ordinal(b.kind);
    return a.param < b.param;
}

}  // namespace

// ---------------------------------------------------------------------------
// §4.10 effort (declared in the header)
// ---------------------------------------------------------------------------

MeasureResult<u32> probe_plane_count(u8 effort) noexcept {
    if (!effort_in_domain(static_cast<u32>(effort))) return MeasureCode::Invalid;
    return effort <= 2u ? 2u : 8u;
}

MeasureResult<bool> probe_uses_heavy_probes(u8 effort) noexcept {
    if (!effort_in_domain(static_cast<u32>(effort))) return MeasureCode::Invalid;
    return effort >= 3u;
}

MeasureResult<StrideBudget> probe_stride_set(u8 effort) noexcept {
    if (!effort_in_domain(static_cast<u32>(effort))) return MeasureCode::Invalid;
    StrideBudget out;
    if (effort <= 2u) {
        // {2, 4, 8}: entries 0, 2 and 3 of `kStrideSet`, in the set's order.
        out.strides[0] = kStrideSet[0];  // 2
        out.strides[1] = kStrideSet[2];  // 4
        out.strides[2] = kStrideSet[3];  // 8
        out.count = kSmallStrideSetCount;
        return out;
    }
    for (std::size_t i = 0; i < kStrideSet.size(); ++i) out.strides[i] = kStrideSet[i];
    out.count = static_cast<u32>(kStrideSet.size());
    return out;
}

// ---------------------------------------------------------------------------
// Pinned helpers (header)
// ---------------------------------------------------------------------------

u64 smallest_period(std::span<const u8> bytes) {
    const u64 n = static_cast<u64>(bytes.size());
    if (n == 0u) return 0u;   // the empty range has no period; 0 is the "none" value
    if (n == 1u) return 1u;   // `p = N` — verified trivially (§4.8)

    // `p` must satisfy `s[i] = s[i − p]` for every `i >= p`.  For a finite string
    // the smallest such `p` is `n − border`, where `border` is the length of the
    // longest proper prefix that is also a suffix; the KMP prefix function gives
    // it in one O(n) pass.  The candidate is then verified against every byte, so
    // "verified" is a property of the bytes and not of an identity (§4.8, E4 §9).
    std::vector<u64> prefix(static_cast<std::size_t>(n), 0u);
    for (u64 i = 1; i < n; ++i) {
        u64 j = prefix[static_cast<std::size_t>(i - 1u)];
        while (j > 0u &&
               bytes[static_cast<std::size_t>(i)] != bytes[static_cast<std::size_t>(j)]) {
            j = prefix[static_cast<std::size_t>(j - 1u)];
        }
        if (bytes[static_cast<std::size_t>(i)] == bytes[static_cast<std::size_t>(j)]) ++j;
        prefix[static_cast<std::size_t>(i)] = j;
    }
    const u64 candidate = n - prefix[static_cast<std::size_t>(n - 1u)];
    if (candidate >= 1u && candidate <= n && period_holds(bytes, candidate)) {
        return candidate;
    }
    return n;  // "no nontrivial period", reported verified because the check is empty
}

BmResult berlekamp_massey(std::span<const u8> bits) {
    BmResult out;
    const std::size_t n = bits.size();
    out.polynomial.assign(1u, 1u);  // C(x) = 1
    if (n == 0u) return out;

    // The GF(2) Berlekamp–Massey recurrence, word-parallel.
    //
    //   d_i = Σ_{j=0..L} C_j · s[i−j]        (one bit)
    //   C   <- C + B·x^m                     (XOR of shifted words)
    //   if d_i = 1: (L, B, m) <- (i+1−L, old C, 1) when 2L <= i, else m += 1
    //
    // The sequence is stored *reversed* and padded: bit p of word `p/64` is
    // `s[n−1−p]` for `p < n` and 0 above.  Then
    //
    //   s[i−j] = revr[(n−1−i) + j]
    //
    // so the coefficients `C_{64k+t}` of word `k` pair with the plain 64-bit
    // field of `revr` starting at `(n−1−i) + 64k` — a word-aligned, ascending
    // read, no reversal in the inner loop.  Positions beyond `n−1` read the zero
    // padding, which is exactly `s[i−j] = 0` for `j > i`.
    //
    // Cost is `O(n·L/64)` word operations: the same exact algorithm, 64 bits at
    // a time.  No division, no modulus, no floating point.
    const std::size_t words = (n + 63u) / 64u + 2u;  // +2 words of zero padding
    std::vector<u64> revr(words, 0u);
    for (std::size_t i = 0; i < n; ++i) {
        if (bits[i] != 0u) {
            const std::size_t p = n - 1u - i;
            revr[p / 64u] |= (1ull << (p % 64u));
        }
    }

    const auto field64 = [&revr, words](std::size_t start) -> u64 {
        const std::size_t w = start / 64u;
        const u32 sh = static_cast<u32>(start % 64u);
        if (w >= words) return 0u;
        u64 lo = revr[w];
        if (sh == 0u) return lo;
        const u64 hi = (w + 1u < words) ? revr[w + 1u] : 0u;
        return (lo >> sh) | (hi << (64u - sh));
    };

    std::vector<u64> c(1u, 1u);  // C
    std::vector<u64> b(1u, 1u);  // B
    u32 l = 0u;
    std::size_t m = 1u;

    for (std::size_t i = 0; i < n; ++i) {
        const std::size_t base = n - 1u - i;
        u32 d = 0u;
        for (std::size_t k = 0; k < c.size(); ++k) {
            const u64 cw = c[k];
            if (cw == 0u) continue;
            const u64 chunk = field64(base + 64u * k);
            d ^= static_cast<u32>(__builtin_popcountll(cw & chunk) & 1);
        }
        if (d == 0u) {
            ++m;
            continue;
        }
        const std::vector<u64> t = c;
        // C <- C + B·x^m, over GF(2), word by word.
        const std::size_t word_shift = m / 64u;
        const u32 bit_shift = static_cast<u32>(m % 64u);
        if (c.size() < b.size() + word_shift + 1u) c.resize(b.size() + word_shift + 1u, 0u);
        for (std::size_t k = 0; k < b.size(); ++k) {
            const u64 lo = b[k];
            if (lo == 0u) continue;
            c[k + word_shift] ^= (lo << bit_shift);
            if (bit_shift != 0u && k + word_shift + 1u < c.size()) {
                c[k + word_shift + 1u] ^= (lo >> (64u - bit_shift));
            }
        }
        while (c.size() > 1u && c.back() == 0u) c.pop_back();
        if (2u * l <= i) {
            l = static_cast<u32>(i) + 1u - l;
            b = t;
            m = 1u;
        } else {
            ++m;
        }
    }

    out.linear_complexity = l;
    out.polynomial = std::move(c);
    return out;
}

std::array<u8, 32> bit_complexity_digest(std::span<const u64> polynomial) {
    // Little-endian rendering of the polynomial's words, with trailing zero
    // words stripped: bit `j` of the polynomial is bit `j % 8` of byte `j / 8`,
    // so the digest is a pure function of the integer the algorithm produces.
    //
    // The empty bitmap is canonical: a polynomial that is zero at every
    // coefficient (the all-zero input has `L = 0` and no terms at all) renders
    // as the empty string, so `bit_complexity_digest({})` and
    // `bit_complexity_digest({0})` are the same digest and a caller cannot get
    // two digests for one polynomial by padding differently.
    std::size_t words = polynomial.size();
    while (words > 0u && polynomial[words - 1u] == 0u) --words;
    std::vector<u8> bytes;
    bytes.reserve(words * 8u);
    for (std::size_t w = 0; w < words; ++w) {
        for (u32 k = 0; k < 8u; ++k) {
            bytes.push_back(static_cast<u8>((polynomial[w] >> (8u * k)) & 0xFFu));
        }
    }
    const auto digest = mapr::Sha256::hash(std::string_view(
        reinterpret_cast<const char*>(bytes.data()), bytes.size()));
    std::array<u8, 32> out{};
    if (!digest.ok()) return out;
    for (std::size_t i = 0; i < out.size(); ++i) out[i] = digest.value()[i];
    return out;
}

RunStats run_stats(std::span<const u8> bytes) noexcept {
    RunStats out;
    if (bytes.empty()) return out;
    out.run_count = 1u;
    out.max_run = 1u;
    u64 current = 1u;
    for (std::size_t i = 1; i < bytes.size(); ++i) {
        if (bytes[i] == bytes[i - 1u]) {
            ++current;
        } else {
            ++out.run_count;
            current = 1u;
        }
        out.max_run = std::max(out.max_run, current);
    }
    return out;
}

// ---------------------------------------------------------------------------
// probe (E4 §5.3, §8)
// ---------------------------------------------------------------------------

namespace {

// Everything one segment needs that is not a function of the bytes in `where`:
// the effort-derived parameters, and (for `ChangePoint`) the C10 tuple.
struct ProbeContext {
    u32 planes = 8;
    StrideBudget strides{};
    bool heavy = true;
    u64 evidence_begin = 0;  // the segment's begin offset, for the grid test
    std::vector<ChangeEvidence> evidence;  // ascending by `b`, from C10
};

// §4.5 inserts a change point only at an interior window boundary reached by the
// hop scan, i.e. `i = W + k·hop` with `W` bytes on both sides.  A `begin` off
// that grid cannot be a change point, so the evidence scan is unnecessary there.
[[nodiscard]] bool on_change_grid(u64 begin) noexcept {
    if (begin < kChangeWindow) return false;
    return (begin - kChangeWindow) % kChangeHop == 0u;
}

// The effort-derived parameters, and (for `ChangePoint`) the C10 tuples.
//
// The tuples are fetched once per entry point and shared read-only by every
// worker: they are C10's evidence about the input as a whole (§4.5.1), not
// something a probe derives, and re-deriving them per segment would be exactly
// the "recompute §4.5" that C11 must not do.
[[nodiscard]] MeasureResult<ProbeContext> make_context(Source& source, const Policy& policy,
                                                      u64 evidence_begin, bool need_evidence) {
    ProbeContext ctx;
    ctx.evidence_begin = evidence_begin;
    const MeasureResult<u32> planes = probe_plane_count(policy.effort);
    if (!planes.ok()) return planes.code();
    ctx.planes = planes.value();
    const MeasureResult<bool> heavy = probe_uses_heavy_probes(policy.effort);
    if (!heavy.ok()) return heavy.code();
    ctx.heavy = heavy.value();
    const MeasureResult<StrideBudget> strides = probe_stride_set(policy.effort);
    if (!strides.ok()) return strides.code();
    ctx.strides = strides.value();
    if (need_evidence) {
        // §4.5 can only insert a change point at `i = W + k·hop` (`i` must have
        // `W` bytes on both sides and the scan steps by the hop).  A segment
        // whose `begin` is not on that grid therefore cannot begin at a change
        // point, and the O(L) evidence scan is skipped.  The grid is a property
        // of the boundary rule, not of the bytes, so this changes no result: it
        // avoids work that provably cannot produce a `ChangePoint`.
        if (on_change_grid(ctx.evidence_begin)) {
            const MeasureResult<std::vector<ChangeEvidence>> ev = change_point_evidence(source);
            if (!ev.ok()) return ev.code();
            ctx.evidence = ev.value();
        }
    }
    return ctx;
}

// The `ChangePoint` observation for `segment` when its `begin` is an inserted
// change point.  The tuple is copied from C10 (E4-I13): nothing here recomputes
// §4.5 and no byte outside the recorded evidence range is read.
[[nodiscard]] std::optional<Observation> changepoint_observation(
    const Segment& segment, const std::vector<ChangeEvidence>& evidence, ChangeEvidence* out) {
    const std::optional<u64> begin = segment.begin.to_u64_checked();
    if (!begin.has_value()) return std::nullopt;
    // `evidence` is ascending by `b`; a linear scan over a few hundred entries is
    // cheaper than a map and cannot depend on a hash iteration order.
    for (const ChangeEvidence& ev : evidence) {
        if (ev.b != *begin) continue;
        Observation obs;
        obs.where = segment;
        obs.kind = ProbeKind::ChangePoint;
        // §4.8: `value = 1`, `aux = offset`.  `verified` is the tuple's own
        // §4.5.1 predicate on the recorded evidence range, not a claim about
        // `where` (E4-I13), so it is copied rather than derived from `where`.
        obs.value = ev.verified ? 1u : 0u;
        obs.aux = ev.b;
        obs.verified = ev.verified;
        if (out != nullptr) *out = ev;
        return obs;
    }
    return std::nullopt;
}

// Measures one segment with an explicit context.  `out` is replaced.
[[nodiscard]] MeasureResult<std::vector<Observation>> probe_segment(Source& source,
                                                                  const Segment& segment,
                                                                  const ProbeContext& ctx) {
    const MeasureResult<std::pair<u64, u64>> range = segment_range(segment, source);
    if (!range.ok()) return range.code();
    const u64 begin = range.value().first;
    const u64 length = range.value().second - begin;

    RangeReader reader;
    const MeasureCode opened = reader.open(source, begin, length);
    if (opened != MeasureCode::Ok) return opened;

    Scratch scratch;
    std::vector<Observation> out;
    // H0, H1, [H2], Runs, Period, Repeat16, Skew×planes, BitComplexity×planes,
    // AffineFit, QuadraticFit, Stride.
    out.reserve(8u + 2u * static_cast<std::size_t>(ctx.planes) + (ctx.heavy ? 1u : 0u));
    const MeasureCode rc = probe_range(source, segment, begin, reader.span().data(), length,
                                       ctx.planes,
                                       std::span<const u32>(ctx.strides.strides.data(),
                                                            ctx.strides.count),
                                       ctx.heavy, scratch, out);
    if (rc != MeasureCode::Ok) return rc;

    // E4-I4 / E4 §9: every reported period has passed the full byte check.  The
    // check is repeated here on the loaded bytes, so an `Observation` cannot be
    // constructed around an unverified period even if a future edit forgot to
    // call `smallest_period`.
    for (const Observation& obs : out) {
        if (obs.kind != ProbeKind::Period) continue;
        const std::optional<u64> p = obs.period.to_u64_checked();
        if (!p.has_value() || !obs.verified) return MeasureCode::Invalid;
        if (length == 0u) {
            if (*p != 0u) return MeasureCode::Invalid;
            continue;
        }
        if (*p >= 1u && *p <= length && period_holds(reader.span(), *p)) continue;
        return MeasureCode::Invalid;
    }

    // ChangePoint: consumed from C10's read-only tuple, never recomputed.
    if (!ctx.evidence.empty()) {
        ChangeEvidence ev;
        std::optional<Observation> cp = changepoint_observation(segment, ctx.evidence, &ev);
        if (cp.has_value()) out.push_back(std::move(cp).value());
    }
    return out;
}

// §5.4: segment begin offset, then `ProbeKind` ordinal, then `param`.  A
// `std::stable_sort` on this predicate is the merge: equal keys keep the order
// they arrived in, and for one segment per (kind, param) there is at most one
// observation, so the sorted list is unique regardless of arrival order.
void merge_observations(std::vector<Observation>& out) {
    std::stable_sort(out.begin(), out.end(), merge_before);
}

}  // namespace

MeasureResult<std::vector<Observation>> probe(Source& source, const Segment& segment,
                                             const Policy& policy) {
    const MeasureResult<std::pair<u64, u64>> range = segment_range(segment, source);
    if (!range.ok()) return range.code();
    MeasureResult<ProbeContext> ctx = make_context(source, policy, range.value().first, true);
    if (!ctx.ok()) return ctx.code();
    return probe_segment(source, segment, ctx.value());
}

MeasureResult<std::vector<Observation>> probe_with_evidence(
    Source& source, const Segment& segment, const Policy& policy,
    std::span<const ChangeEvidence> evidence) {
    const MeasureResult<std::pair<u64, u64>> range = segment_range(segment, source);
    if (!range.ok()) return range.code();
    // Effort parameters only; the evidence is the caller's.
    MeasureResult<ProbeContext> ctx = make_context(source, policy, range.value().first, false);
    if (!ctx.ok()) return ctx.code();
    ctx.value().evidence.assign(evidence.begin(), evidence.end());
    return probe_segment(source, segment, ctx.value());
}

MeasureResult<ChangePointRecord> probe_changepoint(Source& source, const Segment& segment,
                                                   const Policy& policy) {
    if (!effort_in_domain(static_cast<u32>(policy.effort))) return MeasureCode::Invalid;
    const MeasureResult<std::pair<u64, u64>> range = segment_range(segment, source);
    if (!range.ok()) return range.code();

    const MeasureResult<std::vector<ChangeEvidence>> evidence = change_point_evidence(source);
    if (!evidence.ok()) return evidence.code();
    ChangeEvidence ev;
    std::optional<Observation> obs = changepoint_observation(segment, evidence.value(), &ev);
    if (!obs.has_value()) return MeasureCode::Invalid;  // `begin` is not a change point
    ChangePointRecord record;
    record.observation = std::move(obs).value();
    record.evidence = ev;
    return record;
}

MeasureResult<std::vector<Observation>> probe_all(Source& source, std::span<const Segment> leaves,
                                                  const Policy& policy, u32 threads) {
    // §5.2/E4-I9: the leaves must be an exact partition, so a merged observation
    // list always describes a cover of the input and never a subset of it.
    {
        u64 expect = 0;
        for (const Segment& leaf : leaves) {
            const std::optional<u64> begin = leaf.begin.to_u64_checked();
            const std::optional<u64> end = leaf.end.to_u64_checked();
            if (!begin.has_value() || !end.has_value()) return MeasureCode::Invalid;
            if (*begin != expect || *end < *begin) return MeasureCode::Invalid;
            expect = *end;
        }
        const std::optional<u64> size = source.size().to_u64_checked();
        if (!size.has_value()) return MeasureCode::Invalid;
        if (leaves.empty() || expect != *size) return MeasureCode::Invalid;
    }

    // One context for the whole pass.  The C10 evidence is fetched at most once
    // and only when some leaf begins on the §4.5 grid; every worker shares it
    // read-only (E4-I12), so 16 000 leaves cost one evidence scan, not 16 000.
    bool any_on_grid = false;
    for (const Segment& leaf : leaves) {
        const std::optional<u64> begin = leaf.begin.to_u64_checked();
        if (begin.has_value() && on_change_grid(*begin)) {
            any_on_grid = true;
            break;
        }
    }
    MeasureResult<ProbeContext> ctx = make_context(source, policy, 0u, false);
    if (!ctx.ok()) return ctx.code();
    if (any_on_grid) {
        const MeasureResult<std::vector<ChangeEvidence>> ev = change_point_evidence(source);
        if (!ev.ok()) return ev.code();
        ctx.value().evidence = ev.value();
    }
    // `ctx` is read-only for every worker: the evidence vector is shared, and
    // `probe_segment` never mutates it (E4-I12).

    const std::size_t jobs = leaves.size();
    std::vector<std::vector<Observation>> results(jobs);
    std::vector<MeasureCode> codes(jobs, MeasureCode::Ok);

    // Read-only fan-out: every job writes its own slot, and the merge below is a
    // serial ordered concatenation, so the worker count chooses *which* leaf a
    // worker measures and never *what* a measurement is (E4-I3).
    std::atomic<std::size_t> next{0};
    auto worker = [&]() {
        for (;;) {
            const std::size_t idx = next.fetch_add(1u, std::memory_order_relaxed);
            if (idx >= jobs) return;
            const MeasureResult<std::vector<Observation>> got =
                probe_segment(source, leaves[idx], ctx.value());
            if (!got.ok()) {
                codes[idx] = got.code();
                continue;
            }
            results[idx] = got.value();
        }
    };
    const u32 fanout = threads == 0u ? 1u : threads;
    if (fanout <= 1u || jobs <= 1u) {
        worker();
    } else {
        const std::size_t count = std::min<std::size_t>(fanout, jobs);
        std::vector<std::thread> pool;
        pool.reserve(count);
        for (std::size_t t = 0; t < count; ++t) pool.emplace_back(worker);
        for (std::thread& t : pool) t.join();
    }
    for (std::size_t idx = 0; idx < jobs; ++idx) {
        if (codes[idx] != MeasureCode::Ok) return codes[idx];
    }

    std::size_t total = 0;
    for (const std::vector<Observation>& part : results) total += part.size();
    std::vector<Observation> merged;
    merged.reserve(total);
    for (std::vector<Observation>& part : results) {
        for (Observation& obs : part) merged.push_back(std::move(obs));
    }
    merge_observations(merged);
    return merged;
}

MeasureResult<BmResult> bit_complexity(Source& source, const Segment& where, u32 plane) {
    if (plane >= 8u) return MeasureCode::Invalid;
    const MeasureResult<std::pair<u64, u64>> range = segment_range(where, source);
    if (!range.ok()) return range.code();
    const u64 begin = range.value().first;
    const u64 length = range.value().second - begin;
    RangeReader reader;
    const MeasureCode opened = reader.open(source, begin, length);
    if (opened != MeasureCode::Ok) return opened;
    const std::span<const u8> span = reader.span();
    std::vector<u8> bits(span.size(), 0u);
    const u32 pos = 7u - plane;
    for (std::size_t i = 0; i < span.size(); ++i) {
        bits[i] = ((span[i] >> pos) & 1u) != 0u ? u8{1} : u8{0};
    }
    return berlekamp_massey(std::span<const u8>(bits.data(), bits.size()));
}

MeasureResult<bool> verify_period(Source& source, const Observation& obs) {
    if (obs.kind != ProbeKind::Period) return MeasureCode::Invalid;
    const MeasureResult<std::pair<u64, u64>> range = segment_range(obs.where, source);
    if (!range.ok()) return range.code();
    const u64 begin = range.value().first;
    const u64 length = range.value().second - begin;
    const std::optional<u64> p = obs.period.to_u64_checked();
    if (!p.has_value()) return MeasureCode::Invalid;
    if (length == 0u) return *p == 0u;  // the empty range's only verified period
    if (*p == 0u || *p > length) return MeasureCode::Invalid;  // a period longer than the range

    RangeReader reader;
    const MeasureCode opened = reader.open(source, begin, length);
    if (opened != MeasureCode::Ok) return opened;
    return period_holds(reader.span(), *p);
}

// ---------------------------------------------------------------------------
// Rendering (evidence only)
// ---------------------------------------------------------------------------

std::string sample_offsets_text(std::span<const u64> offsets) {
    std::string out;
    out.reserve(offsets.size() * 8u);
    for (std::size_t i = 0; i < offsets.size(); ++i) {
        if (i != 0u) out += ',';
        out += std::to_string(offsets[i]);
    }
    return out;
}

namespace {

[[nodiscard]] std::string hex32(const std::array<u8, 32>& digest) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64u);
    for (const u8 b : digest) {
        out.push_back(kHex[(b >> 4u) & 0x0Fu]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

}  // namespace

std::string observation_text(const Observation& obs) {
    std::string out;
    out.reserve(200u);
    out += "kind=";
    out += probe_kind_name(obs.kind);
    out += ";begin=";
    out += obs.where.begin.to_decimal();
    out += ";end=";
    out += obs.where.end.to_decimal();
    out += ";depth=";
    out += std::to_string(obs.where.depth);
    out += ";level=";
    out += std::to_string(static_cast<unsigned>(obs.where.level));
    out += ";value=";
    out += std::to_string(obs.value);
    out += ";aux=";
    out += std::to_string(obs.aux);
    out += ";period=";
    out += obs.period.to_decimal();
    out += ";digest=";
    out += hex32(obs.digest);
    out += ";verified=";
    out += obs.verified ? "1" : "0";
    out += ";sampled=";
    out += obs.sampled ? "1" : "0";
    out += ";sample_count=";
    out += std::to_string(obs.sample_count);
    out += ";param=";
    out += std::to_string(obs.param);
    out += ";sample=";
    if (obs.sampled) {
        const std::optional<u64> begin = obs.where.begin.to_u64_checked();
        const std::optional<u64> end = obs.where.end.to_u64_checked();
        if (begin.has_value() && end.has_value() && *end >= *begin) {
            out += sample_offsets_text(sample_offsets(*end - *begin));
        }
    }
    return out;
}

std::string observations_digest(std::span<const Observation> observations) {
    std::string text;
    text.reserve(observations.size() * 220u);
    for (std::size_t i = 0; i < observations.size(); ++i) {
        if (i != 0u) text += '\n';
        text += observation_text(observations[i]);
    }
    const auto digest = mapr::Sha256::hash(text);
    if (!digest.ok()) return "err";
    return hex32(digest.value());
}

}  // namespace marp::v2
