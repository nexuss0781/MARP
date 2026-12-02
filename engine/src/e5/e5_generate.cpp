// MARP v2 — E5 STRUCTURE — C14 GENERATE — implementation.
//
// Normative sources:
//   SPECS/COMPONENTS/e5-structure/SPECS.md §4.1–4.6, §5.3, §5.5–5.6, §6, §8, §9
//   SPECS/SPECS-V2.md §3.5 (LFSR), §3.6 (predictors)
//
// Readings recorded in REPORT/E5/C14-GENERATE-REPORT.md §5:
//
//   R1  A trial is one catalogue search for one range, and it consumes one
//       `generator_trials` unit before it runs (E5 §4.3).  Trials run in family
//       order 0, 1, 2, 3, 4, 5; inside a family the order is the catalogue
//       order (tile child variants in catalogue order, pinned pairs in
//       catalogue order, `(param, pid)` for the predictor set, grammar
//       candidates in C12's sorted order).  Exhaustion stops the source and
//       returns the candidates already verified (E5 §5.6).
//   R2  The E4 period is `smallest_period` re-checked by `verify_period`; a
//       reading E4 does not verify proposes nothing.  `p == n` proposes nothing
//       (§5.3 requires `p < n`).
//   R3  The tile child is `Atom(tile)`, or the tile's own closed-catalogue
//       generator (`Zero`, `Affine`, `Lfsr`) when the tile is itself
//       structured (§5.3 "Repeat(child, q, r) when the tile is itself
//       structured").  A `Predictor` child is not proposed: it is a residual
//       wrapper, and the whole-range `Predictor` is family 4's candidate.  An
//       `Lfsr` child is proposed only for a tile of more than 64 bits, because
//       any sequence of at most 64 bits is an LFSR sequence.  A period with
//       `q < 2` (`p > n/2`) proposes nothing: §5.3's candidate is a `Repeat`
//       and E2 C5 forbids `Repeat` with `q < 2`.
//   R4  LFSR synthesis runs E4's Berlekamp–Massey over the MSB-first bit
//       sequence.  A windowed prefix pass rejects a range whose complexity
//       already exceeds 64: the linear-complexity profile is non-decreasing, so
//       the window is an exact proof and never an approximation.  The accept
//       path always runs the full pass and then the exact expansion.
//   R5  `(conn, init)` from the recurrence: with `C(x) = 1 + Σ c_k x^k` of
//       degree `L <= 64`, the E2 generator emits `s_i = Σ_k conn_{64-k}·s_{i-k}`,
//       so `conn_{64-k} = c_k`; the state is the last 64 emitted bits, so the
//       `L` pre-history bits that the recurrence forces are solved backwards
//       (unit diagonal, `c_L = 1`) and the bits the recurrence cannot observe
//       are zero.  The result is verified by expansion like any candidate.
//   R6  Above 64 KiB only the pinned catalogue is tried, each pair through
//       E2's jump-ahead at the segment's byte offset (§5.3).  A pair with
//       `init == 0` is skipped: it denotes `Zero(n)`, which family 0 proposes.
//   R7  `Affine` with `step == 0` proposes nothing: E2 C10 forbids the node and
//       `canon` rewrites it to `Zero(n)` or `Repeat(Atom{start}, n, 0)`, which
//       families 0 and 1 already propose.  The reading is still recorded.
//   R8  Family 4 uses C13's closed `(pid, param)` set and C13's residual
//       formulas, so a range yields the same predictor fragments from both
//       sub-components.
//   R9  Family 5 re-tags the C12 candidates whose root is `Concat` or `Repeat`
//       to `Generator`/5 and re-verifies each through the shared predicate.
//       C12 induces phrase offsets relative to the range it is given, so it is
//       run on a zero-based view of the range's bytes and every returned range
//       is shifted by the segment begin before re-verification; a candidate can
//       then never leave the requested segment.  C12 keeps its own witness;
//       only origin, family, and the range offset change.
//   R10 `witness.sha256` is SHA-256 of the witness byte ranges `A || B`
//       (C13 R7); for family 4 it is `residual || B`, also C13's rule.  A
//       generator has no reference range, so `a_begin` is zero except for
//       family 1, whose `A` is the first tile occurrence, and family 5, which
//       inherits C12's witness (`a_begin == b_begin`).  `morph` is always zero;
//       `param` is the predictor parameter for family 4, the inherited C12 rule
//       id for family 5, and zero otherwise, because every other generator
//       parameter is a fragment field.  `est_bits` is zero: E5 defines no
//       estimator.

#include "mapr/e5/e5_generate.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "mapr/e1_sha256.hpp"
#include "mapr/e2/e2_canon.hpp"
#include "mapr/e2/e2_dag.hpp"
#include "mapr/e2/e2_term.hpp"
#include "mapr/e4/e4_probe.hpp"
#include "mapr/e5/e5_grammar.hpp"

namespace marp::v2 {
namespace {

using Bytes = std::vector<u8>;

constexpr u32 kNone = 0xFFFF'FFFFu;
constexpr u32 kMaxStrideParam = 65536u;
constexpr u32 kMaxDenseStride = 64u;

// The exact window of the complexity screen: 4096 bits (512 bytes).
constexpr u64 kLfsrScreenBits = 4096u;

// A tile of at most 8 bytes (64 bits) is never given an LFSR child.
constexpr u64 kLfsrMinTileBytes = 8u;

constexpr std::array<PinnedLfsr, 9> kPinnedLfsr = {{
    // SPECS-V2 §3.5 — the F07 stream.
    {0xD800000000000000ull, 0x4D41525048314637ull},
    // E2 §12.3 L-KAT, verbatim and in order.
    {0x0000000000000001ull, 0x0000000000000000ull},
    {0x0000000000200003ull, 0x0000000000000001ull},
    {0x00000000D0080004ull, 0xDEADBEEFCAFEF00Dull},
    {0x8000000000000001ull, 0x0123456789ABCDEFull},
    {0xD80000000000000Dull, 0xFEDCBA9876543210ull},
    {0x000000000000001Bull, 0xCAFEBABE12345678ull},
    {0xA5A5A5A5A5A5A5A5ull, 0x5A5A5A5A5A5A5A5Aull},
    {0xFFFFFFFFFFFFFFFFull, 0xFFFFFFFFFFFFFFFFull},
}};

// ---------------------------------------------------------------------------
// Small exact helpers
// ---------------------------------------------------------------------------

[[nodiscard]] bool less_bytes(const std::array<u8, 32>& a,
                              const std::array<u8, 32>& b) noexcept {
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (a[i] != b[i]) return a[i] < b[i];
    }
    return false;
}

// SHA-256 of the witness inputs `A || B` (C13 R7).
[[nodiscard]] std::array<u8, 32> witness_digest(std::span<const u8> a,
                                                std::span<const u8> b) {
    mapr::Sha256 ctx;
    if (!a.empty()) {
        const std::string_view av(reinterpret_cast<const char*>(a.data()), a.size());
        if (ctx.update(av) != mapr::ErrCode::Ok) return {};
    }
    if (!b.empty()) {
        const std::string_view bv(reinterpret_cast<const char*>(b.data()), b.size());
        if (ctx.update(bv) != mapr::ErrCode::Ok) return {};
    }
    const auto digest = ctx.finish();
    if (!digest.ok()) return {};
    return digest.value();
}

[[nodiscard]] bool read_range(Source& source, u64 begin, u64 length, Bytes& out) {
    out.assign(static_cast<std::size_t>(length), 0u);
    if (length == 0u) return true;
    return source.read(BigInt(begin), std::span<u8>(out.data(), out.size())) ==
           MeasureCode::Ok;
}

[[nodiscard]] bool all_zero(std::span<const u8> bytes) noexcept {
    for (const u8 b : bytes) {
        if (b != 0u) return false;
    }
    return true;
}

// The E4 §4.8 `AffineFit` predicate: `b[i] = (a + i·s) mod 256` for every `i`,
// with `a = b[0]` and `s` forced by the first step.  See the header note and
// report R-reading: E4 exposes this only through the full probe set.
struct AffineReading {
    bool fits = false;
    u8 start = 0;
    u8 step = 0;
};

[[nodiscard]] AffineReading affine_reading(std::span<const u8> bytes) noexcept {
    AffineReading out;
    if (bytes.empty()) return out;
    out.start = bytes[0];
    out.step = bytes.size() >= 2u ? static_cast<u8>(bytes[1] - bytes[0]) : u8{0};
    out.fits = true;
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        const unsigned want =
            (static_cast<unsigned>(out.start) +
             static_cast<unsigned>(i % 256u) * static_cast<unsigned>(out.step)) %
            256u;
        if (bytes[i] != static_cast<u8>(want)) {
            out.fits = false;
            break;
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// E2 fragment construction
// ---------------------------------------------------------------------------

class FragmentBuilder {
public:
    FragmentBuilder() = default;

    // `Atom` up to `kAtomMax`, otherwise a `Concat` of `kAtomMax` atoms.
    u32 bytes_node(std::span<const u8> bytes) {
        if (bytes.empty()) return kNone;
        if (bytes.size() <= kAtomMax) return atom_node(bytes);
        std::vector<u32> children;
        std::size_t offset = 0;
        while (offset < bytes.size()) {
            const std::size_t take =
                std::min<std::size_t>(bytes.size() - offset, kAtomMax);
            const u32 child = atom_node(bytes.subspan(offset, take));
            if (child == kNone) return kNone;
            children.push_back(child);
            offset += take;
        }
        if (children.size() == 1u) return children.front();
        Node cat;
        cat.kind = Kind::Concat;
        cat.args = std::move(children);
        return add(cat);
    }

    u32 zero_node(u64 n) {
        Node node;
        node.kind = Kind::Zero;
        node.a = BigInt(n);
        return add(node);
    }

    u32 repeat_node(u32 child, u64 q, u64 r) {
        if (child == kNone) return kNone;
        Node node;
        node.kind = Kind::Repeat;
        node.args = {child};
        node.a = BigInt(q);
        node.b = BigInt(r);
        return add(node);
    }

    u32 lfsr_node(u64 conn, u64 init, u64 n) {
        Node node;
        node.kind = Kind::Lfsr;
        node.a = BigInt(n);
        node.lfsr_conn = conn;
        node.lfsr_init = init;
        return add(node);
    }

    u32 affine_node(u8 start, u8 step, u64 n) {
        Node node;
        node.kind = Kind::Affine;
        node.a = BigInt(n);
        node.affine_start = start;
        node.affine_step = step;
        return add(node);
    }

    u32 predictor_node(u32 child, u8 pid, u32 param) {
        if (child == kNone) return kNone;
        Node node;
        node.kind = Kind::Predictor;
        node.args = {child};
        node.predictor_id = pid;
        node.predictor_param = param;
        return add(node);
    }

    Result<Ir> finish(u32 root) { return std::move(dag_).finish(root); }

private:
    u32 atom_node(std::span<const u8> bytes) {
        const auto atom = dag_.add_atom(bytes);
        if (!atom.ok()) return kNone;
        Node node;
        node.kind = Kind::Atom;
        node.a = BigInt(static_cast<u64>(atom.value()));
        return add(node);
    }

    u32 add(Node& node) {
        const auto added = dag_.add_node(node);
        return added.ok() ? added.value() : kNone;
    }

    Dag dag_;
};

// ---------------------------------------------------------------------------
// Predictor catalogue (C13 R5/R8 — the same closed set and residual formulas)
// ---------------------------------------------------------------------------

[[nodiscard]] std::vector<std::pair<u8, u32>> predictor_params(u64 length) {
    std::vector<std::pair<u8, u32>> params;
    params.emplace_back(0u, 0u);
    params.emplace_back(1u, 0u);
    params.emplace_back(2u, 0u);
    std::vector<u32> strides;
    const u32 limit =
        static_cast<u32>(std::min<u64>(length, static_cast<u64>(kMaxStrideParam)));
    for (u32 s = 1u; s <= limit && s <= kMaxDenseStride; ++s) strides.push_back(s);
    for (u32 s = 128u; s <= limit; s = (s <= limit / 2u) ? s * 2u : limit + 1u) {
        strides.push_back(s);
    }
    if (limit > kMaxDenseStride &&
        std::find(strides.begin(), strides.end(), limit) == strides.end()) {
        strides.push_back(limit);
    }
    std::sort(strides.begin(), strides.end());
    strides.erase(std::unique(strides.begin(), strides.end()), strides.end());
    for (const u32 s : strides) {
        params.emplace_back(3u, s);
        params.emplace_back(4u, s);
    }
    std::sort(params.begin(), params.end(), [](const auto& x, const auto& y) {
        if (x.second != y.second) return x.second < y.second;
        return x.first < y.first;
    });
    return params;
}

[[nodiscard]] bool predictor_residual(u8 pid, u32 param, const Bytes& b,
                                      Bytes& residual) {
    const std::size_t n = b.size();
    residual.assign(n, 0u);
    if (n == 0u) return false;
    switch (pid) {
        case 0:  // DELTA8
            residual[0] = b[0];
            for (std::size_t i = 1; i < n; ++i) {
                residual[i] = static_cast<u8>((b[i] - b[i - 1]) & 0xFFu);
            }
            break;
        case 1:  // XOR8
            residual[0] = b[0];
            for (std::size_t i = 1; i < n; ++i) {
                residual[i] = static_cast<u8>(b[i] ^ b[i - 1]);
            }
            break;
        case 2:  // LINEAR2 (E2's literal semantics: residual ignored after i=1)
            residual[0] = b[0];
            if (n > 1u) residual[1] = b[1];
            for (std::size_t i = 2; i < n; ++i) {
                residual[i] = static_cast<u8>(
                    (b[i] - 2u * b[i - 1] + b[i - 2]) & 0xFFu);
            }
            break;
        case 3:  // STRIDE_XOR
        case 4:  // STRIDE_DELTA
            if (param == 0u) return false;
            for (std::size_t i = 0; i < n; ++i) {
                const u8 previous =
                    (i < static_cast<std::size_t>(param)) ? 0u : b[i - param];
                residual[i] = (pid == 3u)
                                  ? static_cast<u8>(b[i] ^ previous)
                                  : static_cast<u8>((b[i] - previous) & 0xFFu);
            }
            break;
        default:
            return false;
    }
    Bytes reconstructed(n, 0u);
    if (!apply_predictor_to_buffer(pid, param, std::span<const u8>(residual),
                                   std::span<u8>(reconstructed))
             .ok()) {
        return false;
    }
    return reconstructed == b;
}

// ---------------------------------------------------------------------------
// LFSR synthesis (report R4, R5)
// ---------------------------------------------------------------------------

// The MSB-first bit sequence of the range: bit `i` of byte `j` is
// `(b[j] >> (7 - i)) & 1`, the order E2's `lfsr_next_byte` packs.
[[nodiscard]] Bytes msb_first_bits(std::span<const u8> bytes) {
    Bytes bits(bytes.size() * 8u, 0u);
    for (std::size_t j = 0; j < bytes.size(); ++j) {
        for (u32 i = 0; i < 8u; ++i) {
            bits[j * 8u + i] = static_cast<u8>((bytes[j] >> (7u - i)) & 1u);
        }
    }
    return bits;
}

[[nodiscard]] bool poly_bit(const std::vector<u64>& poly, u32 k) noexcept {
    const std::size_t w = k / 64u;
    if (w >= poly.size()) return false;
    return ((poly[w] >> (k % 64u)) & 1u) != 0u;
}

struct LfsrSynthesis {
    bool ok = false;
    u64 conn = 0;
    u64 init = 0;
    u32 complexity = 0;
};

// `conn` and `init` of the E2 generator for a bit sequence whose minimal
// connection polynomial is `bm.polynomial` of degree `L`.
//
//   E2 emits `s_i = parity(state_i & conn)` and shifts the emitted bit into the
//   top of the state, so `state_i` bit `j` is `s_{i-64+j}` and
//   `s_i = Σ_{k=1..64} conn_{64-k}·s_{i-k}`.  Hence `conn_{64-k} = c_k`.
//
//   The first `L` outputs involve `L` pre-history bits `t_{-1}..t_{-L}`, one per
//   equation `i = L-1 … 0`, each with coefficient `c_L = 1`: the system is
//   triangular with a unit diagonal.  The pre-history bit `t_{-k}` is state bit
//   `64-k` (state bit `j` is `s_{j-64}` at `i = 0`), so the solved bits are the
//   top `L` bits of `init`.  Bits `0..63-L` multiply `conn_j = 0` (`j < 64 - L`)
//   and cannot be observed; they are zero.
[[nodiscard]] LfsrSynthesis synthesise_lfsr(std::span<const u8> bits, const BmResult& bm) {
    LfsrSynthesis out;
    const u32 l = bm.linear_complexity;
    if (l == 0u || l > kLfsrMaxComplexity) return out;
    if (bits.size() < static_cast<std::size_t>(l)) return out;

    u64 conn = 0;
    for (u32 k = 1u; k <= l; ++k) {
        if (poly_bit(bm.polynomial, k)) conn |= (u64{1} << (64u - k));
    }
    if (conn == 0u) return out;

    std::array<u8, 64> pre{};  // pre[j] = t_{j-l}, so pre[l-1] = t_{-1}
    for (u32 i = l; i-- > 0u;) {
        u8 acc = static_cast<u8>(bits[i] & 1u);
        for (u32 k = 1u; k <= i; ++k) {
            if (poly_bit(bm.polynomial, k) && (bits[i - k] & 1u) != 0u) {
                acc = static_cast<u8>(acc ^ 1u);
            }
        }
        for (u32 k = i + 1u; k < l; ++k) {
            if (poly_bit(bm.polynomial, k) && pre[i - k + l] != 0u) {
                acc = static_cast<u8>(acc ^ 1u);
            }
        }
        pre[i] = acc;
    }

    // `t_{-k}` is state bit `64-k`; `pre[j] = t_{j-l}` with `k = l - j`.
    u64 init = 0;
    for (u32 j = 0; j < l; ++j) {
        if (pre[j] != 0u) init |= (u64{1} << (64u - (l - j)));
    }

    out.ok = true;
    out.conn = conn;
    out.init = init;
    out.complexity = l;
    return out;
}

// ---------------------------------------------------------------------------
// Candidate ordering (E5 §4.4) — the C12/C13 total key
// ---------------------------------------------------------------------------

[[nodiscard]] bool candidate_less(const Candidate& a, const Candidate& b) {
    if (a.where.begin != b.where.begin) return a.where.begin < b.where.begin;
    if (a.where.end != b.where.end) return a.where.end < b.where.end;
    if (a.origin != b.origin) {
        return static_cast<u8>(a.origin) < static_cast<u8>(b.origin);
    }
    if (a.family != b.family) return a.family < b.family;
    const std::string ka = canonical_key(a.fragment, a.fragment.root);
    const std::string kb = canonical_key(b.fragment, b.fragment.root);
    if (ka != kb) return ka < kb;
    return less_bytes(a.witness.sha256, b.witness.sha256);
}

[[nodiscard]] bool candidate_same_key(const Candidate& a, const Candidate& b) {
    return a.where.begin == b.where.begin && a.where.end == b.where.end &&
           a.origin == b.origin && a.family == b.family &&
           canonical_key(a.fragment, a.fragment.root) ==
               canonical_key(b.fragment, b.fragment.root) &&
           a.witness.sha256 == b.witness.sha256;
}

// ---------------------------------------------------------------------------
// Search driver
// ---------------------------------------------------------------------------

struct Search {
    Search(Source& s, const Segment& seg, const Budget& bud, GeneratorStats& st)
        : source(s), segment(seg), budget(bud), stats(st) {}

    Source& source;
    const Segment& segment;
    const Budget& budget;
    GeneratorStats& stats;
    u64 b_begin = 0;
    u64 length = 0;
    Bytes b_bytes;
    std::vector<Candidate> candidates;
    bool stopped = false;
    bool io_failed = false;

    [[nodiscard]] std::span<const u8> span() const noexcept {
        return std::span<const u8>(b_bytes.data(), b_bytes.size());
    }

    // One unit is consumed before the trial runs (E5 §4.3).
    bool consume(u64 family) {
        if (stats.trials >= budget.generator_trials) {
            stats.budget_exhausted = true;
            stopped = true;
            return false;
        }
        ++stats.trials;
        ++stats.family_trials[family];
        return true;
    }

    void drop(u64 family) {
        ++stats.dropped_candidates;
        ++stats.family_dropped[family];
    }

    void note(const char* text) { stats.notes.emplace_back(text); }

    // Finish, canonicalise, and verify one proposed candidate.  A candidate
    // that fails anywhere is dropped and counted, never returned (E5 §5.5).
    bool emit(u64 family, FragmentBuilder& builder, u32 root, u64 a_begin, u32 param,
              const std::array<u8, 32>& digest) {
        if (root == kNone) {
            drop(family);
            return false;
        }
        auto finished = builder.finish(root);
        if (!finished.ok()) {
            drop(family);
            return false;
        }
        auto canonical = canon(std::move(finished).value());
        if (!canonical.ok()) {
            drop(family);
            return false;
        }
        Candidate candidate;
        candidate.where = segment;
        candidate.where.begin = BigInt(b_begin);
        candidate.where.end = BigInt(b_begin + length);
        candidate.fragment = std::move(canonical).value();
        candidate.origin = Origin::Generator;
        candidate.family = static_cast<u8>(family);
        candidate.witness.a_begin = BigInt(a_begin);
        candidate.witness.b_begin = BigInt(b_begin);
        candidate.witness.len = BigInt(length);
        candidate.witness.morph = 0u;
        candidate.witness.param = param;
        candidate.witness.sha256 = digest;
        candidate.verified = false;
        candidate.est_bits = 0u;

        const auto verdict = verify_candidate(source, candidate);
        if (!verdict.ok() || !verdict.value()) {
            drop(family);
            return false;
        }
        candidate.verified = true;
        candidates.push_back(std::move(candidate));
        ++stats.family_candidates[family];
        return true;
    }

    // --- family 0: Zero ----------------------------------------------------
    void run_zero_family() {
        if (stopped) return;
        if (!consume(0u)) return;
        if (!all_zero(span())) {
            note("family 0: range is not all zero");
            return;
        }
        FragmentBuilder builder;
        const u32 root = builder.zero_node(length);
        (void)emit(0u, builder, root, 0u, 0u,
                   witness_digest(std::span<const u8>{}, span()));
    }

    // --- family 1: periodic tile -------------------------------------------
    void run_periodic_family() {
        if (stopped) return;
        if (!consume(1u)) return;

        // E4 reading, then E4's own full re-read verification.
        const u64 p = smallest_period(span());
        stats.e4_period_reads += 1u;
        stats.period = p;
        Observation obs;
        obs.where = segment;
        obs.kind = ProbeKind::Period;
        obs.period = BigInt(p);
        obs.verified = true;
        const MeasureResult<bool> verdict = verify_period(source, obs);
        stats.period_verified = verdict.ok() && verdict.value();
        if (!stats.period_verified) {
            note("family 1: E4 verify_period rejected the period reading");
            return;
        }
        if (p == 0u || p >= length) {
            note("family 1: minimal period p = n; no periodic candidate");
            return;
        }

        const u64 q = length / p;
        const u64 r = length % p;
        if (q < 2u) {
            note("family 1: minimal period p exceeds n / 2 (q < 2); E2 C5 forbids "
                 "Repeat with q < 2, so no periodic candidate");
            return;
        }
        const std::span<const u8> tile = span().first(static_cast<std::size_t>(p));
        const std::array<u8, 32> digest = witness_digest(tile, span());

        {
            FragmentBuilder builder;
            const u32 child = builder.bytes_node(tile);
            const u32 root = builder.repeat_node(child, q, r);
            (void)emit(1u, builder, root, b_begin, 0u, digest);
        }

        // Structured tile children (R3): Zero, Affine, Lfsr.
        const bool tile_zero = all_zero(tile);
        if (tile_zero) {
            if (!consume(1u)) return;
            FragmentBuilder builder;
            const u32 child = builder.zero_node(p);
            const u32 root = builder.repeat_node(child, q, r);
            (void)emit(1u, builder, root, b_begin, 0u, digest);
        }
        const AffineReading fit = affine_reading(tile);
        if (fit.fits && fit.step != 0u) {
            if (!consume(1u)) return;
            FragmentBuilder builder;
            const u32 child = builder.affine_node(fit.start, fit.step, p);
            const u32 root = builder.repeat_node(child, q, r);
            (void)emit(1u, builder, root, b_begin, 0u, digest);
        }
        // An LFSR child is proposed only for a tile of more than 64 bits: any
        // sequence of at most 64 bits is an LFSR sequence, so the description
        // would carry no structure beyond the tile's own bytes.
        if (!tile_zero && p > kLfsrMinTileBytes && p <= kLfsrSynthesisMaxBytes) {
            if (!consume(1u)) return;
            const Bytes bits = msb_first_bits(tile);
            const BmResult bm =
                berlekamp_massey(std::span<const u8>(bits.data(), bits.size()));
            const LfsrSynthesis syn =
                synthesise_lfsr(std::span<const u8>(bits.data(), bits.size()), bm);
            if (!syn.ok) {
                note("family 1: tile is not an LFSR stream of complexity 1..64");
            } else {
                FragmentBuilder builder;
                const u32 child = builder.lfsr_node(syn.conn, syn.init, p);
                const u32 root = builder.repeat_node(child, q, r);
                (void)emit(1u, builder, root, b_begin, 0u, digest);
            }
        }
    }

    // --- family 2: Lfsr ----------------------------------------------------
    void run_lfsr_family() {
        if (stopped) return;
        if (length <= kLfsrSynthesisMaxBytes) {
            if (!consume(2u)) return;
            const Bytes bits = msb_first_bits(span());
            const std::size_t total = bits.size();
            const std::size_t window =
                std::min<std::size_t>(total, static_cast<std::size_t>(kLfsrScreenBits));

            // Exact screen: the linear-complexity profile is non-decreasing, so
            // a window above 64 proves the whole sequence is above 64.
            BmResult bm = berlekamp_massey(std::span<const u8>(bits.data(), window));
            stats.lfsr_bm_runs += 1u;
            if (bm.linear_complexity > kLfsrMaxComplexity) {
                stats.lfsr_screen_rejects += 1u;
                note("family 2: windowed linear complexity above 64; the range is "
                     "not an LFSR stream of complexity at most 64");
                return;
            }
            if (window < total) {
                bm = berlekamp_massey(std::span<const u8>(bits.data(), total));
                stats.lfsr_bm_runs += 1u;
            }
            stats.lfsr_complexity = bm.linear_complexity;
            if (bm.linear_complexity > kLfsrMaxComplexity) {
                stats.lfsr_complexity_rejects += 1u;
                note("family 2: full-range linear complexity above 64");
                return;
            }
            if (bm.linear_complexity == 0u) {
                note("family 2: the all-zero bit sequence is family 0's Zero(n)");
                return;
            }
            const LfsrSynthesis syn =
                synthesise_lfsr(std::span<const u8>(bits.data(), total), bm);
            if (!syn.ok) {
                stats.lfsr_solve_failures += 1u;
                note("family 2: no E2 state realises the recurrence");
                return;
            }
            FragmentBuilder builder;
            const u32 root = builder.lfsr_node(syn.conn, syn.init, length);
            (void)emit(2u, builder, root, 0u, 0u,
                       witness_digest(std::span<const u8>{}, span()));
            return;
        }

        note("family 2: range above the 64 KiB synthesis bound; pinned catalogue only");
        for (const PinnedLfsr& pair : pinned_lfsr_catalogue()) {
            if (stopped) return;
            if (pair.init == 0u) {
                note("family 2: pinned pair with init 0 denotes Zero(n) and is skipped");
                continue;
            }
            if (!consume(2u)) return;
            stats.pinned_trials += 1u;
            const Result<u64> state =
                lfsr_state_at_byte_offset(pair.conn, pair.init, BigInt(b_begin));
            if (!state.ok()) {
                note("family 2: E2 jump-ahead failed for a pinned pair");
                drop(2u);
                continue;
            }
            stats.lfsr_jump_ahead += 1u;
            FragmentBuilder builder;
            const u32 root = builder.lfsr_node(pair.conn, state.value(), length);
            (void)emit(2u, builder, root, 0u, 0u,
                       witness_digest(std::span<const u8>{}, span()));
        }
    }

    // --- family 3: Affine --------------------------------------------------
    void run_affine_family() {
        if (stopped) return;
        if (!consume(3u)) return;
        const AffineReading fit = affine_reading(span());
        stats.affine_proposed = fit.fits;
        stats.affine_start = fit.start;
        stats.affine_step = fit.step;
        if (!fit.fits) {
            note("family 3: range is not affine");
            return;
        }
        if (fit.step == 0u) {
            note("family 3: step 0 is not a canonical Affine node (E2 C10); the "
                 "constant run is family 0 or family 1");
            return;
        }
        FragmentBuilder builder;
        const u32 root = builder.affine_node(fit.start, fit.step, length);
        (void)emit(3u, builder, root, 0u, 0u,
                   witness_digest(std::span<const u8>{}, span()));
    }

    // --- family 4: Predictor -----------------------------------------------
    void run_predictor_family() {
        if (stopped) return;
        for (const auto& [pid, param] : predictor_params(length)) {
            if (!consume(4u)) return;
            Bytes residual;
            if (!predictor_residual(pid, param, b_bytes, residual)) {
                drop(4u);
                continue;
            }
            FragmentBuilder builder;
            const u32 child =
                builder.bytes_node(std::span<const u8>(residual.data(), residual.size()));
            const u32 root = builder.predictor_node(child, pid, param);
            const std::array<u8, 32> digest = witness_digest(
                std::span<const u8>(residual.data(), residual.size()), span());
            (void)emit(4u, builder, root, 0u, param, digest);
        }
    }

    // --- family 5: grammar stream ------------------------------------------
    void run_grammar_family() {
        if (stopped) return;
        if (stats.trials >= budget.generator_trials) {
            stats.budget_exhausted = true;
            stopped = true;
            return;
        }
        GrammarStats grammar_stats;
        // C12's phrase offsets are relative to the range it is given, so it
        // runs on a zero-based view of the bytes already read for this range
        // (R9).  The view is read-only and never outlives this call.
        SpanSource view{std::span<const u8>(b_bytes.data(), b_bytes.size())};
        const Segment local{BigInt(0), BigInt(length), segment.depth, segment.level};
        const E5Result<std::vector<Candidate>> got =
            induce(view, local, budget, grammar_stats);
        if (!got.ok()) {
            if (got.code() == MeasureCode::Io) {
                io_failed = true;
                stopped = true;
                return;
            }
            note("family 5: C12 induction returned no candidate set for this range");
            return;
        }
        const BigInt shift(b_begin);
        for (const Candidate& from : got.value()) {
            if (from.fragment.nodes.empty() ||
                from.fragment.root >= from.fragment.nodes.size()) {
                continue;
            }
            const Kind root_kind = from.fragment.nodes[from.fragment.root].kind;
            if (root_kind != Kind::Concat && root_kind != Kind::Repeat) continue;
            if (!consume(5u)) return;
            Candidate candidate = from;
            const auto begin = candidate.where.begin.add(shift);
            const auto end = candidate.where.end.add(shift);
            const auto witness_a = candidate.witness.a_begin.add(shift);
            const auto witness_b = candidate.witness.b_begin.add(shift);
            if (!begin.ok() || !end.ok() || !witness_a.ok() || !witness_b.ok() ||
                begin.value().compare(BigInt(b_begin)) < 0 ||
                end.value().compare(BigInt(b_begin + length)) > 0) {
                drop(5u);
                continue;
            }
            candidate.where.begin = begin.value();
            candidate.where.end = end.value();
            candidate.witness.a_begin = witness_a.value();
            candidate.witness.b_begin = witness_b.value();
            candidate.origin = Origin::Generator;
            candidate.family = 5u;
            candidate.verified = false;
            const auto verdict = verify_candidate(source, candidate);
            if (!verdict.ok() || !verdict.value()) {
                drop(5u);
                continue;
            }
            candidate.verified = true;
            candidates.push_back(std::move(candidate));
            ++stats.family_candidates[5];
            ++stats.grammar_candidates;
        }
    }
};

E5Result<std::vector<Candidate>> generate_impl(Source& source, const Segment& segment,
                                               const Budget& budget,
                                               GeneratorStats& stats) {
    stats = GeneratorStats{};

    if (segment.begin.compare(BigInt::zero()) < 0 ||
        segment.end.compare(segment.begin) < 0) {
        return MeasureCode::Invalid;
    }
    const BigInt declared = source.size();
    if (segment.end.compare(declared) > 0) return MeasureCode::Invalid;
    const auto length_big = segment.end.sub(segment.begin);
    if (!length_big.ok()) return MeasureCode::Invalid;
    const auto length = length_big.value().to_u64_checked();
    if (!length.has_value()) return MeasureCode::Limit;
    const auto begin = segment.begin.to_u64_checked();
    if (!begin.has_value()) return MeasureCode::Limit;
    if (*length > kMaxGenerateBytes) return MeasureCode::Limit;

    Search search(source, segment, budget, stats);
    search.b_begin = *begin;
    search.length = *length;
    if (!read_range(source, search.b_begin, search.length, search.b_bytes)) {
        return MeasureCode::Io;
    }
    if (*length == 0u) {
        stats.notes.emplace_back("empty range: no generator candidate");
        return std::vector<Candidate>{};
    }
    if (budget.generator_trials == 0u) {
        stats.budget_exhausted = true;
        stats.notes.emplace_back("generator_trials is zero: no trial runs");
        return std::vector<Candidate>{};
    }

    search.run_zero_family();
    search.run_periodic_family();
    search.run_lfsr_family();
    search.run_affine_family();
    search.run_predictor_family();
    search.run_grammar_family();
    if (search.io_failed) return MeasureCode::Io;

    std::sort(search.candidates.begin(), search.candidates.end(), candidate_less);
    search.candidates.erase(std::unique(search.candidates.begin(),
                                        search.candidates.end(), candidate_same_key),
                            search.candidates.end());

    stats.candidates_verified = search.candidates.size();
    bool cap_exceeded = false;
    if (search.candidates.size() > budget.candidates) {
        search.candidates.resize(static_cast<std::size_t>(budget.candidates));
        cap_exceeded = true;
        stats.candidate_cap_exceeded = true;
        stats.budget_exhausted = true;
    }
    stats.candidates = search.candidates.size();
    std::sort(stats.notes.begin(), stats.notes.end());

    if (cap_exceeded) return MeasureCode::Limit;
    return search.candidates;
}

}  // namespace

std::span<const PinnedLfsr> pinned_lfsr_catalogue() noexcept {
    return std::span<const PinnedLfsr>(kPinnedLfsr.data(), kPinnedLfsr.size());
}

E5Result<std::vector<Candidate>> generate(Source& source, const Segment& segment,
                                          const Budget& budget, GeneratorStats& stats) {
    return generate_impl(source, segment, budget, stats);
}

E5Result<std::vector<Candidate>> generate(Source& source, const Segment& segment,
                                          const Policy& policy, GeneratorStats& stats) {
    if (!effort_in_domain(static_cast<u32>(policy.effort))) {
        stats = GeneratorStats{};
        return MeasureCode::Invalid;
    }
    return generate_impl(source, segment, budget_for_effort(policy.effort), stats);
}

E5Result<std::vector<Candidate>> generate(Source& source, const Segment& segment,
                                          const Budget& budget) {
    GeneratorStats stats;
    return generate_impl(source, segment, budget, stats);
}

E5Result<std::vector<Candidate>> generate(Source& source, const Segment& segment,
                                          const Policy& policy) {
    GeneratorStats stats;
    return generate(source, segment, policy, stats);
}

}  // namespace marp::v2
