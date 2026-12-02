// MARP v2 — E5 STRUCTURE — C13 TRANSFORM (implementation).
//
// Exact byte-level transform search over one measured segment.  Every accepted
// candidate is a self-contained E2 term that denotes the segment's bytes, and
// every candidate is re-verified through C12's shared `verify_candidate`
// predicate (E5 §4.2/§5.5) before it is returned.
//
// Spec readings (narrow, recorded in REPORT/E5/C13-TRANSFORM-REPORT.md):
//
//   R1  The target range B is the whole segment.  `a_begin` is the reference
//       range begin used by the transform, so §5.6's "family, then range
//       begin, then parameter" is the reference-range order.  Reference
//       candidates are the segment itself (self-symmetry), the source origin,
//       and the deterministic aligned neighbourhood (adjacent/2x adjacent
//       same-length ranges and length-aligned blocks).  Family 6 performs the
//       unrestricted any-offset exact search.
//   R2  Family 0 tries every exact factorisation len = k*m with k >= 2, m >= 2
//       and every stride s dividing m with 1 <= s < m.  `param` is the
//       Interleave stride s; k and m are visible in the fragment.  The range is
//       never padded.  The identity permutation (s = m, which degenerates to
//       plain row concatenation) and one-byte rows (m = 1) are not offered:
//       the family is "transpose / stride reshape" and must reorder (narrow
//       reading of §5.2, recorded in the report).
//   R3  Families 1–3 are tried against each reference range and accepted only
//       when the E2 morph of the reference equals B byte-for-byte.  Rotation
//       `param` is k; other morphs use param 0.
//   R4  Family 4 uses aligned references only (A != B) and the exact residual
//       `B xor A`; the candidate is `Xor(A, Atom(residual))`.
//   R5  Family 5 is the closed E2 predictor catalogue.  `param` is the
//       predictor parameter (0 for DELTA8/XOR8/LINEAR2, stride for STRIDE_*);
//       the pid lives in the fragment.  The residual is computed from B and
//       the candidate is emitted only after an independent E2 reconstruction
//       check, so E2's LINEAR2 semantics (residual ignored after the prefix)
//       are honoured rather than assumed.  The residual has no source range,
//       so `witness.a_begin` is zero (E5 §4.1 "a may be empty"; the prompt's
//       "zero unused fields"); `b_begin`/`len` describe B.
//   R6  Family 6 finds the earliest exact occurrence of the whole segment at
//       a different offset.  The candidate is a `Slice` of a one-byte-extended
//       context atom when possible, otherwise the exact atom.  The match is
//       established by byte comparison, never by digest alone (E5-I12).
//   R7  `witness.sha256` is SHA-256 of the witness byte ranges `A || B`
//       (residual || B for family 5).  `est_bits` is zero: E5 does not define
//       an estimator and C13 must not invent a size claim.
//   R8  A trial that does not satisfy the exact whole-range relation is a
//       failed candidate and is counted in `dropped_candidates`; a candidate
//       that reaches E2 construction but fails WF/canonicality/verification is
//       counted the same way and never returned.  The pre-check is only an
//       optimisation: the shared verifier remains authoritative.

#include "mapr/e5/e5_transform.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "mapr/e1_sha256.hpp"
#include "mapr/e2/e2_canon.hpp"
#include "mapr/e2/e2_dag.hpp"
#include "mapr/e2/e2_eval.hpp"
#include "mapr/e2/e2_term.hpp"
#include "mapr/e5/e5_grammar.hpp"

namespace marp::v2 {
namespace {

using u8 = std::uint8_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;
using Bytes = std::vector<u8>;

constexpr u32 kNone = 0xFFFF'FFFFu;
constexpr u64 kMaxSourceScan = 256ull << 20;  // 256 MiB exact-search window
constexpr u64 kMaxInterleaveChildren = 65536u;
constexpr u64 kMaxStrideParam = 65536u;

[[nodiscard]] bool less_bytes(const std::array<u8, 32>& a,
                              const std::array<u8, 32>& b) noexcept {
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (a[i] != b[i]) return a[i] < b[i];
    }
    return false;
}

[[nodiscard]] std::array<u8, 32> witness_digest(const Bytes& a, const Bytes& b) {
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

// ---------------------------------------------------------------------------
// E2 fragment construction
// ---------------------------------------------------------------------------

class FragmentBuilder {
public:
    FragmentBuilder() = default;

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
        const auto added = dag_.add_node(cat);
        return added.ok() ? added.value() : kNone;
    }

    u32 slice_node(u32 child, u64 start, u64 length) {
        Node node;
        node.kind = Kind::Slice;
        node.args = {child};
        node.a = BigInt(start);
        node.b = BigInt(length);
        const auto added = dag_.add_node(node);
        return added.ok() ? added.value() : kNone;
    }

    u32 morph_node(u32 child, u8 morph, u8 k) {
        Node node;
        node.kind = Kind::Morph;
        node.args = {child};
        node.morph = morph;
        node.morph_k = k;
        const auto added = dag_.add_node(node);
        return added.ok() ? added.value() : kNone;
    }

    u32 interleave_node(std::vector<u32> children, u32 stride) {
        Node node;
        node.kind = Kind::Interleave;
        node.args = std::move(children);
        node.a = BigInt(static_cast<u64>(stride));
        const auto added = dag_.add_node(node);
        return added.ok() ? added.value() : kNone;
    }

    u32 xor_node(u32 a, u32 b) {
        Node node;
        node.kind = Kind::Xor;
        node.args = {a, b};
        const auto added = dag_.add_node(node);
        return added.ok() ? added.value() : kNone;
    }

    u32 predictor_node(u32 child, u8 pid, u32 param) {
        Node node;
        node.kind = Kind::Predictor;
        node.args = {child};
        node.predictor_id = pid;
        node.predictor_param = param;
        const auto added = dag_.add_node(node);
        return added.ok() ? added.value() : kNone;
    }

    Result<Ir> finish(u32 root) { return std::move(dag_).finish(root); }

private:
    u32 atom_node(std::span<const u8> bytes) {
        const auto atom = dag_.add_atom(bytes);
        if (!atom.ok()) return kNone;
        Node node;
        node.kind = Kind::Atom;
        node.a = BigInt(static_cast<u64>(atom.value()));
        const auto added = dag_.add_node(node);
        return added.ok() ? added.value() : kNone;
    }

    Dag dag_;
};

// ---------------------------------------------------------------------------
// Exact transform pre-checks (the verifier remains authoritative)
// ---------------------------------------------------------------------------

[[nodiscard]] bool stride_reshape(const Bytes& a, u64 k, u64 m, u64 s,
                                  Bytes& out) {
    if (k == 0u || m == 0u || s == 0u || k * m != a.size() || (m % s) != 0u) {
        return false;
    }
    out.resize(a.size());
    std::size_t at = 0;
    const u64 blocks = m / s;
    for (u64 block = 0; block < blocks; ++block) {
        for (u64 row = 0; row < k; ++row) {
            const std::size_t base =
                static_cast<std::size_t>(row * m + block * s);
            for (u64 j = 0; j < s; ++j) {
                out[at++] = a[base + static_cast<std::size_t>(j)];
            }
        }
    }
    return true;
}

[[nodiscard]] bool morph_bytes(const Bytes& a, u8 morph, u8 k, Bytes& out) {
    out = a;
    return apply_morph_to_buffer(morph, k, std::span<u8>(out.data(), out.size())).ok();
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
// Candidate ordering (E5 §4.4)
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
    Search(Source& s, const Segment& seg, const Budget& bud, TransformStats& st)
        : source(s), segment(seg), budget(bud), stats(st) {}

    Source& source;
    const Segment& segment;
    const Budget& budget;
    TransformStats& stats;
    u64 b_begin = 0;
    u64 length = 0;
    Bytes b_bytes;
    Bytes source_bytes;
    bool full_source = false;
    std::vector<Candidate> candidates;
    bool stopped = false;
    bool io_failed = false;

    bool consume(u64 family) {
        if (stats.trials >= budget.transform_trials) {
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

    bool build_and_verify(u64 family, u64 a_begin, u64 b_begin_in, u64 len,
                          u8 morph, u32 param, const Bytes& a_bytes,
                          FragmentBuilder& builder, u32 root) {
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
        candidate.where.begin = BigInt(b_begin_in);
        candidate.where.end = BigInt(b_begin_in + len);
        candidate.fragment = std::move(canonical).value();
        candidate.origin = Origin::Transform;
        candidate.family = static_cast<u8>(family);
        candidate.witness.a_begin = BigInt(a_begin);
        candidate.witness.b_begin = BigInt(b_begin_in);
        candidate.witness.len = BigInt(len);
        candidate.witness.morph = morph;
        candidate.witness.param = param;
        candidate.witness.sha256 = witness_digest(a_bytes, b_bytes);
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

    // Reference positions: self, origin, aligned neighbourhood.  Ascending.
    [[nodiscard]] std::vector<u64> reference_positions() const {
        std::set<u64> positions;
        if (length == 0u || length > source_bytes.size()) {
            // source_bytes may be empty when the source is too large to scan;
            // aligned reads are still available through `source`.
        }
        const u64 source_len = full_source
                                   ? static_cast<u64>(source_bytes.size())
                                   : source.size().to_u64_checked().value_or(0u);
        if (length == 0u || length > source_len) return {};
        auto add = [&](u64 begin) {
            if (begin <= source_len - length) positions.insert(begin);
        };
        add(b_begin);
        add(0u);
        if (b_begin >= length) add(b_begin - length);
        if (b_begin >= 2u * length) add(b_begin - 2u * length);
        if (b_begin + length <= source_len - length) add(b_begin + length);
        if (b_begin + 2u * length <= source_len - length) {
            add(b_begin + 2u * length);
        }
        const u64 aligned = (b_begin / length) * length;
        add(aligned);
        if (aligned >= length) add(aligned - length);
        if (aligned + length <= source_len - length) add(aligned + length);
        return std::vector<u64>(positions.begin(), positions.end());
    }

    bool read_reference(u64 a_begin, Bytes& bytes) {
        if (full_source) {
            const std::size_t begin = static_cast<std::size_t>(a_begin);
            const std::size_t len = static_cast<std::size_t>(length);
            bytes.assign(source_bytes.begin() + static_cast<std::ptrdiff_t>(begin),
                         source_bytes.begin() +
                             static_cast<std::ptrdiff_t>(begin + len));
            return true;
        }
        return read_range(source, a_begin, length, bytes);
    }

    void run_family0() {
        if (stopped || length < 2u) return;
        std::vector<u64> divisors;
        for (u64 d = 1u; d <= length / d; ++d) {
            if (length % d != 0u) continue;
            divisors.push_back(d);
            if (d != length / d) divisors.push_back(length / d);
        }
        std::sort(divisors.begin(), divisors.end());
        struct Param {
            u64 k;
            u64 m;
            u64 s;
        };
        std::vector<Param> params;
        for (const u64 k : divisors) {
            if (k < 2u || k > kMaxInterleaveChildren) continue;
            const u64 m = length / k;
            if (m < 2u) continue;  // one-byte rows expose no structure (R2)
            for (u64 s = 1u; s < m; ++s) {
                if (m % s == 0u) params.push_back(Param{k, m, s});
            }
        }
        std::sort(params.begin(), params.end(), [](const Param& x, const Param& y) {
            if (x.s != y.s) return x.s < y.s;
            if (x.k != y.k) return x.k < y.k;
            return x.m < y.m;
        });
        for (const u64 a_begin : reference_positions()) {
            Bytes a_bytes;
            if (!read_reference(a_begin, a_bytes)) {
                io_failed = true;
                stopped = true;
                return;
            }
            for (const Param& p : params) {
                if (!consume(0u)) return;
                Bytes transformed;
                if (!stride_reshape(a_bytes, p.k, p.m, p.s, transformed) ||
                    transformed != b_bytes) {
                    drop(0u);
                    continue;
                }
                FragmentBuilder builder;
                const u32 base = builder.bytes_node(
                    std::span<const u8>(a_bytes.data(), a_bytes.size()));
                if (base == kNone) {
                    drop(0u);
                    continue;
                }
                std::vector<u32> children;
                children.reserve(static_cast<std::size_t>(p.k));
                bool ok = true;
                for (u64 row = 0; row < p.k; ++row) {
                    const u32 child =
                        builder.slice_node(base, row * p.m, p.m);
                    if (child == kNone) {
                        ok = false;
                        break;
                    }
                    children.push_back(child);
                }
                if (!ok) {
                    drop(0u);
                    continue;
                }
                const u32 root = builder.interleave_node(
                    std::move(children), static_cast<u32>(p.s));
                (void)build_and_verify(0u, a_begin, b_begin, length, 0u,
                                       static_cast<u32>(p.s), a_bytes, builder,
                                       root);
            }
        }
    }

    void run_morph_family(u64 family, const std::vector<std::pair<u8, u8>>& morphs) {
        if (stopped) return;
        for (const u64 a_begin : reference_positions()) {
            Bytes a_bytes;
            if (!read_reference(a_begin, a_bytes)) {
                io_failed = true;
                stopped = true;
                return;
            }
            for (const auto& [morph, k] : morphs) {
                if (!consume(family)) return;
                Bytes transformed;
                if (!morph_bytes(a_bytes, morph, k, transformed) ||
                    transformed != b_bytes) {
                    drop(family);
                    continue;
                }
                FragmentBuilder builder;
                const u32 base = builder.bytes_node(
                    std::span<const u8>(a_bytes.data(), a_bytes.size()));
                const u32 root = (base == kNone)
                                     ? kNone
                                     : builder.morph_node(base, morph, k);
                (void)build_and_verify(family, a_begin, b_begin, length, morph,
                                       (morph == 6u || morph == 7u) ? k : 0u,
                                       a_bytes, builder, root);
            }
        }
    }

    void run_xor_family() {
        if (stopped) return;
        for (const u64 a_begin : reference_positions()) {
            if (a_begin == b_begin) continue;
            if (!consume(4u)) return;
            Bytes a_bytes;
            if (!read_reference(a_begin, a_bytes)) {
                io_failed = true;
                stopped = true;
                return;
            }
            Bytes residual(static_cast<std::size_t>(length), 0u);
            bool any = false;
            for (u64 i = 0; i < length; ++i) {
                residual[static_cast<std::size_t>(i)] = static_cast<u8>(
                    a_bytes[static_cast<std::size_t>(i)] ^
                    b_bytes[static_cast<std::size_t>(i)]);
                any = any || residual[static_cast<std::size_t>(i)] != 0u;
            }
            if (!any) {
                // Xor with an all-zero residual canonicalises to the reference
                // itself; it is not an XOR transform of B.
                drop(4u);
                continue;
            }
            FragmentBuilder builder;
            const u32 a_node = builder.bytes_node(
                std::span<const u8>(a_bytes.data(), a_bytes.size()));
            const u32 r_node = builder.bytes_node(
                std::span<const u8>(residual.data(), residual.size()));
            const u32 root = (a_node == kNone || r_node == kNone)
                                 ? kNone
                                 : builder.xor_node(a_node, r_node);
            (void)build_and_verify(4u, a_begin, b_begin, length, 0u, 0u,
                                   a_bytes, builder, root);
        }
    }

    void run_predictor_family() {
        if (stopped) return;
        std::vector<std::pair<u8, u32>> params;
        params.emplace_back(0u, 0u);
        params.emplace_back(1u, 0u);
        params.emplace_back(2u, 0u);
        std::vector<u32> strides;
        const u32 limit = static_cast<u32>(
            std::min<u64>(length, static_cast<u64>(kMaxStrideParam)));
        for (u32 s = 1u; s <= limit && s <= 64u; ++s) strides.push_back(s);
        for (u32 s = 128u; s <= limit; s = (s <= limit / 2u) ? s * 2u : limit + 1u) {
            strides.push_back(s);
        }
        if (limit > 64u &&
            std::find(strides.begin(), strides.end(), limit) == strides.end()) {
            strides.push_back(limit);
        }
        std::sort(strides.begin(), strides.end());
        strides.erase(std::unique(strides.begin(), strides.end()), strides.end());
        for (const u32 s : strides) {
            params.emplace_back(3u, s);
            params.emplace_back(4u, s);
        }
        std::sort(params.begin(), params.end(),
                  [](const auto& x, const auto& y) {
                      if (x.second != y.second) return x.second < y.second;
                      return x.first < y.first;
                  });
        for (const auto& [pid, param] : params) {
            if (!consume(5u)) return;
            Bytes residual;
            if (!predictor_residual(pid, param, b_bytes, residual)) {
                drop(5u);
                continue;
            }
            FragmentBuilder builder;
            const u32 r_node = builder.bytes_node(
                std::span<const u8>(residual.data(), residual.size()));
                const u32 root = (r_node == kNone)
                                     ? kNone
                                     : builder.predictor_node(r_node, pid, param);
                (void)build_and_verify(5u, 0u, b_begin, length, 0u, param,
                                       residual, builder, root);
        }
    }

    void run_alignment_family() {
        if (stopped || length == 0u) return;
        const u64 source_len = full_source
                                   ? static_cast<u64>(source_bytes.size())
                                   : source.size().to_u64_checked().value_or(0u);
        if (length > source_len) return;

        u64 match = source_len;  // sentinel: no match
        if (full_source) {
            const auto first = source_bytes.begin();
            const auto last = source_bytes.end();
            const auto pat_first = b_bytes.begin();
            const auto pat_last = b_bytes.end();
            auto it = std::search(first, last,
                                  std::boyer_moore_horspool_searcher(
                                      pat_first, pat_last));
            if (it != last) {
                const u64 found =
                    static_cast<u64>(std::distance(first, it));
                if (found != b_begin) {
                    match = found;
                } else {
                    auto next = std::search(it + 1, last,
                                            std::boyer_moore_horspool_searcher(
                                                pat_first, pat_last));
                    if (next != last) {
                        match = static_cast<u64>(std::distance(first, next));
                    }
                }
            }
        } else {
            // No full scan available: exact aligned duplicates only.
            for (const u64 a_begin : reference_positions()) {
                if (a_begin == b_begin) continue;
                Bytes a_bytes;
                if (!read_reference(a_begin, a_bytes)) {
                    io_failed = true;
                    stopped = true;
                    return;
                }
                if (a_bytes == b_bytes) {
                    match = a_begin;
                    break;
                }
            }
        }
        if (match == source_len) return;
        if (!consume(6u)) return;

        Bytes a_bytes;
        if (!read_reference(match, a_bytes)) {
            io_failed = true;
            stopped = true;
            return;
        }
        if (a_bytes != b_bytes) {
            // Digest-free exactness guard; should be unreachable.
            drop(6u);
            return;
        }

        u64 ctx_begin = match;
        u64 ctx_len = length;
        if (match > 0u) {
            ctx_begin = match - 1u;
            ctx_len = length + 1u;
        } else if (match + length < source_len) {
            ctx_begin = match;
            ctx_len = length + 1u;
        }
        Bytes ctx;
        if (full_source) {
            ctx.assign(source_bytes.begin() +
                           static_cast<std::ptrdiff_t>(ctx_begin),
                       source_bytes.begin() +
                           static_cast<std::ptrdiff_t>(ctx_begin + ctx_len));
        } else if (!read_range(source, ctx_begin, ctx_len, ctx)) {
            io_failed = true;
            stopped = true;
            return;
        }
        FragmentBuilder builder;
        const u32 base =
            builder.bytes_node(std::span<const u8>(ctx.data(), ctx.size()));
        u32 root = kNone;
        if (base != kNone) {
            root = (ctx_len == length)
                       ? base
                       : builder.slice_node(base, match - ctx_begin, length);
        }
        (void)build_and_verify(6u, match, b_begin, length, 0u, 0u, a_bytes,
                               builder, root);
    }
};

E5Result<std::vector<Candidate>> find_transforms_impl(Source& source,
                                                      const Segment& segment,
                                                      const Budget& budget,
                                                      TransformStats& stats) {
    stats = TransformStats{};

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
    if (*length > kMaxSourceScan) return MeasureCode::Limit;
    const auto begin = segment.begin.to_u64_checked();
    if (!begin.has_value()) return MeasureCode::Limit;

    Search search(source, segment, budget, stats);
    search.b_begin = *begin;
    search.length = *length;
    if (!read_range(source, search.b_begin, search.length, search.b_bytes)) {
        return MeasureCode::Io;
    }
    if (*length == 0u) return std::vector<Candidate>{};

    const auto source_len = declared.to_u64_checked();
    if (source_len.has_value() && *source_len <= kMaxSourceScan) {
        if (!read_range(source, 0u, *source_len, search.source_bytes)) {
            return MeasureCode::Io;
        }
        search.full_source = true;
    } else if (!source_len.has_value()) {
        return MeasureCode::Limit;
    }

    search.run_family0();
    search.run_morph_family(1u, {{1u, 0u}, {3u, 0u}, {4u, 0u}, {5u, 0u}, {9u, 0u}});
    search.run_morph_family(2u, {{2u, 0u},
                                 {6u, 1u}, {6u, 2u}, {6u, 3u}, {6u, 4u},
                                 {6u, 5u}, {6u, 6u}, {6u, 7u},
                                 {7u, 1u}, {7u, 2u}, {7u, 3u}, {7u, 4u},
                                 {7u, 5u}, {7u, 6u}, {7u, 7u}});
    search.run_morph_family(3u, {{8u, 0u}});
    search.run_xor_family();
    search.run_predictor_family();
    search.run_alignment_family();
    if (search.io_failed) return MeasureCode::Io;

    std::sort(search.candidates.begin(), search.candidates.end(), candidate_less);
    search.candidates.erase(
        std::unique(search.candidates.begin(), search.candidates.end(),
                    candidate_same_key),
        search.candidates.end());

    stats.candidates_verified = search.candidates.size();
    if (search.candidates.size() > budget.candidates) {
        search.candidates.resize(static_cast<std::size_t>(budget.candidates));
        stats.candidate_cap_exceeded = true;
        stats.budget_exhausted = true;
        stats.candidates = search.candidates.size();
        return MeasureCode::Limit;
    }
    stats.candidates = search.candidates.size();
    return search.candidates;
}

}  // namespace

E5Result<std::vector<Candidate>> find_transforms(Source& source,
                                                 const Segment& segment,
                                                 const Budget& budget,
                                                 TransformStats& stats) {
    return find_transforms_impl(source, segment, budget, stats);
}

E5Result<std::vector<Candidate>> find_transforms(Source& source,
                                                 const Segment& segment,
                                                 const Policy& policy,
                                                 TransformStats& stats) {
    if (!effort_in_domain(static_cast<u32>(policy.effort))) {
        stats = TransformStats{};
        return MeasureCode::Invalid;
    }
    return find_transforms_impl(source, segment, budget_for_effort(policy.effort),
                                stats);
}

E5Result<std::vector<Candidate>> find_transforms(Source& source,
                                                 const Segment& segment,
                                                 const Budget& budget) {
    TransformStats stats;
    return find_transforms_impl(source, segment, budget, stats);
}

E5Result<std::vector<Candidate>> find_transforms(Source& source,
                                                 const Segment& segment,
                                                 const Policy& policy) {
    TransformStats stats;
    return find_transforms(source, segment, policy, stats);
}

}  // namespace marp::v2