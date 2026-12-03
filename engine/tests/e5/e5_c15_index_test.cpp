// MARP v2 — E5 STRUCTURE — C15 INDEX — GoogleTest suite.
//
// Acceptance coverage (C15 prompt §5, MARP2-E5 §4–6, §8–9, §11):
//
//   * exact duplicate: repeated region returns the earliest byte-equal entry;
//     the reused fragment re-verifies on the new range; witness fields exact;
//   * near duplicate: shifted/aligned window with a small XOR residual yields a
//     verified `Xor` candidate; a non-exact near hit is dropped, never returned;
//   * hash-only trap: a constructed digest collision with unequal payload is
//     retained distinctly, never merged, never accepted;
//   * denotation: removing the index changes only candidate availability/size;
//     every returned candidate still expands byte-exactly;
//   * determinism: insertion order, two runs, and 1-vs-4 threads produce
//     byte-identical sorted candidate sets; parallel queries use a frozen
//     snapshot and serial insertion;
//   * budget/memory: `index_candidates` and the near-search memory cap behave
//     as specified; no unverified candidate is ever returned;
//   * errors: `Io` for an unreadable source, `Invalid` for a malformed segment
//     and for an unverified insert, `Limit` above the entry/memory caps.

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

// GCC 15's -Wnull-dereference misfires inside libstdc++ <vector>
// (bits/stl_vector.h:1119, vector::size()) for the recursive, reference-based
// independent expander in this test TU (see the identical note in
// engine/tests/e5/e5_c13_transform_test.cpp).
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wnull-dereference"
#endif

#include "mapr/e1_sha256.hpp"
#include "mapr/e2/e2_canon.hpp"
#include "mapr/e2/e2_dag.hpp"
#include "mapr/e2/e2_term.hpp"
#include "mapr/e4/e4_measure.hpp"
#include "mapr/e4/e4_segment.hpp"
#include "mapr/e5/e5_grammar.hpp"
#include "mapr/e5/e5_index.hpp"
#include "mapr/e5/e5_structure.hpp"

namespace marp::v2 {
namespace {

using Bytes = std::vector<u8>;

// ---------------------------------------------------------------------------
// Deterministic fixture primitives (no RNG, no clock)
// ---------------------------------------------------------------------------

Bytes splitmix_bytes(std::size_t n, u64 seed) {
    Bytes out;
    out.reserve(n);
    u64 s = seed;
    while (out.size() < n) {
        s += 0x9E3779B97F4A7C15ull;
        u64 z = s;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        z ^= z >> 31;
        for (int k = 0; k < 8 && out.size() < n; ++k) {
            out.push_back(static_cast<u8>((z >> (8u * static_cast<unsigned>(k))) & 0xFFu));
        }
    }
    return out;
}

Bytes text_bytes(std::size_t n) {
    const std::string phrase = "MARP v2 structure candidate stream; ";
    Bytes out;
    while (out.size() < n) {
        for (const char ch : phrase) out.push_back(static_cast<u8>(ch));
    }
    out.resize(n);
    return out;
}

Bytes concat(const Bytes& a, const Bytes& b) {
    Bytes out = a;
    out.insert(out.end(), b.begin(), b.end());
    return out;
}

Bytes xor_bytes(const Bytes& a, const Bytes& b) {
    Bytes out(a.size());
    for (std::size_t i = 0; i < a.size(); ++i) out[i] = static_cast<u8>(a[i] ^ b[i]);
    return out;
}

std::array<u8, 32> sha256_of(std::span<const u8> bytes) {
    const auto digest = mapr::Sha256::hash(
        std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
    if (!digest.ok()) return {};
    return digest.value();
}

std::string hex_of(std::span<const u8> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2u);
    for (const u8 b : bytes) {
        out.push_back(kHex[(b >> 4) & 0x0Fu]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

// ---------------------------------------------------------------------------
// A Source that can be made unreadable (Io) without touching the clock or a file
// ---------------------------------------------------------------------------

class TestSource final : public Source {
public:
    explicit TestSource(std::span<const u8> data) : data_(data) {}

    [[nodiscard]] BigInt size() const noexcept override {
        return BigInt(static_cast<u64>(data_.size()));
    }
    [[nodiscard]] MeasureCode read(const BigInt& off,
                                   std::span<u8> dst) const noexcept override {
        if (fail) return MeasureCode::Io;
        const auto begin = off.to_u64_checked();
        if (!begin.has_value()) return MeasureCode::Io;
        if (*begin > data_.size() || dst.size() > data_.size() - *begin) {
            return MeasureCode::Io;
        }
        for (std::size_t i = 0; i < dst.size(); ++i) dst[i] = data_[*begin + i];
        return MeasureCode::Ok;
    }

    bool fail = false;

private:
    std::span<const u8> data_;
};

// ---------------------------------------------------------------------------
// Independent expander: shares no code with E2 evaluation
// ---------------------------------------------------------------------------

u64 parity64(u64 value) {
    u64 bit = 0;
    while (value != 0u) {
        bit ^= value & 1u;
        value >>= 1;
    }
    return bit;
}

u8 bit_reverse8(u8 x) {
    u8 r = 0;
    for (int i = 0; i < 8; ++i) r = static_cast<u8>((r << 1) | ((x >> i) & 1u));
    return r;
}

bool expand_node(const Ir& ir, u32 id, Bytes& out, u64 depth = 0) {
    if (depth > 10000u || id >= ir.nodes.size()) return false;
    const Node& node = ir.nodes[id];
    switch (node.kind) {
        case Kind::Empty:
            return true;
        case Kind::Atom: {
            const auto atom_id = node.a.to_u64_checked();
            if (!atom_id.has_value() || *atom_id >= ir.atoms.size()) return false;
            const Atom& atom = ir.atoms[static_cast<std::size_t>(*atom_id)];
            out.insert(out.end(), atom.payload.begin(), atom.payload.end());
            return true;
        }
        case Kind::Zero: {
            const auto n = node.a.to_u64_checked();
            if (!n.has_value()) return false;
            out.insert(out.end(), static_cast<std::size_t>(*n), 0u);
            return true;
        }
        case Kind::Concat: {
            for (const u32 child : node.args) {
                if (!expand_node(ir, child, out, depth + 1u)) return false;
            }
            return true;
        }
        case Kind::Repeat: {
            if (node.args.size() != 1u) return false;
            const auto q = node.a.to_u64_checked();
            const auto r = node.b.to_u64_checked();
            if (!q.has_value() || !r.has_value()) return false;
            Bytes child;
            if (!expand_node(ir, node.args[0], child, depth + 1u)) return false;
            for (u64 i = 0; i < *q; ++i) out.insert(out.end(), child.begin(), child.end());
            if (*r > child.size()) return false;
            out.insert(out.end(), child.begin(),
                       child.begin() + static_cast<std::ptrdiff_t>(*r));
            return true;
        }
        case Kind::Slice: {
            if (node.args.size() != 1u) return false;
            const auto start = node.a.to_u64_checked();
            const auto length = node.b.to_u64_checked();
            if (!start.has_value() || !length.has_value()) return false;
            Bytes child;
            if (!expand_node(ir, node.args[0], child, depth + 1u)) return false;
            if (*start + *length > child.size()) return false;
            out.insert(out.end(), child.begin() + static_cast<std::ptrdiff_t>(*start),
                       child.begin() + static_cast<std::ptrdiff_t>(*start + *length));
            return true;
        }
        case Kind::Morph: {
            if (node.args.size() != 1u) return false;
            Bytes child;
            if (!expand_node(ir, node.args[0], child, depth + 1u)) return false;
            Bytes mapped = child;
            const std::size_t n = mapped.size();
            switch (node.morph) {
                case 1:
                    for (auto& b : mapped) b = bit_reverse8(b);
                    break;
                case 2:
                    for (auto& b : mapped) b = static_cast<u8>(~b);
                    break;
                case 3:
                    for (std::size_t i = 0; i + 1 < n; i += 2) std::swap(mapped[i], mapped[i + 1]);
                    break;
                case 4:
                    for (std::size_t i = 0; i + 3 < n; i += 4) {
                        std::swap(mapped[i], mapped[i + 3]);
                        std::swap(mapped[i + 1], mapped[i + 2]);
                    }
                    break;
                case 5:
                    for (std::size_t i = 0; i + 7 < n; i += 8) {
                        for (std::size_t j = 0; j < 4; ++j) std::swap(mapped[i + j], mapped[i + 7 - j]);
                    }
                    break;
                case 6: {
                    const u8 k = node.morph_k;
                    for (auto& b : mapped) b = static_cast<u8>((b << k) | (b >> (8u - k)));
                    break;
                }
                case 7: {
                    const u8 k = node.morph_k;
                    for (auto& b : mapped) b = static_cast<u8>((b >> k) | (b << (8u - k)));
                    break;
                }
                case 8:
                    std::reverse(mapped.begin(), mapped.end());
                    break;
                case 9:
                    std::reverse(mapped.begin(), mapped.end());
                    for (auto& b : mapped) b = bit_reverse8(b);
                    break;
                default:
                    return false;
            }
            out.insert(out.end(), mapped.begin(), mapped.end());
            return true;
        }
        case Kind::Xor: {
            if (node.args.size() != 2u) return false;
            Bytes a;
            Bytes b;
            if (!expand_node(ir, node.args[0], a, depth + 1u)) return false;
            if (!expand_node(ir, node.args[1], b, depth + 1u)) return false;
            if (a.size() != b.size()) return false;
            const Bytes mapped = xor_bytes(a, b);
            out.insert(out.end(), mapped.begin(), mapped.end());
            return true;
        }
        case Kind::Interleave: {
            if (node.args.size() < 2u) return false;
            const auto stride = node.a.to_u64_checked();
            if (!stride.has_value() || *stride == 0u) return false;
            std::vector<Bytes> children;
            for (const u32 child : node.args) {
                children.emplace_back();
                if (!expand_node(ir, child, children.back(), depth + 1u)) return false;
            }
            const std::size_t child_len = children.front().size();
            for (const Bytes& c : children) {
                if (c.size() != child_len || child_len % *stride != 0u) return false;
            }
            for (std::size_t block = 0; block < child_len / *stride; ++block) {
                for (const Bytes& c : children) {
                    out.insert(out.end(),
                               c.begin() + static_cast<std::ptrdiff_t>(block * *stride),
                               c.begin() + static_cast<std::ptrdiff_t>((block + 1u) * *stride));
                }
            }
            return true;
        }
        case Kind::Lfsr: {
            const auto n = node.a.to_u64_checked();
            if (!n.has_value()) return false;
            u64 state = node.lfsr_init;
            for (u64 i = 0; i < *n; ++i) {
                u8 byte = 0;
                for (int k = 0; k < 8; ++k) {
                    const u64 bit = parity64(state & node.lfsr_conn);
                    state = (state >> 1) | (bit << 63);
                    byte = static_cast<u8>((byte << 1) | bit);
                }
                out.push_back(byte);
            }
            return true;
        }
        case Kind::Affine: {
            const auto n = node.a.to_u64_checked();
            if (!n.has_value()) return false;
            for (u64 i = 0; i < *n; ++i) {
                out.push_back(static_cast<u8>(
                    (static_cast<unsigned>(node.affine_start) +
                     static_cast<unsigned>(i % 256u) *
                         static_cast<unsigned>(node.affine_step)) & 0xFFu));
            }
            return true;
        }
        case Kind::Predictor: {
            if (node.args.size() != 1u) return false;
            Bytes residual;
            if (!expand_node(ir, node.args[0], residual, depth + 1u)) return false;
            const std::size_t n = residual.size();
            Bytes out_bytes(n, 0u);
            if (n == 0u) return true;
            const auto param = static_cast<std::size_t>(node.predictor_param);
            switch (node.predictor_id) {
                case 0:
                    out_bytes[0] = residual[0];
                    for (std::size_t i = 1; i < n; ++i) {
                        out_bytes[i] = static_cast<u8>((residual[i] + out_bytes[i - 1]) & 0xFFu);
                    }
                    break;
                case 1:
                    out_bytes[0] = residual[0];
                    for (std::size_t i = 1; i < n; ++i) {
                        out_bytes[i] = static_cast<u8>(residual[i] ^ out_bytes[i - 1]);
                    }
                    break;
                case 2:
                    out_bytes[0] = residual[0];
                    if (n > 1u) out_bytes[1] = residual[1];
                    for (std::size_t i = 2; i < n; ++i) {
                        out_bytes[i] = static_cast<u8>((2u * out_bytes[i - 1] - out_bytes[i - 2]) & 0xFFu);
                    }
                    break;
                case 3:
                case 4:
                    for (std::size_t i = 0; i < n; ++i) {
                        const u8 previous = (i < param) ? 0u : out_bytes[i - param];
                        out_bytes[i] = (node.predictor_id == 3u)
                                           ? static_cast<u8>(residual[i] ^ previous)
                                           : static_cast<u8>((residual[i] + previous) & 0xFFu);
                    }
                    break;
                default:
                    return false;
            }
            out.insert(out.end(), out_bytes.begin(), out_bytes.end());
            return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// Candidate construction helpers (the test plays the discoverer's role)
// ---------------------------------------------------------------------------

Candidate make_candidate(Source& src, const Segment& where, const Ir& fragment,
                         Origin origin, u8 family, const Witness& witness) {
    Candidate c;
    c.where = where;
    c.fragment = fragment;
    c.origin = origin;
    c.family = family;
    c.witness = witness;
    c.verified = false;
    c.est_bits = 0u;
    const auto verdict = verify_candidate(src, c);
    EXPECT_TRUE(verdict.ok());
    EXPECT_TRUE(verdict.ok() && verdict.value());
    c.verified = true;
    return c;
}

// The whole-range `Atom(bytes)` fragment, canonicalised with E2.
Ir atom_fragment(std::span<const u8> bytes) {
    Dag dag;
    const auto atom_id = dag.add_atom(bytes);
    EXPECT_TRUE(atom_id.ok());
    Node node;
    node.kind = Kind::Atom;
    node.a = BigInt(static_cast<u64>(atom_id.value()));
    const auto root = dag.add_node(std::move(node));
    EXPECT_TRUE(root.ok());
    auto ir = std::move(dag).finish(root.value());
    EXPECT_TRUE(ir.ok());
    auto canonical = canon(ir.value());
    EXPECT_TRUE(canonical.ok());
    return std::move(canonical).value();
}

// The whole-range `Repeat(Atom(tile), q, r)` fragment: a structural root, which
// is what makes a near duplicate an `Xor` over a real base.
Ir repeat_fragment(std::span<const u8> tile, u64 q, u64 r) {
    Dag dag;
    const auto atom_id = dag.add_atom(tile);
    EXPECT_TRUE(atom_id.ok());
    Node atom_node;
    atom_node.kind = Kind::Atom;
    atom_node.a = BigInt(static_cast<u64>(atom_id.value()));
    const auto atom_root = dag.add_node(std::move(atom_node));
    EXPECT_TRUE(atom_root.ok());
    Node repeat;
    repeat.kind = Kind::Repeat;
    repeat.args = {atom_root.value()};
    repeat.a = BigInt(q);
    repeat.b = BigInt(r);
    const auto root = dag.add_node(std::move(repeat));
    EXPECT_TRUE(root.ok());
    auto ir = std::move(dag).finish(root.value());
    EXPECT_TRUE(ir.ok());
    auto canonical = canon(ir.value());
    EXPECT_TRUE(canonical.ok());
    return std::move(canonical).value();
}

Witness index_witness(const BigInt& earlier_begin, const BigInt& query_begin,
                      u64 length, const std::array<u8, 32>& digest) {
    Witness w;
    w.a_begin = earlier_begin;
    w.b_begin = query_begin;
    w.len = BigInt(length);
    w.morph = 0u;
    w.param = 0u;
    w.sha256 = digest;
    return w;
}

Segment seg(u64 begin, u64 end) {
    Segment s;
    s.begin = BigInt(begin);
    s.end = BigInt(end);
    s.depth = 0u;
    s.level = 0u;
    return s;
}

// ---------------------------------------------------------------------------
// Byte-exactness of a returned candidate, checked independently
// ---------------------------------------------------------------------------

bool expands_exactly(const Candidate& c, const Bytes& source_bytes) {
    const auto begin = c.where.begin.to_u64_checked();
    const auto end = c.where.end.to_u64_checked();
    if (!begin.has_value() || !end.has_value() || *end > source_bytes.size() ||
        *begin > *end) {
        return false;
    }
    Bytes expanded;
    if (!expand_node(c.fragment, c.fragment.root, expanded)) return false;
    if (expanded.size() != *end - *begin) return false;
    const Bytes expected(source_bytes.begin() + static_cast<std::ptrdiff_t>(*begin),
                         source_bytes.begin() + static_cast<std::ptrdiff_t>(*end));
    return expanded == expected;
}

bool ordered(const std::vector<Candidate>& candidates) {
    for (std::size_t i = 1; i < candidates.size(); ++i) {
        const Candidate& a = candidates[i - 1u];
        const Candidate& b = candidates[i];
        const std::string ka = canonical_key(a.fragment, a.fragment.root);
        const std::string kb = canonical_key(b.fragment, b.fragment.root);
        const bool less =
            a.where.begin < b.where.begin ||
            (a.where.begin == b.where.begin && a.where.end < b.where.end) ||
            (a.where.begin == b.where.begin && a.where.end == b.where.end &&
             static_cast<u8>(a.origin) < static_cast<u8>(b.origin)) ||
            (a.where.begin == b.where.begin && a.where.end == b.where.end &&
             a.origin == b.origin && a.family < b.family) ||
            (a.where.begin == b.where.begin && a.where.end == b.where.end &&
             a.origin == b.origin && a.family == b.family && ka < kb) ||
            (a.where.begin == b.where.begin && a.where.end == b.where.end &&
             a.origin == b.origin && a.family == b.family && ka == kb &&
             a.witness.sha256 < b.witness.sha256);
        if (!less) return false;
    }
    return true;
}

std::string fingerprint(const std::vector<Candidate>& candidates) {
    std::string out;
    for (const Candidate& c : candidates) {
        out += c.where.begin.to_decimal() + "-" + c.where.end.to_decimal() + "|" +
               std::to_string(static_cast<int>(c.origin)) + "|" +
               std::to_string(static_cast<int>(c.family)) + "|" +
               c.witness.a_begin.to_decimal() + "|" + c.witness.b_begin.to_decimal() +
               "|" + c.witness.len.to_decimal() + "|" +
               canonical_key(c.fragment, c.fragment.root) + "|" +
               hex_of(std::span<const u8>(c.witness.sha256.data(), c.witness.sha256.size())) +
               "\n";
    }
    return out;
}

// ===========================================================================
// Exact duplicate (E5 §5.4)
// ===========================================================================

TEST(C15Index, ExactDuplicateReturnsTheEarliestByteEqualEntry) {
    // Three identical occurrences of a 256-byte phrase.  The index stores the
    // first; a query at the third returns it, and a query at the second returns
    // whatever was inserted first for that payload.
    const Bytes phrase = splitmix_bytes(256u, 0xC15A);
    const Bytes zeros(256u, 0u);
    const Bytes source = concat(concat(phrase, zeros), phrase);
    TestSource src{std::span<const u8>(source)};
    RefIndex index;

    const Ir fragment = atom_fragment(phrase);
    const Candidate first = make_candidate(
        src, seg(0u, 256u), fragment, Origin::Grammar, 0u,
        index_witness(BigInt(0), BigInt(0), 256u, sha256_of(phrase)));
    ASSERT_TRUE(index.insert(first).ok());
    ASSERT_EQ(index.entry_count(), 1u);

    ExactScanStats stats;
    const auto hit = index.exact_checked(src, seg(512u, 768u),
                                         std::span<const u8>(source).subspan(512u, 256u),
                                         &stats);
    ASSERT_TRUE(hit.ok());
    ASSERT_TRUE(hit.value().has_value());
    EXPECT_EQ(hit.value()->where.begin, BigInt(0));
    EXPECT_EQ(hit.value()->where.end, BigInt(256));
    EXPECT_EQ(stats.bucket_entries, 1u);
    EXPECT_EQ(stats.byte_compared, 1u);
    EXPECT_TRUE(stats.found);

    // The stored fragment is the one that was inserted, byte for byte its key.
    const std::string key_stored =
        canonical_key(hit.value()->fragment, hit.value()->fragment.root);
    EXPECT_EQ(key_stored, canonical_key(fragment, fragment.root));
}

TEST(C15Index, ExactCandidateReusesTheFragmentAndReverifiesOnTheNewRange) {
    const Bytes phrase = text_bytes(400u);
    const Bytes source = concat(concat(phrase, splitmix_bytes(400u, 0x5150)), phrase);
    TestSource src{std::span<const u8>(source)};
    RefIndex index;

    const Ir fragment = atom_fragment(phrase);
    ASSERT_TRUE(index.insert(make_candidate(src, seg(0u, 400u), fragment,
                                            Origin::Grammar, 0u,
                                            index_witness(BigInt(0), BigInt(0), 400u,
                                                          sha256_of(phrase))))
                    .ok());

    const auto candidate =
        index.exact_candidate(src, seg(800u, 1200u),
                              std::span<const u8>(source).subspan(800u, 400u));
    ASSERT_TRUE(candidate.ok());
    ASSERT_TRUE(candidate.value().has_value());
    const Candidate& c = *candidate.value();
    EXPECT_TRUE(c.verified);
    EXPECT_EQ(c.origin, Origin::IndexExact);
    EXPECT_EQ(c.family, 0u);
    EXPECT_EQ(c.where.begin, BigInt(800));
    EXPECT_EQ(c.where.end, BigInt(1200));
    // R3: the earlier range and the payload digest.
    EXPECT_EQ(c.witness.a_begin, BigInt(0));
    EXPECT_EQ(c.witness.b_begin, BigInt(800));
    EXPECT_EQ(c.witness.len, BigInt(400));
    EXPECT_EQ(c.witness.sha256, sha256_of(phrase));
    // The fragment is reused unchanged.
    EXPECT_EQ(canonical_key(c.fragment, c.fragment.root),
              canonical_key(fragment, fragment.root));
    // And it expands exactly at the new range (independent expander).
    EXPECT_TRUE(expands_exactly(c, source));
}

TEST(C15Index, ExactMissOnAbsentPayloadReturnsNothing) {
    const Bytes phrase = splitmix_bytes(128u, 0x7A7A);
    const Bytes other = splitmix_bytes(128u, 0x8B8B);
    const Bytes source = concat(phrase, other);
    TestSource src{std::span<const u8>(source)};
    RefIndex index;
    ASSERT_TRUE(index.insert(make_candidate(src, seg(0u, 128u), atom_fragment(phrase),
                                            Origin::Grammar, 0u,
                                            index_witness(BigInt(0), BigInt(0), 128u,
                                                          sha256_of(phrase))))
                    .ok());

    ExactScanStats stats;
    const auto hit = index.exact_checked(src, seg(128u, 256u),
                                         std::span<const u8>(source).subspan(128u, 128u),
                                         &stats);
    ASSERT_TRUE(hit.ok());
    EXPECT_FALSE(hit.value().has_value());
    EXPECT_EQ(stats.bucket_entries, 0u);
    EXPECT_FALSE(stats.found);

    const auto candidate =
        index.exact_candidate(src, seg(128u, 256u),
                              std::span<const u8>(source).subspan(128u, 128u));
    ASSERT_TRUE(candidate.ok());
    EXPECT_FALSE(candidate.value().has_value());
}

TEST(C15Index, ExactNeverReturnsTheEntryAtTheSameRange) {
    const Bytes phrase = splitmix_bytes(64u, 0x1234);
    TestSource src{std::span<const u8>(phrase)};
    RefIndex index;
    ASSERT_TRUE(index.insert(make_candidate(src, seg(0u, 64u), atom_fragment(phrase),
                                            Origin::Grammar, 0u,
                                            index_witness(BigInt(0), BigInt(0), 64u,
                                                          sha256_of(phrase))))
                    .ok());
    ExactScanStats stats;
    const auto hit = index.exact_checked(src, seg(0u, 64u), std::span<const u8>(phrase),
                                         &stats);
    ASSERT_TRUE(hit.ok());
    EXPECT_FALSE(hit.value().has_value());  // R2
    EXPECT_EQ(stats.skipped_self, 1u);
}

// ===========================================================================
// Near duplicate (E5 §5.4)
// ===========================================================================

TEST(C15Index, NearDuplicateShiftedWindowYieldsVerifiedXor) {
    // One 512-byte tile, then the same tile with one byte changed, at an
    // aligned offset.  The base fragment is structural (`Repeat`), so the near
    // candidate is a real `Xor` over it.
    const Bytes tile = splitmix_bytes(64u, 0xC15C);
    const Bytes first = concat(concat(tile, tile), concat(tile, tile));  // 256 B
    Bytes second = first;
    second[100] ^= 0x5Au;
    second[200] ^= 0x01u;
    const Bytes source = concat(first, second);
    TestSource src{std::span<const u8>(source)};
    RefIndex index;

    const Ir fragment = repeat_fragment(tile, 4u, 0u);
    ASSERT_EQ(fragment.total_length, BigInt(256));
    ASSERT_TRUE(index.insert(make_candidate(src, seg(0u, 256u), fragment,
                                            Origin::Generator, 1u,
                                            index_witness(BigInt(0), BigInt(0), 256u,
                                                          sha256_of(first))))
                    .ok());

    NearScanStats stats;
    const auto candidates =
        index.near_candidates(src, seg(256u, 512u),
                              std::span<const u8>(source).subspan(256u, 256u), 8u,
                              &stats);
    ASSERT_TRUE(candidates.ok());
    ASSERT_EQ(candidates.value().size(), 1u);
    const Candidate& c = candidates.value().front();
    EXPECT_TRUE(c.verified);
    EXPECT_EQ(c.origin, Origin::IndexNear);
    EXPECT_EQ(c.family, 0u);
    EXPECT_EQ(c.where.begin, BigInt(256));
    EXPECT_EQ(c.where.end, BigInt(512));
    EXPECT_EQ(c.witness.a_begin, BigInt(0));
    EXPECT_EQ(c.witness.len, BigInt(256));
    EXPECT_EQ(c.fragment.nodes[c.fragment.root].kind, Kind::Xor);
    // The residual this base produces is exactly `second XOR first`, and the
    // witness digest covers the two referenced payload streams (A then B).
    const Bytes residual = xor_bytes(second, first);
    EXPECT_EQ(c.witness.sha256, sha256_of(concat(first, second)));
    EXPECT_TRUE(expands_exactly(c, source));
    EXPECT_EQ(stats.bases, 1u);
    EXPECT_EQ(stats.candidates_verified, 1u);
    EXPECT_EQ(stats.dropped, 0u);
    // The residual is not assumed sparse: it is not, and the candidate exists.
    std::size_t nonzero = 0;
    for (const u8 b : residual) nonzero += (b == 0u) ? 0u : 1u;
    EXPECT_EQ(nonzero, 2u);
}

TEST(C15Index, NonExactNearHitIsDroppedNeverReturned) {
    // The same base, but the query range is *not* the base: an entry whose
    // stored payload is a different 256-byte window than the source really
    // holds cannot yield a verified candidate, and must be dropped.
    const Bytes tile = splitmix_bytes(64u, 0xBEEF);
    const Bytes base_bytes = concat(concat(tile, tile), concat(tile, tile));
    const Bytes query = splitmix_bytes(256u, 0xF00D);
    const Bytes source = concat(base_bytes, query);
    TestSource src{std::span<const u8>(source)};
    RefIndex index;

    ASSERT_TRUE(index.insert(make_candidate(src, seg(0u, 256u),
                                            repeat_fragment(tile, 4u, 0u),
                                            Origin::Generator, 1u,
                                            index_witness(BigInt(0), BigInt(0), 256u,
                                                          sha256_of(base_bytes))))
                    .ok());

    // A query window that does not match the source at its declared range: the
    // source really holds `query`, but we pass the *base+delta* bytes, so the
    // fragment expands to something else and §4.2 must reject it.
    Bytes window = query;
    window[7] ^= 0xFFu;
    NearScanStats stats;
    const auto candidates =
        index.near_candidates(src, seg(256u, 512u), std::span<const u8>(window), 8u,
                              &stats);
    ASSERT_TRUE(candidates.ok());
    EXPECT_TRUE(candidates.value().empty());
    EXPECT_EQ(stats.bases, 1u);
    EXPECT_EQ(stats.dropped, 1u);
    EXPECT_EQ(stats.candidates_verified, 0u);
}

TEST(C15Index, AlignedZeroResidualIsAnExactDuplicateNotANearOne) {
    const Bytes tile = splitmix_bytes(32u, 0x0042);
    const Bytes base_bytes = concat(concat(tile, tile), tile);
    const Bytes source = concat(base_bytes, base_bytes);
    TestSource src{std::span<const u8>(source)};
    RefIndex index;
    ASSERT_TRUE(index.insert(make_candidate(src, seg(0u, 96u),
                                            repeat_fragment(tile, 3u, 0u),
                                            Origin::Generator, 1u,
                                            index_witness(BigInt(0), BigInt(0), 96u,
                                                          sha256_of(base_bytes))))
                    .ok());
    NearScanStats stats;
    const auto candidates =
        index.near_candidates(src, seg(96u, 192u),
                              std::span<const u8>(source).subspan(96u, 96u), 8u,
                              &stats);
    ASSERT_TRUE(candidates.ok());
    EXPECT_TRUE(candidates.value().empty());
    EXPECT_EQ(stats.zero_residual, 1u);
    // ... while the exact path does find it.
    const auto exact = index.exact_candidate(src, seg(96u, 192u),
                                             std::span<const u8>(source).subspan(96u, 96u));
    ASSERT_TRUE(exact.ok());
    ASSERT_TRUE(exact.value().has_value());
    EXPECT_EQ(exact.value()->origin, Origin::IndexExact);
}

TEST(C15Index, ProposeMergesExactAndNearInTotalOrder) {
    const Bytes tile = splitmix_bytes(48u, 0x9001);
    const Bytes base_bytes = concat(tile, tile);            // 96 B
    Bytes near_bytes = base_bytes;
    near_bytes[5] ^= 0x11u;
    const Bytes source = concat(concat(base_bytes, near_bytes), base_bytes);
    TestSource src{std::span<const u8>(source)};
    RefIndex index;
    ASSERT_TRUE(index.insert(make_candidate(src, seg(0u, 96u),
                                            repeat_fragment(tile, 2u, 0u),
                                            Origin::Generator, 1u,
                                            index_witness(BigInt(0), BigInt(0), 96u,
                                                          sha256_of(base_bytes))))
                    .ok());
    const auto merged = index.propose(src, seg(96u, 192u),
                                      std::span<const u8>(source).subspan(96u, 96u), 8u);
    ASSERT_TRUE(merged.ok());
    ASSERT_EQ(merged.value().size(), 1u);
    EXPECT_EQ(merged.value().front().origin, Origin::IndexNear);
    EXPECT_TRUE(ordered(merged.value()));

    const auto merged_exact = index.propose(
        src, seg(192u, 288u), std::span<const u8>(source).subspan(192u, 96u), 8u);
    ASSERT_TRUE(merged_exact.ok());
    ASSERT_EQ(merged_exact.value().size(), 1u);
    EXPECT_EQ(merged_exact.value().front().origin, Origin::IndexExact);
    EXPECT_TRUE(ordered(merged_exact.value()));
}

// ===========================================================================
// Digest collision (E5 §5.4, §9)
// ===========================================================================

TEST(C15Index, DigestCollisionWithUnequalPayloadIsRetainedDistinctly) {
    // A real SHA-256 collision is not constructible; the state §5.4 and §9
    // describe is built through the gate-only key hook, then exercised through
    // the identical lookup/compare path the library uses.
    const Bytes payload_a = splitmix_bytes(64u, 0xAAA1);
    const Bytes payload_b = splitmix_bytes(64u, 0xBBB2);
    ASSERT_NE(payload_a, payload_b);
    // b at 0..64, a at 64..128, a again at 128..192, so `a` can be queried at a
    // range that is not the stored one.
    const Bytes source = concat(concat(concat(payload_b, payload_a), payload_a), payload_b);
    TestSource src{std::span<const u8>(source)};
    RefIndex index;

    // `b` is filed under `a`'s digest: the constructed collision.
    const std::array<u8, 32> key_a = sha256_of(payload_a);
    ASSERT_TRUE(index.insert_with_key(RefEntry{seg(0u, 64u), atom_fragment(payload_b)}, key_a)
                    .ok());
    // `a` is filed under its own digest — the same key.
    ASSERT_TRUE(index.insert_with_key(RefEntry{seg(64u, 128u), atom_fragment(payload_a)}, key_a)
                    .ok());
    EXPECT_EQ(index.entry_count(), 2u);   // both retained, never merged
    EXPECT_EQ(index.stats().merged, 0u);

    // The bucket holds both; the earliest is byte-compared first and rejected on
    // its bytes, then the real match is found: a digest hit is only a filter.
    ExactScanStats stats;
    const auto hit = index.exact_checked(
        src, seg(128u, 192u), std::span<const u8>(source).subspan(128u, 64u), &stats);
    ASSERT_TRUE(hit.ok());
    ASSERT_TRUE(hit.value().has_value());
    EXPECT_EQ(hit.value()->where.begin, BigInt(64));  // the byte-equal entry
    EXPECT_EQ(stats.bucket_entries, 2u);
    EXPECT_EQ(stats.byte_compared, 2u);
    EXPECT_TRUE(stats.found);

    // A payload whose digest is not the key never reaches the comparison: no
    // hit, and the index does not pretend the collision is a match.
    ExactScanStats stats_b;
    const auto miss_b =
        index.exact_checked(src, seg(192u, 256u), std::span<const u8>(payload_b), &stats_b);
    ASSERT_TRUE(miss_b.ok());
    EXPECT_FALSE(miss_b.value().has_value());
}

TEST(C15Index, StoredOrderIsTheCollisionOrderNotInsertionOrder) {
    // Insert two entries of the same key in the reverse of the canonical order.
    // The stored order is ascending by begin, so the earliest entry is the one
    // that answers.
    const Bytes payload_a = splitmix_bytes(32u, 0x1111);
    const Bytes payload_b = splitmix_bytes(32u, 0x2222);
    ASSERT_NE(payload_a, payload_b);
    const Bytes source = concat(concat(payload_a, payload_b), payload_a);
    // 0..32 a, 32..64 b, 64..96 a
    TestSource src{std::span<const u8>(source)};
    RefIndex index;
    ASSERT_TRUE(index.insert_with_key(RefEntry{seg(32u, 64u), atom_fragment(payload_b)},
                                      sha256_of(payload_a))
                    .ok());
    ASSERT_TRUE(index.insert_with_key(RefEntry{seg(0u, 32u), atom_fragment(payload_a)},
                                      sha256_of(payload_a))
                    .ok());
    EXPECT_EQ(index.entry_count(), 2u);
    ExactScanStats stats;
    const auto hit = index.exact_checked(
        src, seg(64u, 96u), std::span<const u8>(source).subspan(64u, 32u), &stats);
    ASSERT_TRUE(hit.ok());
    ASSERT_TRUE(hit.value().has_value());
    EXPECT_EQ(hit.value()->where.begin, BigInt(0));
    EXPECT_EQ(stats.byte_compared, 1u);  // begin 0 sorts before begin 32
}

// ===========================================================================
// Denotation (E5-I8)
// ===========================================================================

TEST(C15Index, RemovingTheIndexChangesSizeNotDenotation) {
    // With and without the index, every candidate the index contributes still
    // expands byte-exactly to its range.  The index adds candidates; it never
    // changes what any candidate denotes.
    const Bytes tile = splitmix_bytes(64u, 0xDEAD);
    const Bytes variant = concat(tile, tile);       // 128 B
    const Bytes source = concat(variant, variant);  // duplicate of the variant
    TestSource src{std::span<const u8>(source)};

    // A discoverer's base candidate set, as C12/C13/C14 produce it: here one
    // verified `Repeat` for the first variant, which is also valid at the
    // second (the two are byte-identical).
    const Ir fragment = repeat_fragment(tile, 2u, 0u);
    const Candidate base = make_candidate(src, seg(0u, 128u), fragment,
                                          Origin::Generator, 1u,
                                          index_witness(BigInt(0), BigInt(0), 128u,
                                                        sha256_of(variant)));
    EXPECT_TRUE(base.verified);
    EXPECT_TRUE(expands_exactly(base, source));

    RefIndex index;
    ASSERT_TRUE(index.insert(base).ok());
    const auto from_index = index.propose(src, seg(128u, 256u),
                                          std::span<const u8>(source).subspan(128u, 128u),
                                          16u);
    ASSERT_TRUE(from_index.ok());
    ASSERT_EQ(from_index.value().size(), 1u);
    EXPECT_TRUE(expands_exactly(from_index.value().front(), source));

    // Disabled index: no candidates from it at all.  Availability shrinks; no
    // denotation anywhere changes.
    RefIndex disabled;
    const auto from_disabled = disabled.propose(
        src, seg(128u, 256u), std::span<const u8>(source).subspan(128u, 128u), 16u);
    ASSERT_TRUE(from_disabled.ok());
    EXPECT_TRUE(from_disabled.value().empty());
}

TEST(C15Index, EveryReturnedCandidateExpandsByteExactly) {
    const Bytes tile = splitmix_bytes(40u, 0x55AA);
    const Bytes base_bytes = concat(concat(tile, tile), tile);
    Bytes near_bytes = base_bytes;
    near_bytes[3] ^= 0x77u;
    near_bytes[70] ^= 0x01u;
    const Bytes source = concat(concat(base_bytes, near_bytes), base_bytes);
    TestSource src{std::span<const u8>(source)};
    RefIndex index;
    ASSERT_TRUE(index.insert(make_candidate(src, seg(0u, 120u),
                                            repeat_fragment(tile, 3u, 0u),
                                            Origin::Generator, 1u,
                                            index_witness(BigInt(0), BigInt(0), 120u,
                                                          sha256_of(base_bytes))))
                    .ok());
    ASSERT_TRUE(index.insert(make_candidate(src, seg(120u, 240u),
                                            atom_fragment(near_bytes),
                                            Origin::Grammar, 0u,
                                            index_witness(BigInt(120), BigInt(120), 120u,
                                                          sha256_of(near_bytes))))
                    .ok());
    const auto all = index.propose(src, seg(240u, 360u),
                                   std::span<const u8>(source).subspan(240u, 120u), 16u);
    ASSERT_TRUE(all.ok());
    ASSERT_GE(all.value().size(), 1u);
    bool saw_exact = false;
    bool saw_near = false;
    for (const Candidate& c : all.value()) {
        EXPECT_TRUE(c.verified);
        EXPECT_TRUE(expands_exactly(c, source));
        saw_exact = saw_exact || c.origin == Origin::IndexExact;
        saw_near = saw_near || c.origin == Origin::IndexNear;
    }
    EXPECT_TRUE(saw_exact);
    EXPECT_TRUE(saw_near);
    EXPECT_TRUE(ordered(all.value()));
}

// ===========================================================================
// Determinism (E5-I5, §11)
// ===========================================================================

namespace {

struct Corpus {
    Bytes bytes;
    std::vector<Candidate> candidates;
};

// A deterministic two-segment corpus with three stored entries.
Corpus make_corpus() {
    const Bytes tile_a = splitmix_bytes(32u, 0x0A0A);
    const Bytes tile_b = text_bytes(96u);
    const Bytes block_a = concat(concat(tile_a, tile_a), tile_a);
    const Bytes block_b = concat(tile_b, tile_b);
    const Bytes source = concat(concat(block_a, block_b), concat(block_a, block_b));
    Corpus corpus;
    corpus.bytes = source;
    TestSource src{std::span<const u8>(corpus.bytes)};
    corpus.candidates.push_back(make_candidate(
        src, seg(0u, 96u), repeat_fragment(tile_a, 3u, 0u), Origin::Generator, 1u,
        index_witness(BigInt(0), BigInt(0), 96u, sha256_of(block_a))));
    corpus.candidates.push_back(make_candidate(
        src, seg(96u, 288u), repeat_fragment(tile_b, 2u, 0u), Origin::Grammar, 0u,
        index_witness(BigInt(96), BigInt(96), 192u, sha256_of(block_b))));
    return corpus;
}

std::string query_fingerprint(const RefIndex& index, std::span<const u8> source,
                              const std::vector<Segment>& queries) {
    TestSource src{source};
    std::string out;
    for (const Segment& q : queries) {
        const auto begin = q.begin.to_u64_checked().value_or(0u);
        const auto end = q.end.to_u64_checked().value_or(0u);
        const auto got = index.propose(src, q, source.subspan(begin, end - begin), 16u);
        out += got.ok() ? fingerprint(got.value()) : "error";
        out += "#";
    }
    return out;
}

}  // namespace

TEST(C15Index, InsertionOrderDoesNotAffectTheIndex) {
    const Corpus corpus = make_corpus();
    TestSource src{std::span<const u8>(corpus.bytes)};
    const std::vector<Segment> queries = {seg(192u, 384u), seg(288u, 576u), seg(0u, 96u)};

    RefIndex forward;
    for (const Candidate& c : corpus.candidates) ASSERT_TRUE(forward.insert(c).ok());
    RefIndex reverse;
    for (auto it = corpus.candidates.rbegin(); it != corpus.candidates.rend(); ++it) {
        ASSERT_TRUE(reverse.insert(*it).ok());
    }
    EXPECT_EQ(query_fingerprint(forward, corpus.bytes, queries),
             query_fingerprint(reverse, corpus.bytes, queries));
}

TEST(C15Index, TwoRunsAreByteIdentical) {
    const Corpus corpus = make_corpus();
    const std::vector<Segment> queries = {seg(0u, 96u), seg(96u, 288u), seg(384u, 480u)};
    std::string first;
    std::string second;
    for (int run = 0; run < 2; ++run) {
        RefIndex index;
        TestSource src{std::span<const u8>(corpus.bytes)};
        for (const Candidate& c : corpus.candidates) ASSERT_TRUE(index.insert(c).ok());
        const std::string got = query_fingerprint(index, corpus.bytes, queries);
        (run == 0 ? first : second) = got;
    }
    EXPECT_EQ(first, second);
}

TEST(C15Index, OneAndFourThreadsAreIdenticalOnAFrozenSnapshot) {
    const Corpus corpus = make_corpus();
    const std::vector<Segment> queries = {seg(0u, 96u), seg(96u, 288u),
                                          seg(384u, 480u), seg(480u, 576u)};
    RefIndex index;
    for (const Candidate& c : corpus.candidates) ASSERT_TRUE(index.insert(c).ok());
    const RefIndex frozen = index.snapshot();

    auto run_with_threads = [&](u32 threads) {
        std::vector<std::string> results(queries.size());
        if (threads <= 1u) {
            for (std::size_t i = 0; i < queries.size(); ++i) {
                results[i] = query_fingerprint(frozen, corpus.bytes, {queries[i]});
            }
            return results;
        }
        std::vector<std::thread> workers;
        for (u32 t = 0; t < threads; ++t) {
            workers.emplace_back([&, t]() {
                for (std::size_t i = t; i < queries.size(); i += threads) {
                    results[i] = query_fingerprint(frozen, corpus.bytes, {queries[i]});
                }
            });
        }
        for (auto& w : workers) w.join();
        return results;
    };

    const auto one = run_with_threads(1u);
    const auto four = run_with_threads(4u);
    EXPECT_EQ(one, four);

    // The serial merge inserts in segment begin, then candidate order, and is
    // byte-identical to the single-threaded build.
    RefIndex merged;
    std::vector<Candidate> ordered_candidates = corpus.candidates;
    std::sort(ordered_candidates.begin(), ordered_candidates.end(),
              [](const Candidate& a, const Candidate& b) {
                  if (a.where.begin != b.where.begin) return a.where.begin < b.where.begin;
                  return canonical_key(a.fragment, a.fragment.root) <
                         canonical_key(b.fragment, b.fragment.root);
              });
    for (const Candidate& c : ordered_candidates) ASSERT_TRUE(merged.insert(c).ok());
    EXPECT_EQ(query_fingerprint(merged, corpus.bytes, queries),
              query_fingerprint(frozen, corpus.bytes, queries));
}

TEST(C15Index, SnapshotNeverObservesLaterInsertions) {
    const Bytes tile = splitmix_bytes(24u, 0x77AA);
    const Bytes block = concat(tile, tile);
    const Bytes extra = splitmix_bytes(48u, 0x3344);
    const Bytes source = concat(concat(block, block), concat(extra, extra));
    TestSource src{std::span<const u8>(source)};
    RefIndex index;
    ASSERT_TRUE(index.insert(make_candidate(src, seg(0u, 48u), repeat_fragment(tile, 2u, 0u),
                                            Origin::Generator, 1u,
                                            index_witness(BigInt(0), BigInt(0), 48u,
                                                          sha256_of(block))))
                    .ok());
    RefIndex frozen = index.snapshot();
    ASSERT_TRUE(index.insert(make_candidate(src, seg(96u, 144u), atom_fragment(extra),
                                            Origin::Grammar, 0u,
                                            index_witness(BigInt(96), BigInt(96), 48u,
                                                          sha256_of(extra))))
                    .ok());
    EXPECT_EQ(frozen.entry_count(), 1u);
    EXPECT_EQ(index.entry_count(), 2u);
    // `extra` lives at 96..144 (and again at 144..192).
    const auto frozen_hit = frozen.exact_checked(
        src, seg(144u, 192u), std::span<const u8>(source).subspan(144u, 48u), nullptr);
    ASSERT_TRUE(frozen_hit.ok());
    EXPECT_FALSE(frozen_hit.value().has_value());  // extra is not in the snapshot
    const auto live_hit = index.exact_checked(
        src, seg(144u, 192u), std::span<const u8>(source).subspan(144u, 48u), nullptr);
    ASSERT_TRUE(live_hit.ok());
    ASSERT_TRUE(live_hit.value().has_value());
    EXPECT_EQ(live_hit.value()->where.begin, BigInt(96));
    EXPECT_EQ(live_hit.value()->where.end, BigInt(144));
}

TEST(C15Index, ClearForgetsEverythingAndSnapshotsKeepTheirs) {
    const Bytes block = splitmix_bytes(48u, 0x9988);
    const Bytes source = concat(block, block);
    TestSource src{std::span<const u8>(source)};
    RefIndex index;
    ASSERT_TRUE(index.insert(make_candidate(src, seg(0u, 48u), atom_fragment(block),
                                            Origin::Grammar, 0u,
                                            index_witness(BigInt(0), BigInt(0), 48u,
                                                          sha256_of(block))))
                    .ok());
    const RefIndex before = index.snapshot();
    index.clear();
    EXPECT_EQ(index.entry_count(), 0u);
    const auto after_clear = index.exact_checked(
        src, seg(48u, 96u), std::span<const u8>(source).subspan(48u, 48u), nullptr);
    ASSERT_TRUE(after_clear.ok());
    EXPECT_FALSE(after_clear.value().has_value());
    const auto before_hit = before.exact_checked(
        src, seg(48u, 96u), std::span<const u8>(source).subspan(48u, 48u), nullptr);
    ASSERT_TRUE(before_hit.ok());
    ASSERT_TRUE(before_hit.value().has_value());
}

// ===========================================================================
// Budget and memory (E5 §4.3, §9, R5)
// ===========================================================================

TEST(C15Index, EntryCapIsLimitAndStoresNothingFurther) {
    const Bytes tile = splitmix_bytes(16u, 0x0101);
    Bytes source;
    for (int i = 0; i < 8; ++i) source = concat(source, splitmix_bytes(16u, static_cast<u64>(i)));
    TestSource src{std::span<const u8>(source)};
    Budget budget;
    budget.index_candidates = 2u;
    RefIndex index{budget};
    for (int i = 0; i < 8; ++i) {
        const auto begin = static_cast<u64>(i) * 16u;
        const Bytes slice(source.begin() + static_cast<std::ptrdiff_t>(begin),
                          source.begin() + static_cast<std::ptrdiff_t>(begin + 16u));
        const auto status = index.insert(make_candidate(
            src, seg(begin, begin + 16u), atom_fragment(slice), Origin::Grammar, 0u,
            index_witness(BigInt(begin), BigInt(begin), 16u, sha256_of(slice))));
        if (i < 2) {
            EXPECT_TRUE(status.ok());
        } else {
            ASSERT_FALSE(status.ok());
            EXPECT_EQ(status.code(), MeasureCode::Limit);
        }
    }
    EXPECT_EQ(index.entry_count(), 2u);
    EXPECT_EQ(index.stats().refused, 6u);
}

TEST(C15Index, NearMemoryCapIsLimitWhileExactSearchContinues) {
    const Bytes tile = splitmix_bytes(32u, 0x2020);
    const Bytes block = concat(tile, tile);            // 64 B
    Bytes mutated = block;
    mutated[9] ^= 0x01u;
    const Bytes source = concat(concat(block, mutated), block);
    TestSource src{std::span<const u8>(source)};

    Budget budget;
    budget.index_candidates = 16u;
    RefIndex index{budget, 64u};  // memory cap: one 64-byte read, exact-only tail
    ASSERT_TRUE(index.insert(make_candidate(src, seg(0u, 64u), repeat_fragment(tile, 2u, 0u),
                                            Origin::Generator, 1u,
                                            index_witness(BigInt(0), BigInt(0), 64u,
                                                          sha256_of(block))))
                    .ok());

    // One equal-length base at a different range fits the cap exactly; a second
    // query would read another 64 bytes and must report `Limit`.
    NearScanStats ok_stats;
    const auto ok_near =
        index.near_candidates(src, seg(64u, 128u),
                              std::span<const u8>(source).subspan(64u, 64u), 8u, &ok_stats);
    ASSERT_TRUE(ok_near.ok());
    EXPECT_EQ(ok_stats.bytes_read, 64u);
    EXPECT_FALSE(ok_stats.memory_capped);

    NearScanStats capped;
    const auto capped_near = index.near_checked(
        src, seg(64u, 128u), std::span<const u8>(source).subspan(64u, 64u), 8u, 0u, &capped);
    ASSERT_FALSE(capped_near.ok());
    EXPECT_EQ(capped_near.code(), MeasureCode::Limit);
    EXPECT_TRUE(capped.memory_capped);
    // Exact search never consults the memory cap (§9).
    const auto exact = index.exact_checked(
        src, seg(128u, 192u), std::span<const u8>(source).subspan(128u, 64u), nullptr);
    ASSERT_TRUE(exact.ok());
    ASSERT_TRUE(exact.value().has_value());
}

TEST(C15Index, InsertMemoryCapRefusesBeyondTheCap) {
    const Bytes block = splitmix_bytes(64u, 0x4848);
    const Bytes source = concat(concat(block, block), block);
    TestSource src{std::span<const u8>(source)};
    Budget budget;
    budget.index_candidates = 16u;
    RefIndex index{budget, 100u};
    ASSERT_TRUE(index.insert(make_candidate(src, seg(0u, 64u), atom_fragment(block),
                                            Origin::Grammar, 0u,
                                            index_witness(BigInt(0), BigInt(0), 64u,
                                                          sha256_of(block))))
                    .ok());
    // The stored bytes are 64 > 100 - 64, so the second entry is refused.
    const auto second = index.insert(make_candidate(src, seg(64u, 128u), atom_fragment(block),
                                                    Origin::Grammar, 0u,
                                                    index_witness(BigInt(64), BigInt(64), 64u,
                                                                  sha256_of(block))));
    EXPECT_FALSE(second.ok());
    EXPECT_EQ(second.code(), MeasureCode::Limit);
    EXPECT_EQ(index.entry_count(), 1u);
    EXPECT_EQ(index.stats().stored_bytes, 64u);
}

TEST(C15Index, NearCandidateCapIsRespected) {
    // Three distinct equal-length bases at different ranges, each one byte away
    // from the query, so each yields a different near candidate.  The cap bounds
    // how many are returned; the uncapped scan returns all three.
    const Bytes query = splitmix_bytes(48u, 0x6363);
    std::vector<Bytes> bases;
    Bytes source;
    for (int i = 0; i < 3; ++i) {
        Bytes variant = query;
        variant[8u + static_cast<std::size_t>(i)] ^= 0x01u;
        bases.push_back(variant);
        source = concat(source, variant);
    }
    source = concat(source, query);  // the query window lives at 144..192
    TestSource src{std::span<const u8>(source)};
    RefIndex index;
    for (int i = 0; i < 3; ++i) {
        const auto begin = static_cast<u64>(i) * 48u;
        ASSERT_TRUE(index.insert(make_candidate(
            src, seg(begin, begin + 48u), atom_fragment(bases[static_cast<std::size_t>(i)]),
            Origin::Grammar, 0u,
            index_witness(BigInt(begin), BigInt(begin), 48u,
                          sha256_of(bases[static_cast<std::size_t>(i)]))))
                        .ok());
    }
    const auto all = index.near_candidates(
        src, seg(144u, 192u), std::span<const u8>(source).subspan(144u, 48u), 16u, nullptr);
    ASSERT_TRUE(all.ok());
    ASSERT_EQ(all.value().size(), 3u);
    EXPECT_TRUE(ordered(all.value()));

    NearScanStats capped_stats;
    const auto capped = index.near_candidates(src, seg(144u, 192u),
                                              std::span<const u8>(source).subspan(144u, 48u),
                                              2u, &capped_stats);
    ASSERT_TRUE(capped.ok());
    ASSERT_EQ(capped.value().size(), 2u);
    EXPECT_EQ(capped_stats.entry_cap, 2u);
    for (const Candidate& c : capped.value()) {
        EXPECT_TRUE(c.verified);
        EXPECT_TRUE(expands_exactly(c, source));
    }
    // The capped result is a prefix of the full ordered set (I4: the order does
    // not depend on how many were taken).
    for (std::size_t i = 0; i < capped.value().size(); ++i) {
        EXPECT_EQ(fingerprint({capped.value()[i]}), fingerprint({all.value()[i]}));
    }
}

// ===========================================================================
// Cross-segment and cross-scale sharing (E5 §5.4, §11)
// ===========================================================================

TEST(C15Index, CrossSegmentAndCrossScaleReferences) {
    // Two "segments" at different scales share a 256-byte phrase.  A base
    // inserted from the coarse segment answers a query in the fine one; the
    // returned candidate carries the *query* segment's identity.
    const Bytes phrase = splitmix_bytes(256u, 0xC15C);
    const Bytes gap = splitmix_bytes(1024u, 0x9A9A);
    const Bytes source = concat(concat(phrase, gap), phrase);
    TestSource src{std::span<const u8>(source)};
    RefIndex index;

    Segment coarse;
    coarse.begin = BigInt(0);
    coarse.end = BigInt(1280);
    coarse.depth = 1u;
    coarse.level = 6u;
    const Ir base = atom_fragment(phrase);
    ASSERT_TRUE(index.insert(make_candidate(src, seg(0u, 256u), base, Origin::Grammar, 0u,
                                            index_witness(BigInt(0), BigInt(0), 256u,
                                                          sha256_of(phrase))))
                    .ok());

    Segment fine;
    fine.begin = BigInt(1280);
    fine.end = BigInt(1536);
    fine.depth = 4u;
    fine.level = 2u;
    const auto candidate = index.exact_candidate(
        src, fine, std::span<const u8>(source).subspan(1280u, 256u));
    ASSERT_TRUE(candidate.ok());
    ASSERT_TRUE(candidate.value().has_value());
    EXPECT_EQ(candidate.value()->where, fine);       // the query's segment identity
    EXPECT_EQ(candidate.value()->witness.a_begin, BigInt(0));  // the earlier range
    EXPECT_TRUE(expands_exactly(*candidate.value(), source));
    (void)coarse;
}

TEST(C15Index, CrossScaleNearReferenceKeepsTheQuerySegment) {
    const Bytes phrase = splitmix_bytes(128u, 0xC15D);
    const Bytes gap = splitmix_bytes(512u, 0x8B8B);
    Bytes variant = phrase;
    variant[3] ^= 0x20u;
    const Bytes source = concat(concat(phrase, gap), variant);
    TestSource src{std::span<const u8>(source)};
    RefIndex index;
    ASSERT_TRUE(index.insert(make_candidate(src, seg(0u, 128u), atom_fragment(phrase),
                                            Origin::Grammar, 0u,
                                            index_witness(BigInt(0), BigInt(0), 128u,
                                                          sha256_of(phrase))))
                    .ok());
    Segment coarse;
    coarse.begin = BigInt(640);
    coarse.end = BigInt(768);
    coarse.depth = 2u;
    coarse.level = 8u;
    const auto proposed =
        index.propose(src, coarse, std::span<const u8>(source).subspan(640u, 128u), 4u);
    ASSERT_TRUE(proposed.ok());
    ASSERT_EQ(proposed.value().size(), 1u);
    EXPECT_EQ(proposed.value().front().origin, Origin::IndexNear);
    EXPECT_EQ(proposed.value().front().where, coarse);
    EXPECT_TRUE(expands_exactly(proposed.value().front(), source));
}

// ===========================================================================
// General fragments: nested structure and a large window (S6)
// ===========================================================================

TEST(C15Index, NestedBaseFragmentIsSplicedNotRebuilt) {
    // The base is `Concat(Repeat(Atom(tile), 2, 0), Atom(tail))`: a nested,
    // non-trivial fragment.  The near candidate must extend it by a new `Xor`
    // root and still expand exactly.
    const Bytes tile = splitmix_bytes(32u, 0x5151);
    const Bytes tail = splitmix_bytes(48u, 0x6262);
    const Bytes block = concat(concat(tile, tile), tail);  // 112 B
    Bytes variant = block;
    variant[70] ^= 0x0Fu;
    const Bytes source = concat(concat(block, variant), block);
    TestSource src{std::span<const u8>(source)};
    RefIndex index;

    Dag dag;
    const auto atom_id = dag.add_atom(tile);
    ASSERT_TRUE(atom_id.ok());
    Node atom_node;
    atom_node.kind = Kind::Atom;
    atom_node.a = BigInt(static_cast<u64>(atom_id.value()));
    const auto atom_root = dag.add_node(std::move(atom_node));
    ASSERT_TRUE(atom_root.ok());
    Node repeat;
    repeat.kind = Kind::Repeat;
    repeat.args = {atom_root.value()};
    repeat.a = BigInt(2);
    repeat.b = BigInt(0);
    const auto repeat_root = dag.add_node(std::move(repeat));
    ASSERT_TRUE(repeat_root.ok());
    const auto tail_id = dag.add_atom(tail);
    ASSERT_TRUE(tail_id.ok());
    Node tail_atom;
    tail_atom.kind = Kind::Atom;
    tail_atom.a = BigInt(static_cast<u64>(tail_id.value()));
    const auto tail_root = dag.add_node(std::move(tail_atom));
    ASSERT_TRUE(tail_root.ok());
    Node concat_node;
    concat_node.kind = Kind::Concat;
    concat_node.args = {repeat_root.value(), tail_root.value()};
    const auto concat_root = dag.add_node(std::move(concat_node));
    ASSERT_TRUE(concat_root.ok());
    auto built = std::move(dag).finish(concat_root.value());
    ASSERT_TRUE(built.ok());
    auto canonical = canon(built.value());
    ASSERT_TRUE(canonical.ok());
    ASSERT_EQ(canonical.value().total_length, BigInt(112));

    ASSERT_TRUE(index.insert(make_candidate(src, seg(0u, 112u), canonical.value(),
                                            Origin::Grammar, 0u,
                                            index_witness(BigInt(0), BigInt(0), 112u,
                                                          sha256_of(block))))
                    .ok());
    const auto proposed =
        index.propose(src, seg(112u, 224u), std::span<const u8>(source).subspan(112u, 112u), 8u);
    ASSERT_TRUE(proposed.ok());
    ASSERT_EQ(proposed.value().size(), 1u);
    const Candidate& c = proposed.value().front();
    EXPECT_EQ(c.origin, Origin::IndexNear);
    EXPECT_EQ(c.fragment.nodes[c.fragment.root].kind, Kind::Xor);
    EXPECT_TRUE(c.verified);
    EXPECT_TRUE(expands_exactly(c, source));
}

TEST(C15Index, LargeWindowIsStoredAndReproducedExactly) {
    // A 1 MiB base exceeds the E2 atom record bound, so the fragment is a
    // `Repeat` over a 4 KiB tile; the near candidate must re-canonicalise that
    // fragment (S6) and still expand byte-exactly over 1 MiB.
    const Bytes tile = splitmix_bytes(4096u, 0xC15E);
    const std::size_t repeats = 256u;  // 1 MiB
    const Bytes block = concat(concat(tile, tile), tile);
    Bytes large;
    for (std::size_t i = 0; i < repeats; ++i) large = concat(large, tile);
    ASSERT_EQ(large.size(), 1u << 20);

    Bytes variant = large;
    variant[500000u] ^= 0x80u;
    const Bytes source = concat(concat(large, variant), large);
    TestSource src{std::span<const u8>(source)};
    RefIndex index;
    const Ir fragment = repeat_fragment(tile, repeats, 0u);
    ASSERT_EQ(fragment.total_length, BigInt(1u << 20));
    ASSERT_TRUE(index.insert(make_candidate(src, seg(0u, 1u << 20), fragment,
                                            Origin::Generator, 1u,
                                            index_witness(BigInt(0), BigInt(0), 1u << 20,
                                                          sha256_of(large))))
                    .ok());
    EXPECT_EQ(index.stats().stored_bytes, 1u << 20);

    const auto proposed = index.propose(src, seg(2u << 20, 3u << 20),
                                        std::span<const u8>(source).subspan(2u << 20, 1u << 20),
                                        4u);
    ASSERT_TRUE(proposed.ok());
    ASSERT_EQ(proposed.value().size(), 1u);
    const Candidate& c = proposed.value().front();
    EXPECT_EQ(c.origin, Origin::IndexExact);
    EXPECT_TRUE(expands_exactly(c, source));

    NearScanStats near_stats;
    const auto near = index.near_candidates(src, seg(1u << 20, 2u << 20),
                                            std::span<const u8>(source).subspan(1u << 20, 1u << 20),
                                            4u, &near_stats);
    ASSERT_TRUE(near.ok());
    ASSERT_EQ(near.value().size(), 1u);
    EXPECT_EQ(near.value().front().origin, Origin::IndexNear);
    EXPECT_TRUE(expands_exactly(near.value().front(), source));
    EXPECT_EQ(near_stats.bytes_read, 1u << 20);
    (void)block;
}

// ===========================================================================
// Errors (E5 §9)
// ===========================================================================

TEST(C15Index, UnverifiedInsertIsInvalid) {
    const Bytes block = splitmix_bytes(32u, 0x1313);
    TestSource src{std::span<const u8>(block)};
    Candidate c = make_candidate(src, seg(0u, 32u), atom_fragment(block),
                                 Origin::Grammar, 0u,
                                 index_witness(BigInt(0), BigInt(0), 32u,
                                               sha256_of(block)));
    c.verified = false;
    RefIndex index;
    const auto status = index.insert(c);
    EXPECT_FALSE(status.ok());
    EXPECT_EQ(status.code(), MeasureCode::Invalid);
    EXPECT_EQ(index.entry_count(), 0u);
}

TEST(C15Index, MalformedEntriesAreInvalid) {
    const Bytes block = splitmix_bytes(32u, 0x1414);
    RefIndex index;
    // Reversed range.
    EXPECT_EQ(index.insert_with_key(RefEntry{seg(32u, 0u), atom_fragment(block)},
                                    sha256_of(block))
                  .code(),
              MeasureCode::Invalid);
    // Zero-length range.
    EXPECT_EQ(index.insert_with_key(RefEntry{seg(0u, 0u), atom_fragment(block)},
                                    sha256_of(block))
                  .code(),
              MeasureCode::Invalid);
    // Length mismatch: a 32-byte fragment declared over a 64-byte range.
    EXPECT_EQ(index.insert_with_key(RefEntry{seg(0u, 64u), atom_fragment(block)},
                                    sha256_of(block))
                  .code(),
              MeasureCode::Invalid);
    // Not canonical: a hand-built `Concat` of one child.
    Ir bad = atom_fragment(block);
    Node concat;
    concat.kind = Kind::Concat;
    concat.args = {bad.root};
    concat.length = bad.nodes[bad.root].length;
    bad.nodes.push_back(std::move(concat));
    bad.root = static_cast<u32>(bad.nodes.size() - 1u);
    EXPECT_EQ(index.insert_with_key(RefEntry{seg(0u, 32u), bad}, sha256_of(block)).code(),
              MeasureCode::Invalid);
    EXPECT_EQ(index.entry_count(), 0u);
}

TEST(C15Index, UnreadableSourceIsIo) {
    const Bytes block = splitmix_bytes(32u, 0x1515);
    const Bytes other = splitmix_bytes(32u, 0x1616);
    const Bytes source = concat(block, other);
    TestSource src{std::span<const u8>(source)};
    RefIndex index;
    ASSERT_TRUE(index.insert(make_candidate(src, seg(0u, 32u), atom_fragment(block),
                                            Origin::Grammar, 0u,
                                            index_witness(BigInt(0), BigInt(0), 32u,
                                                          sha256_of(block))))
                    .ok());
    src.fail = true;
    // Exact search compares the stored payload against the source; an
    // unreadable medium is `Io`, never a silent miss.  The query is `block`
    // again, so the stored entry is admitted by the digest filter and the
    // byte comparison is attempted.
    const auto exact =
        index.exact_checked(src, seg(32u, 64u), std::span<const u8>(block), nullptr);
    ASSERT_FALSE(exact.ok());
    EXPECT_EQ(exact.code(), MeasureCode::Io);
    // Near search re-reads the earlier payload; same answer.
    const auto near = index.near_checked(src, seg(32u, 64u), std::span<const u8>(block), 4u,
                                         1024u, nullptr);
    ASSERT_FALSE(near.ok());
    EXPECT_EQ(near.code(), MeasureCode::Io);
    // The convenience shapes collapse the error to "nothing found", and never
    // fabricate a result from an unreadable source.
    EXPECT_FALSE(index.exact(src, seg(32u, 64u), std::span<const u8>(block)).has_value());
    EXPECT_TRUE(index.near(src, seg(32u, 64u), std::span<const u8>(block), 4u).empty());
}

// ===========================================================================
// Witness schema (E5 §4.1, R3)
// ===========================================================================

TEST(C15Index, WitnessFieldsMatchTheDocumentedSchema) {
    const Bytes block = splitmix_bytes(64u, 0x1616);
    const Bytes source = concat(block, block);
    TestSource src{std::span<const u8>(source)};
    RefIndex index;
    ASSERT_TRUE(index.insert(make_candidate(src, seg(0u, 64u), atom_fragment(block),
                                            Origin::Grammar, 0u,
                                            index_witness(BigInt(0), BigInt(0), 64u,
                                                          sha256_of(block))))
                    .ok());
    const auto c = index.exact_candidate(src, seg(64u, 128u),
                                         std::span<const u8>(source).subspan(64u, 64u));
    ASSERT_TRUE(c.ok());
    ASSERT_TRUE(c.value().has_value());
    const Witness& w = c.value()->witness;
    EXPECT_EQ(w.a_begin, BigInt(0));       // the earlier range
    EXPECT_EQ(w.b_begin, BigInt(64));      // the query range
    EXPECT_EQ(w.len, BigInt(64));
    EXPECT_EQ(w.morph, 0u);
    EXPECT_EQ(w.param, 0u);
    EXPECT_EQ(w.sha256, sha256_of(block));  // the payload digest
    EXPECT_EQ(c.value()->est_bits, 0u);     // never a size claim
    EXPECT_EQ(c.value()->fragment.atoms.front().klass, 0u);  // E5-I11
}

TEST(C15Index, StatsReportTheScanWork) {
    const Bytes block = splitmix_bytes(48u, 0x1717);
    Bytes broken = block;
    broken[0] ^= 0x01u;
    // 0..48 block, 48..96 block, 96..144 broken, 144..192 block
    const Bytes source = concat(concat(concat(block, block), broken), block);
    TestSource src{std::span<const u8>(source)};
    RefIndex index;
    ASSERT_TRUE(index.insert(make_candidate(src, seg(0u, 48u), atom_fragment(block),
                                            Origin::Grammar, 0u,
                                            index_witness(BigInt(0), BigInt(0), 48u,
                                                          sha256_of(block))))
                    .ok());
    const RefIndexStats& stats = index.stats();
    EXPECT_EQ(stats.insertions, 1u);
    EXPECT_EQ(stats.entries, 1u);
    EXPECT_EQ(stats.stored_bytes, 48u);
    EXPECT_EQ(stats.merged, 0u);
    EXPECT_EQ(stats.refused, 0u);

    ExactScanStats exact;
    (void)index.exact_checked(src, seg(144u, 192u),
                              std::span<const u8>(source).subspan(144u, 48u), &exact);
    EXPECT_TRUE(exact.found);
    EXPECT_EQ(exact.byte_compared, 1u);

    NearScanStats near;
    // The query range 96..144 holds `broken`, one byte away from the stored
    // base at 0..48, so the base is a near duplicate with a one-byte residual.
    const auto got = index.near_candidates(
        src, seg(96u, 144u), std::span<const u8>(source).subspan(96u, 48u), 4u, &near);
    ASSERT_TRUE(got.ok());
    EXPECT_EQ(near.entries_considered, 1u);
    EXPECT_EQ(near.bases, 1u);
    EXPECT_EQ(near.bytes_read, 48u);
    EXPECT_EQ(near.candidates_verified, 1u);
    EXPECT_EQ(near.dropped, 0u);
}

TEST(C15Index, ReInsertingTheSameEntryMerges) {
    const Bytes block = splitmix_bytes(16u, 0x1818);
    TestSource src{std::span<const u8>(block)};
    RefIndex index;
    const Candidate c = make_candidate(src, seg(0u, 16u), atom_fragment(block),
                                       Origin::Grammar, 0u,
                                       index_witness(BigInt(0), BigInt(0), 16u,
                                                     sha256_of(block)));
    ASSERT_TRUE(index.insert(c).ok());
    ASSERT_TRUE(index.insert(c).ok());
    EXPECT_EQ(index.entry_count(), 1u);
    EXPECT_EQ(index.stats().merged, 1u);
}

}  // namespace
}  // namespace marp::v2
