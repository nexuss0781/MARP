// MARP v2 — E5 STRUCTURE — C13 TRANSFORM — GoogleTest suite.
//
// Acceptance coverage (C13 prompt §5, MARP2-E5 §4–6, §8–9):
//   * every transform family 0–6 with exact constructed witnesses
//     (transpose/stride, endianness, bit reversal, inversion, rotation,
//     whole-segment reversal, XOR reference, delta/predictor residual,
//     long exact match);
//   * near-miss traps: one-byte-off transpose / morph / reversal / match /
//     ramp produce no candidate for the broken relation, never an
//     approximate one;
//   * witness fields exactly as constructed; unused fields zeroed;
//   * every returned candidate re-checked with an independent expander that
//     shares no code with the E2 evaluator;
//   * total candidate ordering and 1-vs-4 thread determinism;
//   * forced tiny transform_trials and the candidate cap `Limit`;
//   * `Io` for an unreadable source and `Invalid` for a malformed segment.

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

// GCC 15's -Wnull-dereference misfires inside libstdc++ <vector>
// (bits/stl_vector.h:1119, vector::size()) for the recursive, reference-based
// independent expander in this test TU (see the identical note in
// engine/src/e5/c13_gate.cpp).  Suppression is confined to this test TU; the
// C13 library keeps the complete strict warning set.
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wnull-dereference"
#endif

#include "mapr/e1_sha256.hpp"
#include "mapr/e2/e2_canon.hpp"
#include "mapr/e2/e2_eval.hpp"
#include "mapr/e2/e2_term.hpp"
#include "mapr/e4/e4_measure.hpp"
#include "mapr/e4/e4_segment.hpp"
#include "mapr/e5/e5_grammar.hpp"
#include "mapr/e5/e5_structure.hpp"
#include "mapr/e5/e5_transform.hpp"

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

// Column-major transpose of a k x m row-major matrix (family 0 ground truth).
Bytes transpose(const Bytes& a, std::size_t k, std::size_t m) {
    Bytes out(a.size());
    std::size_t at = 0;
    for (std::size_t col = 0; col < m; ++col) {
        for (std::size_t row = 0; row < k; ++row) {
            out[at++] = a[row * m + col];
        }
    }
    return out;
}

// Interleave(rows, s) denotation: m/s blocks, each s-byte block taken from
// every child in child order (E2 §4.5 / C03 reference).
Bytes stride_reshape(const Bytes& a, std::size_t k, std::size_t m, std::size_t s) {
    Bytes out(a.size());
    std::size_t at = 0;
    for (std::size_t block = 0; block < m / s; ++block) {
        for (std::size_t row = 0; row < k; ++row) {
            for (std::size_t j = 0; j < s; ++j) {
                out[at++] = a[row * m + block * s + j];
            }
        }
    }
    return out;
}

u8 bitrev8(u8 x) {
    u8 out = 0;
    for (int i = 0; i < 8; ++i) {
        out = static_cast<u8>((out << 1) | ((x >> i) & 1u));
    }
    return out;
}

u8 rotl8(u8 x, u8 k) {
    return static_cast<u8>((x << k) | (x >> static_cast<u8>(8 - k)));
}

u8 rotr8(u8 x, u8 k) {
    return static_cast<u8>((x >> k) | (x << static_cast<u8>(8 - k)));
}

// Independent morph application (E2 §4.6 catalogue, 1..9).
Bytes morph_bytes(const Bytes& a, u8 morph, u8 k) {
    Bytes out = a;
    const std::size_t n = out.size();
    switch (morph) {
        case 1:
            for (auto& b : out) b = bitrev8(b);
            break;
        case 2:
            for (auto& b : out) b = static_cast<u8>(~b);
            break;
        case 3:
            for (std::size_t i = 0; i + 1 < n; i += 2) std::swap(out[i], out[i + 1]);
            break;
        case 4:
            for (std::size_t i = 0; i + 3 < n; i += 4) {
                std::swap(out[i], out[i + 3]);
                std::swap(out[i + 1], out[i + 2]);
            }
            break;
        case 5:
            for (std::size_t i = 0; i + 7 < n; i += 8) {
                for (std::size_t j = 0; j < 4; ++j) std::swap(out[i + j], out[i + 7 - j]);
            }
            break;
        case 6:
            for (auto& b : out) b = rotl8(b, k);
            break;
        case 7:
            for (auto& b : out) b = rotr8(b, k);
            break;
        case 8:
            std::reverse(out.begin(), out.end());
            break;
        case 9:
            std::reverse(out.begin(), out.end());
            for (auto& b : out) b = bitrev8(b);
            break;
        default:
            out.clear();
            break;
    }
    return out;
}

Bytes xor_bytes(const Bytes& a, const Bytes& b) {
    Bytes out(a.size());
    for (std::size_t i = 0; i < a.size(); ++i) out[i] = static_cast<u8>(a[i] ^ b[i]);
    return out;
}

// Independent forward predictor (E2 §4.11 / parent §3.6 recurrences).
Bytes predictor_forward(u8 pid, u32 param, const Bytes& residual) {
    const std::size_t n = residual.size();
    Bytes out(n, 0u);
    if (n == 0u) return out;
    switch (pid) {
        case 0:
            out[0] = residual[0];
            for (std::size_t i = 1; i < n; ++i) {
                out[i] = static_cast<u8>((residual[i] + out[i - 1]) & 0xFFu);
            }
            break;
        case 1:
            out[0] = residual[0];
            for (std::size_t i = 1; i < n; ++i) {
                out[i] = static_cast<u8>(residual[i] ^ out[i - 1]);
            }
            break;
        case 2:
            out[0] = residual[0];
            if (n > 1u) out[1] = residual[1];
            for (std::size_t i = 2; i < n; ++i) {
                out[i] = static_cast<u8>((2u * out[i - 1] - out[i - 2]) & 0xFFu);
            }
            break;
        case 3:
        case 4:
            for (std::size_t i = 0; i < n; ++i) {
                const u8 previous =
                    (i < static_cast<std::size_t>(param)) ? 0u : out[i - param];
                out[i] = (pid == 3u) ? static_cast<u8>(residual[i] ^ previous)
                                     : static_cast<u8>((residual[i] + previous) & 0xFFu);
            }
            break;
        default:
            break;
    }
    return out;
}

// Independent residual formulas (the documented C13 witness-input rule).
Bytes residual_delta8(const Bytes& b) {
    Bytes r(b.size());
    if (!b.empty()) {
        r[0] = b[0];
        for (std::size_t i = 1; i < b.size(); ++i) {
            r[i] = static_cast<u8>((b[i] - b[i - 1]) & 0xFFu);
        }
    }
    return r;
}

Bytes residual_linear2(const Bytes& b) {
    Bytes r(b.size());
    if (!b.empty()) {
        r[0] = b[0];
        if (b.size() > 1u) r[1] = b[1];
        for (std::size_t i = 2; i < b.size(); ++i) {
            r[i] = static_cast<u8>((b[i] - 2u * b[i - 1] + b[i - 2]) & 0xFFu);
        }
    }
    return r;
}

Bytes residual_stride_delta(const Bytes& b, u32 param) {
    Bytes r(b.size());
    for (std::size_t i = 0; i < b.size(); ++i) {
        const u8 previous = (i < static_cast<std::size_t>(param)) ? 0u : b[i - param];
        r[i] = static_cast<u8>((b[i] - previous) & 0xFFu);
    }
    return r;
}

// Witness digest rule (documented in the C13 report): SHA-256 of the witness
// input streams in order: A then B (family 5: residual then B).
std::array<u8, 32> witness_digest(const Bytes& a, const Bytes& b) {
    mapr::Sha256 ctx;
    ctx.update(std::string_view(reinterpret_cast<const char*>(a.data()), a.size()));
    ctx.update(std::string_view(reinterpret_cast<const char*>(b.data()), b.size()));
    const auto digest = ctx.finish();
    EXPECT_TRUE(digest.ok());
    return digest.value();
}

// ---------------------------------------------------------------------------
// Independent expander: shares no code with E2 evaluation
// ---------------------------------------------------------------------------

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
            out.insert(out.end(),
                       child.begin() + static_cast<std::ptrdiff_t>(*start),
                       child.begin() + static_cast<std::ptrdiff_t>(*start + *length));
            return true;
        }
        case Kind::Morph: {
            if (node.args.size() != 1u) return false;
            Bytes child;
            if (!expand_node(ir, node.args[0], child, depth + 1u)) return false;
            Bytes mapped = morph_bytes(child, node.morph, node.morph_k);
            if (mapped.size() != child.size()) return false;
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
                               c.begin() +
                                   static_cast<std::ptrdiff_t>((block + 1u) * *stride));
                }
            }
            return true;
        }
        case Kind::Predictor: {
            if (node.args.size() != 1u) return false;
            Bytes residual;
            if (!expand_node(ir, node.args[0], residual, depth + 1u)) return false;
            const Bytes mapped =
                predictor_forward(node.predictor_id, node.predictor_param, residual);
            if (mapped.size() != residual.size()) return false;
            out.insert(out.end(), mapped.begin(), mapped.end());
            return true;
        }
        default:
            return false;  // C13 must never emit Lfsr or Affine
    }
}

bool transform_algebra_only(const Ir& ir) {
    for (const Node& node : ir.nodes) {
        switch (node.kind) {
            case Kind::Empty:
            case Kind::Atom:
            case Kind::Zero:
            case Kind::Concat:
            case Kind::Repeat:
            case Kind::Slice:
            case Kind::Morph:
            case Kind::Xor:
            case Kind::Interleave:
            case Kind::Predictor:
                break;
            default:
                return false;
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// Shared assertions
// ---------------------------------------------------------------------------

Segment range_segment(u64 begin, u64 end) {
    return Segment{BigInt(begin), BigInt(end), 0u, 0u};
}

Segment whole(const Bytes& bytes) {
    return range_segment(0u, static_cast<u64>(bytes.size()));
}

void expect_candidate_exact(const Candidate& candidate, const Bytes& bytes) {
    const auto begin = candidate.where.begin.to_u64_checked();
    const auto end = candidate.where.end.to_u64_checked();
    ASSERT_TRUE(begin.has_value() && end.has_value());
    ASSERT_LE(*begin, *end);
    ASSERT_LE(*end, static_cast<u64>(bytes.size()));
    EXPECT_TRUE(candidate.verified);
    EXPECT_EQ(candidate.est_bits, 0u);
    EXPECT_EQ(candidate.origin, Origin::Transform);
    ASSERT_TRUE(check_well_formed(candidate.fragment).ok());
    ASSERT_TRUE(check_canonical(candidate.fragment).ok());
    ASSERT_TRUE(transform_algebra_only(candidate.fragment));
    EXPECT_EQ(candidate.fragment.total_length, BigInt(*end - *begin));
    for (const Atom& atom : candidate.fragment.atoms) {
        EXPECT_EQ(atom.klass, 0u) << "atoms carry no class (E5-I11)";
    }
    Bytes expanded;
    ASSERT_TRUE(expand_node(candidate.fragment, candidate.fragment.root, expanded));
    ASSERT_EQ(expanded.size(), static_cast<std::size_t>(*end - *begin));
    const Bytes expected(bytes.begin() + static_cast<std::ptrdiff_t>(*begin),
                         bytes.begin() + static_cast<std::ptrdiff_t>(*end));
    EXPECT_EQ(expanded, expected);
}

// Overload that has a source in hand for the shared predicate.
void expect_candidate_exact(Source& source, const Candidate& candidate,
                            const Bytes& bytes) {
    expect_candidate_exact(candidate, bytes);
    const auto verdict = verify_candidate(source, candidate);
    ASSERT_TRUE(verdict.ok());
    EXPECT_TRUE(verdict.value());
}

bool candidate_key_less(const Candidate& a, const Candidate& b) {
    if (a.where.begin != b.where.begin) return a.where.begin < b.where.begin;
    if (a.where.end != b.where.end) return a.where.end < b.where.end;
    if (a.origin != b.origin) return static_cast<u8>(a.origin) < static_cast<u8>(b.origin);
    if (a.family != b.family) return a.family < b.family;
    const std::string ka = canonical_key(a.fragment, a.fragment.root);
    const std::string kb = canonical_key(b.fragment, b.fragment.root);
    if (ka != kb) return ka < kb;
    return a.witness.sha256 < b.witness.sha256;
}

std::string fingerprint(const std::vector<Candidate>& candidates) {
    std::string out;
    for (const Candidate& c : candidates) {
        out += c.where.begin.to_decimal() + "-" + c.where.end.to_decimal() + "|";
        out += std::to_string(static_cast<int>(c.origin)) + "|";
        out += std::to_string(static_cast<int>(c.family)) + "|";
        out += c.witness.a_begin.to_decimal() + "-" + c.witness.b_begin.to_decimal() + "-";
        out += c.witness.len.to_decimal() + "-" + std::to_string(static_cast<int>(c.witness.morph));
        out += "-" + std::to_string(c.witness.param) + "|";
        out += canonical_key(c.fragment, c.fragment.root) + "|";
        for (const u8 byte : c.witness.sha256) {
            static constexpr char kHex[] = "0123456789abcdef";
            out.push_back(kHex[(byte >> 4) & 0xFu]);
            out.push_back(kHex[byte & 0xFu]);
        }
        out += "|";
        for (const Atom& atom : c.fragment.atoms) {
            for (const u8 byte : atom.sha256) {
                static constexpr char kHex[] = "0123456789abcdef";
                out.push_back(kHex[(byte >> 4) & 0xFu]);
                out.push_back(kHex[byte & 0xFu]);
            }
            out += ";";
        }
        out += "\n";
    }
    return out;
}

const Candidate* find_witness(const std::vector<Candidate>& candidates, u8 family,
                              u64 a_begin, u8 morph, u32 param) {
    for (const Candidate& c : candidates) {
        if (c.family == family && c.witness.a_begin == BigInt(a_begin) &&
            c.witness.morph == morph && c.witness.param == param) {
            return &c;
        }
    }
    return nullptr;
}

std::size_t count_family(const std::vector<Candidate>& candidates, u8 family) {
    std::size_t n = 0;
    for (const Candidate& c : candidates) {
        if (c.family == family) ++n;
    }
    return n;
}

// ---------------------------------------------------------------------------
// Family fixtures
// ---------------------------------------------------------------------------

struct Built {
    Bytes bytes;
    Segment segment;
    Bytes b;      // segment payload (target range)
    Bytes a;      // reference range payload used to construct b
    u64 a_begin = 0;
    u64 b_begin = 0;
};

Built transpose_fixture(bool near_miss) {
    Built out;
    out.a = splitmix_bytes(1024u, 0x1357);
    out.b = transpose(out.a, 32u, 32u);
    if (near_miss) out.b[7] ^= 0x01u;
    out.bytes = out.a;
    out.bytes.insert(out.bytes.end(), out.b.begin(), out.b.end());
    out.a_begin = 0u;
    out.b_begin = 1024u;
    out.segment = range_segment(1024u, 2048u);
    return out;
}

Built stride_fixture() {
    Built out;
    out.a = splitmix_bytes(1024u, 0x2468);
    out.b = stride_reshape(out.a, 8u, 128u, 4u);
    out.bytes = out.a;
    out.bytes.insert(out.bytes.end(), out.b.begin(), out.b.end());
    out.a_begin = 0u;
    out.b_begin = 1024u;
    out.segment = range_segment(1024u, 2048u);
    return out;
}

Built morph_fixture(u8 morph, u8 k, bool near_miss) {
    Built out;
    out.a = splitmix_bytes(512u, 0x9ACE ^ morph);
    out.b = morph_bytes(out.a, morph, k);
    if (near_miss) out.b[11] ^= 0x01u;
    out.bytes = out.a;
    out.bytes.insert(out.bytes.end(), out.b.begin(), out.b.end());
    out.a_begin = 0u;
    out.b_begin = 512u;
    out.segment = range_segment(512u, 1024u);
    return out;
}

Built xor_fixture() {
    Built out;
    out.a = splitmix_bytes(512u, 0x1122);
    Bytes x(512u);
    for (std::size_t i = 0; i < x.size(); ++i) {
        x[i] = static_cast<u8>(0xA5u ^ (i & 0xFFu));
    }
    out.b = xor_bytes(out.a, x);
    out.bytes = out.a;
    out.bytes.insert(out.bytes.end(), out.b.begin(), out.b.end());
    out.a_begin = 0u;
    out.b_begin = 512u;
    out.segment = range_segment(512u, 1024u);
    return out;
}

Built ramp_fixture(bool near_miss) {
    Built out;
    out.a.clear();
    out.b.resize(512u);
    for (std::size_t i = 0; i < out.b.size(); ++i) {
        out.b[i] = static_cast<u8>((3u + 7u * i) & 0xFFu);
    }
    if (near_miss) out.b[200] ^= 0x01u;
    out.bytes = out.b;
    out.a_begin = 0u;
    out.b_begin = 0u;
    out.segment = range_segment(0u, 512u);
    return out;
}

Built stride_predictor_fixture() {
    Built out;
    out.b.resize(512u);
    const Bytes head = splitmix_bytes(8u, 0x55AA);
    for (std::size_t i = 0; i < 8u; ++i) out.b[i] = head[i];
    for (std::size_t i = 8; i < out.b.size(); ++i) {
        out.b[i] = static_cast<u8>((out.b[i - 8] + 5u) & 0xFFu);
    }
    out.bytes = out.b;
    out.a_begin = 0u;
    out.b_begin = 0u;
    out.segment = range_segment(0u, 512u);
    return out;
}

Built align_fixture(bool near_miss) {
    Built out;
    out.a = splitmix_bytes(256u, 0x7788);
    const Bytes middle = splitmix_bytes(128u, 0x99AA);
    out.b = out.a;
    if (near_miss) out.b[100] ^= 0x01u;
    out.bytes = out.a;
    out.bytes.insert(out.bytes.end(), middle.begin(), middle.end());
    out.bytes.insert(out.bytes.end(), out.b.begin(), out.b.end());
    out.a_begin = 0u;
    out.b_begin = 384u;
    out.segment = range_segment(384u, 640u);
    return out;
}

// ---------------------------------------------------------------------------
// Family correctness with exact witnesses
// ---------------------------------------------------------------------------

TEST(C13Transform, TransposeFindsExactWitness) {
    const Built fix = transpose_fixture(false);
    SpanSource source{std::span<const u8>(fix.bytes)};
    TransformStats stats;
    auto result = find_transforms(source, fix.segment, Policy{5}, stats);
    ASSERT_TRUE(result.ok()) << static_cast<int>(result.code());
    const Candidate* hit =
        find_witness(result.value(), 0u, fix.a_begin, 0u, 1u /* stride s = 1 */);
    ASSERT_NE(hit, nullptr) << "missing transpose candidate (k=32, m=32, s=1)";
    expect_candidate_exact(source, *hit, fix.bytes);
    EXPECT_EQ(hit->witness.b_begin, BigInt(fix.b_begin));
    EXPECT_EQ(hit->witness.len, BigInt(1024));
    EXPECT_EQ(hit->witness.sha256, witness_digest(fix.a, fix.b));
    // The fragment must expose the Interleave shape over row slices of A.
    const Ir& ir = hit->fragment;
    EXPECT_EQ(ir.nodes[ir.root].kind, Kind::Interleave);
    EXPECT_EQ(ir.nodes[ir.root].args.size(), 32u);
}

TEST(C13Transform, StrideReshapeFindsExactWitness) {
    const Built fix = stride_fixture();
    SpanSource source{std::span<const u8>(fix.bytes)};
    auto result = find_transforms(source, fix.segment, Policy{5});
    ASSERT_TRUE(result.ok());
    const Candidate* hit =
        find_witness(result.value(), 0u, fix.a_begin, 0u, 4u /* stride s = 4 */);
    ASSERT_NE(hit, nullptr) << "missing stride-reshape candidate (k=8, m=128, s=4)";
    expect_candidate_exact(source, *hit, fix.bytes);
    EXPECT_EQ(hit->witness.sha256, witness_digest(fix.a, fix.b));
}

TEST(C13Transform, MorphTransformsFindExactWitnesses) {
    struct Case {
        u8 morph;
        u8 k;
        u8 family;
        u32 param;
    };
    const std::vector<Case> cases = {
        {1u, 0u, 1u, 0u},  // BIT_REVERSE8
        {3u, 0u, 1u, 0u},  // SWAP16
        {4u, 0u, 1u, 0u},  // SWAP32
        {5u, 0u, 1u, 0u},  // SWAP64
        {9u, 0u, 1u, 0u},  // REVERSE_BITS
        {2u, 0u, 2u, 0u},  // INVERT8
        {6u, 3u, 2u, 3u},  // ROTL8 k=3
        {7u, 5u, 2u, 5u},  // ROTR8 k=5
        {8u, 0u, 3u, 0u},  // REVERSE_BYTES
    };
    for (const Case& c : cases) {
        const Built fix = morph_fixture(c.morph, c.k, false);
        SpanSource source{std::span<const u8>(fix.bytes)};
        auto result = find_transforms(source, fix.segment, Policy{5});
        ASSERT_TRUE(result.ok());
        const Candidate* hit =
            find_witness(result.value(), c.family, fix.a_begin, c.morph, c.param);
        ASSERT_NE(hit, nullptr) << "missing morph " << static_cast<int>(c.morph)
                                << " k=" << static_cast<int>(c.k);
        expect_candidate_exact(source, *hit, fix.bytes);
        EXPECT_EQ(hit->witness.b_begin, BigInt(fix.b_begin));
        EXPECT_EQ(hit->witness.len, BigInt(512));
        EXPECT_EQ(hit->witness.sha256, witness_digest(fix.a, fix.b));
    }
}

TEST(C13Transform, XorAgainstReferenceFindsExactWitness) {
    const Built fix = xor_fixture();
    SpanSource source{std::span<const u8>(fix.bytes)};
    auto result = find_transforms(source, fix.segment, Policy{5});
    ASSERT_TRUE(result.ok());
    const Candidate* hit = find_witness(result.value(), 4u, fix.a_begin, 0u, 0u);
    ASSERT_NE(hit, nullptr) << "missing XOR reference candidate";
    expect_candidate_exact(source, *hit, fix.bytes);
    EXPECT_EQ(hit->witness.b_begin, BigInt(fix.b_begin));
    EXPECT_EQ(hit->witness.len, BigInt(512));
    EXPECT_EQ(hit->witness.sha256, witness_digest(fix.a, fix.b));
    EXPECT_EQ(hit->fragment.nodes[hit->fragment.root].kind, Kind::Xor);
}

TEST(C13Transform, DeltaAndPredictorResidualsFindExactWitnesses) {
    const Built ramp = ramp_fixture(false);
    SpanSource source{std::span<const u8>(ramp.bytes)};
    auto result = find_transforms(source, ramp.segment, Policy{5});
    ASSERT_TRUE(result.ok());

    // DELTA8 residual: witness.a_begin is zero (no source range), param 0.
    const Candidate* delta = find_witness(result.value(), 5u, 0u, 0u, 0u);
    ASSERT_NE(delta, nullptr);
    EXPECT_EQ(delta->fragment.nodes[delta->fragment.root].kind, Kind::Predictor);
    EXPECT_EQ(delta->fragment.nodes[delta->fragment.root].predictor_id, 0u);
    EXPECT_EQ(delta->witness.b_begin, BigInt(0));
    EXPECT_EQ(delta->witness.len, BigInt(512));
    const Bytes delta_residual = residual_delta8(ramp.b);
    EXPECT_EQ(delta->witness.sha256, witness_digest(delta_residual, ramp.b));

    // LINEAR2 holds exactly on an affine ramp (and only there).
    bool linear2 = false;
    for (const Candidate& c : result.value()) {
        if (c.family == 5u &&
            c.fragment.nodes[c.fragment.root].kind == Kind::Predictor &&
            c.fragment.nodes[c.fragment.root].predictor_id == 2u) {
            linear2 = true;
            expect_candidate_exact(source, c, ramp.bytes);
            const Bytes lin_residual = residual_linear2(ramp.b);
            EXPECT_EQ(c.witness.sha256, witness_digest(lin_residual, ramp.b));
        }
    }
    EXPECT_TRUE(linear2) << "affine ramp must admit the LINEAR2 predictor";

    // Stride predictor fixture: STRIDE_DELTA with param 8.
    const Built sp = stride_predictor_fixture();
    SpanSource sp_source{std::span<const u8>(sp.bytes)};
    auto sp_result = find_transforms(sp_source, sp.segment, Policy{5});
    ASSERT_TRUE(sp_result.ok());
    bool stride_pred = false;
    for (const Candidate& c : sp_result.value()) {
        const Node& root = c.fragment.nodes[c.fragment.root];
        if (c.family == 5u && root.kind == Kind::Predictor &&
            root.predictor_id == 4u && root.predictor_param == 8u) {
            stride_pred = true;
            expect_candidate_exact(sp_source, c, sp.bytes);
            const Bytes stride_residual = residual_stride_delta(sp.b, 8u);
            EXPECT_EQ(c.witness.param, 8u);
            EXPECT_EQ(c.witness.sha256, witness_digest(stride_residual, sp.b));
        }
    }
    EXPECT_TRUE(stride_pred) << "stride-delta pattern must admit param 8";
}

TEST(C13Transform, AlignmentFindsLongExactMatchAtAnyOffset) {
    const Built fix = align_fixture(false);
    SpanSource source{std::span<const u8>(fix.bytes)};
    auto result = find_transforms(source, fix.segment, Policy{5});
    ASSERT_TRUE(result.ok());
    const Candidate* hit = find_witness(result.value(), 6u, fix.a_begin, 0u, 0u);
    ASSERT_NE(hit, nullptr) << "missing long exact match at offset 0";
    expect_candidate_exact(source, *hit, fix.bytes);
    EXPECT_EQ(hit->witness.b_begin, BigInt(fix.b_begin));
    EXPECT_EQ(hit->witness.len, BigInt(256));
    EXPECT_EQ(hit->witness.sha256, witness_digest(fix.a, fix.b));
}

// ---------------------------------------------------------------------------
// Exactness traps: a broken relation yields no candidate, never an approximate
// ---------------------------------------------------------------------------

TEST(C13Transform, NearMissTransposeYieldsNoTransposeCandidate) {
    const Built fix = transpose_fixture(true);
    SpanSource source{std::span<const u8>(fix.bytes)};
    TransformStats stats;
    auto result = find_transforms(source, fix.segment, Policy{5}, stats);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(count_family(result.value(), 0u), 0u)
        << "a one-byte-off transpose must not produce a family-0 candidate";
    EXPECT_GT(stats.dropped_candidates, 0u);
    for (const Candidate& c : result.value()) expect_candidate_exact(source, c, fix.bytes);
}

TEST(C13Transform, NearMissMorphYieldsNoMorphCandidate) {
    const std::array<u8, 7> morphs = {1u, 2u, 3u, 4u, 5u, 8u, 9u};
    for (const u8 morph : morphs) {
        const Built fix = morph_fixture(morph, 0u, true);
        SpanSource source{std::span<const u8>(fix.bytes)};
        auto result = find_transforms(source, fix.segment, Policy{5});
        ASSERT_TRUE(result.ok());
        EXPECT_EQ(count_family(result.value(), 1u), 0u) << "morph " << int(morph);
        EXPECT_EQ(count_family(result.value(), 2u), 0u) << "morph " << int(morph);
        EXPECT_EQ(count_family(result.value(), 3u), 0u) << "morph " << int(morph);
        for (const Candidate& c : result.value()) {
            expect_candidate_exact(source, c, fix.bytes);
        }
    }
}

TEST(C13Transform, NearMissRotationYieldsNoRotationCandidate) {
    const Built fix = morph_fixture(6u, 3u, true);  // rotl 3, one byte broken
    SpanSource source{std::span<const u8>(fix.bytes)};
    auto result = find_transforms(source, fix.segment, Policy{5});
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(count_family(result.value(), 2u), 0u)
        << "a one-byte-off rotation must not produce a family-2 candidate";
    for (const Candidate& c : result.value()) expect_candidate_exact(source, c, fix.bytes);
}

TEST(C13Transform, NearMissMatchYieldsNoAlignmentCandidate) {
    const Built fix = align_fixture(true);
    SpanSource source{std::span<const u8>(fix.bytes)};
    auto result = find_transforms(source, fix.segment, Policy{5});
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(count_family(result.value(), 6u), 0u)
        << "a one-byte-off duplicate must not produce a family-6 candidate";
    for (const Candidate& c : result.value()) expect_candidate_exact(source, c, fix.bytes);
}

TEST(C13Transform, NearMissRampYieldsNoLinear2Candidate) {
    const Built fix = ramp_fixture(true);
    SpanSource source{std::span<const u8>(fix.bytes)};
    auto result = find_transforms(source, fix.segment, Policy{5});
    ASSERT_TRUE(result.ok());
    for (const Candidate& c : result.value()) {
        const Node& root = c.fragment.nodes[c.fragment.root];
        EXPECT_FALSE(c.family == 5u && root.kind == Kind::Predictor &&
                     root.predictor_id == 2u)
            << "a broken affine ramp must not produce a LINEAR2 candidate";
        expect_candidate_exact(source, c, fix.bytes);
    }
}

// ---------------------------------------------------------------------------
// Invariants: verification, witnesses, ordering, isolation
// ---------------------------------------------------------------------------

TEST(C13Transform, EveryCandidateIsVerifiedAndExact) {
    const Built fix = stride_fixture();
    SpanSource source{std::span<const u8>(fix.bytes)};
    auto result = find_transforms(source, fix.segment, Policy{5});
    ASSERT_TRUE(result.ok());
    ASSERT_FALSE(result.value().empty());
    for (const Candidate& c : result.value()) {
        expect_candidate_exact(source, c, fix.bytes);
    }
}

TEST(C13Transform, UnusedWitnessFieldsAreZeroed) {
    const Built fix = xor_fixture();
    SpanSource source{std::span<const u8>(fix.bytes)};
    auto result = find_transforms(source, fix.segment, Policy{5});
    ASSERT_TRUE(result.ok());
    for (const Candidate& c : result.value()) {
        switch (c.family) {
            case 0u:
                EXPECT_EQ(c.witness.morph, 0u);
                break;
            case 4u:
            case 6u:
                EXPECT_EQ(c.witness.morph, 0u);
                EXPECT_EQ(c.witness.param, 0u);
                break;
            case 5u:
                EXPECT_EQ(c.witness.a_begin, BigInt(0));
                EXPECT_EQ(c.witness.morph, 0u);
                break;
            default:
                break;
        }
    }
}

TEST(C13Transform, CandidateOrderIsTotal) {
    const Built fix = transpose_fixture(false);
    SpanSource source{std::span<const u8>(fix.bytes)};
    auto result = find_transforms(source, fix.segment, Policy{5});
    ASSERT_TRUE(result.ok());
    EXPECT_TRUE(std::is_sorted(result.value().begin(), result.value().end(),
                               candidate_key_less));
    for (std::size_t i = 1; i < result.value().size(); ++i) {
        const Candidate& a = result.value()[i - 1u];
        const Candidate& b = result.value()[i];
        const bool equal =
            a.where.begin == b.where.begin && a.where.end == b.where.end &&
            a.origin == b.origin && a.family == b.family &&
            canonical_key(a.fragment, a.fragment.root) ==
                canonical_key(b.fragment, b.fragment.root) &&
            a.witness.sha256 == b.witness.sha256;
        EXPECT_FALSE(equal) << "duplicate sort keys at index " << i;
    }
}

TEST(C13Transform, AllSevenFamiliesAreExercised) {
    std::vector<Built> fixtures;
    fixtures.push_back(transpose_fixture(false));
    fixtures.push_back(stride_fixture());
    fixtures.push_back(morph_fixture(4u, 0u, false));
    fixtures.push_back(morph_fixture(2u, 0u, false));
    fixtures.push_back(morph_fixture(8u, 0u, false));
    fixtures.push_back(xor_fixture());
    fixtures.push_back(ramp_fixture(false));
    fixtures.push_back(align_fixture(false));
    std::array<bool, 7> seen{};
    for (const Built& fix : fixtures) {
        SpanSource source{std::span<const u8>(fix.bytes)};
        auto result = find_transforms(source, fix.segment, Policy{5});
        ASSERT_TRUE(result.ok());
        for (const Candidate& c : result.value()) {
            ASSERT_LT(c.family, 7u);
            seen[c.family] = true;
        }
    }
    for (u8 family = 0; family < 7u; ++family) {
        EXPECT_TRUE(seen[family]) << "family " << int(family) << " never exercised";
    }
}

// ---------------------------------------------------------------------------
// Determinism
// ---------------------------------------------------------------------------

TEST(C13Transform, RepeatedRunsAreByteIdentical) {
    const Built fix = stride_fixture();
    SpanSource source{std::span<const u8>(fix.bytes)};
    auto a = find_transforms(source, fix.segment, Policy{5});
    auto b = find_transforms(source, fix.segment, Policy{5});
    ASSERT_TRUE(a.ok() && b.ok());
    EXPECT_EQ(fingerprint(a.value()), fingerprint(b.value()));
}

TEST(C13Transform, OneAndFourThreadsAreIdentical) {
    const Built fix = transpose_fixture(false);
    const Segment segment = fix.segment;

    SpanSource source{std::span<const u8>(fix.bytes)};
    auto serial = find_transforms(source, segment, Policy{5});
    ASSERT_TRUE(serial.ok());

    std::vector<std::vector<Candidate>> worker_results(4);
    std::vector<std::thread> workers;
    for (u32 t = 0; t < 4u; ++t) {
        workers.emplace_back([&, t]() {
            SpanSource local{std::span<const u8>(fix.bytes)};
            auto result = find_transforms(local, segment, Policy{5});
            ASSERT_TRUE(result.ok());
            worker_results[t] = std::move(result).value();
        });
    }
    for (auto& worker : workers) worker.join();

    const std::string reference = fingerprint(serial.value());
    for (const auto& parallel : worker_results) {
        EXPECT_EQ(fingerprint(parallel), reference);
    }
}

// ---------------------------------------------------------------------------
// Budget and errors
// ---------------------------------------------------------------------------

TEST(C13Transform, BudgetExhaustionReturnsOnlyVerifiedCandidates) {
    const Built fix = transpose_fixture(false);
    SpanSource source{std::span<const u8>(fix.bytes)};
    Budget budget;
    budget.transform_trials = 5u;
    TransformStats stats;
    auto result = find_transforms(source, fix.segment, budget, stats);
    ASSERT_TRUE(result.ok()) << static_cast<int>(result.code());
    EXPECT_TRUE(stats.budget_exhausted);
    EXPECT_LE(stats.trials, budget.transform_trials);
    EXPECT_GT(stats.trials, 0u);
    // Trials are consumed in family order: with a five-trial budget only
    // family 0 may have been charged.
    EXPECT_EQ(stats.family_trials[0], stats.trials);
    for (std::size_t family = 1; family < 7u; ++family) {
        EXPECT_EQ(stats.family_trials[family], 0u);
    }
    for (const Candidate& c : result.value()) {
        EXPECT_TRUE(c.verified);
        expect_candidate_exact(source, c, fix.bytes);
    }
}

TEST(C13Transform, CandidateCapReturnsLimitAfterVerification) {
    // All-zero input produces many exact reshape/rotation candidates.
    Bytes bytes(1024u, 0u);
    SpanSource source{std::span<const u8>(bytes)};
    Budget budget;
    budget.candidates = 2u;
    TransformStats stats;
    auto result = find_transforms(source, whole(bytes), budget, stats);
    EXPECT_FALSE(result.ok());
    EXPECT_EQ(result.code(), MeasureCode::Limit);
    EXPECT_TRUE(stats.candidate_cap_exceeded);
    EXPECT_GT(stats.candidates_verified, budget.candidates);
    EXPECT_EQ(stats.candidates, budget.candidates);
}

TEST(C13Transform, MalformedSegmentsAreInvalid) {
    Bytes bytes(128u, 0x5Au);
    SpanSource source{std::span<const u8>(bytes)};
    EXPECT_EQ(find_transforms(source, range_segment(0u, 200u), Policy{5}).code(),
              MeasureCode::Invalid);
    EXPECT_EQ(find_transforms(source, range_segment(9u, 4u), Policy{5}).code(),
              MeasureCode::Invalid);
    EXPECT_EQ(find_transforms(source, whole(bytes), Policy{10}).code(),
              MeasureCode::Invalid);
}

class FailingSource final : public Source {
public:
    BigInt size() const noexcept override { return BigInt(16u); }
    MeasureCode read(const BigInt&, std::span<u8>) const noexcept override {
        return MeasureCode::Io;
    }
};

TEST(C13Transform, UnreadableSourceIsIo) {
    FailingSource source;
    EXPECT_EQ(find_transforms(source, range_segment(0u, 16u), Policy{5}).code(),
              MeasureCode::Io);
}

TEST(C13Transform, EmptySegmentReturnsNothing) {
    Bytes bytes;
    SpanSource source{std::span<const u8>(bytes)};
    auto result = find_transforms(source, whole(bytes), Policy{5});
    ASSERT_TRUE(result.ok());
    EXPECT_TRUE(result.value().empty());
}

TEST(C13Transform, CorruptedCandidateIsRejectedBySharedVerifier) {
    const Built fix = xor_fixture();
    SpanSource source{std::span<const u8>(fix.bytes)};
    auto result = find_transforms(source, fix.segment, Policy{5});
    ASSERT_TRUE(result.ok());
    ASSERT_FALSE(result.value().empty());
    Candidate good = result.value().front();
    const auto clean = verify_candidate(source, good);
    ASSERT_TRUE(clean.ok() && clean.value());

    Candidate moved = good;
    moved.where.begin = moved.where.begin.add(BigInt(1)).value();
    moved.where.end = moved.where.end.add(BigInt(1)).value();
    const auto moved_verdict = verify_candidate(source, moved);
    EXPECT_TRUE(moved_verdict.ok());
    EXPECT_FALSE(moved_verdict.value());

    Candidate stretched = good;
    stretched.fragment.total_length =
        stretched.fragment.total_length.add(BigInt(1)).value();
    const auto stretched_verdict = verify_candidate(source, stretched);
    EXPECT_TRUE(stretched_verdict.ok());
    EXPECT_FALSE(stretched_verdict.value());
}

}  // namespace
}  // namespace marp::v2