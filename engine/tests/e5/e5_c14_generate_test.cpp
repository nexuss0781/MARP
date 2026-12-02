// MARP v2 — E5 STRUCTURE — C14 GENERATE — GoogleTest suite.
//
// Acceptance coverage (C14 prompt §5, MARP2-E5 §4–6, §8–9):
//   * every generator family 0–5 with exact constructed ground truth
//     (Zero, periodic tile with p < n and p = n, Lfsr synthesised at and below
//     64 KiB, Lfsr pinned catalogue with jump-ahead above it, Affine with
//     step 0/1/3/255, Predictor pid 0–4, grammar stream);
//   * LFSR bounds: exact synthesis at <= 64 KiB, pinned fallback above the
//     bound, complexity 64 accepted, complexity above 64 rejected, and a
//     mutated LFSR prefix yielding no LFSR candidate;
//   * near-miss traps: one-byte-off periodic tile, affine ramp, and LFSR stream
//     produce no candidate for the broken relation, never an approximate one;
//   * witness fields exactly as constructed; unused fields zeroed;
//   * every returned candidate re-checked with an independent expander that
//     shares no code with the E2 evaluator;
//   * total candidate ordering and 1-vs-4 thread determinism;
//   * forced tiny generator_trials and the candidate cap `Limit`;
//   * `Io` for an unreadable source, `Invalid` for a malformed segment, `Limit`
//     above the range cap.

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
// engine/tests/e5/e5_c13_transform_test.cpp).  Suppression is confined to this
// test TU; the C14 library keeps the complete strict warning set.
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wnull-dereference"
#endif

#include "mapr/e1_sha256.hpp"
#include "mapr/e2/e2_canon.hpp"
#include "mapr/e2/e2_term.hpp"
#include "mapr/e4/e4_measure.hpp"
#include "mapr/e4/e4_probe.hpp"
#include "mapr/e4/e4_segment.hpp"
#include "mapr/e5/e5_generate.hpp"
#include "mapr/e5/e5_grammar.hpp"
#include "mapr/e5/e5_structure.hpp"

namespace marp::v2 {
namespace {

using Bytes = std::vector<u8>;

// SPECS-V2 §3.5's pinned stream (the F07 fixture).
constexpr u64 kSpecConn = 0xD800000000000000ull;
constexpr u64 kSpecInit = 0x4D41525048314637ull;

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

u64 parity64(u64 value) {
    u64 bit = 0;
    while (value != 0u) {
        bit ^= value & 1u;
        value >>= 1;
    }
    return bit;
}

// The SPECS-V2 §3.5 generator, written out bit by bit: 64-bit Fibonacci LFSR,
// `bit = parity(state AND conn)`, shift right and enter the bit at the top,
// packed MSB-first.  Shares no code with E2.
Bytes lfsr_bytes(u64 conn, u64 init, std::size_t n) {
    Bytes out(n, 0u);
    u64 state = init;
    for (std::size_t i = 0; i < n; ++i) {
        u8 byte = 0;
        for (int k = 0; k < 8; ++k) {
            const u64 bit = parity64(state & conn);
            state = (state >> 1) | (bit << 63);
            byte = static_cast<u8>((byte << 1) | bit);
        }
        out[i] = byte;
    }
    return out;
}

// The state after `byte_offset` bytes of the same generator, by stepping.
u64 lfsr_state_after_bytes(u64 conn, u64 init, u64 byte_offset) {
    u64 state = init;
    for (u64 i = 0; i < byte_offset * 8u; ++i) {
        const u64 bit = parity64(state & conn);
        state = (state >> 1) | (bit << 63);
    }
    return state;
}

// A stream of linear complexity above 64: a degree-80 Fibonacci LFSR over a
// 128-bit state, `s_i = s_{i-80} + s_{i-79}`, packed MSB-first.
Bytes wide_lfsr_bytes(std::size_t n) {
    Bytes out(n, 0u);
    std::array<u64, 2> state = {0x1234ull, 0x56789ABCDEF0ull};  // [hi, lo]
    const u64 mask = (u64{1} << 16) - 1u;                      // 80 bits
    for (std::size_t i = 0; i < n; ++i) {
        u8 byte = 0;
        for (int k = 0; k < 8; ++k) {
            const u64 top = (state[0] >> 15) & 1u;   // bit 79
            const u64 mid = (state[0] >> 14) & 1u;   // bit 78
            const u64 bit = top ^ mid;
            state[0] = ((state[0] << 1) | (state[1] >> 63)) & mask;
            state[1] = (state[1] << 1) | bit;
            byte = static_cast<u8>((byte << 1) | bit);
        }
        out[i] = byte;
    }
    return out;
}

Bytes ramp_bytes(std::size_t n, u8 start, u8 step) {
    Bytes out(n, 0u);
    for (std::size_t i = 0; i < n; ++i) {
        out[i] = static_cast<u8>((static_cast<unsigned>(start) +
                                  static_cast<unsigned>(i % 256u) *
                                      static_cast<unsigned>(step)) &
                                 0xFFu);
    }
    return out;
}

Bytes tile_bytes(const Bytes& tile, std::size_t repeats, std::size_t remainder) {
    Bytes out;
    for (std::size_t i = 0; i < repeats; ++i) out.insert(out.end(), tile.begin(), tile.end());
    out.insert(out.end(), tile.begin(),
               tile.begin() + static_cast<std::ptrdiff_t>(remainder));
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

// Independent residual formulas (the documented C13/C14 witness-input rule).
Bytes residual_of(u8 pid, u32 param, const Bytes& b) {
    Bytes r(b.size(), 0u);
    if (b.empty()) return r;
    switch (pid) {
        case 0:
            r[0] = b[0];
            for (std::size_t i = 1; i < b.size(); ++i) {
                r[i] = static_cast<u8>((b[i] - b[i - 1]) & 0xFFu);
            }
            break;
        case 1:
            r[0] = b[0];
            for (std::size_t i = 1; i < b.size(); ++i) {
                r[i] = static_cast<u8>(b[i] ^ b[i - 1]);
            }
            break;
        case 2:
            r[0] = b[0];
            if (b.size() > 1u) r[1] = b[1];
            for (std::size_t i = 2; i < b.size(); ++i) {
                r[i] = static_cast<u8>((b[i] - 2u * b[i - 1] + b[i - 2]) & 0xFFu);
            }
            break;
        case 3:
        case 4:
            for (std::size_t i = 0; i < b.size(); ++i) {
                const u8 previous =
                    (i < static_cast<std::size_t>(param)) ? 0u : b[i - param];
                r[i] = (pid == 3u) ? static_cast<u8>(b[i] ^ previous)
                                   : static_cast<u8>((b[i] - previous) & 0xFFu);
            }
            break;
        default:
            break;
    }
    return r;
}

// Witness digest rule: SHA-256 of the witness inputs A then B (family 4:
// residual then B).
std::array<u8, 32> witness_digest(const Bytes& a, const Bytes& b) {
    mapr::Sha256 ctx;
    if (!a.empty()) {
        ctx.update(std::string_view(reinterpret_cast<const char*>(a.data()), a.size()));
    }
    if (!b.empty()) {
        ctx.update(std::string_view(reinterpret_cast<const char*>(b.data()), b.size()));
    }
    const auto digest = ctx.finish();
    EXPECT_TRUE(digest.ok());
    return digest.value();
}

// Independent Berlekamp–Massey over GF(2), bit by bit (Massey's textbook
// recurrence).  Shares no code with E4's word-parallel routine.
struct RefBm {
    u32 complexity = 0;
    std::vector<u8> c;  // c[k] = C_k, c[0] = 1
};

Bytes msb_first_bits(const Bytes& bytes) {
    Bytes bits(bytes.size() * 8u, 0u);
    for (std::size_t j = 0; j < bytes.size(); ++j) {
        for (u32 i = 0; i < 8u; ++i) {
            bits[j * 8u + i] = static_cast<u8>((bytes[j] >> (7u - i)) & 1u);
        }
    }
    return bits;
}

RefBm ref_berlekamp_massey(const Bytes& bits) {
    RefBm out;
    out.c.assign(1u, 1u);
    std::vector<u8> b(1u, 1u);
    u32 l = 0u;
    std::size_t m = 1u;
    for (std::size_t n = 0; n < bits.size(); ++n) {
        u8 d = bits[n] & 1u;
        for (u32 i = 1u; i <= l; ++i) {
            if (i < out.c.size() && out.c[i] != 0u && (bits[n - i] & 1u) != 0u) {
                d = static_cast<u8>(d ^ 1u);
            }
        }
        if (d == 0u) {
            ++m;
            continue;
        }
        const std::vector<u8> t = out.c;
        if (out.c.size() < b.size() + m) out.c.resize(b.size() + m, 0u);
        for (std::size_t i = 0; i < b.size(); ++i) {
            if (b[i] != 0u) out.c[i + m] = static_cast<u8>(out.c[i + m] ^ 1u);
        }
        if (2u * l <= n) {
            l = static_cast<u32>(n) + 1u - l;
            b = t;
            m = 1u;
        } else {
            ++m;
        }
    }
    out.complexity = l;
    return out;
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
            if (atom.klass != 0u) return false;  // E5-I11: no classed atoms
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
        case Kind::Lfsr: {
            if (!node.args.empty()) return false;
            const auto n = node.a.to_u64_checked();
            if (!n.has_value()) return false;
            if (node.lfsr_conn == 0u) return false;
            const Bytes stream =
                lfsr_bytes(node.lfsr_conn, node.lfsr_init, static_cast<std::size_t>(*n));
            out.insert(out.end(), stream.begin(), stream.end());
            return true;
        }
        case Kind::Affine: {
            if (!node.args.empty()) return false;
            const auto n = node.a.to_u64_checked();
            if (!n.has_value()) return false;
            const Bytes stream = ramp_bytes(static_cast<std::size_t>(*n),
                                            node.affine_start, node.affine_step);
            out.insert(out.end(), stream.begin(), stream.end());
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
            return false;  // C14 never emits Morph, Xor, or Interleave
    }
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
    EXPECT_EQ(candidate.origin, Origin::Generator);
    EXPECT_LE(candidate.family, u8{5});
    ASSERT_TRUE(check_well_formed(candidate.fragment).ok());
    ASSERT_TRUE(check_canonical(candidate.fragment).ok());
    EXPECT_EQ(candidate.fragment.total_length, BigInt(*end - *begin));
    EXPECT_EQ(candidate.witness.b_begin, BigInt(*begin));
    EXPECT_EQ(candidate.witness.len, BigInt(*end - *begin));
    EXPECT_EQ(candidate.witness.morph, u8{0});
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
        out += std::to_string(static_cast<int>(c.origin)) + "|" +
               std::to_string(static_cast<int>(c.family)) + "|";
        out += c.witness.a_begin.to_decimal() + "-" + c.witness.b_begin.to_decimal() + "-" +
               c.witness.len.to_decimal() + "-" +
               std::to_string(static_cast<int>(c.witness.morph)) + "-" +
               std::to_string(c.witness.param) + "|";
        out += canonical_key(c.fragment, c.fragment.root) + "|";
        static constexpr char kHex[] = "0123456789abcdef";
        for (const u8 byte : c.witness.sha256) {
            out.push_back(kHex[(byte >> 4) & 0xFu]);
            out.push_back(kHex[byte & 0xFu]);
        }
        out += "|";
        for (const Atom& atom : c.fragment.atoms) {
            for (const u8 byte : atom.sha256) {
                out.push_back(kHex[(byte >> 4) & 0xFu]);
                out.push_back(kHex[byte & 0xFu]);
            }
            out += ";";
        }
        out += "\n";
    }
    return out;
}

std::size_t count_family(const std::vector<Candidate>& candidates, u8 family) {
    std::size_t n = 0;
    for (const Candidate& c : candidates) {
        if (c.family == family) ++n;
    }
    return n;
}

const Candidate* find_root(const std::vector<Candidate>& candidates, u8 family,
                           Kind kind) {
    for (const Candidate& c : candidates) {
        if (c.family != family) continue;
        if (c.fragment.nodes[c.fragment.root].kind == kind) return &c;
    }
    return nullptr;
}

const Candidate* find_predictor(const std::vector<Candidate>& candidates, u8 pid,
                                u32 param) {
    for (const Candidate& c : candidates) {
        if (c.family != 4u) continue;
        const Node& root = c.fragment.nodes[c.fragment.root];
        if (root.kind == Kind::Predictor && root.predictor_id == pid &&
            root.predictor_param == param) {
            return &c;
        }
    }
    return nullptr;
}

bool has_note(const GeneratorStats& stats, std::string_view fragment) {
    for (const std::string& note : stats.notes) {
        if (note.find(fragment) != std::string::npos) return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

struct Built {
    Bytes bytes;
    Segment segment;
};

Built whole_fixture(Bytes bytes) {
    Built out;
    out.segment = whole(bytes);
    out.bytes = std::move(bytes);
    return out;
}

Built offset_fixture(Bytes bytes, u64 begin, u64 end) {
    Built out;
    out.bytes = std::move(bytes);
    out.segment = range_segment(begin, end);
    return out;
}

const Bytes kTile = {0x11, 0x22, 0x33, 0x44, 0x55};

Bytes text_fixture() {
    // Repeated phrases so C12's desugaring yields Concat / Repeat roots.
    const std::string phrase = "MARP v2 structure candidate stream; ";
    Bytes out;
    while (out.size() < 4096u) {
        for (const char ch : phrase) out.push_back(static_cast<u8>(ch));
    }
    out.resize(4096u);
    return out;
}

// ---------------------------------------------------------------------------
// Family 0 — Zero
// ---------------------------------------------------------------------------

TEST(C14Generate, ZeroFamilyProposesZeroNode) {
    const Built fix = whole_fixture(Bytes(4096u, 0u));
    SpanSource source{std::span<const u8>(fix.bytes)};
    GeneratorStats stats;
    auto result = generate(source, fix.segment, Policy{5}, stats);
    ASSERT_TRUE(result.ok()) << static_cast<int>(result.code());
    const Candidate* hit = find_root(result.value(), 0u, Kind::Zero);
    ASSERT_NE(hit, nullptr) << "missing Zero(n) candidate";
    expect_candidate_exact(source, *hit, fix.bytes);
    EXPECT_EQ(hit->fragment.nodes[hit->fragment.root].a, BigInt(4096));
    EXPECT_EQ(hit->witness.a_begin, BigInt(0));
    EXPECT_EQ(hit->witness.param, 0u);
    EXPECT_EQ(hit->witness.sha256, witness_digest({}, fix.bytes));
    EXPECT_EQ(stats.family_candidates[0], 1u);
    EXPECT_EQ(stats.period, 1u);
    EXPECT_TRUE(stats.period_verified);
}

// ---------------------------------------------------------------------------
// Family 1 — periodic tile
// ---------------------------------------------------------------------------

TEST(C14Generate, PeriodicTileProposesExactRepeat) {
    const Built fix = whole_fixture(tile_bytes(kTile, 200u, 1u));
    SpanSource source{std::span<const u8>(fix.bytes)};
    GeneratorStats stats;
    auto result = generate(source, fix.segment, Policy{5}, stats);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(stats.period, 5u);
    EXPECT_TRUE(stats.period_verified);

    const Candidate* hit = nullptr;
    for (const Candidate& c : result.value()) {
        if (c.family != 1u) continue;
        const Node& root = c.fragment.nodes[c.fragment.root];
        if (root.kind != Kind::Repeat) continue;
        const Node& child = c.fragment.nodes[root.args[0]];
        if (child.kind == Kind::Atom) hit = &c;
    }
    ASSERT_NE(hit, nullptr) << "missing Repeat(Atom(tile), q, r) candidate";
    expect_candidate_exact(source, *hit, fix.bytes);
    const Node& root = hit->fragment.nodes[hit->fragment.root];
    EXPECT_EQ(root.a, BigInt(200));
    EXPECT_EQ(root.b, BigInt(1));
    const Node& child = hit->fragment.nodes[root.args[0]];
    EXPECT_EQ(child.length, BigInt(5));
    // Witness: A is the first tile occurrence, B the whole range.
    const Bytes tile(fix.bytes.begin(), fix.bytes.begin() + 5);
    EXPECT_EQ(hit->witness.a_begin, BigInt(0));
    EXPECT_EQ(hit->witness.b_begin, BigInt(0));
    EXPECT_EQ(hit->witness.len, BigInt(1001));
    EXPECT_EQ(hit->witness.param, 0u);
    EXPECT_EQ(hit->witness.sha256, witness_digest(tile, fix.bytes));
}

TEST(C14Generate, PeriodicTileWithPeriodEqualToLengthProposesNothing) {
    const Bytes bytes = splitmix_bytes(512u, 0x5EED);
    const Built fix = whole_fixture(bytes);
    SpanSource source{std::span<const u8>(fix.bytes)};
    GeneratorStats stats;
    auto result = generate(source, fix.segment, Policy{5}, stats);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(stats.period, 512u);
    EXPECT_EQ(count_family(result.value(), 1u), 0u);
    EXPECT_TRUE(has_note(stats, "minimal period p = n"));
    for (const Candidate& c : result.value()) {
        expect_candidate_exact(source, c, fix.bytes);
    }
}

TEST(C14Generate, PeriodicTileNearMissProposesNothing) {
    Bytes bytes = tile_bytes(kTile, 200u, 1u);
    bytes[417] ^= 0x01u;
    const Built fix = whole_fixture(bytes);
    SpanSource source{std::span<const u8>(fix.bytes)};
    GeneratorStats stats;
    auto result = generate(source, fix.segment, Policy{5}, stats);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(count_family(result.value(), 1u), 0u)
        << "a tile with one mismatch must not yield a periodic candidate";
    EXPECT_TRUE(has_note(stats, "family 1"));
    for (const Candidate& c : result.value()) {
        expect_candidate_exact(source, c, fix.bytes);
    }
}

TEST(C14Generate, PeriodicTileUsesStructuredChildren) {
    // Affine tile.
    {
        const Bytes tile = ramp_bytes(256u, 9u, 5u);
        const Built fix = whole_fixture(tile_bytes(tile, 6u, 100u));
        SpanSource source{std::span<const u8>(fix.bytes)};
        auto result = generate(source, fix.segment, Policy{5});
        ASSERT_TRUE(result.ok());
        const Candidate* hit = nullptr;
        for (const Candidate& c : result.value()) {
            if (c.family != 1u) continue;
            const Node& root = c.fragment.nodes[c.fragment.root];
            if (root.kind != Kind::Repeat) continue;
            const Node& child = c.fragment.nodes[root.args[0]];
            if (child.kind == Kind::Affine) hit = &c;
        }
        ASSERT_NE(hit, nullptr) << "missing Repeat(Affine(tile), q, r)";
        expect_candidate_exact(source, *hit, fix.bytes);
        const Node& root = hit->fragment.nodes[hit->fragment.root];
        const Node& child = hit->fragment.nodes[root.args[0]];
        EXPECT_EQ(child.affine_start, u8{9});
        EXPECT_EQ(child.affine_step, u8{5});
        EXPECT_EQ(child.length, BigInt(256));
    }
    // LFSR tile: the first 31 bytes of the pinned stream repeat.
    {
        const Bytes tile = lfsr_bytes(kSpecConn, kSpecInit, 31u);
        const Built fix = whole_fixture(tile_bytes(tile, 40u, 17u));
        SpanSource source{std::span<const u8>(fix.bytes)};
        auto result = generate(source, fix.segment, Policy{5});
        ASSERT_TRUE(result.ok());
        const Candidate* hit = nullptr;
        for (const Candidate& c : result.value()) {
            if (c.family != 1u) continue;
            const Node& root = c.fragment.nodes[c.fragment.root];
            if (root.kind != Kind::Repeat) continue;
            const Node& child = c.fragment.nodes[root.args[0]];
            if (child.kind == Kind::Lfsr) hit = &c;
        }
        ASSERT_NE(hit, nullptr) << "missing Repeat(Lfsr(tile), q, r)";
        expect_candidate_exact(source, *hit, fix.bytes);
        const Node& root = hit->fragment.nodes[hit->fragment.root];
        const Node& child = hit->fragment.nodes[root.args[0]];
        EXPECT_EQ(child.lfsr_conn, kSpecConn);
        EXPECT_EQ(child.length, BigInt(31));
    }
    // All-zero tile: `Repeat(Zero(p), q, r)` canonicalises to `Zero(n)`.
    {
        const Built fix = whole_fixture(Bytes(1000u, 0u));
        SpanSource source{std::span<const u8>(fix.bytes)};
        auto result = generate(source, fix.segment, Policy{5});
        ASSERT_TRUE(result.ok());
        const Candidate* hit = find_root(result.value(), 1u, Kind::Zero);
        ASSERT_NE(hit, nullptr);
        expect_candidate_exact(source, *hit, fix.bytes);
    }
}

// ---------------------------------------------------------------------------
// Family 2 — Lfsr
// ---------------------------------------------------------------------------

TEST(C14Generate, LfsrSynthesisReproducesPinnedStream) {
    const Built fix = whole_fixture(lfsr_bytes(kSpecConn, kSpecInit, 4096u));
    SpanSource source{std::span<const u8>(fix.bytes)};
    GeneratorStats stats;
    auto result = generate(source, fix.segment, Policy{5}, stats);
    ASSERT_TRUE(result.ok());
    const Candidate* hit = find_root(result.value(), 2u, Kind::Lfsr);
    ASSERT_NE(hit, nullptr) << "missing Lfsr candidate for the pinned stream";
    expect_candidate_exact(source, *hit, fix.bytes);
    const Node& root = hit->fragment.nodes[hit->fragment.root];
    EXPECT_EQ(root.lfsr_conn, kSpecConn);
    EXPECT_EQ(root.a, BigInt(4096));
    EXPECT_EQ(hit->witness.a_begin, BigInt(0));
    EXPECT_EQ(hit->witness.param, 0u);
    EXPECT_EQ(hit->witness.sha256, witness_digest({}, fix.bytes));
    EXPECT_EQ(stats.lfsr_bm_runs, 2u) << "window pass plus full pass";
    EXPECT_EQ(stats.pinned_trials, 0u);
}

TEST(C14Generate, LfsrSynthesisAgreesWithIndependentBerlekampMassey) {
    const Bytes bytes = lfsr_bytes(kSpecConn, kSpecInit, 512u);
    const Built fix = whole_fixture(bytes);
    SpanSource source{std::span<const u8>(fix.bytes)};
    GeneratorStats stats;
    auto result = generate(source, fix.segment, Policy{5}, stats);
    ASSERT_TRUE(result.ok());
    const Candidate* hit = find_root(result.value(), 2u, Kind::Lfsr);
    ASSERT_NE(hit, nullptr);
    const RefBm ref = ref_berlekamp_massey(msb_first_bits(bytes));
    EXPECT_EQ(stats.lfsr_complexity, ref.complexity);
    ASSERT_LE(ref.complexity, 64u);
    u64 want_conn = 0;
    for (u32 k = 1u; k <= ref.complexity; ++k) {
        if (ref.c[k] != 0u) want_conn |= (u64{1} << (64u - k));
    }
    EXPECT_EQ(hit->fragment.nodes[hit->fragment.root].lfsr_conn, want_conn);
}

TEST(C14Generate, LfsrSynthesisAtNonZeroOffsetIsLocal) {
    const Bytes stream = lfsr_bytes(kSpecConn, kSpecInit, 8192u);
    const Built fix = offset_fixture(stream, 1024u, 3072u);
    SpanSource source{std::span<const u8>(fix.bytes)};
    GeneratorStats stats;
    auto result = generate(source, fix.segment, Policy{5}, stats);
    ASSERT_TRUE(result.ok());
    const Candidate* hit = find_root(result.value(), 2u, Kind::Lfsr);
    ASSERT_NE(hit, nullptr) << "missing local Lfsr candidate at offset 1024";
    expect_candidate_exact(source, *hit, fix.bytes);
    EXPECT_EQ(hit->where.begin, BigInt(1024));
    EXPECT_EQ(hit->where.end, BigInt(3072));
    const Node& root = hit->fragment.nodes[hit->fragment.root];
    EXPECT_EQ(root.lfsr_conn, kSpecConn);
    // The candidate's state is the stream's state at the segment start: the
    // top `L` bits are observable and must equal the stepped state's.
    const u64 stepped = lfsr_state_after_bytes(kSpecConn, kSpecInit, 1024u);
    const u32 l = stats.lfsr_complexity;
    ASSERT_GE(l, 1u);
    ASSERT_LE(l, 64u);
    EXPECT_EQ(root.lfsr_init >> (64u - l), stepped >> (64u - l));
}

TEST(C14Generate, LfsrSynthesisAtComplexity64) {
    // `conn` with all 64 taps: the minimal polynomial has degree 64, the
    // boundary of E5 §5.3's "linear complexity <= 64".
    const u64 conn = 0xFFFFFFFFFFFFFFFFull;
    const u64 init = 0xFEDCBA9876543210ull;
    const Built fix = whole_fixture(lfsr_bytes(conn, init, 4096u));
    SpanSource source{std::span<const u8>(fix.bytes)};
    GeneratorStats stats;
    auto result = generate(source, fix.segment, Policy{5}, stats);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(stats.lfsr_complexity, 64u);
    const Candidate* hit = find_root(result.value(), 2u, Kind::Lfsr);
    ASSERT_NE(hit, nullptr);
    expect_candidate_exact(source, *hit, fix.bytes);
    const Node& root = hit->fragment.nodes[hit->fragment.root];
    EXPECT_EQ(root.lfsr_conn, conn);
    EXPECT_EQ(root.lfsr_init, init) << "all 64 state bits are observable at L = 64";
}

TEST(C14Generate, LfsrAboveBoundUsesPinnedCatalogueWithJumpAhead) {
    const Bytes stream = lfsr_bytes(kSpecConn, kSpecInit, 200000u);
    const Built fix = offset_fixture(stream, 4096u, 4096u + 98304u);
    SpanSource source{std::span<const u8>(fix.bytes)};
    GeneratorStats stats;
    auto result = generate(source, fix.segment, Policy{5}, stats);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(stats.lfsr_bm_runs, 0u) << "no synthesis above the 64 KiB bound";
    EXPECT_EQ(stats.pinned_trials, 8u);
    EXPECT_EQ(stats.lfsr_jump_ahead, 8u);
    EXPECT_TRUE(has_note(stats, "pinned catalogue only"));
    const Candidate* hit = find_root(result.value(), 2u, Kind::Lfsr);
    ASSERT_NE(hit, nullptr) << "missing pinned Lfsr candidate";
    expect_candidate_exact(source, *hit, fix.bytes);
    const Node& root = hit->fragment.nodes[hit->fragment.root];
    EXPECT_EQ(root.lfsr_conn, kSpecConn);
    EXPECT_EQ(root.lfsr_init, lfsr_state_after_bytes(kSpecConn, kSpecInit, 4096u))
        << "the candidate state is the jump-ahead state at the segment offset";
    EXPECT_EQ(root.a, BigInt(98304));
}

TEST(C14Generate, LfsrMutationYieldsNoLfsrCandidate) {
    Bytes bytes = lfsr_bytes(kSpecConn, kSpecInit, 4096u);
    bytes[3000] ^= 0x01u;
    const Built fix = whole_fixture(bytes);
    SpanSource source{std::span<const u8>(fix.bytes)};
    GeneratorStats stats;
    auto result = generate(source, fix.segment, Policy{5}, stats);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(count_family(result.value(), 2u), 0u)
        << "a mutated LFSR stream must not yield an LFSR candidate";
    EXPECT_EQ(stats.lfsr_complexity_rejects, 1u);
    EXPECT_GT(stats.lfsr_complexity, 64u);
    for (const Candidate& c : result.value()) {
        expect_candidate_exact(source, c, fix.bytes);
    }
}

TEST(C14Generate, LfsrComplexityAbove64IsRejected) {
    const Built fix = whole_fixture(wide_lfsr_bytes(2048u));
    SpanSource source{std::span<const u8>(fix.bytes)};
    GeneratorStats stats;
    auto result = generate(source, fix.segment, Policy{5}, stats);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(count_family(result.value(), 2u), 0u);
    EXPECT_EQ(stats.lfsr_screen_rejects, 1u);
    // The rejection is exact: the independent full-range complexity is > 64.
    const RefBm ref = ref_berlekamp_massey(msb_first_bits(fix.bytes));
    EXPECT_GT(ref.complexity, 64u);
    for (const Candidate& c : result.value()) {
        expect_candidate_exact(source, c, fix.bytes);
    }
}

TEST(C14Generate, PinnedCatalogueMutationYieldsNoLfsrCandidate) {
    Bytes stream = lfsr_bytes(kSpecConn, kSpecInit, 200000u);
    stream[70000] ^= 0x01u;
    const Built fix = offset_fixture(stream, 4096u, 4096u + 98304u);
    SpanSource source{std::span<const u8>(fix.bytes)};
    GeneratorStats stats;
    auto result = generate(source, fix.segment, Policy{5}, stats);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(count_family(result.value(), 2u), 0u);
    EXPECT_EQ(stats.pinned_trials, 8u);
    EXPECT_GE(stats.family_dropped[2], 8u) << "every pinned pair is a dropped candidate";
    for (const Candidate& c : result.value()) {
        expect_candidate_exact(source, c, fix.bytes);
    }
}

// ---------------------------------------------------------------------------
// Family 3 — Affine
// ---------------------------------------------------------------------------

TEST(C14Generate, AffineProposesExactRamps) {
    for (const u8 step : {u8{1}, u8{3}, u8{255}}) {
        const Bytes bytes = ramp_bytes(1000u, 7u, step);
        const Built fix = whole_fixture(bytes);
        SpanSource source{std::span<const u8>(fix.bytes)};
        GeneratorStats stats;
        auto result = generate(source, fix.segment, Policy{5}, stats);
        ASSERT_TRUE(result.ok());
        const Candidate* hit = find_root(result.value(), 3u, Kind::Affine);
        ASSERT_NE(hit, nullptr) << "missing Affine candidate for step "
                                << static_cast<int>(step);
        expect_candidate_exact(source, *hit, fix.bytes);
        const Node& root = hit->fragment.nodes[hit->fragment.root];
        EXPECT_EQ(root.affine_start, u8{7});
        EXPECT_EQ(root.affine_step, step);
        EXPECT_EQ(root.a, BigInt(1000));
        EXPECT_EQ(hit->witness.a_begin, BigInt(0));
        EXPECT_EQ(hit->witness.param, 0u);
        EXPECT_EQ(hit->witness.sha256, witness_digest({}, bytes));
        EXPECT_TRUE(stats.affine_proposed);
        EXPECT_EQ(stats.affine_start, u8{7});
        EXPECT_EQ(stats.affine_step, step);
    }
}

TEST(C14Generate, AffineStepZeroProposesNoAffineNode) {
    const Built fix = whole_fixture(Bytes(1000u, 0x41u));
    SpanSource source{std::span<const u8>(fix.bytes)};
    GeneratorStats stats;
    auto result = generate(source, fix.segment, Policy{5}, stats);
    ASSERT_TRUE(result.ok());
    for (const Candidate& c : result.value()) {
        expect_candidate_exact(source, c, fix.bytes);
        for (const Node& node : c.fragment.nodes) {
            EXPECT_NE(node.kind, Kind::Affine)
                << "E2 C10 forbids an Affine node with step 0";
        }
    }
    EXPECT_TRUE(stats.affine_proposed);
    EXPECT_EQ(stats.affine_step, u8{0});
    EXPECT_TRUE(has_note(stats, "step 0"));
    // The constant run is still covered exactly by family 1.
    const Candidate* run = find_root(result.value(), 1u, Kind::Repeat);
    ASSERT_NE(run, nullptr);
    expect_candidate_exact(source, *run, fix.bytes);
}

TEST(C14Generate, AffineNearMissProposesNothing) {
    Bytes bytes = ramp_bytes(1000u, 7u, 3u);
    bytes[999] ^= 0x40u;
    const Built fix = whole_fixture(bytes);
    SpanSource source{std::span<const u8>(fix.bytes)};
    GeneratorStats stats;
    auto result = generate(source, fix.segment, Policy{5}, stats);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(count_family(result.value(), 3u), 0u);
    EXPECT_FALSE(stats.affine_proposed);
    for (const Candidate& c : result.value()) {
        expect_candidate_exact(source, c, fix.bytes);
    }
}

// ---------------------------------------------------------------------------
// Family 4 — Predictor
// ---------------------------------------------------------------------------

TEST(C14Generate, PredictorFamiliesAreExact) {
    Bytes bytes(512u, 0u);
    const Bytes head = splitmix_bytes(8u, 0x55AA);
    for (std::size_t i = 0; i < 8u; ++i) bytes[i] = head[i];
    for (std::size_t i = 8; i < bytes.size(); ++i) {
        bytes[i] = static_cast<u8>((bytes[i - 8] + 5u) & 0xFFu);
    }
    const Built fix = whole_fixture(bytes);
    SpanSource source{std::span<const u8>(fix.bytes)};
    GeneratorStats stats;
    auto result = generate(source, fix.segment, Policy{5}, stats);
    ASSERT_TRUE(result.ok());
    // pid 0/1 are the byte-to-byte predictors; pid 3/4 are the stride
    // predictors at the fixture's stride.  pid 2 is LINEAR2, whose E2 step
    // ignores the residual after the two-byte prefix, so this fixture (a
    // stride-8 ramp) must not yield one.
    for (const u8 pid : {u8{0}, u8{1}, u8{3}, u8{4}}) {
        const u32 param = pid >= 3u ? 8u : 0u;
        const Candidate* hit = find_predictor(result.value(), pid, param);
        ASSERT_NE(hit, nullptr) << "missing Predictor pid " << static_cast<int>(pid);
        expect_candidate_exact(source, *hit, fix.bytes);
        const Node& root = hit->fragment.nodes[hit->fragment.root];
        EXPECT_EQ(root.predictor_id, pid);
        EXPECT_EQ(root.predictor_param, param);
        EXPECT_EQ(hit->witness.param, param);
        EXPECT_EQ(hit->witness.a_begin, BigInt(0));
        const Bytes residual = residual_of(pid, param, bytes);
        EXPECT_EQ(hit->witness.sha256, witness_digest(residual, bytes));
        // The fragment's residual atom is the independently computed residual.
        const Node& child = hit->fragment.nodes[root.args[0]];
        ASSERT_EQ(child.kind, Kind::Atom);
        const auto atom_id = child.a.to_u64_checked();
        ASSERT_TRUE(atom_id.has_value());
        const Atom& atom = hit->fragment.atoms[static_cast<std::size_t>(*atom_id)];
        EXPECT_EQ(Bytes(atom.payload.begin(), atom.payload.end()), residual);
    }
    EXPECT_EQ(find_predictor(result.value(), 2u, 0u), nullptr)
        << "LINEAR2 ignores its residual after the prefix";
    EXPECT_GE(stats.family_dropped[4], 1u);
    // STRIDE_DELTA with stride 8 predicts 0 inside the stride prefix and the
    // byte one stride back after it, so its residual is the prefix itself and
    // then the ramp's constant step.
    const Candidate* stride = find_predictor(result.value(), 4u, 8u);
    ASSERT_NE(stride, nullptr);
    const Bytes residual = residual_of(4u, 8u, bytes);
    for (std::size_t i = 0; i < 8u; ++i) {
        ASSERT_EQ(residual[i], bytes[i]) << "the stride prefix is the input";
    }
    for (std::size_t i = 8; i < residual.size(); ++i) {
        ASSERT_EQ(residual[i], 5u);
    }
}

TEST(C14Generate, PredictorLinear2IsExactOnLinearRanges) {
    // b[i] = b[i-1] + step (mod 256) has a zero second difference, so it is
    // exactly LINEAR2 and the residual after the two-byte prefix is zero.
    const Bytes bytes = ramp_bytes(600u, 0x2Au, 37u);
    const Built fix = whole_fixture(bytes);
    SpanSource source{std::span<const u8>(fix.bytes)};
    auto result = generate(source, fix.segment, Policy{5});
    ASSERT_TRUE(result.ok());
    const Candidate* hit = find_predictor(result.value(), 2u, 0u);
    ASSERT_NE(hit, nullptr) << "missing LINEAR2 candidate for a linear range";
    expect_candidate_exact(source, *hit, fix.bytes);
    const Node& root = hit->fragment.nodes[hit->fragment.root];
    EXPECT_EQ(root.predictor_id, u8{2});
    EXPECT_EQ(root.predictor_param, 0u);
    EXPECT_EQ(hit->witness.param, 0u);
    EXPECT_EQ(hit->witness.a_begin, BigInt(0));
    const Bytes residual = residual_of(2u, 0u, bytes);
    ASSERT_EQ(residual[0], bytes[0]);
    ASSERT_EQ(residual[1], bytes[1]);
    for (std::size_t i = 2; i < residual.size(); ++i) {
        ASSERT_EQ(residual[i], 0u);
    }
    EXPECT_EQ(hit->witness.sha256, witness_digest(residual, bytes));
}

TEST(C14Generate, PredictorLinear2NearMissIsDropped) {
    const Bytes bytes = splitmix_bytes(512u, 0xC14);
    const Built fix = whole_fixture(bytes);
    SpanSource source{std::span<const u8>(fix.bytes)};
    GeneratorStats stats;
    auto result = generate(source, fix.segment, Policy{5}, stats);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(find_predictor(result.value(), 2u, 0u), nullptr)
        << "LINEAR2 ignores its residual after the prefix, so a non-LINEAR2 "
           "range must not yield a LINEAR2 candidate";
    EXPECT_GE(stats.family_dropped[4], 1u);
    for (const Candidate& c : result.value()) {
        expect_candidate_exact(source, c, fix.bytes);
    }
}

// ---------------------------------------------------------------------------
// Family 5 — grammar stream
// ---------------------------------------------------------------------------

TEST(C14Generate, GrammarStreamReTagsC12Candidates) {
    const Built fix = whole_fixture(text_fixture());
    SpanSource source{std::span<const u8>(fix.bytes)};
    GeneratorStats stats;
    auto result = generate(source, fix.segment, Policy{5}, stats);
    ASSERT_TRUE(result.ok());
    ASSERT_GT(count_family(result.value(), 5u), 0u);
    EXPECT_EQ(stats.grammar_candidates, count_family(result.value(), 5u));

    GrammarStats grammar_stats;
    auto grammar = induce(source, fix.segment, Policy{5}, grammar_stats);
    ASSERT_TRUE(grammar.ok());
    for (const Candidate& c : result.value()) {
        if (c.family != 5u) continue;
        expect_candidate_exact(source, c, fix.bytes);
        const Kind kind = c.fragment.nodes[c.fragment.root].kind;
        EXPECT_TRUE(kind == Kind::Concat || kind == Kind::Repeat);
        bool found = false;
        for (const Candidate& g : grammar.value()) {
            if (g.where.begin != c.where.begin || g.where.end != c.where.end) continue;
            if (canonical_key(g.fragment, g.fragment.root) !=
                canonical_key(c.fragment, c.fragment.root)) {
                continue;
            }
            found = true;
            // C12's witness is preserved; only origin and family change.
            EXPECT_EQ(c.witness.a_begin, g.witness.a_begin);
            EXPECT_EQ(c.witness.b_begin, g.witness.b_begin);
            EXPECT_EQ(c.witness.len, g.witness.len);
            EXPECT_EQ(c.witness.morph, g.witness.morph);
            EXPECT_EQ(c.witness.param, g.witness.param);
            EXPECT_EQ(c.witness.sha256, g.witness.sha256);
        }
        EXPECT_TRUE(found) << "family 5 candidate is not a desugared C12 candidate";
    }
}

// ---------------------------------------------------------------------------
// Whole-set properties
// ---------------------------------------------------------------------------

std::vector<Built> all_fixtures() {
    std::vector<Built> fixtures;
    fixtures.push_back(whole_fixture(Bytes(4096u, 0u)));
    fixtures.push_back(whole_fixture(tile_bytes(kTile, 200u, 1u)));
    fixtures.push_back(whole_fixture(tile_bytes(ramp_bytes(256u, 9u, 5u), 6u, 100u)));
    fixtures.push_back(whole_fixture(lfsr_bytes(kSpecConn, kSpecInit, 4096u)));
    fixtures.push_back(whole_fixture(ramp_bytes(1000u, 7u, 3u)));
    fixtures.push_back(whole_fixture(Bytes(1000u, 0x41u)));
    fixtures.push_back(whole_fixture(text_fixture()));
    fixtures.push_back(whole_fixture(splitmix_bytes(2048u, 0xC14)));
    return fixtures;
}

TEST(C14Generate, EveryCandidateIsVerifiedAndExact) {
    for (const Built& fix : all_fixtures()) {
        SpanSource source{std::span<const u8>(fix.bytes)};
        auto result = generate(source, fix.segment, Policy{5});
        ASSERT_TRUE(result.ok());
        for (const Candidate& c : result.value()) {
            expect_candidate_exact(source, c, fix.bytes);
        }
    }
}

TEST(C14Generate, UnusedWitnessFieldsAreZeroAndEstBitsZero) {
    for (const Built& fix : all_fixtures()) {
        SpanSource source{std::span<const u8>(fix.bytes)};
        auto result = generate(source, fix.segment, Policy{5});
        ASSERT_TRUE(result.ok());
        for (const Candidate& c : result.value()) {
            EXPECT_EQ(c.est_bits, 0u) << "E5 defines no estimator";
            EXPECT_EQ(c.witness.morph, u8{0}) << "a generator applies no morph";
            if (c.family == 5u) {
                // Family 5 is a C12 candidate: it keeps C12's witness, whose
                // `a_begin` equals `b_begin` and whose `param` is C12's rule id.
                EXPECT_EQ(c.witness.a_begin, c.witness.b_begin);
                continue;
            }
            if (c.family != 1u) {
                EXPECT_EQ(c.witness.a_begin, BigInt(0))
                    << "only the periodic tile has a reference range A";
            }
            if (c.family != 4u) {
                EXPECT_EQ(c.witness.param, 0u)
                    << "only the predictor carries a witness parameter";
            }
        }
    }
}

TEST(C14Generate, CandidateOrderIsTotal) {
    for (const Built& fix : all_fixtures()) {
        SpanSource source{std::span<const u8>(fix.bytes)};
        auto result = generate(source, fix.segment, Policy{5});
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
}

TEST(C14Generate, AllSixFamiliesAreExercised) {
    std::array<bool, 6> seen{};
    for (const Built& fix : all_fixtures()) {
        SpanSource source{std::span<const u8>(fix.bytes)};
        auto result = generate(source, fix.segment, Policy{5});
        ASSERT_TRUE(result.ok());
        for (const Candidate& c : result.value()) {
            ASSERT_LT(c.family, u8{6});
            seen[c.family] = true;
        }
    }
    for (u8 family = 0; family < 6u; ++family) {
        EXPECT_TRUE(seen[family]) << "family " << int(family) << " never exercised";
    }
}

TEST(C14Generate, SegmentAtNonZeroOffsetUsesLocalCandidates) {
    Bytes bytes = splitmix_bytes(4096u, 0x0FF5);
    const Bytes stream = lfsr_bytes(kSpecConn, kSpecInit, 3072u);
    std::copy(stream.begin(), stream.end(), bytes.begin() + 1024);
    // The range starts 2048 bytes into the source and 1024 bytes into the
    // pinned stream.
    const Built fix = offset_fixture(bytes, 2048u, 4096u);
    SpanSource source{std::span<const u8>(fix.bytes)};
    GeneratorStats stats;
    auto result = generate(source, fix.segment, Policy{5}, stats);
    ASSERT_TRUE(result.ok());
    ASSERT_FALSE(result.value().empty());
    for (const Candidate& c : result.value()) {
        expect_candidate_exact(source, c, fix.bytes);
        // No candidate may leave the requested range, whatever its family.
        EXPECT_GE(c.where.begin, BigInt(2048));
        EXPECT_LE(c.where.end, BigInt(4096));
        EXPECT_EQ(c.witness.b_begin, c.where.begin);
        EXPECT_EQ(c.witness.len, c.where.end.sub(c.where.begin).value());
        // A C12 phrase (family 5) covers a sub-range of the range; every other
        // generator denotes the whole range.
        if (c.family == 5u) continue;
        EXPECT_EQ(c.where.begin, BigInt(2048));
        EXPECT_EQ(c.where.end, BigInt(4096));
        EXPECT_EQ(c.witness.b_begin, BigInt(2048));
        EXPECT_EQ(c.witness.len, BigInt(2048));
    }
    // The LFSR candidate is local: it is synthesised from the range's own bits,
    // so its state is the pinned stream's state at the range's stream offset
    // and not the stream's initial state.
    const Candidate* hit = find_root(result.value(), 2u, Kind::Lfsr);
    ASSERT_NE(hit, nullptr) << "missing local Lfsr candidate at a non-zero offset";
    const Node& root = hit->fragment.nodes[hit->fragment.root];
    EXPECT_EQ(root.lfsr_conn, kSpecConn);
    EXPECT_EQ(root.a, BigInt(2048));
    EXPECT_EQ(hit->where.begin, BigInt(2048));
    EXPECT_EQ(hit->where.end, BigInt(4096));
    EXPECT_EQ(stats.pinned_trials, 0u) << "2048 bytes is below the synthesis bound";
    EXPECT_EQ(stats.lfsr_jump_ahead, 0u) << "synthesis needs no jump-ahead";
    // The F07 connection reads only the top five state bits (degree 5), so the
    // synthesised state keeps those bits and leaves the unobserved low bits 0.
    ASSERT_EQ(stats.lfsr_complexity, 5u);
    const u64 stream_state =
        lfsr_state_at_byte_offset(kSpecConn, kSpecInit, BigInt(1024)).value();
    EXPECT_EQ(root.lfsr_init, stream_state & 0xF800000000000000ull);
    EXPECT_NE(root.lfsr_init, kSpecInit) << "the candidate is local to the range";
}

// ---------------------------------------------------------------------------
// Determinism
// ---------------------------------------------------------------------------

TEST(C14Generate, RepeatedRunsAreByteIdentical) {
    for (const Built& fix : all_fixtures()) {
        SpanSource a{std::span<const u8>(fix.bytes)};
        SpanSource b{std::span<const u8>(fix.bytes)};
        GeneratorStats stats_a;
        GeneratorStats stats_b;
        auto first = generate(a, fix.segment, Policy{5}, stats_a);
        auto second = generate(b, fix.segment, Policy{5}, stats_b);
        ASSERT_TRUE(first.ok() && second.ok());
        EXPECT_EQ(fingerprint(first.value()), fingerprint(second.value()));
        EXPECT_EQ(stats_a.trials, stats_b.trials);
        EXPECT_EQ(stats_a.dropped_candidates, stats_b.dropped_candidates);
        EXPECT_EQ(stats_a.candidates, stats_b.candidates);
        EXPECT_EQ(stats_a.notes, stats_b.notes);
    }
}

TEST(C14Generate, OneAndFourThreadsAreIdentical) {
    const Bytes bytes = lfsr_bytes(kSpecConn, kSpecInit, 4096u);
    const Segment segment = whole(bytes);

    SpanSource source{std::span<const u8>(bytes)};
    auto serial = generate(source, segment, Policy{5});
    ASSERT_TRUE(serial.ok());

    std::vector<std::vector<Candidate>> worker_results(4);
    std::vector<std::thread> workers;
    for (u32 t = 0; t < 4u; ++t) {
        workers.emplace_back([&, t]() {
            SpanSource local{std::span<const u8>(bytes)};
            auto result = generate(local, segment, Policy{5});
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

TEST(C14Generate, BudgetExhaustionReturnsOnlyVerifiedCandidates) {
    const Built fix = whole_fixture(tile_bytes(kTile, 200u, 1u));
    SpanSource source{std::span<const u8>(fix.bytes)};
    Budget budget;
    budget.generator_trials = 3u;
    GeneratorStats stats;
    auto result = generate(source, fix.segment, budget, stats);
    ASSERT_TRUE(result.ok()) << static_cast<int>(result.code());
    EXPECT_TRUE(stats.budget_exhausted);
    EXPECT_EQ(stats.trials, budget.generator_trials);
    // Trials run in family order: three units cover family 0 and two family-1
    // variants, and nothing else.
    EXPECT_EQ(stats.family_trials[0], 1u);
    EXPECT_EQ(stats.family_trials[1], 2u);
    for (std::size_t family = 2; family < 6u; ++family) {
        EXPECT_EQ(stats.family_trials[family], 0u);
    }
    EXPECT_FALSE(result.value().empty());
    for (const Candidate& c : result.value()) {
        EXPECT_TRUE(c.verified);
        expect_candidate_exact(source, c, fix.bytes);
    }
}

TEST(C14Generate, ZeroGeneratorTrialsReturnsNothing) {
    const Built fix = whole_fixture(tile_bytes(kTile, 200u, 1u));
    SpanSource source{std::span<const u8>(fix.bytes)};
    Budget budget;
    budget.generator_trials = 0u;
    GeneratorStats stats;
    auto result = generate(source, fix.segment, budget, stats);
    ASSERT_TRUE(result.ok());
    EXPECT_TRUE(result.value().empty());
    EXPECT_TRUE(stats.budget_exhausted);
    EXPECT_EQ(stats.trials, 0u);
}

TEST(C14Generate, CandidateCapReturnsLimitAfterVerification) {
    const Built fix = whole_fixture(Bytes(1024u, 0u));
    SpanSource source{std::span<const u8>(fix.bytes)};
    Budget budget;
    budget.candidates = 2u;
    GeneratorStats stats;
    auto result = generate(source, fix.segment, budget, stats);
    EXPECT_FALSE(result.ok());
    EXPECT_EQ(result.code(), MeasureCode::Limit);
    EXPECT_TRUE(stats.candidate_cap_exceeded);
    EXPECT_GT(stats.candidates_verified, budget.candidates);
    EXPECT_EQ(stats.candidates, budget.candidates);
}

TEST(C14Generate, MalformedSegmentsAreInvalid) {
    Bytes bytes(128u, 0x5Au);
    SpanSource source{std::span<const u8>(bytes)};
    EXPECT_EQ(generate(source, range_segment(0u, 200u), Policy{5}).code(),
              MeasureCode::Invalid);
    EXPECT_EQ(generate(source, range_segment(9u, 4u), Policy{5}).code(),
              MeasureCode::Invalid);
    EXPECT_EQ(generate(source, whole(bytes), Policy{10}).code(), MeasureCode::Invalid);
}

class FailingSource final : public Source {
public:
    BigInt size() const noexcept override { return BigInt(16u); }
    MeasureCode read(const BigInt&, std::span<u8>) const noexcept override {
        return MeasureCode::Io;
    }
};

TEST(C14Generate, UnreadableSourceIsIo) {
    FailingSource source;
    EXPECT_EQ(generate(source, range_segment(0u, 16u), Policy{5}).code(),
              MeasureCode::Io);
}

TEST(C14Generate, EmptySegmentReturnsNothing) {
    Bytes bytes;
    SpanSource source{std::span<const u8>(bytes)};
    GeneratorStats stats;
    auto result = generate(source, whole(bytes), Policy{5}, stats);
    ASSERT_TRUE(result.ok());
    EXPECT_TRUE(result.value().empty());
    EXPECT_EQ(stats.trials, 0u);
}

TEST(C14Generate, RangeAboveCapIsLimit) {
    // The cap is checked before any read, so the fixture is never materialised.
    const Bytes bytes(static_cast<std::size_t>(kMaxGenerateBytes) + 1u, 0u);
    SpanSource source{std::span<const u8>(bytes)};
    GeneratorStats stats;
    auto result = generate(source, whole(bytes), Policy{5}, stats);
    EXPECT_FALSE(result.ok());
    EXPECT_EQ(result.code(), MeasureCode::Limit);
    EXPECT_EQ(stats.trials, 0u);
}

TEST(C14Generate, CorruptedCandidateIsRejectedBySharedVerifier) {
    const Built fix = whole_fixture(lfsr_bytes(kSpecConn, kSpecInit, 1024u));
    SpanSource source{std::span<const u8>(fix.bytes)};
    auto result = generate(source, fix.segment, Policy{5});
    ASSERT_TRUE(result.ok());
    const Candidate* lfsr = find_root(result.value(), 2u, Kind::Lfsr);
    ASSERT_NE(lfsr, nullptr);
    const auto clean = verify_candidate(source, *lfsr);
    ASSERT_TRUE(clean.ok() && clean.value());

    Candidate moved = *lfsr;
    moved.where.begin = moved.where.begin.add(BigInt(1)).value();
    moved.where.end = moved.where.end.add(BigInt(1)).value();
    const auto moved_verdict = verify_candidate(source, moved);
    EXPECT_TRUE(moved_verdict.ok());
    EXPECT_FALSE(moved_verdict.value());

    Candidate stretched = *lfsr;
    stretched.fragment.total_length =
        stretched.fragment.total_length.add(BigInt(1)).value();
    const auto stretched_verdict = verify_candidate(source, stretched);
    EXPECT_TRUE(stretched_verdict.ok());
    EXPECT_FALSE(stretched_verdict.value());

    Candidate reconnected = *lfsr;
    reconnected.fragment.nodes[reconnected.fragment.root].lfsr_init ^=
        (u64{1} << 63);  // an observable state bit
    const auto reconnected_verdict = verify_candidate(source, reconnected);
    EXPECT_TRUE(reconnected_verdict.ok());
    EXPECT_FALSE(reconnected_verdict.value())
        << "a one-bit state change must be caught by expansion, not by a digest";
}

// ---------------------------------------------------------------------------
// Catalogue and E4 readings
// ---------------------------------------------------------------------------

TEST(C14Generate, PinnedCatalogueIsTheProjectsPinnedConstants) {
    const std::span<const PinnedLfsr> catalogue = pinned_lfsr_catalogue();
    ASSERT_EQ(catalogue.size(), 9u);
    EXPECT_EQ(catalogue[0].conn, kSpecConn);
    EXPECT_EQ(catalogue[0].init, kSpecInit);
    // E2 §12.3 L-KAT pairs, verbatim and in order.
    const std::array<u64, 8> conns = {0x0000000000000001ull, 0x0000000000200003ull,
                                       0x00000000D0080004ull, 0x8000000000000001ull,
                                       0xD80000000000000Dull, 0x000000000000001Bull,
                                       0xA5A5A5A5A5A5A5A5ull, 0xFFFFFFFFFFFFFFFFull};
    const std::array<u64, 8> inits = {0x0000000000000000ull, 0x0000000000000001ull,
                                      0xDEADBEEFCAFEF00Dull, 0x0123456789ABCDEFull,
                                      0xFEDCBA9876543210ull, 0xCAFEBABE12345678ull,
                                      0x5A5A5A5A5A5A5A5Aull, 0xFFFFFFFFFFFFFFFFull};
    for (std::size_t i = 0; i < conns.size(); ++i) {
        EXPECT_EQ(catalogue[i + 1u].conn, conns[i]);
        EXPECT_EQ(catalogue[i + 1u].init, inits[i]);
    }
    for (const PinnedLfsr& pair : catalogue) {
        EXPECT_NE(pair.conn, 0u) << "E2 requires conn != 0";
    }
    EXPECT_EQ(kLfsrSynthesisMaxBytes, 65536u);
    EXPECT_EQ(kLfsrMaxComplexity, 64u);
}

TEST(C14Generate, E4ReadingsAgreeWithProbe) {
    for (const Built& fix : all_fixtures()) {
        SpanSource source{std::span<const u8>(fix.bytes)};
        GeneratorStats stats;
        auto result = generate(source, fix.segment, Policy{5}, stats);
        ASSERT_TRUE(result.ok());
        // Effort 0 selects two bit planes and skips the heavy probes; the Period
        // and AffineFit observations do not depend on effort.
        auto observations = probe(source, fix.segment, Policy{0});
        ASSERT_TRUE(observations.ok());
        const Observation* period = nullptr;
        const Observation* affine = nullptr;
        for (const Observation& obs : observations.value()) {
            if (obs.kind == ProbeKind::Period) period = &obs;
            if (obs.kind == ProbeKind::AffineFit) affine = &obs;
        }
        ASSERT_NE(period, nullptr);
        ASSERT_NE(affine, nullptr);
        EXPECT_EQ(stats.period, period->period.to_u64_checked().value_or(~u64{0}));
        EXPECT_TRUE(period->verified);
        EXPECT_TRUE(stats.period_verified);
        const bool e4_fits = affine->value == 1u;
        const u8 e4_start = static_cast<u8>(affine->aux & 0xFFu);
        const u8 e4_step = static_cast<u8>((affine->aux >> 8) & 0xFFu);
        EXPECT_EQ(stats.affine_proposed, e4_fits);
        EXPECT_EQ(stats.affine_start, e4_start);
        EXPECT_EQ(stats.affine_step, e4_step);
    }
}

}  // namespace
}  // namespace marp::v2
