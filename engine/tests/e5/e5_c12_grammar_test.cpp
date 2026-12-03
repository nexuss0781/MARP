// MARP v2 — E5 STRUCTURE — C12 GRAMMAR — GoogleTest suite.
//
// Acceptance coverage (C12 prompt §5, MARP2-E5 §4–6, §8–9):
//   * byte-token Re-Pair determinism and exact expansion;
//   * an independently written Re-Pair reference for the rule sequence;
//   * desugaring to Concat/Repeat/Atom only, canonical and well formed;
//   * shared DAG ids for repeated identical subterms;
//   * bit-plane expressible success and non-expressible structural discard;
//   * the full §4.2 predicate re-checked with an independent expansion routine;
//   * candidate ordering and 1-vs-4 thread determinism;
//   * forced budget exhaustion and the candidate cap `Limit`;
//   * `Io` for an unreadable source and `Invalid` for a malformed segment.

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "mapr/e1_sha256.hpp"
#include "mapr/e2/e2_canon.hpp"
#include "mapr/e2/e2_dag.hpp"
#include "mapr/e2/e2_eval.hpp"
#include "mapr/e2/e2_term.hpp"
#include "mapr/e4/e4_measure.hpp"
#include "mapr/e4/e4_segment.hpp"
#include "mapr/e5/e5_grammar.hpp"
#include "mapr/e5/e5_structure.hpp"

namespace marp::v2 {
namespace {

using Bytes = std::vector<u8>;
using marp::v2::BigInt;

Bytes repeat_bytes(const Bytes& unit, std::size_t n) {
    Bytes out;
    out.reserve(n);
    while (out.size() < n) {
        const std::size_t take = std::min(unit.size(), n - out.size());
        out.insert(out.end(), unit.begin(), unit.begin() + static_cast<std::ptrdiff_t>(take));
    }
    return out;
}

Bytes ramp(std::size_t n, unsigned base, unsigned step) {
    Bytes out(n);
    for (std::size_t i = 0; i < n; ++i) out[i] = static_cast<u8>((base + i * step) & 0xFFu);
    return out;
}

Bytes text_fixture() {
    const std::string text =
        "the quick brown fox jumps over the lazy dog. "
        "pack my box with five dozen liquor jugs. "
        "grammar induction discovers repeated phrases. ";
    Bytes out;
    for (std::size_t i = 0; i < 8192u; ++i) {
        out.push_back(static_cast<u8>(text[i % text.size()]));
    }
    return out;
}

Bytes alt_fixture() {
    Bytes out(4096u);
    for (std::size_t i = 0; i < out.size(); ++i) out[i] = (i & 1u) ? 0xFFu : 0x00u;
    return out;
}

Bytes mixed_planes() {
    Bytes out(4096u);
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = ((i / 16u) & 1u) ? 0xAAu : 0x55u;
    }
    return out;
}

Segment whole(const Bytes& bytes) {
    return Segment{BigInt(static_cast<u64>(0)), BigInt(static_cast<u64>(bytes.size())), 0u,
                   0u};
}

// ---------------------------------------------------------------------------
// Independent Re-Pair reference (naive vector replacement)
// ---------------------------------------------------------------------------

struct RefRule {
    u32 left = 0;
    u32 right = 0;
};

struct RefResult {
    std::vector<u32> seq;
    std::vector<RefRule> rules;
    bool exhausted = false;
};

RefResult reference_repair(const Bytes& bytes, u64 rule_budget, u64 token_budget) {
    RefResult out;
    for (const u8 b : bytes) out.seq.push_back(b);
    while (true) {
        std::map<std::pair<u32, u32>, u64> counts;
        for (std::size_t i = 0; i + 1u < out.seq.size(); ++i) {
            ++counts[{out.seq[i], out.seq[i + 1u]}];
        }
        std::pair<u32, u32> best{0u, 0u};
        u64 best_count = 0u;
        for (const auto& [pair, count] : counts) {
            if (count > best_count) {
                best = pair;
                best_count = count;
            }
        }
        if (best_count < 3u) break;
        u64 replacements = 0u;
        for (std::size_t i = 0; i + 1u < out.seq.size();) {
            if (out.seq[i] == best.first && out.seq[i + 1u] == best.second) {
                ++replacements;
                i += 2u;
            } else {
                ++i;
            }
        }
        if (rule_budget == 0u || token_budget < replacements) {
            out.exhausted = true;
            break;
        }
        --rule_budget;
        token_budget -= replacements;
        const u32 id = 256u + static_cast<u32>(out.rules.size());
        out.rules.push_back(RefRule{best.first, best.second});
        std::vector<u32> next;
        next.reserve(out.seq.size());
        for (std::size_t i = 0; i < out.seq.size();) {
            if (i + 1u < out.seq.size() && out.seq[i] == best.first &&
                out.seq[i + 1u] == best.second) {
                next.push_back(id);
                i += 2u;
            } else {
                next.push_back(out.seq[i]);
                ++i;
            }
        }
        out.seq = std::move(next);
    }
    return out;
}

// ---------------------------------------------------------------------------
// Independent expansion of the subset C12 can emit (Atom/Zero/Concat/Repeat).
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
            if (atom.payload.size() != atom.length.to_u64_checked().value_or(~u64{0})) {
                return false;
            }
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
        default:
            // C12 must never emit a grammar-specific node or any transform /
            // generator kind.
            return false;
    }
}

bool contains_only_grammar_algebra(const Ir& ir) {
    for (const Node& node : ir.nodes) {
        switch (node.kind) {
            case Kind::Empty:
            case Kind::Atom:
            case Kind::Zero:
            case Kind::Concat:
            case Kind::Repeat:
                break;
            default:
                return false;
        }
    }
    return true;
}

// Re-check the whole §4.2 predicate independently of E5's verifier.
void expect_candidate_exact(const Candidate& candidate, const Bytes& source) {
    ASSERT_TRUE(candidate.verified);
    EXPECT_EQ(candidate.origin, Origin::Grammar);
    ASSERT_LE(candidate.family, 2u);
    const auto begin = candidate.where.begin.to_u64_checked();
    const auto end = candidate.where.end.to_u64_checked();
    ASSERT_TRUE(begin.has_value() && end.has_value());
    ASSERT_LE(*begin, *end);
    ASSERT_LE(*end, static_cast<u64>(source.size()));
    ASSERT_TRUE(check_well_formed(candidate.fragment).ok());
    ASSERT_TRUE(check_canonical(candidate.fragment).ok());
    ASSERT_TRUE(contains_only_grammar_algebra(candidate.fragment));
    EXPECT_EQ(candidate.fragment.total_length, BigInt(*end - *begin));
    Bytes expanded;
    ASSERT_TRUE(expand_node(candidate.fragment, candidate.fragment.root, expanded));
    ASSERT_EQ(expanded.size(), static_cast<std::size_t>(*end - *begin));
    const Bytes expected(source.begin() + static_cast<std::ptrdiff_t>(*begin),
                         source.begin() + static_cast<std::ptrdiff_t>(*end));
    EXPECT_EQ(expanded, expected);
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

// ---------------------------------------------------------------------------
// Basic induction and exactness
// ---------------------------------------------------------------------------

TEST(C12Grammar, ByteTokensProduceVerifiedCanonicalCandidates) {
    const Bytes bytes = text_fixture();
    SpanSource source{std::span<const u8>(bytes)};
    GrammarStats stats;
    auto result = induce(source, whole(bytes), Policy{5}, stats);
    ASSERT_TRUE(result.ok()) << static_cast<int>(result.code());
    ASSERT_FALSE(result.value().empty());
    EXPECT_GT(stats.grammar_rules_used, 0u);
    EXPECT_EQ(stats.candidates, result.value().size());
    for (const Candidate& candidate : result.value()) expect_candidate_exact(candidate, bytes);
}

TEST(C12Grammar, InducedRulesMatchIndependentReference) {
    const Bytes bytes = text_fixture();
    const RefResult reference = reference_repair(bytes, 1u << 16, 1u << 24);
    SpanSource source{std::span<const u8>(bytes)};
    auto result = induce(source, whole(bytes), Policy{5});
    ASSERT_TRUE(result.ok());
    ASSERT_FALSE(reference.rules.empty());

    // Every reference rule must appear as an exact candidate at its first
    // occurrence; the independent reference is the authority for the rule set.
    std::vector<u64> rule_length(reference.rules.size(), 0u);
    for (std::size_t i = 0; i < reference.rules.size(); ++i) {
        const auto length_of = [&](u32 sym) -> u64 {
            if (sym < 256u) return 1u;
            return rule_length[sym - 256u];
        };
        rule_length[i] = length_of(reference.rules[i].left) +
                         length_of(reference.rules[i].right);
    }
    std::vector<u64> offsets(reference.seq.size(), 0u);
    for (std::size_t i = 0; i + 1u < reference.seq.size(); ++i) {
        const u64 len = reference.seq[i] < 256u
                            ? 1u
                            : rule_length[reference.seq[i] - 256u];
        offsets[i + 1u] = offsets[i] + len;
    }
    for (std::size_t i = 0; i < reference.seq.size(); ++i) {
        if (reference.seq[i] < 256u) continue;
        const u64 begin = offsets[i];
        bool found = false;
        for (const Candidate& c : result.value()) {
            if (c.where.begin == BigInt(begin) &&
                c.witness.param == reference.seq[i] - 256u) {
                found = true;
                break;
            }
        }
        EXPECT_TRUE(found) << "missing rule " << reference.seq[i] << " at " << begin;
    }
}

TEST(C12Grammar, CandidateOrderIsTotal) {
    const Bytes bytes = text_fixture();
    SpanSource source{std::span<const u8>(bytes)};
    auto result = induce(source, whole(bytes), Policy{5});
    ASSERT_TRUE(result.ok());
    EXPECT_TRUE(std::is_sorted(result.value().begin(), result.value().end(),
                               candidate_key_less));
    for (std::size_t i = 1; i < result.value().size(); ++i) {
        const Candidate& a = result.value()[i - 1u];
        const Candidate& b = result.value()[i];
        const std::string ka = canonical_key(a.fragment, a.fragment.root);
        const std::string kb = canonical_key(b.fragment, b.fragment.root);
        const bool equal = a.where.begin == b.where.begin && a.where.end == b.where.end &&
                           a.origin == b.origin && a.family == b.family && ka == kb &&
                           a.witness.sha256 == b.witness.sha256;
        EXPECT_FALSE(equal);
    }
}

TEST(C12Grammar, SharedSubtermsUseOneDagNode) {
    const Bytes unit{'a', 'b', 'c', 'd'};
    const Bytes bytes = repeat_bytes(unit, 4096u);
    SpanSource source{std::span<const u8>(bytes)};
    auto result = induce(source, whole(bytes), Policy{5});
    ASSERT_TRUE(result.ok());
    bool saw_shared = false;
    for (const Candidate& c : result.value()) {
        std::map<std::pair<u32, u64>, u32> seen;
        for (u32 i = 0; i < c.fragment.nodes.size(); ++i) {
            const Node& node = c.fragment.nodes[i];
            if (node.kind == Kind::Repeat && node.args.size() == 1u) {
                const auto it = seen.find({node.args[0], 0u});
                if (it != seen.end()) saw_shared = true;
            }
            seen[{i, 0u}] = i;
        }
        // Structural interning: no two identical subterms may have separate ids.
        for (u32 i = 0; i < c.fragment.nodes.size(); ++i) {
            for (u32 j = 0; j < i; ++j) {
                ASSERT_FALSE(structurally_equal(c.fragment, i, j));
            }
        }
        if (c.fragment.nodes[c.fragment.root].kind == Kind::Repeat) saw_shared = true;
        expect_candidate_exact(c, bytes);
    }
    EXPECT_TRUE(saw_shared);
}

// ---------------------------------------------------------------------------
// Bit planes
// ---------------------------------------------------------------------------

TEST(C12Grammar, ExpressibleBitPlaneRuleSucceeds) {
    const Bytes bytes = alt_fixture();
    SpanSource source{std::span<const u8>(bytes)};
    GrammarStats stats;
    auto result = induce(source, whole(bytes), Policy{5}, stats);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(stats.bitplane_planes_attempted, 8u);
    EXPECT_GT(stats.bitplane_rules, 0u);
    EXPECT_EQ(stats.bitplane_rules_discarded, 0u);
    EXPECT_TRUE(stats.bitplane_discard_reasons.empty());
    bool found = false;
    for (const Candidate& c : result.value()) {
        if (c.origin == Origin::Grammar && c.family == 1u) {
            found = true;
            EXPECT_EQ(c.witness.param, 0xFFu);
            expect_candidate_exact(c, bytes);
        }
    }
    EXPECT_TRUE(found) << "no bit-plane candidate on alternating bytes";
}

TEST(C12Grammar, NonExpressibleBitPlaneRulesAreDiscardedWithReason) {
    const Bytes bytes = ramp(4096u, 3u, 7u);
    SpanSource source{std::span<const u8>(bytes)};
    GrammarStats stats;
    auto result = induce(source, whole(bytes), Policy{5}, stats);
    ASSERT_TRUE(result.ok());
    EXPECT_GT(stats.bitplane_rules, 0u);
    EXPECT_EQ(stats.bitplane_rules_discarded, stats.bitplane_rules);
    EXPECT_EQ(stats.bitplane_candidates, 0u);
    ASSERT_FALSE(stats.bitplane_discard_reasons.empty());
    EXPECT_NE(stats.bitplane_discard_reasons.front().find("no bit-plane"),
              std::string::npos);
    for (const Candidate& c : result.value()) {
        EXPECT_NE(c.family, 1u);
        expect_candidate_exact(c, bytes);
    }
}

// ---------------------------------------------------------------------------
// Budget and errors
// ---------------------------------------------------------------------------

TEST(C12Grammar, TinyRuleBudgetStopsCleanly) {
    const Bytes bytes = text_fixture();
    SpanSource source{std::span<const u8>(bytes)};
    Budget budget;
    budget.grammar_rules = 2u;
    budget.grammar_tokens = 1u << 24;
    GrammarStats stats;
    auto result = induce(source, whole(bytes), budget, stats);
    ASSERT_TRUE(result.ok());
    EXPECT_TRUE(stats.budget_exhausted);
    EXPECT_LE(stats.grammar_rules_used, 2u);
    for (const Candidate& c : result.value()) expect_candidate_exact(c, bytes);
}

TEST(C12Grammar, TinyTokenBudgetDoesNotEmitPartialRule) {
    const Bytes bytes = text_fixture();
    SpanSource source{std::span<const u8>(bytes)};
    Budget budget;
    budget.grammar_rules = 1u << 16;
    budget.grammar_tokens = 1u;  // fewer than the first pass's replacements
    GrammarStats stats;
    auto result = induce(source, whole(bytes), budget, stats);
    ASSERT_TRUE(result.ok());
    EXPECT_TRUE(stats.budget_exhausted);
    EXPECT_EQ(stats.grammar_tokens_used, 0u);
    for (const Candidate& c : result.value()) expect_candidate_exact(c, bytes);
}

TEST(C12Grammar, CandidateCapReturnsLimitAfterVerification) {
    const Bytes bytes = text_fixture();
    SpanSource source{std::span<const u8>(bytes)};
    Budget budget;
    budget.candidates = 3u;
    GrammarStats stats;
    auto result = induce(source, whole(bytes), budget, stats);
    EXPECT_FALSE(result.ok());
    EXPECT_EQ(result.code(), MeasureCode::Limit);
    EXPECT_TRUE(stats.budget_exhausted);
    EXPECT_GT(stats.candidates_verified, budget.candidates);
    EXPECT_EQ(stats.candidates, budget.candidates);
}

TEST(C12Grammar, EmptySegmentIsValidAndReturnsNothing) {
    const Bytes bytes;
    SpanSource source{std::span<const u8>(bytes)};
    auto result = induce(source, whole(bytes), Policy{5});
    ASSERT_TRUE(result.ok());
    EXPECT_TRUE(result.value().empty());
}

TEST(C12Grammar, MalformedSegmentsAreInvalid) {
    const Bytes bytes(128u, 0x5Au);
    SpanSource source{std::span<const u8>(bytes)};
    const Segment before{BigInt(0), BigInt(200), 0u, 0u};
    EXPECT_EQ(induce(source, before, Policy{5}).code(), MeasureCode::Invalid);
    const Segment reversed{BigInt(9), BigInt(4), 0u, 0u};
    EXPECT_EQ(induce(source, reversed, Policy{5}).code(), MeasureCode::Invalid);
    EXPECT_EQ(induce(source, whole(bytes), Policy{10}).code(), MeasureCode::Invalid);
}

class FailingSource final : public Source {
public:
    BigInt size() const noexcept override { return BigInt(16u); }
    MeasureCode read(const BigInt&, std::span<u8>) const noexcept override {
        return MeasureCode::Io;
    }
};

TEST(C12Grammar, UnreadableSourceIsIo) {
    FailingSource source;
    const Segment segment{BigInt(0), BigInt(16), 0u, 0u};
    EXPECT_EQ(induce(source, segment, Policy{5}).code(), MeasureCode::Io);
}

// ---------------------------------------------------------------------------
// Determinism, effort, isolation
// ---------------------------------------------------------------------------

TEST(C12Grammar, RepeatedRunsAreByteIdentical) {
    const Bytes bytes = mixed_planes();
    SpanSource source{std::span<const u8>(bytes)};
    auto a = induce(source, whole(bytes), Policy{5});
    auto b = induce(source, whole(bytes), Policy{5});
    ASSERT_TRUE(a.ok() && b.ok());
    ASSERT_EQ(a.value().size(), b.value().size());
    for (std::size_t i = 0; i < a.value().size(); ++i) {
        const Candidate& x = a.value()[i];
        const Candidate& y = b.value()[i];
        EXPECT_EQ(x.where, y.where);
        EXPECT_EQ(x.origin, y.origin);
        EXPECT_EQ(x.family, y.family);
        EXPECT_EQ(x.witness.sha256, y.witness.sha256);
        EXPECT_EQ(canonical_key(x.fragment, x.fragment.root),
                  canonical_key(y.fragment, y.fragment.root));
        EXPECT_EQ(x.fragment.nodes.size(), y.fragment.nodes.size());
    }
}

TEST(C12Grammar, OneAndFourThreadsAreIdentical) {
    const Bytes bytes = text_fixture();
    SpanSource source{std::span<const u8>(bytes)};
    const Segment segment = whole(bytes);

    auto serial = induce(source, segment, Policy{5});
    ASSERT_TRUE(serial.ok());

    std::vector<std::vector<Candidate>> worker_results(4);
    std::vector<std::thread> workers;
    for (u32 t = 0; t < 4u; ++t) {
        workers.emplace_back([&, t]() {
            SpanSource local{std::span<const u8>(bytes)};
            auto result = induce(local, segment, Policy{5});
            ASSERT_TRUE(result.ok());
            worker_results[t] = std::move(result).value();
        });
    }
    for (auto& worker : workers) worker.join();

    for (const auto& parallel : worker_results) {
        ASSERT_EQ(parallel.size(), serial.value().size());
        for (std::size_t i = 0; i < parallel.size(); ++i) {
            EXPECT_EQ(parallel[i].where, serial.value()[i].where);
            EXPECT_EQ(parallel[i].family, serial.value()[i].family);
            EXPECT_EQ(parallel[i].witness.sha256, serial.value()[i].witness.sha256);
            EXPECT_EQ(canonical_key(parallel[i].fragment, parallel[i].fragment.root),
                      canonical_key(serial.value()[i].fragment,
                                    serial.value()[i].fragment.root));
        }
    }
}

TEST(C12Grammar, EffortScalesBudgetWithoutChangingExactness) {
    const Bytes bytes = text_fixture();
    SpanSource source{std::span<const u8>(bytes)};
    const Budget low = budget_for_effort(0);
    const Budget mid = budget_for_effort(5);
    const Budget high = budget_for_effort(9);
    EXPECT_LT(low.grammar_rules, mid.grammar_rules);
    EXPECT_GT(high.grammar_tokens, mid.grammar_tokens);
    auto a = induce(source, whole(bytes), Policy{0});
    auto b = induce(source, whole(bytes), Policy{9});
    ASSERT_TRUE(a.ok() && b.ok());
    for (const Candidate& c : a.value()) expect_candidate_exact(c, bytes);
    for (const Candidate& c : b.value()) expect_candidate_exact(c, bytes);
}


TEST(C12Grammar, InjectedDenotationCorruptionIsRejected) {
    const Bytes bytes = text_fixture();
    SpanSource source{std::span<const u8>(bytes)};
    auto result = induce(source, whole(bytes), Policy{5});
    ASSERT_TRUE(result.ok());
    ASSERT_FALSE(result.value().empty());

    Candidate victim = result.value().front();
    auto good = verify_candidate(source, victim);
    ASSERT_TRUE(good.ok());
    EXPECT_TRUE(good.value());

    // Change the declared range: the fragment no longer denotes it.
    Candidate moved = victim;
    moved.where.begin = moved.where.begin.add(BigInt(1)).value();
    moved.where.end = moved.where.end.add(BigInt(1)).value();
    auto bad_range = verify_candidate(source, moved);
    ASSERT_TRUE(bad_range.ok());
    EXPECT_FALSE(bad_range.value());

    // Replace the fragment with a different canonical term of the same length.
    Dag dag;
    const Bytes replacement(static_cast<std::size_t>(
                                victim.fragment.total_length.to_u64_checked().value()),
                            0xA5u);
    const auto atom = dag.add_atom(std::span<const u8>(replacement));
    ASSERT_TRUE(atom.ok());
    Node node;
    node.kind = Kind::Atom;
    node.a = BigInt(static_cast<u64>(atom.value()));
    const auto node_id = dag.add_node(node);
    ASSERT_TRUE(node_id.ok());
    auto other = std::move(dag).finish(node_id.value());
    ASSERT_TRUE(other.ok());
    Candidate corrupt = victim;
    corrupt.fragment = std::move(other).value();
    auto bad_fragment = verify_candidate(source, corrupt);
    ASSERT_TRUE(bad_fragment.ok());
    EXPECT_FALSE(bad_fragment.value());

    // Out-of-range declaration.
    Candidate outside = victim;
    outside.where.begin = BigInt(0);
    outside.where.end = BigInt(static_cast<u64>(bytes.size()) + 1u);
    auto bad_bounds = verify_candidate(source, outside);
    ASSERT_TRUE(bad_bounds.ok());
    EXPECT_FALSE(bad_bounds.value());
}

TEST(C12Grammar, EveryFamilyAndBitplaneAttemptIsRepresented) {
    const Bytes bytes = alt_fixture();
    SpanSource source{std::span<const u8>(bytes)};
    GrammarStats stats;
    auto result = induce(source, whole(bytes), Policy{5}, stats);
    ASSERT_TRUE(result.ok());
    std::set<u8> families;
    for (const Candidate& c : result.value()) families.insert(c.family);
    EXPECT_TRUE(families.count(0u) != 0u);
    EXPECT_TRUE(families.count(1u) != 0u);
    EXPECT_TRUE(families.count(2u) != 0u);
    EXPECT_EQ(stats.bitplane_planes_attempted, 8u);
}

TEST(C12Grammar, NoAtomClassOrSelectionSurface) {
    const Bytes bytes = text_fixture();
    SpanSource source{std::span<const u8>(bytes)};
    auto result = induce(source, whole(bytes), Policy{5});
    ASSERT_TRUE(result.ok());
    for (const Candidate& c : result.value()) {
        EXPECT_EQ(c.est_bits, 0u);
        for (const Atom& atom : c.fragment.atoms) EXPECT_EQ(atom.klass, 0u);
    }
}

// ---------------------------------------------------------------------------
// C12-FIX regressions: non-zero segment offsets, adversarial prefixes,
// bit-plane alignment/discard, budgets/limits, and C14 zero-based shift parity
// ---------------------------------------------------------------------------

void expect_candidate_exact_in_segment(const Candidate& candidate,
                                       const Bytes& source,
                                       const Segment& segment) {
    expect_candidate_exact(candidate, source);
    EXPECT_GE(candidate.where.begin.compare(segment.begin), 0);
    EXPECT_LE(candidate.where.end.compare(segment.end), 0);
    EXPECT_EQ(candidate.where.depth, segment.depth);
    EXPECT_EQ(candidate.where.level, segment.level);

    EXPECT_EQ(candidate.witness.a_begin, candidate.where.begin);
    EXPECT_EQ(candidate.witness.b_begin, candidate.where.begin);
    EXPECT_EQ(candidate.witness.len, candidate.fragment.total_length);
    EXPECT_GE(candidate.witness.a_begin.compare(segment.begin), 0);
    const auto witness_end = candidate.witness.a_begin.add(candidate.witness.len);
    ASSERT_TRUE(witness_end.ok());
    EXPECT_LE(witness_end.value().compare(segment.end), 0);

    SpanSource verifier_src{std::span<const u8>(source)};
    const auto public_ok = verify_candidate(verifier_src, candidate);
    ASSERT_TRUE(public_ok.ok());
    EXPECT_TRUE(public_ok.value());
}

std::string hex_digest(std::span<const u8> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2u);
    for (const u8 b : bytes) {
        out.push_back(kHex[(b >> 4) & 0x0Fu]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

std::string candidates_digest(const std::vector<Candidate>& candidates) {
    mapr::Sha256 ctx;
    for (const Candidate& c : candidates) {
        const std::string key = canonical_key(c.fragment, c.fragment.root);
        const std::string line =
            c.where.begin.to_decimal() + "," + c.where.end.to_decimal() + "," +
            std::to_string(c.where.depth) + "," + std::to_string(c.where.level) + "," +
            std::to_string(static_cast<unsigned>(c.origin)) + "," +
            std::to_string(static_cast<unsigned>(c.family)) + "," +
            c.witness.a_begin.to_decimal() + "," + c.witness.b_begin.to_decimal() + "," +
            c.witness.len.to_decimal() + "," +
            std::to_string(static_cast<unsigned>(c.witness.morph)) + "," +
            std::to_string(c.witness.param) + "," +
            hex_digest(std::span<const u8>(c.witness.sha256)) + "," +
            std::to_string(c.verified ? 1u : 0u) + "," +
            std::to_string(c.est_bits) + "," +
            hex_digest(std::span<const u8>(
                reinterpret_cast<const u8*>(key.data()), key.size())) + "\n";
        if (ctx.update(line) != mapr::ErrCode::Ok) return {};
    }
    const auto finished = ctx.finish();
    if (!finished.ok()) return {};
    return hex_digest(std::span<const u8>(finished.value().data(),
                                          finished.value().size()));
}

TEST(C12Grammar, NonZeroSegmentDistinctPrefixProducesContainedExactCandidates) {
    const Bytes prefix = ramp(4096u, 19u, 37u);
    const Bytes payload = text_fixture();
    const Bytes suffix = ramp(1024u, 211u, 53u);

    Bytes source;
    source.reserve(prefix.size() + payload.size() + suffix.size());
    source.insert(source.end(), prefix.begin(), prefix.end());
    source.insert(source.end(), payload.begin(), payload.end());
    source.insert(source.end(), suffix.begin(), suffix.end());

    const u64 seg_begin = static_cast<u64>(prefix.size());
    const u64 seg_end = seg_begin + static_cast<u64>(payload.size());
    const Segment segment{BigInt(seg_begin), BigInt(seg_end), 2u, 1u};

    SpanSource span_src{std::span<const u8>(source)};
    GrammarStats stats;
    auto result = induce(span_src, segment, Policy{5}, stats);
    ASSERT_TRUE(result.ok()) << static_cast<int>(result.code());
    ASSERT_FALSE(result.value().empty());
    EXPECT_EQ(stats.dropped_candidates, 0u);
    EXPECT_EQ(stats.candidates, result.value().size());
    EXPECT_TRUE(std::is_sorted(result.value().begin(), result.value().end(),
                               candidate_key_less));

    std::set<u8> families;
    for (const Candidate& candidate : result.value()) {
        families.insert(candidate.family);
        expect_candidate_exact_in_segment(candidate, source, segment);
    }
    EXPECT_TRUE(families.count(0u) != 0u);
    EXPECT_TRUE(families.count(2u) != 0u);
}

TEST(C12Grammar, NonZeroSegmentAdversarialEqualPrefixNeverEscapesSegment) {
    const Bytes payload = text_fixture();

    // Case A: prefix is an exact copy of the entire payload, so a relative
    // 0-based read would match the prefix bytes and emit out-of-segment ranges.
    {
        Bytes source;
        source.reserve(payload.size() * 2u);
        source.insert(source.end(), payload.begin(), payload.end());
        source.insert(source.end(), payload.begin(), payload.end());

        const u64 seg_begin = static_cast<u64>(payload.size());
        const u64 seg_end = seg_begin + static_cast<u64>(payload.size());
        const Segment segment{BigInt(seg_begin), BigInt(seg_end), 1u, 0u};

        SpanSource span_src{std::span<const u8>(source)};
        GrammarStats stats;
        auto result = induce(span_src, segment, Policy{5}, stats);
        ASSERT_TRUE(result.ok());
        ASSERT_FALSE(result.value().empty());
        EXPECT_EQ(stats.dropped_candidates, 0u);
        for (const Candidate& candidate : result.value()) {
            expect_candidate_exact_in_segment(candidate, source, segment);
        }
    }

    // Case B: prefix matches the first 512 bytes of payload followed by
    // unrelated bytes, catching both silent wrong-range emission near local
    // offset 0 and false drops later in the segment.
    {
        Bytes source(payload.begin(), payload.begin() + 512);
        const Bytes noise = ramp(3584u, 73u, 29u);
        source.insert(source.end(), noise.begin(), noise.end());
        source.insert(source.end(), payload.begin(), payload.end());

        const Segment segment{BigInt(4096), BigInt(4096u + payload.size()), 0u, 0u};
        SpanSource span_src{std::span<const u8>(source)};
        GrammarStats stats;
        auto result = induce(span_src, segment, Policy{5}, stats);
        ASSERT_TRUE(result.ok());

        SpanSource zero_src{std::span<const u8>(payload)};
        auto control = induce(zero_src, whole(payload), Policy{5});
        ASSERT_TRUE(control.ok());
        EXPECT_EQ(result.value().size(), control.value().size());
        EXPECT_EQ(stats.dropped_candidates, 0u);
        for (const Candidate& candidate : result.value()) {
            expect_candidate_exact_in_segment(candidate, source, segment);
        }
    }
}

TEST(C12Grammar, NonZeroSegmentBitPlaneAlignedAndDiscardedPathsStayContained) {
    // Expressible aligned bit-plane rules at non-zero begin with an equal
    // alternating prefix to guard family 1 against wrong-offset verification.
    {
        const Bytes alt = alt_fixture();
        const Bytes suffix = ramp(512u, 5u, 13u);
        Bytes source;
        source.reserve(alt.size() * 2u + suffix.size());
        source.insert(source.end(), alt.begin(), alt.end());
        source.insert(source.end(), alt.begin(), alt.end());
        source.insert(source.end(), suffix.begin(), suffix.end());

        const Segment segment{BigInt(static_cast<u64>(alt.size())),
                              BigInt(static_cast<u64>(alt.size() * 2u)), 1u, 1u};
        SpanSource span_src{std::span<const u8>(source)};
        GrammarStats stats;
        auto result = induce(span_src, segment, Policy{5}, stats);
        ASSERT_TRUE(result.ok());
        EXPECT_EQ(stats.bitplane_planes_attempted, 8u);
        EXPECT_GT(stats.bitplane_rules, 0u);
        EXPECT_EQ(stats.bitplane_rules_discarded, 0u);
        EXPECT_GT(stats.bitplane_candidates, 0u);
        EXPECT_TRUE(stats.bitplane_discard_reasons.empty());
        EXPECT_EQ(stats.dropped_candidates, 0u);

        std::set<u8> families;
        for (const Candidate& candidate : result.value()) {
            families.insert(candidate.family);
            if (candidate.family == 1u) {
                EXPECT_EQ(candidate.witness.param, 0xFFu);
            }
            expect_candidate_exact_in_segment(candidate, source, segment);
        }
        EXPECT_TRUE(families.count(0u) != 0u);
        EXPECT_TRUE(families.count(1u) != 0u);
        EXPECT_TRUE(families.count(2u) != 0u);
    }

    // Non-expressible bit-plane rules at non-zero begin: documented structural
    // discard reason and no candidate escaping the segment.
    {
        const Bytes prefix = alt_fixture();
        const Bytes payload = ramp(4096u, 3u, 7u);
        const Bytes suffix = ramp(256u, 9u, 17u);
        Bytes source;
        source.reserve(prefix.size() + payload.size() + suffix.size());
        source.insert(source.end(), prefix.begin(), prefix.end());
        source.insert(source.end(), payload.begin(), payload.end());
        source.insert(source.end(), suffix.begin(), suffix.end());

        const u64 seg_begin = static_cast<u64>(prefix.size());
        const Segment segment{BigInt(seg_begin),
                              BigInt(seg_begin + static_cast<u64>(payload.size())),
                              0u, 0u};
        SpanSource span_src{std::span<const u8>(source)};
        GrammarStats stats;
        auto result = induce(span_src, segment, Policy{5}, stats);
        ASSERT_TRUE(result.ok());
        EXPECT_GT(stats.bitplane_rules, 0u);
        EXPECT_EQ(stats.bitplane_rules_discarded, stats.bitplane_rules);
        EXPECT_EQ(stats.bitplane_candidates, 0u);
        ASSERT_FALSE(stats.bitplane_discard_reasons.empty());
        EXPECT_NE(stats.bitplane_discard_reasons.front().find("no bit-plane"),
                  std::string::npos);
        for (const Candidate& candidate : result.value()) {
            EXPECT_NE(candidate.family, 1u);
            expect_candidate_exact_in_segment(candidate, source, segment);
        }
    }
}

class HugeVirtualSource final : public Source {
public:
    explicit HugeVirtualSource(BigInt declared_size)
        : size_(std::move(declared_size)) {}

    BigInt size() const noexcept override { return size_; }

    MeasureCode read(const BigInt&, std::span<u8> dst) const noexcept override {
        std::fill(dst.begin(), dst.end(), 0u);
        return MeasureCode::Ok;
    }

private:
    BigInt size_;
};

TEST(C12Grammar, NonZeroSegmentBudgetsLimitsAndOverflowOffsetsBehaveCleanly) {
    const Bytes payload = text_fixture();
    Bytes source = payload;  // adversarial equal prefix of 8192 bytes
    source.insert(source.end(), payload.begin(), payload.end());
    const Segment segment{BigInt(static_cast<u64>(payload.size())),
                          BigInt(static_cast<u64>(payload.size() * 2u)), 0u, 0u};
    SpanSource span_src{std::span<const u8>(source)};

    // Tiny rule budget at non-zero begin.
    {
        Budget budget;
        budget.grammar_rules = 2u;
        GrammarStats stats;
        auto result = induce(span_src, segment, budget, stats);
        ASSERT_TRUE(result.ok());
        EXPECT_TRUE(stats.budget_exhausted);
        EXPECT_LE(stats.grammar_rules_used, 2u);
        for (const Candidate& c : result.value()) {
            expect_candidate_exact_in_segment(c, source, segment);
        }
    }

    // Tiny token budget at non-zero begin.
    {
        Budget budget;
        budget.grammar_tokens = 1u;
        GrammarStats stats;
        auto result = induce(span_src, segment, budget, stats);
        ASSERT_TRUE(result.ok());
        EXPECT_TRUE(stats.budget_exhausted);
        EXPECT_EQ(stats.grammar_tokens_used, 0u);
        for (const Candidate& c : result.value()) {
            expect_candidate_exact_in_segment(c, source, segment);
        }
    }

    // Candidate cap at non-zero begin returns Limit after verifying all drafts.
    {
        Budget budget;
        budget.candidates = 3u;
        GrammarStats stats;
        auto result = induce(span_src, segment, budget, stats);
        EXPECT_FALSE(result.ok());
        EXPECT_EQ(result.code(), MeasureCode::Limit);
        EXPECT_TRUE(stats.budget_exhausted);
        EXPECT_GT(stats.candidates_verified, budget.candidates);
        EXPECT_EQ(stats.candidates, budget.candidates);
    }

    // Empty segment at a non-zero offset is valid and returns nothing.
    {
        const Segment empty_at_offset{BigInt(4096), BigInt(4096), 0u, 0u};
        auto result = induce(span_src, empty_at_offset, Policy{5});
        ASSERT_TRUE(result.ok());
        EXPECT_TRUE(result.value().empty());
    }

    // `segment.begin` beyond u64 returns Limit rather than truncating.
    {
        const BigInt two_pow_64 = BigInt(~u64{0}).add(BigInt(1)).value();
        const BigInt huge_size = two_pow_64.add(BigInt(65536)).value();
        HugeVirtualSource huge(huge_size);

        const BigInt unrep_begin = two_pow_64.add(BigInt(128)).value();
        const BigInt unrep_end = unrep_begin.add(BigInt(64)).value();
        const Segment unrep_seg{unrep_begin, unrep_end, 0u, 0u};
        EXPECT_EQ(induce(huge, unrep_seg, Policy{5}).code(), MeasureCode::Limit);

        // `segment.begin` fits in u64, `length` fits in u64, `begin + length` wraps u64.
        const BigInt near_max(~u64{0} - 8u);
        const BigInt past_max = near_max.add(BigInt(32)).value();
        const Segment wrap_seg{near_max, past_max, 0u, 0u};
        EXPECT_EQ(induce(huge, wrap_seg, Policy{5}).code(), MeasureCode::Limit);
    }
}

TEST(C12Grammar, ZeroBasedControlAndC14ShiftRemainIdentical) {
    for (const Bytes& payload : {text_fixture(), alt_fixture()}) {
        SpanSource zero_src{std::span<const u8>(payload)};
        const Segment zero_seg{BigInt(0), BigInt(static_cast<u64>(payload.size())),
                               3u, 2u};
        GrammarStats zero_stats;
        auto zero_res = induce(zero_src, zero_seg, Policy{5}, zero_stats);
        ASSERT_TRUE(zero_res.ok());
        ASSERT_FALSE(zero_res.value().empty());

        // C14 R9/R12 shift pattern on zero-based view: shift `where` and `witness`
        // by `b_begin` after running `induce` on a zero-based SpanSource.
        const Bytes prefix = ramp(3072u, 41u, 19u);
        const Bytes suffix = ramp(768u, 97u, 61u);
        Bytes full_source;
        full_source.reserve(prefix.size() + payload.size() + suffix.size());
        full_source.insert(full_source.end(), prefix.begin(), prefix.end());
        full_source.insert(full_source.end(), payload.begin(), payload.end());
        full_source.insert(full_source.end(), suffix.begin(), suffix.end());

        const u64 b_begin = static_cast<u64>(prefix.size());
        const BigInt shift(b_begin);
        std::vector<Candidate> shifted = zero_res.value();
        for (Candidate& c : shifted) {
            c.where.begin = c.where.begin.add(shift).value();
            c.where.end = c.where.end.add(shift).value();
            c.witness.a_begin = c.witness.a_begin.add(shift).value();
            c.witness.b_begin = c.witness.b_begin.add(shift).value();
        }

        // Direct non-zero segment call on the enclosing source.
        SpanSource full_src{std::span<const u8>(full_source)};
        const Segment direct_seg{
            BigInt(b_begin),
            BigInt(b_begin + static_cast<u64>(payload.size())),
            3u, 2u};
        GrammarStats direct_stats;
        auto direct_res = induce(full_src, direct_seg, Policy{5}, direct_stats);
        ASSERT_TRUE(direct_res.ok());

        EXPECT_EQ(direct_stats.grammar_rules_used, zero_stats.grammar_rules_used);
        EXPECT_EQ(direct_stats.grammar_tokens_used, zero_stats.grammar_tokens_used);
        EXPECT_EQ(direct_stats.candidates, zero_stats.candidates);
        EXPECT_EQ(direct_stats.candidates_verified, zero_stats.candidates_verified);
        EXPECT_EQ(direct_stats.dropped_candidates, zero_stats.dropped_candidates);
        EXPECT_EQ(direct_stats.bitplane_rules, zero_stats.bitplane_rules);
        EXPECT_EQ(direct_stats.bitplane_rules_discarded,
                  zero_stats.bitplane_rules_discarded);
        EXPECT_EQ(direct_stats.bitplane_candidates, zero_stats.bitplane_candidates);
        EXPECT_EQ(candidates_digest(direct_res.value()), candidates_digest(shifted));
    }
}

}  // namespace
}  // namespace marp::v2