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

}  // namespace
}  // namespace marp::v2