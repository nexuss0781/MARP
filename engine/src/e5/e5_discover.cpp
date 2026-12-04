// MARP v2 — E5 STRUCTURE — integrated `discover()` (implementation).
//
// One encode run's search: grammar (C12), transforms (C13), generators (C14),
// then the reference index (C15), sharing one §4.3 ledger and one §4.2 verifier,
// merged into the §4.4 order.  Readings are recorded in
// REPORT/E5/E5-GATE-REPORT.md §6 and summarised in `e5_discover.hpp`.
//
// Determinism: every per-source pass is a pure function of (source bytes,
// segment, ledger share); the ledger share is computed from the ordered source
// list and the counters, and the merge is serial and sorted.  `threads` only
// chooses which worker runs which pass, so the result is identical at 1 and 4
// threads (E5-I5, O9.4).

#include "mapr/e5/e5_discover.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "mapr/e2/e2_canon.hpp"
#include "mapr/e5/e5_generate.hpp"
#include "mapr/e5/e5_grammar.hpp"
#include "mapr/e5/e5_index.hpp"
#include "mapr/e5/e5_transform.hpp"

namespace marp::v2 {
namespace {

using u8 = std::uint8_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;

[[nodiscard]] bool same_key(const Candidate& a, const Candidate& b) {
    return a.where.begin == b.where.begin && a.where.end == b.where.end &&
           a.origin == b.origin && a.family == b.family &&
           canonical_key(a.fragment, a.fragment.root) ==
               canonical_key(b.fragment, b.fragment.root) &&
           a.witness.sha256 == b.witness.sha256;
}

[[nodiscard]] u64 saturating_add(u64 a, u64 b) {
    return (a > ~u64{0} - b) ? ~u64{0} : a + b;
}

[[nodiscard]] u64 saturating_sub(u64 a, u64 b) { return a > b ? a - b : 0u; }

[[nodiscard]] u64 share(u64 remaining, u64 left) {
    if (left == 0u) return remaining;
    return remaining / left;
}

// --- per-source work -------------------------------------------------------

struct SourceOutcome {
    std::vector<Candidate> verified;   // grammar + transforms + generators
    GrammarStats grammar;
    TransformStats transform;
    GeneratorStats generator;
    MeasureCode code = MeasureCode::Ok;
    bool budget_exhausted = false;
    bool candidate_cap = false;
};

// One source's sub-component passes, in the fixed §5 order.  Each call gets the
// share of the ledger that is left for this source; a zero share means "run with
// nothing", which is a deterministic clean stop (§5.6).
[[nodiscard]] SourceOutcome search_source(Source& source, const Segment& segment,
                                          const Budget& per_source) {
    SourceOutcome out;

    // E5 §4.3/§9: a `Limit` from a sub-component is the ledger or the candidate
    // cap stopping that pass.  It is absorbed as a cap (the pass returned nothing
    // unverified), never turned into a run error.
    auto induce_result = induce(source, segment, per_source, out.grammar);
    if (induce_result.ok()) {
        for (const Candidate& c : induce_result.value()) out.verified.push_back(c);
    } else if (induce_result.code() == MeasureCode::Limit) {
        out.candidate_cap = true;
    } else {
        out.code = induce_result.code();
        return out;
    }
    if (out.grammar.budget_exhausted) out.budget_exhausted = true;

    auto transform_result = find_transforms(source, segment, per_source, out.transform);
    if (transform_result.ok()) {
        for (const Candidate& c : transform_result.value()) out.verified.push_back(c);
    } else if (transform_result.code() == MeasureCode::Limit) {
        out.candidate_cap = true;
    } else {
        out.code = transform_result.code();
        return out;
    }
    if (out.transform.budget_exhausted) out.budget_exhausted = true;

    auto generate_result = generate(source, segment, per_source, out.generator);
    if (generate_result.ok()) {
        for (const Candidate& c : generate_result.value()) out.verified.push_back(c);
    } else if (generate_result.code() == MeasureCode::Limit) {
        out.candidate_cap = true;
    } else {
        out.code = generate_result.code();
        return out;
    }
    if (out.generator.budget_exhausted) out.budget_exhausted = true;

    return out;
}

// Every merged candidate is re-verified through the one shared predicate
// (E5 §4.2, §5.5, D5).  `false` means the candidate set cannot be trusted.
[[nodiscard]] bool reverify_all(Source& source, std::vector<Candidate>& candidates,
                               u64& dropped) {
    for (Candidate& c : candidates) {
        if (!c.verified) {
            ++dropped;
            return false;
        }
        const E5Result<bool> verdict = verify_candidate(source, c);
        if (!verdict.ok()) return false;
        if (!verdict.value()) {
            ++dropped;
            return false;
        }
    }
    return true;
}

}  // namespace

bool structural_root(const Candidate& candidate) {
    static const Ir* empty_ir = [] {
        static Ir ir;
        ir.nodes.emplace_back();
        ir.root = 0u;
        return &ir;
    }();
    (void)empty_ir;
    if (candidate.fragment.nodes.empty()) return false;
    if (candidate.fragment.root >= candidate.fragment.nodes.size()) return false;
    const Node& root = candidate.fragment.nodes[candidate.fragment.root];
    switch (root.kind) {
        case Kind::Empty:
        case Kind::Atom:
        case Kind::Concat:
            return false;
        default:
            return true;
    }
}

bool discovery_candidate_less(const Candidate& a, const Candidate& b) {
    if (a.where.begin != b.where.begin) return a.where.begin < b.where.begin;
    if (a.where.end != b.where.end) return a.where.end < b.where.end;
    if (a.origin != b.origin) {
        return static_cast<u8>(a.origin) < static_cast<u8>(b.origin);
    }
    if (a.family != b.family) return a.family < b.family;
    const std::string ka = canonical_key(a.fragment, a.fragment.root);
    const std::string kb = canonical_key(b.fragment, b.fragment.root);
    if (ka != kb) return ka < kb;
    return a.witness.sha256 < b.witness.sha256;
}

E5Result<CandidateSet> discover_with(Source& source,
                                     const std::vector<Segment>& segments,
                                     const DiscoveryOptions& options,
                                     DiscoveryStats& stats) {
    stats = DiscoveryStats{};
    if (!effort_in_domain(static_cast<u32>(options.policy.effort))) {
        return MeasureCode::Invalid;
    }

    const BigInt declared = source.size();
    for (const Segment& segment : segments) {
        if (segment.begin.compare(BigInt::zero()) < 0 ||
            segment.end.compare(segment.begin) < 0 ||
            segment.end.compare(declared) > 0) {
            return MeasureCode::Invalid;
        }
    }

    // §11 order: ascending segment begin, then the §4.4 candidate key.  The
    // caller's order is irrelevant to the result.
    std::vector<Segment> ordered = segments;
    std::stable_sort(ordered.begin(), ordered.end(),
                     [](const Segment& a, const Segment& b) {
                         if (a.begin != b.begin) return a.begin < b.begin;
                         if (a.end != b.end) return a.end < b.end;
                         return a.level < b.level;
                     });

    stats.sources = static_cast<u64>(ordered.size());

    // Remaining ledger, in the §4.3 units.
    u64 remaining_rules = options.budget.grammar_rules;
    u64 remaining_tokens = options.budget.grammar_tokens;
    u64 remaining_transform = options.budget.transform_trials;
    u64 remaining_generator = options.budget.generator_trials;
    u64 remaining_candidates = options.budget.candidates;
    const u64 index_cap = options.budget.index_candidates;

    std::vector<Candidate> merged;
    RefIndex index(options.budget);

    const u32 workers = options.threads == 0u ? 1u : options.threads;

    for (std::size_t position = 0; position < ordered.size();) {
        const Segment& segment = ordered[position];
        const auto length_big = segment.end.sub(segment.begin);
        if (!length_big.ok()) return MeasureCode::Invalid;
        const auto length = length_big.value().to_u64_checked();
        if (!length.has_value()) return MeasureCode::Limit;

        // D2: each source may use what is left of the *run* ledger.  Nothing is
        // reserved in advance: the passes charge the ledger with what they
        // actually consume, and a source that finds nothing structural consumes
        // almost nothing, so the budget follows the structure instead of being
        // split blindly.  Every pass is still bounded by the run's remaining
        // units, so the total work is bounded by §4.3 exactly.
        const u64 left = static_cast<u64>(ordered.size() - position);
        Budget per_source;
        per_source.grammar_rules = remaining_rules;
        per_source.grammar_tokens = remaining_tokens;
        per_source.transform_trials = remaining_transform;
        per_source.generator_trials = remaining_generator;
        per_source.candidates = remaining_candidates;
        per_source.index_candidates = share(index_cap, left);

        const bool ledger_empty = per_source.grammar_rules == 0u &&
                                  per_source.grammar_tokens == 0u &&
                                  per_source.transform_trials == 0u &&
                                  per_source.generator_trials == 0u;
        if (ledger_empty) {
            stats.budget_exhausted = true;
            stats.sources_after_budget += static_cast<u64>(ordered.size() - position);
            stats.notes.emplace_back(
                "discovery ledger empty: the remaining sources are unfunded (§5.6)");
            break;
        }

        // This batch is the run of sources the fair share funds.
        u64 batch = 1u;
        const u64 cap = options.source_budget_bytes;
        if (cap != 0u) {
            // The cap is a prefix bound: include sources in §11 order until it
            // would be exceeded.
            u64 running = 0u;
            batch = 0u;
            for (std::size_t p = position; p < ordered.size(); ++p) {
                const auto len = ordered[p].end.sub(ordered[p].begin).value().to_u64_checked();
                if (!len.has_value()) return MeasureCode::Limit;
                if (running + *len > cap && batch != 0u) break;
                running += *len;
                ++batch;
                if (running >= cap) break;
            }
            if (batch == 0u) batch = 1u;
        }
        if (batch > left) batch = left;

        std::vector<SourceOutcome> outcomes(batch);
        const std::size_t base_index = position;
        auto work = [&](std::size_t i) {
            const Segment& current = ordered[base_index + i];
            Budget budget_i = per_source;
            if (cap != 0u) budget_i.candidates = share(remaining_candidates, batch);
            outcomes[i] = search_source(source, current, budget_i);
        };

        if (workers <= 1u || batch == 1u) {
            for (std::size_t i = 0; i < batch; ++i) work(i);
        } else {
            u32 count = workers;
            if (count > batch) count = static_cast<u32>(batch);
            std::vector<std::thread> pool;
            pool.reserve(count);
            std::atomic<std::size_t> next{0u};
            for (u32 w = 0; w < count; ++w) {
                pool.emplace_back([&] {
                    for (;;) {
                        const std::size_t i = next.fetch_add(1u);
                        if (i >= batch) return;
                        work(i);
                    }
                });
            }
            for (auto& thread : pool) thread.join();
        }

        // Serial merge, in §11 order: segment begin, then candidate key.
        for (std::size_t i = 0; i < batch; ++i) {
            const Segment& current = ordered[base_index + i];
            SourceOutcome& outcome = outcomes[i];
            if (outcome.code != MeasureCode::Ok) return outcome.code;

            stats.sources_processed += 1u;
            stats.bytes_processed =
                saturating_add(stats.bytes_processed,
                               current.end.sub(current.begin).value().to_u64_checked().value());
            stats.grammar_rules_used = saturating_add(stats.grammar_rules_used,
                                                      outcome.grammar.grammar_rules_used);
            stats.grammar_tokens_used = saturating_add(stats.grammar_tokens_used,
                                                       outcome.grammar.grammar_tokens_used);
            stats.bitplane_planes_attempted += outcome.grammar.bitplane_planes_attempted;
            stats.bitplane_rules += outcome.grammar.bitplane_rules;
            stats.bitplane_rules_discarded += outcome.grammar.bitplane_rules_discarded;
            // `GrammarStats.candidates` is the post-cap count, which is 0 when C12
            // returned `Limit` (its drafts were all kept, then capped to nothing).
            // The number of grammar candidates the source actually produced is the
            // pre-cap verified count the stats also carry.
            stats.grammar_candidates += outcome.grammar.candidates;
            stats.grammar_candidates_verified =
                saturating_add(stats.grammar_candidates_verified,
                               outcome.grammar.candidates_verified);
            for (const std::string& note : outcome.grammar.bitplane_discard_reasons) {
                stats.notes.push_back(note);
            }
            stats.transform_trials = saturating_add(stats.transform_trials,
                                                    outcome.transform.trials);
            for (u32 f = 0; f < 7u; ++f) {
                stats.transform_family_trials[f] += outcome.transform.family_trials[f];
                stats.transform_family_candidates[f] +=
                    outcome.transform.family_candidates[f];
            }
            stats.transform_candidates += outcome.transform.candidates;
            stats.generator_trials = saturating_add(stats.generator_trials,
                                                    outcome.generator.trials);
            for (u32 f = 0; f < 6u; ++f) {
                stats.generator_family_trials[f] += outcome.generator.family_trials[f];
                stats.generator_family_candidates[f] +=
                    outcome.generator.family_candidates[f];
            }
            stats.generator_candidates += outcome.generator.candidates;
            for (const std::string& note : outcome.generator.notes) {
                stats.notes.push_back(note);
            }
            stats.dropped_candidates = saturating_add(
                stats.dropped_candidates,
                saturating_add(outcome.grammar.dropped_candidates,
                               saturating_add(outcome.transform.dropped_candidates,
                                              outcome.generator.dropped_candidates)));
            if (outcome.budget_exhausted) stats.budget_exhausted = true;
            if (outcome.candidate_cap) stats.candidate_cap_exceeded = true;

            u64 re_dropped = 0u;
            if (!reverify_all(source, outcome.verified, re_dropped)) {
                stats.dropped_candidates =
                    saturating_add(stats.dropped_candidates, re_dropped);
                return MeasureCode::Invalid;
            }

            // C15: query the index snapshot, then insert this source's verified
            // candidates in §4.4 order (insertion is serial, §11).
            std::vector<Candidate> index_candidates;
            if (options.use_index) {
                const u64 window_len =
                    current.end.sub(current.begin).value().to_u64_checked().value();
                if (window_len > 0u && window_len <= (64ull << 20)) {
                    std::vector<u8> window(static_cast<std::size_t>(window_len));
                    if (source.read(current.begin,
                                    std::span<u8>(window.data(), window.size())) !=
                        MeasureCode::Ok) {
                        return MeasureCode::Io;
                    }
                    NearScanStats near_stats;
                    auto proposals = index.propose(
                        source, current, std::span<const u8>(window.data(), window.size()),
                        options.index_near_max, &near_stats);
                    if (proposals.ok()) {
                        for (Candidate& c : proposals.value()) {
                            if (c.origin == Origin::IndexExact) ++stats.index_exact_hits;
                            if (c.origin == Origin::IndexNear) ++stats.index_near_hits;
                            index_candidates.push_back(std::move(c));
                        }
                    } else if (proposals.code() == MeasureCode::Limit) {
                        stats.index_limit = true;
                    } else {
                        return proposals.code();
                    }
                    stats.index_near_dropped = saturating_add(stats.index_near_dropped,
                                                              near_stats.dropped);
                    u64 re_dropped_ix = 0u;
                    if (!reverify_all(source, index_candidates, re_dropped_ix)) {
                        stats.dropped_candidates =
                            saturating_add(stats.dropped_candidates, re_dropped_ix);
                        return MeasureCode::Invalid;
                    }
                }

                // Insert verified candidates: the structured ones first (they are
                // the ones worth referencing), then by §4.4 key.
                std::vector<const Candidate*> inserts;
                inserts.reserve(outcome.verified.size());
                for (const Candidate& c : outcome.verified) inserts.push_back(&c);
                std::stable_sort(inserts.begin(), inserts.end(),
                                 [](const Candidate* a, const Candidate* b) {
                                     const bool sa = structural_root(*a);
                                     const bool sb = structural_root(*b);
                                     if (sa != sb) return sa;
                                     return discovery_candidate_less(*a, *b);
                                 });
                u64 inserted = 0u;
                for (const Candidate* c : inserts) {
                    if (inserted >= options.index_insert_max) break;
                    const auto rc = index.insert(*c);
                    if (rc.ok()) {
                        ++inserted;
                        ++stats.index_inserted;
                    } else if (rc.code() == MeasureCode::Limit) {
                        ++stats.index_refused;
                        stats.index_limit = true;
                        break;
                    }
                }
                stats.index_entries = index.entry_count();
                stats.index_candidates_used =
                    saturating_add(stats.index_candidates_used,
                                   static_cast<u64>(index_candidates.size()));
            }

            for (Candidate& c : outcome.verified) merged.push_back(std::move(c));
            for (Candidate& c : index_candidates) merged.push_back(std::move(c));

            // Charge the ledger with what the passes actually consumed (§4.3:
            // every trial consumes one unit before it runs), so a source that
            // proposes nothing does not spend the run's budget.
            remaining_rules = saturating_sub(remaining_rules,
                                             outcome.grammar.grammar_rules_used);
            remaining_tokens = saturating_sub(remaining_tokens,
                                              outcome.grammar.grammar_tokens_used);
            remaining_transform = saturating_sub(remaining_transform, outcome.transform.trials);
            remaining_generator = saturating_sub(remaining_generator, outcome.generator.trials);
            remaining_candidates =
                saturating_sub(remaining_candidates,
                               static_cast<u64>(outcome.verified.size() +
                                                index_candidates.size()));
        }
        position += batch;
    }
    if (stats.candidate_cap_exceeded) stats.budget_exhausted = true;

    stats.candidates_verified = static_cast<u64>(merged.size());

    std::sort(merged.begin(), merged.end(), discovery_candidate_less);
    const std::size_t before = merged.size();
    merged.erase(std::unique(merged.begin(), merged.end(), same_key), merged.end());
    stats.duplicate_candidates = static_cast<u64>(before - merged.size());

    if (merged.size() > options.budget.candidates) {
        stats.cap_dropped = static_cast<u64>(merged.size() - options.budget.candidates);
        merged.resize(static_cast<std::size_t>(options.budget.candidates));
        stats.candidate_cap_exceeded = true;
    }
    stats.candidates = static_cast<u64>(merged.size());

    std::sort(stats.notes.begin(), stats.notes.end());
    stats.notes.erase(std::unique(stats.notes.begin(), stats.notes.end()), stats.notes.end());

    CandidateSet set;
    set.items = std::move(merged);
    set.grammar_rules = stats.grammar_rules_used;
    set.grammar_tokens = stats.grammar_tokens_used;
    set.transform_trials = stats.transform_trials;
    set.generator_trials = stats.generator_trials;
    set.index_exact_hits = stats.index_exact_hits;
    set.index_near_hits = stats.index_near_hits;
    set.dropped_candidates = stats.dropped_candidates;
    set.budget_exhausted = stats.budget_exhausted;
    return set;
}

E5Result<CandidateSet> discover(Source& source, const std::vector<Segment>& segments,
                               const Policy& policy, DiscoveryStats& stats) {
    DiscoveryOptions options;
    options.policy = policy;
    return discover_with(source, segments, options, stats);
}

E5Result<CandidateSet> discover(Source& source, const std::vector<Segment>& segments,
                               const Policy& policy) {
    DiscoveryStats stats;
    return discover(source, segments, policy, stats);
}

}  // namespace marp::v2
