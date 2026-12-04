#include "mapr/e6/e6_select.hpp"

#include <algorithm>
#include <new>

#include "mapr/e4/e4_probe.hpp"
#include "mapr/e5/e5_discover.hpp"

namespace marp::v2 {
MeasureResult<Ir> run_checked(Source& source, const Policy& policy, const RunOptions& options) try {
    if (options.blocked_reason) *options.blocked_reason = RunBlock::None;
    if (!effort_in_domain(policy.effort)) return MeasureCode::Invalid;
    const auto size = source.size().to_u64_checked();
    if (!size || *size > options.memory_cap / 32) {
        if (options.blocked_reason) *options.blocked_reason = RunBlock::InputEnvelope;
        return MeasureCode::Limit;
    }
    const auto workers = std::clamp(options.threads, 1u, 4u);
    auto prov = provenance(source, policy);
    if (!prov.ok()) return prov.code();
    std::vector<Segment> tree;
    const auto leaves = segment_parallel(source, prov.value(), policy, workers, &tree);
    if (!leaves.ok()) return leaves.code();

    std::vector<Segment> frontier;
    // Use the coarsest disjoint partition whose intervals fit in one atom;
    // this keeps discovery useful when finest E4 leaves are tens of bytes.
    BigInt until;
    for (const auto& node : tree) {
        if (node.begin < until || node.end.sub(node.begin).value() > BigInt(kAtomMax)) continue;
        frontier.push_back(node);
        until = node.end;
    }
    if (until != prov.value().length) return MeasureCode::Limit;
    const auto probes = probe_all(source, frontier, policy, workers);
    if (!probes.ok()) return probes.code();

    DiscoveryOptions discovery;
    discovery.policy = policy;
    discovery.threads = workers;
    discovery.budget = budget_for_effort(policy.effort);
    discovery.source_budget_bytes = *size;
    DiscoveryStats stats;
    auto candidates = discover_with(source, frontier, discovery, stats);
    if (!candidates.ok()) return candidates.code();
    // E5 may also infer strict subranges within its frontier. SELECT indexes
    // the full E4 tree and ignores only intervals that have no exact node.
    return select_checked({candidates.value(), tree, prov.value(), policy, &source}, options);
} catch (const std::bad_alloc&) {
    return MeasureCode::Limit;
} catch (...) {
    return MeasureCode::Io;
}

Result<Ir> run(Source& source, const Policy& policy, const RunOptions& options) {
    auto result = run_checked(source, policy, options);
    if (result.ok()) return std::move(result).value();
    return result.code() == MeasureCode::Limit ? Code::Limit : Code::Invalid;
}

Result<Ir> run(Source& source, const Policy& policy) {
    return run(source, policy, {});
}
}  // namespace marp::v2
