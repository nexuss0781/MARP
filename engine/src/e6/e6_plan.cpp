#include "mapr/e6/e6_plan.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <new>
#include <string>
#include <utility>
#include <vector>

#include "mapr/e1_sha256.hpp"
#include "mapr/e2/e2_canon.hpp"
#include "mapr/e2/e2_eval.hpp"
#include "mapr/e4/e4_probe.hpp"
#include "mapr/e4/e4_segment.hpp"
#include "mapr/e6/e6_classify.hpp"
#include "mapr/e6/e6_select.hpp"

#include "spill_store.hpp"
#include "size_boundary.hpp"

namespace marp::v2 {
namespace {

[[nodiscard]] MeasureCode from_e2(Code code) noexcept {
    switch (code) {
        case Code::Ok: return MeasureCode::Ok;
        case Code::Limit: return MeasureCode::Limit;
        case Code::Invalid: break;
    }
    return MeasureCode::Invalid;
}

// §5.3 step 4 / §11: the frontier must be an exact E4 tree frontier, so every
// candidate E5 proposes for a frontier node is selectable at that node.
[[nodiscard]] bool aligns_with_tree(const Segment& where, const std::vector<Segment>& tree) {
    u64 matched = 0u;
    for (const Segment& node : tree) {
        if (node.begin == where.begin && node.end == where.end) ++matched;
        if (matched > 1u) return true;  // several tree levels may share one interval
    }
    return matched == 1u;
}

}  // namespace

// ---------------------------------------------------------------------------
// Frontier selection
// ---------------------------------------------------------------------------

MeasureResult<FrontierSelection> plan_frontier(const std::vector<Segment>& tree,
                                               const std::vector<Segment>& leaves,
                                               u64 frontier_nodes) {
    if (tree.empty() || leaves.empty()) return MeasureCode::Invalid;
    const bool leaf_ok = frontier_nodes == 0u || leaves.size() <= frontier_nodes;
    if (leaf_ok) {
        FrontierSelection selection;
        selection.level = leaves.front().level;
        selection.nodes = leaves;
        selection.reason = "leaf-partition";
        return selection;
    }
    // Finest tree level whose node count fits the budget.  `level` is a
    // `kScales` index, so ascending order is finest-first and the level chosen
    // is always a level E4 itself returned.  No level is invented.
    for (u32 level = 0u; level < kScaleCount; ++level) {
        std::vector<Segment> nodes;
        for (const Segment& node : tree) {
            if (static_cast<u32>(node.level) == level) nodes.push_back(node);
        }
        if (nodes.empty() || nodes.size() > frontier_nodes) continue;
        std::sort(nodes.begin(), nodes.end(), [](const Segment& a, const Segment& b) {
            if (a.begin != b.begin) return a.begin < b.begin;
            return a.end < b.end;
        });
        // A frontier is a partition of [0, L): contiguous and ascending.
        for (std::size_t i = 1u; i < nodes.size(); ++i) {
            if (nodes[i].begin != nodes[i - 1u].end) return MeasureCode::Invalid;
        }
        FrontierSelection selection;
        selection.level = static_cast<u8>(level);
        selection.nodes = std::move(nodes);
        selection.reason = "coarse-exact-frontier";
        return selection;
    }
    return MeasureCode::Limit;
}

// ---------------------------------------------------------------------------
// plan_detail
// ---------------------------------------------------------------------------

namespace plan_detail {

namespace {

class CompareSink final : public Sink {
public:
    CompareSink(Source& source, const BigInt& length) : source_(source), end_(length) {}

    Status write(std::span<const u8> produced) override {
        std::size_t cursor = 0u;
        while (cursor < produced.size()) {
            const std::size_t count = std::min(buffer_.size(), produced.size() - cursor);
            const auto next = offset_.add(BigInt(static_cast<u64>(count)));
            if (!next.ok()) {
                failure_ = MeasureCode::Limit;
                return Code::Limit;
            }
            if (next.value().compare(end_) > 0) {
                failure_ = MeasureCode::Mismatch;
                return Code::Invalid;
            }
            if (source_.read(offset_, std::span<u8>(buffer_.data(), count)) != MeasureCode::Ok) {
                failure_ = MeasureCode::Io;
                return Code::Invalid;
            }
            if (!std::equal(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(count),
                            produced.begin() + static_cast<std::ptrdiff_t>(cursor))) {
                failure_ = MeasureCode::Mismatch;
                return Code::Invalid;
            }
            offset_ = next.value();
            cursor += count;
        }
        return {};
    }

    [[nodiscard]] MeasureCode failure() const noexcept { return failure_; }

private:
    Source& source_;
    BigInt offset_ = BigInt::zero();
    BigInt end_;
    std::array<u8, kEvalBlock> buffer_{};
    MeasureCode failure_ = MeasureCode::Ok;
};

void append_u64(std::string& out, u64 value) {
    for (u32 shift = 0u; shift < 8u; ++shift) {
        out.push_back(static_cast<char>(static_cast<u8>(value >> (shift * 8u))));
    }
}

void append_bytes(std::string& out, std::span<const u8> bytes) {
    if (!bytes.empty()) {
        out.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    }
}

void append_bigint(std::string& out, const BigInt& value) {
    for (const u8 byte : value.to_le_bytes()) out.push_back(static_cast<char>(byte));
}

}  // namespace

MeasureResult<Ir> assign_classes(const Ir& canonical_ir) {
    if (!check_well_formed(canonical_ir).ok() || !check_canonical(canonical_ir).ok()) {
        return MeasureCode::Invalid;
    }
    if (!verify_atom_digests(canonical_ir).ok()) return MeasureCode::Invalid;

    Ir result = canonical_ir;
    for (Atom& atom : result.atoms) {
        const u8 klass = classify_atom(atom.payload);
        if (klass > 7u) return MeasureCode::Invalid;
        atom.klass = klass;
    }

    // E6-I7: classification changes no id, length, payload, digest, or order.
    if (result.atoms.size() != canonical_ir.atoms.size() ||
        result.nodes.size() != canonical_ir.nodes.size() ||
        result.root != canonical_ir.root || result.total_length != canonical_ir.total_length) {
        return MeasureCode::Invalid;
    }
    for (std::size_t i = 0u; i < result.atoms.size(); ++i) {
        const Atom& before = canonical_ir.atoms[i];
        const Atom& after = result.atoms[i];
        if (before.flags != after.flags || before.length != after.length ||
            before.sha256 != after.sha256 || before.payload.size() != after.payload.size() ||
            before.payload.data() != after.payload.data()) {
            return MeasureCode::Invalid;
        }
    }
    if (!check_well_formed(result).ok() || !check_canonical(result).ok()) {
        return MeasureCode::Invalid;
    }
    return result;
}

MeasureResult<bool> denotes_source(const Ir& ir, Source& source) {
    const BigInt length = source.size();
    if (ir.total_length != length) return MeasureCode::Mismatch;
    if (!check_well_formed(ir).ok() || !check_canonical(ir).ok()) return MeasureCode::Invalid;
    CompareSink sink(source, length);
    const Status evaluated = eval_stream(ir, sink);
    if (!evaluated.ok()) {
        const MeasureCode code = sink.failure();
        return code == MeasureCode::Ok ? MeasureCode::Invalid : code;
    }
    return true;
}

MeasureResult<std::string> serialization(const Ir& ir) {
    // The gate's private serialization: atoms (length, SHA-256, payload), nodes
    // (kind, args, params, length), root, total length.  Not the E3 wire, and no
    // E3 symbol is reached from here.  Every field is written little-endian and
    // fixed-width so an `Ir` has exactly one serialization.
    std::string out;
    out.reserve(96u + ir.nodes.size() * 96u + ir.atoms.size() * 72u);
    append_u64(out, 0x314e414c50363143ull);  // private marker "C16PLAN1"
    append_u64(out, static_cast<u64>(ir.atoms.size()));
    for (const Atom& atom : ir.atoms) {
        const auto length = atom.length.to_u64_checked();
        if (!length.has_value()) return MeasureCode::Limit;
        if (atom.payload.size() != static_cast<std::size_t>(*length)) {
            return MeasureCode::Invalid;
        }
        append_u64(out, static_cast<u64>(atom.klass));
        append_u64(out, static_cast<u64>(atom.flags));
        append_u64(out, *length);
        append_bytes(out, std::span<const u8>(atom.sha256.data(), atom.sha256.size()));
        append_bytes(out, atom.payload);
    }
    append_u64(out, static_cast<u64>(ir.nodes.size()));
    for (const Node& node : ir.nodes) {
        append_u64(out, static_cast<u64>(node.kind));
        append_u64(out, static_cast<u64>(node.flags));
        append_u64(out, static_cast<u64>(node.args.size()));
        for (const u32 arg : node.args) append_u64(out, static_cast<u64>(arg));
        const auto a_bytes = node.a.to_le_bytes();
        const auto b_bytes = node.b.to_le_bytes();
        append_u64(out, static_cast<u64>(a_bytes.size()));
        append_bytes(out, std::span<const u8>(a_bytes.data(), a_bytes.size()));
        append_u64(out, static_cast<u64>(b_bytes.size()));
        append_bytes(out, std::span<const u8>(b_bytes.data(), b_bytes.size()));
        append_u64(out, static_cast<u64>(node.morph));
        append_u64(out, static_cast<u64>(node.morph_k));
        append_u64(out, node.lfsr_conn);
        append_u64(out, node.lfsr_init);
        append_u64(out, static_cast<u64>(node.affine_start));
        append_u64(out, static_cast<u64>(node.affine_step));
        append_u64(out, static_cast<u64>(node.predictor_id));
        append_u64(out, static_cast<u64>(node.predictor_param));
        append_bigint(out, node.length);
    }
    append_u64(out, static_cast<u64>(ir.root));
    append_bigint(out, ir.total_length);
    return out;
}

}  // namespace plan_detail

// ---------------------------------------------------------------------------
// Pipeline
// ---------------------------------------------------------------------------
namespace {

// Copies every atom payload into `store` and rewrites each atom's span and
// owner.  The `Ir` C16 produced keeps its own storage; the returned `Ir` is
// self-contained and owns its bytes through E2's `Atom::owner`, so it stays
// valid after the store's scope and after the store's mapping is released.
MeasureResult<u64> adopt_payloads(Ir& ir, SpillStore& store) {
    u64 adopted = 0u;
    for (Atom& atom : ir.atoms) {
        if (atom.length != BigInt(static_cast<u64>(atom.payload.size()))) {
            return MeasureCode::Invalid;
        }
        const MeasureResult<PayloadHandle> stored = store.store(atom.payload);
        if (!stored.ok()) return stored.code();
        const PayloadHandle handle = stored.value();
        const std::span<const u8> bytes = handle.bytes();
        if (bytes.size() != atom.payload.size()) return MeasureCode::Invalid;
        atom.payload = bytes;
        atom.owner = handle.share();
        ++adopted;
    }
    return adopted;
}

// Reads every spilled payload back through the store's read path and requires
// the bytes to equal the payload the returned `Ir` holds.  Extents and atoms are
// both in allocation order (atoms are adopted in table order and spilled in that
// same order), so extent `i` is the `i`-th spilled atom.  A difference is
// `Mismatch`: the run has no exact term and must not return one.
MeasureStatus audit_spill(const Ir& ir, SpillStore& store, plan_detail::SpillAudit& audit) {
    const std::vector<SpillExtent>& extents = store.extents();
    std::size_t next = 0u;
    for (const Atom& atom : ir.atoms) {
        if (atom.owner == nullptr) return MeasureCode::Invalid;
        if (next >= extents.size()) break;
        const SpillExtent& extent = extents[next];
        if (extent.length != atom.payload.size()) continue;
        const MeasureResult<std::vector<u8>> read = store.read_back(extent.offset, extent.length);
        if (!read.ok()) return read.code();
        if (read.value().size() != atom.payload.size() ||
            !std::equal(read.value().begin(), read.value().end(), atom.payload.begin())) {
            ++audit.mismatches;
            return MeasureCode::Mismatch;
        }
        ++audit.read_back_payloads;
        audit.read_back_bytes += extent.length;
        ++next;
    }
    return MeasureStatus{};
}

}  // namespace

namespace plan_detail {

MeasureResult<Ir> run_checked(Source& source, const Policy& policy, const RunOptions& options,
                              PlanStats& stats, FrontierAlignment& alignment,
                              SpillAudit& audit, const PlanTestLimits& limits) {
    stats = PlanStats{};
    alignment = FrontierAlignment{};
    audit = SpillAudit{};

    if (!effort_in_domain(static_cast<u32>(policy.effort))) return MeasureCode::Invalid;

    // §11: the thread count is clamped deterministically and recorded; the host
    // CPU count is never consulted, so a result cannot depend on the host.
    stats.threads_requested = options.threads;
    stats.threads = clamp_threads(options.threads);
    stats.threads_clamped = stats.threads != options.threads;
    stats.memory_cap = options.memory_cap;

    // --- 1. provenance (E4) ------------------------------------------------
    const MeasureResult<Provenance> prov = provenance(source, policy);
    if (!prov.ok()) return prov.code();
    stats.source_length = prov.value().length;
    if (source.size() != prov.value().length) return MeasureCode::Mismatch;

    // --- 2. segmentation (E4) ----------------------------------------------
    std::vector<Segment> tree;
    const MeasureResult<std::vector<Segment>> leaves =
        segment_parallel(source, prov.value(), policy, stats.threads, &tree);
    if (!leaves.ok()) return leaves.code();
    stats.tree_nodes = static_cast<u64>(tree.size());
    stats.leaves = static_cast<u64>(leaves.value().size());

    // --- 3. probes (E4, parallel by segment) --------------------------------
    const MeasureResult<std::vector<Observation>> observations =
        probe_all(source, leaves.value(), policy, stats.threads);
    if (!observations.ok()) return observations.code();
    stats.observations = static_cast<u64>(observations.value().size());

    // --- 4. discovery (E5, parallel by segment, frozen snapshot, serial merge)
    const MeasureResult<FrontierSelection> frontier =
        plan_frontier(tree, leaves.value(), kPlanFrontierNodes);
    if (!frontier.ok()) return frontier.code();
    stats.frontier_nodes = static_cast<u64>(frontier.value().nodes.size());
    stats.frontier_level = frontier.value().level;
    stats.frontier_reason = frontier.value().reason;

    DiscoveryOptions discovery;
    discovery.policy = policy;
    discovery.threads = stats.threads;
    // `discover_with` searches the frontier in parallel, queries one frozen index
    // snapshot per source, and merges serially in §11 order (segment begin, then
    // candidate key), so completion order never reaches the result.  E5 shares
    // the §4.3 ledger over the sources it is given, so the frontier changes how
    // much ledger each node may spend, never what a candidate denotes: selection
    // re-verifies every candidate it admits (E6-I1).
    discovery.budget = budget_for_effort(policy.effort);
    if (limits.discovery_candidate_cap != 0u) {
        discovery.budget.candidates = limits.discovery_candidate_cap;
    }
    discovery.index_near_max = 8u;
    discovery.index_insert_max = 64u;
    discovery.source_budget_bytes = limits.discovery_source_budget_bytes;

    DiscoveryStats discovery_stats;
    const MeasureResult<CandidateSet> discovered =
        discover_with(source, frontier.value().nodes, discovery, discovery_stats);
    if (!discovered.ok()) return discovered.code();
    stats.candidates = static_cast<u64>(discovered.value().items.size());
    stats.sources_searched = discovery_stats.sources_processed;
    stats.discovery_merge_rounds = stats.frontier_nodes;
    stats.discovery_snapshot_uses = discovery_stats.index_entries;

    // Frontier alignment (§3 of the C18 prompt; reading recorded in the report):
    // every frontier node is one exact E4 tree node, and every candidate E5
    // proposed lies inside exactly one frontier node — its source.  A candidate
    // whose range equals a tree node is selectable (E6 §4.1); the remainder are
    // sub-range proposals C16 ignores by contract.  `outside != 0` would mean a
    // candidate crossed a frontier boundary, which is a hard failure.
    alignment = FrontierAlignment{};
    alignment.nodes = stats.frontier_nodes;
    for (const Segment& node : frontier.value().nodes) {
        if (aligns_with_tree(node, tree)) ++alignment.nodes_exact;
    }
    if (alignment.nodes_exact != alignment.nodes) return MeasureCode::Invalid;
    alignment.candidates = stats.candidates;
    for (const Candidate& candidate : discovered.value().items) {
        u64 owners = 0u;
        for (const Segment& node : frontier.value().nodes) {
            if (candidate.where.begin >= node.begin && candidate.where.end <= node.end) {
                ++owners;
            }
        }
        if (owners == 1u) {
            ++alignment.within_node;
        } else {
            ++alignment.outside;
            continue;
        }
        for (const Segment& node : frontier.value().nodes) {
            if (candidate.where.begin == node.begin && candidate.where.end == node.end) {
                ++alignment.selectable;
                break;
            }
        }
    }
    if (alignment.outside != 0u) return MeasureCode::Invalid;

    // --- 5. selection (C16, serial bottom-up) ------------------------------
    // §11 resource bound: the selector's input is bounded per node in §4.4
    // order.  Which candidates exist is unchanged; only how many of them one
    // node offers the beam is bounded, and every admitted alternative is still
    // re-verified exactly (E6-I1).
    CandidateSet selection_set = discovered.value();
    if (limits.candidates_per_node != 0u) {
        std::map<std::pair<std::string, std::string>, u64> admitted;
        std::vector<Candidate> kept;
        kept.reserve(selection_set.items.size());
        for (Candidate& candidate : selection_set.items) {
            const auto begin = candidate.where.begin.to_le_bytes();
            const auto end = candidate.where.end.to_le_bytes();
            const std::pair<std::string, std::string> key{
                std::string(begin.begin(), begin.end()),
                std::string(end.begin(), end.end())};
            u64& count = admitted[key];
            if (count >= limits.candidates_per_node) {
                ++stats.candidates_dropped;
                continue;
            }
            ++count;
            kept.push_back(std::move(candidate));
        }
        selection_set.items = std::move(kept);
        stats.candidates_admitted = static_cast<u64>(selection_set.items.size());
    }
    const SelectionInput selection_input{selection_set, tree, prov.value(), policy, &source};
    e6_detail::SelectionTestLimits selection_limits;
    if (limits.atom_budget_override != 0u) {
        selection_limits.override_atom_budget = true;
        selection_limits.atom_budget = limits.atom_budget_override;
    }
    if (limits.combination_budget_override != 0u) {
        selection_limits.override_combination_budget = true;
        selection_limits.combination_budget = limits.combination_budget_override;
    }
    const MeasureResult<Ir> selected =
        e6_detail::select_checked_with_diagnostics(selection_input, nullptr, &selection_limits);
    if (!selected.ok()) return selected.code();

    // --- 6. canonicalisation (E2) ------------------------------------------
    const Result<Ir> canonical = canon(selected.value());
    if (!canonical.ok()) return from_e2(canonical.code());
    if (!check_well_formed(canonical.value()).ok() ||
        !check_canonical(canonical.value()).ok()) {
        return MeasureCode::Invalid;
    }
    if (canonical.value().total_length != prov.value().length) return MeasureCode::Mismatch;
    // §5.2 step 2 / E6-I12: the final term denotes the source exactly.  A full
    // pass, not a sample; a read failure is `Io`, a difference is `Mismatch`.
    const MeasureResult<bool> denotes = denotes_source(canonical.value(), source);
    if (!denotes.ok()) return denotes.code();
    if (!denotes.value()) return MeasureCode::Mismatch;

    // --- 7. classification (C17) -------------------------------------------
    const MeasureResult<Ir> classified = assign_classes(canonical.value());
    if (!classified.ok()) return classified.code();
    Ir result = classified.value();

    // --- 7b. atom store ----------------------------------------------------
    // Payloads are copied into the store so the returned `Ir` owns its bytes
    // through E2's `Atom::owner`.  The declared spill capacity is a function of
    // the source length alone, so residency is a pure function of the input and
    // the configured cap, never of the clock or of an allocation address.
    SpillLimits spill_limits;
    spill_limits.memory_cap = options.memory_cap;
    if (limits.inject_spill_failure) spill_limits.failure = SpillFailure::OnWrite;
    spill_limits.injected_byte_budget = limits.inject_spill_byte_budget;
    u64 declared = SpillStore::default_spill_capacity(options.memory_cap);
    const auto source_bytes = prov.value().length.to_u64_checked();
    if (source_bytes.has_value() && *source_bytes > declared) declared = *source_bytes;
    spill_limits.spill_capacity = declared;
    SpillStore store(spill_limits);
    const MeasureResult<u64> adopted = adopt_payloads(result, store);
    if (!adopted.ok()) return adopted.code();

    audit.payloads = store.stats().payloads;
    audit.spilled_payloads = store.stats().spilled_payloads;
    const MeasureStatus audited = audit_spill(result, store, audit);
    if (!audited.ok()) return audited.code();

    stats.atom_bytes = store.stats().atom_bytes;
    stats.resident_bytes = store.stats().resident_bytes;
    stats.spill_bytes = store.stats().spill_bytes;
    stats.spill_reads = store.stats().spill_reads;
    stats.spilled = store.stats().spilled;

    // --- 8. return the `Ir` ------------------------------------------------
    stats.selected_nodes = static_cast<u64>(result.nodes.size());
    stats.selected_atoms = static_cast<u64>(result.atoms.size());
    const auto selected_length = result.total_length.to_u64_checked();
    if (!selected_length.has_value()) return MeasureCode::Limit;
    stats.selected_length = *selected_length;
    stats.classified_atoms = stats.selected_atoms;
    for (const Atom& atom : result.atoms) {
        if (atom.klass > 7u) return MeasureCode::Invalid;
        ++stats.class_histogram[atom.klass];
    }

    // Final guard: the store rewrote payload storage only.  Structure, order,
    // lengths, digests, and classes are unchanged from the classified `Ir`, and
    // the term is still canonical and still denotes the source.
    if (result.atoms.size() != classified.value().atoms.size() ||
        result.nodes.size() != classified.value().nodes.size() ||
        result.total_length != classified.value().total_length ||
        !check_canonical(result).ok() || !verify_atom_digests(result).ok()) {
        return MeasureCode::Invalid;
    }
    const MeasureResult<bool> still_denotes = denotes_source(result, source);
    if (!still_denotes.ok()) return still_denotes.code();
    if (!still_denotes.value()) return MeasureCode::Mismatch;
    return result;
}

}  // namespace plan_detail

MeasureResult<Ir> run(Source& source, const Policy& policy, const RunOptions& options,
                      PlanStats& stats, FrontierAlignment& alignment) {
    plan_detail::SpillAudit audit;
    return plan_detail::run_checked(source, policy, options, stats, alignment, audit,
                                    plan_detail::PlanTestLimits{});
}

MeasureResult<Ir> run(Source& source, const Policy& policy, const RunOptions& options,
                      PlanStats& stats) {
    FrontierAlignment alignment;
    return run(source, policy, options, stats, alignment);
}

MeasureResult<Ir> run(Source& source, const Policy& policy, const RunOptions& options) {
    PlanStats stats;
    return run(source, policy, options, stats);
}

MeasureResult<Ir> run(Source& source, const Policy& policy, PlanStats& stats) {
    return run(source, policy, RunOptions{}, stats);
}

MeasureResult<Ir> run(Source& source, const Policy& policy) {
    return run(source, policy, RunOptions{});
}

}  // namespace marp::v2
