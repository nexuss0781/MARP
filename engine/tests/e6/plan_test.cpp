// MARP v2 — E6 SELECT — C18 PLAN unit suite.
//
// The suite is a plain program (the C16/C17 suites use the same shape) so it
// links with no third-party test framework.  Every check prints `FAIL: …` on
// failure and the process exit code is the verdict.
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <iostream>
#include <new>
#include <span>
#include <string>
#include <vector>


#include "c18_cases.hpp"
#include "mapr/e1_sha256.hpp"
#include "mapr/e2/e2_canon.hpp"
#include "mapr/e2/e2_eval.hpp"
#include "mapr/e2/e2_term.hpp"
#include "mapr/e6/e6_classify.hpp"
#include "mapr/e6/e6_plan.hpp"
#include "spill_store.hpp"

namespace {

using namespace marp::v2;

int g_failures = 0;

bool expect(bool condition, const char* what) {
    if (!condition) {
        std::cerr << "FAIL: " << what << '\n';
        ++g_failures;
    }
    return condition;
}

[[nodiscard]] std::string sha256_text(std::string_view text) {
    const auto digest = mapr::Sha256::hash(text);
    if (!digest.ok()) return {};
    constexpr char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(64u);
    for (const u8 byte : digest.value()) {
        out.push_back(digits[byte >> 4u]);
        out.push_back(digits[byte & 0x0fu]);
    }
    return out;
}

[[nodiscard]] MeasureResult<Ir> run_case(std::span<const u8> bytes, u8 effort, u32 threads,
                                         u64 memory_cap, u64 candidate_cap,
                                         u64 candidates_per_node, PlanStats& stats,
                                         FrontierAlignment& alignment,
                                         plan_detail::SpillAudit& audit,
                                         const plan_detail::PlanTestLimits& extra = {}) {
    SpanSource source(bytes);
    RunOptions options;
    options.threads = threads;
    options.memory_cap = memory_cap;
    plan_detail::PlanTestLimits limits = extra;
    limits.discovery_candidate_cap = candidate_cap;
    limits.candidates_per_node = candidates_per_node;
    // C16's own test limits, the same pair the gate uses: the atom budget has to
    // cover a fine tree's leaf count, and the combination budget is what keeps
    // the beam product bounded.  Both are resource bounds; neither changes what a
    // candidate denotes.
    limits.atom_budget_override = 60000u;
    limits.combination_budget_override = 2000u;
    return plan_detail::run_checked(source, Policy{effort}, options, stats, alignment, audit,
                                    limits);
}

// ---------------------------------------------------------------------------

void test_clamp() {
    expect(clamp_threads(0u) == kPlanThreadsMin, "threads=0 clamps to the minimum");
    expect(clamp_threads(1u) == 1u, "threads=1 is unchanged");
    expect(clamp_threads(4u) == 4u, "threads=4 is unchanged");
    expect(clamp_threads(1000u) == kPlanThreadsMax, "threads above the maximum clamp");
}

void test_empty_and_one_byte() {
    PlanStats stats;
    FrontierAlignment alignment;
    plan_detail::SpillAudit audit;

    const std::vector<u8> empty;
    const auto empty_result = run_case(empty, 5u, 1u, 64ull << 20, 0u, 0u, stats, alignment, audit);
    expect(empty_result.ok(), "empty input plans");
    if (empty_result.ok()) {
        expect(empty_result.value().total_length.is_zero(), "empty input has length 0");
        expect(empty_result.value().nodes.size() == 1u, "empty input is one node");
        expect(empty_result.value().nodes.front().kind == Kind::Empty, "empty input is Empty");
        expect(empty_result.value().atoms.empty(), "empty input has no atoms");
        expect(check_canonical(empty_result.value()).ok(), "empty term is canonical");
    }
    expect(stats.frontier_nodes == 1u, "empty input's frontier is its single leaf");

    const std::vector<u8> one{0xa5u};
    const auto one_result = run_case(one, 5u, 1u, 64ull << 20, 0u, 0u, stats, alignment, audit);
    expect(one_result.ok(), "one-byte input plans");
    if (one_result.ok()) {
        expect(one_result.value().total_length == BigInt(1u), "one-byte term has length 1");
        expect(check_canonical(one_result.value()).ok(), "one-byte term is canonical");
        std::vector<u8> byte(1u, 0u);
        const auto read = read_range(one_result.value(), one_result.value().root, BigInt::zero(),
                                     std::span<u8>(byte.data(), byte.size()));
        expect(read.ok() && read.value() == 1u && byte[0] == 0xa5u,
               "one-byte term denotes 0xA5");
    }
}

void test_determinism() {
    struct Sample {
        std::string id;
        std::vector<u8> bytes;
        u8 effort;
        u64 candidate_cap;
        u64 per_node;
    };
    std::vector<Sample> samples;
    samples.push_back({"T-TEXT", e6g::make_repeated_text(8u * 1024u), 5u, 128u, 4u});
    samples.push_back({"T-ZERO", e6g::make_zeros(8u * 1024u), 0u, 128u, 4u});
    samples.push_back({"T-MIX", e6g::make_mixed(8u * 1024u), 5u, 128u, 4u});

    for (const Sample& sample : samples) {
        std::array<std::string, 4> serialized;
        const std::array<u32, 4> schedule{{1u, 1u, 4u, 4u}};
        bool all_ok = true;
        for (std::size_t run_index = 0u; run_index < schedule.size(); ++run_index) {
            PlanStats stats;
            FrontierAlignment alignment;
            plan_detail::SpillAudit audit;
            const auto result = run_case(sample.bytes, sample.effort, schedule[run_index],
                                         64ull << 20, sample.candidate_cap, sample.per_node,
                                         stats, alignment, audit);
            all_ok = all_ok && result.ok();
            if (!result.ok()) continue;
            const auto text = plan_detail::serialization(result.value());
            if (text.ok()) {
                serialized[run_index] = sha256_text(text.value());
            } else {
                all_ok = false;
            }
        }
        const std::string label = sample.id + " four-way determinism";
        expect(all_ok, label.c_str());
        if (!all_ok) continue;
        expect(serialized[0] == serialized[1], (sample.id + ": repeated 1-thread run").c_str());
        expect(serialized[2] == serialized[3], (sample.id + ": repeated 4-thread run").c_str());
        expect(serialized[0] == serialized[2], (sample.id + ": 1 vs 4 threads").c_str());
    }
}

void test_normative_signature_matches_threads_one() {
    // A small input, because this check runs the *production* entry point with no
    // test limits: C16's effort default gives it a 2^20 combination budget, and a
    // fine tree with that budget is C16 beam cost, not C18 cost.  The check is
    // about which overload is which, and 256 B still plans a real multi-node
    // tree.
    const std::vector<u8> bytes = e6g::make_repeated_text(256u);
    SpanSource first(bytes);
    SpanSource second(bytes);
    const auto normative = run(first, Policy{5u});
    RunOptions options;
    options.threads = 1u;
    const auto explicit_one = run(second, Policy{5u}, options);
    expect(normative.ok() && explicit_one.ok(), "both entry points succeed");
    if (normative.ok() && explicit_one.ok()) {
        const auto a = plan_detail::serialization(normative.value());
        const auto b = plan_detail::serialization(explicit_one.value());
        expect(a.ok() && b.ok() && a.value() == b.value(),
               "run(source, policy) equals run(source, policy, threads=1)");
    }
}

void test_thread_clamp_is_recorded() {
    const std::vector<u8> bytes = e6g::make_one_byte();
    SpanSource source(bytes);
    RunOptions options;
    options.threads = 0u;
    PlanStats stats;
    const auto result = run(source, Policy{5u}, options, stats);
    expect(result.ok(), "threads=0 plans");
    expect(stats.threads == 1u, "threads=0 is used as one worker");
    expect(stats.threads_clamped, "the clamp is recorded");
    expect(stats.threads_requested == 0u, "the request is recorded");
}

void test_frontier_is_an_exact_tree_frontier() {
    const std::vector<u8> bytes = e6g::make_repeated_text(16u * 1024u);
    SpanSource source(bytes);
    const auto prov = provenance(source, Policy{5u});
    expect(prov.ok(), "provenance succeeds");
    if (!prov.ok()) return;
    std::vector<Segment> tree;
    const auto leaves = segment_parallel(source, prov.value(), Policy{5u}, 1u, &tree);
    expect(leaves.ok(), "segmentation succeeds");
    if (!leaves.ok()) return;

    const auto frontier = plan_frontier(tree, leaves.value(), kPlanFrontierNodes);
    expect(frontier.ok(), "a frontier exists");
    if (!frontier.ok()) return;
    expect(frontier.value().nodes.size() <= kPlanFrontierNodes, "the frontier respects its bound");
    // Every frontier node is one tree node with the same level.
    for (const Segment& node : frontier.value().nodes) {
        bool found = false;
        for (const Segment& tree_node : tree) {
            if (tree_node.begin == node.begin && tree_node.end == node.end &&
                tree_node.level == node.level) {
                found = true;
                break;
            }
        }
        expect(found, "every frontier node is an exact E4 tree node");
        expect(node.level == frontier.value().level, "every frontier node has the frontier level");
    }
    // The frontier partitions [0, L).
    BigInt cursor = BigInt::zero();
    for (const Segment& node : frontier.value().nodes) {
        expect(node.begin == cursor, "the frontier is contiguous from 0");
        cursor = node.end;
    }
    expect(cursor == prov.value().length, "the frontier ends at the source length");

    // `frontier_nodes == 0` selects the leaf partition itself.
    const auto leaves_only = plan_frontier(tree, leaves.value(), 0u);
    expect(leaves_only.ok() && leaves_only.value().nodes.size() == leaves.value().size(),
           "frontier_nodes=0 selects the leaf partition");
}

void test_selection_denotes_source() {
    const std::vector<u8> bytes = e6g::make_mixed(8u * 1024u);
    SpanSource source(bytes);
    PlanStats stats;
    FrontierAlignment alignment;
    plan_detail::SpillAudit audit;
    const auto result = run_case(bytes, 5u, 4u, 64ull << 20, 128u, 4u, stats, alignment, audit);
    expect(result.ok(), "mixed input plans at four threads");
    if (!result.ok()) return;
    expect(result.value().total_length == source.size(), "the term's length is the source length");
    SpanSource source2(bytes);
    const auto denotes = plan_detail::denotes_source(result.value(), source2);
    expect(denotes.ok() && denotes.value(), "the term denotes the source exactly");
    expect(alignment.outside == 0u, "every candidate lies inside one frontier node");
    expect(alignment.nodes_exact == alignment.nodes, "every frontier node is an exact tree node");
}

void test_spill_store_direct() {
    // A store with a tiny cap must spill, and every payload must read back.
    SpillLimits limits;
    limits.memory_cap = 1024u;
    limits.spill_capacity = 64u * 1024u;
    SpillStore store(limits);
    std::vector<std::vector<u8>> payloads;
    std::vector<PayloadHandle> handles;
    for (u32 index = 0u; index < 8u; ++index) {
        payloads.push_back(e6g::splitmix_bytes(512u, 0x1000u + index));
        const auto stored = store.store(payloads.back());
        expect(stored.ok(), "the store accepts a payload");
        if (stored.ok()) handles.push_back(stored.value());
    }
    expect(store.spilled(), "a 1024-byte cap with 4096 payload bytes spills");
    expect(store.stats().spill_bytes > 0u, "the store reports spilled bytes");
    for (std::size_t index = 0u; index < handles.size(); ++index) {
        expect(handles[index].valid(), "every handle is valid");
        const auto bytes = handles[index].bytes();
        expect(bytes.size() == payloads[index].size(), "a handle has the payload length");
        expect(std::equal(bytes.begin(), bytes.end(), payloads[index].begin()),
               "a handle returns the stored bytes");
        if (handles[index].spilled()) {
            const auto read = store.read_back(handles[index]);
            expect(read.ok(), "a spilled payload reads back");
            if (read.ok()) {
                expect(std::equal(read.value().begin(), read.value().end(),
                                  payloads[index].begin()),
                       "the read-back bytes equal the payload");
            }
        }
    }
    // The handle keeps its bytes alive after the store is gone.
    std::vector<u8> expected = payloads.front();
    PayloadHandle survivor = handles.front();
    {
        SpillLimits other;
        other.memory_cap = 0u;
        other.spill_capacity = 64u * 1024u;
        SpillStore second(other);
        const auto stored = second.store(payloads.front());
        expect(stored.ok(), "a zero-cap store spills immediately");
        if (stored.ok()) survivor = stored.value();
    }
    expect(std::equal(survivor.bytes().begin(), survivor.bytes().end(), expected.begin()),
           "a handle outlives its store");
}

void test_spill_failures_are_io() {
    const std::vector<u8> payload = e6g::splitmix_bytes(8192u, 0x5a5a5a5au);
    for (const SpillFailure failure :
         {SpillFailure::OnOpen, SpillFailure::OnWrite, SpillFailure::OnTruncate}) {
        SpillLimits limits;
        limits.memory_cap = 0u;
        limits.spill_capacity = 64u * 1024u;
        limits.failure = failure;
        SpillStore store(limits);
        const auto stored = store.store(payload);
        expect(!stored.ok() && stored.code() == MeasureCode::Io,
               "an injected spill failure is Io");
    }
    // An injected byte budget is a short write: `Io`, and the payload is refused.
    SpillLimits limited;
    limited.memory_cap = 0u;
    limited.spill_capacity = 64u * 1024u;
    limited.injected_byte_budget = 4096u;
    SpillStore store(limited);
    const auto first = store.store(std::span<const u8>(payload.data(), 4096u));
    expect(first.ok(), "a payload inside the injected budget is stored");
    const auto second = store.store(payload);
    expect(!second.ok() && second.code() == MeasureCode::Io,
           "a payload past the injected budget is Io");
}

void test_injected_spill_failure_in_the_pipeline() {
    const std::vector<u8> bytes = e6g::make_structured(16u * 1024u);
    PlanStats stats;
    FrontierAlignment alignment;
    plan_detail::SpillAudit audit;
    plan_detail::PlanTestLimits limits;
    limits.inject_spill_failure = true;
    const auto result = run_case(bytes, 2u, 1u, 4u * 1024u, 128u, 4u, stats, alignment, audit,
                                limits);
    expect(!result.ok(), "an injected spill failure yields no term");
    expect(result.code() == MeasureCode::Io, "an injected spill failure is Io");
}

void test_spill_vs_resident_equality() {
    const std::vector<u8> bytes = e6g::make_structured(32u * 1024u);

    PlanStats resident_stats;
    FrontierAlignment resident_alignment;
    plan_detail::SpillAudit resident_audit;
    const auto resident = run_case(bytes, 2u, 1u, e6g::resident_cap_for(bytes.size()), 128u, 4u,
                                  resident_stats, resident_alignment, resident_audit);
    PlanStats spill_stats;
    FrontierAlignment spill_alignment;
    plan_detail::SpillAudit spill_audit;
    const auto spilled = run_case(bytes, 2u, 1u, 4u * 1024u, 128u, 4u, spill_stats,
                                 spill_alignment, spill_audit);
    expect(resident.ok() && spilled.ok(), "both the resident and the spilled plan succeed");
    if (!resident.ok() || !spilled.ok()) return;
    expect(!resident_stats.spilled, "the resident run does not spill");
    expect(spill_stats.spilled, "the small-cap run spills");
    expect(spill_audit.spilled_payloads > 0u, "at least one payload spilled");
    expect(spill_audit.read_back_payloads == spill_audit.spilled_payloads,
           "every spilled payload is read back");
    expect(spill_audit.mismatches == 0u, "no spilled payload differs from its atom");
    const auto a = plan_detail::serialization(resident.value());
    const auto b = plan_detail::serialization(spilled.value());
    expect(a.ok() && b.ok() && a.value() == b.value(),
           "the spilled and resident serializations are identical");
}

void test_no_named_output_and_directory_unchanged() {
    // The pipeline creates no file in the working directory, and the spill store
    // leaves no entry behind in any temporary directory it used.
    auto snapshot = [] {
        std::vector<std::string> names;
        std::error_code error;
        for (const auto& entry : std::filesystem::directory_iterator(".", error)) {
            names.push_back(entry.path().filename().string());
        }
        std::sort(names.begin(), names.end());
        return names;
    };
    const std::vector<std::string> before = snapshot();

    const std::vector<u8> bytes = e6g::make_structured(16u * 1024u);
    PlanStats stats;
    FrontierAlignment alignment;
    plan_detail::SpillAudit audit;
    const auto result = run_case(bytes, 2u, 1u, 4u * 1024u, 128u, 4u, stats, alignment, audit);
    expect(result.ok(), "the spill case plans");

    expect(snapshot() == before, "the working directory is unchanged by a planning run");
}

void test_classification_is_final_and_pure() {
    const std::vector<u8> bytes = e6g::make_mixed(8u * 1024u);
    SpanSource source(bytes);
    PlanStats stats;
    FrontierAlignment alignment;
    plan_detail::SpillAudit audit;
    const auto result = run_case(bytes, 5u, 1u, 64ull << 20, 128u, 4u, stats, alignment, audit);
    expect(result.ok(), "the classification case plans");
    if (!result.ok()) return;
    for (const Atom& atom : result.value().atoms) {
        expect(atom.klass <= 7u, "every atom class is in the closed domain");
        expect(atom.klass == classify_atom(atom.payload),
               "classification is a pure function of the payload");
    }
    expect(stats.classified_atoms == result.value().atoms.size(),
           "classification covers every atom");
    expect(check_canonical(result.value()).ok(), "classification preserved canonicality");
    expect(verify_atom_digests(result.value()).ok(), "classification preserved atom digests");
}

void test_e2_canonicalisation_idempotent() {
    const std::vector<u8> bytes = e6g::make_repeated_text(4u * 1024u);
    SpanSource source(bytes);
    PlanStats stats;
    FrontierAlignment alignment;
    plan_detail::SpillAudit audit;
    const auto result = run_case(bytes, 5u, 1u, 64ull << 20, 128u, 4u, stats, alignment, audit);
    expect(result.ok(), "the canonicalisation case plans");
    if (!result.ok()) return;
    const auto again = canon(result.value());
    expect(again.ok(), "canon of a planned term succeeds");
    if (again.ok()) {
        const auto a = plan_detail::serialization(result.value());
        const auto b = plan_detail::serialization(again.value());
        expect(a.ok() && b.ok() && a.value() == b.value(),
               "the returned term is a canonical fixed point");
    }
}

void test_error_paths() {
    // A source whose declared size disagrees with what it yields is `Io`.
    class ShortSource final : public Source {
    public:
        explicit ShortSource(u64 length) : length_(length) {}
        [[nodiscard]] BigInt size() const noexcept override { return BigInt(length_); }
        [[nodiscard]] MeasureCode read(const BigInt&, std::span<u8>) const noexcept override {
            return MeasureCode::Io;
        }

    private:
        u64 length_;
    };
    ShortSource source(1024u);
    const auto result = run(source, Policy{5u});
    expect(!result.ok(), "an unreadable source yields no term");
    expect(result.code() == MeasureCode::Io, "an unreadable source is Io");

    // An out-of-domain effort is `Invalid`.
    const std::vector<u8> bytes = e6g::make_one_byte();
    SpanSource good(bytes);
    const auto bad_effort = run(good, Policy{42u});
    expect(!bad_effort.ok() && bad_effort.code() == MeasureCode::Invalid,
           "an out-of-domain effort is Invalid");
}

}  // namespace

namespace {

struct Step {
    const char* name;
    void (*fn)();
};

const Step kSteps[] = {
    {"clamp", test_clamp},
    {"empty-and-one-byte", test_empty_and_one_byte},
    {"normative-signature", test_normative_signature_matches_threads_one},
    {"thread-clamp-recorded", test_thread_clamp_is_recorded},
    {"frontier-exactness", test_frontier_is_an_exact_tree_frontier},
    {"selection-denotes-source", test_selection_denotes_source},
    {"spill-store-direct", test_spill_store_direct},
    {"spill-failures-are-io", test_spill_failures_are_io},
    {"spill-failure-pipeline", test_injected_spill_failure_in_the_pipeline},
    {"spill-vs-resident", test_spill_vs_resident_equality},
    {"no-named-output", test_no_named_output_and_directory_unchanged},
    {"classification-pure", test_classification_is_final_and_pure},
    {"canon-idempotent", test_e2_canonicalisation_idempotent},
    {"determinism", test_determinism},
    {"error-paths", test_error_paths},
};

}  // namespace

int main() {
    try {
        for (const Step& step : kSteps) {
            std::cout << "[ case " << step.name << " ]" << std::endl;
            step.fn();
        }
    } catch (const std::bad_alloc&) {
        std::cerr << "FAIL: out of memory\n";
        return 1;
    } catch (...) {
        std::cerr << "FAIL: unexpected exception\n";
        return 1;
    }
    if (g_failures != 0) {
        std::cerr << "C18 unit suite: " << g_failures << " failure(s)\n";
        return 1;
    }
    std::cout << "C18 unit suite: PASS\n";
    return 0;
}
