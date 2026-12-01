// e4g_segment.cpp — E4-G segmentation checks (§12.4 steps 3–5).
// Verifies byte-identical 1/4-worker builds, exact partitions, S1–S5, and
// clean-room boundary/change-point/tree references.
#include <algorithm>
#include <array>
#include <string>
#include <vector>

#include "e4g_common.hpp"
#include "e4g_corpus.hpp"
#include "e4g_reference.hpp"
#include "e4g_segment.hpp"

namespace marp::v2::e4g {
namespace {

std::string u64_list(const std::vector<u64>& values) {
    std::string out;
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i != 0u) out.push_back(',');
        out += u64_str(values[i]);
    }
    return out;
}

std::string tree_render(const std::vector<Segment>& tree) {
    std::string out;
    for (const auto& s : tree) {
        const auto b = s.begin.to_u64_checked();
        const auto e = s.end.to_u64_checked();
        if (!b || !e) return "invalid-bigint";
        out += u64_str(*b) + "-" + u64_str(*e) + "@d" + u64_str(s.depth) + "k" +
               u64_str(s.level) + ";";
    }
    return out;
}

bool leaves_partition(const std::vector<Segment>& leaves, u64 length) {
    if (length == 0u) {
        return leaves.size() == 1u && leaves[0].begin == BigInt(0u) && leaves[0].end == BigInt(0u);
    }
    if (leaves.empty()) return false;
    const auto first = leaves.front().begin.to_u64_checked();
    const auto last = leaves.back().end.to_u64_checked();
    if (!first || !last || *first != 0u || *last != length) return false;
    for (std::size_t i = 1; i < leaves.size(); ++i) {
        if (leaves[i - 1u].end != leaves[i].begin) return false;
    }
    for (const auto& leaf : leaves) {
        const auto begin = leaf.begin.to_u64_checked();
        const auto end = leaf.end.to_u64_checked();
        if (!begin || !end || leaf.level != 0u || *begin >= *end) return false;
    }
    return true;
}

bool tree_equal_ref(const std::vector<Segment>& got,
                    const std::vector<std::array<u64, 4>>& expected) {
    if (got.size() != expected.size()) return false;
    for (std::size_t i = 0; i < got.size(); ++i) {
        const auto begin = got[i].begin.to_u64_checked();
        const auto end = got[i].end.to_u64_checked();
        if (!begin || !end || *begin != expected[i][0] || *end != expected[i][1] ||
            got[i].depth != expected[i][2] || got[i].level != expected[i][3]) {
            return false;
        }
    }
    return true;
}

}  // namespace

void run_segment_checks(const std::vector<CorpusFixture>& corpus, Evidence& ev, GateLog& log,
                        std::vector<SegmentedFixture>& segmented) {
    log.line("E4-G segmentation: 1t/4t repeatability, partition, S1-S5, references");
    const Policy policy{5};
    for (const auto& f : corpus) {
        SpanSource src(std::span<const u8>(f.bytes.data(), f.bytes.size()));
        const auto prov = provenance(src, policy);
        if (!prov.ok()) {
            ev.fail("segment", kCorpus, f.id, f.input_sha256, "ok", measure_code_name(prov.code()),
                    "provenance failed");
            continue;
        }
        std::vector<Segment> tree1a, tree1b, tree4a, tree4b;
        const auto s1a = segment_parallel(src, prov.value(), policy, 1u, &tree1a);
        const auto s1b = segment_parallel(src, prov.value(), policy, 1u, &tree1b);
        const auto s4a = segment_parallel(src, prov.value(), policy, 4u, &tree4a);
        const auto s4b = segment_parallel(src, prov.value(), policy, 4u, &tree4b);
        const bool calls_ok = s1a.ok() && s1b.ok() && s4a.ok() && s4b.ok();
        if (!calls_ok) {
            ev.fail("segment.build", kCorpus, f.id, f.input_sha256, "four builds succeed", "error",
                    "segment_parallel returned an error");
            continue;
        }
        const std::string canonical_tree = tree_render(tree1a);
        const std::string canonical_leaf = tree_render(s1a.value());
        const bool deterministic = canonical_tree == tree_render(tree1b) &&
                                   canonical_tree == tree_render(tree4a) &&
                                   canonical_tree == tree_render(tree4b) &&
                                   canonical_leaf == tree_render(s1b.value()) &&
                                   canonical_leaf == tree_render(s4a.value()) &&
                                   canonical_leaf == tree_render(s4b.value());
        (deterministic
             ? ev.pass("segment.determinism", kCorpus, f.id, f.input_sha256, "2x1t=2x4t",
                       "byte-identical", "boundaries and tree bytes identical")
             : ev.fail("segment.determinism", kCorpus, f.id, f.input_sha256, "2x1t=2x4t",
                       "MISMATCH", "worker-count or repeat mismatch"));

        const bool partition = leaves_partition(s1a.value(), static_cast<u64>(f.bytes.size()));
        (partition ? ev.pass("segment.partition", kCorpus, f.id, f.input_sha256, "[0,L)", "exact",
                             "ordered leaves partition the complete input")
                   : ev.fail("segment.partition", kCorpus, f.id, f.input_sha256, "[0,L)", "broken",
                             "leaf partition violation"));
        const u64 input_length = static_cast<u64>(f.bytes.size());
        bool sound = !tree1a.empty() && leaves_partition(s1a.value(), input_length);
        if (input_length <= kSingleLeafMax) {
            sound = sound && tree1a.size() == 1u && tree1a[0].begin == BigInt(u64{0}) &&
                    tree1a[0].end == BigInt(input_length) && tree1a[0].depth == 0u &&
                    tree1a[0].level == 0u;
        } else {
            const auto root_begin = tree1a.front().begin.to_u64_checked();
            const auto root_end = tree1a.front().end.to_u64_checked();
            sound = sound && root_begin && root_end && *root_begin == 0u &&
                    *root_end == input_length && tree1a.front().depth == 0u &&
                    tree1a.front().level == 10u;
            for (const auto& node : tree1a) {
                const auto begin = node.begin.to_u64_checked();
                const auto end = node.end.to_u64_checked();
                sound = sound && begin && end && *begin <= *end && *end <= input_length &&
                        node.depth <= 10u && node.level <= 10u;
            }
        }
        (sound ? ev.pass("segment.soundness", kCorpus, f.id, f.input_sha256, "S1-S3", "PASS",
                         "partition, root containment, depth and level invariants")
               : ev.fail("segment.soundness", kCorpus, f.id, f.input_sha256, "S1-S3", "FAIL",
                         "tree/partition invariant rejected"));

        bool scales_ok = true;
        std::string scales_actual;
        for (const u64 scale : kScales) {
            const auto expected = reference_boundaries(f.bytes, scale);
            const auto got = boundaries_for_scale(src, scale);
            if (!got.ok() || got.value() != expected) scales_ok = false;
            scales_actual += u64_str(scale) + ":" + (got.ok() ? u64_str(got.value().size()) : "ERROR") + ";";
        }
        (scales_ok ? ev.pass("segment.boundaries", kCorpus, f.id, f.input_sha256,
                             "all 11 independent scale sets", scales_actual,
                             "all boundaries match independent byte-buffer reference")
                   : ev.fail("segment.boundaries", kCorpus, f.id, f.input_sha256,
                             "all 11 independent scale sets", scales_actual,
                             "boundary mismatch at one or more scales"));

        const auto expected_cp = reference_change_points(f.bytes);
        const auto got_cp = change_points(src);
        const bool cp_ok = got_cp.ok() && got_cp.value() == expected_cp;
        (cp_ok ? ev.pass("segment.changepoints", kCorpus, f.id, f.input_sha256,
                         u64_list(expected_cp), got_cp.ok() ? u64_list(got_cp.value()) : "ERROR",
                         "change points match independent reference")
               : ev.fail("segment.changepoints", kCorpus, f.id, f.input_sha256,
                         u64_list(expected_cp), got_cp.ok() ? u64_list(got_cp.value()) : "ERROR",
                         "change point mismatch"));

        const auto ref_sets = reference_tree_sets(f.bytes);
        const auto expected_tree = reference_tree(ref_sets, static_cast<u64>(f.bytes.size()));
        const bool tree_ok = tree_equal_ref(tree1a, expected_tree);
        (tree_ok ? ev.pass("segment.tree-reference", kCorpus, f.id, f.input_sha256,
                           u64_str(expected_tree.size()), u64_str(tree1a.size()),
                           "full tree matches clean-room recursion")
                 : ev.fail("segment.tree-reference", kCorpus, f.id, f.input_sha256,
                           u64_str(expected_tree.size()), u64_str(tree1a.size()),
                           "tree differs from clean-room recursion"));
        // S4: leaves are exactly the candidate regions. S5: above byte-level
        // repeatability also compares the independently constructed tree.
        const bool s4 = !s1a.value().empty() &&
                        std::all_of(s1a.value().begin(), s1a.value().end(),
                                    [](const Segment& s) { return s.level == 0u; });
        (s4 ? ev.pass("segment.S4", kCorpus, f.id, f.input_sha256, "leaf level 0", "PASS",
                      "all returned candidates are finest-scale leaves")
            : ev.fail("segment.S4", kCorpus, f.id, f.input_sha256, "leaf level 0", "FAIL",
                      "leaf candidate level mismatch"));
        segmented.push_back(SegmentedFixture{f.id, s1a.value(), tree1a});
        log.line("segment " + f.id + " leaves=" + u64_str(s1a.value().size()) +
                 " tree_nodes=" + u64_str(tree1a.size()) +
                 " deterministic=" + (deterministic ? "PASS" : "FAIL"));
    }
}

}  // namespace marp::v2::e4g
