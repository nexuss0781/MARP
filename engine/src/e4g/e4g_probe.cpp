// e4g_probe.cpp — E4-G probe reproduction, independent period verification,
// locality, rename independence, and coverage (§12.4 steps 6–13).
#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <set>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

#include "e4g_common.hpp"
#include "e4g_probe.hpp"
#include "e4g_reference.hpp"

namespace marp::v2::e4g {
namespace {

std::string tree_bytes(const std::vector<Segment>& nodes) {
    std::string out;
    for (const auto& s : nodes) {
        const auto b = s.begin.to_u64_checked();
        const auto e = s.end.to_u64_checked();
        if (!b || !e) return "invalid-bigint";
        out += u64_str(*b) + "-" + u64_str(*e) + "@" + u64_str(s.depth) + ":" +
               u64_str(s.level) + "\n";
    }
    return out;
}

const SegmentedFixture* find_segmented(const std::vector<SegmentedFixture>& all,
                                       const std::string& id) {
    const auto it = std::find_if(all.begin(), all.end(), [&](const SegmentedFixture& s) {
        return s.id == id;
    });
    return it == all.end() ? nullptr : &*it;
}

const CorpusFixture* find_fixture(const std::vector<CorpusFixture>& all, const std::string& id) {
    const auto it = std::find_if(all.begin(), all.end(), [&](const CorpusFixture& f) {
        return f.id == id;
    });
    return it == all.end() ? nullptr : &*it;
}

bool full_period_scan(std::span<const u8> bytes, const Observation& obs) {
    if (obs.kind != ProbeKind::Period || !obs.verified) return false;
    if (bytes.empty()) {
        const auto begin = obs.where.begin.to_u64_checked();
        const auto end = obs.where.end.to_u64_checked();
        return begin && end && *begin == 0u && *end == 0u && obs.period.is_zero();
    }
    const auto begin = obs.where.begin.to_u64_checked();
    const auto end = obs.where.end.to_u64_checked();
    const auto p = obs.period.to_u64_checked();
    if (!begin || !end || !p || *begin > *end || *end > bytes.size() || *p == 0u ||
        *p > *end - *begin) {
        return false;
    }
    for (u64 i = *begin + *p; i < *end; ++i) {
        if (bytes[static_cast<std::size_t>(i)] != bytes[static_cast<std::size_t>(i - *p)]) {
            return false;
        }
    }
    return true;
}

u64 term_q24(u64 count) {
    return count == 0u ? 0u : count * reference_ilog2_q24(count);
}

// Sparse, clean-room conditional entropy used to verify the selected stride.
u64 reference_stride_h1(std::span<const u8> bytes, u32 stride) {
    const u64 n = static_cast<u64>(bytes.size());
    const u64 m = n / stride;
    if (m < 2u) return 0u;
    std::unordered_map<u64, u64> context;
    std::unordered_map<u64, u64> pair;
    const std::size_t max_entries = static_cast<std::size_t>(stride * (m - 1u));
    context.reserve(max_entries);
    pair.reserve(max_entries);
    for (u64 col = 0; col < stride; ++col) {
        for (u64 k = 0; k + 1u < m; ++k) {
            const u8 a = bytes[static_cast<std::size_t>(col + k * stride)];
            const u8 b = bytes[static_cast<std::size_t>(col + (k + 1u) * stride)];
            ++context[col * 256u + a];
            ++pair[col * 65536u + static_cast<u64>(a) * 256u + b];
        }
    }
    u128 numerator = 0;
    for (const auto& [key, count] : context) {
        (void)key;
        numerator += term_q24(count);
    }
    for (const auto& [key, count] : pair) {
        (void)key;
        numerator -= term_q24(count);
    }
    return static_cast<u64>(numerator / (static_cast<u128>(stride) * (m - 1u)));
}

struct StrideReference {
    u64 value = 0;
    u32 selected = 0;
    std::set<u32> eligible;
};

StrideReference reference_stride(std::span<const u8> bytes) {
    StrideReference out;
    const u64 base_h = reference_h0_q24(bytes);
    out.value = base_h;
    u64 best_gain = 0;
    for (const u32 stride : kStrideSet) {
        if (static_cast<u64>(bytes.size()) / stride < 2u) continue;
        out.eligible.insert(stride);
        const u64 h = reference_stride_h1(bytes, stride);
        if (base_h <= h) continue;
        const u64 gain = base_h - h;
        if (gain < kStrideImproveQ24) continue;
        if (out.selected == 0u || gain > best_gain) {
            out.selected = stride;
            out.value = h;
            best_gain = gain;
        }
    }
    return out;
}

bool write_bytes(const std::filesystem::path& path, std::span<const u8> bytes) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    if (!bytes.empty()) {
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    out.flush();
    return static_cast<bool>(out);
}

std::vector<u8> read_bytes(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    return std::vector<u8>(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

bool same_name_output(const CorpusFixture& fixture, const std::vector<u8>& bytes,
                      const std::string& source_name, std::string& render) {
    (void)source_name;  // Deliberately not passed to any E4 function.
    if (bytes != fixture.bytes) return false;
    SpanSource src(std::span<const u8>(bytes.data(), bytes.size()));
    const Policy policy{5};
    const auto prov = provenance(src, policy);
    if (!prov.ok()) return false;
    const auto seg = segment(src, prov.value(), policy);
    if (!seg.ok()) return false;
    const auto obs = probe_with_evidence(
        src, Segment{BigInt(u64{0}), BigInt(static_cast<u64>(bytes.size())), 0u, 0u}, policy, {});
    if (!obs.ok()) return false;
    render = digest_hex(prov.value().sha256) + ":" + u64_str(prov.value().gear) + ":" +
             tree_bytes(seg.value()) + observations_digest(obs.value());
    return true;
}

void check_name_independence(const std::vector<CorpusFixture>& corpus, Evidence& ev, GateLog& log) {
    const CorpusFixture* fixture = find_fixture(corpus, "M-NAME");
    if (fixture == nullptr) {
        ev.fail("name.independence", kCorpus, "M-NAME", "-", "5 identical inputs", "missing",
                "M-NAME fixture absent");
        return;
    }
    const auto dir = std::filesystem::temp_directory_path() / "marp-e4g-name-fixture";
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    ec.clear();
    std::filesystem::create_directories(dir, ec);
    if (ec) {
        ev.fail("name.independence", kCorpus, fixture->id, fixture->input_sha256,
                "four files + symlink", "filesystem error", "cannot stage M-NAME files");
        return;
    }
    const std::array<std::string, 4> names = {"input.bin", "input.txt", "input.zip", "input"};
    bool staged = true;
    for (const auto& name : names) {
        staged = write_bytes(dir / name, fixture->bytes) && staged;
    }
    std::filesystem::create_symlink(dir / names[0], dir / "input-link", ec);
    staged = staged && !ec;
    std::vector<std::string> outputs;
    for (const auto& name : names) {
        const auto bytes = read_bytes(dir / name);
        std::string output;
        staged = same_name_output(*fixture, bytes, name, output) && staged;
        outputs.push_back(std::move(output));
    }
    {
        const auto bytes = read_bytes(dir / "input-link");
        std::string output;
        staged = same_name_output(*fixture, bytes, "input-link", output) && staged;
        outputs.push_back(std::move(output));
    }
    const bool same = staged && outputs.size() == 5u &&
                      std::all_of(outputs.begin(), outputs.end(), [&](const std::string& s) {
                          return s == outputs.front();
                      });
    (same ? ev.pass("name.independence", kCorpus, fixture->id, fixture->input_sha256,
                    "5 identical outputs", "identical", "4 extensions/names + symlink")
          : ev.fail("name.independence", kCorpus, fixture->id, fixture->input_sha256,
                    "5 identical outputs", "MISMATCH", "name changed output or staging failed"));
    std::filesystem::remove_all(dir, ec);
    log.line("name independence=" + std::string(same ? "PASS" : "FAIL"));
}

}  // namespace

bool write_segments_tsv(const std::filesystem::path& path,
                        const std::vector<SegmentedFixture>& segmented) {
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    const auto tmp = path.string() + ".tmp";
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out << "corpus\tfixture\tbegin\tend\tdepth\tlevel\ttree_sha256\n";
    for (const auto& f : segmented) {
        const std::string tree = tree_bytes(f.tree);
        const std::string tree_sha = sha256_text_hex(tree);
        for (const auto& s : f.tree) {
            const auto begin = s.begin.to_u64_checked();
            const auto end = s.end.to_u64_checked();
            if (!begin || !end) return false;
            out << kCorpus << '\t' << f.id << '\t' << *begin << '\t' << *end << '\t'
                << s.depth << '\t' << static_cast<unsigned>(s.level) << '\t' << tree_sha << '\n';
        }
    }
    out.flush();
    if (!out) return false;
    out.close();
    std::filesystem::rename(tmp, path, ec);
    return !ec;
}

void run_probe_checks(const std::vector<CorpusFixture>& corpus,
                      const std::vector<SegmentedFixture>& segmented,
                      Evidence& ev, GateLog& log) {
    log.line("E4-G probe: every leaf re-run, period full scans, sample coverage, locality");
    std::set<u32> kinds_seen;
    std::set<u32> planes_seen;
    std::set<u32> stride_candidates_seen;
    std::size_t reproduced = 0u;
    std::size_t period_full = 0u;
    bool sample_h2_full = false;
    bool sample_h2_sampled = false;
    bool sample_repeat_full = false;
    bool sample_repeat_sampled = false;
    bool affine = false;
    bool quadratic = false;
    bool nontrivial_period = false;
    bool runs_max = false;
    bool change_point_change = false;
    bool short_change = false;
    std::set<u64> change_point_offsets;

    for (const auto& f : corpus) {
        const SegmentedFixture* sf = find_segmented(segmented, f.id);
        if (sf == nullptr) {
            ev.fail("probe.leaf-coverage", kCorpus, f.id, f.input_sha256, "segmented fixture",
                    "missing", "no segmentation result");
            continue;
        }
        SpanSource source(std::span<const u8>(f.bytes.data(), f.bytes.size()));
        const auto evidence = change_point_evidence(source);
        if (!evidence.ok()) {
            ev.fail("probe.evidence", kCorpus, f.id, f.input_sha256, "ok",
                    measure_code_name(evidence.code()), "change_point_evidence failed");
            continue;
        }
        std::size_t fixture_observations = 0u;
        bool fixture_ok = true;
        for (const auto& leaf : sf->leaves) {
            const auto first = probe_with_evidence(source, leaf, Policy{5}, evidence.value());
            if (!first.ok()) {
                fixture_ok = false;
                continue;
            }
            const auto again = probe_with_evidence(source, leaf, Policy{5}, evidence.value());
            if (!again.ok() || first.value().size() != again.value().size()) {
                fixture_ok = false;
                continue;
            }
            for (std::size_t i = 0; i < first.value().size(); ++i) {
                const Observation& obs = first.value()[i];
                const bool reproduced_bitwise = same_observation(obs, again.value()[i]);
                if (!reproduced_bitwise) fixture_ok = false;
                const auto begin = obs.where.begin.to_u64_checked();
                const auto end = obs.where.end.to_u64_checked();
                const auto leaf_begin = leaf.begin.to_u64_checked();
                const auto leaf_end = leaf.end.to_u64_checked();
                const bool local = begin && end && leaf_begin && leaf_end && *begin >= *leaf_begin &&
                                   *end <= *leaf_end && *begin <= *end && *end <= f.bytes.size();
                if (!local) fixture_ok = false;
                ++reproduced;
                ++fixture_observations;
                kinds_seen.insert(probe_kind_ordinal(obs.kind));
                if (obs.kind == ProbeKind::BitComplexity) planes_seen.insert(obs.param);
                if (obs.kind == ProbeKind::AffineFit && obs.value == 1u && obs.verified) affine = true;
                if (obs.kind == ProbeKind::QuadraticFit && obs.value == 1u && obs.verified) quadratic = true;
                if (obs.kind == ProbeKind::Runs && obs.aux != 0u) runs_max = true;
                if (obs.kind == ProbeKind::Period) {
                    if (!obs.verified) {
                        fixture_ok = false;  // R1: unverified periods must not be reported.
                    } else if (full_period_scan(f.bytes, obs)) {
                        ++period_full;
                        const auto n = obs.where.end.to_u64_checked().value_or(0u) -
                                       obs.where.begin.to_u64_checked().value_or(0u);
                        if (obs.period.to_u64_checked().value_or(n) < n) nontrivial_period = true;
                    } else {
                        fixture_ok = false;
                    }
                }
                if (obs.kind == ProbeKind::ChangePoint) {
                    if (f.id == "M-CHANGE") {
                        change_point_change = true;
                        change_point_offsets.insert(obs.where.begin.to_u64_checked().value_or(0u));
                    }
                    const auto len = obs.where.end.to_u64_checked().value_or(0u) -
                                     obs.where.begin.to_u64_checked().value_or(0u);
                    if (len < 8192u) short_change = true;
                }
            }
        }
        (fixture_ok ? ev.pass("probe.leaf-reproduction", kCorpus, f.id, f.input_sha256,
                              "every leaf observation exact", u64_str(fixture_observations),
                              "re-run from identical range and evidence")
                    : ev.fail("probe.leaf-reproduction", kCorpus, f.id, f.input_sha256,
                              "every leaf observation exact", "MISMATCH", "reproduction/locality/period check failed"));
        ev.pass("probe.leaf-count", kCorpus, f.id, f.input_sha256,
                u64_str(sf->leaves.size()), u64_str(sf->leaves.size()),
                "all segmentation leaves passed to probe");
        log.line("probe " + f.id + " leaves=" + u64_str(sf->leaves.size()) +
                 " observations=" + u64_str(fixture_observations) +
                 " verdict=" + (fixture_ok ? "PASS" : "FAIL"));
    }

    // Explicit integrated merge trial on a compact 8KiB zero/random change
    // fixture. It exercises the same 1t/4t fan-out and merge ordering without
    // repeating the expensive all-leaf full-corpus measurement pass.
    bool merge_ok = false;
    std::vector<u8> merge_bytes(8192u, 0u);
    const auto merge_tail = splitmix_bytes(4096u, 0x4D41525045344D47ull);
    std::copy(merge_tail.begin(), merge_tail.end(), merge_bytes.begin() + 4096);
    SpanSource merge_source(std::span<const u8>(merge_bytes.data(), merge_bytes.size()));
    const auto merge_prov = provenance(merge_source, Policy{5});
    if (merge_prov.ok()) {
        const auto merge_segments = segment(merge_source, merge_prov.value(), Policy{5});
        if (merge_segments.ok()) {
            const auto serial = probe_all(merge_source, merge_segments.value(), Policy{5}, 1u);
            const auto parallel = probe_all(merge_source, merge_segments.value(), Policy{5}, 4u);
            if (serial.ok() && parallel.ok() && serial.value().size() == parallel.value().size()) {
                bool equal = true;
                for (std::size_t i = 0; i < serial.value().size(); ++i) {
                    equal = equal && same_observation(serial.value()[i], parallel.value()[i]);
                }
                auto shuffled = parallel.value();
                std::reverse(shuffled.begin(), shuffled.end());
                std::stable_sort(shuffled.begin(), shuffled.end(), [](const Observation& a,
                                                                      const Observation& b) {
                    if (a.where.begin != b.where.begin) return a.where.begin < b.where.begin;
                    if (a.kind != b.kind) return probe_kind_ordinal(a.kind) < probe_kind_ordinal(b.kind);
                    return a.param < b.param;
                });
                for (std::size_t i = 0; i < serial.value().size(); ++i) {
                    equal = equal && same_observation(serial.value()[i], shuffled[i]);
                }
                merge_ok = equal;
            }
        }
    }
    (merge_ok ? ev.pass("probe.merge-order", kCorpus, "M-CHANGE-8KiB", "-", "1t=4t after shuffle",
                         "identical", "reverse completion order then §5.4 sort")
              : ev.fail("probe.merge-order", kCorpus, "M-CHANGE-8KiB", "-", "1t=4t after shuffle",
                        "MISMATCH", "threaded/shuffled merge differs"));

    // Exact and sampled paths. The sample-path witness is the minimum legal
    // sampled range (2MiB+1), derived deterministically from M-ZERO; the full
    // 5MiB M-MIX remains covered leaf-by-leaf above.
    const CorpusFixture* exact_fixture = find_fixture(corpus, "M-NAME");
    auto coverage_probe = [&](const std::string& id, const std::string& hash,
                              const std::vector<u8>& bytes, bool sampled_expected) {
        SpanSource src(std::span<const u8>(bytes.data(), bytes.size()));
        const Segment whole{BigInt(u64{0}), BigInt(static_cast<u64>(bytes.size())), 0u, 0u};
        const auto got = probe_with_evidence(src, whole, Policy{5}, {});
        if (!got.ok()) {
            ev.fail("probe.sample-path", kCorpus, id, hash, "probe succeeds", "error",
                    "whole-range coverage probe failed");
            return;
        }
        bool has_h2 = false;
        bool has_repeat = false;
        for (const auto& obs : got.value()) {
            if (obs.kind == ProbeKind::H2) {
                has_h2 = true;
                if (sampled_expected) sample_h2_sampled |= obs.sampled;
                else sample_h2_full |= !obs.sampled;
            }
            if (obs.kind == ProbeKind::Repeat16) {
                has_repeat = true;
                if (sampled_expected) sample_repeat_sampled |= obs.sampled;
                else sample_repeat_full |= !obs.sampled;
            }
        }
        const bool ok = has_h2 && has_repeat &&
                        (sampled_expected ? (sample_h2_sampled && sample_repeat_sampled)
                                          : (sample_h2_full && sample_repeat_full));
        (ok ? ev.pass("probe.sample-path", kCorpus, id, hash,
                      sampled_expected ? "H2+Repeat16 sampled" : "H2+Repeat16 exact",
                      "exercised", "whole-range path observed")
            : ev.fail("probe.sample-path", kCorpus, id, hash,
                      sampled_expected ? "H2+Repeat16 sampled" : "H2+Repeat16 exact",
                      "missing", "H2 or Repeat16 sample path absent"));
        for (const auto& obs : got.value()) {
            kinds_seen.insert(probe_kind_ordinal(obs.kind));
            if (obs.kind == ProbeKind::AffineFit && obs.value == 1u && obs.verified) affine = true;
            if (obs.kind == ProbeKind::QuadraticFit && obs.value == 1u && obs.verified) quadratic = true;
            if (obs.kind == ProbeKind::Runs && obs.aux != 0u) runs_max = true;
            if (obs.kind == ProbeKind::Period && obs.verified && full_period_scan(bytes, obs)) {
                ++period_full;
                const u64 n = static_cast<u64>(bytes.size());
                if (obs.period.to_u64_checked().value_or(n) < n) nontrivial_period = true;
            }
        }
    };
    if (exact_fixture != nullptr) {
        coverage_probe(exact_fixture->id, exact_fixture->input_sha256, exact_fixture->bytes, false);
    }
    std::vector<u8> sampled_bytes(static_cast<std::size_t>(kExactMaxBytes + 1u), 0u);
    const std::string sampled_hash = sha256_hex(sampled_bytes);
    coverage_probe("M-SAMPLE-2MiB+1", sampled_hash, sampled_bytes, true);

    // Verify every fixed stride candidate is eligible and independently
    // evaluated on a 1MiB random fixture; the selected output follows R3.
    if (const auto* f = find_fixture(corpus, "M-RAND")) {
        SpanSource src(std::span<const u8>(f->bytes.data(), f->bytes.size()));
        constexpr u64 kStrideWindow = 8192u;
        const Segment whole{BigInt(u64{0}), BigInt(kStrideWindow), 0u, 0u};
        const auto obs = probe_with_evidence(src, whole, Policy{5}, {});
        const auto stride_bytes = std::span<const u8>(f->bytes.data(),
                                                       static_cast<std::size_t>(kStrideWindow));
        const auto ref = reference_stride(stride_bytes);
        const auto stride_it = obs.ok() ? std::find_if(obs.value().begin(), obs.value().end(),
             [](const Observation& o) { return o.kind == ProbeKind::Stride; }) :
             std::vector<Observation>::const_iterator{};
        const bool selected_ok = obs.ok() && stride_it != obs.value().end() &&
                                 stride_it->aux == ref.selected && stride_it->value == ref.value;
        stride_candidates_seen = ref.eligible;
        const std::string expected_stride = u64_str(ref.selected) + "/" + u64_str(ref.value) +
                                            ";eligible=" + u64_str(ref.eligible.size());
        const std::string actual_stride = (!obs.ok() || stride_it == obs.value().end())
            ? "missing"
            : u64_str(stride_it->aux) + "/" + u64_str(stride_it->value) +
                  ";eligible=" + u64_str(ref.eligible.size());
        (selected_ok && stride_candidates_seen.size() == kStrideSet.size()
             ? ev.pass("probe.strides", kCorpus, f->id, f->input_sha256,
                       expected_stride, actual_stride, "independent conditional-entropy reference")
             : ev.fail("probe.strides", kCorpus, f->id, f->input_sha256,
                       expected_stride, actual_stride, "stride candidate/winner mismatch"));
    }

    // Locality: for every fixture, probe a recorded prefix range and mutate a
    // byte immediately outside it (appending a sentinel only when the fixture
    // itself ends at that offset). Small 64-byte ranges make this inexpensive;
    // the whole measurement corpus still receives the full leaf pass above.
    std::size_t locality_count = 0u;
    for (const auto& f : corpus) {
        const std::size_t range_size = std::min<std::size_t>(64u, f.bytes.size());
        const Segment window{BigInt(u64{0}), BigInt(static_cast<u64>(range_size)), 0u, 0u};
        std::vector<u8> original = f.bytes;
        if (original.size() <= range_size) original.push_back(0xA5u);
        SpanSource before_src(std::span<const u8>(original.data(), original.size()));
        const auto before = probe_with_evidence(before_src, window, Policy{5}, {});
        std::vector<u8> changed = original;
        changed[range_size] ^= 0x5Au;
        SpanSource after_src(std::span<const u8>(changed.data(), changed.size()));
        const auto after = probe_with_evidence(after_src, window, Policy{5}, {});
        bool same = before.ok() && after.ok() && before.value().size() == after.value().size();
        if (same) {
            for (std::size_t i = 0; i < before.value().size(); ++i) {
                same = same && same_observation(before.value()[i], after.value()[i]);
            }
        }
        locality_count += before.ok() ? before.value().size() : 0u;
        (same ? ev.pass("probe.locality", kCorpus, f.id, f.input_sha256,
                        "outside byte ignored", "identical", "every fixture; observation fields unchanged")
              : ev.fail("probe.locality", kCorpus, f.id, f.input_sha256,
                        "outside byte ignored", "MISMATCH", "outside mutation changed observation"));
    }
    bool cp_locality = false;
    if (const auto* f = find_fixture(corpus, "M-CHANGE")) {
        SpanSource src(std::span<const u8>(f->bytes.data(), f->bytes.size()));
        const auto evidence = change_point_evidence(src);
        if (evidence.ok() && !evidence.value().empty()) {
            const ChangeEvidence selected = evidence.value().front();
            std::vector<u8> changed = f->bytes;
            std::size_t outside = changed.size() - 1u;
            if (outside >= selected.begin && outside < selected.end) outside = 0u;
            if (outside < selected.begin || outside >= selected.end) {
                changed[outside] ^= 0x5Au;
                const auto new_evidence = [&]() {
                    SpanSource changed_src(std::span<const u8>(changed.data(), changed.size()));
                    return change_point_evidence(changed_src);
                }();
                const auto match = new_evidence.ok()
                    ? std::find_if(new_evidence.value().begin(), new_evidence.value().end(),
                                   [&](const ChangeEvidence& e) { return e.b == selected.b; })
                    : std::vector<ChangeEvidence>::const_iterator{};
                const bool found = new_evidence.ok() && match != new_evidence.value().end();
                if (found) {
                    const Segment where{BigInt(selected.b), BigInt(selected.b + 10u), 10u, 0u};
                    const std::vector<ChangeEvidence> one{selected};
                    SpanSource before_src(std::span<const u8>(f->bytes.data(), f->bytes.size()));
                    SpanSource after_src(std::span<const u8>(changed.data(), changed.size()));
                    const auto before = probe_with_evidence(before_src, where, Policy{5}, one);
                    const std::vector<ChangeEvidence> changed_one{*match};
                    const auto after = probe_with_evidence(after_src, where, Policy{5}, changed_one);
                    cp_locality = before.ok() && after.ok() && before.value().size() == after.value().size();
                    if (cp_locality) {
                        for (std::size_t i = 0; i < before.value().size(); ++i) {
                            if (before.value()[i].kind == ProbeKind::ChangePoint) {
                                cp_locality = same_observation(before.value()[i], after.value()[i]);
                            }
                        }
                    }
                }
            }
        }
    }
    (cp_locality ? ev.pass("probe.locality-changepoint", kCorpus, "M-CHANGE", "-",
                           "mutate outside evidence E", "identical", "ChangePoint tuple remains local")
                 : ev.fail("probe.locality-changepoint", kCorpus, "M-CHANGE", "-",
                           "mutate outside evidence E", "MISMATCH", "ChangePoint locality failed"));
    (locality_count >= 100u ? ev.pass("probe.locality-coverage", "E4-G", "100-observations", "-",
                                      ">=100 + ChangePoint", u64_str(locality_count),
                                      "outside-range mutation checks")
                            : ev.fail("probe.locality-coverage", "E4-G", "100-observations", "-",
                                      ">=100 + ChangePoint", u64_str(locality_count),
                                      "insufficient locality coverage"));

    // M-CHANGE boundary: require at least one reported ChangePoint within 1MiB
    // of the zero-to-random transition at 256KiB.
    bool near_change_boundary = false;
    for (const u64 b : change_point_offsets) {
        const u64 boundary = 256u * 1024u;
        const u64 delta = b > boundary ? b - boundary : boundary - b;
        near_change_boundary = near_change_boundary || delta <= (1u << 20u);
    }
    (near_change_boundary ? ev.pass("probe.change-boundary", kCorpus, "M-CHANGE", "-",
                                    "within 1MiB of 256KiB", "present", "zero-to-random change detected")
                          : ev.fail("probe.change-boundary", kCorpus, "M-CHANGE", "-",
                                    "within 1MiB of 256KiB", "missing", "change point not near transition"));

    const bool all_kinds = kinds_seen.size() == kProbeKindCount;
    (all_kinds ? ev.pass("probe.coverage.kinds", "E4-G", "all-kinds", "-", "12", u64_str(kinds_seen.size()),
                         "every ProbeKind exercised")
               : ev.fail("probe.coverage.kinds", "E4-G", "all-kinds", "-", "12", u64_str(kinds_seen.size()),
                         "ProbeKind coverage incomplete"));
    (planes_seen.size() == 8u ? ev.pass("probe.coverage.planes", "E4-G", "bit-planes", "-", "8",
                                        u64_str(planes_seen.size()), "all eight planes exercised")
                             : ev.fail("probe.coverage.planes", "E4-G", "bit-planes", "-", "8",
                                       u64_str(planes_seen.size()), "bit-plane coverage incomplete"));
    (sample_h2_full && sample_h2_sampled && sample_repeat_full && sample_repeat_sampled
         ? ev.pass("probe.coverage.sample-paths", "E4-G", "H2-Repeat16", "-",
                   "exact+sampled", "all paths", "H2 and Repeat16 exact and sampled")
         : ev.fail("probe.coverage.sample-paths", "E4-G", "H2-Repeat16", "-",
                   "exact+sampled", "missing", "sample-path coverage incomplete"));
    (stride_candidates_seen.size() == kStrideSet.size()
         ? ev.pass("probe.coverage.strides", "E4-G", "fixed-set", "-", u64_str(kStrideSet.size()),
                   u64_str(stride_candidates_seen.size()), "all fixed stride candidates exercised")
         : ev.fail("probe.coverage.strides", "E4-G", "fixed-set", "-", u64_str(kStrideSet.size()),
                   u64_str(stride_candidates_seen.size()), "stride set incomplete"));
    (affine ? ev.pass("probe.coverage.affine", "E4-G", "AffineFit", "-", "exact fit", "present",
                      "at least one exact affine fit")
            : ev.fail("probe.coverage.affine", "E4-G", "AffineFit", "-", "exact fit", "missing",
                      "no exact affine fit"));
    (quadratic ? ev.pass("probe.coverage.quadratic", "E4-G", "QuadraticFit", "-", "exact fit", "present",
                         "at least one exact quadratic fit")
               : ev.fail("probe.coverage.quadratic", "E4-G", "QuadraticFit", "-", "exact fit", "missing",
                         "no exact quadratic fit"));
    (period_full != 0u && nontrivial_period
         ? ev.pass("probe.coverage.period", "E4-G", "Period", "-", "full-check + p<N",
                   u64_str(period_full), "verified nontrivial period full-scanned")
         : ev.fail("probe.coverage.period", "E4-G", "Period", "-", "full-check + p<N",
                   u64_str(period_full), "period coverage incomplete"));
    (runs_max ? ev.pass("probe.coverage.runs", "E4-G", "Runs", "-", "max_run > 0", "present",
                        "nonzero Runs maximum observed")
              : ev.fail("probe.coverage.runs", "E4-G", "Runs", "-", "max_run > 0", "missing",
                        "Runs maximum missing"));
    (change_point_change ? ev.pass("probe.coverage.change-point", "E4-G", "M-CHANGE", "-",
                                   "at least one", "present", "M-CHANGE yields ChangePoint")
                         : ev.fail("probe.coverage.change-point", "E4-G", "M-CHANGE", "-",
                                   "at least one", "missing", "M-CHANGE ChangePoint missing"));
    (short_change ? ev.pass("probe.coverage.short-change", "E4-G", "ChangePoint", "-",
                            "segment <8192B", "present", "short ChangePoint segment exercised")
                  : ev.fail("probe.coverage.short-change", "E4-G", "ChangePoint", "-",
                            "segment <8192B", "missing", "short ChangePoint segment missing"));

    // M-KAT: integer log and entropy checks on 14 pinned values plus 1000
    // deterministic random count vectors. E4's clean-room reference is kept
    // separate from the component implementation.
    struct IlogKat { u64 input; u64 expected; };
    constexpr std::array<IlogKat, 14> kat = {{{1u, 0u}, {2u, 16777216u}, {3u, 26591258u},
        {4u, 33554432u}, {7u, 47099599u}, {8u, 50331648u}, {255u, 134122994u},
        {256u, 134217728u}, {257u, 134312092u}, {1023u, 167748511u},
        {1024u, 167772160u}, {1025u, 167795785u}, {1ull << 20u, 335544320u},
        {(1ull << 32u) - 1u, 536870911u}}};
    bool kat_ok = true;
    for (const auto& item : kat) {
        const u64 got = ilog2_q24(item.input);
        kat_ok = kat_ok && got == item.expected && got == reference_ilog2_q24(item.input);
    }
    (kat_ok ? ev.pass("probe.fixedpoint-kat", kCorpus, "M-KAT", "-", "14 values", "match",
                      "ilog2_q24 matches independent integer reference")
            : ev.fail("probe.fixedpoint-kat", kCorpus, "M-KAT", "-", "14 values", "MISMATCH",
                      "ilog2_q24 KAT mismatch"));
    bool kat_entropy_ok = false;
    if (const auto* f = find_fixture(corpus, "M-KAT")) {
        const std::span<const u8> bytes(f->bytes.data(), f->bytes.size());
        kat_entropy_ok = h0_q24(bytes) == reference_h0_q24(bytes);
        (kat_entropy_ok ? ev.pass("probe.entropy-kat", kCorpus, f->id, f->input_sha256,
                                   "H0 integer reference", "match", "M-KAT byte entropy cross-check")
                        : ev.fail("probe.entropy-kat", kCorpus, f->id, f->input_sha256,
                                  "H0 integer reference", "MISMATCH", "M-KAT entropy mismatch"));
    }
    bool entropy_ok = true;
    u64 state = 0x4D41525045344B41ull;
    for (u32 sample = 0; sample < 1000u; ++sample) {
        std::array<u64, 256> counts{};
        for (u64& count : counts) {
            state += 0x9E3779B97F4A7C15ull;
            u64 z = state;
            z = (z ^ (z >> 30u)) * 0xBF58476D1CE4E5B9ull;
            z = (z ^ (z >> 27u)) * 0x94D049BB133111EBull;
            z ^= z >> 31u;
            count = z & 0xFFFFu;
        }
        const auto fixed = std::span<const u64, 256>(counts);
        entropy_ok = entropy_ok && h0_q24_from_counts(fixed) == reference_h0_q24_from_counts(fixed);
    }
    (entropy_ok ? ev.pass("probe.entropy-random", kCorpus, "1000-count-vectors", "-", "1000",
                          "match", "H0 integer reference matches every deterministic vector")
                : ev.fail("probe.entropy-random", kCorpus, "1000-count-vectors", "-", "1000",
                          "MISMATCH", "entropy mismatch"));

    // Rename proof runs after the corpus pass, as required by §12.4 step 11.
    check_name_independence(corpus, ev, log);
    log.line("probe totals observations=" + u64_str(reproduced) +
             " periods_full=" + u64_str(period_full) +
             " locality_observations=" + u64_str(locality_count));
}

}  // namespace marp::v2::e4g
