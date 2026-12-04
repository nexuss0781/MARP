// e4g_large.cpp — E4-G-LARGE-INPUT-CORRECTION deterministic large-input proof.
// Run from engine/: ./bin/e4g_large --root ..
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "mapr/e4/e4_measure.hpp"
#include "mapr/e4/e4_segment.hpp"

namespace marp::v2::e4g {
namespace {

class ZeroSource final : public Source {
public:
    explicit ZeroSource(u64 length) noexcept : length_(length) {}

    [[nodiscard]] BigInt size() const noexcept override { return BigInt(length_); }

    [[nodiscard]] MeasureCode read(const BigInt& off, std::span<u8> dst) const noexcept override {
        const std::optional<u64> o = off.to_u64_checked();
        if (!o.has_value()) return MeasureCode::Io;
        if (*o > length_ || static_cast<u64>(dst.size()) > length_ - *o) return MeasureCode::Io;
        if (!dst.empty()) std::memset(dst.data(), 0, dst.size());
        return MeasureCode::Ok;
    }

private:
    u64 length_;
};

bool write_log(const std::filesystem::path& path, const std::vector<std::string>& lines) {
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    const auto tmp = path.string() + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        for (const auto& line : lines) {
            out << line << '\n';
        }
        out.flush();
        if (!out) return false;
    }
    std::filesystem::rename(tmp, path, ec);
    return !ec;
}

bool leaves_partition_exact(std::span<const Segment> leaves, u64 length, u8 expected_level) {
    if (leaves.empty()) return false;
    u64 expect = 0u;
    for (const Segment& seg : leaves) {
        if (seg.level != expected_level) return false;
        const std::optional<u64> b = seg.begin.to_u64_checked();
        const std::optional<u64> e = seg.end.to_u64_checked();
        if (!b.has_value() || !e.has_value()) return false;
        if (*b != expect || *b >= *e) return false;
        expect = *e;
    }
    return expect == length;
}

bool leaves_match_boundaries(std::span<const Segment> leaves, std::span<const u64> boundaries) {
    if (boundaries.size() != leaves.size() + 1u) return false;
    for (std::size_t i = 0; i < leaves.size(); ++i) {
        const std::optional<u64> b = leaves[i].begin.to_u64_checked();
        const std::optional<u64> e = leaves[i].end.to_u64_checked();
        if (!b.has_value() || !e.has_value()) return false;
        if (*b != boundaries[i] || *e != boundaries[i + 1u]) return false;
    }
    return true;
}

// Independent §4.6.1 inequality evaluator for effort 5 (A = {0..10}),
// so the 4 GiB base derivation check is not circular with `base_level()`.
std::optional<u8> independent_base_e5(u64 length) noexcept {
    if (length <= kLargeInputThreshold) return static_cast<u8>(0u);
    __extension__ typedef unsigned __int128 u128;
    auto leaves_for = [&](u32 k) noexcept -> u128 {
        const u128 t = static_cast<u128>(kScales[k]);
        return static_cast<u128>(4u) * ((static_cast<u128>(length) + t - 1u) / t);
    };
    const u128 cp = static_cast<u128>(length) / static_cast<u128>(2048u) + static_cast<u128>(18u);
    for (u32 k = 0; k < kScaleCount; ++k) {
        const u128 l = leaves_for(k);
        const u128 b = l + cp;
        u128 n = 0u;
        for (u32 j = k; j < kScaleCount; ++j) n += leaves_for(j) + 2u;
        if (l <= kMaxLeaves && b <= kMaxBoundaries && n <= kMaxTreeNodes) {
            return static_cast<u8>(k);
        }
    }
    return std::nullopt;
}

}  // namespace
}  // namespace marp::v2::e4g

int main(int argc, char** argv) {
    using namespace marp::v2;
    using namespace marp::v2::e4g;

    std::filesystem::path root = "..";
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "--root" && i + 1 < argc) {
            root = argv[++i];
        } else {
            std::cerr << "usage: e4g_large [--root REPO]\n";
            return 2;
        }
    }

    constexpr u64 k64MiB = 64ull << 20u;
    constexpr u64 k65MiB = 65ull << 20u;
    constexpr u64 k1GiB = 1ull << 30u;
    constexpr u64 k4GiB = 4ull << 30u;
    constexpr u64 k100GiB = 100ull << 30u;

    std::vector<std::string> log;
    bool all_ok = true;
    auto record = [&](const std::string& check, bool ok, const std::string& detail) {
        all_ok = all_ok && ok;
        log.push_back(check + " verdict=" + (ok ? "PASS" : "FAIL") + " " + detail);
    };

    log.push_back("MARP v2 E4-G-large adaptive finest scale proof; format=1; deterministic");

    // 1. Pure base(L) derivations from the §4.6 inequalities.
    {
        const auto b64 = base_level(k64MiB, 5u);
        record("base.64MiB.e5", b64.ok() && b64.value() == 0u,
               "length=67108864 base=" + std::to_string(b64.ok() ? b64.value() : 255u) +
                   " scale=" + std::to_string(b64.ok() ? kScales[b64.value()] : 0u));

        const auto b65 = base_level(k65MiB, 5u);
        record("base.65MiB.e5", b65.ok() && b65.value() == 6u,
               "length=68157440 base=" + std::to_string(b65.ok() ? b65.value() : 255u) +
                   " scale=" + std::to_string(b65.ok() ? kScales[b65.value()] : 0u));

        const auto b1g = base_level(k1GiB, 5u);
        record("base.1GiB.e5", b1g.ok() && b1g.value() == 7u,
               "length=1073741824 base=" + std::to_string(b1g.ok() ? b1g.value() : 255u) +
                   " scale=" + std::to_string(b1g.ok() ? kScales[b1g.value()] : 0u));

        const auto b4g_indep = independent_base_e5(k4GiB);
        const auto b4g = base_level(k4GiB, 5u);
        record("base.4GiB.e5",
               b4g_indep.has_value() && *b4g_indep == 8u && b4g.ok() && b4g.value() == *b4g_indep,
               "length=4294967296 base=" + std::to_string(b4g_indep.value_or(255u)) +
                   " scale=" + std::to_string(b4g_indep.has_value() ? kScales[*b4g_indep] : 0u));

        const auto b1g_e0 = base_level(k1GiB, 0u);
        record("base.1GiB.e0.clamp", b1g_e0.ok() && b1g_e0.value() == 6u,
               "length=1073741824 base=" + std::to_string(b1g_e0.ok() ? b1g_e0.value() : 255u) +
                   " scale=" + std::to_string(b1g_e0.ok() ? kScales[b1g_e0.value()] : 0u));

        const auto b100g = base_level(k100GiB, 5u);
        record("base.100GiB.e5.limit", !b100g.ok() && b100g.code() == MeasureCode::Limit,
               "length=107374182400 code=Limit");
    }

    // 2. Streaming 1 GiB zero source: provenance + segment at threads=1 and threads=4.
    ZeroSource zero_1gib(k1GiB);
    const Policy policy_e5{5u};
    const auto prov_e5 = provenance(zero_1gib, policy_e5);
    record("provenance.1GiB.e5", prov_e5.ok() && prov_e5.value().length == BigInt(k1GiB),
           "length=1073741824");

    if (prov_e5.ok()) {
        std::vector<Segment> tree1;
        std::vector<Segment> tree4;
        const auto seg1 = segment(zero_1gib, prov_e5.value(), policy_e5, &tree1);
        const auto seg4 = segment_parallel(zero_1gib, prov_e5.value(), policy_e5, 4u, &tree4);

        record("segment.1GiB.e5.t1", seg1.ok(),
               "leaves=" + std::to_string(seg1.ok() ? seg1.value().size() : 0u) +
                   " nodes=" + std::to_string(tree1.size()));
        record("segment.1GiB.e5.t4", seg4.ok(),
               "leaves=" + std::to_string(seg4.ok() ? seg4.value().size() : 0u) +
                   " nodes=" + std::to_string(tree4.size()));

        if (seg1.ok() && seg4.ok()) {
            const bool tree_eq = tree_text(tree1) == tree_text(tree4);
            const bool leaf_eq = tree_text(seg1.value()) == tree_text(seg4.value());
            record("determinism.1GiB.e5.t1_vs_t4", tree_eq && leaf_eq,
                   "tree_identical=" + std::string(tree_eq ? "true" : "false") +
                       " leaves_identical=" + std::string(leaf_eq ? "true" : "false"));

            const bool part_ok = leaves_partition_exact(seg1.value(), k1GiB, 7u);
            record("partition.1GiB.e5", part_ok,
                   "level=7 leaves=" + std::to_string(seg1.value().size()));

            const bool cap_ok = seg1.value().size() <= kMaxLeaves;
            record("leaf_cap.1GiB.e5", cap_ok,
                   "leaves=" + std::to_string(seg1.value().size()) +
                       " max_leaves=" + std::to_string(kMaxLeaves));

            const auto b7 = boundaries_for_scale(zero_1gib, kScales[7]);
            const bool b7_ok = b7.ok() && leaves_match_boundaries(seg1.value(), b7.value());
            record("boundaries.1GiB.scale7", b7_ok,
                   "scale=1048576 boundaries=" +
                       std::to_string(b7.ok() ? b7.value().size() : 0u));
        }
    }

    // 3. Low-effort clamping on 1 GiB zeros (effort 0 -> single-leaf tree at level 6).
    const Policy policy_e0{0u};
    const auto prov_e0 = provenance(zero_1gib, policy_e0);
    if (prov_e0.ok()) {
        std::vector<Segment> tree_e0_1;
        std::vector<Segment> tree_e0_4;
        const auto seg_e0_1 = segment(zero_1gib, prov_e0.value(), policy_e0, &tree_e0_1);
        const auto seg_e0_4 =
            segment_parallel(zero_1gib, prov_e0.value(), policy_e0, 4u, &tree_e0_4);
        const bool ok_e0 = seg_e0_1.ok() && seg_e0_4.ok() && seg_e0_1.value().size() == 1u &&
                           tree_e0_1.size() == 1u &&
                           leaves_partition_exact(seg_e0_1.value(), k1GiB, 6u) &&
                           tree_text(tree_e0_1) == tree_text(tree_e0_4);
        record("segment.1GiB.e0.clamp", ok_e0,
               "level=6 leaves=" + std::to_string(seg_e0_1.ok() ? seg_e0_1.value().size() : 0u) +
                   " nodes=" + std::to_string(tree_e0_1.size()));
    } else {
        record("segment.1GiB.e0.clamp", false, "provenance_failed");
    }

    log.push_back(std::string("result=") + (all_ok ? "PASS" : "FAIL"));

    const auto log_path = root / "specs_and_reports/v2/logs/E4-G-large.log";
    if (!write_log(log_path, log)) {
        std::cerr << "failed to write " << log_path << '\n';
        return 2;
    }
    std::cout << "E4-G-large " << (all_ok ? "PASS" : "FAIL") << "; checks=" << (log.size() - 2u)
              << '\n';
    return all_ok ? 0 : 1;
}
