// e5g_corpus.cpp — E5-G structure corpus (§12.3).
//
// Generated deterministically; see e5g_corpus.hpp for the readings C1/C2.

#include "e5g_corpus.hpp"

#include <algorithm>
#include <cstddef>
#include <string>
#include <utility>
#include <vector>

#include "mapr/e4/e4_measure.hpp"
#include "mapr/e4/e4_segment.hpp"

namespace marp::v2::e5g {
namespace {

constexpr std::size_t kMiB = 1u << 20u;
constexpr std::size_t kKiB = 1u << 10u;

constexpr u64 kSpecConn = 0xB8u;   // SPECS-V2 §3.5 polynomial x^8+x^6+x^5+x^4+1
constexpr u64 kSpecInit = 0xA5u;

// --- S-ZERO / S-TEXT / S-TILE / S-GRAD / S-COUNT / S-LFSR / S-GRAM / S-MIX ----

std::vector<u8> make_zero() { return zeros(4u * kMiB); }

std::vector<u8> make_text() {
    const std::vector<u8> block = printable_text(64u * kKiB, 0xE5u);
    return repeat_block(block, 4u * kMiB);
}

std::vector<u8> make_tile() {
    // A 4 KiB tile that is neither periodic at a smaller scale nor an LFSR
    // stream, so it exercises the periodic-tile generator rather than falling
    // through to a degenerate family.
    std::vector<u8> tile = splitmix_bytes(4u * kKiB, 0xE5A1u);
    return repeat_block(tile, 4u * kMiB);
}

std::vector<u8> make_grad() { return ramp(4u * kMiB, 0u, 1u); }

std::vector<u8> make_count() { return ramp(4u * kMiB, 7u, 3u); }

std::vector<u8> make_lfsr() { return lfsr_bytes(4u * kMiB, kSpecConn, kSpecInit); }

// Nested 4 KiB base -> 1 MiB unit, one mutation per MiB (§12.3).
std::vector<u8> make_gram() {
    const std::vector<u8> base = splitmix_bytes(4u * kKiB, 0xE5B2u);
    const std::vector<u8> unit = repeat_block(base, kMiB);
    std::vector<u8> out = repeat_block(unit, 4u * kMiB);
    for (std::size_t m = 0; m < 4u; ++m) {
        const std::size_t at = m * kMiB + 4097u * (m + 1u);
        out.at(at) = static_cast<u8>(out.at(at) ^ 0x5Au);
    }
    return out;
}

// Zero / text / gradient / counter quarters (§12.3).
std::vector<u8> make_mix() {
    std::vector<u8> out;
    out.reserve(4u * kMiB);
    const std::vector<u8> text = printable_text(kMiB, 0xE5C3u);
    const std::vector<u8> grad = ramp(kMiB, 0u, 1u);
    const std::vector<u8> counter = ramp(kMiB, 3u, 7u);
    out.insert(out.end(), kMiB, 0u);
    out.insert(out.end(), text.begin(), text.end());
    out.insert(out.end(), grad.begin(), grad.end());
    out.insert(out.end(), counter.begin(), counter.end());
    return out;
}

// --- uncovered families ------------------------------------------------------

// Ten seeded 1 MiB random fixtures (§12.3 `S-RAND`).
std::vector<std::pair<std::string, std::vector<u8>>> make_rand() {
    std::vector<std::pair<std::string, std::vector<u8>>> out;
    out.reserve(10u);
    for (u64 index = 0; index < 10u; ++index) {
        const std::string id = "S-RAND-" + std::to_string(index);
        out.emplace_back(id, splitmix_bytes(kMiB, 0xE5D000u + index * 0x9E37u));
    }
    return out;
}

// Already entropy-coded bytes: a 1 MiB deterministic byte string whose byte
// histogram is exactly uniform (every one of the 256 values occurs 4096 times).
// This is "compressed output" in the only sense that is measurable from the
// bytes alone: order-0 entropy is maximal and no phrase, transform, or generator
// of the closed catalogue describes it.  Recorded as reading C3 in the report.
std::vector<u8> make_coded() {
    std::vector<u8> out;
    out.reserve(kMiB);
    for (unsigned round = 0; round < 4u; ++round) {
        for (unsigned value = 0; value < 256u; ++value) {
            out.push_back(static_cast<u8>(value));
        }
    }
    // Interleave deterministically rather than leaving a plain ramp: a repeating
    // 1024-byte permutation of 0..255, repeated 1024 times.
    std::vector<u8> block(1024u);
    SplitMix64 rng(0xE5D1u);
    for (std::size_t i = 0; i < 256u; ++i) block[i] = static_cast<u8>(i);
    for (std::size_t i = 255u; i > 0u; --i) {
        const std::size_t j = static_cast<std::size_t>(rng.next() % (i + 1u));
        std::swap(block[i], block[j]);
    }
    out.assign(block.begin(), block.end());
    std::vector<u8> coded = repeat_block(block, kMiB);
    // Perturb 1 byte per 1024-byte block so the 1024-byte period is broken: the
    // fixture is not a plain tile, which is the point of "already coded".
    SplitMix64 perturb(0xE5D2u);
    for (std::size_t i = 0; i < coded.size(); i += 1024u) {
        coded[i] = static_cast<u8>(coded[i] ^ perturb.next_byte());
    }
    return coded;
}

// Zero / gradient / counter / random quarters (§12.3 `S-RANDCO`), reading C1.
std::vector<u8> make_randco() {
    std::vector<u8> out;
    out.reserve(4u * kMiB);
    const std::vector<u8> grad = ramp(kMiB, 5u, 1u);
    const std::vector<u8> counter = ramp(kMiB, 9u, 11u);
    const std::vector<u8> random = splitmix_bytes(kMiB, 0xE5D3u);
    out.insert(out.end(), kMiB, 0u);
    out.insert(out.end(), grad.begin(), grad.end());
    out.insert(out.end(), counter.begin(), counter.end());
    out.insert(out.end(), random.begin(), random.end());
    return out;
}

// --- S-EDGE ------------------------------------------------------------------

std::vector<std::pair<std::string, std::vector<u8>>> make_edge() {
    std::vector<std::pair<std::string, std::vector<u8>>> out;
    const std::size_t lengths[] = {0u, 1u, 2u, 3u, 7u, 63u, 64u, 65u, 4095u, 4096u, 4097u};
    for (const std::size_t length : lengths) {
        // A deterministic non-degenerate body: printable text, so a sized edge
        // fixture is not automatically one of the structured families.
        out.emplace_back("S-EDGE-" + std::to_string(length), printable_text(length, 0xE5E0u));
    }
    out.emplace_back("S-EDGE-FF", std::vector<u8>(4097u, 0xFFu));
    std::vector<u8> alternating(4097u);
    for (std::size_t i = 0; i < alternating.size(); ++i) {
        alternating[i] = (i & 1u) != 0u ? 0xFFu : 0x00u;
    }
    out.emplace_back("S-EDGE-ALT", std::move(alternating));
    return out;
}

// --- S-TRAP ------------------------------------------------------------------
//
// Five adversarial near-misses (§12.3): each one is a corpus shape with exactly
// one defect, so a proposal that assumes the shape must be rejected by the §4.2
// expansion check rather than by a heuristic.

std::vector<std::pair<std::string, std::vector<u8>>> make_traps() {
    std::vector<std::pair<std::string, std::vector<u8>>> out;

    // 1. Periodic with one mismatch (the 4 KiB tile of S-TILE).
    {
        std::vector<u8> trap = make_tile();
        trap.at(999u * 1024u + 17u) = static_cast<u8>(trap.at(999u * 1024u + 17u) ^ 0x80u);
        out.emplace_back("S-TRAP-TILE", std::move(trap));
    }
    // 2. Affine with one bad byte (the step-3 counter of S-COUNT).
    {
        std::vector<u8> trap = make_count();
        trap.at(513u * 1024u + 7u) = static_cast<u8>(trap.at(513u * 1024u + 7u) ^ 0x01u);
        out.emplace_back("S-TRAP-AFFINE", std::move(trap));
    }
    // 3. LFSR prefix plus mutation (the pinned stream).
    {
        std::vector<u8> trap = make_lfsr();
        trap.at(700u * 1024u + 123u) = static_cast<u8>(trap.at(700u * 1024u + 123u) ^ 0x10u);
        out.emplace_back("S-TRAP-LFSR", std::move(trap));
    }
    // 4. Near-duplicate shifted by one byte: a gradient body whose second half is
    //    the first half shifted by one byte.
    {
        std::vector<u8> trap(1u * kMiB, 0u);
        const std::vector<u8> body = printable_text(kMiB / 2u + 1u, 0xE5F4u);
        for (std::size_t i = 0; i < kMiB / 2u; ++i) trap[i] = body[i];
        for (std::size_t i = 0; i < kMiB / 2u; ++i) trap[kMiB / 2u + i] = body[i + 1u];
        out.emplace_back("S-TRAP-SHIFT", std::move(trap));
    }
    // 5. Repeated 16-byte block with a single break.
    {
        const std::vector<u8> block = splitmix_bytes(16u, 0xE5F5u);
        std::vector<u8> trap = repeat_block(block, 1u * kMiB);
        trap.at(500u * 1024u) = static_cast<u8>(trap.at(500u * 1024u) ^ 0xFFu);
        out.emplace_back("S-TRAP-BLOCK16", std::move(trap));
    }
    return out;
}

// --- region selection (reading C2) -------------------------------------------
//
// Regions are a *refinement* of the frozen E4 segmentation: every region lies
// inside exactly one E4 leaf and the regions partition the fixture.  A leaf
// larger than `kPlate` is split on a `kPlate` grid; adjacent leaves are merged
// up to `kPlate`.
//
// Why the refinement: `discover()` pays a fixed seed cost per source, and the
// §4.3 ledger is run-wide, so one 4 MiB source makes a single fixture cost
// minutes.  The plate size is not a measurement decision — E4 already fixed the
// leaves; it only groups leaves into search units.  Reading C2 in the report
// states this, and the evidence row `corpus.regions` shows the partition.
constexpr std::size_t kPlate = 64u * 1024u;

std::vector<Segment> make_regions(std::span<const u8> bytes, u8& level_out) {
    level_out = 0u;
    const u64 total = static_cast<u64>(bytes.size());
    if (total == 0u) {
        std::vector<Segment> empty_fixture;
        empty_fixture.push_back(Segment{BigInt(0u), BigInt(0u), 0u, 0u});
        return empty_fixture;
    }

    // The E4 leaves, in offset order.
    std::vector<Segment> leaves;
    {
        SpanSource source(bytes);
        const auto provenance_result = provenance(source, Policy{5});
        if (provenance_result.ok()) {
            std::vector<Segment> tree;
            const auto measured = segment(source, provenance_result.value(), Policy{5}, &tree);
            if (measured.ok()) leaves = measured.value();
        }
    }

    // Atoms: the intersections of the leaf grid with the kPlate grid.
    std::vector<u64> cuts;
    cuts.push_back(0u);
    cuts.push_back(total);
    for (u64 at = static_cast<u64>(kPlate); at < total; at += static_cast<u64>(kPlate)) {
        cuts.push_back(at);
    }
    if (!leaves.empty()) {
        level_out = leaves.front().level;
        for (const Segment& leaf : leaves) {
            const auto begin = leaf.begin.to_u64_checked();
            const auto end = leaf.end.to_u64_checked();
            if (!begin.has_value() || !end.has_value()) continue;
            cuts.push_back(std::min<u64>(*begin, total));
            cuts.push_back(std::min<u64>(*end, total));
        }
    }
    std::sort(cuts.begin(), cuts.end());
    cuts.erase(std::unique(cuts.begin(), cuts.end()), cuts.end());

    // Merge consecutive atoms greedily, never exceeding kPlate.
    std::vector<Segment> regions;
    u64 begin = cuts.front();
    u64 end = begin;
    for (std::size_t i = 1; i < cuts.size(); ++i) {
        const u64 next = cuts[i];
        if (next <= begin) continue;
        if (next - begin <= static_cast<u64>(kPlate)) {
            end = next;
        } else {
            regions.push_back(Segment{BigInt(begin), BigInt(end), 0u, 0u});
            begin = end;
            end = next;
        }
    }
    if (end > begin) regions.push_back(Segment{BigInt(begin), BigInt(end), 0u, 0u});
    // A trailing atom smaller than the previous region may leave `end == begin`;
    // the loop above always extends `end` to the last cut, so only the zero-size
    // fixture can reach here without a region.
    if (regions.empty()) regions.push_back(Segment{BigInt(0u), BigInt(total), 0u, 0u});
    return regions;
}

}  // namespace

const char* fixture_kind_name(FixtureKind kind) noexcept {
    switch (kind) {
        case FixtureKind::Structured: return "structured";
        case FixtureKind::Uncovered: return "uncovered";
        case FixtureKind::Trap: return "trap";
        case FixtureKind::Edge: return "edge";
        case FixtureKind::Budget: return "budget";
    }
    return "unknown";
}

bool requires_coverage(const Fixture& fixture) noexcept {
    return fixture.kind == FixtureKind::Structured;
}

std::vector<Fixture> build_corpus() {
    std::vector<Fixture> corpus;

    auto add = [&corpus](std::string id, std::string family, FixtureKind kind,
                         std::vector<u8> bytes, std::string note) {
        Fixture fixture;
        fixture.id = std::move(id);
        fixture.family = std::move(family);
        fixture.kind = kind;
        fixture.bytes = std::move(bytes);
        fixture.note = std::move(note);
        corpus.push_back(std::move(fixture));
    };

    add("S-ZERO", "S-ZERO", FixtureKind::Structured, make_zero(), "4 MiB zeros");
    add("S-TEXT", "S-TEXT", FixtureKind::Structured, make_text(),
        "4 MiB, a 64 KiB printable-text block repeated 64 times");
    add("S-TILE", "S-TILE", FixtureKind::Structured, make_tile(),
        "4 MiB, a 4 KiB fixed-seed tile repeated 1024 times");
    add("S-GRAD", "S-GRAD", FixtureKind::Structured, make_grad(),
        "4 MiB, affine start 0 step 1");
    add("S-COUNT", "S-COUNT", FixtureKind::Structured, make_count(),
        "4 MiB, affine start 7 step 3");
    add("S-LFSR", "S-LFSR", FixtureKind::Structured, make_lfsr(),
        "4 MiB of the pinned SPECS-V2 §3.5 stream (conn 0xB8, init 0xA5)");
    add("S-GRAM", "S-GRAM", FixtureKind::Structured, make_gram(),
        "4 MiB nested 4 KiB base -> 1 MiB unit, one mutation per MiB");
    add("S-MIX", "S-MIX", FixtureKind::Structured, make_mix(),
        "4 MiB: zero / text / gradient / counter quarters");

    for (auto& [id, bytes] : make_rand()) {
        add(id, "S-RAND", FixtureKind::Uncovered, std::move(bytes),
            "1 MiB seeded random (splitmix64)");
    }
    add("S-CODED", "S-CODED", FixtureKind::Uncovered, make_coded(),
        "1 MiB already entropy-coded: a seeded 256-value permutation per KiB, "
        "one perturbation per KiB (reading C3)");
    add("S-RANDCO", "S-RANDCO", FixtureKind::Uncovered, make_randco(),
        "4 MiB: zero / gradient / counter / seeded-random quarters (reading C1)");

    for (auto& [id, bytes] : make_edge()) {
        add(id, "S-EDGE", FixtureKind::Edge, std::move(bytes),
            "S-EDGE length/degenerate case");
    }
    for (auto& [id, bytes] : make_traps()) {
        add(id, "S-TRAP", FixtureKind::Trap, std::move(bytes),
            "adversarial near-miss: exactly one defect against a corpus shape");
    }

    // Regions (reading C2).  Computed for every fixture, including the traps,
    // so a trap is searched with exactly the same region policy as its
    // well-formed sibling.
    for (Fixture& fixture : corpus) {
        u8 level = 0u;
        fixture.regions = make_regions(
            std::span<const u8>(fixture.bytes.data(), fixture.bytes.size()), level);
        fixture.frontier_level = level;
    }
    return corpus;
}

}  // namespace marp::v2::e5g
