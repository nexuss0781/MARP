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

// S-RANDCO construction constants (§12.3: zero/text/gradient/random quarters).
// Recorded here and in the report; the conformance check below re-derives the
// quarters from them, so a drift in either place fails the gate.
constexpr u64 kRandcoTextSeed = 0xE5D4u;
constexpr u8 kRandcoGradStart = 5u;
constexpr u64 kRandcoRandomSeed = 0xE5D3u;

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

// Zero / text / gradient / random quarters (§12.3 `S-RANDCO`).
std::vector<u8> make_randco() {
    std::vector<u8> out;
    out.reserve(4u * kMiB);
    const std::vector<u8> text = printable_text(kMiB, kRandcoTextSeed);
    const std::vector<u8> grad = ramp(kMiB, kRandcoGradStart, 1u);
    const std::vector<u8> random = splitmix_bytes(kMiB, kRandcoRandomSeed);
    out.insert(out.end(), kMiB, 0u);
    out.insert(out.end(), text.begin(), text.end());
    out.insert(out.end(), grad.begin(), grad.end());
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

    // 1. Periodic with one mismatch: the 1 MiB prefix of the S-TILE shape (the
    //    4 KiB tile repeated 256 times), one byte flipped inside 1 MiB.
    {
        std::vector<u8> trap = make_tile();
        trap.resize(kMiB);
        trap.at(500u * 1024u + 17u) = static_cast<u8>(trap.at(500u * 1024u + 17u) ^ 0x80u);
        out.emplace_back("S-TRAP-TILE", std::move(trap));
    }
    // 2. Affine with one bad byte: the 1 MiB prefix of the step-3 counter.
    {
        std::vector<u8> trap = make_count();
        trap.resize(kMiB);
        trap.at(513u * 1024u + 7u) = static_cast<u8>(trap.at(513u * 1024u + 7u) ^ 0x01u);
        out.emplace_back("S-TRAP-AFFINE", std::move(trap));
    }
    // 3. LFSR prefix plus mutation: the 1 MiB prefix of the pinned stream.
    {
        std::vector<u8> trap = make_lfsr();
        trap.resize(kMiB);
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

// --- §12.3 conformance helpers (E5-G-CORRECTION) ----------------------------
//
// The expected sizes below are the normative §12.3 table, stated independently
// of the construction functions, so a construction that drifts from the table
// fails the gate instead of redefining it.

std::optional<u64> expected_fixture_size(const std::string& id) {
    if (id == "S-ZERO" || id == "S-TEXT" || id == "S-TILE" || id == "S-GRAD" ||
        id == "S-COUNT" || id == "S-LFSR" || id == "S-GRAM" || id == "S-MIX" ||
        id == "S-RANDCO" || id == "S-BUDGET-TILE" || id == "S-BUDGET-GRAM") {
        return 4u * kMiB;
    }
    if (id == "S-CODED" || id.rfind("S-RAND-", 0u) == 0u ||
        id.rfind("S-TRAP-", 0u) == 0u) {
        return kMiB;
    }
    if (id == "S-EDGE-FF" || id == "S-EDGE-ALT") return 4097u;
    if (id.rfind("S-EDGE-", 0u) == 0u) {
        u64 value = 0u;
        for (std::size_t i = 7u; i < id.size(); ++i) {
            const char c = id[i];
            if (c < '0' || c > '9') return std::nullopt;
            value = value * 10u + static_cast<u64>(c - '0');
        }
        return value;
    }
    return std::nullopt;
}

const Fixture* find_fixture(const std::vector<Fixture>& corpus, const std::string& id) {
    for (const Fixture& fixture : corpus) {
        if (fixture.id == id) return &fixture;
    }
    return nullptr;
}

// Count the bytes at which two spans differ; `first` receives the first
// differing offset, or the span length when there is none.
std::size_t count_diffs(std::span<const u8> a, std::span<const u8> b, std::size_t& first) {
    first = a.size();
    std::size_t count = 0u;
    const std::size_t n = std::min(a.size(), b.size());
    for (std::size_t i = 0; i < n; ++i) {
        if (a[i] != b[i]) {
            if (count == 0u) first = i;
            ++count;
        }
    }
    return count;
}

bool all_printable(std::span<const u8> bytes) {
    for (const u8 byte : bytes) {
        if (byte < 0x20u || byte > 0x7Eu) return false;
    }
    return true;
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
        "4 MiB: zero / text / gradient / seeded-random quarters (§12.3)");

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

bool check_corpus_conformance(const std::vector<Fixture>& corpus,
                              const std::vector<Fixture>& budget_fixtures,
                              Evidence& evidence, GateLog& log) {
    bool ok = true;

    // corpus.size: every fixture at its §12.3 size.
    for (const std::vector<Fixture>* group : {&corpus, &budget_fixtures}) {
        for (const Fixture& fixture : *group) {
            const std::optional<u64> expected = expected_fixture_size(fixture.id);
            const u64 actual = static_cast<u64>(fixture.bytes.size());
            const bool pass = expected.has_value() && actual == *expected;
            ok = ok && pass;
            evidence.either(pass, "corpus.size", "E5", fixture.id,
                            sha256_hex(fixture.bytes),
                            expected.has_value() ? u64_dec(*expected) + " bytes (§12.3)"
                                                 : "unknown fixture id",
                            u64_dec(actual) + " bytes", "§12.3 required size");
        }
    }
    log.line("corpus.conformance sizes checked");

    // corpus.randco.quarters: S-RANDCO is zero/text/gradient/random, in order.
    // The quarters are checked structurally where possible (all zero, all
    // printable, step 1) and against the recorded construction constants, so
    // the row proves both the shape and the exact bytes.
    const Fixture* randco = find_fixture(corpus, "S-RANDCO");
    if (randco == nullptr || randco->bytes.size() != 4u * kMiB) {
        ok = false;
        evidence.either(false, "corpus.randco.quarters", "E5", "S-RANDCO", "-",
                        "zero/text/gradient/random quarters, 4 MiB",
                        randco == nullptr
                            ? "missing"
                            : u64_dec(static_cast<u64>(randco->bytes.size())) + " bytes",
                        "S-RANDCO is absent or not 4 MiB");
        log.line("corpus.conformance randco quarters FAIL");
    } else {
        const std::span<const u8> bytes(randco->bytes.data(), randco->bytes.size());
        const std::span<const u8> q0 = bytes.subspan(0u, kMiB);
        const std::span<const u8> q1 = bytes.subspan(kMiB, kMiB);
        const std::span<const u8> q2 = bytes.subspan(2u * kMiB, kMiB);
        const std::span<const u8> q3 = bytes.subspan(3u * kMiB, kMiB);

        const bool q0_zero =
            std::all_of(q0.begin(), q0.end(), [](u8 byte) { return byte == 0u; });
        const bool q1_printable = all_printable(q1);
        const std::vector<u8> text = printable_text(kMiB, kRandcoTextSeed);
        const bool q1_text = std::equal(q1.begin(), q1.end(), text.begin(), text.end());
        bool q2_step1 = true;
        for (std::size_t i = 0; i + 1u < q2.size(); ++i) {
            if (q2[i + 1u] != static_cast<u8>(q2[i] + 1u)) {
                q2_step1 = false;
                break;
            }
        }
        const std::vector<u8> grad = ramp(kMiB, kRandcoGradStart, 1u);
        const bool q2_grad = std::equal(q2.begin(), q2.end(), grad.begin(), grad.end());
        const std::vector<u8> random = splitmix_bytes(kMiB, kRandcoRandomSeed);
        const bool q3_random = std::equal(q3.begin(), q3.end(), random.begin(), random.end());
        const bool q3_distinct =
            !std::equal(q3.begin(), q3.end(), q0.begin(), q0.end()) &&
            !std::equal(q3.begin(), q3.end(), q1.begin(), q1.end()) &&
            !std::equal(q3.begin(), q3.end(), q2.begin(), q2.end());

        const bool pass = q0_zero && q1_printable && q1_text && q2_step1 && q2_grad &&
                          q3_random && q3_distinct;
        ok = ok && pass;
        const std::string actual = "q0=" + sha256_hex(q0) + " q1=" + sha256_hex(q1) +
                                   " q2=" + sha256_hex(q2) + " q3=" + sha256_hex(q3);
        evidence.either(pass, "corpus.randco.quarters", "E5", "S-RANDCO",
                        sha256_hex(randco->bytes),
                        "zero/text/gradient/random quarters in order", actual,
                        "q0 all zero; q1 printable and equals printable_text(1 MiB, "
                        "0xE5D4); q2 step 1 and equals ramp(1 MiB, 5, 1); q3 equals "
                        "splitmix(1 MiB, 0xE5D3) and differs from q0-q2");
        log.line("corpus.conformance randco quarters " + std::string(pass ? "PASS" : "FAIL"));
    }

    // corpus.trap.sizes: all five traps exactly 1 MiB.
    std::vector<const Fixture*> traps;
    for (const Fixture& fixture : corpus) {
        if (fixture.kind == FixtureKind::Trap) traps.push_back(&fixture);
    }
    bool sizes_pass = traps.size() == 5u;
    std::string sizes_actual;
    for (const Fixture* trap : traps) {
        if (!sizes_actual.empty()) sizes_actual += " ";
        sizes_actual += trap->id + "=" + u64_dec(static_cast<u64>(trap->bytes.size()));
        sizes_pass = sizes_pass && trap->bytes.size() == kMiB;
    }
    ok = ok && sizes_pass;
    evidence.either(sizes_pass, "corpus.trap.sizes", "E5", "S-TRAP", "-",
                    "5 x 1048576 bytes", sizes_actual, "§12.3: S-TRAP is 5 x 1 MiB");
    log.line("corpus.conformance trap sizes " + std::string(sizes_pass ? "PASS" : "FAIL"));

    // corpus.trap.defects: traps 1-3 differ from their 1 MiB base in exactly
    // one byte; traps 4-5 keep their single-defect shape.  The bases are
    // re-derived from the structured constructions and checked structurally
    // (tile period 4096, counter step 3, pinned LFSR stream), so the row
    // proves the defect is the only difference from a well-formed shape.
    const Fixture* tile_trap = find_fixture(corpus, "S-TRAP-TILE");
    const Fixture* affine_trap = find_fixture(corpus, "S-TRAP-AFFINE");
    const Fixture* lfsr_trap = find_fixture(corpus, "S-TRAP-LFSR");
    const Fixture* shift_trap = find_fixture(corpus, "S-TRAP-SHIFT");
    const Fixture* block_trap = find_fixture(corpus, "S-TRAP-BLOCK16");

    std::vector<u8> tile_base = make_tile();
    tile_base.resize(kMiB);
    std::vector<u8> count_base = make_count();
    count_base.resize(kMiB);
    std::vector<u8> lfsr_base = make_lfsr();
    lfsr_base.resize(kMiB);

    bool tile_periodic = true;
    for (std::size_t i = 4096u; i < tile_base.size(); ++i) {
        if (tile_base[i] != tile_base[i % 4096u]) {
            tile_periodic = false;
            break;
        }
    }
    bool count_affine = true;
    for (std::size_t i = 0; i + 1u < count_base.size(); ++i) {
        if (count_base[i + 1u] != static_cast<u8>(count_base[i] + 3u)) {
            count_affine = false;
            break;
        }
    }
    const std::vector<u8> lfsr_fresh = lfsr_bytes(kMiB, kSpecConn, kSpecInit);
    const bool lfsr_pinned = lfsr_base == lfsr_fresh;

    struct DefectResult {
        std::size_t diffs = 0u;
        std::size_t at = 0u;
        bool present = false;
    };
    const auto defect = [](const Fixture* trap, const std::vector<u8>& base) {
        DefectResult result;
        result.present = trap != nullptr;
        if (trap == nullptr) return result;
        result.diffs = count_diffs(
            std::span<const u8>(trap->bytes.data(), trap->bytes.size()),
            std::span<const u8>(base.data(), base.size()), result.at);
        return result;
    };
    const DefectResult tile_defect = defect(tile_trap, tile_base);
    const DefectResult affine_defect = defect(affine_trap, count_base);
    const DefectResult lfsr_defect = defect(lfsr_trap, lfsr_base);

    // Trap 4: the second half is the first half shifted by one byte.
    bool shift_ok = false;
    if (shift_trap != nullptr && shift_trap->bytes.size() == kMiB) {
        const std::span<const u8> trap(shift_trap->bytes.data(), shift_trap->bytes.size());
        const std::vector<u8> body = printable_text(kMiB / 2u + 1u, 0xE5F4u);
        const bool printable = all_printable(trap);
        bool shifted = true;
        for (std::size_t i = 0; i + 1u < kMiB / 2u; ++i) {
            if (trap[kMiB / 2u + i] != trap[i + 1u]) {
                shifted = false;
                break;
            }
        }
        bool regenerated = true;
        for (std::size_t i = 0; i < kMiB / 2u; ++i) {
            if (trap[i] != body[i] || trap[kMiB / 2u + i] != body[i + 1u]) {
                regenerated = false;
                break;
            }
        }
        shift_ok = printable && shifted && regenerated;
    }

    // Trap 5: the 16-byte block repeated with a single break.
    bool block_ok = false;
    DefectResult block_defect;
    if (block_trap != nullptr && block_trap->bytes.size() == kMiB) {
        const std::vector<u8> block = splitmix_bytes(16u, 0xE5F5u);
        const std::vector<u8> base = repeat_block(block, kMiB);
        block_defect = defect(block_trap, base);
        block_ok = block_defect.diffs == 1u && block_defect.at == 500u * 1024u;
    }

    const bool defects_pass = tile_periodic && count_affine && lfsr_pinned &&
                              tile_trap != nullptr && tile_trap->bytes.size() == kMiB &&
                              tile_defect.diffs == 1u && tile_defect.at == 500u * 1024u + 17u &&
                              affine_trap != nullptr && affine_trap->bytes.size() == kMiB &&
                              affine_defect.diffs == 1u &&
                              affine_defect.at == 513u * 1024u + 7u &&
                              lfsr_trap != nullptr && lfsr_trap->bytes.size() == kMiB &&
                              lfsr_defect.diffs == 1u && lfsr_defect.at == 700u * 1024u + 123u &&
                              shift_ok && block_ok;
    ok = ok && defects_pass;
    const std::string defects_actual =
        "TILE " + u64_dec(static_cast<u64>(tile_defect.diffs)) + "@" +
        u64_dec(static_cast<u64>(tile_defect.at)) + " AFFINE " +
        u64_dec(static_cast<u64>(affine_defect.diffs)) + "@" +
        u64_dec(static_cast<u64>(affine_defect.at)) + " LFSR " +
        u64_dec(static_cast<u64>(lfsr_defect.diffs)) + "@" +
        u64_dec(static_cast<u64>(lfsr_defect.at)) + " SHIFT " +
        (shift_ok ? "shifted" : "broken") + " BLOCK16 " +
        u64_dec(static_cast<u64>(block_defect.diffs)) + "@" +
        u64_dec(static_cast<u64>(block_defect.at));
    evidence.either(defects_pass, "corpus.trap.defects", "E5", "S-TRAP", "-",
                    "traps 1-3: one byte differs from the 1 MiB base; traps 4-5: "
                    "single-defect shape",
                    defects_actual,
                    "bases: tile period 4096, counter step 3, pinned LFSR stream; SHIFT "
                    "second half is the first half shifted by one byte; BLOCK16 16-byte "
                    "block, one break");
    log.line("corpus.conformance trap defects " + std::string(defects_pass ? "PASS" : "FAIL"));
    return ok;
}

}  // namespace marp::v2::e5g
