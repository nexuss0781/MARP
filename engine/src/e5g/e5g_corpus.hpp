// e5g_corpus.hpp — E5-G structure corpus (§12.3).
//
// The corpus is generated deterministically from fixed seeds and pinned
// constants; nothing is read from disk, the clock, the environment, or a random
// device.  Every fixture's exact bytes are hashed with the frozen E1 SHA-256 and
// recorded in `specs_and_reports/v2/corpus/E5/corpus.tsv` (id, length, SHA-256).
//
// Corpus identities and their construction are recorded for the report in
// REPORT/E5/E5-GATE-REPORT.md §3.  One reading of §12.3 is applied and named
// there:
//
//   C2  Every fixture is also *measured*: it is segmented by the frozen E4
//       implementation and the segment tree's 1 MiB-scale frontier becomes the
//       region list `discover()` searches.  That is how ≥ 99.9 % structural
//       coverage is reachable on a 4 MiB input from regions of bounded size: the
//       regions still partition the whole fixture, every byte of the fixture
//       appears in some region, and the union in §4.5 is over the fixture's
//       offsets.  A tree that reaches no 1 MiB node (the degenerate fixtures)
//       falls back to the finest 64 KiB-or-smaller frontier, and `S-EDGE` searches
//       the whole (few-byte) fixture as one region.
//
// The corpus itself is §12.3-conformant by construction and the gate proves it
// (`check_corpus_conformance` below): `S-RANDCO` is zero/text/gradient/random
// quarters and `S-TRAP` is five 1 MiB fixtures.  The earlier C1 reading
// (zero/gradient/counter/random) was superseded by the E5-G-CORRECTION: the
// §12.3 table is normative and the corpus now matches it exactly.
#ifndef MARP_V2_E5G_CORPUS_HPP
#define MARP_V2_E5G_CORPUS_HPP

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "e5g_common.hpp"

namespace marp::v2::e5g {

// What kind of fixture this is.  Drives the coverage requirement and the
// trap/budget treatment of §12.3.
enum class FixtureKind : u8 {
    Structured = 0,   // §4.5 structural coverage >= 99.9 % is required
    Uncovered = 1,    // zero false candidates only (§12.3 last paragraph)
    Trap = 2,         // adversarial near-miss; zero false candidates
    Edge = 3,         // tiny / degenerate; zero false candidates
    Budget = 4,       // forced tiny ledger; termination and verification only
};

[[nodiscard]] const char* fixture_kind_name(FixtureKind kind) noexcept;

struct Fixture {
    std::string id;               // e.g. `S-ZERO`, `S-TRAP-1`, `S-EDGE-4096`
    std::string family;           // the §12.3 row, e.g. `S-TRAP`
    FixtureKind kind = FixtureKind::Structured;
    std::vector<u8> bytes;        // the fixture itself
    std::string note;             // construction record for the log

    // The regions `discover()` searches: the E4 segment tree's frontier at the
    // 1 MiB scale (C2), or the whole fixture when no such node exists.
    std::vector<Segment> regions;
    u8 frontier_level = 0u;       // the tree level the frontier came from
};

// The full §12.3 corpus, in a fixed order.
[[nodiscard]] std::vector<Fixture> build_corpus();

// Fixtures whose structural coverage is required (§12.3: "The structured
// families are S-ZERO, S-TEXT, S-TILE, S-GRAD, S-COUNT, S-LFSR, S-GRAM,
// S-MIX").
[[nodiscard]] bool requires_coverage(const Fixture& fixture) noexcept;

// §12.3 corpus conformance checks (E5-G-CORRECTION): emits `corpus.size`,
// `corpus.randco.quarters`, `corpus.trap.sizes`, and `corpus.trap.defects`
// rows into `evidence`.
[[nodiscard]] bool check_corpus_conformance(
    const std::vector<Fixture>& corpus,
    const std::vector<Fixture>& budget_fixtures,
    Evidence& evidence,
    GateLog& log);

}  // namespace marp::v2::e5g

#endif  // MARP_V2_E5G_CORPUS_HPP
