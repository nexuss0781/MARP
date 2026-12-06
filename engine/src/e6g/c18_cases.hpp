// MARP v2 — E6 SELECT — C18 PLAN gate corpus.
//
// Every case is a deterministic construction: a fixed rule over fixed constants,
// with no clock, environment, address, or random device in it.  The gate records
// each case's exact construction and SHA-256 in `corpus/E6/plan.tsv`.
#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "mapr/e4/e4_measure.hpp"

namespace e6g {

using marp::v2::u32;
using marp::v2::u64;
using marp::v2::u8;

// One gate case.
struct PlanCase {
    std::string id;
    std::string construction;      // exact, human-readable construction rule
    std::vector<u8> bytes;
    u8 effort = 5;
    u64 memory_cap = 64ull << 20;  // atom-store cap for this row
    u64 candidate_cap = 0;         // 0 = the effort default
    u64 candidates_per_node = 0;   // 0 = admit every candidate
    bool force_spill_failure = false;  // the injected-failure row
    std::string expectation;       // "ok" or "Io"
};

// STAGE A: the pipeline + determinism corpus (P00, P01, P09, P-TEXT, P-ZERO,
// P-MIX).  Every row runs four times (1, 1, 4, 4 threads) and must produce four
// byte-identical serializations.
[[nodiscard]] std::vector<PlanCase> make_plan_cases();

// STAGE B: the spill corpus (P-SPILL and P-FAIL).  Each input is planned twice
// with the same cap — once resident and once forced to spill — and the two
// results must be byte-identical.
struct SpillCase {
    std::string id;
    std::string construction;
    std::vector<u8> bytes;
    u8 effort = 5;
    u64 memory_cap = 0;   // the forcing cap (small)
    u64 resident_cap = 0; // a cap large enough to keep every payload in RAM
    u64 candidate_cap = 0;
    u64 candidates_per_node = 0;
    bool injected_failure = false;
};
[[nodiscard]] std::vector<SpillCase> make_spill_cases();

// A cap that puts `bytes` in the resident path: twice Σ atom bytes would be
// ideal, but a plan does not know its atom total before it runs, so the resident
// rows use the pipeline default and a cap above the source length, which bounds
// Σ atom bytes (atoms are disjoint).  Exposed so the gate states it explicitly.
[[nodiscard]] u64 resident_cap_for(u64 source_bytes) noexcept;

// The individual generators, exposed so a unit test can pin the bytes.
[[nodiscard]] std::vector<u8> make_empty();
[[nodiscard]] std::vector<u8> make_one_byte();
[[nodiscard]] std::vector<u8> make_near_duplicates();   // F09: 10 x 100 KiB, 1 %
[[nodiscard]] std::vector<u8> make_repeated_text(u64 bytes);
[[nodiscard]] std::vector<u8> make_zeros(u64 bytes);
[[nodiscard]] std::vector<u8> make_mixed(u64 bytes);
[[nodiscard]] std::vector<u8> make_structured(u64 bytes);

// Deterministic primitives behind the generators (splitmix64 and an xorshift
// stream), exposed so a test can reproduce a case byte for byte.
[[nodiscard]] std::vector<u8> splitmix_bytes(u64 count, u64 seed);
[[nodiscard]] std::vector<u8> text_bytes(u64 count);
[[nodiscard]] std::vector<u8> tile_bytes(u64 count);
[[nodiscard]] std::vector<u8> zero_bytes(u64 count);

[[nodiscard]] std::string sha256_hex(std::span<const u8> bytes);

}  // namespace e6g
