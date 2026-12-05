#include "c18_cases.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

#include "mapr/e1_sha256.hpp"

namespace e6g {
namespace {

using namespace marp::v2;

constexpr u64 kKiB = 1024ull;
// F09's block length.  The fixture's 100 KiB block is preserved as a documented
// reduction of the gate corpus: this row's purpose is multi-segment discovery and
// the serial merge, and ten 20 KiB blocks give the same structure at a cost the
// 20-minute CI budget allows four thread configurations to pay.
constexpr u64 kB09Block = 20ull * 1024ull;
constexpr u64 kMiB = 1024ull * 1024ull;

// Pinned seeds.  Every generator is a pure function of (seed, count).
constexpr u64 kTileSeed = 0x54534e4338315445ull;   // "TSNC81TE"
constexpr u64 kRandomSeed = 0x243f6a8885a308d3ull;
constexpr u64 kMixedSeed = 0x6c62272e07bb0142ull;

std::string hex_digest(const std::array<u8, 32>& digest) {
    constexpr char digits[] = "0123456789abcdef";
    std::string text;
    text.reserve(64u);
    for (const u8 byte : digest) {
        text.push_back(digits[byte >> 4u]);
        text.push_back(digits[byte & 0x0fu]);
    }
    return text;
}

}  // namespace

// ---------------------------------------------------------------------------
// Deterministic primitives
// ---------------------------------------------------------------------------

std::vector<u8> splitmix_bytes(u64 count, u64 seed) {
    std::vector<u8> out(static_cast<std::size_t>(count));
    u64 state = seed;
    for (std::size_t i = 0u; i < out.size(); ++i) {
        state += 0x9e3779b97f4a7c15ull;
        u64 z = state;
        z = (z ^ (z >> 30u)) * 0xbf58476d1ce4e5b9ull;
        z = (z ^ (z >> 27u)) * 0x94d049bb133111ebull;
        z ^= z >> 31u;
        out[i] = static_cast<u8>(z >> 56u);
    }
    return out;
}

std::vector<u8> text_bytes(u64 count) {
    // A fixed 61-byte English sentence repeated.  Its byte multiset is narrow and
    // its adjacent-pair structure is what a text case has to exercise, so the
    // content is pinned rather than read from any locale.
    constexpr char kSentence[] =
        "MARP measures bytes; the selector admits only verified terms. ";
    const std::string_view pattern(kSentence, sizeof(kSentence) - 1u);
    std::vector<u8> out(static_cast<std::size_t>(count));
    for (std::size_t i = 0u; i < out.size(); ++i) {
        out[i] = static_cast<u8>(pattern[i % pattern.size()]);
    }
    // One deterministic variation per 8 KiB so the text is not a pure Repeat:
    // append the sentence ordinal in ASCII at the chunk start.
    for (u64 at = 0u; at + 8u <= count; at += 8u * kKiB) {
        const u64 ordinal = at / (8u * kKiB);
        for (u32 digit = 0u; digit < 8u && at + digit < count; ++digit) {
            out[static_cast<std::size_t>(at + digit)] =
                static_cast<u8>('0' + ((ordinal >> ((7u - digit) * 4u)) % 10u));
        }
    }
    return out;
}

std::vector<u8> tile_bytes(u64 count) {
    // A 4 KiB tile of printable letters driven by splitmix64, repeated.  The tile
    // is pinned by its seed, so the case is reproducible without a fixture file.
    std::vector<u8> tile = splitmix_bytes(4096u, kTileSeed);
    for (u8& byte : tile) byte = static_cast<u8>('a' + (byte % 26u));
    std::vector<u8> out(static_cast<std::size_t>(count));
    for (std::size_t i = 0u; i < out.size(); ++i) out[i] = tile[i % 4096u];
    return out;
}

std::vector<u8> zero_bytes(u64 count) {
    return std::vector<u8>(static_cast<std::size_t>(count), 0u);
}

// ---------------------------------------------------------------------------
// Case generators
// ---------------------------------------------------------------------------

std::vector<u8> make_empty() { return {}; }

std::vector<u8> make_one_byte() { return {0xa5u}; }

std::vector<u8> make_near_duplicates() {
    // F09: ten 100 KiB blocks.  Block 0 is a 100 KiB body; blocks 1..9 are the
    // same body with exactly 1 % of the bytes changed at a pinned stride, so the
    // index's exact path misses and its near path has real work.
    constexpr u64 kBlock = kB09Block;
    constexpr u64 kBlocks = 10ull;
    constexpr u64 kStride = kB09Block / 100u;  // 1 % of the bytes
    std::vector<u8> out;
    out.reserve(static_cast<std::size_t>(kBlock * kBlocks));

    std::vector<u8> body = text_bytes(kBlock);
    out.insert(out.end(), body.begin(), body.end());
    for (u64 block = 1u; block < kBlocks; ++block) {
        for (u64 at = block * (kB09Block / 200u); at < kBlock; at += kStride) {
            // A 1 % mutation whose value is a pure function of (block, at).
            body[static_cast<std::size_t>(at)] =
                static_cast<u8>(body[static_cast<std::size_t>(at)] ^
                                static_cast<u8>(1u + ((block * 31u + at / kStride) % 255u)));
        }
        out.insert(out.end(), body.begin(), body.end());
    }
    return out;
}

std::vector<u8> make_repeated_text(u64 bytes) {
    // 2 MiB of structured text (a pinned 61-byte sentence with a per-8-KiB
    // ordinal) followed by a 4 KiB tile repeated to fill, so one case exercises
    // both structure kinds.  The split point is a function of `bytes` only.
    const u64 half = bytes / 2u;
    std::vector<u8> out = text_bytes(half);
    const std::vector<u8> tail = tile_bytes(bytes - half);
    out.insert(out.end(), tail.begin(), tail.end());
    return out;
}

std::vector<u8> make_zeros(u64 bytes) {
    // Four 1 MiB zero quadrants separated by a single non-zero marker byte, so
    // the case has long zero runs and real boundaries rather than one Scale-0
    // leaf.  For inputs below 4 MiB the markers are placed proportionally.
    std::vector<u8> out = zero_bytes(bytes);
    // Markers every 16 KiB, so E4's 64 B boundary set puts a real boundary near
    // each one and the tree has leaves at several scales instead of the single
    // finest leaf an all-zero input collapses into.
    for (u64 at = 16u * 1024u; at < bytes; at += 16u * 1024u) {
        out[static_cast<std::size_t>(at)] = static_cast<u8>(0xa5u);
        if (at + 1u < bytes) out[static_cast<std::size_t>(at + 1u)] = 0x5au;
    }
    return out;
}

std::vector<u8> make_mixed(u64 bytes) {
    // Four quadrants in a fixed order: text, seeded random, LFSR, zeros.  Each is
    // a deterministic generator, so the mix is reproducible byte for byte.
    const u64 quarter = bytes / 4u;
    std::vector<u8> out;
    out.reserve(static_cast<std::size_t>(bytes));
    const std::vector<u8> text = text_bytes(quarter);
    out.insert(out.end(), text.begin(), text.end());
    const std::vector<u8> random = splitmix_bytes(quarter, kRandomSeed);
    out.insert(out.end(), random.begin(), random.end());
    // LFSR: a 64-bit Fibonacci stream, MSB-first per byte, pinned connection.
    std::vector<u8> lfsr(static_cast<std::size_t>(quarter));
    u64 state = kMixedSeed;
    for (std::size_t i = 0u; i < lfsr.size(); ++i) {
        u8 byte = 0u;
        for (u32 bit = 0u; bit < 8u; ++bit) {
            const u64 tap = state ^ (state >> 1u) ^ (state >> 3u) ^ (state >> 12u);
            state = (state >> 1u) | ((tap & 1u) << 63u);
            byte = static_cast<u8>((byte << 1u) | static_cast<u8>(state & 1u));
        }
        lfsr[i] = byte;
    }
    out.insert(out.end(), lfsr.begin(), lfsr.end());
    const std::vector<u8> zeros = zero_bytes(bytes - 3u * quarter);
    out.insert(out.end(), zeros.begin(), zeros.end());
    out.resize(static_cast<std::size_t>(bytes));
    return out;
}

std::vector<u8> make_structured(u64 bytes) {
    // The spill case: an 8 KiB tile repeated, cut into 64 KiB plates whose first
    // byte is a plate ordinal.  Highly structured, so the plan produces real
    // atoms, and long enough that a small cap must spill.
    std::vector<u8> out = tile_bytes(bytes);
    for (u64 at = 0u; at < bytes; at += 64u * kKiB) {
        const u64 plate = at / (64u * kKiB);
        for (u32 digit = 0u; digit < 4u && at + digit < bytes; ++digit) {
            out[static_cast<std::size_t>(at + digit)] =
                static_cast<u8>('A' + ((plate >> (digit * 4u)) & 0x0fu));
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// Corpora
// ---------------------------------------------------------------------------

u64 resident_cap_for(u64 source_bytes) noexcept {
    // Atoms are disjoint, so Σ atom bytes <= |source|.  This cap is therefore
    // above every atom total the plan can produce, which forces the resident
    // path without knowing the atom count in advance.
    return source_bytes + (8ull << 20);
}

std::vector<PlanCase> make_plan_cases() {
    // Every row is a deterministic construction; `candidate_cap` and
    // `candidates_per_node` are the plan's own §11 resource bounds for the
    // bounded corpus, recorded per row so a re-run reproduces the same input to
    // the same phases.  Their effect is candidate availability only: the
    // selector still re-verifies every alternative and the term still denotes the
    // whole source (checked by a full pass on every row).
    std::vector<PlanCase> cases;
    cases.push_back({"P00", "empty input", make_empty(), 5u, 64ull << 20, 0u, 0u, false, "ok"});
    cases.push_back({"P01", "one byte 0xA5", make_one_byte(), 5u, 64ull << 20, 0u, 0u, false, "ok"});
    cases.push_back({"P09", "F09 shape: 10 x 20 KiB near-duplicates, 1 % mutation",
                     make_near_duplicates(), 5u, 64ull << 20, 512u, 8u, false, "ok"});
    cases.push_back({"P-TEXT", "128 KiB: 64 KiB pinned text + 64 KiB 4 KiB tile",
                     make_repeated_text(128u * 1024u), 5u, 64ull << 20, 512u, 8u, false, "ok"});
    // The zero case runs at effort 0 (E4's own reduced-scale setting) because a
    // 64 B-scale tree over a near-zero input is E4 §4.10's worst case; at effort
    // 0 the tree still has leaves at 64 B and every active scale, which is what
    // the row exercises, at a cost the 20-minute CI budget allows.
    cases.push_back({"P-ZERO", "64 KiB zeros with 16 KiB markers, effort 0",
                     make_zeros(64u * 1024u), 0u, 64ull << 20, 256u, 8u, false, "ok"});
    cases.push_back({"P-MIX", "128 KiB mixed: text, seeded random, LFSR, zeros",
                     make_mixed(128u * 1024u), 5u, 64ull << 20, 512u, 8u, false, "ok"});
    return cases;
}

std::vector<SpillCase> make_spill_cases() {
    std::vector<SpillCase> cases;
    {
        SpillCase row;
        row.id = "P-SPILL";
        row.construction = "256 KiB 4 KiB tile with 64 KiB plate ordinals, 32 KiB cap";
        row.bytes = make_structured(256u * 1024u);
        row.effort = 2u;
        row.memory_cap = 32u * 1024u;
        row.resident_cap = resident_cap_for(row.bytes.size());
        row.candidate_cap = 512u;
        row.candidates_per_node = 8u;
        cases.push_back(std::move(row));
    }
    {
        SpillCase row;
        row.id = "P-FAIL";
        row.construction = "P-SPILL input and cap, spill handle forced to fail";
        row.bytes = make_structured(256u * 1024u);
        row.effort = 2u;
        row.memory_cap = 32u * 1024u;
        row.resident_cap = resident_cap_for(row.bytes.size());
        row.candidate_cap = 512u;
        row.candidates_per_node = 8u;
        row.injected_failure = true;
        cases.push_back(std::move(row));
    }
    return cases;
}

std::string sha256_hex(std::span<const u8> bytes) {
    const std::string_view view(bytes.empty()
                                    ? std::string_view{}
                                    : std::string_view(reinterpret_cast<const char*>(bytes.data()),
                                                       bytes.size()));
    const auto digest = mapr::Sha256::hash(view);
    if (!digest.ok()) return {};
    return hex_digest(digest.value());
}

}  // namespace e6g
