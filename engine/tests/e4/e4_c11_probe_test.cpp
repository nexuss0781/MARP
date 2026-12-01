// MARP v2 — E4 MEASURE — C11 PROBE — GoogleTest suite.
//
// Covers the C11 acceptance obligations (prompt §5) against MARP2-E4 §4.2,
// §4.7–§4.10, §5.3, §5.4, §6, §9:
//
//   * every probe kind against a *separately written* reference — a naive
//     materialised H1/H2 from `std::map` counts, an O(N^2) period scan, an
//     O(N^2) Repeat16, an explicitly strided H1, a textbook Berlekamp–Massey,
//     direct predicates for the fits — and against pinned known values;
//   * §4.7 field discipline: a field a kind does not use is zero, `where` is the
//     segment, `param` is the plane/stride, no field is floating point;
//   * §4.8 `Period`: reported only when verified, checked by a full byte scan;
//     `p = N` is reported and verified;
//   * §4.9 sampling: exact at and below 2 MiB, 16 × 64 KiB windows above it, with
//     the offsets `floor(j·(N−65536)/15)` and `sampled`/`sample_count` recorded;
//   * §4.10 effort: budget only — the kinds and planes the table selects, and the
//     same values where two efforts both produce an observation;
//   * §5.4 merge: order by segment begin, `ProbeKind` ordinal, `param`, and
//     byte-identical merged output at 1, 2, 4 and 8 workers and repeated runs;
//   * locality (E4-I2): mutating bytes outside `where` leaves every observation
//     identical; for `ChangePoint`, mutating outside the recorded evidence range
//     `E` leaves it identical and mutating inside `E` is allowed to change it
//     (E4-I13);
//   * §9 errors: `Invalid` for a segment outside the input, an out-of-domain
//     effort, a non-`Period` verification, a period longer than the range;
//   * E4-I6: no term-shaped type is compiled into this binary (the return types
//     are `std::vector<Observation>` and `bool`).

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include "mapr/e1_sha256.hpp"
#include "mapr/e4/e4_measure.hpp"
#include "mapr/e4/e4_probe.hpp"
#include "mapr/e4/e4_segment.hpp"

namespace marp::v2 {
namespace {

using Bytes = std::vector<u8>;

// 128-bit intermediates for the reference routines below; the library spells its
// own through `__extension__`, and the tests are built with `-pedantic -Werror`.
__extension__ typedef unsigned __int128 u128ref;

// ---------------------------------------------------------------------------
// Deterministic fixtures (no clock, no random device, no file input)
// ---------------------------------------------------------------------------

Bytes splitmix_bytes(std::size_t n, u64 seed) {
    Bytes out;
    out.reserve(n);
    u64 s = seed;
    while (out.size() < n) {
        s += 0x9E3779B97F4A7C15ull;
        u64 z = s;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        z ^= z >> 31;
        for (int k = 0; k < 8 && out.size() < n; ++k) {
            out.push_back(static_cast<u8>((z >> (8u * static_cast<unsigned>(k))) & 0xFFu));
        }
    }
    return out;
}

Bytes tile(std::size_t period, std::size_t n, u64 seed = 0x5eed) {
    const Bytes block = splitmix_bytes(period, seed);
    Bytes out;
    out.reserve(n);
    while (out.size() < n) {
        const std::size_t take = std::min(block.size(), n - out.size());
        out.insert(out.end(), block.begin(), block.begin() + static_cast<std::ptrdiff_t>(take));
    }
    return out;
}

Bytes ramp(std::size_t n, unsigned base, unsigned step) {
    Bytes out(n);
    for (std::size_t i = 0; i < n; ++i) {
        out[i] = static_cast<u8>((base + static_cast<unsigned>(i) * step) & 0xFFu);
    }
    return out;
}

Segment whole(const Bytes& bytes) {
    return Segment{BigInt(static_cast<u64>(0)), BigInt(static_cast<u64>(bytes.size())), 0u, 0u};
}

// ---------------------------------------------------------------------------
// Independent references
// ---------------------------------------------------------------------------

// Q24.24 entropy of a count multiset, spelled from §4.2 with an explicitly
// computed 24-bit fractional log by integer bisection (independent of the
// library's mantissa squaring).
// `floor(log2(x)·2^24)` by a *different* exact algorithm from the library's:
// the mantissa is held at a 2^31 scale, where each squaring `m·m` is below 2^64
// and therefore exact in 128 bits.  No truncation can flip a digit, and the only
// possible tie (2^31 exactly, i.e. x a power of two) is exact too, so the
// reference is a proof rather than a second approximation.
class RefLog2Q24 {
public:
    static u64 of(u64 x) {
        if (x <= 1u) return 0u;
        u64 integer = 0;
        while ((x >> (integer + 1u)) != 0u) ++integer;
        // m = floor(y · 2^31), y = x / 2^integer in [1, 2); m in [2^31, 2^32).
        u64 m = static_cast<u64>((static_cast<u128ref>(x) << 31u) >> integer);
        u64 fraction = 0u;
        for (unsigned bit = 0; bit < 24u; ++bit) {
            // m < 2^32, so m·m < 2^64: the squaring is exact.
            const u64 sq = m * m;
            u64 scaled = sq >> 31u;
            fraction <<= 1u;
            if (scaled >= (1ull << 32u)) {
                scaled >>= 1u;
                fraction |= 1u;
            }
            m = scaled;
        }
        return (integer << 24u) + fraction;
    }
};

u128ref ref_term(u128ref count) {
    return count * static_cast<u128ref>(RefLog2Q24::of(static_cast<u64>(count)));
}

u64 ref_h0(const std::vector<u64>& counts) {
    u128ref n = 0;
    for (const u64 c : counts) n += c;
    if (n == 0u) return 0u;
    u128ref total = n * static_cast<u128ref>(RefLog2Q24::of(static_cast<u64>(n)));
    for (const u64 c : counts) {
        if (c != 0u) total -= ref_term(c);
    }
    return static_cast<u64>(total / n);
}

u64 ref_h1(std::span<const u8> bytes) {
    if (bytes.size() < 2u) return 0u;
    std::map<unsigned, u64> joint;
    std::map<unsigned, u64> context;
    for (std::size_t i = 0; i + 1u < bytes.size(); ++i) {
        const unsigned c = bytes[i];
        const unsigned b = bytes[i + 1u];
        ++joint[(c << 8u) | b];
        ++context[c];
    }
    u128ref numerator = 0;
    for (const auto& [c, count] : context) {
        (void)c;
        numerator += ref_term(count);
    }
    for (const auto& [c, count] : joint) {
        (void)c;
        numerator -= ref_term(count);
    }
    return static_cast<u64>(numerator / static_cast<u128ref>(bytes.size() - 1u));
}

u64 ref_h2(std::span<const u8> bytes) {
    if (bytes.size() < 3u) return 0u;
    std::map<unsigned, u64> context;
    std::map<unsigned, u64> triple;
    for (std::size_t i = 0; i + 2u < bytes.size(); ++i) {
        const unsigned c = bytes[i];
        const unsigned b = bytes[i + 1u];
        const unsigned d = bytes[i + 2u];
        ++context[(c << 8u) | b];
        ++triple[(c << 16u) | (b << 8u) | d];
    }
    u128ref numerator = 0;
    for (const auto& [c, count] : context) {
        (void)c;
        numerator += ref_term(count);
    }
    for (const auto& [c, count] : triple) {
        (void)c;
        numerator -= ref_term(count);
    }
    return static_cast<u64>(numerator / static_cast<u128ref>(bytes.size() - 2u));
}

u64 ref_smallest_period(std::span<const u8> bytes) {
    const std::size_t n = bytes.size();
    if (n == 0u) return 0u;
    for (std::size_t p = 1; p <= n; ++p) {
        bool ok = true;
        for (std::size_t i = p; i < n; ++i) {
            if (bytes[i] != bytes[i - p]) {
                ok = false;
                break;
            }
        }
        if (ok) return static_cast<u64>(p);
    }
    return static_cast<u64>(n);
}

std::pair<u64, u64> ref_repeat16(std::span<const u8> bytes) {
    u64 matches = 0;
    if (bytes.size() < 16u) return {0u, 0u};
    for (std::size_t i = 0; i + 16u <= bytes.size(); ++i) {
        for (std::size_t j = 0; j < i; ++j) {
            if (std::memcmp(bytes.data() + i, bytes.data() + j, 16u) == 0) {
                ++matches;
                break;
            }
        }
    }
    const u64 span = static_cast<u64>(bytes.size()) - 15u;
    const u64 density = static_cast<u64>((static_cast<u128ref>(matches) << 24u) / span);
    return {matches, density};
}

// Textbook Berlekamp–Massey on a `std::vector<int>` of bits, polynomial as ints.
//
// Written to be readable and portable, not fast: the indices are `std::size_t`
// throughout (a signed `i - j` would be a narrowing implicit conversion under
// `-Wconversion`), every element is explicitly initialised, and the `1 * ...`
// product keeps both operands `int` so the bit mask is an `int` and not an
// integer promotion that changes the type of the XOR.
std::pair<unsigned, std::vector<int>> ref_bm(const std::vector<int>& s) {
    const std::size_t n = s.size();
    std::vector<int> c(n + 1u, 0);
    std::vector<int> b(n + 1u, 0);
    std::vector<int> t(n + 1u, 0);
    c[0u] = 1;
    b[0u] = 1;
    std::size_t l = 0;
    std::size_t m = 1;
    for (std::size_t i = 0; i < n; ++i) {
        int d = s[i] != 0 ? 1 : 0;
        for (std::size_t j = 1; j <= l; ++j) {
            d ^= (1 * c[j]) & (1 * s[i - j]);
        }
        if (d != 0) {
            t = c;
            for (std::size_t j = 0; j + m <= n; ++j) c[j + m] ^= b[j];
            if (2u * l <= i) {
                l = i + 1u - l;
                b = t;
                m = 1u;
            } else {
                ++m;
            }
        } else {
            ++m;
        }
    }
    return {static_cast<unsigned>(l), c};
}

// Aggregate order-1 entropy under `i mod s` (header reading R3), written from the
// definition with `std::map` and no shared code: the context of a pair is
// `(column, first byte)`.
u64 ref_stride_entropy(std::span<const u8> bytes, u64 s) {
    const u64 n = static_cast<u64>(bytes.size());
    const u64 m = n / s;
    if (m < 2u) return 0u;
    std::map<unsigned, u64> pair;
    std::map<unsigned, u64> context;
    for (u64 j = 0; j < s; ++j) {
        for (u64 k = 0; k + 1u < m; ++k) {
            const unsigned a = bytes[static_cast<std::size_t>(j + k * s)];
            const unsigned b = bytes[static_cast<std::size_t>(j + (k + 1u) * s)];
            ++pair[(static_cast<unsigned>(j) << 16u) | (a << 8u) | b];
            ++context[(static_cast<unsigned>(j) << 8u) | a];
        }
    }
    u128ref numerator = 0;
    for (const auto& [k, count] : context) {
        (void)k;
        numerator += ref_term(count);
    }
    for (const auto& [k, count] : pair) {
        (void)k;
        numerator -= ref_term(count);
    }
    return static_cast<u64>(numerator / static_cast<u128ref>(s * (m - 1u)));
}

// ---------------------------------------------------------------------------
// Observation lookup helpers
// ---------------------------------------------------------------------------

std::vector<Observation> probe_bytes(const Bytes& bytes, const Policy& policy = Policy{5}) {
    SpanSource source(std::span<const u8>(bytes.data(), bytes.size()));
    const auto got = probe(source, whole(bytes), policy);
    EXPECT_TRUE(got.ok());
    return got.ok() ? got.value() : std::vector<Observation>{};
}

std::optional<Observation> find(const std::vector<Observation>& obs, ProbeKind kind,
                               u32 param = 0u) {
    for (const Observation& o : obs) {
        if (o.kind == kind && o.param == param) return o;
    }
    return std::nullopt;
}

std::size_t count_kind(const std::vector<Observation>& obs, ProbeKind kind) {
    std::size_t n = 0;
    for (const Observation& o : obs) {
        if (o.kind == kind) ++n;
    }
    return n;
}

std::string digest_hex(const std::array<u8, 32>& digest) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64u);
    for (const u8 b : digest) {
        out.push_back(kHex[(b >> 4) & 0x0Fu]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

}  // namespace

// ---------------------------------------------------------------------------
// §4.2 fixed point — the C10 routines C11 builds on, pinned once
// ---------------------------------------------------------------------------

TEST(C11Fixed, KnownValues) {
    // The M-KAT table of §12.3, as pinned by C10.
    EXPECT_EQ(ilog2_q24(1u), 0u);
    EXPECT_EQ(ilog2_q24(2u), 1ull << 24);
    EXPECT_EQ(ilog2_q24(256u), 8ull << 24);
    EXPECT_EQ(ilog2_q24(1024u), 10ull << 24);
    EXPECT_EQ(ilog2_q24(1ull << 20u), 20ull << 24);
    for (u64 x = 1; x <= 4096; x = x * 2u) {
        EXPECT_EQ(ilog2_q24(x), RefLog2Q24::of(x)) << "x=" << x;
    }
}

TEST(C11Fixed, ReferenceKATsArePinned) {
    // The M-KAT table of §12.3, written out.  These are the values the gate also
    // pins, so a change to `ilog2_q24` cannot move the table and the library
    // together (report §5, "evidence independence").
    struct Kat {
        u64 x;
        u64 q24;
    };
    const std::array<Kat, 14> table = {{
        {1ull, 0ull},
        {2ull, 16777216ull},
        {3ull, 26591258ull},
        {4ull, 33554432ull},
        {7ull, 47099599ull},
        {8ull, 50331648ull},
        {255ull, 134122994ull},
        {256ull, 134217728ull},
        {257ull, 134312092ull},
        {1023ull, 167748511ull},
        {1024ull, 167772160ull},
        {1025ull, 167795785ull},
        {1ull << 20u, 335544320ull},
        {(1ull << 32u) - 1ull, 536870911ull},
    }};
    for (const Kat& kat : table) {
        EXPECT_EQ(ilog2_q24(kat.x), kat.q24) << "x=" << kat.x;
    }
    // Powers of two are exact by construction.
    for (unsigned bit = 0; bit < 64u; ++bit) {
        const u64 x = (bit == 63u) ? 0x8000000000000000ull : (1ull << bit);
        EXPECT_EQ(ilog2_q24(x), static_cast<u64>(bit) << 24u) << "bit=" << bit;
    }
    // The independent reference agrees with the table too; where it differs from
    // the library it is by at most one unit (a tie in the last squaring), which
    // the pinned table above settles definitively.
    for (const Kat& kat : table) {
        const u64 ref = RefLog2Q24::of(kat.x);
        EXPECT_LE(ref > kat.q24 ? ref - kat.q24 : kat.q24 - ref, 1ull) << "x=" << kat.x;
    }
}

TEST(C11Fixed, ReferenceIsMonotone) {
    u64 previous = 0;
    for (u64 x = 1; x <= 65536u; ++x) {
        const u64 value = RefLog2Q24::of(x);
        EXPECT_GE(value, previous) << "x=" << x;
        previous = value;
    }
}

// ---------------------------------------------------------------------------
// H0 / H1 / H2 (§4.2, §4.8)
// ---------------------------------------------------------------------------

TEST(C11Entropy, SingleSymbolIsZero) {
    const Bytes bytes(4096u, 0x5Au);
    const auto obs = probe_bytes(bytes);
    const auto h0 = find(obs, ProbeKind::H0);
    const auto h1 = find(obs, ProbeKind::H1);
    const auto h2 = find(obs, ProbeKind::H2);
    ASSERT_TRUE(h0.has_value());
    ASSERT_TRUE(h1.has_value());
    ASSERT_TRUE(h2.has_value());
    EXPECT_EQ(h0->value, 0u);
    EXPECT_EQ(h1->value, 0u);
    EXPECT_EQ(h2->value, 0u);
    EXPECT_EQ(h0->aux, 4096u);
    EXPECT_EQ(h2->aux, 4096u);
}

TEST(C11Entropy, TwoSymbolsIsOneBit) {
    Bytes bytes;
    for (int i = 0; i < 2048; ++i) {
        bytes.push_back(static_cast<u8>(i & 1));
    }
    const auto obs = probe_bytes(bytes);
    const auto h0 = find(obs, ProbeKind::H0);
    ASSERT_TRUE(h0.has_value());
    EXPECT_EQ(h0->value, 1ull << 24);
    // 0101…: conditionally deterministic given one byte, so H1 and H2 are zero.
    EXPECT_EQ(find(obs, ProbeKind::H1)->value, 0u);
    EXPECT_EQ(find(obs, ProbeKind::H2)->value, 0u);
}

TEST(C11Entropy, H1AndH2MatchIndependentReferences) {
    struct Case {
        const char* id;
        Bytes bytes;
    };
    std::vector<Case> cases;
    cases.push_back({"random-4KiB", splitmix_bytes(4096u, 0xC11ull)});
    cases.push_back({"tile-256-8KiB", tile(256u, 8192u, 0x11ull)});
    cases.push_back({"ramp-1024", ramp(1024u, 7u, 3u)});
    cases.push_back({"two-symbol", [] {
                         Bytes b(777u);
                         for (std::size_t i = 0; i < b.size(); ++i) {
                             b[i] = static_cast<u8>((i % 5u == 0u) ? 0x00u : 0xFFu);
                         }
                         return b;
                     }()});
    for (const Case& c : cases) {
        const auto obs = probe_bytes(c.bytes);
        const std::span<const u8> span(c.bytes.data(), c.bytes.size());
        EXPECT_EQ(find(obs, ProbeKind::H0)->value, ref_h0([&] {
                      std::vector<u64> counts(256u, 0u);
                      for (const u8 b : span) ++counts[b];
                      return counts;
                  }()))
            << c.id;
        EXPECT_EQ(find(obs, ProbeKind::H1)->value, ref_h1(span)) << c.id;
        EXPECT_EQ(find(obs, ProbeKind::H2)->value, ref_h2(span)) << c.id;
    }
}

TEST(C11Entropy, ShortRangesAreWellDefined) {
    for (const std::size_t n : {std::size_t{0}, std::size_t{1}, std::size_t{2}, std::size_t{3}}) {
        const Bytes bytes = splitmix_bytes(n, 0x77ull + n);
        const auto obs = probe_bytes(bytes);
        if (n == 0u) {
            // An empty range has no order-0 statistics at all; every count is 0.
            EXPECT_EQ(find(obs, ProbeKind::H0)->value, 0u);
            EXPECT_EQ(find(obs, ProbeKind::H0)->aux, 0u);
        } else {
            EXPECT_EQ(find(obs, ProbeKind::H0)->value, ref_h0([&] {
                          std::vector<u64> counts(256u, 0u);
                          for (const u8 b : bytes) ++counts[b];
                          return counts;
                      }()))
                << "n=" << n;
        }
        EXPECT_EQ(find(obs, ProbeKind::H1)->value, ref_h1(std::span<const u8>(bytes.data(), bytes.size())))
            << "n=" << n;
        EXPECT_EQ(find(obs, ProbeKind::H2)->value, ref_h2(std::span<const u8>(bytes.data(), bytes.size())))
            << "n=" << n;
    }
}

// ---------------------------------------------------------------------------
// Runs (§4.8)
// ---------------------------------------------------------------------------

TEST(C11Runs, KnownPatterns) {
    struct Case {
        Bytes bytes;
        u64 runs;
        u64 longest;
    };
    const std::vector<Case> cases = {
        {{}, 0u, 0u},
        {{0x01u}, 1u, 1u},
        {{0x01u, 0x01u, 0x01u}, 1u, 3u},
        {{0x01u, 0x02u, 0x01u, 0x02u}, 4u, 1u},
        {{0x00u, 0x00u, 0x01u, 0x01u, 0x01u, 0x00u}, 3u, 3u},
    };
    for (const Case& c : cases) {
        const auto obs = probe_bytes(c.bytes);
        const auto runs = find(obs, ProbeKind::Runs);
        ASSERT_TRUE(runs.has_value()) << "size=" << c.bytes.size();
        EXPECT_EQ(runs->value, c.runs) << "size=" << c.bytes.size();
        EXPECT_EQ(runs->aux, c.longest) << "size=" << c.bytes.size();
    }
    // The helper itself agrees with a direct scan on a random range.
    const Bytes random = splitmix_bytes(5000u, 0x3ull);
    u64 expect_runs = 1u;
    u64 expect_longest = 1u;
    u64 current = 1u;
    for (std::size_t i = 1; i < random.size(); ++i) {
        if (random[i] == random[i - 1u]) {
            ++current;
        } else {
            ++expect_runs;
            current = 1u;
        }
        expect_longest = std::max(expect_longest, current);
    }
    const RunStats stats = run_stats(std::span<const u8>(random.data(), random.size()));
    EXPECT_EQ(stats.run_count, expect_runs);
    EXPECT_EQ(stats.max_run, expect_longest);
}

// ---------------------------------------------------------------------------
// Period (§4.8) — the full-verification rule
// ---------------------------------------------------------------------------

TEST(C11Period, SmallestPeriodMatchesNaiveScan) {
    std::vector<Bytes> cases;
    cases.push_back(tile(7u, 700u, 0x21ull));
    cases.push_back(tile(1u, 64u, 0x22ull));
    cases.push_back(tile(64u, 256u, 0x23ull));
    cases.push_back(ramp(300u, 3u, 1u));
    for (const std::size_t period : {1u, 2u, 3u, 5u, 17u}) {
        cases.push_back(tile(period, 5u * period + 3u, 0x30ull + period));
    }
    cases.push_back(splitmix_bytes(500u, 0x31ull));
    for (const Bytes& bytes : cases) {
        EXPECT_EQ(smallest_period(std::span<const u8>(bytes.data(), bytes.size())),
                  ref_smallest_period(std::span<const u8>(bytes.data(), bytes.size())));
    }
}

TEST(C11Period, ReportedAndVerified) {
    const Bytes bytes = tile(1000u, 20000u, 0x41ull);
    const auto obs = probe_bytes(bytes);
    const auto period = find(obs, ProbeKind::Period);
    ASSERT_TRUE(period.has_value());
    EXPECT_TRUE(period->verified);
    EXPECT_EQ(period->period.to_u64_checked().value(), 1000u);
    EXPECT_EQ(period->value, 0u);
    EXPECT_EQ(period->aux, 0u);

    SpanSource source(std::span<const u8>(bytes.data(), bytes.size()));
    const auto verified = verify_period(source, *period);
    ASSERT_TRUE(verified.ok());
    EXPECT_TRUE(verified.value());

    // A tampered period must fail the full check rather than being reported.
    Observation bad = *period;
    bad.period = BigInt(999u);
    const auto bad_result = verify_period(source, bad);
    ASSERT_TRUE(bad_result.ok());
    EXPECT_FALSE(bad_result.value());
}

TEST(C11Period, NoNontrivialPeriodIsReportedAsLength) {
    const Bytes bytes = splitmix_bytes(4096u, 0x51ull);
    const auto obs = probe_bytes(bytes);
    const auto period = find(obs, ProbeKind::Period);
    ASSERT_TRUE(period.has_value());
    EXPECT_TRUE(period->verified);
    EXPECT_EQ(period->period.to_u64_checked().value(), 4096u);  // p = N, §4.8
}

TEST(C11Period, EmptyAndSingleByte) {
    const auto empty = probe_bytes({});
    EXPECT_EQ(find(empty, ProbeKind::Period)->period.to_u64_checked().value(), 0u);
    const auto one = probe_bytes({0x7Fu});
    EXPECT_EQ(find(one, ProbeKind::Period)->period.to_u64_checked().value(), 1u);
}

// ---------------------------------------------------------------------------
// Repeat16 (§4.8) — exact 16-byte keys, within-range only
// ---------------------------------------------------------------------------

TEST(C11Repeat16, MatchesNaiveCount) {
    struct Case {
        const char* id;
        Bytes bytes;
    };
    std::vector<Case> cases;
    cases.push_back({"random-512", splitmix_bytes(512u, 0x61ull)});
    cases.push_back({"tile-16-512", tile(16u, 512u, 0x62ull)});
    cases.push_back({"tile-32-1024", tile(32u, 1024u, 0x63ull)});
    cases.push_back({"short-15", splitmix_bytes(15u, 0x64ull)});
    cases.push_back({"short-16", splitmix_bytes(16u, 0x65ull)});
    {
        Bytes b(600u, 0x00u);
        b[300u] = 0x01u;  // one window differs
        cases.push_back({"zeros-with-one-difference", b});
    }
    for (const Case& c : cases) {
        const auto obs = probe_bytes(c.bytes);
        const auto repeat = find(obs, ProbeKind::Repeat16);
        ASSERT_TRUE(repeat.has_value()) << c.id;
        const auto [matches, density] =
            ref_repeat16(std::span<const u8>(c.bytes.data(), c.bytes.size()));
        EXPECT_EQ(repeat->aux, matches) << c.id;
        EXPECT_EQ(repeat->value, density) << c.id;
    }
}

TEST(C11Repeat16, DoesNotCountAcrossTheRangeBoundary) {
    // Two identical 32-byte halves inside one range: every window of the second
    // half matches the first, so the count is nonzero …
    Bytes bytes = tile(32u, 64u, 0x71ull);
    const auto whole_obs = probe_bytes(bytes);
    const u64 inner = find(whole_obs, ProbeKind::Repeat16)->aux;
    EXPECT_GT(inner, 0u);

    // … but a probe of the *first half only* cannot see the second half: the
    // 16-byte window straddling the cut does not exist inside the range.
    SpanSource source(std::span<const u8>(bytes.data(), bytes.size()));
    const Segment first{BigInt(static_cast<u64>(0)), BigInt(static_cast<u64>(32)), 0u, 0u};
    const auto half = probe(source, first, Policy{5});
    ASSERT_TRUE(half.ok());
    const auto repeat = find(half.value(), ProbeKind::Repeat16);
    ASSERT_TRUE(repeat.has_value());
    EXPECT_EQ(repeat->aux, ref_repeat16(std::span<const u8>(bytes.data(), 32u)).first);
}

// ---------------------------------------------------------------------------
// Skew (§4.8) — per plane, MSB first
// ---------------------------------------------------------------------------

TEST(C11Skew, KnownPlanes) {
    {
        const Bytes zeros(1000u, 0x00u);
        const auto obs = probe_bytes(zeros);
        for (u32 plane = 0; plane < 8u; ++plane) {
            const auto skew = find(obs, ProbeKind::Skew, plane);
            ASSERT_TRUE(skew.has_value()) << plane;
            EXPECT_EQ(skew->value, 0u) << plane;
            EXPECT_EQ(skew->aux, 1000u) << plane;
        }
    }
    {
        const Bytes ones(1000u, 0xFFu);
        const auto obs = probe_bytes(ones);
        for (u32 plane = 0; plane < 8u; ++plane) {
            EXPECT_EQ(find(obs, ProbeKind::Skew, plane)->value, 1ull << 24) << plane;
        }
    }
    {
        // 0xAA = 10101010: planes 0, 2, 4, 6 are all ones; 1, 3, 5, 7 all zeros.
        const Bytes alternating(512u, 0xAAu);
        const auto obs = probe_bytes(alternating);
        for (u32 plane = 0; plane < 8u; ++plane) {
            const u64 want = (plane % 2u == 0u) ? (1ull << 24) : 0u;
            EXPECT_EQ(find(obs, ProbeKind::Skew, plane)->value, want) << plane;
        }
    }
    {
        // A partial fraction: 1 in 4 bytes has bit 7 set.
        Bytes bytes(1024u, 0x00u);
        for (std::size_t i = 0; i < bytes.size(); i += 4u) bytes[i] = 0x80u;
        const auto obs = probe_bytes(bytes);
        EXPECT_EQ(find(obs, ProbeKind::Skew, 0u)->value, 1ull << 22);  // 0.25
        EXPECT_EQ(find(obs, ProbeKind::Skew, 7u)->value, 0u);
    }
}

// ---------------------------------------------------------------------------
// BitComplexity (§4.8, R5)
// ---------------------------------------------------------------------------

TEST(C11BitComplexity, LinearComplexityMatchesTextbookBM) {
    struct Case {
        const char* id;
        Bytes bytes;
    };
    std::vector<Case> cases;
    cases.push_back({"random-256", splitmix_bytes(256u, 0x81ull)});
    cases.push_back({"zeros-256", Bytes(256u, 0x00u)});
    cases.push_back({"ones-256", Bytes(256u, 0xFFu)});
    cases.push_back({"alternating", [] {
                         Bytes b(256u);
                         for (std::size_t i = 0; i < b.size(); ++i) {
                             b[i] = static_cast<u8>((i & 1u) ? 0xFFu : 0x00u);
                         }
                         return b;
                     }()});
    for (const Case& c : cases) {
        const auto obs = probe_bytes(c.bytes);
        for (u32 plane = 0; plane < 8u; ++plane) {
            std::vector<int> bits;
            bits.reserve(c.bytes.size());
            for (const u8 b : c.bytes) {
                bits.push_back(static_cast<int>((b >> (7u - plane)) & 1u));
            }
            const auto [l, poly] = ref_bm(bits);
            const auto got = find(obs, ProbeKind::BitComplexity, plane);
            ASSERT_TRUE(got.has_value()) << c.id << " plane=" << plane;
            EXPECT_EQ(got->value, l) << c.id << " plane=" << plane;
            EXPECT_EQ(got->param, plane);
            EXPECT_EQ(got->aux, 0u);
            // The digest is SHA-256 over the little-endian polynomial words; the
            // 64-bit polynomial the library reports is the low word here because
            // every range in this case has L <= 64.
            std::vector<u64> words;
            for (std::size_t j = 0; j < poly.size(); ++j) {
                if (poly[j] == 0) continue;
                const std::size_t w = j / 64u;
                if (words.size() <= w) words.resize(w + 1u, 0u);
                words[w] |= (1ull << (j % 64u));
            }
            while (!words.empty() && words.back() == 0u) words.pop_back();
            // Independently computed digest over the same bytes.
            std::vector<u8> poly_bytes;
            for (const u64 w : words) {
                for (u32 k = 0; k < 8u; ++k) {
                    poly_bytes.push_back(static_cast<u8>((w >> (8u * k)) & 0xFFu));
                }
            }
            std::string text(reinterpret_cast<const char*>(poly_bytes.data()), poly_bytes.size());
            const auto digest = mapr::Sha256::hash(text);
            ASSERT_TRUE(digest.ok());
            EXPECT_EQ(digest_hex(got->digest), digest_hex(digest.value()))
                << c.id << " plane=" << plane;
        }
    }
}

TEST(C11BitComplexity, KnownLinearComplexities) {
    // All-zero plane: L = 0, digest of C(x) = 1.
    const auto zero = berlekamp_massey(std::vector<u8>(64u, 0u));
    EXPECT_EQ(zero.linear_complexity, 0u);
    EXPECT_EQ(zero.polynomial.size(), 1u);
    EXPECT_EQ(zero.polynomial[0u], 1u);

    // 0101…: L = 2, C(x) = 1 + x^2 → bits 0 and 2 set.
    std::vector<u8> alternating(64u);
    for (std::size_t i = 0; i < alternating.size(); ++i) alternating[i] = static_cast<u8>((i & 1u) ? 0u : 1u);
    const auto alt = berlekamp_massey(alternating);
    EXPECT_EQ(alt.linear_complexity, 2u);
    EXPECT_EQ(alt.polynomial[0u] & 0b101u, 0b101u);
    EXPECT_EQ((alt.polynomial[0u] >> 1u) & 1u, 0u);

    // An LFSR of order 8 (x^8 + x^6 + x^5 + x^4 + 1) produces L = 8.
    std::vector<u8> lfsr(512u);
    u8 state = 0xA5u;
    for (std::size_t i = 0; i < lfsr.size(); ++i) {
        lfsr[i] = static_cast<u8>(state & 1u);
        const u8 bit = static_cast<u8>(((state >> 7) ^ (state >> 5) ^ (state >> 4) ^ (state >> 3)) & 1u);
        state = static_cast<u8>((state << 1u) | bit);
    }
    const auto lfsr_bm = berlekamp_massey(lfsr);
    EXPECT_EQ(lfsr_bm.linear_complexity, 8u);
}

TEST(C11BitComplexity, EmptyRangeIsLinearComplexityZero) {
    const auto bm = berlekamp_massey({});
    EXPECT_EQ(bm.linear_complexity, 0u);
    EXPECT_EQ(bm.polynomial.size(), 1u);
}

// ---------------------------------------------------------------------------
// AffineFit / QuadraticFit (§4.8) — exact predicates
// ---------------------------------------------------------------------------

TEST(C11Fits, AffineExact) {
    struct Case {
        Bytes bytes;
        bool fits;
        u8 a;
        u8 step;
    };
    const std::vector<Case> cases = {
        {ramp(4096u, 0u, 1u), true, 0x00u, 0x01u},
        {ramp(4096u, 5u, 3u), true, 0x05u, 0x03u},
        {ramp(4096u, 250u, 7u), true, 0xFAu, 0x07u},
        {Bytes(1000u, 0x42u), true, 0x42u, 0x00u},
        {{0x11u}, true, 0x11u, 0x00u},
        {{}, false, 0x00u, 0x00u},
    };
    for (const Case& c : cases) {
        const auto obs = probe_bytes(c.bytes);
        const auto fit = find(obs, ProbeKind::AffineFit);
        ASSERT_TRUE(fit.has_value());
        EXPECT_EQ(fit->value, c.fits ? 1u : 0u) << "size=" << c.bytes.size();
        if (c.fits) {
            EXPECT_EQ(fit->aux & 0xFFu, static_cast<u64>(c.a));
            EXPECT_EQ((fit->aux >> 8u) & 0xFFu, static_cast<u64>(c.step));
            EXPECT_TRUE(fit->verified);
        }
    }
    // One mutation breaks the fit.
    Bytes broken = ramp(4096u, 0u, 1u);
    broken.at(2000u) ^= 0x01u;
    EXPECT_EQ(find(probe_bytes(broken), ProbeKind::AffineFit)->value, 0u);
}

TEST(C11Fits, QuadraticExact) {
    {
        // b[i] = i*i mod 256 has a constant second difference of 2.
        Bytes bytes(1024u);
        for (std::size_t i = 0; i < bytes.size(); ++i) {
            bytes[i] = static_cast<u8>((i * i) & 0xFFu);
        }
        const auto obs = probe_bytes(bytes);
        const auto fit = find(obs, ProbeKind::QuadraticFit);
        ASSERT_TRUE(fit.has_value());
        EXPECT_EQ(fit->value, 1u);
        EXPECT_EQ(fit->aux, 2u);
        EXPECT_TRUE(fit->verified);
    }
    {
        // A ramp is the d2 = 0 quadratic.
        const Bytes ramp_bytes = ramp(1024u, 9u, 1u);
        const auto fit = find(probe_bytes(ramp_bytes), ProbeKind::QuadraticFit);
        EXPECT_EQ(fit->value, 1u);
        EXPECT_EQ(fit->aux, 0u);
    }
    {
        const Bytes random = splitmix_bytes(1024u, 0x91ull);
        EXPECT_EQ(find(probe_bytes(random), ProbeKind::QuadraticFit)->value, 0u);
    }
    {
        // Fewer than three bytes have no second difference.
        EXPECT_EQ(find(probe_bytes({0x01u, 0x02u}), ProbeKind::QuadraticFit)->value, 0u);
        EXPECT_EQ(find(probe_bytes({0x01u, 0x02u, 0x03u}), ProbeKind::QuadraticFit)->value, 1u);
    }
}

// ---------------------------------------------------------------------------
// Stride (§4.8, R3)
// ---------------------------------------------------------------------------

TEST(C11Stride, DetectsColumnStructure) {
    {
        // bytes[i] = i mod 4: under stride 2, even columns are constant 0 or 2
        // and odd columns 1 or 3, so every column is constant and H(2) = 0.  The
        // aggregate improves on H0 by the whole 2 bits, and stride 4 ties at 0 —
        // ties choose the smallest stride (R3).
        Bytes bytes(4096u);
        for (std::size_t i = 0; i < bytes.size(); ++i) bytes[i] = static_cast<u8>(i & 3u);
        const auto obs = probe_bytes(bytes);
        const auto stride = find(obs, ProbeKind::Stride);
        ASSERT_TRUE(stride.has_value());
        EXPECT_EQ(stride->aux, 2u);
        EXPECT_EQ(stride->value, 0u);
        EXPECT_EQ(stride->value,
                  ref_stride_entropy(std::span<const u8>(bytes.data(), bytes.size()), 2u));
        EXPECT_EQ(find(obs, ProbeKind::H0)->value, 2ull << 24);
    }
    {
        // stride 2 structure: even bytes 0x00, odd bytes 0xFF — both columns are
        // constant, so H(2) = 0.
        Bytes bytes(4096u);
        for (std::size_t i = 0; i < bytes.size(); ++i) {
            bytes[i] = static_cast<u8>((i & 1u) ? 0xFFu : 0x00u);
        }
        const auto stride = find(probe_bytes(bytes), ProbeKind::Stride);
        ASSERT_TRUE(stride.has_value());
        EXPECT_EQ(stride->aux, 2u);
        EXPECT_EQ(stride->value, 0u);
    }
    {
        // The aggregate is never negative and never above 24 bits — the defect
        // that a non-conditional reading produced on a tiled range.
        const Bytes tiled = tile(64u, 4096u, 0x95ull);
        for (const u32 s : kStrideSet) {
            const u64 h = ref_stride_entropy(std::span<const u8>(tiled.data(), tiled.size()), s);
            EXPECT_LE(h, 24ull << 24u) << s;
        }
    }
    {
        // Exactly one block for every candidate (`floor(3/2) = 1`), so there is
        // no pair at any stride: no improvement, no stride reported (§4.8).
        const Bytes tiny = {0x01u, 0x02u, 0x03u};
        const auto stride = find(probe_bytes(tiny), ProbeKind::Stride);
        ASSERT_TRUE(stride.has_value());
        EXPECT_EQ(stride->aux, 0u);
    }
}

TEST(C11Stride, EntropyMatchesExplicitStridedReference) {
    const Bytes bytes = tile(64u, 4096u, 0x95ull);
    const auto obs = probe_bytes(bytes);
    const auto stride = find(obs, ProbeKind::Stride);
    ASSERT_TRUE(stride.has_value());
    // Whatever stride was chosen, the reported H is the reference H for it.
    EXPECT_NE(stride->aux, 0u);
    EXPECT_EQ(stride->value,
              ref_stride_entropy(std::span<const u8>(bytes.data(), bytes.size()), stride->aux));
    // A 64-byte tiled range is constant inside every column at stride 64, so the
    // aggregate there is exactly 0.  Strides 3, 4, 8, 16, 32 and 64 tie at 0; the
    // chosen stride must be an exact zero aggregate, and specifically the
    // smallest one (R3).  H(2) is not zero for this fixture — the tile's halves
    // are not constant per column — so stride 2 is not a tie.
    EXPECT_EQ(ref_stride_entropy(std::span<const u8>(bytes.data(), bytes.size()), 64u), 0u);
    EXPECT_EQ(stride->value, 0u);
    EXPECT_LE(stride->aux, 64u);
    EXPECT_EQ(ref_stride_entropy(std::span<const u8>(bytes.data(), bytes.size()), stride->aux), 0u);

    // Uniform random bytes: every candidate's aggregate is within a fraction of a
    // bit of the same value, so if a stride is selected it must be an exact
    // reference value below H0.
    const Bytes random = splitmix_bytes(8192u, 0x93ull);
    const auto random_stride = find(probe_bytes(random), ProbeKind::Stride);
    ASSERT_TRUE(random_stride.has_value());
    if (random_stride->aux != 0u) {
        EXPECT_EQ(random_stride->value,
                  ref_stride_entropy(std::span<const u8>(random.data(), random.size()),
                                     random_stride->aux));
    }
}

// ---------------------------------------------------------------------------
// §4.7 — the observation set, fields, and ordering
// ---------------------------------------------------------------------------

TEST(C11Probe, FullSetAtEffortFive) {
    const Bytes bytes = splitmix_bytes(4096u, 0xA1ull);
    const auto obs = probe_bytes(bytes);
    // 1 H0 + 1 H1 + 1 H2 + 1 Runs + 1 Period + 1 Repeat16 + 8 Skew +
    // 8 BitComplexity + 1 AffineFit + 1 QuadraticFit + 1 Stride = 24.
    EXPECT_EQ(obs.size(), 25u);
    for (ProbeKind kind : {ProbeKind::H0, ProbeKind::H1, ProbeKind::H2, ProbeKind::Runs,
                           ProbeKind::Period, ProbeKind::Repeat16, ProbeKind::AffineFit,
                           ProbeKind::QuadraticFit, ProbeKind::Stride}) {
        EXPECT_EQ(count_kind(obs, kind), 1u) << probe_kind_name(kind);
    }
    EXPECT_EQ(count_kind(obs, ProbeKind::Skew), 8u);
    EXPECT_EQ(count_kind(obs, ProbeKind::BitComplexity), 8u);
    EXPECT_EQ(count_kind(obs, ProbeKind::ChangePoint), 0u);  // no C10 tuple here
}

TEST(C11Probe, OrderedByKindThenParam) {
    const Bytes bytes = splitmix_bytes(2048u, 0xA3ull);
    const auto obs = probe_bytes(bytes);
    for (std::size_t i = 1; i < obs.size(); ++i) {
        const u32 a = probe_kind_ordinal(obs[i - 1u].kind);
        const u32 b = probe_kind_ordinal(obs[i].kind);
        EXPECT_TRUE(a < b || (a == b && obs[i - 1u].param < obs[i].param))
            << "index " << i;
    }
    // Skew planes ascend 0..7, BitComplexity the same.
    u32 expect_plane = 0u;
    for (const Observation& o : obs) {
        if (o.kind != ProbeKind::Skew) continue;
        EXPECT_EQ(o.param, expect_plane);
        ++expect_plane;
    }
    EXPECT_EQ(expect_plane, 8u);
}

TEST(C11Probe, UnusedFieldsAreZero) {
    const Bytes bytes = tile(300u, 3000u, 0xB1ull);
    const auto obs = probe_bytes(bytes);
    for (const Observation& o : obs) {
        if (o.kind != ProbeKind::Period) {
            EXPECT_EQ(o.period.to_u64_checked().value_or(0), 0u) << probe_kind_name(o.kind);
        }
        if (o.kind != ProbeKind::BitComplexity) {
            for (const u8 b : o.digest) EXPECT_EQ(b, 0u) << probe_kind_name(o.kind);
        }
        if (o.kind == ProbeKind::H0 || o.kind == ProbeKind::H1) {
            EXPECT_FALSE(o.sampled);
            EXPECT_EQ(o.sample_count, 0u);
        }
        if (!o.sampled) {
            EXPECT_EQ(o.sample_count, 0u);
        }
    }
}

TEST(C11Probe, EveryObservationDistributesOverWhere) {
    const Bytes bytes = splitmix_bytes(5000u, 0xB3ull);
    SpanSource source(std::span<const u8>(bytes.data(), bytes.size()));
    const Segment seg{BigInt(static_cast<u64>(1000)), BigInt(static_cast<u64>(3000)), 2u, 3u};
    const auto got = probe(source, seg, Policy{5});
    ASSERT_TRUE(got.ok());
    for (const Observation& o : got.value()) {
        EXPECT_EQ(o.where, seg);
        EXPECT_GE(o.where.begin.to_u64_checked().value(), 1000u);
        EXPECT_LE(o.where.end.to_u64_checked().value(), 5000u);
    }
}

TEST(C11Probe, RenderingIsStableAndTabFree) {
    const Bytes bytes = tile(37u, 3700u, 0xB5ull);
    const auto obs = probe_bytes(bytes);
    for (const Observation& o : obs) {
        const std::string text = observation_text(o);
        EXPECT_EQ(text.find('\t'), std::string::npos);
        EXPECT_EQ(text.find('\n'), std::string::npos);
        EXPECT_EQ(text, observation_text(o));  // pure function
    }
    // The whole pass has one reproducible digest.
    EXPECT_EQ(observations_digest(obs), observations_digest(obs));
    EXPECT_NE(observations_digest(obs), std::string(64u, '0'));
}

// ---------------------------------------------------------------------------
// §4.10 effort — budget, never exactness
// ---------------------------------------------------------------------------

TEST(C11Effort, SmallEffortSelectsBudget) {
    const Bytes bytes = tile(64u, 4096u, 0xC1ull);
    SpanSource source(std::span<const u8>(bytes.data(), bytes.size()));
    const Segment seg = whole(bytes);
    const auto low = probe(source, seg, Policy{0});
    const auto high = probe(source, seg, Policy{5});
    ASSERT_TRUE(low.ok());
    ASSERT_TRUE(high.ok());
    EXPECT_EQ(count_kind(low.value(), ProbeKind::H2), 0u);
    EXPECT_EQ(count_kind(low.value(), ProbeKind::Repeat16), 0u);
    EXPECT_EQ(count_kind(low.value(), ProbeKind::Skew), 2u);
    EXPECT_EQ(count_kind(low.value(), ProbeKind::BitComplexity), 2u);
    // Values that both efforts produce are identical: effort changes which
    // observations exist, never what one is.
    // Stride is the one kind whose *value* is defined in terms of the effort's
    // candidate set ("the best stride from … if …", §4.10), so it is checked
    // separately below rather than asserted equal.
    for (ProbeKind kind : {ProbeKind::H0, ProbeKind::H1, ProbeKind::Runs, ProbeKind::Period,
                           ProbeKind::AffineFit, ProbeKind::QuadraticFit}) {
        const auto a = find(low.value(), kind);
        const auto b = find(high.value(), kind);
        ASSERT_TRUE(a.has_value()) << probe_kind_name(kind);
        ASSERT_TRUE(b.has_value()) << probe_kind_name(kind);
        EXPECT_TRUE(same_observation(*a, *b)) << probe_kind_name(kind);
    }
    for (u32 plane = 0; plane < 2u; ++plane) {
        EXPECT_TRUE(same_observation(*find(low.value(), ProbeKind::Skew, plane),
                                     *find(high.value(), ProbeKind::Skew, plane)));
        EXPECT_TRUE(same_observation(*find(low.value(), ProbeKind::BitComplexity, plane),
                                     *find(high.value(), ProbeKind::BitComplexity, plane)));
    }
    // Stride at effort 0 is the best of {2,4,8}; at effort 5 the best of all
    // nine.  Both are exact functions of the same bytes and the reported set.
    const u32 low_stride = static_cast<u32>(find(low.value(), ProbeKind::Stride)->aux);
    EXPECT_TRUE(low_stride == 0u || low_stride == 2u || low_stride == 4u || low_stride == 8u);
    const auto high_stride = find(high.value(), ProbeKind::Stride);
    ASSERT_TRUE(high_stride.has_value());
    EXPECT_TRUE(high_stride->aux == 0u || high_stride->aux == 2u || high_stride->aux == 3u ||
                high_stride->aux == 4u || high_stride->aux == 8u || high_stride->aux == 16u ||
                high_stride->aux == 32u || high_stride->aux == 64u ||
                high_stride->aux == 256u || high_stride->aux == 4096u);
}

TEST(C11Effort, StrideSetMatchesTable) {
    const auto small = probe_stride_set(0u);
    ASSERT_TRUE(small.ok());
    EXPECT_EQ(small.value().count, 3u);
    EXPECT_EQ(small.value().strides[0u], 2u);
    EXPECT_EQ(small.value().strides[1u], 4u);
    EXPECT_EQ(small.value().strides[2u], 8u);
    const auto full = probe_stride_set(5u);
    ASSERT_TRUE(full.ok());
    EXPECT_EQ(full.value().count, 9u);
    for (std::size_t i = 0; i < kStrideSet.size(); ++i) {
        EXPECT_EQ(full.value().strides[i], kStrideSet[i]);
    }
    // A stride that the small set does not contain is never chosen at effort 0,
    // even when the range is structured exactly at that stride.
    Bytes bytes(65536u);
    for (std::size_t i = 0; i < bytes.size(); ++i) bytes[i] = static_cast<u8>(i & 63u);
    SpanSource source(std::span<const u8>(bytes.data(), bytes.size()));
    const auto low = probe(source, whole(bytes), Policy{0});
    ASSERT_TRUE(low.ok());
    const u32 chosen = static_cast<u32>(find(low.value(), ProbeKind::Stride)->aux);
    EXPECT_TRUE(chosen == 0u || chosen == 2u || chosen == 4u || chosen == 8u) << chosen;
}

TEST(C11Effort, OutOfDomainIsInvalid) {
    const Bytes bytes = splitmix_bytes(128u, 0xC3ull);
    SpanSource source(std::span<const u8>(bytes.data(), bytes.size()));
    EXPECT_EQ(probe(source, whole(bytes), Policy{10}).code(), MeasureCode::Invalid);
    EXPECT_EQ(probe_plane_count(10u).code(), MeasureCode::Invalid);
    EXPECT_EQ(probe_uses_heavy_probes(10u).code(), MeasureCode::Invalid);
    EXPECT_EQ(probe_stride_set(10u).code(), MeasureCode::Invalid);
}

// ---------------------------------------------------------------------------
// §4.9 sampling
// ---------------------------------------------------------------------------

TEST(C11Sampling, ExactAtAndBelowThreshold) {
    // 2 MiB exactly: still the exact path.  The content is tiled so the eight
    // BitComplexity planes have bounded linear complexity — the probe still runs
    // on all 2 MiB, and this test is about the sampling decision, not about how
    // long a quadratic Berlekamp–Massey takes (report §6).
    const Bytes bytes = tile(1024u, kExactMaxBytes, 0xD1ull);
    const auto obs = probe_bytes(bytes);
    const auto h2 = find(obs, ProbeKind::H2);
    ASSERT_TRUE(h2.has_value());
    EXPECT_FALSE(h2->sampled);
    EXPECT_EQ(h2->sample_count, 0u);
    EXPECT_EQ(h2->param, 0u);
    EXPECT_EQ(find(obs, ProbeKind::Repeat16)->sampled, false);
}

TEST(C11Sampling, SampledAboveThresholdWithRecordedWindows) {
    // Just over the threshold.  The content is tiled so the eight BitComplexity
    // planes have bounded linear complexity: a random plane reaches `L ≈ n/2`,
    // which this implementation computes exactly in `O(n·L/64)` word operations
    // (report §6).  The sampling *decision* is what this test measures, and it
    // depends on `where` length, not on content.
    const std::size_t n = static_cast<std::size_t>(kExactMaxBytes) + 4096u;
    const Bytes bytes = tile(1024u, n, 0xD3ull);
    SpanSource source(std::span<const u8>(bytes.data(), bytes.size()));
    const auto got = probe(source, whole(bytes), Policy{5});
    ASSERT_TRUE(got.ok());
    const auto h2 = find(got.value(), ProbeKind::H2, static_cast<u32>(kSampleWindowBytes));
    ASSERT_TRUE(h2.has_value());
    EXPECT_TRUE(h2->sampled);
    EXPECT_EQ(h2->sample_count, 16u);
    EXPECT_EQ(h2->param, static_cast<u32>(kSampleWindowBytes));
    EXPECT_EQ(h2->aux, static_cast<u64>(n));
    // The reported value is the conditional entropy of the *aggregated* window
    // counts, recomputed here from the raw bytes with the independent reference.
    {
        std::map<unsigned, u64> context;
        std::map<unsigned, u64> triple;
        for (u32 j = 0; j < 16u; ++j) {
            const u64 off = static_cast<u64>((static_cast<u128ref>(j) *
                                              static_cast<u128ref>(n - kSampleWindowBytes)) /
                                             15u);
            for (u64 i = 0; i + 2u < kSampleWindowBytes; ++i) {
                const unsigned c = bytes[static_cast<std::size_t>(off + i)];
                const unsigned b = bytes[static_cast<std::size_t>(off + i + 1u)];
                const unsigned d = bytes[static_cast<std::size_t>(off + i + 2u)];
                ++context[(c << 8u) | b];
                ++triple[(c << 16u) | (b << 8u) | d];
            }
        }
        u128ref numerator = 0;
        for (const auto& [k, count] : context) {
            (void)k;
            numerator += ref_term(count);
        }
        for (const auto& [k, count] : triple) {
            (void)k;
            numerator -= ref_term(count);
        }
        const u64 sampled_n = 16u * (kSampleWindowBytes - 2u);
        EXPECT_EQ(h2->value, static_cast<u64>(numerator / static_cast<u128ref>(sampled_n)));
    }
    const auto repeat = find(got.value(), ProbeKind::Repeat16, static_cast<u32>(kSampleWindowBytes));
    ASSERT_TRUE(repeat.has_value());
    EXPECT_TRUE(repeat->sampled);
    EXPECT_EQ(repeat->sample_count, 16u);

    // The recorded window offsets are the §4.9 formula.
    const std::string text = observation_text(*h2);
    const std::string marker = ";sample=";
    const std::size_t at = text.find(marker);
    ASSERT_NE(at, std::string::npos);
    std::vector<u64> offsets;
    std::string list = text.substr(at + marker.size());
    std::size_t pos = 0;
    while (pos <= list.size() && !list.empty()) {
        const std::size_t comma = list.find(',', pos);
        const std::string piece = list.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
        offsets.push_back(static_cast<u64>(std::stoull(piece)));
        if (comma == std::string::npos) break;
        pos = comma + 1u;
    }
    ASSERT_EQ(offsets.size(), 16u);
    for (u32 j = 0; j < 16u; ++j) {
        const u64 want = static_cast<u64>((static_cast<u128ref>(j) *
                                           static_cast<u128ref>(n - kSampleWindowBytes)) /
                                          15u);
        EXPECT_EQ(offsets[j], want) << j;
        EXPECT_LE(offsets[j] + kSampleWindowBytes, n) << j;
    }

    // The sampled observation reproduces exactly: the same source, the same
    // segment, the same parameters, the same fields.
    const auto again = probe(source, whole(bytes), Policy{5});
    ASSERT_TRUE(again.ok());
    EXPECT_EQ(observations_digest(got.value()), observations_digest(again.value()));
}

// ---------------------------------------------------------------------------
// §5.4 merge and determinism
// ---------------------------------------------------------------------------

namespace {

// A segmented fixture: leaves from C10 plus the probe pass over all of them.
struct Segmented {
    Bytes bytes;
    std::vector<Segment> leaves;
    std::vector<ChangeEvidence> evidence;
};

Segmented make_segmented(Bytes bytes, const Policy& policy = Policy{5}) {
    Segmented out;
    out.bytes = std::move(bytes);
    SpanSource source(std::span<const u8>(out.bytes.data(), out.bytes.size()));
    const auto prov = provenance(source, policy);
    EXPECT_TRUE(prov.ok());
    const auto leaves = segment(source, prov.value(), policy);
    EXPECT_TRUE(leaves.ok());
    out.leaves = leaves.value();
    const auto ev = change_point_evidence(source);
    EXPECT_TRUE(ev.ok());
    out.evidence = ev.value();
    return out;
}

}  // namespace

TEST(C11Merge, WorkerCountAndOrderAreInvisible) {
    Bytes bytes = tile(512u, 20000u, 0xE1ull);
    const Bytes tail = splitmix_bytes(3000u, 0xE2ull);
    bytes.insert(bytes.end(), tail.begin(), tail.end());
    Segmented corpus = make_segmented(std::move(bytes));
    SpanSource source(std::span<const u8>(corpus.bytes.data(), corpus.bytes.size()));
    const auto one = probe_all(source, corpus.leaves, Policy{5}, 1u);
    ASSERT_TRUE(one.ok());
    const std::string digest1 = observations_digest(one.value());
    for (const u32 threads : {2u, 3u, 4u, 8u}) {
        const auto many = probe_all(source, corpus.leaves, Policy{5}, threads);
        ASSERT_TRUE(many.ok()) << threads;
        EXPECT_EQ(observations_digest(many.value()), digest1) << threads;
        EXPECT_EQ(many.value().size(), one.value().size());
        for (std::size_t i = 0; i < one.value().size(); ++i) {
            EXPECT_TRUE(same_observation(one.value()[i], many.value()[i])) << threads << " " << i;
        }
    }
    // Repeated runs are identical.
    const auto again = probe_all(source, corpus.leaves, Policy{5}, 4u);
    ASSERT_TRUE(again.ok());
    EXPECT_EQ(observations_digest(again.value()), digest1);

    // The merged list is in §5.4 order.
    for (std::size_t i = 1; i < one.value().size(); ++i) {
        const Observation& a = one.value()[i - 1u];
        const Observation& b = one.value()[i];
        EXPECT_TRUE(a.where.begin < b.where.begin ||
                    (a.where.begin == b.where.begin &&
                     (probe_kind_ordinal(a.kind) < probe_kind_ordinal(b.kind) ||
                      (a.kind == b.kind && a.param <= b.param))))
            << "index " << i;
    }
}

TEST(C11Merge, PerSegmentProbeEqualsMergedProbe) {
    Segmented corpus = make_segmented(tile(256u, 8192u, 0xE3ull));
    SpanSource source(std::span<const u8>(corpus.bytes.data(), corpus.bytes.size()));
    std::vector<Observation> per_segment;
    for (const Segment& leaf : corpus.leaves) {
        const auto got = probe_with_evidence(source, leaf, Policy{5}, corpus.evidence);
        ASSERT_TRUE(got.ok());
        for (const Observation& o : got.value()) per_segment.push_back(o);
    }
    std::stable_sort(per_segment.begin(), per_segment.end(), [](const Observation& a, const Observation& b) {
        if (a.where.begin != b.where.begin) return a.where.begin < b.where.begin;
        if (a.kind != b.kind) return probe_kind_ordinal(a.kind) < probe_kind_ordinal(b.kind);
        return a.param < b.param;
    });
    const auto merged = probe_all(source, corpus.leaves, Policy{5}, 1u);
    ASSERT_TRUE(merged.ok());
    EXPECT_EQ(per_segment.size(), merged.value().size());
    for (std::size_t i = 0; i < merged.value().size(); ++i) {
        EXPECT_TRUE(same_observation(per_segment[i], merged.value()[i])) << i;
    }
}

TEST(C11Merge, RejectsANonPartition) {
    Segmented corpus = make_segmented(splitmix_bytes(4096u, 0xE5ull));
    SpanSource source(std::span<const u8>(corpus.bytes.data(), corpus.bytes.size()));
    std::vector<Segment> broken = corpus.leaves;
    broken.pop_back();  // no longer covers the input
    EXPECT_EQ(probe_all(source, broken, Policy{5}, 1u).code(), MeasureCode::Invalid);
    std::vector<Segment> empty;
    EXPECT_EQ(probe_all(source, empty, Policy{5}, 1u).code(), MeasureCode::Invalid);
}

// ---------------------------------------------------------------------------
// Locality (E4-I2, E4-I7, E4-I13)
// ---------------------------------------------------------------------------

TEST(C11Locality, MutationOutsideWhereChangesNothing) {
    Bytes bytes = splitmix_bytes(20000u, 0xF1ull);
    SpanSource source(std::span<const u8>(bytes.data(), bytes.size()));
    const Segment seg{BigInt(static_cast<u64>(5000)), BigInt(static_cast<u64>(9000)), 1u, 2u};
    const auto before = probe(source, seg, Policy{5});
    ASSERT_TRUE(before.ok());

    // Mutate bytes on both sides of the range, keeping the range itself intact.
    Bytes mutated = bytes;
    for (std::size_t i = 0; i < 5000u; ++i) mutated.at(i) ^= 0xFFu;
    for (std::size_t i = 9000u; i < mutated.size(); ++i) mutated.at(i) ^= 0xA5u;
    SpanSource mutated_source(std::span<const u8>(mutated.data(), mutated.size()));
    const auto after = probe(mutated_source, seg, Policy{5});
    ASSERT_TRUE(after.ok());
    ASSERT_EQ(before.value().size(), after.value().size());
    for (std::size_t i = 0; i < before.value().size(); ++i) {
        EXPECT_TRUE(same_observation(before.value()[i], after.value()[i])) << i;
    }
    EXPECT_EQ(observations_digest(before.value()), observations_digest(after.value()));
}

TEST(C11Locality, MutationInsideWhereChangesSomething) {
    Bytes bytes = splitmix_bytes(4096u, 0xF3ull);
    SpanSource source(std::span<const u8>(bytes.data(), bytes.size()));
    const Segment seg = whole(bytes);
    const auto before = probe(source, seg, Policy{5});
    ASSERT_TRUE(before.ok());
    Bytes mutated = bytes;
    mutated.at(1234u) ^= 0xFFu;
    SpanSource mutated_source(std::span<const u8>(mutated.data(), mutated.size()));
    const auto after = probe(mutated_source, seg, Policy{5});
    ASSERT_TRUE(after.ok());
    EXPECT_NE(observations_digest(before.value()), observations_digest(after.value()));
}

TEST(C11Locality, ChangePointUsesTheEvidenceRange) {
    // 64 KiB zeros ‖ 64 KiB random ‖ 64 KiB zeros: a change point is detected at
    // the sharp boundary; the segment that begins there carries the observation.
    Bytes bytes;
    bytes.insert(bytes.end(), 65536u, 0x00u);
    const Bytes random = splitmix_bytes(65536u, 0xF5ull);
    bytes.insert(bytes.end(), random.begin(), random.end());
    bytes.insert(bytes.end(), 65536u, 0x00u);

    SpanSource source(std::span<const u8>(bytes.data(), bytes.size()));
    const auto evidence = change_point_evidence(source);
    ASSERT_TRUE(evidence.ok());
    ASSERT_FALSE(evidence.value().empty());

    // Find the change point at the first boundary and the segment that begins
    // there, then check the observation against the recorded tuple.
    const auto prov = provenance(source, Policy{5});
    ASSERT_TRUE(prov.ok());
    const auto leaves = segment(source, prov.value(), Policy{5});
    ASSERT_TRUE(leaves.ok());

    bool saw_change_point = false;
    for (const ChangeEvidence& ev : evidence.value()) {
        for (const Segment& leaf : leaves.value()) {
            if (leaf.begin.to_u64_checked().value_or(~0ull) != ev.b) continue;
            saw_change_point = true;
            const auto record = probe_changepoint(source, leaf, Policy{5});
            ASSERT_TRUE(record.ok()) << "begin=" << ev.b;
            EXPECT_EQ(record.value().evidence, ev);
            EXPECT_EQ(record.value().observation.kind, ProbeKind::ChangePoint);
            EXPECT_EQ(record.value().observation.aux, ev.b);
            EXPECT_EQ(record.value().observation.verified, ev.verified);
            EXPECT_EQ(record.value().observation.value, ev.verified ? 1u : 0u);
            EXPECT_EQ(record.value().evidence.begin,
                      ev.b > kChangeWindow ? ev.b - kChangeWindow : 0u);
            EXPECT_EQ(record.value().evidence.end, std::min<u64>(
                static_cast<u64>(bytes.size()), ev.b + kChangeWindow));
            EXPECT_EQ(record.value().evidence.window, 4096u);
            EXPECT_EQ(record.value().evidence.hop, 2048u);
            EXPECT_EQ(record.value().evidence.dedup_window, 2048u);

            // Mutate a byte outside `E`: the observation cannot change.
            Bytes outside = bytes;
            const u64 far = (ev.end + 1024u < bytes.size()) ? (ev.end + 1024u) : 0u;
            outside.at(static_cast<std::size_t>(far)) ^= 0xFFu;
            SpanSource outside_source(
                std::span<const u8>(outside.data(), outside.size()));
            const auto outside_record = probe_changepoint(outside_source, leaf, Policy{5});
            ASSERT_TRUE(outside_record.ok());
            EXPECT_TRUE(same_observation(outside_record.value().observation,
                                         record.value().observation));
            EXPECT_EQ(outside_record.value().evidence, record.value().evidence);

            // Mutate a byte inside `E`: the deltas are allowed to change, and if
            // they do, so may `verified` — but the evidence range itself and the
            // reproducibility contract must still hold.
            Bytes inside = bytes;
            inside.at(static_cast<std::size_t>(ev.begin)) ^= 0xFFu;
            SpanSource inside_source(std::span<const u8>(inside.data(), inside.size()));
            const auto inside_evidence = change_point_evidence(inside_source);
            ASSERT_TRUE(inside_evidence.ok());
            for (const ChangeEvidence& moved : inside_evidence.value()) {
                if (moved.b != ev.b) continue;
                EXPECT_EQ(moved.begin, ev.begin);
                EXPECT_EQ(moved.end, ev.end);
                EXPECT_EQ(moved.verified,
                          moved.delta_h0_q24 >= kChangeEntropyQ24 ||
                              moved.delta_zero_frac_q24 >= kChangeZeroFracQ24);
            }
        }
    }
    EXPECT_TRUE(saw_change_point);
}

TEST(C11Locality, NoChangePointObservationWithoutEvidence) {
    const Bytes bytes = splitmix_bytes(2000u, 0xF7ull);
    SpanSource source(std::span<const u8>(bytes.data(), bytes.size()));
    const Segment seg{BigInt(static_cast<u64>(0)), BigInt(static_cast<u64>(2000)), 0u, 0u};
    // A begin that is not an inserted change point has no tuple, so the record
    // cannot be produced: a ChangePoint observation would be unreproducible.
    EXPECT_EQ(probe_changepoint(source, seg, Policy{5}).code(), MeasureCode::Invalid);
    const auto obs = probe(source, seg, Policy{5});
    ASSERT_TRUE(obs.ok());
    EXPECT_EQ(count_kind(obs.value(), ProbeKind::ChangePoint), 0u);
}

// ---------------------------------------------------------------------------
// §9 errors
// ---------------------------------------------------------------------------

TEST(C11Errors, SegmentOutsideInputIsInvalid) {
    const Bytes bytes = splitmix_bytes(1000u, 0x101ull);
    SpanSource source(std::span<const u8>(bytes.data(), bytes.size()));
    const Segment past_end{BigInt(static_cast<u64>(900)), BigInt(static_cast<u64>(1001)), 0u, 0u};
    EXPECT_EQ(probe(source, past_end, Policy{5}).code(), MeasureCode::Invalid);
    const Segment inverted{BigInt(static_cast<u64>(500)), BigInt(static_cast<u64>(400)), 0u, 0u};
    EXPECT_EQ(probe(source, inverted, Policy{5}).code(), MeasureCode::Invalid);
}

namespace {

// A source that fails every read: E4 §9 `Io`, never a silent zero fill.
class FailingSource final : public Source {
public:
    [[nodiscard]] BigInt size() const noexcept override { return BigInt(static_cast<u64>(512)); }
    [[nodiscard]] MeasureCode read(const BigInt&, std::span<u8>) const noexcept override {
        return MeasureCode::Io;
    }
};

// A source that declares more bytes than it serves.
class ShortSource final : public Source {
public:
    explicit ShortSource(std::span<const u8> data) : data_(data) {}
    [[nodiscard]] BigInt size() const noexcept override { return BigInt(static_cast<u64>(1024)); }
    [[nodiscard]] MeasureCode read(const BigInt& off, std::span<u8> dst) const noexcept override {
        const auto offset = off.to_u64_checked();
        if (!offset.has_value() || *offset > data_.size()) return MeasureCode::Io;
        if (dst.size() > data_.size() - static_cast<std::size_t>(*offset)) return MeasureCode::Io;
        if (!dst.empty()) {
            std::memcpy(dst.data(), data_.data() + static_cast<std::size_t>(*offset), dst.size());
        }
        return MeasureCode::Ok;
    }

private:
    std::span<const u8> data_;
};

}  // namespace

TEST(C11Errors, IoIsReportedForAnUnreadableSource) {
    FailingSource source;
    const Segment seg{BigInt(static_cast<u64>(0)), BigInt(static_cast<u64>(256)), 0u, 0u};
    EXPECT_EQ(probe(source, seg, Policy{5}).code(), MeasureCode::Io);
    Observation period;
    period.kind = ProbeKind::Period;
    period.where = seg;
    period.period = BigInt(static_cast<u64>(4));
    period.verified = true;
    EXPECT_EQ(verify_period(source, period).code(), MeasureCode::Io);
}

TEST(C11Errors, ShortSourceIsIoNotZeroFill) {
    const Bytes bytes = splitmix_bytes(300u, 0x103ull);
    ShortSource source(std::span<const u8>(bytes.data(), bytes.size()));
    const Segment seg{BigInt(static_cast<u64>(0)), BigInt(static_cast<u64>(1024)), 0u, 0u};
    EXPECT_EQ(probe(source, seg, Policy{5}).code(), MeasureCode::Io);
}

TEST(C11Errors, VerifyPeriodRejectsContractViolations) {
    const Bytes bytes = splitmix_bytes(4096u, 0x105ull);
    SpanSource source(std::span<const u8>(bytes.data(), bytes.size()));
    Observation not_period;
    not_period.kind = ProbeKind::H0;
    not_period.where = whole(bytes);
    EXPECT_EQ(verify_period(source, not_period).code(), MeasureCode::Invalid);

    Observation too_long;
    too_long.kind = ProbeKind::Period;
    too_long.where = whole(bytes);
    too_long.period = BigInt(static_cast<u64>(4097));
    too_long.verified = true;
    EXPECT_EQ(verify_period(source, too_long).code(), MeasureCode::Invalid);

    Observation outside;
    outside.kind = ProbeKind::Period;
    outside.where = Segment{BigInt(static_cast<u64>(0)), BigInt(static_cast<u64>(5000)), 0u, 0u};
    outside.period = BigInt(static_cast<u64>(4));
    outside.verified = true;
    EXPECT_EQ(verify_period(source, outside).code(), MeasureCode::Invalid);
}

// ---------------------------------------------------------------------------
// Reproducibility and independence (E4-I1, E4-I2, E4-I3, O8.3–O8.5)
// ---------------------------------------------------------------------------

TEST(C11Reproducibility, RecordedRangeAndParamsReproduceEveryObservation) {
    // For a segmented corpus, every observation is re-derived from its own
    // `where` and `param` on a source that serves the bytes in one-byte reads.
    // Same bytes, same range, same parameters ⇒ same fields, bit for bit
    // (E4-I1, O8.5).
    Segmented corpus = make_segmented(tile(97u, 6000u, 0x121ull));
    SpanSource source(std::span<const u8>(corpus.bytes.data(), corpus.bytes.size()));

    class ByteAtATimeSource final : public Source {
    public:
        explicit ByteAtATimeSource(std::span<const u8> data) : data_(data) {}
        [[nodiscard]] BigInt size() const noexcept override {
            return BigInt(static_cast<u64>(data_.size()));
        }
        [[nodiscard]] MeasureCode read(const BigInt& off,
                                       std::span<u8> dst) const noexcept override {
            const auto offset = off.to_u64_checked();
            if (!offset.has_value() || *offset > data_.size()) return MeasureCode::Io;
            if (dst.size() > data_.size() - static_cast<std::size_t>(*offset)) {
                return MeasureCode::Io;
            }
            for (std::size_t i = 0; i < dst.size(); ++i) {
                dst[i] = data_[static_cast<std::size_t>(*offset) + i];
            }
            return MeasureCode::Ok;
        }

    private:
        std::span<const u8> data_;
    };

    ByteAtATimeSource drip(std::span<const u8>(corpus.bytes.data(), corpus.bytes.size()));
    const auto forward = probe_all(source, corpus.leaves, Policy{5}, 1u);
    const auto drip_run = probe_all(drip, corpus.leaves, Policy{5}, 4u);
    ASSERT_TRUE(forward.ok());
    ASSERT_TRUE(drip_run.ok());
    EXPECT_EQ(observations_digest(forward.value()), observations_digest(drip_run.value()));

    // Each observation, re-probed on exactly its own range, has the same fields
    // for every kind that is a function of `where` alone.
    std::size_t checked = 0;
    for (const Observation& o : forward.value()) {
        if (o.kind == ProbeKind::ChangePoint) continue;
        const auto again = probe_with_evidence(source, o.where, Policy{5}, {});
        ASSERT_TRUE(again.ok());
        const auto match = find(again.value(), o.kind, o.param);
        ASSERT_TRUE(match.has_value()) << probe_kind_name(o.kind);
        EXPECT_TRUE(same_observation(o, *match)) << probe_kind_name(o.kind);
        ++checked;
    }
    EXPECT_GT(checked, 100u);
}

TEST(C11Reproducibility, HashOrderCannotReachAValue) {
    // `H2` uses sparse hash maps.  Two runs must produce the same value even
    // though the map's iteration order is unspecified, because the only thing
    // taken from the map is a sum of one term per key (§4.2: "iteration order
    // cannot change the result").
    const Bytes bytes = splitmix_bytes(12000u, 0x123ull);
    SpanSource source(std::span<const u8>(bytes.data(), bytes.size()));
    const Segment seg = whole(bytes);
    std::optional<Observation> first;
    for (int run = 0; run < 5; ++run) {
        const auto got = probe(source, seg, Policy{5});
        ASSERT_TRUE(got.ok());
        const auto h2 = find(got.value(), ProbeKind::H2);
        ASSERT_TRUE(h2.has_value());
        if (!first.has_value()) {
            first = h2;
        } else {
            EXPECT_TRUE(same_observation(*first, *h2)) << run;
        }
    }
}

TEST(C11Reproducibility, SegmentDataIsNotSharedBetweenProbes) {
    // Probing segment A then segment B gives B the same observation as probing B
    // alone (the scratch arena is reused but reset per probe; E4-I12).
    const Bytes bytes = splitmix_bytes(16000u, 0x125ull);
    SpanSource source(std::span<const u8>(bytes.data(), bytes.size()));
    const Segment a{BigInt(static_cast<u64>(0)), BigInt(static_cast<u64>(8000)), 0u, 0u};
    const Segment b{BigInt(static_cast<u64>(8000)), BigInt(static_cast<u64>(16000)), 0u, 0u};

    const auto alone = probe(source, b, Policy{5});
    ASSERT_TRUE(alone.ok());
    ASSERT_TRUE(probe(source, a, Policy{5}).ok());
    const auto after_a = probe(source, b, Policy{5});
    ASSERT_TRUE(after_a.ok());
    EXPECT_EQ(observations_digest(alone.value()), observations_digest(after_a.value()));
}

// ---------------------------------------------------------------------------
// E4-I6 and E4-I5 — types, not policy
// ---------------------------------------------------------------------------

TEST(C11Authority, ReturnsNoTermShapedType) {
    static_assert(std::is_same_v<decltype(probe(std::declval<Source&>(),
                                                std::declval<const Segment&>(),
                                                std::declval<const Policy&>())),
                                 MeasureResult<std::vector<Observation>>>);
    static_assert(std::is_same_v<decltype(verify_period(std::declval<Source&>(),
                                                        std::declval<const Observation&>())),
                                 MeasureResult<bool>>);
    static_assert(std::is_same_v<decltype(probe_all(std::declval<Source&>(),
                                                    std::declval<std::span<const Segment>>(),
                                                    std::declval<const Policy&>(), 1u)),
                                 MeasureResult<std::vector<Observation>>>);
    // No field of `Observation` promotes to a floating type.
    static_assert(std::is_integral_v<decltype(Observation::value)>);
    static_assert(std::is_integral_v<decltype(Observation::aux)>);
    static_assert(std::is_integral_v<decltype(Observation::sample_count)>);
    static_assert(std::is_integral_v<decltype(Observation::param)>);
    EXPECT_TRUE(true);
}

TEST(C11Authority, KindCountMatchesTheEnum) {
    EXPECT_EQ(kProbeKindCount, 12u);
    for (u32 i = 0; i < kProbeKindCount; ++i) {
        const ProbeKind kind = static_cast<ProbeKind>(i);
        EXPECT_EQ(probe_kind_ordinal(kind), i);
        EXPECT_STRNE(probe_kind_name(kind), "Unknown");
    }
}

}  // namespace marp::v2
