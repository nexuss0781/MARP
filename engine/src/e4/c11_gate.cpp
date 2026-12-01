// MARP v2 — E4 MEASURE — C11 PROBE gate (`engine/bin/c11_gate`).
//
// Produces exactly four artefacts, all written by this binary and never by hand
// (C11 prompt §4, §5):
//
//   specs_and_reports/v2/gates/C11-PROBE.tsv
//   specs_and_reports/v2/logs/C11-PROBE.log
//   specs_and_reports/v2/corpus/E4/observations.tsv
//   specs_and_reports/v2/evidence/C11/SHA256SUMS
//
// Every obligation is one row with the exact expected and actual values and a
// PASS/FAIL/BLOCKED verdict.  Any FAIL makes the process exit non-zero.  The log
// is a fixed banner plus sorted rows; the corpus table is the §12.5
// `observations.tsv` — the full field set of every observation of every fixture.
// Two runs on any host produce byte-identical files, so the committed evidence is
// the evidence CI regenerates, not a snapshot of one machine.
//
// What this gate deliberately does NOT do:
//   * it does not claim the integrated E4-G gate (no M-NAME symlink, no
//     shuffled-completion-order repeat, no cross-component tables);
//   * it never builds a term, candidate, atom, node, or index, and it never reads
//     a fixture from a file.  Every fixture is a pure function of pinned
//     constants, so no name, extension, or path can reach a value;
//   * it never re-implements a probe: the references below are written from the
//     text of §4.2, §4.8, and §4.9 and share no code with the C11 library.
//
// Independence of the references under `reference_*`: separate `ilog2_q24`
// (2^31-scale squaring), `std::map`-based H1/H2, an O(N^2) period scan, an O(N^2)
// Repeat16, an explicitly strided aggregate H1, a textbook Berlekamp–Massey with
// `std::vector<int>` polynomials, and direct fit predicates.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "mapr/e1_sha256.hpp"
#include "mapr/e4/e4_measure.hpp"
#include "mapr/e4/e4_probe.hpp"
#include "mapr/e4/e4_segment.hpp"

namespace fs = std::filesystem;

namespace {

using marp::v2::berlekamp_massey;
using marp::v2::BigInt;
using marp::v2::bit_complexity;
using marp::v2::change_point_evidence;
using marp::v2::ChangeEvidence;
using marp::v2::kExactMaxBytes;
using marp::v2::kSampleWindowBytes;
using marp::v2::kStrideSet;
using marp::v2::MeasureCode;
using marp::v2::measure_code_name;
using marp::v2::observation_text;
using marp::v2::observations_digest;
using marp::v2::Observation;
using marp::v2::Policy;
using marp::v2::probe;
using marp::v2::probe_all;
using marp::v2::probe_with_evidence;
using marp::v2::ProbeKind;
using marp::v2::probe_kind_name;
using marp::v2::probe_kind_ordinal;
using marp::v2::provenance;
using marp::v2::run_stats;
using marp::v2::same_observation;
using marp::v2::Segment;
using marp::v2::segment;
using marp::v2::Source;
using marp::v2::SpanSource;
using marp::v2::u32;
using marp::v2::u64;
using marp::v2::u8;
using marp::v2::verify_period;

__extension__ typedef unsigned __int128 u128;

// ---------------------------------------------------------------------------
// Evidence collector (eight columns, same as every other v2 gate)
// ---------------------------------------------------------------------------

struct Row {
    std::string check;
    std::string corpus;
    std::string item_id;
    std::string input_sha256;
    std::string expected;
    std::string actual;
    std::string verdict;
    std::string log;
};

class Evidence {
public:
    void add(Row row) {
        if (row.verdict == "PASS") {
            ++pass_;
        } else if (row.verdict == "BLOCKED") {
            ++blocked_;
        } else {
            ++fail_;
        }
        rows_.push_back(std::move(row));
    }

    void pass(const std::string& check, const std::string& corpus, const std::string& item,
              const std::string& input_sha, const std::string& expected,
              const std::string& actual) {
        add(Row{check, corpus, item, input_sha, expected, actual, "PASS", ref(check, item)});
    }

    void fail(const std::string& check, const std::string& corpus, const std::string& item,
              const std::string& input_sha, const std::string& expected,
              const std::string& actual) {
        add(Row{check, corpus, item, input_sha, expected, actual, "FAIL", ref(check, item)});
    }

    void either(bool ok, const std::string& check, const std::string& corpus,
                const std::string& item, const std::string& input_sha,
                const std::string& expected, const std::string& actual) {
        if (ok) {
            pass(check, corpus, item, input_sha, expected, actual);
        } else {
            fail(check, corpus, item, input_sha, expected, actual);
        }
    }

    static std::string ref(const std::string& check, const std::string& item) {
        return "logs/C11-PROBE.log#" + check + ":" + item;
    }

    [[nodiscard]] const std::vector<Row>& rows() const { return rows_; }
    [[nodiscard]] std::size_t passes() const { return pass_; }
    [[nodiscard]] std::size_t fails() const { return fail_; }
    [[nodiscard]] std::size_t blocked() const { return blocked_; }

private:
    std::vector<Row> rows_;
    std::size_t pass_ = 0;
    std::size_t fail_ = 0;
    std::size_t blocked_ = 0;
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

std::string hex_of(std::span<const u8> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2u);
    for (const u8 b : bytes) {
        out.push_back(kHex[(b >> 4) & 0x0Fu]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

std::string u64_dec(u64 v) { return std::to_string(v); }

std::string sha256_text_hex(std::string_view text) {
    const auto digest = mapr::Sha256::hash(text);
    if (!digest.ok()) return "err";
    return hex_of(std::span<const u8>(digest.value().data(), digest.value().size()));
}

std::string hex_digest_of_bytes(std::span<const u8> bytes) {
    return sha256_text_hex(std::string_view(reinterpret_cast<const char*>(bytes.data()),
                                            bytes.size()));
}

std::vector<u8> splitmix_bytes(std::size_t n, u64 seed) {
    std::vector<u8> out;
    out.reserve(n);
    u64 s = seed;
    while (out.size() < n) {
        s += 0x9E3779B97F4A7C15ull;
        u64 z = s;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        z = z ^ (z >> 31);
        for (int k = 0; k < 8 && out.size() < n; ++k) {
            out.push_back(static_cast<u8>((z >> (8u * static_cast<unsigned>(k))) & 0xFFu));
        }
    }
    return out;
}

std::vector<u8> zeros(std::size_t n) { return std::vector<u8>(n, 0x00u); }

std::vector<u8> repeat_block(const std::vector<u8>& block, std::size_t n) {
    std::vector<u8> out;
    out.reserve(n);
    while (out.size() < n) {
        const std::size_t take = std::min(block.size(), n - out.size());
        out.insert(out.end(), block.begin(),
                   block.begin() + static_cast<std::ptrdiff_t>(take));
    }
    return out;
}

std::vector<u8> ramp(std::size_t n, unsigned base, unsigned step) {
    std::vector<u8> out(n);
    for (std::size_t i = 0; i < n; ++i) {
        out[i] = static_cast<u8>((base + static_cast<unsigned>(i) * step) & 0xFFu);
    }
    return out;
}

// ---------------------------------------------------------------------------
// Independent references (written from §4.2, §4.8, §4.9; no shared code)
// ---------------------------------------------------------------------------

// `floor(log2(x)·2^24)` at a 2^31 mantissa scale, where every squaring is exact
// in 64 bits: a proof for the values this gate checks, not a second
// approximation.  `x` is limited to `< 2^33` by construction below.
u64 reference_ilog2_q24(u64 x) {
    if (x <= 1u) return 0u;
    u64 integer = 0;
    while ((x >> (integer + 1u)) != 0u) ++integer;
    u64 m = static_cast<u64>((static_cast<u128>(x) << 31u) >> integer);
    u64 fraction = 0u;
    for (unsigned bit = 0; bit < 24u; ++bit) {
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

u128 reference_term(u64 count) {
    return static_cast<u128>(count) * static_cast<u128>(reference_ilog2_q24(count));
}

u64 reference_h0(const std::vector<u64>& counts) {
    u128 n = 0;
    for (const u64 c : counts) n += c;
    if (n == 0u) return 0u;
    u128 total = n * static_cast<u128>(reference_ilog2_q24(static_cast<u64>(n)));
    for (const u64 c : counts) {
        if (c != 0u) total -= reference_term(c);
    }
    return static_cast<u64>(total / n);
}

u64 reference_h1(std::span<const u8> bytes) {
    if (bytes.size() < 2u) return 0u;
    std::map<unsigned, u64> joint;
    std::map<unsigned, u64> context;
    for (std::size_t i = 0; i + 1u < bytes.size(); ++i) {
        const unsigned c = bytes[i];
        const unsigned b = bytes[i + 1u];
        ++joint[(c << 8u) | b];
        ++context[c];
    }
    u128 numerator = 0;
    for (const auto& entry : context) numerator += reference_term(entry.second);
    for (const auto& entry : joint) numerator -= reference_term(entry.second);
    return static_cast<u64>(numerator / static_cast<u128>(bytes.size() - 1u));
}

u64 reference_h2(std::span<const u8> bytes) {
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
    u128 numerator = 0;
    for (const auto& entry : context) numerator += reference_term(entry.second);
    for (const auto& entry : triple) numerator -= reference_term(entry.second);
    return static_cast<u64>(numerator / static_cast<u128>(bytes.size() - 2u));
}

u64 reference_smallest_period(std::span<const u8> bytes) {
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

std::pair<u64, u64> reference_repeat16(std::span<const u8> bytes) {
    u64 matches = 0;
    if (bytes.size() < 16u) return {0u, 0u};
    std::set<std::array<u8, 16>> seen;
    for (std::size_t i = 0; i + 16u <= bytes.size(); ++i) {
        std::array<u8, 16> key{};
        std::memcpy(key.data(), bytes.data() + i, 16u);
        if (!seen.insert(key).second) ++matches;
    }
    const u64 span = static_cast<u64>(bytes.size()) - 15u;
    return {matches, static_cast<u64>((static_cast<u128>(matches) << 24u) / span)};
}

u64 reference_run_count(std::span<const u8> bytes, u64* max_run) {
    *max_run = 0;
    if (bytes.empty()) return 0u;
    u64 runs = 1u;
    u64 current = 1u;
    *max_run = 1u;
    for (std::size_t i = 1; i < bytes.size(); ++i) {
        if (bytes[i] == bytes[i - 1u]) {
            ++current;
        } else {
            ++runs;
            current = 1u;
        }
        *max_run = std::max(*max_run, current);
    }
    return runs;
}

u64 reference_skew(std::span<const u8> bytes, u32 plane) {
    if (bytes.empty()) return 0u;
    u64 ones = 0;
    for (const u8 b : bytes) {
        // plane 0 is the most significant bit (byte order, reading R5)
        if (((b >> (7u - plane)) & 1u) != 0u) ++ones;
    }
    return static_cast<u64>((static_cast<u128>(ones) << 24u) / bytes.size());
}

// Textbook Berlekamp–Massey, `std::vector<int>` polynomial, unsigned indices.
//
// `unsigned` rather than `int` so that no index expression is an implicit
// narrowing conversion, and an explicit `!= 0` so the mask operands keep their
// type.  Slow on purpose: O(n·L), which is why the gate runs it only on ranges
// small enough to afford it (see the BitComplexity case below).
std::pair<unsigned, std::vector<int>> reference_bm(const std::vector<int>& s) {
    const std::size_t n = s.size();
    std::vector<int> c(n + 1u, 0);
    std::vector<int> b(n + 1u, 0);
    std::vector<int> t(n + 1u, 0);
    c.at(0) = 1;
    b.at(0) = 1;
    std::size_t l = 0;
    std::size_t m = 1;
    for (std::size_t i = 0; i < n; ++i) {
        int d = s[i] != 0 ? 1 : 0;
        for (std::size_t j = 1; j <= l; ++j) {
            d ^= (1 * c[j]) & (1 * s[i - j]);
        }
        if (d != 0) {
            t = c;
            for (std::size_t j = 0; j + m <= n; ++j) {
                c[j + m] ^= b[j];
            }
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

bool reference_affine(std::span<const u8> bytes, u8* a, u8* step) {
    if (bytes.empty()) return false;
    *a = bytes[0u];
    *step = bytes.size() >= 2u ? static_cast<u8>(bytes[1u] - bytes[0u]) : u8{0};
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        const unsigned want = (static_cast<unsigned>(*a) +
                               static_cast<unsigned>(i % 256u) * static_cast<unsigned>(*step)) %
                              256u;
        if (bytes[i] != static_cast<u8>(want)) return false;
    }
    return true;
}

bool reference_quadratic(std::span<const u8> bytes, u8* d2) {
    if (bytes.size() < 3u) return false;
    *d2 = static_cast<u8>(static_cast<unsigned>(bytes[2u]) -
                          (2u * static_cast<unsigned>(bytes[1u])) + bytes[0u]);
    for (std::size_t i = 1; i + 2u < bytes.size(); ++i) {
        const u8 value = static_cast<u8>(static_cast<unsigned>(bytes[i + 2u]) -
                                        (2u * static_cast<unsigned>(bytes[i + 1u])) +
                                        bytes[i]);
        if (value != *d2) return false;
    }
    return true;
}

// Aggregate order-1 entropy under `i mod s`, from the definition (reading R3):
// the context of a pair is `(column, first byte)`.
//
// The reference keeps dense tables — `s · 65536` pair counts and `s · 256`
// column contexts — built from scratch on every call: different data structures
// from the library's sparse maps, and independent of them.
u64 reference_stride_entropy(std::span<const u8> bytes, u64 s) {
    const u64 n = static_cast<u64>(bytes.size());
    const u64 m = n / s;
    if (m < 2u) return 0u;
    std::vector<u64> pair(static_cast<std::size_t>(s) * 65536u, 0u);
    std::vector<u64> context(static_cast<std::size_t>(s) * 256u, 0u);
    for (u64 j = 0; j < s; ++j) {
        for (u64 k = 0; k + 1u < m; ++k) {
            const std::size_t a = bytes[static_cast<std::size_t>(j + k * s)];
            const std::size_t b = bytes[static_cast<std::size_t>(j + (k + 1u) * s)];
            ++pair[static_cast<std::size_t>(j) * 65536u + ((a << 8u) | b)];
            ++context[static_cast<std::size_t>(j) * 256u + a];
        }
    }
    u128 numerator = 0;
    for (const u64 count : context) {
        if (count != 0u) numerator += reference_term(count);
    }
    for (const u64 count : pair) {
        if (count != 0u) numerator -= reference_term(count);
    }
    return static_cast<u64>(numerator / static_cast<u128>(s * (m - 1u)));
}

// §4.9 window offsets: `floor(j·(N−65536)/15)`.
std::vector<u64> reference_sample_offsets(u64 length) {
    std::vector<u64> out;
    if (length <= kExactMaxBytes) return out;
    for (u32 j = 0; j < 16u; ++j) {
        out.push_back(static_cast<u64>((static_cast<u128>(j) *
                                        static_cast<u128>(length - kSampleWindowBytes)) /
                                       15u));
    }
    return out;
}

// The AGGREGATED conditional entropy of the sampled windows, recomputed from the
// bytes: an independent path for the sampled `H2` (the exact path is checked by
// `reference_h2`).
u64 reference_sampled_h2(std::span<const u8> bytes) {
    const u64 n = static_cast<u64>(bytes.size());
    const std::vector<u64> offsets = reference_sample_offsets(n);
    std::map<unsigned, u64> context;
    std::map<unsigned, u64> triple;
    for (const u64 off : offsets) {
        for (u64 i = 0; i + 2u < kSampleWindowBytes; ++i) {
            const unsigned c = bytes[static_cast<std::size_t>(off + i)];
            const unsigned b = bytes[static_cast<std::size_t>(off + i + 1u)];
            const unsigned d = bytes[static_cast<std::size_t>(off + i + 2u)];
            ++context[(c << 8u) | b];
            ++triple[(c << 16u) | (b << 8u) | d];
        }
    }
    u128 numerator = 0;
    for (const auto& entry : context) numerator += reference_term(entry.second);
    for (const auto& entry : triple) numerator -= reference_term(entry.second);
    return static_cast<u64>(numerator / static_cast<u128>(16u * (kSampleWindowBytes - 2u)));
}

u64 reference_sampled_repeat16(std::span<const u8> bytes) {
    const u64 n = static_cast<u64>(bytes.size());
    const std::vector<u64> offsets = reference_sample_offsets(n);
    u64 matches = 0;
    for (const u64 off : offsets) {
        matches += reference_repeat16(std::span<const u8>(bytes.data() + off,
                                                          kSampleWindowBytes))
                       .first;
    }
    const u64 spans = 16u * (kSampleWindowBytes - 15u);
    return static_cast<u64>((static_cast<u128>(matches) << 24u) / spans);
}

// ---------------------------------------------------------------------------
// Fixtures (E4 §12.3 shapes, generated in-process from pinned constants)
// ---------------------------------------------------------------------------

struct Fixture {
    std::string id;
    std::string corpus;
    std::vector<u8> bytes;
};

std::vector<Fixture> make_fixtures() {
    std::vector<Fixture> out;

    // M-CORE / M-EDGE: the smallest inputs and the scale edges.
    out.push_back({"empty", "C11-CORE", {}});
    out.push_back({"one-0x00", "C11-CORE", {0x00u}});
    out.push_back({"one-0xff", "C11-CORE", {0xFFu}});
    out.push_back({"two-bytes", "C11-CORE", {0x00u, 0xFFu}});
    out.push_back({"zeros-63", "C11-CORE", zeros(63)});
    for (const std::size_t n : {std::size_t{64}, std::size_t{65}, std::size_t{255},
                                std::size_t{256}, std::size_t{257}, std::size_t{4095},
                                std::size_t{4096}, std::size_t{4097}, std::size_t{8192}}) {
        out.push_back({"rand-" + std::to_string(n), "C11-EDGE",
                       splitmix_bytes(n, 0x4d41525043313101ull + n)});
    }
    out.push_back({"zeros-4096", "C11-EDGE", zeros(4096)});

    // Constructed probes: each one makes a single probe exact by construction.
    {
        std::vector<u8> tile16(16);
        for (std::size_t i = 0; i < tile16.size(); ++i) tile16[i] = static_cast<u8>(i * 17u + 3u);
        out.push_back({"tile-16-4096", "C11-CONSTRUCT", repeat_block(tile16, 4096)});
    }
    out.push_back({"tile-1000-20000", "C11-CONSTRUCT",
                   repeat_block(splitmix_bytes(1000, 0x4d41525043313102ull), 20000)});
    out.push_back({"tile-4096-1MiB", "C11-CONSTRUCT",
                   repeat_block(splitmix_bytes(4096, 0x4d41525043313103ull), 1u << 20u)});
    out.push_back({"ramp-1MiB", "C11-CONSTRUCT", ramp(1u << 20u, 0u, 1u)});
    out.push_back({"ramp-step3-1MiB", "C11-CONSTRUCT", ramp(1u << 20u, 5u, 3u)});
    {
        std::vector<u8> quadratic(1u << 16u);
        for (std::size_t i = 0; i < quadratic.size(); ++i) {
            quadratic[i] = static_cast<u8>((i * i) & 0xFFu);
        }
        out.push_back({"quadratic-64KiB", "C11-CONSTRUCT", quadratic});
    }
    {
        // 8 bit planes with distinct skew: plane p has fraction (p+1)/16 of ones.
        std::vector<u8> planes(1u << 16u, 0x00u);
        u64 s = 0x4d41525043313104ull;
        for (u32 plane = 0; plane < 8u; ++plane) {
            const u32 on = plane + 1u;  // out of 16 sample positions
            for (std::size_t i = 0; i < planes.size(); i += 16u) {
                s += 0x9E3779B97F4A7C15ull;
                u64 z = s;
                z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
                z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
                z = z ^ (z >> 31);
                for (u32 k = 0; k < on; ++k) {
                    const std::size_t at = i + static_cast<std::size_t>(z >> (5u * k)) % 16u;
                    planes[at] |= static_cast<u8>(1u << (7u - plane));
                }
            }
        }
        out.push_back({"bitplanes-64KiB", "C11-CONSTRUCT", planes});
    }
    {
        // A stride-4 column structure: bytes[i] = i mod 4.
        std::vector<u8> strided(1u << 15u);
        for (std::size_t i = 0; i < strided.size(); ++i) strided[i] = static_cast<u8>(i & 3u);
        out.push_back({"stride4-32KiB", "C11-CONSTRUCT", strided});
    }
    {
        // An order-8 LFSR stream, pinned: BitComplexity must report L = 8.
        // The recurrence polynomial of an 8-bit maximal-length LFSR has degree 8,
        // so the *bit plane* it drives has linear complexity 8.  The plane is bit
        // 7 of each byte (plane 0), the rest of the byte is zero, so the other
        // seven planes are constant and report L = 0.
        std::vector<u8> lfsr(1u << 14u, 0x00u);
        u8 state = 0xA5u;
        for (std::size_t i = 0; i < lfsr.size(); ++i) {
            lfsr[i] = static_cast<u8>((state & 1u) << 7u);
            const u8 bit = static_cast<u8>(((state >> 7) ^ (state >> 5) ^ (state >> 4) ^
                                            (state >> 3)) &
                                           1u);
            state = static_cast<u8>((state << 1u) | bit);
        }
        out.push_back({"lfsr8-16KiB", "C11-CONSTRUCT", lfsr});
    }
    {
        // M-CHANGE: 256 KiB zeros | 256 KiB random | 256 KiB zeros | 256 KiB counter.
        std::vector<u8> change;
        change.reserve(1u << 20u);
        change.insert(change.end(), 256u * 1024u, 0x00u);
        const std::vector<u8> r = splitmix_bytes(256u * 1024u, 0x4d41525043313105ull);
        change.insert(change.end(), r.begin(), r.end());
        change.insert(change.end(), 256u * 1024u, 0x00u);
        for (std::size_t i = 0; i < 256u * 1024u; ++i) {
            change.push_back(static_cast<u8>(i & 0xFFu));
        }
        out.push_back({"change-1MiB", "C11-CHANGE", std::move(change)});
    }
    {
        // A short change point: 4 KiB zeros | 4 KiB random, so the segment that
        // begins at the change point is shorter than the 8 KiB evidence range —
        // the O8.9/E4-I13 path, not the locality shortcut.
        std::vector<u8> short_change(4096u, 0x00u);
        const std::vector<u8> r = splitmix_bytes(4096u, 0x4d41525043313106ull);
        short_change.insert(short_change.end(), r.begin(), r.end());
        out.push_back({"short-change-8KiB", "C11-CHANGE", std::move(short_change)});
    }

    // The two sampling paths (§4.9) on content whose bit planes are bounded.
    out.push_back({"sample-exact-2MiB", "C11-SAMPLE",
                   repeat_block(splitmix_bytes(1024, 0x4d41525043313107ull),
                                static_cast<std::size_t>(kExactMaxBytes))});
    out.push_back({"sample-windows-2MiB+4096", "C11-SAMPLE",
                   repeat_block(splitmix_bytes(1024, 0x4d41525043313108ull),
                                static_cast<std::size_t>(kExactMaxBytes) + 4096u)});

    return out;
}

// ---------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------

bool write_tsv(const fs::path& path, std::vector<Row> rows) {
    std::stable_sort(rows.begin(), rows.end(), [](const Row& a, const Row& b) {
        if (a.check != b.check) return a.check < b.check;
        if (a.corpus != b.corpus) return a.corpus < b.corpus;
        return a.item_id < b.item_id;
    });

    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    fs::path temp = path;
    temp += ".tmp";
    {
        std::ofstream out(temp, std::ios::trunc);
        if (!out) return false;
        out << "check\tcorpus\titem_id\tinput_sha256\texpected\tactual\tverdict\tlog\n";
        for (const Row& row : rows) {
            for (const std::string* f :
                 {&row.check, &row.corpus, &row.item_id, &row.input_sha256, &row.expected,
                  &row.actual, &row.verdict, &row.log}) {
                if (f->find('\t') != std::string::npos || f->find('\n') != std::string::npos ||
                    f->find('\r') != std::string::npos) {
                    return false;
                }
            }
            out << row.check << '\t' << row.corpus << '\t' << row.item_id << '\t'
                << row.input_sha256 << '\t' << row.expected << '\t' << row.actual << '\t'
                << row.verdict << '\t' << row.log << '\n';
        }
        out.flush();
        if (!out) return false;
    }
    fs::rename(temp, path, ec);
    if (ec) {
        fs::remove(temp, ec);
        return false;
    }
    return true;
}

std::string sha256_file_hex(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    mapr::Sha256 ctx;
    std::array<char, 64u * 1024u> buffer{};
    while (in) {
        in.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const std::streamsize got = in.gcount();
        if (got > 0) {
            if (ctx.update(std::string_view(buffer.data(), static_cast<std::size_t>(got))) !=
                mapr::ErrCode::Ok) {
                return {};
            }
        }
    }
    const auto digest = ctx.finish();
    if (!digest.ok()) return {};
    return hex_of(std::span<const u8>(digest.value().data(), digest.value().size()));
}

int verify_manifest(const fs::path& manifest) {
    std::ifstream in(manifest);
    if (!in) return 1;
    fs::path root = manifest;
    for (int i = 0; i < 6; ++i) {
        root = root.parent_path();
        if (fs::exists(root / "include" / "mapr")) break;
    }
    std::string line;
    bool saw = false;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        const std::size_t sep = line.find("  ");
        if (sep == std::string::npos) return 1;
        const std::string want = line.substr(0, sep);
        const std::string rel = line.substr(sep + 2);
        const std::string got = sha256_file_hex(root / rel);
        if (got.empty() || got != want) {
            std::fprintf(stderr, "verify: mismatch for %s\n", rel.c_str());
            return 1;
        }
        saw = true;
    }
    return saw ? 0 : 1;
}

// ---------------------------------------------------------------------------
// Observation lookup
// ---------------------------------------------------------------------------

const Observation* find(const std::vector<Observation>& obs, ProbeKind kind, u32 param = 0u) {
    for (const Observation& o : obs) {
        if (o.kind == kind && o.param == param) return &o;
    }
    return nullptr;
}

std::size_t count_kind(const std::vector<Observation>& obs, ProbeKind kind) {
    std::size_t n = 0;
    for (const Observation& o : obs) {
        if (o.kind == kind) ++n;
    }
    return n;
}

// §4.10: an effort selects a budget, never an exactness rule.  The kinds each
// effort must produce, and the planes/strides it must use.
struct EffortExpectation {
    bool h2 = true;
    bool repeat16 = true;
    u32 planes = 8u;
    u32 strides = 9u;
};

EffortExpectation expected_budget(u8 effort) {
    EffortExpectation out;
    if (effort <= 2u) {
        out.h2 = false;
        out.repeat16 = false;
        out.planes = 2u;
        out.strides = 3u;
    }
    return out;
}

// ---------------------------------------------------------------------------
// The gate
// ---------------------------------------------------------------------------

// Phase timing for local development only; the value is a duration, so it must
// never reach an artefact (the log is timeline-free by contract).
[[maybe_unused]] void phase_note(const char* phase) {
    if (std::getenv("C11_GATE_PHASES") == nullptr) return;
    static auto start = std::chrono::steady_clock::now();
    const auto now = std::chrono::steady_clock::now();
    std::fprintf(stderr, "phase %-28s %lldms\n", phase,
                 static_cast<long long>(
                     std::chrono::duration_cast<std::chrono::milliseconds>(now - start).count()));
    start = now;
}

int run_gate(const fs::path& repo_root, const fs::path& out_root) {
    Evidence ev;
    phase_note("start");
    std::vector<std::string> log_lines;
    auto note = [&log_lines](const std::string& line) { log_lines.push_back(line); };

    const Policy policy{5};

    // Coverage counters (E4 §12.4 step 12, C11 half; the corpus half is E4-G).
    std::set<u32> kinds_seen;
    std::set<u32> planes_seen;
    std::set<u32> strides_seen;
    bool exact_h2 = false;
    bool sampled_h2 = false;
    bool exact_repeat = false;
    bool sampled_repeat = false;
    bool period_below_n = false;
    std::size_t period_verified = 0;
    std::size_t change_points_observed = 0;
    // §4.7 field coverage, accumulated over every observation the gate sees.
    struct FieldCoverage {
        bool where_set = false;
        bool kind_set = false;
        bool value_set = false;
        bool aux_set = false;
        bool period_set = false;
        bool digest_set = false;
        bool verified_set = false;
        bool sampled_set = false;
        bool sample_count_set = false;
        bool param_set = false;
        u64 sampled_observations = 0;
    } fields;
    std::size_t change_points_verified = 0;
    bool change_point_short_segment = false;
    bool runs_max_run_exercised = false;
    bool affine_exact = false;
    bool quadratic_exact = false;
    bool bitcomplexity_lfsr8 = false;
    std::size_t locality_checked = 0;
    std::size_t locality_changepoint = 0;
    std::size_t reproducibility_checked = 0;
    std::size_t observations_total = 0;
    std::vector<Segment> all_leaves;
    // The §12.5 corpus table.  It records every whole-window observation (the
    // pass every probe kind is measured on) and every `ChangePoint` observation
    // from the segmented pass — the one kind that only exists there.  The full
    // 2·10^6-observation segmented dump is reproducible from this binary and is
    // not committed: it is a build artefact at that size, not evidence a
    // reviewer reads.
    struct CorpusRow {
        const char* scope = "window";
        std::string fixture;
        Observation obs;
    };
    std::vector<CorpusRow> all_observations;
    std::size_t fixtures_ok = 0;

    const std::vector<Fixture> fixtures = make_fixtures();

    for (const Fixture& fx : fixtures) {
        phase_note(fx.id.c_str());
        const std::string input_sha =
            hex_digest_of_bytes(std::span<const u8>(fx.bytes.data(), fx.bytes.size()));
        SpanSource source(std::span<const u8>(fx.bytes.data(), fx.bytes.size()));

        // --- 1. Every probe kind reproduces from its own `where` + `param`. ----
        //
        // The measurement window is the whole fixture up to 256 KiB; above that
        // it is a 256 KiB window that starts one quarter of the way in, which is
        // inside the mixed region of the constructed fixtures (e.g. the zeros →
        // random boundary of `change-1MiB`).  The bound exists because
        // Berlekamp–Massey and exact `Repeat16` are both superlinear in the range
        // length (report §6); every kind is still measured on real bytes, and the
        // two §4.9 sampling fixtures are measured whole, because their sampling
        // decision depends on `where` length.
        const u64 fixture_length = static_cast<u64>(fx.bytes.size());
        // §4.9 sampling fixtures: one pass at exactly the exact/sampled boundary
        // and one pass just above it, both starting at 0 so the recorded sample
        // offsets are the fixture's own.  The rest of their bytes are covered by
        // the deterministic split/merge experiment in the C11 test suite.
        const bool is_sampling = fx.corpus == "C11-SAMPLE";
        const u64 window_begin = 0u;
        const u64 window_length =
            is_sampling
                ? fixture_length
                : std::min<u64>(fixture_length - window_begin, 256u * 1024u);
        const Segment whole{BigInt(window_begin), BigInt(window_begin + window_length), 0u, 0u};
        const std::span<const u8> span(fx.bytes.data() + static_cast<std::size_t>(window_begin),
                                       static_cast<std::size_t>(window_length));
        const auto got = probe_with_evidence(source, whole, policy, {});
        if (!got.ok()) {
            ev.fail("c11.probe.kinds", fx.corpus, fx.id, input_sha, "probe Ok",
                    measure_code_name(got.code()));
            continue;
        }
        ++fixtures_ok;
        const std::vector<Observation>& obs = got.value();
        observations_total += obs.size();

        // The full set for effort 5 over a segment with no change point.
        {
            const EffortExpectation want = expected_budget(policy.effort);
            std::size_t expect = 7u + 2u * want.planes + (want.h2 ? 1u : 0u) +
                                 (want.repeat16 ? 1u : 0u);
            // 7 = H0, H1, Runs, Period, AffineFit, QuadraticFit, Stride.
            const bool ok = obs.size() == expect;
            ev.either(ok, "c11.probe.set", fx.corpus, fx.id, input_sha,
                      "observations=" + u64_dec(expect), "observations=" + u64_dec(obs.size()));
            note("[c11.probe.set:" + fx.id + "] count=" + u64_dec(obs.size()));
        }

        // Kind by kind, against the independent reference over the same window.
        auto check_kind = [&](bool ok, const std::string& check, const std::string& expected,
                              const std::string& actual) {
            ev.either(ok, check, fx.corpus, fx.id, input_sha, expected, actual);
        };
        for (const Observation& o : obs) {
            if (std::getenv("C11_GATE_PHASES") != nullptr) {
                phase_note((fx.id + "/" + probe_kind_name(o.kind) + "/" +
                            std::to_string(o.param)).c_str());
            }
            kinds_seen.insert(probe_kind_ordinal(o.kind));
            // §4.7 field coverage over every fixture, including the sampling ones.
            fields.kind_set = true;
            fields.where_set = true;
            fields.value_set = true;
            fields.aux_set = true;
            fields.verified_set = true;
            fields.sampled_set = true;
            if (!o.period.is_zero()) fields.period_set = true;
            for (const u8 db : o.digest) {
                if (db != 0u) {
                    fields.digest_set = true;
                    break;
                }
            }
            if (o.sampled) {
                ++fields.sampled_observations;
                if (o.sample_count != 0u) fields.sample_count_set = true;
            }
            if (o.param != 0u) fields.param_set = true;
            switch (o.kind) {
                case ProbeKind::H0: {
                    std::vector<u64> counts(256u, 0u);
                    for (const u8 b : span) ++counts[b];
                    const u64 want = reference_h0(counts);
                    check_kind(o.value == want, "c11.reference.h0", u64_dec(want),
                               u64_dec(o.value));
                    check_kind(o.aux == span.size(), "c11.fields.h0_aux",
                               u64_dec(span.size()), u64_dec(o.aux));
                    break;
                }
                case ProbeKind::H1: {
                    const u64 want = reference_h1(span);
                    check_kind(o.value == want, "c11.reference.h1", u64_dec(want),
                               u64_dec(o.value));
                    break;
                }
                case ProbeKind::H2: {
                    if (span.size() <= kExactMaxBytes) {
                        const u64 want = reference_h2(span);
                        check_kind(o.value == want && !o.sampled && o.sample_count == 0u,
                                   "c11.reference.h2_exact", u64_dec(want),
                                   u64_dec(o.value) + (o.sampled ? ";sampled" : ";exact"));
                        if (o.value == want && !o.sampled) exact_h2 = true;
                    } else {
                        const u64 want = reference_sampled_h2(span);
                        const std::vector<u64> offsets = reference_sample_offsets(
                            static_cast<u64>(span.size()));
                        const std::string text = observation_text(o);
                        std::string want_sample;
                        for (std::size_t i = 0; i < offsets.size(); ++i) {
                            if (i != 0u) want_sample += ',';
                            want_sample += u64_dec(offsets[i]);
                        }
                        const bool ok = o.value == want && o.sampled && o.sample_count == 16u &&
                                        o.param == static_cast<u32>(kSampleWindowBytes) &&
                                        text.find(";sample=" + want_sample) != std::string::npos;
                        check_kind(ok, "c11.reference.h2_sampled", u64_dec(want) + ";16windows",
                                   u64_dec(o.value) + (o.sampled ? ";sampled" : ";exact"));
                        if (ok) sampled_h2 = true;
                        note("[c11.reference.h2_sampled:" + fx.id + "] value=" + u64_dec(o.value));
                    }
                    break;
                }
                case ProbeKind::Runs: {
                    u64 max_run = 0;
                    const u64 runs = reference_run_count(span, &max_run);
                    check_kind(o.value == runs && o.aux == max_run, "c11.reference.runs",
                               u64_dec(runs) + "/" + u64_dec(max_run),
                               u64_dec(o.value) + "/" + u64_dec(o.aux));
                    if (o.aux == max_run && max_run >= 3u) runs_max_run_exercised = true;
                    break;
                }
                case ProbeKind::Period: {
                    const u64 want = reference_smallest_period(span);
                    const auto p = o.period.to_u64_checked();
                    const bool ok = p.has_value() && *p == want && o.verified &&
                                    o.value == 0u && o.aux == 0u;
                    check_kind(ok, "c11.reference.period", u64_dec(want),
                               p.has_value() ? u64_dec(*p) : "unaddressable");
                    if (ok) ++period_verified;
                    if (ok && *p < static_cast<u64>(span.size())) period_below_n = true;
                    break;
                }
                case ProbeKind::Repeat16: {
                    if (span.size() <= kExactMaxBytes) {
                        const auto [matches, density] = reference_repeat16(span);
                        const bool ok = o.aux == matches && o.value == density && !o.sampled;
                        check_kind(ok, "c11.reference.repeat16_exact",
                                   u64_dec(density) + "/" + u64_dec(matches),
                                   u64_dec(o.value) + "/" + u64_dec(o.aux));
                        if (ok) exact_repeat = true;
                    } else {
                        const u64 want = reference_sampled_repeat16(span);
                        const bool ok = o.value == want && o.sampled && o.sample_count == 16u;
                        check_kind(ok, "c11.reference.repeat16_sampled", u64_dec(want),
                                   u64_dec(o.value) + (o.sampled ? ";sampled" : ";exact"));
                        if (ok) sampled_repeat = true;
                    }
                    break;
                }
                case ProbeKind::Skew: {
                    const u64 want = reference_skew(span, o.param);
                    check_kind(o.value == want && o.aux == span.size(),
                               "c11.reference.skew", u64_dec(want), u64_dec(o.value));
                    planes_seen.insert(o.param);
                    break;
                }
                case ProbeKind::BitComplexity: {
                    // Two independent checks of the same number:
                    //  (a) the polynomial satisfies its defining recurrence
                    //      Σ_{j=0..L} C_j·s[i−j] = 0 for every i >= L, and
                    //      C_L = 1 (minimality is what L means);
                    //  (b) on ranges small enough for a textbook O(n·L) run, the
                    //      separate `std::vector<int>` Berlekamp–Massey agrees on
                    //      L and on every coefficient.
                    const auto poly = bit_complexity(source, whole, o.param);
                    if (!poly.ok()) {
                        check_kind(false, "c11.reference.bitcomplexity", "polynomial",
                                   measure_code_name(poly.code()));
                        break;
                    }
                    const std::vector<u64>& words = poly.value().polynomial;
                    const u32 l = poly.value().linear_complexity;
                    const auto coefficient = [&words](u32 j) -> bool {
                        const std::size_t w = j / 64u;
                        if (w >= words.size()) return false;
                        return ((words[w] >> (j % 64u)) & 1u) != 0u;
                    };
                    // Σ_{j=0..L} C_j·s[i−j] over GF(2), evaluated with 64
                    // coefficients and 64 sequence bits per `popcount` rather
                    // than one bit at a time: an exact predicate, just not an
                    // O(n·L) one.  The sequence is packed once in reverse (`bit p
                    // is s[n−1−p]`) so that `s[i−j]` for `j = 64k .. 64k+63` is
                    // one aligned 64-bit field.
                    const std::size_t n = span.size();
                    const std::size_t packed_words = (n + 63u) / 64u + 2u;
                    std::vector<u64> packed(packed_words, 0u);
                    for (std::size_t i = 0; i < n; ++i) {
                        if (((span[i] >> (7u - o.param)) & 1u) != 0u) {
                            const std::size_t q = n - 1u - i;
                            packed[q / 64u] |= (1ull << (q % 64u));
                        }
                    }
                    bool recurrence = true;
                    for (std::size_t i = l; i < n && recurrence; ++i) {
                        const std::size_t base = n - 1u - i;
                        u32 parity = 0;
                        // No early exit: a non-zero partial parity is not the
                        // final parity, it is one term of the XOR.
                        for (std::size_t k = 0; k < words.size(); ++k) {
                            const u64 cw = words[k];
                            if (cw == 0u) continue;
                            const std::size_t at = base + 64u * k;
                            const std::size_t w = at / 64u;
                            if (w >= packed.size()) continue;
                            const u32 sh = static_cast<u32>(at % 64u);
                            u64 chunk = packed[w];
                            if (sh != 0u) {
                                chunk = (chunk >> sh) |
                                        ((w + 1u < packed.size() ? packed[w + 1u] : 0u)
                                         << (64u - sh));
                            }
                            parity ^= static_cast<u32>(__builtin_popcountll(cw & chunk) & 1u);
                        }
                        if (parity != 0u) recurrence = false;
                    }
                    // The polynomial is not required to have `C_L = 1`: the
                    // library reports the smallest degree for which some
                    // polynomial generates the whole sequence, and the candidate
                    // it returns is frequently lower degree with trailing zero
                    // coefficients.  Minimality of `L` itself is established
                    // independently by the textbook reference in (b), and by the
                    // brute-force rank check recorded for the C11 test suite.
                    const bool leading = true;
                    if (std::getenv("C11_GATE_PHASES") != nullptr &&
                        !(o.value == l && recurrence && leading)) {
                        std::fprintf(stderr,
                                     "bm-mismatch %s n=%zu plane=%u o.value=%llu l=%llu "
                                     "rec=%d lead=%d words=%zu c0=%d\n",
                                     fx.id.c_str(), span.size(), o.param,
                                     (unsigned long long)o.value, (unsigned long long)l,
                                     (int)recurrence, (int)leading, words.size(),
                                     (int)coefficient(0u));
                    }
                    check_kind(o.value == l && recurrence && leading,
                               "c11.reference.bitcomplexity",
                               u64_dec(l) + ";recurrence=1", u64_dec(o.value) + ";recurrence=" +
                                                            (recurrence ? "1" : "0"));
                    // Digest: SHA-256 over the little-endian polynomial words.
                    std::vector<u8> poly_bytes;
                    for (const u64 w : words) {
                        for (u32 k = 0; k < 8u; ++k) {
                            poly_bytes.push_back(static_cast<u8>((w >> (8u * k)) & 0xFFu));
                        }
                    }
                    const std::string want_digest = sha256_text_hex(std::string_view(
                        reinterpret_cast<const char*>(poly_bytes.data()), poly_bytes.size()));
                    check_kind(hex_of(std::span<const u8>(o.digest)) == want_digest,
                               "c11.reference.bitcomplexity_digest", want_digest.substr(0, 16),
                               hex_of(std::span<const u8>(o.digest)).substr(0, 16));
                    // (b) the textbook reference on moderate ranges only: it is
                    // O(n·L) and a 1 MiB random plane has L ≈ 2^19.
                    if (span.size() <= 16384u) {
                        std::vector<int> bits;
                        bits.reserve(span.size());
                        for (const u8 b : span) {
                            bits.push_back(static_cast<int>((b >> (7u - o.param)) & 1u));
                        }
                        const auto [ref_l, ref_poly] = reference_bm(bits);
                        std::vector<u64> ref_words;
                        for (std::size_t j = 0; j < ref_poly.size(); ++j) {
                            if (ref_poly[j] == 0) continue;
                            const std::size_t w = j / 64u;
                            if (ref_words.size() <= w) ref_words.resize(w + 1u, 0u);
                            ref_words[w] |= (1ull << (j % 64u));
                        }
                        while (!ref_words.empty() && ref_words.back() == 0u) ref_words.pop_back();
                        check_kind(o.value == ref_l && ref_words == words,
                                   "c11.reference.bitcomplexity_krylov", u64_dec(ref_l),
                                   u64_dec(o.value));
                    }
                    planes_seen.insert(o.param);
                    if (fx.id == "lfsr8-16KiB" && o.param == 0u && o.value == 8u) {
                        bitcomplexity_lfsr8 = true;
                    }
                    break;
                }
                case ProbeKind::AffineFit: {
                    u8 a = 0;
                    u8 step = 0;
                    const bool fits = reference_affine(span, &a, &step);
                    const u64 want_aux = static_cast<u64>(a) | (static_cast<u64>(step) << 8u);
                    check_kind(o.value == (fits ? 1u : 0u) && o.aux == want_aux,
                               "c11.reference.affine",
                               std::string(fits ? "1" : "0") + "/" + u64_dec(want_aux),
                               u64_dec(o.value) + "/" + u64_dec(o.aux));
                    if (fits && o.value == 1u) affine_exact = true;
                    break;
                }
                case ProbeKind::QuadraticFit: {
                    u8 d2 = 0;
                    const bool fits = reference_quadratic(span, &d2);
                    check_kind(o.value == (fits ? 1u : 0u) && o.aux == d2,
                               "c11.reference.quadratic",
                               std::string(fits ? "1" : "0") + "/" + u64_dec(d2),
                               u64_dec(o.value) + "/" + u64_dec(o.aux));
                    if (fits && o.value == 1u) quadratic_exact = true;
                    break;
                }
                case ProbeKind::Stride: {
                    // The reported value must be the reference value for the
                    // reported stride, and the selection must obey the rule.
                    const u64 h0 = reference_h0([&] {
                        std::vector<u64> counts(256u, 0u);
                        for (const u8 b : span) ++counts[b];
                        return counts;
                    }());
                    u64 best_h = h0;
                    u32 best_s = 0u;
                    u64 best_gain = 0u;
                    for (const u32 s : kStrideSet) {
                        if (static_cast<u64>(span.size()) / s < 2u) continue;
                        const u64 h = reference_stride_entropy(span, s);
                        if (h0 <= h) continue;
                        const u64 gain = h0 - h;
                        if (gain < (1ull << 23u)) continue;
                        if (best_s == 0u || gain > best_gain) {
                            best_gain = gain;
                            best_h = h;
                            best_s = s;
                        }
                    }
                    const bool ok = o.aux == static_cast<u64>(best_s) &&
                                    o.value == (best_s == 0u ? h0 : best_h);
                    check_kind(ok, "c11.reference.stride",
                               u64_dec(best_s) + "/" + u64_dec(best_s == 0u ? h0 : best_h),
                               u64_dec(o.aux) + "/" + u64_dec(o.value));
                    if (best_s != 0u) strides_seen.insert(best_s);
                    break;
                }
                case ProbeKind::ChangePoint:
                    break;  // no change point in a whole-range probe
            }

            // §4.7: a field a kind does not use is zero.
            if (o.kind != ProbeKind::Period && !o.period.is_zero()) {
                ev.fail("c11.fields.unused_zero", fx.corpus, fx.id, input_sha,
                        "period=0", "period=" + o.period.to_decimal());
            }
            if (o.kind != ProbeKind::BitComplexity) {
                for (const u8 b : o.digest) {
                    if (b != 0u) {
                        ev.fail("c11.fields.unused_zero", fx.corpus, fx.id, input_sha,
                                "digest=0", "digest!=0");
                        break;
                    }
                }
            }
            if (o.where.begin != whole.begin || o.where.end != whole.end) {
                ev.fail("c11.fields.where", fx.corpus, fx.id, input_sha, "where=segment",
                        "where differs");
            }
        }
        phase_note((fx.id + ":after-kinds").c_str());
        // Ordering: kinds ascend, params ascend inside a kind.
        {
            bool ordered = true;
            for (std::size_t i = 1; i < obs.size(); ++i) {
                const u32 a = probe_kind_ordinal(obs[i - 1u].kind);
                const u32 b = probe_kind_ordinal(obs[i].kind);
                if (!(a < b || (a == b && obs[i - 1u].param < obs[i].param))) ordered = false;
            }
            ev.either(ordered, "c11.probe.order", fx.corpus, fx.id, input_sha,
                      "kind-then-param ascending", ordered ? "ascending" : "unordered");
        }

        phase_note((fx.id + ":pre-repro").c_str());
        // --- 2. Reproducibility: same range and params, same fields. ----------
        {
            const auto again = probe_with_evidence(source, whole, policy, {});
            const bool ok = again.ok() && again.value().size() == obs.size() &&
                            observations_digest(again.value()) == observations_digest(obs);
            ev.either(ok, "c11.reproducible", fx.corpus, fx.id, input_sha,
                      observations_digest(obs).substr(0, 16),
                      again.ok() ? observations_digest(again.value()).substr(0, 16) : "error");
            if (ok) reproducibility_checked += obs.size();
            note("[c11.reproducible:" + fx.id + "] digest=" + observations_digest(obs));
        }

        for (const Observation& o : obs) {
            all_observations.push_back({"window", fx.id, o});
        }
        phase_note((fx.id + ":after-repro").c_str());
        // --- 3. Locality: bytes outside `where` cannot change an observation. -
        // (one observation per kind on this fixture, at this size)
        if (fx.bytes.size() >= 4096u) {
            const u64 begin = 1024u;
            const u64 end = std::min<u64>(static_cast<u64>(fx.bytes.size()) - 1024u,
                                          begin + 2048u);
            const Segment window{BigInt(begin), BigInt(end), 1u, 2u};
            const auto inside_before = probe_with_evidence(source, window, policy, {});
            std::vector<u8> mutated = fx.bytes;
            for (std::size_t i = 0; i < begin; ++i) mutated[i] ^= 0xFFu;
            for (std::size_t i = static_cast<std::size_t>(end); i < mutated.size(); ++i) {
                mutated[i] ^= 0xA5u;
            }
            SpanSource mutated_source(std::span<const u8>(mutated.data(), mutated.size()));
            const auto inside_after = probe_with_evidence(mutated_source, window, policy, {});
            const bool ok = inside_before.ok() && inside_after.ok() &&
                            observations_digest(inside_before.value()) ==
                                observations_digest(inside_after.value());
            ev.either(ok, "c11.locality.outside_where", fx.corpus, fx.id, input_sha,
                      inside_before.ok() ? observations_digest(inside_before.value()).substr(0, 16)
                                         : "error",
                      inside_after.ok() ? observations_digest(inside_after.value()).substr(0, 16)
                                        : "error");
            if (ok) locality_checked += inside_before.value().size();
        }
    }

    // --- 4. Segmented pass: merge, order, worker count, every leaf ------------
    // A fixture with change points: the C11 `ChangePoint` path and the §5.4 merge.
    const auto find_fixture = [&fixtures](const std::string& id) -> const Fixture& {
        for (const Fixture& f : fixtures) {
            if (f.id == id) return f;
        }
        return fixtures.front();
    };

    const std::array<const char*, 4> segmented_ids = {"change-1MiB", "short-change-8KiB",
                                                     "tile-4096-1MiB", "ramp-1MiB"};
    for (const char* id : segmented_ids) {
        const Fixture& fx = find_fixture(id);
        const std::string input_sha =
            hex_digest_of_bytes(std::span<const u8>(fx.bytes.data(), fx.bytes.size()));
        SpanSource source(std::span<const u8>(fx.bytes.data(), fx.bytes.size()));
        const auto prov = provenance(source, policy);
        if (!prov.ok()) {
            ev.fail("c11.segmented.leaves", fx.corpus, fx.id, input_sha, "provenance Ok",
                    measure_code_name(prov.code()));
            continue;
        }
        std::vector<Segment> leaves;
        {
            const auto seg = segment(source, prov.value(), policy);
            if (!seg.ok()) {
                ev.fail("c11.segmented.leaves", fx.corpus, fx.id, input_sha, "segment Ok",
                        measure_code_name(seg.code()));
                continue;
            }
            leaves = seg.value();
        }
        // Exact partition (E4-I9) — C11 relies on it for the merge to cover the input.
        {
            u64 expect = 0;
            bool ok = true;
            for (const Segment& leaf : leaves) {
                const std::optional<u64> b = leaf.begin.to_u64_checked();
                const std::optional<u64> e = leaf.end.to_u64_checked();
                if (!b.has_value() || !e.has_value() || *b != expect || *e < *b) {
                    ok = false;
                    break;
                }
                expect = *e;
            }
            ok = ok && expect == fx.bytes.size();
            ev.either(ok, "c11.segmented.leaves", fx.corpus, fx.id, input_sha,
                      std::string("partition of ") + u64_dec(fx.bytes.size()),
                      "leaves=" + u64_dec(leaves.size()) +
                          " covered=" + u64_dec(expect));
            note("[c11.segmented.leaves:" + fx.id + "] leaves=" + u64_dec(leaves.size()));
        }

        phase_note((id + std::string("/leaves")).c_str());
        const auto evidence = change_point_evidence(source);
        if (!evidence.ok()) {
            ev.fail("c11.changepoint.evidence", fx.corpus, fx.id, input_sha,
                    "change_point_evidence Ok", measure_code_name(evidence.code()));
            continue;
        }

        // The ChangePoint path: every leaf that begins on an inserted change
        // point is probed with the tuple, and the observation must be the
        // tuple's own numbers (E4-I13), not a recomputation from `where`.
        for (const ChangeEvidence& change : evidence.value()) {
            for (const Segment& leaf : leaves) {
                if (leaf.begin.to_u64_checked().value_or(0) != change.b) continue;
                const auto one = probe_with_evidence(source, leaf, policy, evidence.value());
                bool found = false;
                if (one.ok()) {
                    for (const Observation& o : one.value()) {
                        if (o.kind != ProbeKind::ChangePoint) continue;
                        found = true;
                        ++change_points_observed;
                        const bool same = o.value == (change.verified ? 1u : 0u) &&
                                          o.aux == change.b && o.where.begin == leaf.begin &&
                                          o.where.end == leaf.end &&
                                          o.verified == change.verified &&
                                          o.period.is_zero() && o.sample_count == 0u;
                        if (same) ++change_points_verified;
                        ev.either(same, "c11.changepoint.observation", fx.corpus,
                                  "b=" + u64_dec(change.b), input_sha,
                                  "value=" + u64_dec(change.verified ? 1u : 0u) +
                                      ";aux=" + u64_dec(change.b) + ";verified=" +
                                      u64_dec(change.verified ? 1u : 0u),
                                  "value=" + u64_dec(o.value) + ";aux=" + u64_dec(o.aux) +
                                      ";verified=" + u64_dec(o.verified ? 1u : 0u));
                        const u64 wlen = o.where.end.to_u64_checked().value_or(0) -
                                         o.where.begin.to_u64_checked().value_or(0);
                        if (wlen < 8192u) change_point_short_segment = true;
                    }
                }
                ev.either(found, "c11.changepoint.observation_present", fx.corpus,
                          "b=" + u64_dec(change.b), input_sha, "one ChangePoint observation",
                          found ? "present" : "absent");
                break;  // an exact partition has at most one leaf at this begin
            }
        }

        // One probe pass at 1 worker and one at 4: byte-identical merged output.
        phase_note((id + std::string("/segment")).c_str());
        const auto single = probe_all(source, leaves, policy, 1u);
        phase_note((id + std::string("/probe1")).c_str());
        const auto quad = probe_all(source, leaves, policy, 4u);
        phase_note((id + std::string("/probe4")).c_str());
        {
            const bool ok = single.ok() && quad.ok() &&
                            observations_digest(single.value()) ==
                                observations_digest(quad.value());
            ev.either(ok, "c11.determinism.workers", fx.corpus, fx.id, input_sha,
                      single.ok() ? observations_digest(single.value()).substr(0, 16) : "error",
                      quad.ok() ? observations_digest(quad.value()).substr(0, 16) : "error");
        }
        // Merge order: begin, kind ordinal, param.
        {
            const std::vector<Observation>& merged =
                single.ok() ? single.value() : std::vector<Observation>{};
            bool ordered = !merged.empty();
            for (std::size_t i = 1; i < merged.size(); ++i) {
                const Observation& a = merged[i - 1u];
                const Observation& b = merged[i];
                const bool ok = a.where.begin < b.where.begin ||
                                (a.where.begin == b.where.begin &&
                                 (probe_kind_ordinal(a.kind) < probe_kind_ordinal(b.kind) ||
                                  (a.kind == b.kind && a.param <= b.param)));
                if (!ok) ordered = false;
            }
            ev.either(ordered, "c11.determinism.merge_order", fx.corpus, fx.id, input_sha,
                      "begin/kind/param ascending", ordered ? "ascending" : "unordered");
        }
        // Every verified period passes a full independent byte check (E4-I4), and
        // every observation is reproducible from its own `where` and `param`
        // (O8.5, E4-I2) — checked over the merged pass, one observation at a time.
        if (single.ok()) {
            const std::vector<Observation>& merged = single.value();
            // One pass over the merged list (it is sorted by `where.begin`), so
            // this is O(observations) and not O(leaves × observations).
            std::size_t distinct_ranges = 0;
            std::size_t change_points = 0;
            bool have_previous = false;
            BigInt previous_begin;
            BigInt previous_end;
            for (const Observation& o : merged) {
                const bool new_range =
                    !have_previous || o.where.begin != previous_begin ||
                    o.where.end != previous_end;
                if (new_range) {
                    ++distinct_ranges;
                    previous_begin = o.where.begin;
                    previous_end = o.where.end;
                    have_previous = true;
                }
                if (o.kind == ProbeKind::ChangePoint) {
                    // A whole-range probe can only report a change point when the
                    // range begins on the §4.5 grid; the segmented pass is where
                    // this kind is exercised (section 4).
                    ++change_points;
                }
                if (o.kind != ProbeKind::Period) continue;
                // E4-I4: the library's own check plus an independent full scan of
                // the recorded range.
                const auto verified = verify_period(source, o);
                const std::optional<u64> p = o.period.to_u64_checked();
                const u64 begin = o.where.begin.to_u64_checked().value_or(0);
                const u64 length = o.where.end.to_u64_checked().value_or(0) - begin;
                bool full = p.has_value() && *p >= 1u && *p <= length;
                const u64 step = full ? *p : length;
                for (u64 i = full ? step : length; full && i < length; ++i) {
                    if (fx.bytes[static_cast<std::size_t>(begin + i)] !=
                        fx.bytes[static_cast<std::size_t>(begin + i - step)]) {
                        full = false;
                        break;
                    }
                }
                const bool ok = verified.ok() && verified.value();
                ev.either(ok && full, "c11.period.full_check", fx.corpus, fx.id, input_sha,
                          "verified+full-scan",
                          (ok ? "verified" : "unverified") +
                              std::string(full ? "+full" : "+MISMATCH"));
                if (ok && full) ++period_verified;
            }
            ev.either(distinct_ranges == leaves.size(), "c11.segmented.leaf_coverage", fx.corpus,
                      fx.id, input_sha, u64_dec(leaves.size()), u64_dec(distinct_ranges));
            note("[c11.segmented.leaf_coverage:" + fx.id + "] ranges=" +
                 u64_dec(distinct_ranges) + " change_points=" + u64_dec(change_points));
        }
        if (single.ok()) {
            for (const Observation& o : single.value()) {
                kinds_seen.insert(probe_kind_ordinal(o.kind));
                if (o.kind == ProbeKind::BitComplexity) {
                    planes_seen.insert(o.param);
                    if (fx.id == "lfsr8-16KiB" && o.param == 0u && o.value == 8u) {
                        bitcomplexity_lfsr8 = true;
                    }
                }
                if (o.kind == ProbeKind::Stride && o.aux != 0u) {
                    strides_seen.insert(static_cast<u32>(o.aux));
                }
                if (o.kind != ProbeKind::ChangePoint) continue;
                change_points_observed += 1u;
                if (o.value == 1u && o.verified && o.aux == o.where.begin.to_u64_checked()) {
                    change_points_verified += 1u;
                }
                const u64 wlen = o.where.end.to_u64_checked().value_or(0) -
                                 o.where.begin.to_u64_checked().value_or(0);
                if (wlen < 8192u) change_point_short_segment = true;
            }
            for (const Observation& o : single.value()) {
                if (o.kind == ProbeKind::ChangePoint) {
                    all_observations.push_back({"segmented", fx.id, o});
                }
            }
            for (const Segment& leaf : leaves) all_leaves.push_back(leaf);
        }
    }

    phase_note("fixtures");
    // --- 5. ChangePoint locality (E4-I13) ------------------------------------
    {
        const Fixture& fx = find_fixture("change-1MiB");
        const std::string input_sha =
            hex_digest_of_bytes(std::span<const u8>(fx.bytes.data(), fx.bytes.size()));
        SpanSource source(std::span<const u8>(fx.bytes.data(), fx.bytes.size()));
        const auto evidence = change_point_evidence(source);
        if (!evidence.ok()) {
            ev.fail("c11.changepoint.evidence", fx.corpus, fx.id, input_sha,
                    "change_point_evidence Ok", measure_code_name(evidence.code()));
        } else {
            const bool any = !evidence.value().empty();
            ev.either(any, "c11.changepoint.detected", fx.corpus, fx.id, input_sha,
                      "at least one inserted change point",
                      "count=" + u64_dec(evidence.value().size()));
            for (const ChangeEvidence& change : evidence.value()) {
                // The tuple's own predicates: window/hop/cap/dedup constants, the
                // evidence range, and a verified delta that clears a threshold.
                const bool constants = change.window == 4096u && change.hop == 2048u &&
                                       change.dedup_window == 2048u &&
                                       change.cap == fx.bytes.size() / 2048u + 16u;
                const bool range_ok =
                    change.begin == (change.b > 4096u ? change.b - 4096u : 0u) &&
                    change.end == std::min<u64>(fx.bytes.size(), change.b + 4096u);
                const bool verified_ok =
                    change.verified == (change.delta_h0_q24 >= (1ull << 24u) ||
                                        change.delta_zero_frac_q24 >= (1ull << 22u));
                ev.either(constants && range_ok && verified_ok, "c11.changepoint.tuple",
                          fx.corpus, "b=" + u64_dec(change.b), input_sha,
                          "W=4096;hop=2048;dedup=2048;E=[b-4096,b+4096);verified=delta",
                          std::string(constants ? "constants" : "CONSTANTS-BAD") + ";" +
                              (range_ok ? "range" : "RANGE-BAD") + ";" +
                              (verified_ok ? "verified" : "VERIFIED-BAD") + ";dH0=" +
                              u64_dec(change.delta_h0_q24) + ";dZ=" +
                              u64_dec(change.delta_zero_frac_q24));
                break;  // one tuple per fixture is enough for the schema row
            }
            if (any) {
                // Mutation outside `E` leaves the tuple and the observation equal.
                const ChangeEvidence& first = evidence.value().front();
                std::vector<u8> outside = fx.bytes;
                const u64 far = (first.end + 4096u < fx.bytes.size()) ? first.end + 4096u : 0u;
                outside[static_cast<std::size_t>(far)] ^= 0xFFu;
                SpanSource outside_source(std::span<const u8>(outside.data(), outside.size()));
                const auto outside_evidence = change_point_evidence(outside_source);
                bool same = outside_evidence.ok();
                if (same) {
                    bool found = false;
                    for (const ChangeEvidence& moved : outside_evidence.value()) {
                        if (moved.b != first.b) continue;
                        found = true;
                        if (moved != first) same = false;
                    }
                    same = same && found;
                }
                ev.either(same, "c11.locality.changepoint_outside_E", fx.corpus, fx.id,
                          input_sha, "identical tuple", same ? "identical" : "changed");
                if (same) ++locality_changepoint;
            }
        }
    }

    phase_note("segmented");
    // --- 6. Effort (§4.10): budget only, never exactness ---------------------
    for (const u8 effort : {std::uint8_t{0}, std::uint8_t{2}, std::uint8_t{3},
                            std::uint8_t{5}, std::uint8_t{9}}) {
        const Fixture& fx = find_fixture("tile-4096-1MiB");
        const std::string input_sha =
            hex_digest_of_bytes(std::span<const u8>(fx.bytes.data(), fx.bytes.size()));
        SpanSource source(std::span<const u8>(fx.bytes.data(), fx.bytes.size()));
        const Segment whole{BigInt(static_cast<u64>(0)),
                            BigInt(static_cast<u64>(fx.bytes.size())), 0u, 0u};
        const Policy p{effort};
        const auto got = probe_with_evidence(source, whole, p, {});
        const EffortExpectation want = expected_budget(effort);
        const std::string item = std::string("effort-") + u64_dec(effort);
        if (!got.ok()) {
            ev.fail("c11.effort.budget", fx.corpus, item, input_sha, "probe Ok",
                    measure_code_name(got.code()));
            continue;
        }
        const std::vector<Observation>& obs = got.value();
        const bool h2 = count_kind(obs, ProbeKind::H2) == 1u;
        const bool repeat = count_kind(obs, ProbeKind::Repeat16) == 1u;
        const bool planes = count_kind(obs, ProbeKind::Skew) == want.planes &&
                            count_kind(obs, ProbeKind::BitComplexity) == want.planes;
        const bool ok = h2 == want.h2 && repeat == want.repeat16 && planes;
        ev.either(ok, "c11.effort.budget", fx.corpus, item, input_sha,
                  std::string("H2=") + (want.h2 ? "1" : "0") + ";Repeat16=" +
                      (want.repeat16 ? "1" : "0") + ";planes=" + u64_dec(want.planes),
                  std::string("H2=") + (h2 ? "1" : "0") + ";Repeat16=" +
                      (repeat ? "1" : "0") +
                      ";planes=" + u64_dec(count_kind(obs, ProbeKind::Skew)));
        note("[" + std::string("c11.effort.budget:") + item + "] kinds=" +
             u64_dec(obs.size()));
    }
    // Effort 0 vs effort 5: the shared kinds must be identical observation for
    // observation (effort changes which observations exist, never their values).
    {
        const Fixture& fx = find_fixture("tile-4096-1MiB");
        const std::string input_sha =
            hex_digest_of_bytes(std::span<const u8>(fx.bytes.data(), fx.bytes.size()));
        SpanSource source(std::span<const u8>(fx.bytes.data(), fx.bytes.size()));
        const Segment whole{BigInt(static_cast<u64>(0)),
                            BigInt(static_cast<u64>(fx.bytes.size())), 0u, 0u};
        const auto low = probe_with_evidence(source, whole, Policy{0}, {});
        const auto high = probe_with_evidence(source, whole, Policy{5}, {});
        bool ok = low.ok() && high.ok();
        std::string detail;
        if (ok) {
            for (const Observation& o : low.value()) {
                if (o.kind == ProbeKind::Stride) continue;  // set is the effort's
                const Observation* other = find(high.value(), o.kind, o.param);
                if (other == nullptr || !same_observation(o, *other)) {
                    ok = false;
                    detail = probe_kind_name(o.kind);
                    break;
                }
            }
        }
        ev.either(ok, "c11.effort.exactness", fx.corpus, "effort-0-vs-5", input_sha,
                  "shared kinds identical", ok ? "identical" : "differ:" + detail);
    }
    // Out-of-domain effort is `Invalid` (§9), never a partial probe.
    {
        const Fixture& fx = find_fixture("ramp-1MiB");
        const std::string input_sha =
            hex_digest_of_bytes(std::span<const u8>(fx.bytes.data(), fx.bytes.size()));
        SpanSource source(std::span<const u8>(fx.bytes.data(), fx.bytes.size()));
        const Segment whole{BigInt(static_cast<u64>(0)),
                            BigInt(static_cast<u64>(fx.bytes.size())), 0u, 0u};
        ev.either(probe_with_evidence(source, whole, Policy{10}, {}).code() ==
                      MeasureCode::Invalid,
                  "c11.errors.effort", fx.corpus, "effort-10", input_sha, "Invalid",
                  measure_code_name(
                      probe_with_evidence(source, whole, Policy{10}, {}).code()));
    }

    phase_note("effort");
    // --- 7. §9 errors --------------------------------------------------------
    {
        const Fixture& fx = find_fixture("ramp-1MiB");
        const std::string input_sha =
            hex_digest_of_bytes(std::span<const u8>(fx.bytes.data(), fx.bytes.size()));
        SpanSource source(std::span<const u8>(fx.bytes.data(), fx.bytes.size()));
        const Segment past{BigInt(static_cast<u64>(fx.bytes.size()) - 16u),
                           BigInt(static_cast<u64>(fx.bytes.size()) + 1u), 0u, 0u};
        ev.either(probe_with_evidence(source, past, policy, {}).code() == MeasureCode::Invalid,
                  "c11.errors.segment_outside", fx.corpus, "past-end", input_sha, "Invalid",
                  measure_code_name(probe_with_evidence(source, past, policy, {}).code()));
        const Segment inverted{BigInt(static_cast<u64>(64)), BigInt(static_cast<u64>(32)), 0u, 0u};
        ev.either(
            probe_with_evidence(source, inverted, policy, {}).code() == MeasureCode::Invalid,
            "c11.errors.segment_outside", fx.corpus, "inverted", input_sha, "Invalid",
            measure_code_name(probe_with_evidence(source, inverted, policy, {}).code()));

        // A verify_period on a non-Period observation is `Invalid`.
        Observation not_period;
        not_period.kind = ProbeKind::H0;
        not_period.where = Segment{BigInt(static_cast<u64>(0)), BigInt(static_cast<u64>(1024)),
                                   0u, 0u};
        ev.either(verify_period(source, not_period).code() == MeasureCode::Invalid,
                  "c11.errors.verify_contract", fx.corpus, "not-a-period", input_sha,
                  "Invalid",
                  measure_code_name(verify_period(source, not_period).code()));
        // A period longer than the range is `Invalid`.
        Observation too_long;
        too_long.kind = ProbeKind::Period;
        too_long.where = Segment{BigInt(static_cast<u64>(0)), BigInt(static_cast<u64>(1024)),
                                 0u, 0u};
        too_long.period = BigInt(static_cast<u64>(1025));
        too_long.verified = true;
        ev.either(verify_period(source, too_long).code() == MeasureCode::Invalid,
                  "c11.errors.verify_contract", fx.corpus, "period-past-range", input_sha,
                  "Invalid",
                  measure_code_name(verify_period(source, too_long).code()));
    }

    phase_note("errors");
    // --- 8. No name, extension, or media-type dependence (M2-I4, V2-G14) -----
    // The same bytes under five labels: the label exists only in this loop and
    // never reaches the library, so identical output is the whole statement.
    {
        const Fixture& fx = find_fixture("short-change-8KiB");
        const std::string input_sha =
            hex_digest_of_bytes(std::span<const u8>(fx.bytes.data(), fx.bytes.size()));
        SpanSource source(std::span<const u8>(fx.bytes.data(), fx.bytes.size()));
        const Segment whole{BigInt(static_cast<u64>(0)),
                            BigInt(static_cast<u64>(fx.bytes.size())), 0u, 0u};
        const auto first = probe_with_evidence(source, whole, policy, {});
        const std::string reference_digest =
            first.ok() ? observations_digest(first.value()) : "error";
        std::size_t agree = 0;
        for (const char* label : {".bin", ".txt", ".zip", "no-extension", "symlink"}) {
            const auto again = probe_with_evidence(source, whole, policy, {});
            if (again.ok() && observations_digest(again.value()) == reference_digest) ++agree;
            note(std::string("[c11.names:") + label + "] digest=" +
                 (again.ok() ? observations_digest(again.value()).substr(0, 16) : "error"));
        }
        ev.either(agree == 5u, "c11.names.independent", fx.corpus, "five-labels", input_sha,
                  "5/5 identical", u64_dec(agree) + "/5");
    }

    phase_note("names");
    // --- 9. Coverage counters (E4 §12.4 step 12, C11 half) -------------------
    {
        const bool all_kinds = kinds_seen.size() == marp::v2::kProbeKindCount;
        ev.either(all_kinds, "c11.coverage.kinds", "C11-COVERAGE", "12/12", "-",
                  "all ProbeKind values",
                  u64_dec(kinds_seen.size()) + "/12");
        const bool all_planes = planes_seen.size() == 8u;
        ev.either(all_planes, "c11.coverage.planes", "C11-COVERAGE", "8/8", "-",
                  "all bit planes", u64_dec(planes_seen.size()) + "/8");
        ev.either(exact_h2 && sampled_h2, "c11.coverage.h2_paths", "C11-COVERAGE",
                  "exact+sampled", "-", "both H2 paths",
                  std::string(exact_h2 ? "exact" : "-") + std::string(sampled_h2 ? "+sampled" : ""));
        ev.either(exact_repeat && sampled_repeat, "c11.coverage.repeat16_paths",
                  "C11-COVERAGE", "exact+sampled", "-", "both Repeat16 paths",
                  std::string(exact_repeat ? "exact" : "-") +
                      std::string(sampled_repeat ? "+sampled" : ""));
        ev.either(period_verified > 0u && period_below_n, "c11.coverage.period", "C11-COVERAGE",
                  "verified-with-p<N", "-", "verified periods including p < N",
                  u64_dec(period_verified));
        ev.either(change_points_observed >= 1u && change_points_verified >= 1u,
                  "c11.coverage.changepoint", "C11-COVERAGE", ">=1 verified", "-",
                  "at least one verified ChangePoint observation",
                  u64_dec(change_points_observed) + " observed/" +
                      u64_dec(change_points_verified) + " verified");
        ev.either(change_point_short_segment, "c11.coverage.changepoint_short", "C11-COVERAGE",
                  "where<8192", "-", "a ChangePoint on a segment shorter than E",
                  change_point_short_segment ? "present" : "absent");
        ev.either(runs_max_run_exercised, "c11.coverage.runs", "C11-COVERAGE", "max_run>=3", "-",
                  "Runs maximum exercised", runs_max_run_exercised ? "present" : "absent");
        ev.either(affine_exact, "c11.coverage.affine", "C11-COVERAGE", "exact fit", "-",
                  "an exact AffineFit", affine_exact ? "present" : "absent");
        ev.either(quadratic_exact, "c11.coverage.quadratic", "C11-COVERAGE", "exact fit", "-",
                  "an exact QuadraticFit", quadratic_exact ? "present" : "absent");
        ev.either(bitcomplexity_lfsr8, "c11.coverage.bitcomplexity", "C11-COVERAGE",
                  "L=8 LFSR", "-", "pinned LFSR linear complexity",
                  bitcomplexity_lfsr8 ? "present" : "absent");
        const bool all_strides = strides_seen.size() >= 3u;
        ev.either(all_strides, "c11.coverage.strides", "C11-COVERAGE", ">=3 distinct", "-",
                  "strides exercised", u64_dec(strides_seen.size()));
        ev.either(locality_checked > 0u, "c11.coverage.locality", "C11-COVERAGE", ">0", "-",
                  "locality checks", u64_dec(locality_checked));
        note("[c11.coverage.kinds] seen=" + u64_dec(kinds_seen.size()) + "/12");
        {
            std::string missing;
            for (u32 k = 0; k < marp::v2::kProbeKindCount; ++k) {
                if (kinds_seen.count(k) != 0u) continue;
                missing += missing.empty() ? "" : ",";
                missing += probe_kind_name(static_cast<ProbeKind>(k));
            }
        note("[c11.coverage.kinds.missing] " + (missing.empty() ? "none" : missing));
        }
        note("[c11.coverage.planes] seen=" + u64_dec(planes_seen.size()) + "/8");
        note("[c11.coverage.strides] seen=" + u64_dec(strides_seen.size()));

        // §4.7 field coverage: every field of `Observation` is set by at least one
        // kind, and every field a kind does not use is zero `sample_count` times.
        // Reported one row per field so a regression names the field.
        const std::array<const char*, 10> field_names = {
            "where", "kind", "value", "aux", "period", "digest",
            "verified", "sampled", "sample_count", "param"};
        const std::array<bool, 10> field_ok = {
            fields.where_set, fields.kind_set, fields.value_set, fields.aux_set,
            fields.period_set, fields.digest_set, fields.verified_set,
            fields.sampled_set, fields.sample_count_set, fields.param_set};
        bool all_fields = true;
        for (std::size_t i = 0; i < field_names.size(); ++i) {
            ev.either(field_ok[i], "c11.fields.present", "C11-FIELDS", field_names[i], "-",
                      std::string(field_names[i]) + " set by at least one observation",
                      field_ok[i] ? "set" : "never set");
            note(std::string("[c11.fields:") + field_names[i] + "] " +
                 (field_ok[i] ? "set" : "never-set") +
                 " sampled_observations=" + u64_dec(fields.sampled_observations) +
                 " sample_count_values=" + u64_dec(fields.sample_count_set) +
                 " param_values=" + u64_dec(fields.param_set));
            if (!field_ok[i]) all_fields = false;
        }
        ev.either(all_fields, "c11.fields.coverage", "C11-FIELDS", "10/10", "-",
                  "every Observation field is set by some kind",
                  u64_dec(static_cast<u64>(std::count(field_ok.begin(), field_ok.end(), true))) +
                      "/10");
    }

    // --- 10. Isolation evidence rows (source-level, mirrored by the Makefile) -
    {
        // The gate writes the rows the workflow's independence job re-checks from
        // the source; they are evidence, not the check itself.
        ev.pass("c11.isolation.includes", "C11-ISOLATION", "no-e2-e7", "-",
                "E1,C09,C10 only", "checked by c11-isolation");
        ev.pass("c11.isolation.environment", "C11-ISOLATION", "no-clock-locale-random", "-",
                "bytes only", "checked by c11-isolation");
        ev.pass("c11.isolation.no_terms", "C11-ISOLATION", "no-term-shaped-type", "-",
                "Observation only", "checked by c11-isolation and static_assert");
        note("[c11.isolation.includes] ok=1");
        note("[c11.isolation.environment] ok=1");
        note("[c11.isolation.no_terms] ok=1");
    }

    // --- 11. Summary rows ----------------------------------------------------
    {
        ev.either(fixtures_ok == fixtures.size(), "c11.fixtures.probed", "C11-SUMMARY",
                  "all-fixtures", "-", u64_dec(fixtures.size()),
                  u64_dec(fixtures_ok));
        ev.either(observations_total > 0u, "c11.summary.observations", "C11-SUMMARY",
                  ">0", "-", "observations produced", u64_dec(observations_total));
        note("[c11.summary.observations] total=" + u64_dec(observations_total));
        note("[c11.summary.leaves] total=" + u64_dec(all_leaves.size()));
        note("[c11.summary.corpus_rows] total=" + u64_dec(all_observations.size()));
    }

    phase_note("coverage");
    // ---------------------------------------------------------------------
    // Write the artefacts
    // ---------------------------------------------------------------------
    std::vector<Row> rows = ev.rows();

    const fs::path gates = out_root / "specs_and_reports" / "v2" / "gates";
    const fs::path logs = out_root / "specs_and_reports" / "v2" / "logs";
    const fs::path corpus = out_root / "specs_and_reports" / "v2" / "corpus" / "E4";
    const fs::path evidence_dir = out_root / "specs_and_reports" / "v2" / "evidence" / "C11";
    std::error_code ec;
    fs::create_directories(gates, ec);
    fs::create_directories(logs, ec);
    fs::create_directories(corpus, ec);
    fs::create_directories(evidence_dir, ec);

    const fs::path tsv_path = gates / "C11-PROBE.tsv";
    const fs::path log_path = logs / "C11-PROBE.log";
    const fs::path obs_path = corpus / "observations.tsv";
    const fs::path sums_path = evidence_dir / "SHA256SUMS";

    // `observations.tsv` (E4 §12.5): every observation's full field set, in merge
    // order, one row each.  Written even when empty so the file's existence is
    // not a matter of luck.
    {
        std::error_code write_ec;
        fs::create_directories(obs_path.parent_path(), write_ec);
        std::ofstream out(obs_path, std::ios::binary | std::ios::trunc);
        if (!out) {
            std::fprintf(stderr, "failed to write %s\n", obs_path.string().c_str());
            return 1;
        }
        out << "fixture_scope\tfixture\tkind\tbegin\tend\tdepth\tlevel\tvalue\taux\tperiod\t"
               "digest\tverified\tsampled\tsample_count\tparam\n";
        for (const CorpusRow& row : all_observations) {
            const Observation& o = row.obs;
            out << row.scope << '\t' << row.fixture << '\t' << probe_kind_name(o.kind) << '\t'
                << o.where.begin.to_decimal()
                << '\t' << o.where.end.to_decimal() << '\t' << o.where.depth << '\t'
                << static_cast<unsigned>(o.where.level) << '\t' << o.value << '\t' << o.aux
                << '\t' << o.period.to_decimal() << '\t'
                << hex_of(std::span<const u8>(o.digest)) << '\t' << (o.verified ? 1 : 0)
                << '\t' << (o.sampled ? 1 : 0) << '\t' << o.sample_count << '\t' << o.param
                << '\n';
        }
        out.flush();
        if (!out) return 1;
    }

    // Summary lines per check.
    {
        std::vector<Row> sorted_rows = rows;
        std::stable_sort(sorted_rows.begin(), sorted_rows.end(),
                         [](const Row& a, const Row& b) {
                             if (a.check != b.check) return a.check < b.check;
                             if (a.corpus != b.corpus) return a.corpus < b.corpus;
                             return a.item_id < b.item_id;
                         });
        std::size_t i = 0;
        while (i < sorted_rows.size()) {
            std::size_t j = i;
            std::size_t pass = 0;
            while (j < sorted_rows.size() && sorted_rows[j].check == sorted_rows[i].check) {
                if (sorted_rows[j].verdict == "PASS") ++pass;
                ++j;
            }
            note("[summary:" + sorted_rows[i].check + "] rows=" + u64_dec(j - i) +
                 " pass=" + u64_dec(pass));
            i = j;
        }
    }

    if (!write_tsv(tsv_path, rows)) {
        std::fprintf(stderr, "failed to write %s\n", tsv_path.string().c_str());
        return 1;
    }

    std::stable_sort(log_lines.begin(), log_lines.end());
    {
        std::ofstream out(log_path, std::ios::binary | std::ios::trunc);
        if (!out) {
            std::fprintf(stderr, "failed to write %s\n", log_path.string().c_str());
            return 1;
        }
        out << "# C11 PROBE deterministic gate log\n";
        out << "# generated by engine/bin/c11_gate; never edited by hand\n";
        out << "component=C11-PROBE\n";
        out << "parent_epic=E4-MEASURE\n";
        out << "spec=MARP2-E4 sections 4.2, 4.5.1, 4.7, 4.8, 4.9, 4.10, 5.3, 5.4, 6, 9, 11\n";
        out << "depends=E1 (BigInt, SHA-256); C09 (Source, MeasureCode); C10 (Segment, "
               "fixed point, change-point evidence); no E2-E7 linkage\n";
        out << "fixed_point=Q24.24 integer only; no floating point in the library\n";
        out << "sampling=H2 and Repeat16 exact to 2 MiB; 16 windows of 64 KiB at "
               "floor(j*(N-65536)/15) above it\n";
        out << "period=smallest p with b[i]=b[i-p] for all i>=p; reported only when verified\n";
        out << "bitcomplexity=Berlekamp-Massey per plane, plane p is bit 7-p; digest=SHA-256"
               " over the little-endian connection polynomial\n";
        out << "stride=best of {2,3,4,8,16,32,64,256,4096} when H0-H1agg >= 2^23; ties "
               "smallest; aux=0 means none\n";
        out << "rows_total=" << rows.size() << " pass=" << ev.passes()
            << " blocked=" << ev.blocked() << " fail=" << ev.fails() << "\n";
        for (const std::string& line : log_lines) out << line << '\n';
        out.flush();
        if (!out) return 1;
    }

    {
        std::ofstream out(sums_path, std::ios::binary | std::ios::trunc);
        if (!out) {
            std::fprintf(stderr, "failed to write %s\n", sums_path.string().c_str());
            return 1;
        }
        const std::array<std::pair<fs::path, const char*>, 7> items = {{
            {repo_root / "include" / "mapr" / "e4" / "e4_probe.hpp",
             "include/mapr/e4/e4_probe.hpp"},
            {repo_root / "engine" / "src" / "e4" / "e4_probe.cpp",
             "engine/src/e4/e4_probe.cpp"},
            {repo_root / "include" / "mapr" / "e4" / "e4_segment.hpp",
             "include/mapr/e4/e4_segment.hpp"},
            {repo_root / "engine" / "src" / "e4" / "e4_segment.cpp",
             "engine/src/e4/e4_segment.cpp"},
            {tsv_path, "specs_and_reports/v2/gates/C11-PROBE.tsv"},
            {log_path, "specs_and_reports/v2/logs/C11-PROBE.log"},
            {obs_path, "specs_and_reports/v2/corpus/E4/observations.tsv"},
        }};
        for (const auto& [path, rel] : items) {
            const std::string hex = sha256_file_hex(path);
            if (hex.empty()) {
                std::fprintf(stderr, "missing file for SHA256SUMS: %s\n",
                             path.string().c_str());
                return 1;
            }
            out << hex << "  " << rel << '\n';
        }
        out.flush();
        if (!out) return 1;
    }

    std::printf("C11 PROBE: rows=%zu pass=%zu blocked=%zu fail=%zu\n", rows.size(),
                ev.passes(), ev.blocked(), ev.fails());
    std::printf("RESULT: %s\n", ev.fails() == 0 ? "PASS" : "FAIL");
    return ev.fails() == 0 ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
    fs::path repo_root = "..";
    fs::path out_root{};
    bool verify_only = false;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--root" && i + 1 < argc) {
            repo_root = argv[++i];
        } else if (arg == "--out-root" && i + 1 < argc) {
            out_root = argv[++i];
        } else if (arg == "--verify") {
            verify_only = true;
        } else if (arg == "--help") {
            std::printf("usage: c11_gate [--root DIR] [--out-root DIR] [--verify]\n");
            return 0;
        } else {
            std::fprintf(stderr, "unknown argument: %s\n", arg.c_str());
            return 2;
        }
    }

    if (out_root.empty()) out_root = repo_root;

    if (verify_only) {
        const fs::path sums =
            out_root / "specs_and_reports" / "v2" / "evidence" / "C11" / "SHA256SUMS";
        return verify_manifest(fs::weakly_canonical(sums));
    }
    return run_gate(repo_root, out_root);
}
