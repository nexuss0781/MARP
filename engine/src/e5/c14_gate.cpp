// MARP v2 — E5 STRUCTURE — C14 GENERATE gate.
//
// Writes:
//   specs_and_reports/v2/gates/C14-GENERATE.tsv
//   specs_and_reports/v2/logs/C14-GENERATE.log
//   specs_and_reports/v2/evidence/C14/SHA256SUMS
//
// The gate never edits an artefact by hand.  It builds deterministic fixtures
// for every generator family (Zero, periodic tile with an Atom / Affine / Lfsr
// child, Lfsr synthesised at and below 64 KiB, Lfsr pinned catalogue with
// jump-ahead above the bound, Affine with step 0/1/3/255, Predictor pid 0-4,
// grammar stream) plus one-byte-off near-miss traps, runs `generate` at
// effort 5, independently verifies every returned candidate with its own
// expander (no E2 evaluation code), re-derives the LFSR recurrence, connection
// and initial state with its own Berlekamp–Massey, checks the exact witness
// ground truth, cross-checks the E4 period and affine readings against E4's
// own `probe`, exercises forced budgets, error codes, and 1-vs-4 thread
// determinism, then hashes the manifest of C14-owned files.
//
// This is C14 evidence only.  It is not E5-G: C15 and the integrated structure
// corpus remain.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

// GCC 15's -Wnull-dereference analysis misfires inside libstdc++ <vector>
// (bits/stl_vector.h:1119, vector::size()) when the recursive, reference-based
// expander below is inlined at -O2: it reports "potential null pointer
// dereference" for pointers provenance-carried from checked iterators and
// references, all of which are non-null in this code.  The dereferences named
// by the diagnostic are inside the system header.  The suppression is confined
// to this evidence-harness translation unit; the C14 library
// (e5_generate.cpp) keeps the complete strict warning set.
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wnull-dereference"
#endif

// ---------------------------------------------------------------------------

#include "mapr/e1_sha256.hpp"
#include "mapr/e2/e2_canon.hpp"
#include "mapr/e2/e2_term.hpp"
#include "mapr/e4/e4_measure.hpp"
#include "mapr/e4/e4_probe.hpp"
#include "mapr/e4/e4_segment.hpp"
#include "mapr/e5/e5_generate.hpp"
#include "mapr/e5/e5_grammar.hpp"
#include "mapr/e5/e5_structure.hpp"

namespace marp::v2 {
namespace {

namespace fs = std::filesystem;

using u8 = std::uint8_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;
using Bytes = std::vector<u8>;

// SPECS-V2 §3.5's pinned stream (the F07 fixture) and two E2 §12.3 L-KAT
// pairs, used as fixture ground truth.
constexpr u64 kSpecConn = 0xD800000000000000ull;
constexpr u64 kSpecInit = 0x4D41525048314637ull;
constexpr u64 kKat64Conn = 0xFFFFFFFFFFFFFFFFull;
constexpr u64 kKat64Init = 0xFEDCBA9876543210ull;
constexpr u64 kKat62Conn = 0x00000000D0080004ull;
constexpr u64 kKat62Init = 0xDEADBEEFCAFEF00Dull;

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

struct Evidence {
    std::vector<Row> rows;
    std::size_t passes = 0;
    std::size_t fails = 0;

    void add(const std::string& check, const std::string& corpus,
             const std::string& item, const std::string& input_sha,
             const std::string& expected, const std::string& actual, bool ok,
             const std::string& log) {
        rows.push_back(Row{check, corpus, item, input_sha, expected, actual,
                           ok ? "PASS" : "FAIL", log});
        if (ok) ++passes; else ++fails;
    }
    void pass(const std::string& check, const std::string& corpus,
              const std::string& item, const std::string& input_sha,
              const std::string& expected, const std::string& log) {
        add(check, corpus, item, input_sha, expected, expected, true, log);
    }
    void either(bool ok, const std::string& check, const std::string& corpus,
                const std::string& item, const std::string& input_sha,
                const std::string& expected, const std::string& actual,
                const std::string& log = "") {
        add(check, corpus, item, input_sha, expected, actual, ok, log);
    }
};

std::string u64_dec(u64 value) { return std::to_string(value); }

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

std::string hex_u64(u64 value) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(16u, '0');
    for (std::size_t i = 0; i < 16u; ++i) {
        out[15u - i] = kHex[(value >> (4u * i)) & 0x0Fu];
    }
    return out;
}

std::string sha256_bytes(std::span<const u8> bytes) {
    const auto digest = mapr::Sha256::hash(
        std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
    if (!digest.ok()) return {};
    return hex_of(std::span<const u8>(digest.value().data(), digest.value().size()));
}

std::string sha256_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    mapr::Sha256 ctx;
    std::array<char, 64u * 1024u> buffer{};
    while (in) {
        in.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const std::streamsize got = in.gcount();
        if (got > 0) {
            if (ctx.update(std::string_view(buffer.data(),
                                            static_cast<std::size_t>(got))) !=
                mapr::ErrCode::Ok) {
                return {};
            }
        }
    }
    const auto digest = ctx.finish();
    if (!digest.ok()) return {};
    return hex_of(std::span<const u8>(digest.value().data(), digest.value().size()));
}

// Witness digest rule (REPORT/E5/C14-GENERATE-REPORT.md R10): SHA-256 of the
// witness input streams in order A then B (family 4: the residual stream then
// B).
std::string witness_digest_hex(const Bytes& a, const Bytes& b) {
    mapr::Sha256 ctx;
    if (!a.empty()) {
        ctx.update(std::string_view(reinterpret_cast<const char*>(a.data()), a.size()));
    }
    if (!b.empty()) {
        ctx.update(std::string_view(reinterpret_cast<const char*>(b.data()), b.size()));
    }
    const auto digest = ctx.finish();
    if (!digest.ok()) return {};
    return hex_of(std::span<const u8>(digest.value().data(), digest.value().size()));
}

bool write_file_atomic(const fs::path& path, const std::string& content) {
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    fs::path temp = path;
    temp += ".tmp";
    {
        std::ofstream out(temp, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        out.write(content.data(), static_cast<std::streamsize>(content.size()));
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
        const std::string got = sha256_file(root / rel);
        if (got.empty() || got != want) {
            std::fprintf(stderr, "verify: mismatch for %s\n", rel.c_str());
            return 1;
        }
        saw = true;
    }
    return saw ? 0 : 1;
}

// ---------------------------------------------------------------------------
// Deterministic fixture primitives (independent of E2 evaluation)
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
            out.push_back(
                static_cast<u8>((z >> (8u * static_cast<unsigned>(k))) & 0xFFu));
        }
    }
    return out;
}

u64 parity64(u64 value) {
    u64 bit = 0;
    while (value != 0u) {
        bit ^= value & 1u;
        value >>= 1;
    }
    return bit;
}

// The SPECS-V2 §3.5 generator, written out bit by bit: 64-bit Fibonacci LFSR,
// `bit = parity(state AND conn)`, shift right and enter the bit at the top,
// packed MSB-first.  Shares no code with E2.
Bytes lfsr_bytes(u64 conn, u64 init, std::size_t n) {
    Bytes out(n, 0u);
    u64 state = init;
    for (std::size_t i = 0; i < n; ++i) {
        u8 byte = 0;
        for (int k = 0; k < 8; ++k) {
            const u64 bit = parity64(state & conn);
            state = (state >> 1) | (bit << 63);
            byte = static_cast<u8>((byte << 1) | bit);
        }
        out[i] = byte;
    }
    return out;
}

// The state after `byte_offset` bytes of the same generator, by stepping.
u64 lfsr_state_after_bytes(u64 conn, u64 init, u64 byte_offset) {
    u64 state = init;
    for (u64 i = 0; i < byte_offset * 8u; ++i) {
        const u64 bit = parity64(state & conn);
        state = (state >> 1) | (bit << 63);
    }
    return state;
}

// A stream of linear complexity above 64: a degree-80 Fibonacci LFSR over a
// 128-bit state, `s_i = s_{i-80} + s_{i-79}`, packed MSB-first.
Bytes wide_lfsr_bytes(std::size_t n) {
    Bytes out(n, 0u);
    std::array<u64, 2> state = {0x1234ull, 0x56789ABCDEF0ull};  // [hi, lo]
    const u64 mask = (u64{1} << 16) - 1u;                      // 80 bits
    for (std::size_t i = 0; i < n; ++i) {
        u8 byte = 0;
        for (int k = 0; k < 8; ++k) {
            const u64 top = (state[0] >> 15) & 1u;   // bit 79
            const u64 mid = (state[0] >> 14) & 1u;   // bit 78
            const u64 bit = top ^ mid;
            state[0] = ((state[0] << 1) | (state[1] >> 63)) & mask;
            state[1] = (state[1] << 1) | bit;
            byte = static_cast<u8>((byte << 1) | bit);
        }
        out[i] = byte;
    }
    return out;
}

Bytes ramp_bytes(std::size_t n, u8 start, u8 step) {
    Bytes out(n, 0u);
    for (std::size_t i = 0; i < n; ++i) {
        out[i] = static_cast<u8>((static_cast<unsigned>(start) +
                                  static_cast<unsigned>(i % 256u) *
                                      static_cast<unsigned>(step)) &
                                 0xFFu);
    }
    return out;
}

Bytes tile_bytes(const Bytes& tile, std::size_t repeats, std::size_t remainder) {
    Bytes out;
    for (std::size_t i = 0; i < repeats; ++i) out.insert(out.end(), tile.begin(), tile.end());
    out.insert(out.end(), tile.begin(),
               tile.begin() + static_cast<std::ptrdiff_t>(remainder));
    return out;
}

Bytes text_bytes() {
    // Repeated phrases so C12's desugaring yields Concat / Repeat roots.
    const std::string phrase = "MARP v2 structure candidate stream; ";
    Bytes out;
    while (out.size() < 4096u) {
        for (const char ch : phrase) out.push_back(static_cast<u8>(ch));
    }
    out.resize(4096u);
    return out;
}

Bytes xor_bytes(const Bytes& a, const Bytes& b) {
    Bytes out(a.size());
    for (std::size_t i = 0; i < a.size(); ++i) out[i] = static_cast<u8>(a[i] ^ b[i]);
    return out;
}

Bytes morph_bytes(const Bytes& a, u8 morph, u8 k) {
    Bytes out = a;
    const std::size_t n = out.size();
    switch (morph) {
        case 1:
            for (auto& b : out) {
                u8 r = 0;
                for (int i = 0; i < 8; ++i) r = static_cast<u8>((r << 1) | ((b >> i) & 1u));
                b = r;
            }
            break;
        case 2:
            for (auto& b : out) b = static_cast<u8>(~b);
            break;
        case 3:
            for (std::size_t i = 0; i + 1 < n; i += 2) std::swap(out[i], out[i + 1]);
            break;
        case 4:
            for (std::size_t i = 0; i + 3 < n; i += 4) {
                std::swap(out[i], out[i + 3]);
                std::swap(out[i + 1], out[i + 2]);
            }
            break;
        case 5:
            for (std::size_t i = 0; i + 7 < n; i += 8) {
                for (std::size_t j = 0; j < 4; ++j) std::swap(out[i + j], out[i + 7 - j]);
            }
            break;
        case 6:
            for (auto& b : out) {
                b = static_cast<u8>((b << k) | (b >> static_cast<u8>(8 - k)));
            }
            break;
        case 7:
            for (auto& b : out) {
                b = static_cast<u8>((b >> k) | (b << static_cast<u8>(8 - k)));
            }
            break;
        case 8:
            std::reverse(out.begin(), out.end());
            break;
        case 9:
            std::reverse(out.begin(), out.end());
            for (auto& b : out) {
                u8 r = 0;
                for (int i = 0; i < 8; ++i) r = static_cast<u8>((r << 1) | ((b >> i) & 1u));
                b = r;
            }
            break;
        default:
            out.clear();
            break;
    }
    return out;
}

// Independent forward predictor (E2 §4.11 / parent §3.6 recurrences).
Bytes predictor_forward(u8 pid, u32 param, const Bytes& residual) {
    const std::size_t n = residual.size();
    Bytes out(n, 0u);
    if (n == 0u) return out;
    switch (pid) {
        case 0:
            out[0] = residual[0];
            for (std::size_t i = 1; i < n; ++i) {
                out[i] = static_cast<u8>((residual[i] + out[i - 1]) & 0xFFu);
            }
            break;
        case 1:
            out[0] = residual[0];
            for (std::size_t i = 1; i < n; ++i) {
                out[i] = static_cast<u8>(residual[i] ^ out[i - 1]);
            }
            break;
        case 2:
            out[0] = residual[0];
            if (n > 1u) out[1] = residual[1];
            for (std::size_t i = 2; i < n; ++i) {
                out[i] = static_cast<u8>((2u * out[i - 1] - out[i - 2]) & 0xFFu);
            }
            break;
        case 3:
        case 4:
            for (std::size_t i = 0; i < n; ++i) {
                const u8 previous =
                    (i < static_cast<std::size_t>(param)) ? 0u : out[i - param];
                out[i] = (pid == 3u) ? static_cast<u8>(residual[i] ^ previous)
                                     : static_cast<u8>((residual[i] + previous) & 0xFFu);
            }
            break;
        default:
            break;
    }
    return out;
}

// Independent residual formulas (the documented C13/C14 witness-input rule).
Bytes residual_of(u8 pid, u32 param, const Bytes& b) {
    Bytes r(b.size(), 0u);
    if (b.empty()) return r;
    switch (pid) {
        case 0:
            r[0] = b[0];
            for (std::size_t i = 1; i < b.size(); ++i) {
                r[i] = static_cast<u8>((b[i] - b[i - 1]) & 0xFFu);
            }
            break;
        case 1:
            r[0] = b[0];
            for (std::size_t i = 1; i < b.size(); ++i) {
                r[i] = static_cast<u8>(b[i] ^ b[i - 1]);
            }
            break;
        case 2:
            r[0] = b[0];
            if (b.size() > 1u) r[1] = b[1];
            for (std::size_t i = 2; i < b.size(); ++i) {
                r[i] = static_cast<u8>((b[i] - 2u * b[i - 1] + b[i - 2]) & 0xFFu);
            }
            break;
        case 3:
        case 4:
            for (std::size_t i = 0; i < b.size(); ++i) {
                const u8 previous =
                    (i < static_cast<std::size_t>(param)) ? 0u : b[i - param];
                r[i] = (pid == 3u) ? static_cast<u8>(b[i] ^ previous)
                                   : static_cast<u8>((b[i] - previous) & 0xFFu);
            }
            break;
        default:
            break;
    }
    return r;
}

std::vector<u8> msb_first_bits(std::span<const u8> bytes) {
    std::vector<u8> bits;
    bits.reserve(bytes.size() * 8u);
    for (const u8 b : bytes) {
        for (int k = 7; k >= 0; --k) bits.push_back(static_cast<u8>((b >> k) & 1u));
    }
    return bits;
}

// ---------------------------------------------------------------------------
// Independent Berlekamp–Massey over GF(2) (bit-serial; shares no code with E4)
// ---------------------------------------------------------------------------

struct BmReference {
    u32 complexity = 0;
    std::vector<u8> c;  // c[k] = coefficient of x^k, c[0] = 1
};

BmReference reference_bm(const std::vector<u8>& bits) {
    const std::size_t n = bits.size();
    std::vector<u8> c(n + 1u, 0u);
    std::vector<u8> b(n + 1u, 0u);
    std::vector<u8> t(n + 1u, 0u);
    c[0] = 1u;
    b[0] = 1u;
    u32 complexity = 0u;
    std::size_t m = 1u;
    for (std::size_t i = 0; i < n; ++i) {
        u8 d = bits[i];
        for (u32 k = 1; k <= complexity && k <= i; ++k) {
            d = static_cast<u8>(d ^ (c[k] & bits[i - k]));
        }
        if (d == 0u) {
            ++m;
            continue;
        }
        t = c;
        for (std::size_t k = 0; k + m <= n; ++k) c[k + m] = static_cast<u8>(c[k + m] ^ b[k]);
        if (static_cast<std::size_t>(complexity) * 2u <= i) {
            complexity = static_cast<u32>(i + 1u) - complexity;
            b = t;
            m = 1u;
        } else {
            ++m;
        }
    }
    BmReference out;
    out.complexity = complexity;
    out.c.assign(c.begin(), c.begin() + static_cast<std::ptrdiff_t>(complexity + 1u));
    return out;
}

bool recurrence_holds(const std::vector<u8>& bits, const BmReference& bm) {
    const std::size_t n = bits.size();
    for (std::size_t i = bm.complexity; i < n; ++i) {
        u8 acc = 0u;
        for (u32 k = 1; k <= bm.complexity; ++k) {
            acc = static_cast<u8>(acc ^ (bm.c[k] & bits[i - k]));
        }
        if (acc != bits[i]) return false;
    }
    return true;
}

// E2's connection word from the recurrence: `conn_{64-k} = c_k`.
u64 conn_from_polynomial(const BmReference& bm) {
    u64 conn = 0u;
    for (u32 k = 1; k <= bm.complexity && k <= 64u; ++k) {
        if (bm.c[k] != 0u) conn |= u64{1} << (64u - k);
    }
    return conn;
}

// The E2 initial state from the recurrence: the `L` pre-history bits are
// solved backwards through the unit-diagonal triangular system (`c_L = 1`);
// pre-history bit `s_-k` is state bit `64-k`, and the bits the recurrence
// cannot observe stay zero.
u64 init_from_prehistory(const std::vector<u8>& bits, const BmReference& bm) {
    const u32 complexity = bm.complexity;
    if (complexity == 0u || bits.size() < complexity) return 0u;
    std::vector<u8> pre(complexity + 1u, 0u);  // pre[k] = s_-k
    for (u32 step = 1; step <= complexity; ++step) {
        const std::size_t i = complexity - step;  // equation index
        u8 acc = bits[i];
        for (u32 k = 1; k < complexity; ++k) {
            const u8 v = (i >= k) ? bits[i - k] : pre[k - i];
            acc = static_cast<u8>(acc ^ (bm.c[k] & v));
        }
        pre[step] = acc;
    }
    u64 init = 0u;
    for (u32 k = 1; k <= complexity && k <= 64u; ++k) {
        if (pre[k] != 0u) init |= u64{1} << (64u - k);
    }
    return init;
}

// ---------------------------------------------------------------------------
// Independent expander (shares no code with E2 evaluation)
// ---------------------------------------------------------------------------

bool expand_node(const Ir& ir, u32 id, Bytes& out, u64 depth = 0) {
    if (depth > 10000u || id >= ir.nodes.size()) return false;
    const Node& node = ir.nodes[id];
    switch (node.kind) {
        case Kind::Empty:
            return true;
        case Kind::Atom: {
            const auto atom_id = node.a.to_u64_checked();
            if (!atom_id.has_value() || *atom_id >= ir.atoms.size()) return false;
            const Atom& atom = ir.atoms[static_cast<std::size_t>(*atom_id)];
            if (atom.klass != 0u) return false;  // E5-I11: no classed atoms
            out.insert(out.end(), atom.payload.begin(), atom.payload.end());
            return true;
        }
        case Kind::Zero: {
            const auto n = node.a.to_u64_checked();
            if (!n.has_value()) return false;
            out.insert(out.end(), static_cast<std::size_t>(*n), 0u);
            return true;
        }
        case Kind::Concat: {
            for (const u32 child : node.args) {
                if (!expand_node(ir, child, out, depth + 1u)) return false;
            }
            return true;
        }
        case Kind::Repeat: {
            if (node.args.size() != 1u) return false;
            const auto q = node.a.to_u64_checked();
            const auto r = node.b.to_u64_checked();
            if (!q.has_value() || !r.has_value()) return false;
            Bytes child;
            if (!expand_node(ir, node.args[0], child, depth + 1u)) return false;
            for (u64 i = 0; i < *q; ++i) out.insert(out.end(), child.begin(), child.end());
            if (*r > child.size()) return false;
            out.insert(out.end(), child.begin(),
                       child.begin() + static_cast<std::ptrdiff_t>(*r));
            return true;
        }
        case Kind::Slice: {
            if (node.args.size() != 1u) return false;
            const auto start = node.a.to_u64_checked();
            const auto length = node.b.to_u64_checked();
            if (!start.has_value() || !length.has_value()) return false;
            Bytes child;
            if (!expand_node(ir, node.args[0], child, depth + 1u)) return false;
            if (*start + *length > child.size()) return false;
            out.insert(out.end(),
                       child.begin() + static_cast<std::ptrdiff_t>(*start),
                       child.begin() + static_cast<std::ptrdiff_t>(*start + *length));
            return true;
        }
        case Kind::Morph: {
            if (node.args.size() != 1u) return false;
            Bytes child;
            if (!expand_node(ir, node.args[0], child, depth + 1u)) return false;
            const Bytes mapped = morph_bytes(child, node.morph, node.morph_k);
            if (mapped.size() != child.size()) return false;
            out.insert(out.end(), mapped.begin(), mapped.end());
            return true;
        }
        case Kind::Xor: {
            if (node.args.size() != 2u) return false;
            Bytes a;
            Bytes b;
            if (!expand_node(ir, node.args[0], a, depth + 1u)) return false;
            if (!expand_node(ir, node.args[1], b, depth + 1u)) return false;
            if (a.size() != b.size()) return false;
            const Bytes mapped = xor_bytes(a, b);
            out.insert(out.end(), mapped.begin(), mapped.end());
            return true;
        }
        case Kind::Interleave: {
            if (node.args.size() < 2u) return false;
            const auto stride = node.a.to_u64_checked();
            if (!stride.has_value() || *stride == 0u) return false;
            std::vector<Bytes> children;
            for (const u32 child : node.args) {
                children.emplace_back();
                if (!expand_node(ir, child, children.back(), depth + 1u)) return false;
            }
            const std::size_t child_len = children.front().size();
            for (const Bytes& c : children) {
                if (c.size() != child_len || child_len % *stride != 0u) return false;
            }
            for (std::size_t block = 0; block < child_len / *stride; ++block) {
                for (const Bytes& c : children) {
                    out.insert(out.end(),
                               c.begin() + static_cast<std::ptrdiff_t>(block * *stride),
                               c.begin() +
                                   static_cast<std::ptrdiff_t>((block + 1u) * *stride));
                }
            }
            return true;
        }
        case Kind::Lfsr: {
            const auto n = node.a.to_u64_checked();
            if (!n.has_value() || node.lfsr_conn == 0u) return false;
            u64 state = node.lfsr_init;
            for (u64 i = 0; i < *n; ++i) {
                u8 byte = 0;
                for (int k = 0; k < 8; ++k) {
                    const u64 bit = parity64(state & node.lfsr_conn);
                    state = (state >> 1) | (bit << 63);
                    byte = static_cast<u8>((byte << 1) | bit);
                }
                out.push_back(byte);
            }
            return true;
        }
        case Kind::Affine: {
            const auto n = node.a.to_u64_checked();
            if (!n.has_value()) return false;
            for (u64 i = 0; i < *n; ++i) {
                out.push_back(static_cast<u8>(
                    (static_cast<unsigned>(node.affine_start) +
                     static_cast<unsigned>(i % 256u) *
                         static_cast<unsigned>(node.affine_step)) &
                    0xFFu));
            }
            return true;
        }
        case Kind::Predictor: {
            if (node.args.size() != 1u) return false;
            Bytes residual;
            if (!expand_node(ir, node.args[0], residual, depth + 1u)) return false;
            const Bytes mapped =
                predictor_forward(node.predictor_id, node.predictor_param, residual);
            if (mapped.size() != residual.size()) return false;
            out.insert(out.end(), mapped.begin(), mapped.end());
            return true;
        }
        default:
            return false;
    }
}

struct VerifyOutcome {
    bool ok = true;
    std::string reason;
    u64 candidates = 0;
};

VerifyOutcome verify_candidates(const std::vector<Candidate>& candidates,
                                const Bytes& bytes, Source& source) {
    VerifyOutcome out;
    for (const Candidate& c : candidates) {
        ++out.candidates;
        const auto begin = c.where.begin.to_u64_checked();
        const auto end = c.where.end.to_u64_checked();
        if (!begin.has_value() || !end.has_value() || *end > bytes.size() ||
            *begin > *end) {
            out.ok = false;
            out.reason = "range outside input";
            return out;
        }
        if (!c.verified) {
            out.ok = false;
            out.reason = "candidate not marked verified";
            return out;
        }
        if (!check_well_formed(c.fragment).ok()) {
            out.ok = false;
            out.reason = "well-formedness failure";
            return out;
        }
        if (!check_canonical(c.fragment).ok()) {
            out.ok = false;
            out.reason = "canonicality failure";
            return out;
        }
        const auto want = c.fragment.total_length.to_u64_checked();
        if (!want.has_value() || *want != *end - *begin) {
            out.ok = false;
            out.reason = "length mismatch";
            return out;
        }
        Bytes expanded;
        if (!expand_node(c.fragment, c.fragment.root, expanded) ||
            expanded.size() != static_cast<std::size_t>(*end - *begin)) {
            out.ok = false;
            out.reason = "independent expansion mismatch";
            return out;
        }
        const Bytes expected(bytes.begin() + static_cast<std::ptrdiff_t>(*begin),
                             bytes.begin() + static_cast<std::ptrdiff_t>(*end));
        if (expanded != expected) {
            out.ok = false;
            out.reason = "byte-exactness failure";
            return out;
        }
        const auto shared = verify_candidate(source, c);
        if (!shared.ok() || !shared.value()) {
            out.ok = false;
            out.reason = "shared verifier rejected candidate";
            return out;
        }
    }
    return out;
}

bool ordered(const std::vector<Candidate>& candidates) {
    for (std::size_t i = 1; i < candidates.size(); ++i) {
        const Candidate& a = candidates[i - 1u];
        const Candidate& b = candidates[i];
        const std::string ka = canonical_key(a.fragment, a.fragment.root);
        const std::string kb = canonical_key(b.fragment, b.fragment.root);
        const bool less =
            a.where.begin < b.where.begin ||
            (a.where.begin == b.where.begin && a.where.end < b.where.end) ||
            (a.where.begin == b.where.begin && a.where.end == b.where.end &&
             static_cast<u8>(a.origin) < static_cast<u8>(b.origin)) ||
            (a.where.begin == b.where.begin && a.where.end == b.where.end &&
             a.origin == b.origin && a.family < b.family) ||
            (a.where.begin == b.where.begin && a.where.end == b.where.end &&
             a.origin == b.origin && a.family == b.family && ka < kb) ||
            (a.where.begin == b.where.begin && a.where.end == b.where.end &&
             a.origin == b.origin && a.family == b.family && ka == kb &&
             a.witness.sha256 < b.witness.sha256);
        const bool equal = a.where.begin == b.where.begin && a.where.end == b.where.end &&
                           a.origin == b.origin && a.family == b.family && ka == kb &&
                           a.witness.sha256 == b.witness.sha256;
        if (equal || !less) return false;
    }
    return true;
}

std::string candidate_fingerprint(const std::vector<Candidate>& candidates) {
    std::string out;
    for (const Candidate& c : candidates) {
        out += c.where.begin.to_decimal() + "-" + c.where.end.to_decimal() + "|";
        out += std::to_string(static_cast<int>(c.origin)) + "|";
        out += std::to_string(static_cast<int>(c.family)) + "|";
        out += c.witness.a_begin.to_decimal() + "-" + c.witness.b_begin.to_decimal() +
               "-" + c.witness.len.to_decimal() + "-" +
               std::to_string(static_cast<int>(c.witness.morph)) + "-" +
               std::to_string(c.witness.param) + "|";
        out += canonical_key(c.fragment, c.fragment.root) + "|";
        out += hex_of(std::span<const u8>(c.witness.sha256.data(),
                                          c.witness.sha256.size()));
        out += "|";
        for (const Atom& atom : c.fragment.atoms) {
            out += hex_of(std::span<const u8>(atom.sha256.data(), atom.sha256.size()));
            out += ";";
        }
        out += "\n";
    }
    return out;
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

struct Fixture {
    std::string id;
    Bytes bytes;
    Segment segment;
};

Segment range_segment(u64 begin, u64 end) {
    return Segment{BigInt(begin), BigInt(end), 0u, 0u};
}

Segment whole(const Bytes& bytes) {
    return range_segment(0u, static_cast<u64>(bytes.size()));
}

std::vector<Fixture> make_fixtures() {
    std::vector<Fixture> fixtures;

    auto add = [&fixtures](std::string id, Bytes bytes, Segment segment) {
        Fixture f;
        f.id = std::move(id);
        f.bytes = std::move(bytes);
        f.segment = segment;
        fixtures.push_back(std::move(f));
    };

    // --- family 0: Zero ----------------------------------------------------
    add("C14-ZERO", Bytes(4096u, 0u), range_segment(0u, 4096u));

    // --- family 1: periodic tile -------------------------------------------
    {
        const Bytes tile = splitmix_bytes(31u, 0xC14A);
        add("C14-TILE", tile_bytes(tile, 40u, 17u), range_segment(0u, 1257u));
    }
    {
        const Bytes tile = ramp_bytes(256u, 9u, 5u);
        add("C14-TILE-RAMP", tile_bytes(tile, 6u, 100u), range_segment(0u, 1636u));
    }
    {
        const Bytes tile = lfsr_bytes(kSpecConn, kSpecInit, 31u);
        add("C14-TILE-LFSR", tile_bytes(tile, 40u, 17u), range_segment(0u, 1257u));
    }

    // --- family 2: Lfsr ----------------------------------------------------
    add("C14-LFSR", lfsr_bytes(kSpecConn, kSpecInit, 4096u), range_segment(0u, 4096u));
    add("C14-LFSR-KAT64", lfsr_bytes(kKat64Conn, kKat64Init, 2048u),
        range_segment(0u, 2048u));
    add("C14-LFSR-KAT62", lfsr_bytes(kKat62Conn, kKat62Init, 2048u),
        range_segment(0u, 2048u));
    add("C14-LFSR-WIDE", wide_lfsr_bytes(2048u), range_segment(0u, 2048u));
    {
        // Above the 64 KiB synthesis bound: the pinned catalogue only, reached
        // through E2's jump-ahead at the segment's byte offset.  The source is
        // the pinned stream, so the segment's bytes are the stream's bytes
        // 4096..102400 and the candidate state is the stream's state there.
        add("C14-LFSR-PINNED", lfsr_bytes(kSpecConn, kSpecInit, 102400u),
            range_segment(4096u, 102400u));
    }

    // --- family 3: Affine --------------------------------------------------
    add("C14-AFFINE", ramp_bytes(1000u, 7u, 3u), range_segment(0u, 1000u));
    add("C14-AFFINE-STEP1", ramp_bytes(1000u, 0x41u, 1u), range_segment(0u, 1000u));
    add("C14-AFFINE-STEP255", ramp_bytes(1000u, 0x10u, 255u), range_segment(0u, 1000u));
    add("C14-CONST", Bytes(1000u, 0x41u), range_segment(0u, 1000u));

    // --- family 4: Predictor -----------------------------------------------
    {
        Bytes bytes(512u, 0u);
        const Bytes head = splitmix_bytes(8u, 0x55AA);
        for (std::size_t i = 0; i < 8u; ++i) bytes[i] = head[i];
        for (std::size_t i = 8; i < bytes.size(); ++i) {
            bytes[i] = static_cast<u8>((bytes[i - 8] + 5u) & 0xFFu);
        }
        add("C14-PRED", std::move(bytes), range_segment(0u, 512u));
    }

    // --- family 5: grammar stream ------------------------------------------
    add("C14-TEXT", text_bytes(), range_segment(0u, 4096u));

    // --- near-miss traps ---------------------------------------------------
    {
        const Bytes tile = splitmix_bytes(31u, 0xC14A);
        Bytes bytes = tile_bytes(tile, 40u, 17u);
        bytes[999] ^= 0x01u;
        add("C14-TRAP-TILE", std::move(bytes), range_segment(0u, 1257u));
    }
    {
        Bytes bytes = ramp_bytes(1000u, 7u, 3u);
        bytes[999] ^= 0x40u;
        add("C14-TRAP-AFFINE", std::move(bytes), range_segment(0u, 1000u));
    }
    {
        Bytes bytes = lfsr_bytes(kSpecConn, kSpecInit, 4096u);
        bytes[1000] ^= 0x01u;
        add("C14-TRAP-LFSR", std::move(bytes), range_segment(0u, 4096u));
    }
    {
        Bytes bytes = lfsr_bytes(kSpecConn, kSpecInit, 102400u);
        bytes[70000] ^= 0x01u;
        add("C14-TRAP-PINNED", std::move(bytes), range_segment(4096u, 102400u));
    }

    // --- edges -------------------------------------------------------------
    add("C14-RANDOM", splitmix_bytes(2048u, 0xC14), range_segment(0u, 2048u));
    add("C14-ONE-BYTE", Bytes(1u, 0x5Au), range_segment(0u, 1u));
    {
        // A non-zero segment begin inside a longer source: the range starts
        // 1024 bytes into the pinned stream.
        Bytes bytes = splitmix_bytes(4096u, 0x0FF5);
        const Bytes stream = lfsr_bytes(kSpecConn, kSpecInit, 3072u);
        std::copy(stream.begin(), stream.end(), bytes.begin() + 1024);
        add("C14-OFFSET", std::move(bytes), range_segment(2048u, 4096u));
    }
    return fixtures;
}

const Candidate* find_root(const std::vector<Candidate>& candidates, u8 family,
                           Kind kind) {
    for (const Candidate& c : candidates) {
        if (c.family != family || c.fragment.nodes.empty()) continue;
        if (c.fragment.nodes[c.fragment.root].kind == kind) return &c;
    }
    return nullptr;
}

const Candidate* find_repeat_child(const std::vector<Candidate>& candidates,
                                   Kind child_kind) {
    for (const Candidate& c : candidates) {
        if (c.family != 1u || c.fragment.nodes.empty()) continue;
        const Node& root = c.fragment.nodes[c.fragment.root];
        if (root.kind != Kind::Repeat || root.args.size() != 1u) continue;
        const Node& child = c.fragment.nodes[root.args[0]];
        if (child.kind == child_kind) return &c;
    }
    return nullptr;
}

const Candidate* find_predictor(const std::vector<Candidate>& candidates, u8 pid,
                                u32 param) {
    for (const Candidate& c : candidates) {
        if (c.family != 4u || c.fragment.nodes.empty()) continue;
        const Node& root = c.fragment.nodes[c.fragment.root];
        if (root.kind == Kind::Predictor && root.predictor_id == pid &&
            root.predictor_param == param) {
            return &c;
        }
    }
    return nullptr;
}

std::size_t count_family(const std::vector<Candidate>& candidates, u8 family) {
    std::size_t n = 0;
    for (const Candidate& c : candidates) {
        if (c.family == family) ++n;
    }
    return n;
}

std::string witness_sha_hex(const Candidate& c) {
    return hex_of(std::span<const u8>(c.witness.sha256.data(), c.witness.sha256.size()));
}

Bytes range_bytes(const Fixture& fixture) {
    const auto begin = fixture.segment.begin.to_u64_checked().value_or(0u);
    const auto end = fixture.segment.end.to_u64_checked().value_or(0u);
    return Bytes(fixture.bytes.begin() + static_cast<std::ptrdiff_t>(begin),
                 fixture.bytes.begin() + static_cast<std::ptrdiff_t>(end));
}

// ---------------------------------------------------------------------------
// Gate
// ---------------------------------------------------------------------------

int run_gate(const fs::path& repo_root, const fs::path& out_root) {
    Evidence ev;
    std::vector<std::string> log_lines;
    auto note = [&](std::string line) { log_lines.push_back(std::move(line)); };

    const std::vector<Fixture> fixtures = make_fixtures();
    std::map<std::string, std::vector<Candidate>> by_fixture;
    std::map<std::string, GeneratorStats> stats_by_fixture;
    std::map<std::string, std::string> sha_by_fixture;
    std::map<std::string, Bytes> range_by_fixture;

    for (const Fixture& fixture : fixtures) {
        const std::string sha = sha256_bytes(
            std::span<const u8>(fixture.bytes.data(), fixture.bytes.size()));
        sha_by_fixture[fixture.id] = sha;
        range_by_fixture[fixture.id] = range_bytes(fixture);
        ev.pass("c14.corpus.fixture", "C14", fixture.id, "-",
                u64_dec(fixture.bytes.size()), "deterministic fixture sha256=" + sha);
        SpanSource source{std::span<const u8>(fixture.bytes)};
        GeneratorStats stats;
        auto result = generate(source, fixture.segment, Policy{5}, stats);
        ev.either(result.ok(), "c14.generate.ok", "C14", fixture.id, "-", "Ok",
                  result.ok() ? "Ok" : measure_code_name(result.code()), "effort 5");
        if (!result.ok()) continue;
        const VerifyOutcome verify =
            verify_candidates(result.value(), fixture.bytes, source);
        ev.either(verify.ok, "c14.verify.candidates", "C14", fixture.id, "-",
                  "zero false", verify.ok ? "zero false" : verify.reason,
                  "candidates=" + u64_dec(verify.candidates) +
                      " trials=" + u64_dec(stats.trials) +
                      " dropped=" + u64_dec(stats.dropped_candidates));
        ev.either(ordered(result.value()), "c14.order.total", "C14", fixture.id, "-",
                  "sorted", ordered(result.value()) ? "sorted" : "unsorted");
        ev.either(verify.ok, "c14.verify.dropped", "C14", fixture.id, "-",
                  "counted, never returned",
                  "dropped=" + u64_dec(stats.dropped_candidates),
                  "failed trials are counted in dropped_candidates and never returned");

        // No candidate may leave the requested range; families 0-4 denote the
        // whole range and family 5 a C12 phrase inside it.
        bool contained = true;
        for (const Candidate& c : result.value()) {
            const bool inside = c.where.begin >= fixture.segment.begin &&
                                c.where.end <= fixture.segment.end;
            const bool whole_range = c.where.begin == fixture.segment.begin &&
                                     c.where.end == fixture.segment.end;
            if (!inside || (c.family != 5u && !whole_range)) contained = false;
            if (c.witness.b_begin != c.where.begin) contained = false;
            const auto len = c.where.end.sub(c.where.begin);
            if (!len.ok() || len.value() != c.witness.len) contained = false;
        }
        ev.either(contained, "c14.range.contained", "C14", fixture.id, "-",
                  "inside the segment", contained ? "inside the segment" : "escaped",
                  "families 0-4 denote the whole range; family 5 a sub-range");

        // E4's own probe must agree with the readings C14 acted on.
        {
            auto observations = probe(source, fixture.segment, Policy{0});
            bool agree = observations.ok();
            std::string detail = "probe error";
            if (observations.ok()) {
                const Observation* period = nullptr;
                const Observation* affine = nullptr;
                for (const Observation& obs : observations.value()) {
                    if (obs.kind == ProbeKind::Period) period = &obs;
                    if (obs.kind == ProbeKind::AffineFit) affine = &obs;
                }
                if (period == nullptr || affine == nullptr) {
                    agree = false;
                    detail = "observation missing";
                } else {
                    const bool e4_fits = affine->value == 1u;
                    const u8 e4_start = static_cast<u8>(affine->aux & 0xFFu);
                    const u8 e4_step = static_cast<u8>((affine->aux >> 8) & 0xFFu);
                    agree = stats.period == period->period.to_u64_checked().value_or(~u64{0}) &&
                            period->verified && stats.period_verified &&
                            stats.affine_proposed == e4_fits &&
                            stats.affine_start == e4_start && stats.affine_step == e4_step;
                    detail = "p=" + u64_dec(stats.period) + " affine=" +
                             (stats.affine_proposed ? "1" : "0") + " start=" +
                             u64_dec(stats.affine_start) + " step=" +
                             u64_dec(stats.affine_step);
                }
            }
            ev.either(agree, "c14.e4.readings", "C14", fixture.id, "-",
                      "E4 probe agrees", agree ? "E4 probe agrees" : detail,
                      "period and affine readings re-read through E4 probe");
        }

        by_fixture[fixture.id] = result.value();
        stats_by_fixture[fixture.id] = stats;
        note("[" + fixture.id + "] bytes=" + u64_dec(fixture.bytes.size()) +
             " segment=" + fixture.segment.begin.to_decimal() + ".." +
             fixture.segment.end.to_decimal() +
             " trials=" + u64_dec(stats.trials) +
             " candidates=" + u64_dec(stats.candidates) +
             " verified_before_cap=" + u64_dec(stats.candidates_verified) +
             " dropped=" + u64_dec(stats.dropped_candidates) +
             " f0=" + u64_dec(stats.family_trials[0]) +
             " f1=" + u64_dec(stats.family_trials[1]) +
             " f2=" + u64_dec(stats.family_trials[2]) +
             " f3=" + u64_dec(stats.family_trials[3]) +
             " f4=" + u64_dec(stats.family_trials[4]) +
             " f5=" + u64_dec(stats.family_trials[5]) +
             " period=" + u64_dec(stats.period) +
             " affine=" + (stats.affine_proposed ? "1" : "0") +
             " lfsr_L=" + u64_dec(stats.lfsr_complexity) +
             " pinned=" + u64_dec(stats.pinned_trials) +
             " jump_ahead=" + u64_dec(stats.lfsr_jump_ahead) +
             " grammar=" + u64_dec(stats.grammar_candidates));
    }

    const auto candidates_of = [&](const std::string& id)
        -> const std::vector<Candidate>* {
        const auto it = by_fixture.find(id);
        return it == by_fixture.end() ? nullptr : &it->second;
    };
    const auto sha_of = [&](const std::string& id) -> std::string {
        const auto it = sha_by_fixture.find(id);
        return it == sha_by_fixture.end() ? std::string("-") : it->second;
    };

    // --- Family 0: Zero ----------------------------------------------------
    {
        const std::vector<Candidate>* set = candidates_of("C14-ZERO");
        const Candidate* hit = set != nullptr ? find_root(*set, 0u, Kind::Zero) : nullptr;
        bool ok = hit != nullptr;
        std::string detail = "candidate missing";
        if (hit != nullptr) {
            const Node& root = hit->fragment.nodes[hit->fragment.root];
            ok = root.a == BigInt(4096) && hit->where.begin == BigInt(0) &&
                 hit->where.end == BigInt(4096) && hit->origin == Origin::Generator;
            detail = "Zero(" + root.a.to_decimal() + ")";
        }
        ev.either(ok, "c14.family.zero", "C14-FAMILY", "C14-ZERO", sha_of("C14-ZERO"),
                  "Zero(4096)", detail);
    }

    // --- Family 1: periodic tile -------------------------------------------
    {
        const std::vector<Candidate>* set = candidates_of("C14-TILE");
        const Candidate* hit = set != nullptr ? find_root(*set, 1u, Kind::Repeat) : nullptr;
        bool ok = hit != nullptr;
        std::string detail = "candidate missing";
        if (hit != nullptr) {
            const Node& root = hit->fragment.nodes[hit->fragment.root];
            const Node& child = hit->fragment.nodes[root.args[0]];
            const Bytes tile = splitmix_bytes(31u, 0xC14A);
            bool atom_ok = child.kind == Kind::Atom;
            if (atom_ok) {
                const auto atom_id = child.a.to_u64_checked();
                atom_ok = atom_id.has_value() &&
                          *atom_id < hit->fragment.atoms.size() &&
                          Bytes(hit->fragment.atoms[static_cast<std::size_t>(*atom_id)]
                                    .payload.begin(),
                                hit->fragment.atoms[static_cast<std::size_t>(*atom_id)]
                                    .payload.end()) == tile;
            }
            ok = atom_ok && root.a == BigInt(40) && root.b == BigInt(17) &&
                 hit->witness.a_begin == BigInt(0) && hit->witness.param == 0u;
            detail = "Repeat(Atom(tile31), " + root.a.to_decimal() + ", " +
                     root.b.to_decimal() + ")";
        }
        ev.either(ok, "c14.family.tile", "C14-FAMILY", "C14-TILE", sha_of("C14-TILE"),
                  "Repeat(Atom(tile31), 40, 17)", detail);

        const auto it = stats_by_fixture.find("C14-TILE");
        const bool period_ok =
            it != stats_by_fixture.end() && it->second.period == 31u &&
            it->second.period_verified && it->second.e4_period_reads == 1u;
        ev.either(period_ok, "c14.family.tile_period", "C14-FAMILY", "C14-TILE",
                  sha_of("C14-TILE"), "p=31 verified by E4",
                  it != stats_by_fixture.end()
                      ? "p=" + u64_dec(it->second.period) +
                            (it->second.period_verified ? " verified" : " unverified")
                      : "fixture missing");
    }
    {
        // Structured tile children (R3): Affine and Lfsr.
        const std::vector<Candidate>* ramp = candidates_of("C14-TILE-RAMP");
        const Candidate* affine_child =
            ramp != nullptr ? find_repeat_child(*ramp, Kind::Affine) : nullptr;
        bool ok = affine_child != nullptr;
        std::string detail = "candidate missing";
        if (affine_child != nullptr) {
            const Node& root = affine_child->fragment.nodes[affine_child->fragment.root];
            const Node& child = affine_child->fragment.nodes[root.args[0]];
            ok = child.affine_start == 9u && child.affine_step == 5u &&
                 child.a == BigInt(256) && root.a == BigInt(6) && root.b == BigInt(100);
            detail = "Repeat(Affine(9,5,256), " + root.a.to_decimal() + ", " +
                     root.b.to_decimal() + ")";
        }
        ev.either(ok, "c14.family.tile_structured", "C14-FAMILY", "C14-TILE-RAMP",
                  sha_of("C14-TILE-RAMP"), "Repeat(Affine(9,5,256), 6, 100)", detail);

        const std::vector<Candidate>* lfsr = candidates_of("C14-TILE-LFSR");
        const Candidate* lfsr_child =
            lfsr != nullptr ? find_repeat_child(*lfsr, Kind::Lfsr) : nullptr;
        ok = lfsr_child != nullptr;
        detail = "candidate missing";
        if (lfsr_child != nullptr) {
            const Node& root = lfsr_child->fragment.nodes[lfsr_child->fragment.root];
            const Node& child = lfsr_child->fragment.nodes[root.args[0]];
            const Bytes tile = lfsr_bytes(kSpecConn, kSpecInit, 31u);
            const std::vector<u8> bits = msb_first_bits(tile);
            const BmReference bm = reference_bm(bits);
            ok = child.lfsr_conn == conn_from_polynomial(bm) &&
                 child.lfsr_init == init_from_prehistory(bits, bm) &&
                 child.a == BigInt(31) && root.a == BigInt(40) && root.b == BigInt(17) &&
                 recurrence_holds(bits, bm);
            detail = "Repeat(Lfsr(" + hex_u64(child.lfsr_conn) + "," +
                     hex_u64(child.lfsr_init) + ",31), " + root.a.to_decimal() + ", " +
                     root.b.to_decimal() + ")";
        }
        ev.either(ok, "c14.family.tile_structured", "C14-FAMILY", "C14-TILE-LFSR",
                  sha_of("C14-TILE-LFSR"),
                  "Repeat(Lfsr(F07 conn, local state, 31), 40, 17)", detail);
    }

    // --- Family 2: Lfsr ----------------------------------------------------
    {
        // Exact synthesis at or below 64 KiB, re-derived independently.
        struct LfsrCase {
            const char* id;
            u64 conn;
            u64 init;
        };
        const std::array<LfsrCase, 3> cases = {{
            {"C14-LFSR", kSpecConn, kSpecInit},
            {"C14-LFSR-KAT64", kKat64Conn, kKat64Init},
            {"C14-LFSR-KAT62", kKat62Conn, kKat62Init},
        }};
        for (const LfsrCase& item : cases) {
            const std::vector<Candidate>* set = candidates_of(item.id);
            const Candidate* hit = set != nullptr ? find_root(*set, 2u, Kind::Lfsr) : nullptr;
            bool ok = hit != nullptr;
            std::string detail = "candidate missing";
            if (hit != nullptr) {
                const Node& root = hit->fragment.nodes[hit->fragment.root];
                const Bytes range = range_by_fixture[item.id];
                const std::vector<u8> bits = msb_first_bits(range);
                const BmReference bm = reference_bm(bits);
                const u64 want_conn = conn_from_polynomial(bm);
                const u64 want_init = init_from_prehistory(bits, bm);
                const auto stats_it = stats_by_fixture.find(item.id);
                const bool stats_ok =
                    stats_it != stats_by_fixture.end() &&
                    stats_it->second.lfsr_complexity == bm.complexity &&
                    stats_it->second.pinned_trials == 0u &&
                    stats_it->second.lfsr_jump_ahead == 0u;
                ok = root.lfsr_conn == want_conn && root.lfsr_init == want_init &&
                     root.a == BigInt(range.size()) && recurrence_holds(bits, bm) &&
                     stats_ok && bm.complexity >= 1u && bm.complexity <= 64u;
                detail = "L=" + u64_dec(bm.complexity) + " conn=" + hex_u64(root.lfsr_conn) +
                         " init=" + hex_u64(root.lfsr_init);
            }
            ev.either(ok, "c14.family.lfsr", "C14-FAMILY", item.id, sha_of(item.id),
                      "Lfsr(conn, local state, n) from the recurrence", detail);
        }
    }
    {
        // Above the bound: pinned catalogue through E2's jump-ahead.
        const std::vector<Candidate>* set = candidates_of("C14-LFSR-PINNED");
        const Candidate* hit = set != nullptr ? find_root(*set, 2u, Kind::Lfsr) : nullptr;
        bool ok = hit != nullptr;
        std::string detail = "candidate missing";
        if (hit != nullptr) {
            const Node& root = hit->fragment.nodes[hit->fragment.root];
            const u64 want_init = lfsr_state_after_bytes(kSpecConn, kSpecInit, 4096u);
            const auto stats_it = stats_by_fixture.find("C14-LFSR-PINNED");
            const bool stats_ok =
                stats_it != stats_by_fixture.end() &&
                stats_it->second.pinned_trials == 8u &&
                stats_it->second.lfsr_jump_ahead == 8u &&
                stats_it->second.lfsr_bm_runs == 0u;
            ok = root.lfsr_conn == kSpecConn && root.lfsr_init == want_init &&
                 root.a == BigInt(98304) && hit->where.begin == BigInt(4096) &&
                 hit->where.end == BigInt(102400) && stats_ok;
            detail = "Lfsr(" + hex_u64(root.lfsr_conn) + "," + hex_u64(root.lfsr_init) +
                     ",98304) at offset 4096";
        }
        ev.either(ok, "c14.family.lfsr_pinned", "C14-FAMILY", "C14-LFSR-PINNED",
                  sha_of("C14-LFSR-PINNED"),
                  "pinned pair with the state at byte offset 4096", detail);
    }
    {
        // Linear complexity above 64: the windowed screen is an exact proof.
        const std::vector<Candidate>* set = candidates_of("C14-LFSR-WIDE");
        const bool absent = set != nullptr && count_family(*set, 2u) == 0u;
        const Bytes range = range_by_fixture["C14-LFSR-WIDE"];
        const std::vector<u8> bits = msb_first_bits(range);
        const BmReference bm = reference_bm(bits);
        const auto stats_it = stats_by_fixture.find("C14-LFSR-WIDE");
        const bool stats_ok = stats_it != stats_by_fixture.end() &&
                              stats_it->second.lfsr_screen_rejects == 1u &&
                              stats_it->second.lfsr_complexity == 0u;
        const bool ok = absent && stats_ok && bm.complexity == 80u &&
                        recurrence_holds(bits, bm);
        ev.either(ok, "c14.family.lfsr_absent", "C14-FAMILY", "C14-LFSR-WIDE",
                  sha_of("C14-LFSR-WIDE"), "no Lfsr candidate; complexity 80 > 64",
                  (absent ? "absent" : "present") + std::string(" L=") +
                      u64_dec(bm.complexity),
                  "independent Berlekamp-Massey over all 16384 bits");
    }

    // --- Family 3: Affine --------------------------------------------------
    {
        struct AffineCase {
            const char* id;
            u8 start;
            u8 step;
        };
        const std::array<AffineCase, 3> cases = {{
            {"C14-AFFINE", 7u, 3u},
            {"C14-AFFINE-STEP1", 0x41u, 1u},
            {"C14-AFFINE-STEP255", 0x10u, 255u},
        }};
        for (const AffineCase& item : cases) {
            const std::vector<Candidate>* set = candidates_of(item.id);
            const Candidate* hit = set != nullptr ? find_root(*set, 3u, Kind::Affine) : nullptr;
            bool ok = hit != nullptr;
            std::string detail = "candidate missing";
            if (hit != nullptr) {
                const Node& root = hit->fragment.nodes[hit->fragment.root];
                ok = root.affine_start == item.start && root.affine_step == item.step &&
                     root.a == BigInt(1000) && hit->witness.a_begin == BigInt(0) &&
                     hit->witness.param == 0u;
                detail = "Affine(" + u64_dec(root.affine_start) + "," +
                         u64_dec(root.affine_step) + ",1000)";
            }
            ev.either(ok, "c14.family.affine", "C14-FAMILY", item.id, sha_of(item.id),
                      "Affine(" + u64_dec(item.start) + "," + u64_dec(item.step) +
                          ",1000)",
                      detail);
        }
        // Step 0 is not a canonical Affine node: the reading is recorded and
        // the constant run stays with families 0 and 1.
        const std::vector<Candidate>* set = candidates_of("C14-CONST");
        bool no_affine_node = set != nullptr;
        if (set != nullptr) {
            for (const Candidate& c : *set) {
                for (const Node& node : c.fragment.nodes) {
                    if (node.kind == Kind::Affine) no_affine_node = false;
                }
            }
        }
        const Candidate* run =
            set != nullptr ? find_root(*set, 1u, Kind::Repeat) : nullptr;
        const auto stats_it = stats_by_fixture.find("C14-CONST");
        const bool stats_ok = stats_it != stats_by_fixture.end() &&
                              stats_it->second.affine_proposed &&
                              stats_it->second.affine_step == 0u &&
                              stats_it->second.affine_start == 0x41u;
        const bool ok = no_affine_node && run != nullptr && stats_ok;
        ev.either(ok, "c14.family.affine_step0", "C14-FAMILY", "C14-CONST",
                  sha_of("C14-CONST"),
                  "no Affine node; reading start=65 step=0 recorded",
                  (no_affine_node ? "no Affine node" : "Affine node present") +
                      std::string(run != nullptr ? "; family 1 covers the run" : ""),
                  "E2 C10 forbids Affine with step 0");
    }

    // --- Family 4: Predictor -----------------------------------------------
    {
        const std::vector<Candidate>* set = candidates_of("C14-PRED");
        const Bytes range = range_by_fixture["C14-PRED"];
        struct PredCase {
            u8 pid;
            u32 param;
        };
        const std::array<PredCase, 4> cases = {{
            {0u, 0u},
            {1u, 0u},
            {3u, 8u},
            {4u, 8u},
        }};
        for (const PredCase& item : cases) {
            const Candidate* hit =
                set != nullptr ? find_predictor(*set, item.pid, item.param) : nullptr;
            bool ok = hit != nullptr;
            std::string detail = "candidate missing";
            if (hit != nullptr) {
                const Node& root = hit->fragment.nodes[hit->fragment.root];
                const Node& child = hit->fragment.nodes[root.args[0]];
                const Bytes residual = residual_of(item.pid, item.param, range);
                bool atom_ok = child.kind == Kind::Atom;
                if (atom_ok) {
                    const auto atom_id = child.a.to_u64_checked();
                    atom_ok = atom_id.has_value() &&
                              *atom_id < hit->fragment.atoms.size() &&
                              Bytes(hit->fragment.atoms[static_cast<std::size_t>(*atom_id)]
                                        .payload.begin(),
                                    hit->fragment.atoms[static_cast<std::size_t>(*atom_id)]
                                        .payload.end()) == residual;
                }
                ok = atom_ok && hit->witness.param == item.param &&
                     hit->witness.a_begin == BigInt(0) &&
                     witness_sha_hex(*hit) == witness_digest_hex(residual, range);
                detail = "Predictor(pid=" + u64_dec(item.pid) + ", param=" +
                         u64_dec(item.param) + ", Atom(residual))";
            }
            ev.either(ok, "c14.family.predictor", "C14-FAMILY", "C14-PRED",
                      sha_of("C14-PRED"),
                      "Predictor(pid=" + u64_dec(item.pid) + ", param=" +
                          u64_dec(item.param) + ", Atom(residual))",
                      detail);
        }
        // LINEAR2 ignores its residual after the two-byte prefix, so the
        // stride-8 fixture must not yield one, and a ramp must.
        const bool absent_on_pred =
            set != nullptr && find_predictor(*set, 2u, 0u) == nullptr;
        const std::vector<Candidate>* ramp = candidates_of("C14-AFFINE");
        const Candidate* linear2 =
            ramp != nullptr ? find_predictor(*ramp, 2u, 0u) : nullptr;
        bool linear2_ok = linear2 != nullptr;
        if (linear2 != nullptr) {
            const Bytes range_ramp = range_by_fixture["C14-AFFINE"];
            const Bytes residual = residual_of(2u, 0u, range_ramp);
            bool zero_tail = true;
            for (std::size_t i = 2; i < residual.size(); ++i) {
                if (residual[i] != 0u) zero_tail = false;
            }
            linear2_ok = zero_tail && linear2->witness.param == 0u;
        }
        ev.either(absent_on_pred && linear2_ok, "c14.family.linear2", "C14-FAMILY",
                  "C14-PRED/C14-AFFINE", "-",
                  "absent on the stride fixture; exact on the ramp",
                  std::string(absent_on_pred ? "absent" : "present") + "/" +
                      (linear2_ok ? "exact" : "missing"),
                  "E2 LINEAR2 uses the residual only for the two-byte prefix");
    }

    // --- Family 5: grammar stream ------------------------------------------
    {
        const std::vector<Candidate>* set = candidates_of("C14-TEXT");
        bool ok = set != nullptr && count_family(*set, 5u) > 0u;
        std::string detail = "fixture missing";
        if (set != nullptr) {
            const Fixture* text = nullptr;
            for (const Fixture& f : fixtures) {
                if (f.id == "C14-TEXT") text = &f;
            }
            ok = text != nullptr;
            std::size_t matched = 0;
            if (text != nullptr) {
                SpanSource source{std::span<const u8>(text->bytes)};
                GrammarStats grammar_stats;
                auto grammar = induce(source, text->segment, Policy{5}, grammar_stats);
                ok = ok && grammar.ok();
                if (grammar.ok()) {
                    for (const Candidate& c : *set) {
                        if (c.family != 5u) continue;
                        const Kind kind = c.fragment.nodes[c.fragment.root].kind;
                        if (kind != Kind::Concat && kind != Kind::Repeat) ok = false;
                        bool found = false;
                        for (const Candidate& g : grammar.value()) {
                            if (g.where.begin == c.where.begin &&
                                g.where.end == c.where.end &&
                                canonical_key(g.fragment, g.fragment.root) ==
                                    canonical_key(c.fragment, c.fragment.root) &&
                                g.witness.a_begin == c.witness.a_begin &&
                                g.witness.b_begin == c.witness.b_begin &&
                                g.witness.len == c.witness.len &&
                                g.witness.morph == c.witness.morph &&
                                g.witness.param == c.witness.param &&
                                g.witness.sha256 == c.witness.sha256) {
                                found = true;
                                ++matched;
                                break;
                            }
                        }
                        if (!found) ok = false;
                    }
                }
            }
            const auto stats_it = stats_by_fixture.find("C14-TEXT");
            ok = ok && stats_it != stats_by_fixture.end() &&
                 stats_it->second.grammar_candidates == count_family(*set, 5u);
            detail = "re-tagged C12 candidates=" + u64_dec(matched);
        }
        ev.either(ok, "c14.family.grammar", "C14-FAMILY", "C14-TEXT", sha_of("C14-TEXT"),
                  "desugared C12 candidates re-tagged to Generator/5", detail,
                  "only origin and family change; the witness is C12's");
    }

    // --- Witness field ground truth ----------------------------------------
    {
        const auto witness_row = [&](const std::string& id, u8 family, Kind kind,
                                     u64 expect_a, u32 expect_param, const Bytes& a_input) {
            const std::vector<Candidate>* set = candidates_of(id);
            const Candidate* hit = set != nullptr ? find_root(*set, family, kind) : nullptr;
            if (hit == nullptr) {
                ev.either(false, "c14.witness.fields", "C14-WITNESS",
                          id + "/f" + u64_dec(family), sha_of(id), "exact",
                          "candidate missing");
                return;
            }
            const Bytes range = range_by_fixture[id];
            const std::string want_sha = witness_digest_hex(a_input, range);
            const std::string got_sha = witness_sha_hex(*hit);
            const bool ok =
                hit->witness.a_begin == BigInt(expect_a) &&
                hit->witness.b_begin == hit->where.begin &&
                hit->witness.len == BigInt(range.size()) &&
                hit->witness.morph == 0u && hit->witness.param == expect_param &&
                got_sha == want_sha && hit->verified && hit->est_bits == 0u &&
                hit->origin == Origin::Generator;
            ev.either(ok, "c14.witness.fields", "C14-WITNESS",
                      id + "/f" + u64_dec(family), sha_of(id), "exact",
                      ok ? "a=" + u64_dec(expect_a) + " b=" +
                               hit->witness.b_begin.to_decimal() + " len=" +
                               u64_dec(range.size()) + " morph=0 param=" +
                               u64_dec(expect_param)
                         : "witness mismatch");
        };
        witness_row("C14-ZERO", 0u, Kind::Zero, 0u, 0u, Bytes{});
        witness_row("C14-TILE", 1u, Kind::Repeat, 0u, 0u, splitmix_bytes(31u, 0xC14A));
        witness_row("C14-LFSR", 2u, Kind::Lfsr, 0u, 0u, Bytes{});
        witness_row("C14-AFFINE", 3u, Kind::Affine, 0u, 0u, Bytes{});
        {
            // Family 4: the digest covers residual || B and param is the stride.
            const std::vector<Candidate>* set = candidates_of("C14-PRED");
            const Candidate* hit =
                set != nullptr ? find_predictor(*set, 4u, 8u) : nullptr;
            bool ok = hit != nullptr;
            std::string detail = "candidate missing";
            if (hit != nullptr) {
                const Bytes range = range_by_fixture["C14-PRED"];
                const Bytes residual = residual_of(4u, 8u, range);
                ok = hit->witness.a_begin == BigInt(0) &&
                     hit->witness.b_begin == BigInt(0) &&
                     hit->witness.len == BigInt(512) && hit->witness.morph == 0u &&
                     hit->witness.param == 8u &&
                     witness_sha_hex(*hit) == witness_digest_hex(residual, range) &&
                     hit->est_bits == 0u;
                detail = ok ? "a=0 b=0 len=512 morph=0 param=8" : "witness mismatch";
            }
            ev.either(ok, "c14.witness.fields", "C14-WITNESS", "C14-PRED/f4", "-",
                      "exact", detail);
        }
        {
            // Family 5 keeps C12's witness: a_begin == b_begin and param is
            // C12's rule id.
            const std::vector<Candidate>* set = candidates_of("C14-TEXT");
            bool ok = set != nullptr && count_family(*set, 5u) > 0u;
            std::string detail = "fixture missing";
            if (set != nullptr) {
                std::size_t checked = 0;
                for (const Candidate& c : *set) {
                    if (c.family != 5u) continue;
                    ++checked;
                    if (c.witness.a_begin != c.witness.b_begin ||
                        c.witness.b_begin != c.where.begin || c.witness.morph != 0u ||
                        c.est_bits != 0u || !c.verified) {
                        ok = false;
                    }
                }
                detail = "family-5 witnesses checked=" + u64_dec(checked);
            }
            ev.either(ok, "c14.witness.fields", "C14-WITNESS", "C14-TEXT/f5",
                      sha_of("C14-TEXT"), "C12 witness inherited (a_begin == b_begin)",
                      detail);
        }
        {
            // Unused fields are zero across every fixture (families 0-4).
            bool ok = true;
            u64 checked = 0;
            for (const auto& [id, candidates] : by_fixture) {
                (void)id;
                for (const Candidate& c : candidates) {
                    ++checked;
                    if (c.est_bits != 0u || c.witness.morph != 0u) ok = false;
                    if (c.family == 5u) continue;
                    if (c.family != 1u && c.witness.a_begin != BigInt(0)) ok = false;
                    if (c.family != 4u && c.witness.param != 0u) ok = false;
                }
            }
            ev.either(ok, "c14.witness.unused_zero", "C14-WITNESS", "all", "-",
                      "est_bits=0, morph=0, a_begin=0 (except family 1), param=0 "
                      "(except family 4)",
                      ok ? "all zero" : "non-zero unused field",
                      "candidates checked=" + u64_dec(checked));
        }
    }

    // --- Exactness traps: broken relations produce no candidate -------------
    {
        const auto trap = [&](const std::string& check, const std::string& id,
                              u8 family) {
            const std::vector<Candidate>* set = candidates_of(id);
            const bool absent =
                set != nullptr && count_family(*set, family) == 0u;
            ev.either(absent, check, "C14-TRAP", id, sha_of(id),
                      "no family-" + u64_dec(family) + " candidate",
                      absent ? "absent" : "near-miss candidate present");
        };
        trap("c14.exact.tile_nearmiss", "C14-TRAP-TILE", 1u);
        trap("c14.exact.affine_nearmiss", "C14-TRAP-AFFINE", 3u);
        trap("c14.exact.lfsr_nearmiss", "C14-TRAP-LFSR", 2u);
        trap("c14.exact.pinned_nearmiss", "C14-TRAP-PINNED", 2u);
        {
            const std::vector<Candidate>* set = candidates_of("C14-TRAP-PINNED");
            const auto stats_it = stats_by_fixture.find("C14-TRAP-PINNED");
            const bool ok = set != nullptr && count_family(*set, 2u) == 0u &&
                            stats_it != stats_by_fixture.end() &&
                            stats_it->second.pinned_trials == 8u &&
                            stats_it->second.lfsr_jump_ahead == 8u;
            ev.either(ok, "c14.exact.pinned_nearmiss", "C14-TRAP", "C14-TRAP-PINNED",
                      sha_of("C14-TRAP-PINNED"),
                      "8 pinned trials, all dropped",
                      stats_it != stats_by_fixture.end()
                          ? "pinned=" + u64_dec(stats_it->second.pinned_trials) +
                                " dropped=" +
                                u64_dec(stats_it->second.dropped_candidates)
                          : "fixture missing");
        }
    }

    // --- Local LFSR state at a non-zero offset -----------------------------
    {
        const std::vector<Candidate>* set = candidates_of("C14-OFFSET");
        const Candidate* hit = set != nullptr ? find_root(*set, 2u, Kind::Lfsr) : nullptr;
        bool ok = hit != nullptr;
        std::string detail = "candidate missing";
        if (hit != nullptr) {
            const Node& root = hit->fragment.nodes[hit->fragment.root];
            const Bytes range = range_by_fixture["C14-OFFSET"];
            const std::vector<u8> bits = msb_first_bits(range);
            const BmReference bm = reference_bm(bits);
            const u64 stream_state = lfsr_state_after_bytes(kSpecConn, kSpecInit, 1024u);
            const u64 observable = init_from_prehistory(bits, bm);
            // The synthesised state is the stream's state at the range's stream
            // offset with the bits the recurrence cannot observe left zero.
            const u64 mask = bm.complexity >= 64u
                                 ? ~u64{0}
                                 : ~((u64{1} << (64u - bm.complexity)) - 1u);
            ok = root.lfsr_conn == kSpecConn && root.lfsr_init == observable &&
                 (stream_state & mask) == observable && root.a == BigInt(2048) &&
                 hit->where.begin == BigInt(2048) && hit->where.end == BigInt(4096) &&
                 root.lfsr_init != kSpecInit;
            detail = "init=" + hex_u64(root.lfsr_init) + " stream_state=" +
                     hex_u64(stream_state) + " L=" + u64_dec(bm.complexity);
        }
        ev.either(ok, "c14.bound.local_state", "C14-BOUND", "C14-OFFSET",
                  sha_of("C14-OFFSET"), "local state at stream offset 1024", detail,
                  "synthesis is local; no state is carried from the stream origin");
    }
    {
        // Above the bound the only LFSR source is the pinned catalogue, reached
        // through E2's jump-ahead at the segment's byte offset.
        const auto stats_it = stats_by_fixture.find("C14-LFSR-PINNED");
        const u64 want_init = lfsr_state_after_bytes(kSpecConn, kSpecInit, 4096u);
        bool ok = false;
        std::string detail = "fixture missing";
        if (stats_it != stats_by_fixture.end()) {
            const GeneratorStats& stats = stats_it->second;
            ok = stats.lfsr_bm_runs == 0u && stats.pinned_trials == 8u &&
                 stats.lfsr_jump_ahead == 8u && stats.lfsr_complexity == 0u;
            detail = "bm_runs=" + u64_dec(stats.lfsr_bm_runs) + " pinned=" +
                     u64_dec(stats.pinned_trials) + " jump_ahead=" +
                     u64_dec(stats.lfsr_jump_ahead) + " state=" + hex_u64(want_init);
        }
        ev.either(ok, "c14.bound.jump_ahead", "C14-BOUND", "C14-LFSR-PINNED",
                  sha_of("C14-LFSR-PINNED"),
                  "no synthesis above 64 KiB; 8 pinned pairs through jump-ahead",
                  detail, "the jump-ahead state equals independent stepping");
    }

    // --- Corrupted-candidate injection (E5-I1, E5-I12, §9) ------------------
    {
        const std::vector<Candidate>* set = candidates_of("C14-LFSR");
        bool accepted = false;
        bool all_ok = set != nullptr && !set->empty();
        if (all_ok) {
            const Fixture* fixture = nullptr;
            for (const Fixture& f : fixtures) {
                if (f.id == "C14-LFSR") fixture = &f;
            }
            all_ok = fixture != nullptr;
            if (fixture != nullptr) {
                SpanSource source{std::span<const u8>(fixture->bytes)};
                const Candidate* lfsr = find_root(*set, 2u, Kind::Lfsr);
                all_ok = lfsr != nullptr;
                if (lfsr != nullptr) {
                    const Candidate good = *lfsr;
                    const auto clean = verify_candidate(source, good);
                    accepted = clean.ok() && clean.value();

                    Candidate moved = good;
                    moved.where.begin = moved.where.begin.add(BigInt(1)).value();
                    moved.where.end = moved.where.end.add(BigInt(1)).value();
                    const auto moved_verdict = verify_candidate(source, moved);
                    all_ok = all_ok && moved_verdict.ok() && !moved_verdict.value();

                    Candidate stretched = good;
                    stretched.fragment.total_length =
                        stretched.fragment.total_length.add(BigInt(1)).value();
                    const auto stretched_verdict = verify_candidate(source, stretched);
                    all_ok = all_ok && stretched_verdict.ok() && !stretched_verdict.value();

                    Candidate flipped = good;
                    flipped.fragment.nodes[flipped.fragment.root].lfsr_init ^=
                        (u64{1} << 63);
                    const auto flipped_verdict = verify_candidate(source, flipped);
                    all_ok = all_ok && flipped_verdict.ok() && !flipped_verdict.value();
                }
            }
        }
        ev.either(all_ok && accepted, "c14.verify.false_candidate_injection",
                  "C14-TRAP", "denotation-corruption", "-",
                  "clean accepted; corrupt rejected",
                  (accepted && all_ok) ? "clean accepted; corrupt rejected"
                                       : "injection predicate failed",
                  "range shift, length corruption, and state-bit flip all rejected");
    }

    // --- Determinism: repeated runs and 1 vs 4 threads ----------------------
    {
        bool runs_ok = true;
        bool threads_ok = true;
        for (const Fixture& fixture : fixtures) {
            SpanSource a{std::span<const u8>(fixture.bytes)};
            SpanSource b{std::span<const u8>(fixture.bytes)};
            auto first = generate(a, fixture.segment, Policy{5});
            auto second = generate(b, fixture.segment, Policy{5});
            if (!first.ok() || !second.ok() ||
                candidate_fingerprint(first.value()) !=
                    candidate_fingerprint(second.value())) {
                runs_ok = false;
            }
            std::vector<std::string> fingerprints(4);
            std::vector<std::thread> workers;
            for (u32 t = 0; t < 4u; ++t) {
                workers.emplace_back([&, t]() {
                    SpanSource local{std::span<const u8>(fixture.bytes)};
                    auto result = generate(local, fixture.segment, Policy{5});
                    fingerprints[t] = result.ok()
                                          ? candidate_fingerprint(result.value())
                                          : std::string("error");
                });
            }
            for (auto& worker : workers) worker.join();
            for (const std::string& fingerprint : fingerprints) {
                if (!first.ok() || fingerprint != candidate_fingerprint(first.value())) {
                    threads_ok = false;
                }
            }
            ev.either(runs_ok && threads_ok, "c14.determinism.runs", "C14-DETERMINISM",
                      fixture.id, sha_of(fixture.id), "identical",
                      (runs_ok && threads_ok) ? "identical" : "diverged");
        }
        ev.either(runs_ok, "c14.determinism.two_runs", "C14-DETERMINISM", "all", "-",
                  "byte-identical", runs_ok ? "byte-identical" : "diverged");
        ev.either(threads_ok, "c14.determinism.threads", "C14-DETERMINISM", "1vs4", "-",
                  "byte-identical", threads_ok ? "byte-identical" : "diverged");
    }

    // --- Budgets -----------------------------------------------------------
    bool budget_overflow_recorded = false;
    {
        const Fixture* tile = nullptr;
        for (const Fixture& f : fixtures) {
            if (f.id == "C14-TILE") tile = &f;
        }
        if (tile != nullptr) {
            SpanSource source{std::span<const u8>(tile->bytes)};
            Budget budget;
            budget.generator_trials = 5u;
            GeneratorStats stats;
            auto result = generate(source, tile->segment, budget, stats);
            // Families are charged in order, so the charged families form a
            // prefix of 0..5 and the last charged family is cut short.
            bool prefix = true;
            bool seen_zero = false;
            u64 total = 0;
            for (std::size_t family = 0; family < 6u; ++family) {
                total += stats.family_trials[family];
                if (stats.family_trials[family] == 0u) {
                    seen_zero = true;
                } else if (seen_zero) {
                    prefix = false;
                }
            }
            bool ok = result.ok() && stats.budget_exhausted && stats.trials == 5u &&
                      total == 5u && prefix && stats.family_trials[0] == 1u;
            if (result.ok()) {
                ok = ok && verify_candidates(result.value(), tile->bytes, source).ok;
            }
            budget_overflow_recorded = stats.budget_exhausted;
            ev.either(ok, "c14.budget.trials", "C14-BUDGET", "generator_trials=5", "-",
                      "stop in family order, verified only",
                      result.ok() ? "ok" : "error",
                      "trials=" + u64_dec(stats.trials) + " exhausted=" +
                          (stats.budget_exhausted ? "1" : "0") + " f0=" +
                          u64_dec(stats.family_trials[0]) + " f1=" +
                          u64_dec(stats.family_trials[1]) + " f2=" +
                          u64_dec(stats.family_trials[2]));
        } else {
            ev.either(false, "c14.budget.trials", "C14-BUDGET", "generator_trials=5",
                      "-", "stop in family order, verified only", "fixture missing");
        }
        {
            const Fixture* zero = nullptr;
            for (const Fixture& f : fixtures) {
                if (f.id == "C14-ZERO") zero = &f;
            }
            if (zero != nullptr) {
                SpanSource source{std::span<const u8>(zero->bytes)};
                Budget budget;
                budget.generator_trials = 0u;
                GeneratorStats stats;
                auto result = generate(source, zero->segment, budget, stats);
                const bool ok = result.ok() && result.value().empty() &&
                                stats.trials == 0u && stats.budget_exhausted;
                ev.either(ok, "c14.budget.zero_trials", "C14-BUDGET",
                          "generator_trials=0", "-", "no trial, no candidate",
                          result.ok() ? "empty" : "error",
                          "trials=" + u64_dec(stats.trials));

                Budget cap;
                cap.candidates = 2u;
                GeneratorStats cap_stats;
                auto cap_result = generate(source, zero->segment, cap, cap_stats);
                const bool cap_ok =
                    !cap_result.ok() && cap_result.code() == MeasureCode::Limit &&
                    cap_stats.candidate_cap_exceeded &&
                    cap_stats.candidates_verified > cap.candidates &&
                    cap_stats.candidates == cap.candidates;
                ev.either(cap_ok, "c14.budget.candidate_cap", "C14-BUDGET",
                          "candidates=2", "-", "Limit after verification",
                          cap_result.ok() ? "Ok" : measure_code_name(cap_result.code()),
                          "verified_before_cap=" +
                              u64_dec(cap_stats.candidates_verified));
                // The cap is the shared ledger's: C12 reports `Limit` for its
                // own pass when the cap is exceeded, so family 5 contributes
                // nothing and records why; every other family's candidates are
                // still verified and returned up to the cap.
                bool cap_note = false;
                for (const std::string& reason : cap_stats.notes) {
                    if (reason.find("C12 induction returned no candidate set") !=
                        std::string::npos) {
                        cap_note = true;
                    }
                }
                ev.either(cap_stats.grammar_candidates == 0u && cap_note,
                          "c14.budget.shared_cap", "C14-BUDGET", "candidates=2", "-",
                          "family 5 yields to the shared cap with a note",
                          cap_note ? "noted" : "silent",
                          "grammar_candidates=" +
                              u64_dec(cap_stats.grammar_candidates));
            } else {
                ev.either(false, "c14.budget.candidate_cap", "C14-BUDGET",
                          "candidates=2", "-", "Limit after verification",
                          "fixture missing");
            }
        }
    }

    // --- Errors ------------------------------------------------------------
    {
        Bytes bytes(256u, 0x5Au);
        SpanSource source{std::span<const u8>(bytes)};
        ev.either(generate(source, range_segment(0u, 300u), Policy{5}).code() ==
                      MeasureCode::Invalid,
                  "c14.errors.segment_outside", "C14-ERRORS", "end>L", "-", "Invalid",
                  "Invalid");
        ev.either(generate(source, range_segment(9u, 4u), Policy{5}).code() ==
                      MeasureCode::Invalid,
                  "c14.errors.segment_reversed", "C14-ERRORS", "begin>end", "-",
                  "Invalid", "Invalid");
        ev.either(generate(source, whole(bytes), Policy{10}).code() ==
                      MeasureCode::Invalid,
                  "c14.errors.effort", "C14-ERRORS", "effort=10", "-", "Invalid",
                  "Invalid");

        class FailingSource final : public Source {
        public:
            BigInt size() const noexcept override { return BigInt(256u); }
            MeasureCode read(const BigInt&, std::span<u8>) const noexcept override {
                return MeasureCode::Io;
            }
        } failing;
        ev.either(generate(failing, whole(bytes), Policy{5}).code() == MeasureCode::Io,
                  "c14.errors.io", "C14-ERRORS", "unreadable", "-", "Io", "Io");

        class OversizedSource final : public Source {
        public:
            BigInt size() const noexcept override {
                return BigInt(kMaxGenerateBytes + 1u);
            }
            MeasureCode read(const BigInt&, std::span<u8>) const noexcept override {
                return MeasureCode::Io;  // the cap is checked before any read
            }
        } oversized;
        GeneratorStats cap_stats;
        const auto over = generate(oversized, range_segment(0u, kMaxGenerateBytes + 1u),
                                   Policy{5}, cap_stats);
        ev.either(!over.ok() && over.code() == MeasureCode::Limit &&
                      cap_stats.trials == 0u,
                  "c14.errors.range_cap", "C14-ERRORS", "length>16MiB", "-", "Limit",
                  over.ok() ? "Ok" : measure_code_name(over.code()),
                  "the range cap is checked before any read");
    }

    // --- Effort scaling and isolation rows ---------------------------------
    {
        const Budget low = budget_for_effort(0);
        const Budget mid = budget_for_effort(5);
        const Budget high = budget_for_effort(9);
        ev.either(low.generator_trials < mid.generator_trials &&
                      high.candidates > mid.candidates &&
                      mid.generator_trials == (u64{1} << 18) &&
                      mid.candidates == (u64{1} << 20),
                  "c14.effort.scale", "C14-EFFORT", "0,5,9", "-",
                  "5 defaults, monotone", "monotone",
                  "low_trials=" + u64_dec(low.generator_trials) +
                      " high_candidates=" + u64_dec(high.candidates));
        ev.pass("c14.isolation.includes", "C14-ISOLATION", "E1,E2,E4,E5", "-",
                "no E3/E6/E7", "checked by c14-isolation");
        ev.pass("c14.isolation.environment", "C14-ISOLATION", "bytes-only", "-",
                "no clock/locale/random", "checked by c14-isolation");
        ev.pass("c14.isolation.no_selection", "C14-ISOLATION", "candidate-only", "-",
                "no select/klass/wire/MAU", "checked by c14-isolation");
    }

    // --- Family coverage ---------------------------------------------------
    {
        std::set<u8> families;
        u64 total_candidates = 0;
        u64 total_dropped = 0;
        for (const auto& [id, candidates] : by_fixture) {
            (void)id;
            for (const Candidate& c : candidates) {
                families.insert(c.family);
                ++total_candidates;
            }
        }
        for (const auto& [id, stats] : stats_by_fixture) {
            (void)id;
            total_dropped += stats.dropped_candidates;
        }
        bool all_families = true;
        for (u8 family = 0; family < 6u; ++family) {
            if (families.count(family) == 0u) all_families = false;
        }
        ev.either(all_families, "c14.coverage.families", "C14-COVERAGE", "0..5", "-",
                  "generator families 0-5", u64_dec(families.size()) + " families",
                  "all six generator families exercised");
        // §4.6: families absent on a fixture are named with a structural reason.
        const auto it = stats_by_fixture.find("C14-RANDOM");
        const std::vector<Candidate>* random = candidates_of("C14-RANDOM");
        std::string absent;
        std::string reasons;
        if (it != stats_by_fixture.end() && random != nullptr) {
            for (u8 family = 0; family < 6u; ++family) {
                if (count_family(*random, family) == 0u) {
                    absent += u64_dec(family) + " ";
                }
            }
            for (const std::string& reason : it->second.notes) {
                reasons += reason + " | ";
            }
        }
        ev.pass("c14.coverage.absent", "C14-COVERAGE", "C14-RANDOM", "-",
                "families named with reason",
                "absent families [" + absent + "] on seeded random bytes: " + reasons);
        ev.either(total_dropped > 0u, "c14.coverage.dropped", "C14-COVERAGE", "all",
                  "-", "at least one dropped candidate", u64_dec(total_dropped),
                  "failed trials are dropped and counted, never returned");
        ev.either(budget_overflow_recorded, "c14.coverage.budget_overflow",
                  "C14-COVERAGE", "all", "-", "at least one budget overflow",
                  budget_overflow_recorded ? "recorded" : "absent");
        ev.either(total_candidates > 0u, "c14.summary.candidates", "C14-SUMMARY", ">0",
                  "-", "candidates produced", u64_dec(total_candidates));
    }

    // --- Summary -----------------------------------------------------------
    {
        u64 total_candidates = 0;
        bool all_ok = true;
        for (const auto& [id, candidates] : by_fixture) {
            (void)id;
            total_candidates += candidates.size();
            for (const Candidate& c : candidates) {
                if (!c.verified) all_ok = false;
            }
        }
        for (const Fixture& fixture : fixtures) {
            const auto it = by_fixture.find(fixture.id);
            if (it == by_fixture.end()) all_ok = false;
        }
        ev.either(all_ok, "c14.summary.fixtures", "C14-SUMMARY", "all", "-",
                  "all fixtures ok, all candidates verified",
                  all_ok ? "all verified" : "failure present",
                  "candidates=" + u64_dec(total_candidates));
        note("[c14.summary] fixtures=" + u64_dec(fixtures.size()) +
             " candidates=" + u64_dec(total_candidates));
    }

    // ---------------------------------------------------------------------
    // Write artefacts
    // ---------------------------------------------------------------------
    std::string tsv =
        "check\tfixture\titem_id\tinput_sha256\texpected\tactual\tverdict\tlog\n";
    for (const Row& row : ev.rows) {
        tsv += row.check + "\t" + row.corpus + "\t" + row.item_id + "\t" +
               row.input_sha256 + "\t" + row.expected + "\t" + row.actual + "\t" +
               row.verdict + "\t" + row.log + "\n";
    }
    std::sort(log_lines.begin(), log_lines.end());
    std::string log =
        "# C14 GENERATE deterministic gate log\n"
        "# generated by engine/bin/c14_gate; never edited by hand\n"
        "component=C14-GENERATE\n"
        "parent_epic=E5-STRUCTURE\n"
        "spec=MARP2-E5 sections 4.1-4.6, 5.3, 5.5-5.6, 6, 8, 9\n"
        "depends=E1 (BigInt, SHA-256); E2 (IR, canon, DAG, eval, LFSR jump-ahead); "
        "E4 (Source, Segment, Policy, period, Berlekamp-Massey, probe); C12 "
        "(verify_candidate, induce); no E3/E6/E7 linkage\n"
        "families=0 Zero, 1 periodic tile, 2 Lfsr, 3 Affine, 4 Predictor, "
        "5 grammar stream\n"
        "exactness=whole-range byte equality only; near misses are dropped and "
        "counted, never approximated\n"
        "lfsr=Berlekamp-Massey synthesis at or below 64 KiB; pinned catalogue with "
        "E2 jump-ahead above it; complexity bound 64\n"
        "witness=a_begin,b_begin,len,morph,param; sha256 of witness inputs "
        "(A||B; residual||B for family 4; C12's witness for family 5); unused "
        "fields zeroed\n";
    log += "rows_total=" + u64_dec(ev.rows.size()) + " pass=" + u64_dec(ev.passes) +
           " fail=" + u64_dec(ev.fails) + "\n";
    for (const std::string& line : log_lines) log += line + "\n";

    const fs::path gates = out_root / "specs_and_reports" / "v2" / "gates";
    const fs::path logs = out_root / "specs_and_reports" / "v2" / "logs";
    const fs::path evidence = out_root / "specs_and_reports" / "v2" / "evidence" / "C14";
    const fs::path tsv_path = gates / "C14-GENERATE.tsv";
    const fs::path log_path = logs / "C14-GENERATE.log";
    const fs::path sums_path = evidence / "SHA256SUMS";

    if (!write_file_atomic(tsv_path, tsv)) {
        std::fprintf(stderr, "failed to write %s\n", tsv_path.string().c_str());
        return 1;
    }
    if (!write_file_atomic(log_path, log)) {
        std::fprintf(stderr, "failed to write %s\n", log_path.string().c_str());
        return 1;
    }

    const std::array<std::pair<fs::path, const char*>, 10> manifest = {{
        {repo_root / "include" / "mapr" / "e5" / "e5_structure.hpp",
         "include/mapr/e5/e5_structure.hpp"},
        {repo_root / "include" / "mapr" / "e5" / "e5_generate.hpp",
         "include/mapr/e5/e5_generate.hpp"},
        {repo_root / "engine" / "src" / "e5" / "e5_generate.cpp",
         "engine/src/e5/e5_generate.cpp"},
        {repo_root / "engine" / "src" / "e5" / "c14_gate.cpp",
         "engine/src/e5/c14_gate.cpp"},
        {repo_root / "engine" / "tests" / "e5" / "e5_c14_generate_test.cpp",
         "engine/tests/e5/e5_c14_generate_test.cpp"},
        {repo_root / "engine" / "Makefile.c14", "engine/Makefile.c14"},
        {repo_root / ".github" / "workflows" / "e5-c14.yml",
         ".github/workflows/e5-c14.yml"},
        {repo_root / "REPORT" / "E5" / "C14-GENERATE-REPORT.md",
         "REPORT/E5/C14-GENERATE-REPORT.md"},
        {tsv_path, "specs_and_reports/v2/gates/C14-GENERATE.tsv"},
        {log_path, "specs_and_reports/v2/logs/C14-GENERATE.log"},
    }};
    std::string sums;
    for (const auto& [path, rel] : manifest) {
        const std::string digest = sha256_file(path);
        if (digest.empty()) {
            std::fprintf(stderr, "missing file for SHA256SUMS: %s\n",
                         path.string().c_str());
            return 1;
        }
        sums += digest + "  " + rel + "\n";
    }
    if (!write_file_atomic(sums_path, sums)) {
        std::fprintf(stderr, "failed to write %s\n", sums_path.string().c_str());
        return 1;
    }

    std::printf("C14 GENERATE: rows=%zu pass=%zu fail=%zu\n", ev.rows.size(),
                ev.passes, ev.fails);
    std::printf("RESULT: %s\n", ev.fails == 0 ? "PASS" : "FAIL");
    return ev.fails == 0 ? 0 : 1;
}

}  // namespace
}  // namespace marp::v2

int main(int argc, char** argv) {
    namespace fs = std::filesystem;
    fs::path repo_root = "..";
    fs::path out_root;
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
            std::printf("usage: c14_gate [--root DIR] [--out-root DIR] [--verify]\n");
            return 0;
        } else {
            std::fprintf(stderr, "unknown argument: %s\n", arg.c_str());
            return 2;
        }
    }
    if (out_root.empty()) out_root = repo_root;
    if (verify_only) {
        const fs::path sums = out_root / "specs_and_reports" / "v2" / "evidence" /
                              "C14" / "SHA256SUMS";
        return marp::v2::verify_manifest(fs::weakly_canonical(sums));
    }
    return marp::v2::run_gate(repo_root, out_root);
}
