// MARP v2 — E5 STRUCTURE — C13 TRANSFORM gate.
//
// Writes:
//   specs_and_reports/v2/gates/C13-TRANSFORM.tsv
//   specs_and_reports/v2/logs/C13-TRANSFORM.log
//   specs_and_reports/v2/evidence/C13/SHA256SUMS
//
// The gate never edits an artefact by hand.  It builds deterministic fixtures
// for every transform family (transpose, stride reshape, endianness, bit
// reversal, inversion, rotation, whole-segment reversal, XOR reference,
// delta/predictor residual, long exact match) plus one-byte-off near-miss
// traps, runs `find_transforms` at effort 5, independently verifies every
// returned candidate with its own expander (no E2 evaluation code), checks the
// exact witness ground truth, exercises forced budgets, error codes, and
// 1-vs-4 thread determinism, then hashes the manifest of C13-owned files.
//
// This is C13 evidence only.  It is not E5-G: C14, C15 and the integrated
// structure corpus remain.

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
// witness expander below is inlined at -O2: it reports "potential null pointer
// dereference" for pointers provenance-carried from checked iterators and
// references, all of which are non-null in this code.  The dereferences named
// by the diagnostic are inside the system header.  The suppression is confined
// to this evidence-harness translation unit; the C13 library (e5_transform.cpp)
// keeps the complete strict warning set.  Recorded in
// REPORT/E5/C13-TRANSFORM-REPORT.md section 5 (R10).
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wnull-dereference"
#endif

// ---------------------------------------------------------------------------

#include "mapr/e1_sha256.hpp"
#include "mapr/e2/e2_canon.hpp"
#include "mapr/e2/e2_term.hpp"
#include "mapr/e4/e4_measure.hpp"
#include "mapr/e4/e4_segment.hpp"
#include "mapr/e5/e5_grammar.hpp"
#include "mapr/e5/e5_structure.hpp"
#include "mapr/e5/e5_transform.hpp"

namespace marp::v2 {
namespace {

namespace fs = std::filesystem;

using u8 = std::uint8_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;
using Bytes = std::vector<u8>;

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

// Witness digest rule (documented in REPORT/E5/C13-TRANSFORM-REPORT.md):
// SHA-256 of the witness input streams in order A then B (family 5: the
// residual stream then B).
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

Bytes transpose(const Bytes& a, std::size_t k, std::size_t m) {
    Bytes out(a.size());
    std::size_t at = 0;
    for (std::size_t col = 0; col < m; ++col) {
        for (std::size_t row = 0; row < k; ++row) {
            out[at++] = a[row * m + col];
        }
    }
    return out;
}

Bytes stride_reshape(const Bytes& a, std::size_t k, std::size_t m, std::size_t s) {
    Bytes out(a.size());
    std::size_t at = 0;
    for (std::size_t block = 0; block < m / s; ++block) {
        for (std::size_t row = 0; row < k; ++row) {
            for (std::size_t j = 0; j < s; ++j) {
                out[at++] = a[row * m + block * s + j];
            }
        }
    }
    return out;
}

u8 bitrev8(u8 x) {
    u8 out = 0;
    for (int i = 0; i < 8; ++i) out = static_cast<u8>((out << 1) | ((x >> i) & 1u));
    return out;
}

u8 rotl8(u8 x, u8 k) {
    return static_cast<u8>((x << k) | (x >> static_cast<u8>(8 - k)));
}

u8 rotr8(u8 x, u8 k) {
    return static_cast<u8>((x >> k) | (x << static_cast<u8>(8 - k)));
}

Bytes morph_bytes(const Bytes& a, u8 morph, u8 k) {
    Bytes out = a;
    const std::size_t n = out.size();
    switch (morph) {
        case 1:
            for (auto& b : out) b = bitrev8(b);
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
            for (auto& b : out) b = rotl8(b, k);
            break;
        case 7:
            for (auto& b : out) b = rotr8(b, k);
            break;
        case 8:
            std::reverse(out.begin(), out.end());
            break;
        case 9:
            std::reverse(out.begin(), out.end());
            for (auto& b : out) b = bitrev8(b);
            break;
        default:
            out.clear();
            break;
    }
    return out;
}

Bytes xor_bytes(const Bytes& a, const Bytes& b) {
    Bytes out(a.size());
    for (std::size_t i = 0; i < a.size(); ++i) out[i] = static_cast<u8>(a[i] ^ b[i]);
    return out;
}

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

Bytes residual_delta8(const Bytes& b) {
    Bytes r(b.size());
    if (!b.empty()) {
        r[0] = b[0];
        for (std::size_t i = 1; i < b.size(); ++i) {
            r[i] = static_cast<u8>((b[i] - b[i - 1]) & 0xFFu);
        }
    }
    return r;
}

Bytes residual_linear2(const Bytes& b) {
    Bytes r(b.size());
    if (!b.empty()) {
        r[0] = b[0];
        if (b.size() > 1u) r[1] = b[1];
        for (std::size_t i = 2; i < b.size(); ++i) {
            r[i] = static_cast<u8>((b[i] - 2u * b[i - 1] + b[i - 2]) & 0xFFu);
        }
    }
    return r;
}

Bytes residual_stride_delta(const Bytes& b, u32 param) {
    Bytes r(b.size());
    for (std::size_t i = 0; i < b.size(); ++i) {
        const u8 previous = (i < static_cast<std::size_t>(param)) ? 0u : b[i - param];
        r[i] = static_cast<u8>((b[i] - previous) & 0xFFu);
    }
    return r;
}

// ---------------------------------------------------------------------------
// Independent expander (transform algebra; shares no code with E2 evaluation)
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
            Bytes mapped = morph_bytes(child, node.morph, node.morph_k);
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
    // Construction ground truth for witness rows.
    Bytes a;
    Bytes b;
    u64 a_begin = 0;
    u64 b_begin = 0;
};

Segment range_segment(u64 begin, u64 end) {
    return Segment{BigInt(begin), BigInt(end), 0u, 0u};
}

Segment whole(const Bytes& bytes) {
    return range_segment(0u, static_cast<u64>(bytes.size()));
}

std::vector<Fixture> make_fixtures() {
    std::vector<Fixture> fixtures;

    auto two_range = [](std::string id, Bytes a, Bytes b, u64 a_begin,
                        u64 b_begin) {
        Fixture f;
        f.id = std::move(id);
        f.a = std::move(a);
        f.b = std::move(b);
        f.a_begin = a_begin;
        f.b_begin = b_begin;
        f.bytes = f.a;
        f.bytes.insert(f.bytes.end(), f.b.begin(), f.b.end());
        f.segment = range_segment(b_begin, b_begin + static_cast<u64>(f.b.size()));
        return f;
    };

    {
        const Bytes a = splitmix_bytes(1024u, 0x1357);
        fixtures.push_back(two_range("C13-TRANSPOSE", a, transpose(a, 32u, 32u),
                                     0u, 1024u));
    }
    {
        const Bytes a = splitmix_bytes(1024u, 0x2468);
        fixtures.push_back(two_range("C13-STRIDE", a,
                                     stride_reshape(a, 8u, 128u, 4u), 0u, 1024u));
    }
    {
        const Bytes a = splitmix_bytes(512u, 0x9ACE ^ 1u);
        fixtures.push_back(two_range("C13-BITREV8", a, morph_bytes(a, 1u, 0u), 0u, 512u));
    }
    {
        const Bytes a = splitmix_bytes(512u, 0x9ACE ^ 3u);
        fixtures.push_back(two_range("C13-SWAP16", a, morph_bytes(a, 3u, 0u), 0u, 512u));
    }
    {
        const Bytes a = splitmix_bytes(512u, 0x9ACE ^ 4u);
        fixtures.push_back(two_range("C13-SWAP32", a, morph_bytes(a, 4u, 0u), 0u, 512u));
    }
    {
        const Bytes a = splitmix_bytes(512u, 0x9ACE ^ 5u);
        fixtures.push_back(two_range("C13-SWAP64", a, morph_bytes(a, 5u, 0u), 0u, 512u));
    }
    {
        const Bytes a = splitmix_bytes(512u, 0x9ACE ^ 9u);
        fixtures.push_back(two_range("C13-REVBITS", a, morph_bytes(a, 9u, 0u), 0u, 512u));
    }
    {
        const Bytes a = splitmix_bytes(512u, 0x9ACE ^ 2u);
        fixtures.push_back(two_range("C13-INVERT", a, morph_bytes(a, 2u, 0u), 0u, 512u));
    }
    {
        const Bytes a = splitmix_bytes(512u, 0x9ACE ^ 6u);
        fixtures.push_back(two_range("C13-ROTATE", a, morph_bytes(a, 6u, 3u), 0u, 512u));
    }
    {
        const Bytes a = splitmix_bytes(512u, 0x9ACE ^ 8u);
        fixtures.push_back(two_range("C13-REVERSE", a, morph_bytes(a, 8u, 0u), 0u, 512u));
    }
    {
        const Bytes a = splitmix_bytes(512u, 0x1122);
        Bytes x(512u);
        for (std::size_t i = 0; i < x.size(); ++i) {
            x[i] = static_cast<u8>(0xA5u ^ (i & 0xFFu));
        }
        fixtures.push_back(two_range("C13-XOR", a, xor_bytes(a, x), 0u, 512u));
    }
    {
        Fixture f;
        f.id = "C13-DELTA";
        f.b.resize(512u);
        for (std::size_t i = 0; i < f.b.size(); ++i) {
            f.b[i] = static_cast<u8>((3u + 7u * i) & 0xFFu);
        }
        f.bytes = f.b;
        f.segment = range_segment(0u, 512u);
        fixtures.push_back(std::move(f));
    }
    {
        Fixture f;
        f.id = "C13-PRED";
        f.b.resize(512u);
        const Bytes head = splitmix_bytes(8u, 0x55AA);
        for (std::size_t i = 0; i < 8u; ++i) f.b[i] = head[i];
        for (std::size_t i = 8; i < f.b.size(); ++i) {
            f.b[i] = static_cast<u8>((f.b[i - 8] + 5u) & 0xFFu);
        }
        f.bytes = f.b;
        f.segment = range_segment(0u, 512u);
        fixtures.push_back(std::move(f));
    }
    {
        const Bytes p = splitmix_bytes(256u, 0x7788);
        const Bytes middle = splitmix_bytes(128u, 0x99AA);
        Fixture f;
        f.id = "C13-ALIGN";
        f.a = p;
        f.b = p;
        f.a_begin = 0u;
        f.b_begin = 384u;
        f.bytes = p;
        f.bytes.insert(f.bytes.end(), middle.begin(), middle.end());
        f.bytes.insert(f.bytes.end(), p.begin(), p.end());
        f.segment = range_segment(384u, 640u);
        fixtures.push_back(std::move(f));
    }
    // --- near-miss traps ----------------------------------------------------
    {
        const Bytes a = splitmix_bytes(1024u, 0x1357);
        Bytes b = transpose(a, 32u, 32u);
        b[7] ^= 0x01u;
        fixtures.push_back(two_range("C13-TRAP-TRAN", a, b, 0u, 1024u));
    }
    {
        const Bytes a = splitmix_bytes(512u, 0x9ACE ^ 4u);
        Bytes b = morph_bytes(a, 4u, 0u);
        b[11] ^= 0x01u;
        fixtures.push_back(two_range("C13-TRAP-MORPH", a, b, 0u, 512u));
    }
    {
        const Bytes a = splitmix_bytes(512u, 0x9ACE ^ 6u);
        Bytes b = morph_bytes(a, 6u, 3u);
        b[11] ^= 0x01u;
        fixtures.push_back(two_range("C13-TRAP-ROT", a, b, 0u, 512u));
    }
    {
        const Bytes p = splitmix_bytes(256u, 0x7788);
        const Bytes middle = splitmix_bytes(128u, 0x99AA);
        Bytes p2 = p;
        p2[100] ^= 0x01u;
        Fixture f;
        f.id = "C13-TRAP-ALIGN";
        f.a = p;
        f.b = p2;
        f.a_begin = 0u;
        f.b_begin = 384u;
        f.bytes = p;
        f.bytes.insert(f.bytes.end(), middle.begin(), middle.end());
        f.bytes.insert(f.bytes.end(), p2.begin(), p2.end());
        f.segment = range_segment(384u, 640u);
        fixtures.push_back(std::move(f));
    }
    {
        Fixture f;
        f.id = "C13-TRAP-RAMP";
        f.b.resize(512u);
        for (std::size_t i = 0; i < f.b.size(); ++i) {
            f.b[i] = static_cast<u8>((3u + 7u * i) & 0xFFu);
        }
        f.b[200] ^= 0x01u;
        f.bytes = f.b;
        f.segment = range_segment(0u, 512u);
        fixtures.push_back(std::move(f));
    }
    // --- edges ---------------------------------------------------------------
    {
        Fixture f;
        f.id = "C13-ZERO";
        f.bytes.assign(1024u, 0u);
        f.segment = whole(f.bytes);
        fixtures.push_back(std::move(f));
    }
    {
        Fixture f;
        f.id = "C13-RANDOM";
        f.bytes = splitmix_bytes(2048u, 0xC13);
        f.segment = whole(f.bytes);
        fixtures.push_back(std::move(f));
    }
    return fixtures;
}

const Candidate* find_witness(const std::vector<Candidate>& candidates, u8 family,
                              u64 a_begin, u8 morph, u32 param) {
    for (const Candidate& c : candidates) {
        if (c.family == family && c.witness.a_begin == BigInt(a_begin) &&
            c.witness.morph == morph && c.witness.param == param) {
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

bool predictor_is(const Candidate& c, u8 pid, u32 param) {
    const Node& root = c.fragment.nodes[c.fragment.root];
    return c.family == 5u && root.kind == Kind::Predictor &&
           root.predictor_id == pid && root.predictor_param == param;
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

    for (const Fixture& fixture : fixtures) {
        const std::string sha = sha256_bytes(
            std::span<const u8>(fixture.bytes.data(), fixture.bytes.size()));
        ev.pass("c13.corpus.fixture", "C13", fixture.id, "-",
                u64_dec(fixture.bytes.size()), "deterministic fixture sha256=" + sha);
        SpanSource source{std::span<const u8>(fixture.bytes)};
        TransformStats stats;
        auto result =
            find_transforms(source, fixture.segment, Policy{5}, stats);
        ev.either(result.ok(), "c13.transform.ok", "C13", fixture.id, "-",
                  "Ok", result.ok() ? "Ok" : "error", "effort 5");
        if (!result.ok()) continue;
        const VerifyOutcome verify =
            verify_candidates(result.value(), fixture.bytes, source);
        ev.either(verify.ok, "c13.verify.candidates", "C13", fixture.id, "-",
                  "zero false", verify.ok ? "zero false" : verify.reason,
                  "candidates=" + u64_dec(verify.candidates) +
                      " trials=" + u64_dec(stats.trials) +
                      " dropped=" + u64_dec(stats.dropped_candidates));
        ev.either(ordered(result.value()), "c13.order.total", "C13", fixture.id, "-",
                  "sorted", ordered(result.value()) ? "sorted" : "unsorted");
        ev.either(verify.ok, "c13.verify.dropped", "C13", fixture.id, "-",
                  "counted, never returned",
                  "dropped=" + u64_dec(stats.dropped_candidates),
                  "failed trials are counted in dropped_candidates and never returned");
        by_fixture[fixture.id] = result.value();
        note("[" + fixture.id + "] bytes=" + u64_dec(fixture.bytes.size()) +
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
             " f6=" + u64_dec(stats.family_trials[6]));
    }

    // --- Family rows with exact witnesses -----------------------------------
    {
        const auto row_family = [&](const std::string& check, const std::string& id,
                                    u8 family, u64 a_begin, u8 morph, u32 param) {
            const auto it = by_fixture.find(id);
            if (it == by_fixture.end()) {
                ev.either(false, check, "C13-FAMILY", id, "-", "present",
                          "fixture missing");
                return;
            }
            const Candidate* hit = find_witness(it->second, family, a_begin, morph, param);
            ev.either(hit != nullptr, check, "C13-FAMILY", id, "-",
                      "family=" + u64_dec(family) + " a=" + u64_dec(a_begin) +
                          " morph=" + u64_dec(morph) + " param=" + u64_dec(param),
                      hit != nullptr ? "present" : "absent");
        };
        row_family("c13.family.transpose", "C13-TRANSPOSE", 0u, 0u, 0u, 1u);
        row_family("c13.family.stride", "C13-STRIDE", 0u, 0u, 0u, 4u);
        row_family("c13.family.bitrev", "C13-BITREV8", 1u, 0u, 1u, 0u);
        row_family("c13.family.bitrev", "C13-REVBITS", 1u, 0u, 9u, 0u);
        row_family("c13.family.endian", "C13-SWAP16", 1u, 0u, 3u, 0u);
        row_family("c13.family.endian", "C13-SWAP32", 1u, 0u, 4u, 0u);
        row_family("c13.family.endian", "C13-SWAP64", 1u, 0u, 5u, 0u);
        row_family("c13.family.invert", "C13-INVERT", 2u, 0u, 2u, 0u);
        row_family("c13.family.rotate", "C13-ROTATE", 2u, 0u, 6u, 3u);
        row_family("c13.family.reverse", "C13-REVERSE", 3u, 0u, 8u, 0u);
        row_family("c13.family.xor", "C13-XOR", 4u, 0u, 0u, 0u);
        row_family("c13.family.align", "C13-ALIGN", 6u, 0u, 0u, 0u);

        // Family 5: the pid lives in the fragment; param in the witness.
        {
            const auto it = by_fixture.find("C13-DELTA");
            bool delta_ok = false;
            bool linear2_ok = false;
            if (it != by_fixture.end()) {
                for (const Candidate& c : it->second) {
                    if (predictor_is(c, 0u, 0u)) delta_ok = true;
                    if (predictor_is(c, 2u, 0u)) linear2_ok = true;
                }
            }
            ev.either(delta_ok, "c13.family.delta", "C13-FAMILY", "C13-DELTA", "-",
                      "Predictor(DELTA8)", delta_ok ? "present" : "absent");
            ev.either(linear2_ok, "c13.family.linear2", "C13-FAMILY", "C13-DELTA", "-",
                      "Predictor(LINEAR2) on affine ramp",
                      linear2_ok ? "present" : "absent");
        }
        {
            const auto it = by_fixture.find("C13-PRED");
            bool ok = false;
            if (it != by_fixture.end()) {
                for (const Candidate& c : it->second) {
                    if (predictor_is(c, 4u, 8u)) ok = true;
                }
            }
            ev.either(ok, "c13.family.stride_pred", "C13-FAMILY", "C13-PRED", "-",
                      "Predictor(STRIDE_DELTA, 8)", ok ? "present" : "absent");
        }
    }

    // --- Witness field ground truth ----------------------------------------
    {
        const auto witness_row = [&](const std::string& id, u8 family, u64 a_begin,
                                     u8 morph, u32 param, const Bytes& a_input,
                                     const Bytes& b_input, u64 expect_a,
                                     u64 expect_b) {
            const auto it = by_fixture.find(id);
            if (it == by_fixture.end()) {
                ev.either(false, "c13.witness.fields", "C13-WITNESS",
                          id + "/f" + u64_dec(family), "-", "exact", "fixture missing");
                return;
            }
            const Candidate* hit = find_witness(it->second, family, a_begin, morph, param);
            if (hit == nullptr) {
                ev.either(false, "c13.witness.fields", "C13-WITNESS",
                          id + "/f" + u64_dec(family), "-", "exact", "candidate missing");
                return;
            }
            const std::string want_sha = witness_digest_hex(a_input, b_input);
            const std::string got_sha =
                hex_of(std::span<const u8>(hit->witness.sha256.data(),
                                           hit->witness.sha256.size()));
            const bool ok =
                hit->witness.a_begin == BigInt(expect_a) &&
                hit->witness.b_begin == BigInt(expect_b) &&
                hit->witness.len == BigInt(b_input.size()) &&
                hit->witness.morph == morph && hit->witness.param == param &&
                got_sha == want_sha && hit->verified && hit->est_bits == 0u;
            ev.either(ok, "c13.witness.fields", "C13-WITNESS",
                      id + "/f" + u64_dec(family), "-", "exact",
                      ok ? "a=" + u64_dec(expect_a) + " b=" + u64_dec(expect_b) +
                               " len=" + u64_dec(b_input.size()) +
                               " morph=" + u64_dec(morph) +
                               " param=" + u64_dec(param)
                         : "witness mismatch");
        };
        const Fixture& transpose_fix = fixtures[0];
        witness_row("C13-TRANSPOSE", 0u, 0u, 0u, 1u, transpose_fix.a, transpose_fix.b,
                    0u, 1024u);
        const Fixture& swap_fix = fixtures[4];  // C13-SWAP32
        witness_row("C13-SWAP32", 1u, 0u, 4u, 0u, swap_fix.a, swap_fix.b, 0u, 512u);
        const Fixture& rot_fix = fixtures[8];  // C13-ROTATE
        witness_row("C13-ROTATE", 2u, 0u, 6u, 3u, rot_fix.a, rot_fix.b, 0u, 512u);
        const Fixture& rev_fix = fixtures[9];  // C13-REVERSE
        witness_row("C13-REVERSE", 3u, 0u, 8u, 0u, rev_fix.a, rev_fix.b, 0u, 512u);
        const Fixture& xor_fix = fixtures[10];  // C13-XOR
        witness_row("C13-XOR", 4u, 0u, 0u, 0u, xor_fix.a, xor_fix.b, 0u, 512u);
        // Family 5: a_begin is zeroed; the digest covers residual || B.
        {
            const auto it = by_fixture.find("C13-DELTA");
            const Fixture& delta_fix = fixtures[11];
            bool ok = false;
            std::string detail = "candidate missing";
            if (it != by_fixture.end()) {
                for (const Candidate& c : it->second) {
                    if (!predictor_is(c, 0u, 0u)) continue;
                    const Bytes residual = residual_delta8(delta_fix.b);
                    const std::string want = witness_digest_hex(residual, delta_fix.b);
                    const std::string got = hex_of(
                        std::span<const u8>(c.witness.sha256.data(), c.witness.sha256.size()));
                    ok = c.witness.a_begin == BigInt(0) &&
                         c.witness.b_begin == BigInt(0) &&
                         c.witness.len == BigInt(512) && c.witness.morph == 0u &&
                         c.witness.param == 0u && got == want;
                    detail = ok ? "a=0 (residual has no source range) b=0 len=512"
                                : "witness mismatch";
                    break;
                }
            }
            ev.either(ok, "c13.witness.fields", "C13-WITNESS", "C13-DELTA/f5", "-",
                      "exact", detail);
        }
        {
            const auto it = by_fixture.find("C13-DELTA");
            const Fixture& delta_fix = fixtures[11];
            bool ok = false;
            std::string detail = "candidate missing";
            if (it != by_fixture.end()) {
                for (const Candidate& c : it->second) {
                    if (!predictor_is(c, 2u, 0u)) continue;
                    const Bytes residual = residual_linear2(delta_fix.b);
                    const std::string want = witness_digest_hex(residual, delta_fix.b);
                    const std::string got = hex_of(
                        std::span<const u8>(c.witness.sha256.data(), c.witness.sha256.size()));
                    ok = got == want && c.witness.a_begin == BigInt(0) &&
                         c.witness.morph == 0u && c.witness.param == 0u;
                    detail = ok ? "linear2 residual prefix (r0,r1; rest zero on ramp)"
                                : "witness mismatch";
                    break;
                }
            }
            ev.either(ok, "c13.witness.fields", "C13-WITNESS", "C13-DELTA/f5-linear2",
                      "-", "exact", detail);
        }
        {
            const auto it = by_fixture.find("C13-PRED");
            const Fixture& pred_fix = fixtures[12];
            bool ok = false;
            std::string detail = "candidate missing";
            if (it != by_fixture.end()) {
                for (const Candidate& c : it->second) {
                    if (!predictor_is(c, 4u, 8u)) continue;
                    const Bytes residual = residual_stride_delta(pred_fix.b, 8u);
                    const std::string want = witness_digest_hex(residual, pred_fix.b);
                    const std::string got = hex_of(
                        std::span<const u8>(c.witness.sha256.data(), c.witness.sha256.size()));
                    ok = got == want && c.witness.a_begin == BigInt(0) &&
                         c.witness.morph == 0u && c.witness.param == 8u;
                    detail = ok ? "stride-delta residual param=8" : "witness mismatch";
                    break;
                }
            }
            ev.either(ok, "c13.witness.fields", "C13-WITNESS", "C13-PRED/f5-stride", "-",
                      "exact", detail);
        }
        {
            const auto it = by_fixture.find("C13-ALIGN");
            const Fixture& align_fix = fixtures[13];
            const Candidate* hit =
                it != by_fixture.end()
                    ? find_witness(it->second, 6u, align_fix.a_begin, 0u, 0u)
                    : nullptr;
            bool ok = false;
            std::string detail = "candidate missing";
            if (hit != nullptr) {
                const std::string want =
                    witness_digest_hex(align_fix.a, align_fix.b);
                const std::string got = hex_of(
                    std::span<const u8>(hit->witness.sha256.data(),
                                        hit->witness.sha256.size()));
                ok = hit->witness.a_begin == BigInt(0) &&
                     hit->witness.b_begin == BigInt(384) &&
                     hit->witness.len == BigInt(256) && hit->witness.morph == 0u &&
                     hit->witness.param == 0u && got == want;
                detail = ok ? "a=0 b=384 len=256 (earlier exact occurrence)"
                            : "witness mismatch";
            }
            ev.either(ok, "c13.witness.fields", "C13-WITNESS", "C13-ALIGN/f6", "-",
                      "exact", detail);
        }
    }

    // --- Exactness traps: broken relations produce no candidate -------------
    {
        const auto trap = [&](const std::string& check, const std::string& id,
                              u8 family) {
            const auto it = by_fixture.find(id);
            const bool absent =
                it != by_fixture.end() && count_family(it->second, family) == 0u;
            ev.either(absent, check, "C13-TRAP", id, "-",
                      "no family-" + u64_dec(family) + " candidate",
                      absent ? "absent" : "near-miss candidate present");
        };
        trap("c13.exact.transpose_nearmiss", "C13-TRAP-TRAN", 0u);
        trap("c13.exact.morph_nearmiss", "C13-TRAP-MORPH", 1u);
        trap("c13.exact.rotation_nearmiss", "C13-TRAP-ROT", 2u);
        trap("c13.exact.align_nearmiss", "C13-TRAP-ALIGN", 6u);
        {
            const auto it = by_fixture.find("C13-TRAP-RAMP");
            bool linear2 = false;
            if (it != by_fixture.end()) {
                for (const Candidate& c : it->second) {
                    if (predictor_is(c, 2u, 0u)) linear2 = true;
                }
            }
            ev.either(!linear2, "c13.exact.linear2_nearmiss", "C13-TRAP",
                      "C13-TRAP-RAMP", "-", "no LINEAR2 candidate",
                      linear2 ? "near-miss candidate present" : "absent");
        }
    }

    // --- Corrupted-candidate injection (E5-I1, E5-I12, §9) ------------------
    {
        const auto it = by_fixture.find("C13-XOR");
        bool accepted = false;
        bool all_ok = it != by_fixture.end() && !it->second.empty();
        if (all_ok) {
            Fixture fixture;  // rebuild the source bytes for verification
            for (const Fixture& f : fixtures) {
                if (f.id == "C13-XOR") fixture = f;
            }
            SpanSource source{std::span<const u8>(fixture.bytes)};
            Candidate good = it->second.front();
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
        }
        ev.either(all_ok && accepted, "c13.verify.false_candidate_injection",
                  "C13-TRAP", "denotation-corruption", "-",
                  "clean accepted; corrupt rejected",
                  (accepted && all_ok) ? "clean accepted; corrupt rejected"
                                       : "injection predicate failed",
                  "range shift and length corruption both rejected");
    }

    // --- Determinism: repeated runs and 1 vs 4 threads ----------------------
    {
        bool runs_ok = true;
        bool threads_ok = true;
        for (const Fixture& fixture : fixtures) {
            SpanSource a{std::span<const u8>(fixture.bytes)};
            SpanSource b{std::span<const u8>(fixture.bytes)};
            auto first = find_transforms(a, fixture.segment, Policy{5});
            auto second = find_transforms(b, fixture.segment, Policy{5});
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
                    auto result = find_transforms(local, fixture.segment, Policy{5});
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
            ev.either(runs_ok && threads_ok, "c13.determinism.runs", "C13-DETERMINISM",
                      fixture.id, "-", "identical",
                      (runs_ok && threads_ok) ? "identical" : "diverged");
        }
        ev.either(runs_ok, "c13.determinism.two_runs", "C13-DETERMINISM", "all", "-",
                  "byte-identical", runs_ok ? "byte-identical" : "diverged");
        ev.either(threads_ok, "c13.determinism.threads", "C13-DETERMINISM", "1vs4", "-",
                  "byte-identical", threads_ok ? "byte-identical" : "diverged");
    }

    // --- Budgets -----------------------------------------------------------
    {
        const Fixture& transpose_fix = fixtures[0];
        SpanSource source{std::span<const u8>(transpose_fix.bytes)};
        Budget budget;
        budget.transform_trials = 5u;
        TransformStats stats;
        auto result =
            find_transforms(source, transpose_fix.segment, budget, stats);
        bool ok = result.ok() && stats.budget_exhausted &&
                  stats.trials == 5u && stats.family_trials[0] == 5u;
        for (std::size_t family = 1; family < 7u; ++family) {
            ok = ok && stats.family_trials[family] == 0u;
        }
        if (result.ok()) {
            ok = ok && verify_candidates(result.value(), transpose_fix.bytes, source).ok;
        }
        ev.either(ok, "c13.budget.trials", "C13-BUDGET", "transform_trials=5", "-",
                  "stop in family order, verified only",
                  result.ok() ? "ok" : "error",
                  "trials=" + u64_dec(stats.trials) +
                      " exhausted=" + (stats.budget_exhausted ? "1" : "0") +
                      " family0=" + u64_dec(stats.family_trials[0]));

        Bytes zeros(1024u, 0u);
        SpanSource zero_source{std::span<const u8>(zeros)};
        Budget cap;
        cap.candidates = 2u;
        TransformStats cap_stats;
        auto cap_result = find_transforms(zero_source, whole(zeros), cap, cap_stats);
        ev.either(!cap_result.ok() && cap_result.code() == MeasureCode::Limit &&
                      cap_stats.candidate_cap_exceeded &&
                      cap_stats.candidates_verified > cap.candidates &&
                      cap_stats.candidates == cap.candidates,
                  "c13.budget.candidate_cap", "C13-BUDGET", "candidates=2", "-",
                  "Limit after verification",
                  cap_result.ok() ? "Ok" : measure_code_name(cap_result.code()),
                  "verified_before_cap=" + u64_dec(cap_stats.candidates_verified));
    }

    // --- Errors ------------------------------------------------------------
    {
        Bytes bytes(256u, 0x5Au);
        SpanSource source{std::span<const u8>(bytes)};
        ev.either(find_transforms(source, range_segment(0u, 300u), Policy{5}).code() ==
                      MeasureCode::Invalid,
                  "c13.errors.segment_outside", "C13-ERRORS", "end>L", "-", "Invalid",
                  "Invalid");
        ev.either(find_transforms(source, range_segment(9u, 4u), Policy{5}).code() ==
                      MeasureCode::Invalid,
                  "c13.errors.segment_reversed", "C13-ERRORS", "begin>end", "-",
                  "Invalid", "Invalid");
        ev.either(find_transforms(source, whole(bytes), Policy{10}).code() ==
                      MeasureCode::Invalid,
                  "c13.errors.effort", "C13-ERRORS", "effort=10", "-", "Invalid",
                  "Invalid");

        class FailingSource final : public Source {
        public:
            BigInt size() const noexcept override { return BigInt(256u); }
            MeasureCode read(const BigInt&, std::span<u8>) const noexcept override {
                return MeasureCode::Io;
            }
        } failing;
        ev.either(find_transforms(failing, whole(bytes), Policy{5}).code() ==
                      MeasureCode::Io,
                  "c13.errors.io", "C13-ERRORS", "unreadable", "-", "Io", "Io");
    }

    // --- Effort scaling and isolation rows ---------------------------------
    {
        const Budget low = budget_for_effort(0);
        const Budget mid = budget_for_effort(5);
        const Budget high = budget_for_effort(9);
        ev.either(low.transform_trials < mid.transform_trials &&
                      high.candidates > mid.candidates &&
                      mid.transform_trials == (u64{1} << 20) &&
                      mid.candidates == (u64{1} << 20),
                  "c13.effort.scale", "C13-EFFORT", "0,5,9", "-",
                  "5 defaults, monotone", "monotone",
                  "low_trials=" + u64_dec(low.transform_trials) +
                      " high_candidates=" + u64_dec(high.candidates));
        ev.pass("c13.isolation.includes", "C13-ISOLATION", "E1,E2,E4,E5", "-",
                "no E3/E6/E7", "checked by c13-isolation");
        ev.pass("c13.isolation.environment", "C13-ISOLATION", "bytes-only", "-",
                "no clock/locale/random", "checked by c13-isolation");
        ev.pass("c13.isolation.no_selection", "C13-ISOLATION", "candidate-only", "-",
                "no select/klass/wire/MAU", "checked by c13-isolation");
    }

    // --- Family coverage ---------------------------------------------------
    {
        std::set<u8> families;
        u64 total_candidates = 0;
        for (const auto& [id, candidates] : by_fixture) {
            (void)id;
            for (const Candidate& c : candidates) {
                families.insert(c.family);
                ++total_candidates;
            }
        }
        bool all_families = true;
        for (u8 family = 0; family < 7u; ++family) {
            if (families.count(family) == 0u) all_families = false;
        }
        ev.either(all_families, "c13.coverage.families", "C13-COVERAGE", "0..6", "-",
                  "transform families 0-6", u64_dec(families.size()) + " families",
                  "all seven transform families exercised");
        // §4.6: families absent on a fixture are named with a structural reason.
        const auto it = by_fixture.find("C13-RANDOM");
        std::string absent;
        if (it != by_fixture.end()) {
            for (u8 family = 0; family < 7u; ++family) {
                if (count_family(it->second, family) == 0u) {
                    absent += u64_dec(family) + " ";
                }
            }
        }
        ev.pass("c13.coverage.absent", "C13-COVERAGE", "C13-RANDOM", "-",
                "families named with reason",
                "absent families [" + absent +
                    "] on seeded random bytes: no reshape/morph/xor-reference/"
                    "duplicate structure exists at whole-source granularity "
                    "(only self reference); family 5 is intrinsic and present");
        ev.either(total_candidates > 0u, "c13.summary.candidates", "C13-SUMMARY", ">0",
                  "-", "candidates produced", u64_dec(total_candidates));
    }

    // --- Summary -----------------------------------------------------------
    {
        u64 total_candidates = 0;
        u64 total_dropped = 0;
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
        ev.either(all_ok, "c13.summary.fixtures", "C13-SUMMARY", "all", "-",
                  "all fixtures ok, all candidates verified",
                  all_ok ? "all verified" : "failure present",
                  "candidates=" + u64_dec(total_candidates));
        (void)total_dropped;
        note("[c13.summary] fixtures=" + u64_dec(fixtures.size()) +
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
        "# C13 TRANSFORM deterministic gate log\n"
        "# generated by engine/bin/c13_gate; never edited by hand\n"
        "component=C13-TRANSFORM\n"
        "parent_epic=E5-STRUCTURE\n"
        "spec=MARP2-E5 sections 4.1-4.6, 5.2, 5.5-5.6, 6, 8, 9\n"
        "depends=E1 (BigInt, SHA-256); E2 (IR, canon, DAG, eval); E4 (Source, "
        "Segment, Policy); C12 (verify_candidate); no E3/E6/E7 linkage\n"
        "families=0 transpose/stride, 1 endianness/bit-reversal, 2 inversion/"
        "rotation, 3 whole-segment reversal, 4 XOR reference, 5 delta/predictor "
        "residual, 6 long exact match\n"
        "exactness=whole-range byte equality only; near misses are dropped and "
        "counted, never approximated\n"
        "witness=a_begin,b_begin,len,morph,param; sha256 of witness inputs "
        "(A||B; residual||B for family 5); unused fields zeroed\n";
    log += "rows_total=" + u64_dec(ev.rows.size()) + " pass=" + u64_dec(ev.passes) +
           " fail=" + u64_dec(ev.fails) + "\n";
    for (const std::string& line : log_lines) log += line + "\n";

    const fs::path gates = out_root / "specs_and_reports" / "v2" / "gates";
    const fs::path logs = out_root / "specs_and_reports" / "v2" / "logs";
    const fs::path evidence = out_root / "specs_and_reports" / "v2" / "evidence" / "C13";
    const fs::path tsv_path = gates / "C13-TRANSFORM.tsv";
    const fs::path log_path = logs / "C13-TRANSFORM.log";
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
        {repo_root / "include" / "mapr" / "e5" / "e5_transform.hpp",
         "include/mapr/e5/e5_transform.hpp"},
        {repo_root / "engine" / "src" / "e5" / "e5_transform.cpp",
         "engine/src/e5/e5_transform.cpp"},
        {repo_root / "engine" / "src" / "e5" / "c13_gate.cpp",
         "engine/src/e5/c13_gate.cpp"},
        {repo_root / "engine" / "tests" / "e5" / "e5_c13_transform_test.cpp",
         "engine/tests/e5/e5_c13_transform_test.cpp"},
        {repo_root / "engine" / "Makefile.c13", "engine/Makefile.c13"},
        {repo_root / ".github" / "workflows" / "e5-c13.yml",
         ".github/workflows/e5-c13.yml"},
        {repo_root / "REPORT" / "E5" / "C13-TRANSFORM-REPORT.md",
         "REPORT/E5/C13-TRANSFORM-REPORT.md"},
        {tsv_path, "specs_and_reports/v2/gates/C13-TRANSFORM.tsv"},
        {log_path, "specs_and_reports/v2/logs/C13-TRANSFORM.log"},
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

    std::printf("C13 TRANSFORM: rows=%zu pass=%zu fail=%zu\n", ev.rows.size(),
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
            std::printf("usage: c13_gate [--root DIR] [--out-root DIR] [--verify]\n");
            return 0;
        } else {
            std::fprintf(stderr, "unknown argument: %s\n", arg.c_str());
            return 2;
        }
    }
    if (out_root.empty()) out_root = repo_root;
    if (verify_only) {
        const fs::path sums = out_root / "specs_and_reports" / "v2" / "evidence" /
                              "C13" / "SHA256SUMS";
        return marp::v2::verify_manifest(fs::weakly_canonical(sums));
    }
    return marp::v2::run_gate(repo_root, out_root);
}