// MARP v2 — E5 STRUCTURE — C15 INDEX gate.
//
// Writes:
//   specs_and_reports/v2/gates/C15-INDEX.tsv
//   specs_and_reports/v2/logs/C15-INDEX.log
//   specs_and_reports/v2/evidence/C15/SHA256SUMS
//
// The gate never edits an artefact by hand.  It builds deterministic fixtures
// for the index's whole contract — exact duplicates (earliest byte-equal entry,
// fragment re-use, §4.2 re-verification on the new range), aligned near
// duplicates (verified `Xor`, non-exact hits dropped), constructed digest
// collisions (retained distinctly, never merged, never accepted by digest
// alone), cross-segment and cross-scale sharing, snapshot isolation, insertion
// order, 1-vs-4 thread identity, the entry and memory caps, and the error
// taxonomy — then independently expands every returned candidate with its own
// evaluator (no E2 evaluation code) and hashes the manifest of C15-owned files.
//
// This is C15 evidence only.  It is not E5-G: the integrated structure corpus,
// discovery, and the coverage claim remain.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <optional>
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
// to this evidence-harness translation unit; the C15 library (e5_index.cpp)
// keeps the complete strict warning set.
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wnull-dereference"
#endif

#include "mapr/e1_sha256.hpp"
#include "mapr/e2/e2_canon.hpp"
#include "mapr/e2/e2_dag.hpp"
#include "mapr/e2/e2_term.hpp"
#include "mapr/e4/e4_measure.hpp"
#include "mapr/e4/e4_segment.hpp"
#include "mapr/e5/e5_grammar.hpp"
#include "mapr/e5/e5_index.hpp"
#include "mapr/e5/e5_structure.hpp"

namespace marp::v2 {
namespace {

namespace fs = std::filesystem;

using u8 = std::uint8_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;
using Bytes = std::vector<u8>;
using Digest = std::array<u8, 32>;

// ---------------------------------------------------------------------------
// Evidence writers
// ---------------------------------------------------------------------------

struct Row {
    std::string check;
    std::string fixture;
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

    void add(const std::string& check, const std::string& fixture,
             const std::string& item, const std::string& input_sha,
             const std::string& expected, const std::string& actual, bool ok,
             const std::string& log) {
        rows.push_back(
            Row{check, fixture, item, input_sha, expected, actual, ok ? "PASS" : "FAIL", log});
        if (ok) {
            ++passes;
        } else {
            ++fails;
        }
    }

    void pass(const std::string& check, const std::string& fixture,
              const std::string& item, const std::string& input_sha,
              const std::string& expected, const std::string& log = "") {
        add(check, fixture, item, input_sha, expected, expected, true, log);
    }

    void either(bool ok, const std::string& check, const std::string& fixture,
                const std::string& item, const std::string& input_sha,
                const std::string& expected, const std::string& actual,
                const std::string& log = "") {
        add(check, fixture, item, input_sha, expected, actual, ok, log);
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

std::string sha256_hex(std::span<const u8> bytes) {
    const auto digest = mapr::Sha256::hash(
        std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
    if (!digest.ok()) return {};
    return hex_of(std::span<const u8>(digest.value().data(), digest.value().size()));
}

Digest sha256_digest(std::span<const u8> bytes) {
    const auto digest = mapr::Sha256::hash(
        std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
    if (!digest.ok()) return Digest{};
    return digest.value();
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
// Deterministic fixture primitives (no RNG, no clock)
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

Bytes concat(const Bytes& a, const Bytes& b) {
    Bytes out = a;
    out.insert(out.end(), b.begin(), b.end());
    return out;
}

Bytes text_bytes(std::size_t n) {
    const std::string phrase = "MARP v2 structure candidate stream; ";
    Bytes out;
    while (out.size() < n) {
        for (const char ch : phrase) out.push_back(static_cast<u8>(ch));
    }
    out.resize(n);
    return out;
}

Bytes xor_bytes(const Bytes& a, const Bytes& b) {
    Bytes out(a.size());
    for (std::size_t i = 0; i < a.size(); ++i) out[i] = static_cast<u8>(a[i] ^ b[i]);
    return out;
}

Segment seg(u64 begin, u64 end) {
    Segment s;
    s.begin = BigInt(begin);
    s.end = BigInt(end);
    s.depth = 0u;
    s.level = 0u;
    return s;
}

// A Source that can be made unreadable (Io) without touching a file.
class TestSource final : public Source {
public:
    explicit TestSource(std::span<const u8> data) : data_(data) {}

    [[nodiscard]] BigInt size() const noexcept override {
        return BigInt(static_cast<u64>(data_.size()));
    }
    [[nodiscard]] MeasureCode read(const BigInt& off,
                                   std::span<u8> dst) const noexcept override {
        if (fail) return MeasureCode::Io;
        const auto begin = off.to_u64_checked();
        if (!begin.has_value()) return MeasureCode::Io;
        if (*begin > data_.size() || dst.size() > data_.size() - *begin) {
            return MeasureCode::Io;
        }
        for (std::size_t i = 0; i < dst.size(); ++i) dst[i] = data_[*begin + i];
        return MeasureCode::Ok;
    }

    bool fail = false;

private:
    std::span<const u8> data_;
};

// ---------------------------------------------------------------------------
// Independent expander (shares no code with E2 evaluation)
// ---------------------------------------------------------------------------

u64 parity64(u64 value) {
    u64 bit = 0;
    while (value != 0u) {
        bit ^= value & 1u;
        value >>= 1;
    }
    return bit;
}

u8 bit_reverse8(u8 x) {
    u8 r = 0;
    for (int i = 0; i < 8; ++i) r = static_cast<u8>((r << 1) | ((x >> i) & 1u));
    return r;
}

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
            out.insert(out.end(), child.begin() + static_cast<std::ptrdiff_t>(*start),
                       child.begin() + static_cast<std::ptrdiff_t>(*start + *length));
            return true;
        }
        case Kind::Morph: {
            if (node.args.size() != 1u) return false;
            Bytes child;
            if (!expand_node(ir, node.args[0], child, depth + 1u)) return false;
            Bytes mapped = child;
            const std::size_t n = mapped.size();
            switch (node.morph) {
                case 1:
                    for (auto& b : mapped) b = bit_reverse8(b);
                    break;
                case 2:
                    for (auto& b : mapped) b = static_cast<u8>(~b);
                    break;
                case 3:
                    for (std::size_t i = 0; i + 1 < n; i += 2) {
                        std::swap(mapped[i], mapped[i + 1]);
                    }
                    break;
                case 4:
                    for (std::size_t i = 0; i + 3 < n; i += 4) {
                        std::swap(mapped[i], mapped[i + 3]);
                        std::swap(mapped[i + 1], mapped[i + 2]);
                    }
                    break;
                case 5:
                    for (std::size_t i = 0; i + 7 < n; i += 8) {
                        for (std::size_t j = 0; j < 4; ++j) {
                            std::swap(mapped[i + j], mapped[i + 7 - j]);
                        }
                    }
                    break;
                case 6: {
                    const u8 k = node.morph_k;
                    for (auto& b : mapped) b = static_cast<u8>((b << k) | (b >> (8u - k)));
                    break;
                }
                case 7: {
                    const u8 k = node.morph_k;
                    for (auto& b : mapped) b = static_cast<u8>((b >> k) | (b << (8u - k)));
                    break;
                }
                case 8:
                    std::reverse(mapped.begin(), mapped.end());
                    break;
                case 9:
                    std::reverse(mapped.begin(), mapped.end());
                    for (auto& b : mapped) b = bit_reverse8(b);
                    break;
                default:
                    return false;
            }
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
            if (!n.has_value()) return false;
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
                out.push_back(static_cast<u8>((static_cast<unsigned>(node.affine_start) +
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
            const std::size_t n = residual.size();
            Bytes out_bytes(n, 0u);
            if (n == 0u) return true;
            const auto param = static_cast<std::size_t>(node.predictor_param);
            switch (node.predictor_id) {
                case 0:
                    out_bytes[0] = residual[0];
                    for (std::size_t i = 1; i < n; ++i) {
                        out_bytes[i] =
                            static_cast<u8>((residual[i] + out_bytes[i - 1]) & 0xFFu);
                    }
                    break;
                case 1:
                    out_bytes[0] = residual[0];
                    for (std::size_t i = 1; i < n; ++i) {
                        out_bytes[i] = static_cast<u8>(residual[i] ^ out_bytes[i - 1]);
                    }
                    break;
                case 2:
                    out_bytes[0] = residual[0];
                    if (n > 1u) out_bytes[1] = residual[1];
                    for (std::size_t i = 2; i < n; ++i) {
                        out_bytes[i] = static_cast<u8>(
                            (2u * out_bytes[i - 1] - out_bytes[i - 2]) & 0xFFu);
                    }
                    break;
                case 3:
                case 4:
                    for (std::size_t i = 0; i < n; ++i) {
                        const u8 previous = (i < param) ? 0u : out_bytes[i - param];
                        out_bytes[i] = (node.predictor_id == 3u)
                                           ? static_cast<u8>(residual[i] ^ previous)
                                           : static_cast<u8>((residual[i] + previous) & 0xFFu);
                    }
                    break;
                default:
                    return false;
            }
            out.insert(out.end(), out_bytes.begin(), out_bytes.end());
            return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// Candidate construction (the gate plays the discoverer's role)
// ---------------------------------------------------------------------------

Ir atom_fragment(std::span<const u8> bytes) {
    Dag dag;
    const auto atom_id = dag.add_atom(bytes);
    Node node;
    node.kind = Kind::Atom;
    node.a = BigInt(static_cast<u64>(atom_id.value()));
    const auto root = dag.add_node(std::move(node));
    auto ir = std::move(dag).finish(root.value());
    return std::move(canon(ir.value()).value());
}

Ir repeat_fragment(std::span<const u8> tile, u64 q, u64 r) {
    Dag dag;
    const auto atom_id = dag.add_atom(tile);
    Node atom_node;
    atom_node.kind = Kind::Atom;
    atom_node.a = BigInt(static_cast<u64>(atom_id.value()));
    const auto atom_root = dag.add_node(std::move(atom_node));
    Node repeat;
    repeat.kind = Kind::Repeat;
    repeat.args = {atom_root.value()};
    repeat.a = BigInt(q);
    repeat.b = BigInt(r);
    const auto root = dag.add_node(std::move(repeat));
    auto ir = std::move(dag).finish(root.value());
    return std::move(canon(ir.value()).value());
}

Witness index_witness(u64 earlier_begin, u64 query_begin, u64 length,
                      const Digest& digest) {
    Witness w;
    w.a_begin = BigInt(earlier_begin);
    w.b_begin = BigInt(query_begin);
    w.len = BigInt(length);
    w.morph = 0u;
    w.param = 0u;
    w.sha256 = digest;
    return w;
}

// A candidate the gate itself verifies with the shared predicate before it is
// offered to the index — the discoverer's contract (§5.4: "called only with a
// verified candidate").
std::optional<Candidate> verified_candidate(Source& src, const Segment& where,
                                            const Ir& fragment, Origin origin, u8 family,
                                            const Witness& witness) {
    Candidate c;
    c.where = where;
    c.fragment = fragment;
    c.origin = origin;
    c.family = family;
    c.witness = witness;
    c.verified = false;
    c.est_bits = 0u;
    const auto verdict = verify_candidate(src, c);
    if (!verdict.ok() || !verdict.value()) return std::nullopt;
    c.verified = true;
    return c;
}

bool expands_exactly(const Candidate& c, const Bytes& source_bytes) {
    const auto begin = c.where.begin.to_u64_checked();
    const auto end = c.where.end.to_u64_checked();
    if (!begin.has_value() || !end.has_value() || *end > source_bytes.size() ||
        *begin > *end) {
        return false;
    }
    Bytes expanded;
    if (!expand_node(c.fragment, c.fragment.root, expanded)) return false;
    if (expanded.size() != *end - *begin) return false;
    const Bytes expected(source_bytes.begin() + static_cast<std::ptrdiff_t>(*begin),
                         source_bytes.begin() + static_cast<std::ptrdiff_t>(*end));
    return expanded == expected;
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
        if (!less) return false;
    }
    return true;
}

std::string candidate_fingerprint(const std::vector<Candidate>& candidates) {
    std::string out;
    for (const Candidate& c : candidates) {
        out += c.where.begin.to_decimal() + "-" + c.where.end.to_decimal() + "|";
        out += std::to_string(static_cast<int>(c.origin)) + "|";
        out += std::to_string(static_cast<int>(c.family)) + "|";
        out += c.witness.a_begin.to_decimal() + "-" + c.witness.b_begin.to_decimal() + "-" +
               c.witness.len.to_decimal() + "-" +
               std::to_string(static_cast<int>(c.witness.morph)) + "-" +
               std::to_string(c.witness.param) + "|";
        out += canonical_key(c.fragment, c.fragment.root) + "|";
        out += hex_of(std::span<const u8>(c.witness.sha256.data(), c.witness.sha256.size()));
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
// Gate
// ---------------------------------------------------------------------------

int run_gate(const fs::path& repo_root, const fs::path& out_root) {
    Evidence ev;
    std::vector<std::string> log_lines;
    auto note = [&](std::string line) { log_lines.push_back(std::move(line)); };

    // =====================================================================
    // A. Exact duplicates (E5 §5.4)
    // =====================================================================
    {
        const std::string fixture = "C15-EXACT";
        const Bytes phrase = splitmix_bytes(256u, 0xC15A);
        const Bytes filler = splitmix_bytes(256u, 0x1111);
        const Bytes source = concat(concat(phrase, filler), phrase);
        TestSource src{std::span<const u8>(source)};
        const std::string sha = sha256_hex(std::span<const u8>(source));
        ev.pass("c15.corpus.fixture", fixture, fixture, "-",
                u64_dec(source.size()), "deterministic fixture sha256=" + sha);

        RefIndex index;
        const auto base = verified_candidate(src, seg(0u, 256u), atom_fragment(phrase),
                                             Origin::Grammar, 0u,
                                             index_witness(0u, 0u, 256u, sha256_digest(phrase)));
        ev.either(base.has_value(), "c15.insert.ok", fixture, "0..256", sha, "Ok",
                  base.has_value() ? "Ok" : "unverified", "discoverer-side verification");
        if (!base.has_value()) return 1;
        const auto inserted = index.insert(*base);
        ev.either(inserted.ok(), "c15.insert.ok", fixture, "insert 0..256", sha, "Ok",
                  measure_code_name(inserted.code()), "entry count=" +
                      u64_dec(index.entry_count()));

        ExactScanStats stats;
        const auto hit = index.exact_checked(src, seg(512u, 768u),
                                             std::span<const u8>(source).subspan(512u, 256u),
                                             &stats);
        const bool hit_ok = hit.ok() && hit.value().has_value() &&
                            hit.value()->where.begin == BigInt(0) &&
                            hit.value()->where.end == BigInt(256);
        ev.either(hit_ok, "c15.exact.hit", fixture, "query 512..768", sha,
                  "entry 0..256 (byte-equal)",
                  hit.ok() && hit.value().has_value()
                      ? hit.value()->where.begin.to_decimal() + ".." +
                            hit.value()->where.end.to_decimal()
                      : "none",
                  "bucket=" + u64_dec(stats.bucket_entries) +
                      " compared=" + u64_dec(stats.byte_compared));

        // The exact candidate re-uses the stored fragment unchanged and is
        // accepted only after §4.2 re-verifies it at the new range.
        const auto candidate = index.exact_candidate(
            src, seg(512u, 768u), std::span<const u8>(source).subspan(512u, 256u));
        const bool candidate_ok =
            candidate.ok() && candidate.value().has_value() &&
            candidate.value()->verified &&
            candidate.value()->origin == Origin::IndexExact &&
            candidate.value()->family == 0u &&
            canonical_key(candidate.value()->fragment, candidate.value()->fragment.root) ==
                canonical_key(base->fragment, base->fragment.root) &&
            expands_exactly(*candidate.value(), source);
        ev.either(candidate_ok, "c15.exact.fragment_reused", fixture, "query 512..768", sha,
                  "unchanged fragment, re-verified on the new range",
                  candidate.ok() && candidate.value().has_value()
                      ? (candidate.value()->verified ? "verified" : "unverified")
                      : "none");
        if (candidate_ok) {
            const Candidate& c = *candidate.value();
            const bool witness_ok =
                c.witness.a_begin == BigInt(0) && c.witness.b_begin == BigInt(512) &&
                c.witness.len == BigInt(256) && c.witness.morph == 0u &&
                c.witness.param == 0u && c.witness.sha256 == sha256_digest(phrase) &&
                c.est_bits == 0u;
            ev.either(witness_ok, "c15.exact.witness", fixture, "query 512..768", sha,
                      "a_begin=0 b_begin=512 len=256 morph=0 param=0 sha=payload",
                      "a=" + c.witness.a_begin.to_decimal() + " b=" +
                          c.witness.b_begin.to_decimal() + " len=" +
                          c.witness.len.to_decimal());
        }

        // A self-query never returns the entry at its own range (R2).
        ExactScanStats self_stats;
        const auto self_hit = index.exact_checked(
            src, seg(0u, 256u), std::span<const u8>(source).subspan(0u, 256u), &self_stats);
        ev.either(self_hit.ok() && !self_hit.value().has_value() &&
                      self_stats.skipped_self == 1u,
                  "c15.exact.self_skipped", fixture, "query 0..256", sha,
                  "no self reference", "skipped_self=" + u64_dec(self_stats.skipped_self));

        // A payload that is not stored is a miss.
        const Bytes absent = splitmix_bytes(256u, 0x2222);
        ExactScanStats miss_stats;
        const auto miss = index.exact_checked(src, seg(0u, 256u), std::span<const u8>(absent),
                                              &miss_stats);
        ev.either(miss.ok() && !miss.value().has_value() && miss_stats.bucket_entries == 0u,
                  "c15.exact.miss", fixture, "absent payload", sha, "nothing", "nothing");

        note("[C15-EXACT] bytes=" + u64_dec(source.size()) + " entries=" +
             u64_dec(index.entry_count()) + " exact=" +
             (hit_ok ? "hit" : "miss") + " compared=" + u64_dec(stats.byte_compared));
    }

    // =====================================================================
    // B. The earliest byte-equal entry wins
    // =====================================================================
    {
        const std::string fixture = "C15-EXACT-EARLIEST";
        const Bytes phrase = text_bytes(192u);
        Bytes source;
        for (int i = 0; i < 4; ++i) source = concat(source, phrase);
        TestSource src{std::span<const u8>(source)};
        const std::string sha = sha256_hex(std::span<const u8>(source));
        ev.pass("c15.corpus.fixture", fixture, fixture, "-", u64_dec(source.size()),
                "deterministic fixture sha256=" + sha);

        RefIndex index;
        // Insert occurrences 0 and 2 (not in ascending insertion order).
        for (const u64 begin : {384u, 0u}) {
            const auto c = verified_candidate(
                src, seg(begin, begin + 192u), atom_fragment(phrase), Origin::Grammar, 0u,
                index_witness(begin, begin, 192u, sha256_digest(phrase)));
            if (!c.has_value()) return 1;
            const auto status = index.insert(*c);
            ev.either(status.ok(), "c15.insert.ok", fixture, "insert " + u64_dec(begin), sha,
                      "Ok", measure_code_name(status.code()));
        }
        ExactScanStats stats;
        const auto hit = index.exact_checked(
            src, seg(576u, 768u), std::span<const u8>(source).subspan(576u, 192u), &stats);
        const bool earliest_ok = hit.ok() && hit.value().has_value() &&
                                 hit.value()->where.begin == BigInt(0) &&
                                 stats.byte_compared == 1u;
        ev.either(earliest_ok, "c15.exact.earliest", fixture, "query 576..768", sha,
                  "earliest entry 0..192",
                  hit.ok() && hit.value().has_value()
                      ? hit.value()->where.begin.to_decimal() + ".." +
                            hit.value()->where.end.to_decimal()
                      : "none",
                  "bucket=" + u64_dec(stats.bucket_entries) +
                      " compared=" + u64_dec(stats.byte_compared));

        // Ordering of the stored entries is by begin, not by insertion order:
        // the same index built in the opposite order answers identically.
        RefIndex reversed;
        for (const u64 begin : {0u, 384u}) {
            const auto c = verified_candidate(
                src, seg(begin, begin + 192u), atom_fragment(phrase), Origin::Grammar, 0u,
                index_witness(begin, begin, 192u, sha256_digest(phrase)));
            if (!c.has_value()) return 1;
            (void)reversed.insert(*c);
        }
        ExactScanStats stats2;
        const auto hit2 = reversed.exact_checked(
            src, seg(576u, 768u), std::span<const u8>(source).subspan(576u, 192u), &stats2);
        ev.either(hit2.ok() && hit2.value().has_value() &&
                      hit2.value()->where.begin == BigInt(0),
                  "c15.exact.insertion_order", fixture, "reversed insertion", sha,
                  "earliest entry still wins",
                  hit2.ok() && hit2.value().has_value()
                      ? hit2.value()->where.begin.to_decimal()
                      : "none");
        note("[C15-EXACT-EARLIEST] entries=" + u64_dec(index.entry_count()) +
             " compared=" + u64_dec(stats.byte_compared));
    }

    // =====================================================================
    // C. Near duplicates (E5 §5.4)
    // =====================================================================
    Bytes near_source;
    {
        const std::string fixture = "C15-NEAR";
        const Bytes tile = splitmix_bytes(64u, 0xC15C);
        const Bytes block = concat(concat(tile, tile), concat(tile, tile));  // 256 B
        Bytes variant = block;
        variant[100] ^= 0x5Au;
        variant[200] ^= 0x01u;
        near_source = concat(block, variant);
        TestSource src{std::span<const u8>(near_source)};
        const std::string sha = sha256_hex(std::span<const u8>(near_source));
        ev.pass("c15.corpus.fixture", fixture, fixture, "-", u64_dec(near_source.size()),
                "deterministic fixture sha256=" + sha);

        RefIndex index;
        const auto base = verified_candidate(src, seg(0u, 256u), repeat_fragment(tile, 4u, 0u),
                                             Origin::Generator, 1u,
                                             index_witness(0u, 0u, 256u, sha256_digest(block)));
        if (!base.has_value()) return 1;
        const auto status = index.insert(*base);
        ev.either(status.ok(), "c15.insert.ok", fixture, "insert 0..256", sha, "Ok",
                  measure_code_name(status.code()));

        NearScanStats stats;
        const auto near = index.near_candidates(
            src, seg(256u, 512u), std::span<const u8>(near_source).subspan(256u, 256u), 8u,
            &stats);
        const bool near_ok = near.ok() && near.value().size() == 1u &&
                             near.value().front().verified &&
                             near.value().front().origin == Origin::IndexNear;
        ev.either(near_ok, "c15.near.hit", fixture, "query 256..512", sha,
                  "one verified IndexNear candidate",
                  near.ok() ? u64_dec(near.value().size()) + " candidates" : "error",
                  "bases=" + u64_dec(stats.bases) + " verified=" +
                      u64_dec(stats.candidates_verified) + " dropped=" +
                      u64_dec(stats.dropped));
        if (near_ok) {
            const Candidate& c = near.value().front();
            const bool xor_ok = c.fragment.nodes[c.fragment.root].kind == Kind::Xor &&
                                c.family == 0u && expands_exactly(c, near_source);
            ev.either(xor_ok, "c15.near.xor_root", fixture, "query 256..512", sha,
                      "Xor(base_fragment, Atom(residual))",
                      c.fragment.nodes.empty()
                          ? "none"
                          : kind_name(c.fragment.nodes[c.fragment.root].kind));
            const Bytes residual = xor_bytes(variant, block);
            const Digest want = sha256_digest(concat(block, variant));
            const bool witness_ok = c.witness.a_begin == BigInt(0) &&
                                    c.witness.b_begin == BigInt(256) &&
                                    c.witness.len == BigInt(256) &&
                                    c.witness.morph == 0u && c.witness.param == 0u &&
                                    c.witness.sha256 == want && c.est_bits == 0u;
            std::size_t nonzero = 0;
            for (const u8 b : residual) nonzero += (b == 0u) ? 0u : 1u;
            ev.either(witness_ok, "c15.near.witness", fixture, "query 256..512", sha,
                      "a_begin=0 b_begin=256 len=256 sha=sha256(A||B)",
                      "a=" + c.witness.a_begin.to_decimal() + " b=" +
                          c.witness.b_begin.to_decimal() + " sha=" +
                          hex_of(std::span<const u8>(c.witness.sha256.data(), 8u)),
                      "residual bytes set=" + u64_dec(nonzero) +
                          " (the residual is never assumed sparse)");
        }
        note("[C15-NEAR] bytes=" + u64_dec(near_source.size()) + " bases=" +
             u64_dec(stats.bases) + " verified=" + u64_dec(stats.candidates_verified) +
             " dropped=" + u64_dec(stats.dropped));
    }

    // =====================================================================
    // D. A near hit whose XOR does not expand exactly is dropped
    // =====================================================================
    {
        const std::string fixture = "C15-NEAR-DROP";
        // The stored entry claims 0..128 but its fragment denotes other bytes:
        // the dishonest state the gate can only build through the key hook.
        const Bytes honest = splitmix_bytes(128u, 0xD00D);
        const Bytes dishonest = splitmix_bytes(128u, 0xD00E);
        Bytes variant = honest;
        variant[40] ^= 0x11u;
        const Bytes source = concat(concat(honest, honest), variant);
        TestSource src{std::span<const u8>(source)};
        const std::string sha = sha256_hex(std::span<const u8>(source));
        ev.pass("c15.corpus.fixture", fixture, fixture, "-", u64_dec(source.size()),
                "deterministic fixture sha256=" + sha);

        RefIndex index;
        const auto status = index.insert_with_key(
            RefEntry{seg(0u, 128u), atom_fragment(dishonest)}, sha256_digest(dishonest));
        ev.either(status.ok(), "c15.insert.ok", fixture, "dishonest entry", sha, "Ok",
                  measure_code_name(status.code()));

        NearScanStats stats;
        const auto near = index.near_candidates(
            src, seg(256u, 384u), std::span<const u8>(source).subspan(256u, 128u), 4u,
            &stats);
        ev.either(near.ok() && near.value().empty() && stats.dropped == 1u &&
                      stats.candidates_verified == 0u,
                  "c15.near.drop", fixture, "query 256..384", sha,
                  "one dropped proposal, nothing returned",
                  near.ok() ? u64_dec(near.value().size()) + " returned" : "error",
                  "bases=" + u64_dec(stats.bases) + " dropped=" + u64_dec(stats.dropped));
    }

    // =====================================================================
    // E. Aligned zero residual belongs to the exact path
    // =====================================================================
    {
        const std::string fixture = "C15-NEAR-ZERO";
        const Bytes tile = splitmix_bytes(32u, 0x0042);
        const Bytes block = concat(concat(tile, tile), tile);
        const Bytes source = concat(block, block);
        TestSource src{std::span<const u8>(source)};
        const std::string sha = sha256_hex(std::span<const u8>(source));
        ev.pass("c15.corpus.fixture", fixture, fixture, "-", u64_dec(source.size()),
                "deterministic fixture sha256=" + sha);

        RefIndex index;
        const auto base = verified_candidate(src, seg(0u, 96u), repeat_fragment(tile, 3u, 0u),
                                             Origin::Generator, 1u,
                                             index_witness(0u, 0u, 96u, sha256_digest(block)));
        if (!base.has_value()) return 1;
        (void)index.insert(*base);
        NearScanStats near_stats;
        const auto near = index.near_candidates(src, seg(96u, 192u),
                                                std::span<const u8>(source).subspan(96u, 96u),
                                                4u, &near_stats);
        ev.either(near.ok() && near.value().empty() && near_stats.zero_residual == 1u,
                  "c15.near.zero_residual", fixture, "query 96..192", sha,
                  "no near candidate (exact duplicate)",
                  near.ok() ? u64_dec(near.value().size()) + " near" : "error");
        const auto exact = index.exact_candidate(
            src, seg(96u, 192u), std::span<const u8>(source).subspan(96u, 96u));
        ev.either(exact.ok() && exact.value().has_value() &&
                      exact.value()->origin == Origin::IndexExact,
                  "c15.exact.zero_pair", fixture, "query 96..192", sha,
                  "IndexExact candidate", exact.ok() && exact.value().has_value()
                                               ? "IndexExact"
                                               : "none");
    }

    // =====================================================================
    // F. Constructed digest collision (E5 §5.4, §9)
    // =====================================================================
    {
        const std::string fixture = "C15-COLLISION";
        const Bytes payload_a = splitmix_bytes(64u, 0xAAA1);
        const Bytes payload_b = splitmix_bytes(64u, 0xBBB2);
        // b at 0..64, a at 64..128, a at 128..192, b at 192..256
        const Bytes source =
            concat(concat(concat(payload_b, payload_a), payload_a), payload_b);
        TestSource src{std::span<const u8>(source)};
        const std::string sha = sha256_hex(std::span<const u8>(source));
        ev.pass("c15.corpus.fixture", fixture, fixture, "-", u64_dec(source.size()),
                "deterministic fixture sha256=" + sha);

        RefIndex index;
        const Digest key_a = sha256_digest(payload_a);
        std::string key_text = hex_of(std::span<const u8>(key_a.data(), 8u));
        const auto ins_b = index.insert_with_key(RefEntry{seg(0u, 64u), atom_fragment(payload_b)},
                                                 key_a);
        const auto ins_a = index.insert_with_key(RefEntry{seg(64u, 128u), atom_fragment(payload_a)},
                                                 key_a);
        ev.either(ins_b.ok() && ins_a.ok() && index.entry_count() == 2u,
                  "c15.collision.retained", fixture, "two entries, one key", sha,
                  "2 distinct entries", u64_dec(index.entry_count()) + " entries",
                  "forced key=" + key_text + " (structural: no SHA-256 collision exists)");
        ev.either(index.stats().merged == 0u, "c15.collision.merged", fixture,
                  "two entries, one key", sha, "never merged",
                  "merged=" + u64_dec(index.stats().merged));

        ExactScanStats stats;
        const auto hit = index.exact_checked(
            src, seg(128u, 192u), std::span<const u8>(source).subspan(128u, 64u), &stats);
        const bool hit_ok = hit.ok() && hit.value().has_value() &&
                            hit.value()->where.begin == BigInt(64) &&
                            stats.byte_compared == 2u && stats.bucket_entries == 2u;
        ev.either(hit_ok, "c15.collision.exact", fixture, "query 128..192", sha,
                  "byte-equal entry 64..128 after comparing both",
                  hit.ok() && hit.value().has_value()
                      ? hit.value()->where.begin.to_decimal()
                      : "none",
                  "bucket=" + u64_dec(stats.bucket_entries) + " compared=" +
                      u64_dec(stats.byte_compared));

        // A byte-equal digest candidate that matches neither payload returns
        // nothing: no candidate is accepted by hash equality alone (E5-I12).
        ExactScanStats trap_stats;
        const auto trap = index.exact_candidate(
            src, seg(0u, 64u), std::span<const u8>(splitmix_bytes(64u, 0xAAA1)));
        ev.either(trap.ok() && !trap.value().has_value(),
                  "c15.exact.no_hash_only", fixture, "digest-equal, unequal bytes", sha,
                  "nothing", trap.ok() && trap.value().has_value() ? "accepted" : "nothing");

        // The collision order: entries sorted by (begin, length, sha256), so a
        // query for `a` finds begin 64 before the `b` entry at begin 0.
        ExactScanStats stats2;
        const auto hit2 = index.exact_checked(
            src, seg(64u, 128u), std::span<const u8>(source).subspan(64u, 64u), &stats2);
        ev.either(hit2.ok() && !hit2.value().has_value() && stats2.skipped_self == 1u,
                  "c15.collision.self", fixture, "query 64..128", sha,
                  "self range skipped, begin 0 unequal",
                  "skipped_self=" + u64_dec(stats2.skipped_self));
        note("[C15-COLLISION] entries=" + u64_dec(index.entry_count()) + " key=" + key_text +
             " compared=" + u64_dec(stats.byte_compared));
    }

    // =====================================================================
    // G. Cross-segment and cross-scale references
    // =====================================================================
    {
        const std::string fixture = "C15-CROSSREF";
        const Bytes phrase = splitmix_bytes(256u, 0xC15C);
        const Bytes gap = splitmix_bytes(1024u, 0x9A9A);
        const Bytes source = concat(concat(phrase, gap), phrase);
        TestSource src{std::span<const u8>(source)};
        const std::string sha = sha256_hex(std::span<const u8>(source));
        ev.pass("c15.corpus.fixture", fixture, fixture, "-", u64_dec(source.size()),
                "deterministic fixture sha256=" + sha);
        RefIndex index;
        const auto base = verified_candidate(src, seg(0u, 256u), atom_fragment(phrase),
                                             Origin::Grammar, 0u,
                                             index_witness(0u, 0u, 256u, sha256_digest(phrase)));
        if (!base.has_value()) return 1;
        (void)index.insert(*base);
        Segment coarse;
        coarse.begin = BigInt(1280);
        coarse.end = BigInt(1536);
        coarse.depth = 3u;
        coarse.level = 7u;
        const auto candidate = index.exact_candidate(
            src, coarse, std::span<const u8>(source).subspan(1280u, 256u));
        ev.either(candidate.ok() && candidate.value().has_value() &&
                      candidate.value()->where == coarse &&
                      expands_exactly(*candidate.value(), source),
                  "c15.crossref.segment", fixture, "coarse segment query", sha,
                  "hit carries the query segment identity",
                  candidate.ok() && candidate.value().has_value() ? "carried" : "none");

        // A near reference at another scale keeps the query segment too.
        Bytes variant = phrase;
        variant[7] ^= 0x40u;
        const Bytes source2 = concat(concat(phrase, gap), variant);
        TestSource src2{std::span<const u8>(source2)};
        RefIndex index2;
        const auto base2 = verified_candidate(
            src2, seg(0u, 256u), atom_fragment(phrase), Origin::Grammar, 0u,
            index_witness(0u, 0u, 256u, sha256_digest(phrase)));
        if (!base2.has_value()) return 1;
        (void)index2.insert(*base2);
        Segment fine;
        fine.begin = BigInt(1280);
        fine.end = BigInt(1536);
        fine.depth = 9u;
        fine.level = 2u;
        const auto proposed =
            index2.propose(src2, fine, std::span<const u8>(source2).subspan(1280u, 256u), 4u);
        ev.either(proposed.ok() && proposed.value().size() == 1u &&
                      proposed.value().front().origin == Origin::IndexNear &&
                      proposed.value().front().where == fine &&
                      expands_exactly(proposed.value().front(), source2),
                  "c15.crossref.scale", fixture, "fine segment near query", sha,
                  "near hit carries the query segment identity",
                  proposed.ok() ? u64_dec(proposed.value().size()) + " candidates" : "error");
    }

    // =====================================================================
    // H. Denotation: the index changes size, never denotation (E5-I8)
    // =====================================================================
    Bytes denot_source;
    std::vector<Segment> denot_queries;
    {
        const std::string fixture = "C15-DENOTATION";
        const Bytes tile = splitmix_bytes(48u, 0x0A0A);
        const Bytes block = concat(concat(tile, tile), tile);  // 144 B
        Bytes variant = block;
        variant[50] ^= 0x04u;
        denot_source = concat(concat(concat(block, variant), block), variant);
        denot_queries = {seg(0u, 144u), seg(144u, 288u), seg(288u, 432u), seg(432u, 576u)};
        const std::string sha = sha256_hex(std::span<const u8>(denot_source));
        ev.pass("c15.corpus.fixture", fixture, fixture, "-", u64_dec(denot_source.size()),
                "deterministic fixture sha256=" + sha);
    }
    {
        const std::string fixture = "C15-DENOTATION";
        const std::string sha = sha256_hex(std::span<const u8>(denot_source));
        TestSource src{std::span<const u8>(denot_source)};
        RefIndex index;
        const auto base = verified_candidate(
            src, seg(0u, 144u), repeat_fragment(splitmix_bytes(48u, 0x0A0A), 3u, 0u),
            Origin::Generator, 1u,
            index_witness(0u, 0u, 144u,
                          sha256_digest(std::span<const u8>(denot_source).subspan(0u, 144u))));
        if (!base.has_value()) return 1;
        (void)index.insert(*base);
        size_t with_index = 0;
        size_t without_index = 0;
        bool all_exact = true;
        bool only_index_origins = true;
        for (const Segment& q : denot_queries) {
            const auto begin = q.begin.to_u64_checked().value_or(0u);
            const auto end = q.end.to_u64_checked().value_or(0u);
            const auto on = index.propose(src, q, std::span<const u8>(denot_source)
                                                      .subspan(begin, end - begin), 8u);
            if (!on.ok()) return 1;
            with_index += on.value().size();
            for (const Candidate& c : on.value()) {
                all_exact = all_exact && c.verified && expands_exactly(c, denot_source);
            }
            // With the index disabled, the same queries yield nothing: the only
            // candidates it ever adds are IndexExact/IndexNear.
            RefIndex disabled;
            const auto off = disabled.propose(
                src, q, std::span<const u8>(denot_source).subspan(begin, end - begin), 8u);
            if (!off.ok()) return 1;
            without_index += off.value().size();
            for (const Candidate& c : on.value()) {
                if (c.origin != Origin::IndexExact && c.origin != Origin::IndexNear) {
                    only_index_origins = false;
                }
            }
        }
        ev.either(all_exact, "c15.denotation.index_on", fixture, "4 queries", sha,
                  "every candidate verified and byte-exact",
                  all_exact ? "all verified" : "a false candidate");
        ev.either(without_index == 0u, "c15.denotation.index_off", fixture, "4 queries", sha,
                  "0 candidates (availability only)", u64_dec(without_index));
        ev.either(with_index >= without_index && only_index_origins,
                  "c15.denotation.size", fixture, "4 queries", sha,
                  "index changes availability and size only",
                  "on=" + u64_dec(with_index) + " off=" + u64_dec(without_index));
        note("[C15-DENOTATION] on=" + u64_dec(with_index) + " off=" +
             u64_dec(without_index));
    }

    // =====================================================================
    // I. Determinism: runs, threads, insertion order, frozen snapshot
    // =====================================================================
    {
        const std::string fixture = "C15-DETERMINISM";
        const Bytes tile_a = splitmix_bytes(32u, 0x1111);
        const Bytes tile_b = text_bytes(96u);
        const Bytes block_a = concat(concat(tile_a, tile_a), tile_a);
        const Bytes block_b = concat(tile_b, tile_b);
        const Bytes source =
            concat(concat(block_a, block_b), concat(block_a, block_b));
        const std::string sha = sha256_hex(std::span<const u8>(source));
        ev.pass("c15.corpus.fixture", fixture, fixture, "-", u64_dec(source.size()),
                "deterministic fixture sha256=" + sha);
        TestSource src{std::span<const u8>(source)};
        std::vector<Candidate> entries;
        const auto a = verified_candidate(src, seg(0u, 96u), repeat_fragment(tile_a, 3u, 0u),
                                          Origin::Generator, 1u,
                                          index_witness(0u, 0u, 96u, sha256_digest(block_a)));
        const auto b = verified_candidate(src, seg(96u, 288u), repeat_fragment(tile_b, 2u, 0u),
                                          Origin::Grammar, 0u,
                                          index_witness(96u, 96u, 192u, sha256_digest(block_b)));
        const auto c = verified_candidate(src, seg(288u, 384u), repeat_fragment(tile_a, 3u, 0u),
                                          Origin::Generator, 1u,
                                          index_witness(288u, 288u, 96u, sha256_digest(block_a)));
        if (!a.has_value() || !b.has_value() || !c.has_value()) return 1;
        entries = {*a, *b, *c};

        const std::vector<Segment> queries = {seg(0u, 96u), seg(96u, 288u), seg(288u, 384u),
                                              seg(384u, 480u)};
        const auto run_queries = [&](const RefIndex& index, u32 threads) {
            std::vector<std::string> results(queries.size());
            const RefIndex frozen = index.snapshot();
            if (threads <= 1u) {
                for (std::size_t i = 0; i < queries.size(); ++i) {
                    const auto begin = queries[i].begin.to_u64_checked().value_or(0u);
                    const auto end = queries[i].end.to_u64_checked().value_or(0u);
                    const auto got = frozen.propose(
                        src, queries[i],
                        std::span<const u8>(source).subspan(begin, end - begin), 8u);
                    results[i] = got.ok() ? candidate_fingerprint(got.value()) : "error";
                }
                return results;
            }
            std::vector<std::thread> workers;
            for (u32 t = 0; t < threads; ++t) {
                workers.emplace_back([&, t]() {
                    for (std::size_t i = t; i < queries.size(); i += threads) {
                        const auto begin = queries[i].begin.to_u64_checked().value_or(0u);
                        const auto end = queries[i].end.to_u64_checked().value_or(0u);
                        const auto got = frozen.propose(
                            src, queries[i],
                            std::span<const u8>(source).subspan(begin, end - begin), 8u);
                        results[i] = got.ok() ? candidate_fingerprint(got.value()) : "error";
                    }
                });
            }
            for (auto& w : workers) w.join();
            return results;
        };

        const auto build = [&](bool reverse) {
            RefIndex index;
            if (!reverse) {
                for (const Candidate& e : entries) (void)index.insert(e);
            } else {
                for (auto it = entries.rbegin(); it != entries.rend(); ++it) {
                    (void)index.insert(*it);
                }
            }
            return index;
        };

        const RefIndex forward = build(false);
        const RefIndex reverse = build(true);
        const auto forward_one = run_queries(forward, 1u);
        const auto forward_four = run_queries(forward, 4u);
        const auto reverse_one = run_queries(reverse, 1u);
        const auto forward_again = run_queries(forward, 1u);

        ev.either(forward_one == reverse_one, "c15.determinism.insertion_order", fixture,
                  "reversed insertion", sha, "byte-identical",
                  forward_one == reverse_one ? "byte-identical" : "differs");
        ev.either(forward_one == forward_again, "c15.determinism.runs", fixture,
                  "two runs", sha, "byte-identical",
                  forward_one == forward_again ? "byte-identical" : "differs");
        ev.either(forward_one == forward_four, "c15.determinism.threads", fixture, "1 vs 4",
                  sha, "byte-identical", forward_one == forward_four ? "byte-identical"
                                                                     : "differs");

        // A snapshot never observes a later insertion.
        RefIndex live;
        (void)live.insert(*a);
        const RefIndex snapshot = live.snapshot();
        (void)live.insert(*b);
        ExactScanStats snap_stats;
        const auto snap_hit = snapshot.exact_checked(
            src, seg(96u, 288u), std::span<const u8>(source).subspan(96u, 192u), &snap_stats);
        ev.either(snap_stats.bucket_entries == 0u,
                  "c15.determinism.frozen_snapshot", fixture, "snapshot before insert", sha,
                  "snapshot does not see the later entry",
                  "bucket=" + u64_dec(snap_stats.bucket_entries));
        live.clear();
        const auto after_clear = live.exact_checked(
            src, seg(0u, 96u), std::span<const u8>(source).subspan(384u, 96u), nullptr);
        ev.either(after_clear.ok() && !after_clear.value().has_value() &&
                      snapshot.entry_count() == 1u,
                  "c15.clear.forgets", fixture, "clear", sha,
                  "cleared index forgets; snapshots keep their view",
                  "entries=" + u64_dec(live.entry_count()));
        note("[C15-DETERMINISM] queries=" + u64_dec(queries.size()) + " entries=" +
             u64_dec(forward.entry_count()));
    }

    // =====================================================================
    // J. Budgets and memory (E5 §4.3, §9)
    // =====================================================================
    {
        const std::string fixture = "C15-BUDGET";
        Bytes source;
        for (int i = 0; i < 6; ++i) source = concat(source, splitmix_bytes(32u, 100u + static_cast<u64>(i)));
        TestSource src{std::span<const u8>(source)};
        const std::string sha = sha256_hex(std::span<const u8>(source));
        ev.pass("c15.corpus.fixture", fixture, fixture, "-", u64_dec(source.size()),
                "deterministic fixture sha256=" + sha);

        Budget budget;
        budget.index_candidates = 2u;
        RefIndex index{budget};
        std::string codes;
        for (int i = 0; i < 6; ++i) {
            const auto begin = static_cast<u64>(i) * 32u;
            const Bytes slice(source.begin() + static_cast<std::ptrdiff_t>(begin),
                              source.begin() + static_cast<std::ptrdiff_t>(begin + 32u));
            const auto c = verified_candidate(
                src, seg(begin, begin + 32u), atom_fragment(slice), Origin::Grammar, 0u,
                index_witness(begin, begin, 32u, sha256_digest(slice)));
            if (!c.has_value()) return 1;
            const auto status = index.insert(*c);
            codes += status.ok() ? "Ok;" : (std::string(measure_code_name(status.code())) + ";");
        }
        ev.either(index.entry_count() == 2u && index.stats().refused == 4u,
                  "c15.budget.entry_cap", fixture, "index_candidates=2", sha,
                  "2 entries, 4 refused", "entries=" + u64_dec(index.entry_count()) +
                                              " refused=" + u64_dec(index.stats().refused),
                  codes);
    }
    {
        const std::string fixture = "C15-BUDGET-MEMORY";
        const Bytes tile = splitmix_bytes(32u, 0x2020);
        const Bytes block = concat(tile, tile);
        Bytes mutated = block;
        mutated[9] ^= 0x01u;
        const Bytes source = concat(concat(block, mutated), block);
        TestSource src{std::span<const u8>(source)};
        const std::string sha = sha256_hex(std::span<const u8>(source));
        ev.pass("c15.corpus.fixture", fixture, fixture, "-", u64_dec(source.size()),
                "deterministic fixture sha256=" + sha);
        RefIndex index;
        const auto base = verified_candidate(src, seg(0u, 64u), repeat_fragment(tile, 2u, 0u),
                                             Origin::Generator, 1u,
                                             index_witness(0u, 0u, 64u, sha256_digest(block)));
        if (!base.has_value()) return 1;
        (void)index.insert(*base);

        // A cap of zero can never cover one 64-byte read: `Limit` on the checked
        // near path, while the exact search continues independently (§9).
        NearScanStats capped;
        const auto near = index.near_checked(src, seg(64u, 128u),
                                             std::span<const u8>(source).subspan(64u, 64u), 4u,
                                             0u, &capped);
        ev.either(!near.ok() && near.code() == MeasureCode::Limit && capped.memory_capped,
                  "c15.budget.memory_cap", fixture, "memory cap 0", sha, "Limit",
                  near.ok() ? "Ok" : measure_code_name(near.code()));
        const auto exact = index.exact_checked(
            src, seg(128u, 192u), std::span<const u8>(source).subspan(128u, 64u), nullptr);
        ev.either(exact.ok() && exact.value().has_value(),
                  "c15.budget.exact_continues", fixture, "exact under a near cap", sha,
                  "exact search continues", exact.ok() ? "searched" : "error");

        // A memory cap that fits one base but not two stops the scan after the
        // verified results it already has.
        RefIndex budgeted{Budget{}, 64u};
        const auto base2 = verified_candidate(src, seg(0u, 64u), repeat_fragment(tile, 2u, 0u),
                                              Origin::Generator, 1u,
                                              index_witness(0u, 0u, 64u, sha256_digest(block)));
        if (!base2.has_value()) return 1;
        (void)budgeted.insert(*base2);
        NearScanStats ok_stats;
        const auto near_ok = budgeted.near_candidates(
            src, seg(64u, 128u), std::span<const u8>(source).subspan(64u, 64u), 4u, &ok_stats);
        ev.either(near_ok.ok() && ok_stats.bytes_read == 64u && !ok_stats.memory_capped,
                  "c15.budget.memory_fits", fixture, "memory cap 64", sha,
                  "one 64-byte read fits", "read=" + u64_dec(ok_stats.bytes_read));
    }

    // =====================================================================
    // K. Errors (E5 §9)
    // =====================================================================
    {
        const std::string fixture = "C15-ERRORS";
        const Bytes block = splitmix_bytes(64u, 0x4545);
        const Bytes source = concat(block, splitmix_bytes(64u, 0x4646));
        TestSource src{std::span<const u8>(source)};
        const std::string sha = sha256_hex(std::span<const u8>(source));
        ev.pass("c15.corpus.fixture", fixture, fixture, "-", u64_dec(source.size()),
                "deterministic fixture sha256=" + sha);
        RefIndex index;
        const auto base = verified_candidate(src, seg(0u, 64u), atom_fragment(block),
                                             Origin::Grammar, 0u,
                                             index_witness(0u, 0u, 64u, sha256_digest(block)));
        if (!base.has_value()) return 1;
        (void)index.insert(*base);

        // `Io`: the source cannot be re-read.
        src.fail = true;
        const auto io_exact = index.exact_checked(src, seg(64u, 128u), std::span<const u8>(block),
                                                  nullptr);
        const auto io_near = index.near_checked(src, seg(64u, 128u), std::span<const u8>(block),
                                                4u, 1024u, nullptr);
        ev.either(!io_exact.ok() && io_exact.code() == MeasureCode::Io, "c15.errors.io", fixture,
                  "unreadable exact", sha, "Io",
                  io_exact.ok() ? "Ok" : measure_code_name(io_exact.code()));
        ev.either(!io_near.ok() && io_near.code() == MeasureCode::Io, "c15.errors.io", fixture,
                  "unreadable near", sha, "Io", io_near.ok() ? "Ok" : "non-Io");
        src.fail = false;

        // `Invalid`: malformed entries.
        const auto reversed = index.insert_with_key(RefEntry{seg(64u, 0u), atom_fragment(block)},
                                                    sha256_digest(block));
        const auto zero_len = index.insert_with_key(RefEntry{seg(0u, 0u), atom_fragment(block)},
                                                    sha256_digest(block));
        const auto length_mismatch =
            index.insert_with_key(RefEntry{seg(0u, 128u), atom_fragment(block)},
                                  sha256_digest(block));
        ev.either(reversed.code() == MeasureCode::Invalid &&
                      zero_len.code() == MeasureCode::Invalid &&
                      length_mismatch.code() == MeasureCode::Invalid,
                  "c15.errors.invalid_segment", fixture, "malformed entries", sha, "Invalid",
                  std::string(measure_code_name(reversed.code())) + "/" +
                      measure_code_name(zero_len.code()) + "/" +
                      measure_code_name(length_mismatch.code()));

        // `Invalid`: an unverified candidate is never accepted by `insert`.
        Candidate unverified = *base;
        unverified.verified = false;
        const auto refused = index.insert(unverified);
        ev.either(refused.code() == MeasureCode::Invalid, "c15.errors.unverified_insert",
                  fixture, "verified=false", sha, "Invalid",
                  measure_code_name(refused.code()));

        // A no-op merge: the same entry twice stores once.
        const auto again = index.insert(*base);
        ev.either(again.ok() && index.stats().merged == 1u, "c15.errors.merge", fixture,
                  "duplicate insert", sha, "merged once",
                  "merged=" + u64_dec(index.stats().merged));
    }

    // =====================================================================
    // L. Summary: every entry and every candidate accounted for
    // =====================================================================
    {
        const std::string fixture = "C15-SUMMARY";
        const Bytes tile = splitmix_bytes(64u, 0x7777);
        const Bytes block = concat(concat(tile, tile), tile);
        Bytes variant = block;
        variant[10] ^= 0x02u;
        const Bytes source = concat(concat(concat(block, variant), block), variant);
        TestSource src{std::span<const u8>(source)};
        const std::string sha = sha256_hex(std::span<const u8>(source));
        RefIndex index;
        std::vector<Candidate> all;
        const auto base = verified_candidate(src, seg(0u, 192u), repeat_fragment(tile, 3u, 0u),
                                             Origin::Generator, 1u,
                                             index_witness(0u, 0u, 192u, sha256_digest(block)));
        if (!base.has_value()) return 1;
        const auto inserted = index.insert(*base);
        ev.either(inserted.ok(), "c15.insert.ok", fixture, "insert", sha, "Ok",
                  measure_code_name(inserted.code()));
        bool all_verified = true;
        bool all_ordered = true;
        for (const u64 begin : {192u, 384u, 576u}) {
            const auto got = index.propose(
                src, seg(begin, begin + 192u),
                std::span<const u8>(source).subspan(begin, 192u), 8u);
            if (!got.ok()) return 1;
            for (const Candidate& c : got.value()) {
                all_verified = all_verified && c.verified && expands_exactly(c, source);
                all.push_back(c);
            }
            all_ordered = all_ordered && ordered(got.value());
        }
        ev.either(all_verified, "c15.verify.candidates", fixture, "3 queries", sha,
                  "zero false", all_verified ? "zero false" : "a false candidate");
        ev.either(all_ordered, "c15.order.total", fixture, "3 queries", sha, "sorted",
                  all_ordered ? "sorted" : "unsorted");
        ev.either(!all.empty(), "c15.summary.candidates", fixture, "3 queries", sha,
                  "candidates produced", u64_dec(all.size()));
        std::string origins;
        for (const Candidate& c : all) {
            origins += (c.origin == Origin::IndexExact ? "exact" : "near");
            origins += ":";
            origins += c.where.begin.to_decimal();
            origins += ",";
        }
        note("[C15-SUMMARY] entries=" + u64_dec(index.entry_count()) + " candidates=" +
             u64_dec(all.size()) + " " + origins);
        ev.either(index.stats().entries == 1u && index.stats().stored_bytes == 192u,
                  "c15.summary.entries", fixture, "one entry", sha, "1 entry / 192 bytes",
                  u64_dec(index.stats().entries) + " / " +
                      u64_dec(index.stats().stored_bytes));
    }

    // =====================================================================
    // Write artefacts
    // =====================================================================
    std::string tsv = "check\tfixture\titem_id\tinput_sha256\texpected\tactual\tverdict\tlog\n";
    for (const Row& row : ev.rows) {
        tsv += row.check + "\t" + row.fixture + "\t" + row.item_id + "\t" + row.input_sha256 +
               "\t" + row.expected + "\t" + row.actual + "\t" + row.verdict + "\t" + row.log +
               "\n";
    }

    std::string log = "# C15 INDEX deterministic gate log\n";
    log += "# generated by engine/bin/c15_gate; never edited by hand\n";
    log += "component=C15-INDEX\n";
    log += "parent_epic=E5-STRUCTURE\n";
    log += "spec=MARP2-E5 sections 4.1-4.6, 5.4, 5.5-5.6, 6, 8, 9, 11\n";
    log += "depends=E1 (BigInt, SHA-256); E2 (IR, canon, DAG, eval); E4 (Source, Segment, Policy); C12 (verify_candidate); no E3/E6/E7 linkage\n";
    log += "key=(length, SHA-256) of the window payload; entries store earlier ranges and verified fragments, never node ids\n";
    log += "exact=earliest byte-equal entry only; a digest hit is a filter, never an acceptance (E5-I12)\n";
    log += "near=aligned XOR over the earlier range, read from the source; the residual is never assumed sparse; non-exact hits are dropped\n";
    log += "collision=digest collisions retained distinctly, ordered by (where.begin, length, sha256), never merged\n";
    log += "insertion=segment begin, then candidate order; queries use a frozen snapshot; insertion is serial\n";
    log += "rows_total=" + u64_dec(static_cast<u64>(ev.rows.size())) + " pass=" +
           u64_dec(static_cast<u64>(ev.passes)) + " fail=" +
           u64_dec(static_cast<u64>(ev.fails)) + "\n";
    for (const std::string& line : log_lines) log += line + "\n";

    const fs::path gates = out_root / "specs_and_reports" / "v2" / "gates";
    const fs::path logs = out_root / "specs_and_reports" / "v2" / "logs";
    const fs::path evidence = out_root / "specs_and_reports" / "v2" / "evidence" / "C15";
    const fs::path tsv_path = gates / "C15-INDEX.tsv";
    const fs::path log_path = logs / "C15-INDEX.log";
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
        {repo_root / "include" / "mapr" / "e5" / "e5_index.hpp",
         "include/mapr/e5/e5_index.hpp"},
        {repo_root / "include" / "mapr" / "e5" / "e5_structure.hpp",
         "include/mapr/e5/e5_structure.hpp"},
        {repo_root / "engine" / "src" / "e5" / "e5_index.cpp",
         "engine/src/e5/e5_index.cpp"},
        {repo_root / "engine" / "src" / "e5" / "c15_gate.cpp",
         "engine/src/e5/c15_gate.cpp"},
        {repo_root / "engine" / "tests" / "e5" / "e5_c15_index_test.cpp",
         "engine/tests/e5/e5_c15_index_test.cpp"},
        {repo_root / "engine" / "Makefile.c15", "engine/Makefile.c15"},
        {repo_root / ".github" / "workflows" / "e5-c15.yml", ".github/workflows/e5-c15.yml"},
        {repo_root / "REPORT" / "E5" / "C15-INDEX-REPORT.md",
         "REPORT/E5/C15-INDEX-REPORT.md"},
        {tsv_path, "specs_and_reports/v2/gates/C15-INDEX.tsv"},
        {log_path, "specs_and_reports/v2/logs/C15-INDEX.log"},
    }};
    std::string sums;
    for (const auto& [path, rel] : manifest) {
        const std::string digest = sha256_file(path);
        if (digest.empty()) {
            std::fprintf(stderr, "missing file for SHA256SUMS: %s\n", path.string().c_str());
            return 1;
        }
        sums += digest + "  " + rel + "\n";
    }
    if (!write_file_atomic(sums_path, sums)) {
        std::fprintf(stderr, "failed to write %s\n", sums_path.string().c_str());
        return 1;
    }

    std::printf("C15 INDEX: rows=%zu pass=%zu fail=%zu\n", ev.rows.size(), ev.passes,
                ev.fails);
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
            std::printf("usage: c15_gate [--root DIR] [--out-root DIR] [--verify]\n");
            return 0;
        } else {
            std::fprintf(stderr, "unknown argument: %s\n", arg.c_str());
            return 2;
        }
    }
    if (out_root.empty()) out_root = repo_root;
    if (verify_only) {
        const fs::path sums =
            out_root / "specs_and_reports" / "v2" / "evidence" / "C15" / "SHA256SUMS";
        return marp::v2::verify_manifest(fs::weakly_canonical(sums));
    }
    return marp::v2::run_gate(repo_root, out_root);
}
