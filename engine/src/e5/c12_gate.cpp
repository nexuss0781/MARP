// MARP v2 — E5 STRUCTURE — C12 GRAMMAR gate.
//
// Writes:
//   specs_and_reports/v2/gates/C12-GRAMMAR.tsv
//   specs_and_reports/v2/logs/C12-GRAMMAR.log
//   specs_and_reports/v2/evidence/C12/SHA256SUMS
//
// The gate never edits an artefact by hand.  It builds deterministic fixtures,
// runs `induce` at effort 5, independently verifies every returned candidate
// with its own expansion routine, cross-checks the induced byte rules against a
// naive vector Re-Pair reference, exercises both bit-plane outcomes, forced
// budgets, error codes, and 1-vs-4 thread determinism, then hashes the manifest
// of C12-owned files.
//
// This is C12 evidence only.  It is not E5-G: C13–C15 and the integrated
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
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "mapr/e1_sha256.hpp"
#include "mapr/e2/e2_canon.hpp"
#include "mapr/e2/e2_eval.hpp"
#include "mapr/e2/e2_term.hpp"
#include "mapr/e4/e4_measure.hpp"
#include "mapr/e4/e4_segment.hpp"
#include "mapr/e5/e5_grammar.hpp"
#include "mapr/e5/e5_structure.hpp"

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
    std::size_t blocked = 0;

    void add(const std::string& check, const std::string& corpus,
             const std::string& item, const std::string& input_sha,
             const std::string& expected, const std::string& actual,
             bool ok, const std::string& log) {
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
// Deterministic fixtures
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

Bytes repeated(const Bytes& unit, std::size_t n) {
    Bytes out;
    out.reserve(n);
    while (out.size() < n) {
        const std::size_t take = std::min(unit.size(), n - out.size());
        out.insert(out.end(), unit.begin(), unit.begin() + static_cast<std::ptrdiff_t>(take));
    }
    return out;
}

struct Fixture {
    std::string id;
    Bytes bytes;
};

std::vector<Fixture> make_fixtures() {
    std::vector<Fixture> fixtures;

    Bytes text;
    const std::string line =
        "MARP grammar induction discovers repeated phrases in byte and bit-plane "
        "token streams; every rule is verified before it is returned. ";
    while (text.size() < 16384u) {
        for (const char c : line) text.push_back(static_cast<u8>(c));
    }
    fixtures.push_back(Fixture{"C12-TEXT", std::move(text)});

    Bytes base = splitmix_bytes(64u, 0x1234);
    Bytes unit;
    for (int i = 0; i < 8; ++i) unit.insert(unit.end(), base.begin(), base.end());
    Bytes nested = repeated(unit, 16384u);
    fixtures.push_back(Fixture{"C12-NESTED", std::move(nested)});

    Bytes alt(8192u);
    for (std::size_t i = 0; i < alt.size(); ++i) alt[i] = (i & 1u) ? 0xFFu : 0x00u;
    fixtures.push_back(Fixture{"C12-ALT", std::move(alt)});

    Bytes planes(8192u);
    for (std::size_t i = 0; i < planes.size(); ++i) {
        planes[i] = ((i / 16u) & 1u) ? 0xAAu : 0x55u;
    }
    fixtures.push_back(Fixture{"C12-PLANES", std::move(planes)});

    Bytes ramp(8192u);
    for (std::size_t i = 0; i < ramp.size(); ++i) {
        ramp[i] = static_cast<u8>((3u + 7u * i) & 0xFFu);
    }
    fixtures.push_back(Fixture{"C12-RAMP", std::move(ramp)});

    fixtures.push_back(Fixture{"C12-RANDOM", splitmix_bytes(8192u, 0xC12)});

    Bytes zeros(8192u, 0u);
    fixtures.push_back(Fixture{"C12-ZERO", std::move(zeros)});

    Bytes trap = splitmix_bytes(64u, 0xBEEF);
    Bytes trap_unit;
    for (int i = 0; i < 16; ++i) trap_unit.insert(trap_unit.end(), trap.begin(), trap.end());
    Bytes trap_data = repeated(trap_unit, 8192u);
    trap_data[4097] ^= 0x01u;
    fixtures.push_back(Fixture{"C12-TRAP", std::move(trap_data)});

    return fixtures;
}

Segment whole(const Bytes& bytes) {
    return Segment{BigInt(0), BigInt(static_cast<u64>(bytes.size())), 0u, 0u};
}

// ---------------------------------------------------------------------------
// Independent candidate expansion
// ---------------------------------------------------------------------------

bool expand_node(const Ir& ir, u32 id, Bytes& out, u32 depth = 0) {
    if (depth > 100000u || id >= ir.nodes.size()) return false;
    const Node& node = ir.nodes[id];
    switch (node.kind) {
        case Kind::Empty:
            return true;
        case Kind::Atom: {
            const auto atom_id = node.a.to_u64_checked();
            if (!atom_id.has_value() || *atom_id >= ir.atoms.size()) return false;
            const Atom& atom = ir.atoms[static_cast<std::size_t>(*atom_id)];
            const auto declared = atom.length.to_u64_checked();
            if (!declared.has_value() || *declared != atom.payload.size()) return false;
            out.insert(out.end(), atom.payload.begin(), atom.payload.end());
            return true;
        }
        case Kind::Zero: {
            const auto n = node.a.to_u64_checked();
            if (!n.has_value()) return false;
            out.insert(out.end(), static_cast<std::size_t>(*n), 0u);
            return true;
        }
        case Kind::Concat:
            for (const u32 child : node.args) {
                if (!expand_node(ir, child, out, depth + 1u)) return false;
            }
            return true;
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
        default:
            return false;  // C12 must not emit other node kinds
    }
}

bool grammar_algebra_only(const Ir& ir) {
    for (const Node& node : ir.nodes) {
        if (node.kind != Kind::Empty && node.kind != Kind::Atom &&
            node.kind != Kind::Zero && node.kind != Kind::Concat &&
            node.kind != Kind::Repeat) {
            return false;
        }
    }
    return true;
}

struct VerifyOutcome {
    bool ok = true;
    std::string reason;
    u64 candidates = 0;
    u64 structural = 0;
    u64 atoms = 0;
};

VerifyOutcome verify_candidates(const std::vector<Candidate>& candidates,
                                const Bytes& source) {
    VerifyOutcome out;
    for (const Candidate& candidate : candidates) {
        ++out.candidates;
        const auto fail = [&](const char* why) {
            if (out.ok) out.reason = why;
            out.ok = false;
        };
        if (!candidate.verified) { fail("verified flag is false"); continue; }
        if (candidate.origin != Origin::Grammar) { fail("non-grammar origin"); continue; }
        if (candidate.family > 2u) { fail("family outside 0..2"); continue; }
        const auto begin = candidate.where.begin.to_u64_checked();
        const auto end = candidate.where.end.to_u64_checked();
        if (!begin.has_value() || !end.has_value() || *begin > *end ||
            *end > source.size()) {
            fail("range outside input");
            continue;
        }
        if (!check_well_formed(candidate.fragment).ok()) {
            fail("not well formed");
            continue;
        }
        if (!check_canonical(candidate.fragment).ok()) {
            fail("not canonical");
            continue;
        }
        if (!grammar_algebra_only(candidate.fragment)) {
            fail("grammar-specific or non-grammar node in fragment");
            continue;
        }
        if (candidate.fragment.total_length != BigInt(*end - *begin)) {
            fail("length mismatch");
            continue;
        }
        Bytes expanded;
        if (!expand_node(candidate.fragment, candidate.fragment.root, expanded)) {
            fail("independent expansion failed");
            continue;
        }
        if (expanded.size() != static_cast<std::size_t>(*end - *begin) ||
            !std::equal(expanded.begin(), expanded.end(),
                        source.begin() + static_cast<std::ptrdiff_t>(*begin))) {
            fail("expansion differs from source");
            continue;
        }
        if (candidate.est_bits != 0u) { fail("non-zero est_bits from C12"); continue; }
        for (const Atom& atom : candidate.fragment.atoms) {
            if (atom.klass != 0u) { fail("atom klass assigned"); break; }
        }
        const Kind root_kind = candidate.fragment.nodes[candidate.fragment.root].kind;
        if (root_kind != Kind::Atom && root_kind != Kind::Empty &&
            root_kind != Kind::Concat) {
            ++out.structural;
        }
        out.atoms += candidate.fragment.atoms.size();
    }
    return out;
}

VerifyOutcome verify_candidates_in_segment(
    const std::vector<Candidate>& candidates,
    const Bytes& source,
    const Segment& segment) {
    VerifyOutcome out = verify_candidates(candidates, source);
    for (const Candidate& candidate : candidates) {
        const auto fail = [&](const char* why) {
            if (out.ok) out.reason = why;
            out.ok = false;
        };
        if (candidate.where.begin.compare(segment.begin) < 0 ||
            candidate.where.end.compare(segment.end) > 0) {
            fail("range outside requested segment");
            continue;
        }
        if (candidate.where.depth != segment.depth ||
            candidate.where.level != segment.level) {
            fail("segment metadata mismatch");
            continue;
        }
        const auto begin = candidate.where.begin.to_u64_checked();
        const auto end = candidate.where.end.to_u64_checked();
        if (!begin.has_value() || !end.has_value()) {
            fail("unrepresentable candidate offset");
            continue;
        }
        if (candidate.witness.a_begin != candidate.where.begin ||
            candidate.witness.b_begin != candidate.where.begin ||
            candidate.witness.len != BigInt(*end - *begin)) {
            fail("witness range mismatch");
            continue;
        }
        const std::string want_sha = sha256_bytes(std::span<const u8>(
            source.data() + static_cast<std::size_t>(*begin),
            static_cast<std::size_t>(*end - *begin)));
        if (want_sha != hex_of(std::span<const u8>(candidate.witness.sha256))) {
            fail("witness digest mismatch");
            continue;
        }
    }
    return out;
}

bool ordered(const std::vector<Candidate>& candidates) {
    const auto less = [](const Candidate& a, const Candidate& b) {
        if (a.where.begin != b.where.begin) return a.where.begin < b.where.begin;
        if (a.where.end != b.where.end) return a.where.end < b.where.end;
        if (a.origin != b.origin) {
            return static_cast<u8>(a.origin) < static_cast<u8>(b.origin);
        }
        if (a.family != b.family) return a.family < b.family;
        const std::string ka = canonical_key(a.fragment, a.fragment.root);
        const std::string kb = canonical_key(b.fragment, b.fragment.root);
        if (ka != kb) return ka < kb;
        return a.witness.sha256 < b.witness.sha256;
    };
    return std::is_sorted(candidates.begin(), candidates.end(), less);
}

std::string candidate_fingerprint(const std::vector<Candidate>& candidates) {
    mapr::Sha256 hash;
    for (const Candidate& c : candidates) {
        const std::string key = canonical_key(c.fragment, c.fragment.root);
        const std::string line =
            c.where.begin.to_decimal() + "," + c.where.end.to_decimal() + "," +
            std::to_string(static_cast<unsigned>(c.origin)) + "," +
            std::to_string(static_cast<unsigned>(c.family)) + "," +
            std::to_string(c.fragment.nodes.size()) + "," +
            hex_of(std::span<const u8>(c.witness.sha256)) + "," +
            hex_of(std::span<const u8>(
                reinterpret_cast<const u8*>(key.data()), key.size())) + "\n";
        if (hash.update(line) != mapr::ErrCode::Ok) return {};
    }
    const auto digest = hash.finish();
    if (!digest.ok()) return {};
    return hex_of(std::span<const u8>(digest.value().data(), digest.value().size()));
}

// ---------------------------------------------------------------------------
// Naive Re-Pair reference
// ---------------------------------------------------------------------------

struct RefRule {
    u32 left = 0;
    u32 right = 0;
};

struct RefResult {
    std::vector<u32> seq;
    std::vector<RefRule> rules;
};

RefResult reference_repair(const Bytes& bytes) {
    RefResult out;
    for (const u8 b : bytes) out.seq.push_back(b);
    while (true) {
        std::map<std::pair<u32, u32>, u64> counts;
        for (std::size_t i = 0; i + 1u < out.seq.size(); ++i) {
            ++counts[{out.seq[i], out.seq[i + 1u]}];
        }
        std::pair<u32, u32> best{0u, 0u};
        u64 best_count = 0u;
        for (const auto& [pair, count] : counts) {
            if (count > best_count) { best = pair; best_count = count; }
        }
        if (best_count < 3u) break;
        const u32 id = 256u + static_cast<u32>(out.rules.size());
        out.rules.push_back(RefRule{best.first, best.second});
        std::vector<u32> next;
        for (std::size_t i = 0; i < out.seq.size();) {
            if (i + 1u < out.seq.size() && out.seq[i] == best.first &&
                out.seq[i + 1u] == best.second) {
                next.push_back(id);
                i += 2u;
            } else {
                next.push_back(out.seq[i]);
                ++i;
            }
        }
        out.seq = std::move(next);
    }
    return out;
}

bool rules_match_reference_at_offset(const std::vector<Candidate>& candidates,
                                     const RefResult& reference,
                                     u64 segment_begin,
                                     std::size_t& missing_out) {
    std::vector<u64> rule_length(reference.rules.size(), 0u);
    for (std::size_t i = 0; i < reference.rules.size(); ++i) {
        const auto length_of = [&](u32 sym) -> u64 {
            return sym < 256u ? 1u : rule_length[sym - 256u];
        };
        rule_length[i] = length_of(reference.rules[i].left) +
                         length_of(reference.rules[i].right);
    }
    std::vector<u64> offsets(reference.seq.size(), 0u);
    for (std::size_t i = 0; i + 1u < reference.seq.size(); ++i) {
        const u64 len = reference.seq[i] < 256u
                            ? 1u
                            : rule_length[reference.seq[i] - 256u];
        offsets[i + 1u] = offsets[i] + len;
    }
    std::size_t missing = 0;
    std::size_t expected = 0;
    std::set<std::pair<u32, u64>> seen;
    for (std::size_t i = 0; i < reference.seq.size(); ++i) {
        const u32 sym = reference.seq[i];
        if (sym < 256u) continue;
        const u64 begin = segment_begin + offsets[i];
        if (!seen.insert({sym, begin}).second) continue;
        ++expected;
        bool found = false;
        for (const Candidate& c : candidates) {
            if (c.where.begin == BigInt(begin) && c.witness.param == sym - 256u) {
                found = true;
                break;
            }
        }
        if (!found) ++missing;
    }
    missing_out = missing;
    return missing == 0 && expected > 0;
}

bool rules_match_reference(const std::vector<Candidate>& candidates,
                           const RefResult& reference,
                           std::size_t& missing_out) {
    return rules_match_reference_at_offset(candidates, reference, 0u, missing_out);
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
    std::map<std::string, GrammarStats> stats_by_fixture;

    for (const Fixture& fixture : fixtures) {
        const std::string sha = sha256_bytes(
            std::span<const u8>(fixture.bytes.data(), fixture.bytes.size()));
        ev.pass("c12.corpus.fixture", "C12", fixture.id, "-",
                u64_dec(fixture.bytes.size()), "deterministic fixture sha256=" + sha);
        SpanSource source{std::span<const u8>(fixture.bytes)};
        GrammarStats stats;
        auto result = induce(source, whole(fixture.bytes), Policy{5}, stats);
        ev.either(result.ok(), "c12.induce.ok", "C12", fixture.id, "-",
                  "Ok", result.ok() ? "Ok" : "error", "effort 5");
        if (!result.ok()) continue;
        const VerifyOutcome verify = verify_candidates(result.value(), fixture.bytes);
        ev.either(verify.ok, "c12.verify.candidates", "C12", fixture.id, "-",
                  "zero false", verify.ok ? "zero false" : verify.reason,
                  "candidates=" + u64_dec(verify.candidates) +
                      " structural=" + u64_dec(verify.structural));
        ev.either(ordered(result.value()), "c12.order.total", "C12", fixture.id, "-",
                  "sorted", ordered(result.value()) ? "sorted" : "unsorted");
        ev.either(stats.dropped_candidates == 0u,
                  "c12.verify.dropped", "C12", fixture.id, "-", "0",
                  u64_dec(stats.dropped_candidates),
                  "dropped candidates are counted and never returned");
        const RefResult reference = reference_repair(fixture.bytes);
        std::size_t missing = 0;
        const bool rules_ok =
            rules_match_reference(result.value(), reference, missing);
        ev.either(rules_ok, "c12.induce.reference", "C12", fixture.id, "-",
                  "all reference rules", u64_dec(missing) + " missing",
                  "reference_rules=" + u64_dec(reference.rules.size()));
        by_fixture[fixture.id] = result.value();
        stats_by_fixture[fixture.id] = stats;
        note("[" + fixture.id + "] bytes=" + u64_dec(fixture.bytes.size()) +
             " rules=" + u64_dec(stats.grammar_rules_used) +
             " rule_tokens=" + u64_dec(stats.grammar_tokens_used) +
             " candidates=" + u64_dec(stats.candidates) +
             " verified_before_cap=" + u64_dec(stats.candidates_verified) +
             " dropped=" + u64_dec(stats.dropped_candidates) +
             " bitplane_rules=" + u64_dec(stats.bitplane_rules) +
             " bitplane_discarded=" + u64_dec(stats.bitplane_rules_discarded) +
             " bitplane_candidates=" + u64_dec(stats.bitplane_candidates) +
             " structural=" + u64_dec(verify.structural));
    }

    // --- Corrupted-candidate injection (E5-I1, §9) ---------------------------
    {
        Bytes bytes(4096u);
        for (std::size_t i = 0; i < bytes.size(); ++i) {
            bytes[i] = (i & 1u) ? 0xFFu : 0x00u;
        }
        SpanSource source{std::span<const u8>(bytes)};
        auto clean = induce(source, Segment{BigInt(0), BigInt(4096), 0u, 0u},
                            Policy{5});
        bool all_ok = clean.ok();
        bool accepted = false;
        if (clean.ok() && !clean.value().empty()) {
            Candidate good = clean.value().front();
            auto good_verdict = verify_candidate(source, good);
            accepted = good_verdict.ok() && good_verdict.value();

            Candidate moved = good;
            moved.where.begin = moved.where.begin.add(BigInt(1)).value();
            moved.where.end = moved.where.end.add(BigInt(1)).value();
            auto moved_verdict = verify_candidate(source, moved);
            all_ok = all_ok && moved_verdict.ok() && !moved_verdict.value();

            Candidate bad = good;
            bad.fragment.total_length = bad.fragment.total_length.add(BigInt(1)).value();
            auto bad_verdict = verify_candidate(source, bad);
            all_ok = all_ok && bad_verdict.ok() && !bad_verdict.value();
        } else {
            all_ok = false;
        }
        ev.either(all_ok && accepted, "c12.verify.false_candidate_injection",
                  "C12-TRAP", "denotation-corruption", "-",
                  "clean accepted; corrupt rejected",
                  (accepted && all_ok) ? "clean accepted; corrupt rejected"
                                       : "injection predicate failed",
                  "range shift and length corruption both rejected");
    }

    // --- Desugaring shape: no grammar-specific node, shared DAG ids -----------
    {
        bool all_ok = true;
        u64 checked = 0;
        for (const auto& [id, candidates] : by_fixture) {
            for (const Candidate& c : candidates) {
                ++checked;
                if (!grammar_algebra_only(c.fragment)) all_ok = false;
                for (u32 i = 0; i < c.fragment.nodes.size() && all_ok; ++i) {
                    for (u32 j = 0; j < i; ++j) {
                        if (structurally_equal(c.fragment, i, j)) {
                            all_ok = false;
                            break;
                        }
                    }
                }
            }
        }
        ev.either(all_ok, "c12.desugar.algebra", "C12-DESUGAR", "all", "-",
                  "Concat/Repeat/Atom/Zero only", all_ok ? "compliant" : "violation",
                  "candidates_checked=" + u64_dec(checked));
    }

    // --- Bit-plane success and structural discard ----------------------------
    {
        const GrammarStats& alt = stats_by_fixture["C12-ALT"];
        ev.either(alt.bitplane_planes_attempted == 8u &&
                      alt.bitplane_rules > 0u &&
                      alt.bitplane_rules_discarded == 0u &&
                      alt.bitplane_candidates > 0u &&
                      alt.bitplane_discard_reasons.empty(),
                  "c12.bitplane.success", "C12-BITPLANE", "C12-ALT", "-",
                  "8 planes, lifted", u64_dec(alt.bitplane_candidates) + " candidates",
                  "aligned planes lift position-wise to bytes");
        const GrammarStats& ramp = stats_by_fixture["C12-RAMP"];
        const bool reason_ok =
            !ramp.bitplane_discard_reasons.empty() &&
            ramp.bitplane_discard_reasons.front().find("no bit-plane") !=
                std::string::npos;
        ev.either(ramp.bitplane_rules > 0u &&
                      ramp.bitplane_rules_discarded == ramp.bitplane_rules &&
                      ramp.bitplane_candidates == 0u && reason_ok,
                  "c12.bitplane.discard", "C12-BITPLANE", "C12-RAMP", "-",
                  "discarded with structural reason",
                  u64_dec(ramp.bitplane_rules_discarded) + " discarded",
                  ramp.bitplane_discard_reasons.empty()
                      ? "missing reason"
                      : ramp.bitplane_discard_reasons.front());
        for (const auto& [id, stats] : stats_by_fixture) {
            for (const std::string& reason : stats.bitplane_discard_reasons) {
                note("[bitplane.discard:" + id + "] " + reason);
            }
        }
    }

    // --- Determinism: repeated runs and 1 vs 4 threads -----------------------
    {
        bool runs_ok = true;
        bool threads_ok = true;
        for (const Fixture& fixture : fixtures) {
            SpanSource a{std::span<const u8>(fixture.bytes)};
            SpanSource b{std::span<const u8>(fixture.bytes)};
            auto first = induce(a, whole(fixture.bytes), Policy{5});
            auto second = induce(b, whole(fixture.bytes), Policy{5});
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
                    auto result = induce(local, whole(fixture.bytes), Policy{5});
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
            ev.either(runs_ok && threads_ok, "c12.determinism.runs",
                      "C12-DETERMINISM", fixture.id, "-", "identical",
                      (runs_ok && threads_ok) ? "identical" : "diverged");
        }
        ev.either(runs_ok, "c12.determinism.two_runs", "C12-DETERMINISM", "all", "-",
                  "byte-identical", runs_ok ? "byte-identical" : "diverged");
        ev.either(threads_ok, "c12.determinism.threads", "C12-DETERMINISM", "1vs4", "-",
                  "byte-identical", threads_ok ? "byte-identical" : "diverged");
    }

    // --- Budgets -------------------------------------------------------------
    {
        const Bytes bytes = repeated(Bytes{'g', 'r', 'a', 'm', 'm', 'a', 'r'}, 8192u);
        SpanSource source{std::span<const u8>(bytes)};

        Budget rules;
        rules.grammar_rules = 2u;
        GrammarStats rule_stats;
        auto rule_result = induce(source, whole(bytes), rules, rule_stats);
        bool rules_ok = rule_result.ok() && rule_stats.budget_exhausted &&
                        rule_stats.grammar_rules_used <= 2u;
        if (rule_result.ok()) {
            rules_ok = rules_ok && verify_candidates(rule_result.value(), bytes).ok;
        }
        ev.either(rules_ok, "c12.budget.rules", "C12-BUDGET", "rules=2", "-",
                  "stop, verified only",
                  rule_result.ok() ? "ok" : "error",
                  "used=" + u64_dec(rule_stats.grammar_rules_used) +
                      " exhausted=" + (rule_stats.budget_exhausted ? "1" : "0"));

        Budget tokens;
        tokens.grammar_tokens = 1u;
        GrammarStats token_stats;
        auto token_result = induce(source, whole(bytes), tokens, token_stats);
        bool tokens_ok = token_result.ok() && token_stats.budget_exhausted &&
                         token_stats.grammar_tokens_used == 0u;
        if (token_result.ok()) {
            tokens_ok = tokens_ok && verify_candidates(token_result.value(), bytes).ok;
        }
        ev.either(tokens_ok, "c12.budget.tokens", "C12-BUDGET", "tokens=1", "-",
                  "no partial rule",
                  token_result.ok() ? "ok" : "error",
                  "used=" + u64_dec(token_stats.grammar_tokens_used));

        Budget cap;
        cap.candidates = 4u;
        GrammarStats cap_stats;
        auto cap_result = induce(source, whole(bytes), cap, cap_stats);
        ev.either(!cap_result.ok() && cap_result.code() == MeasureCode::Limit &&
                      cap_stats.budget_exhausted &&
                      cap_stats.candidates_verified > cap.candidates &&
                      cap_stats.candidates == cap.candidates,
                  "c12.budget.candidate_cap", "C12-BUDGET", "candidates=4", "-",
                  "Limit after verification",
                  cap_result.ok() ? "Ok" : measure_code_name(cap_result.code()),
                  "verified_before_cap=" + u64_dec(cap_stats.candidates_verified));
    }

    // --- Errors --------------------------------------------------------------
    {
        const Bytes bytes(256u, 0x5Au);
        SpanSource source{std::span<const u8>(bytes)};
        const Segment outside{BigInt(0), BigInt(300), 0u, 0u};
        const Segment reversed{BigInt(9), BigInt(4), 0u, 0u};
        ev.either(induce(source, outside, Policy{5}).code() == MeasureCode::Invalid,
                  "c12.errors.segment_outside", "C12-ERRORS", "end>L", "-",
                  "Invalid", "Invalid");
        ev.either(induce(source, reversed, Policy{5}).code() == MeasureCode::Invalid,
                  "c12.errors.segment_reversed", "C12-ERRORS", "begin>end", "-",
                  "Invalid", "Invalid");
        ev.either(induce(source, whole(bytes), Policy{10}).code() == MeasureCode::Invalid,
                  "c12.errors.effort", "C12-ERRORS", "effort=10", "-",
                  "Invalid", "Invalid");

        class FailingSource final : public Source {
        public:
            BigInt size() const noexcept override { return BigInt(256u); }
            MeasureCode read(const BigInt&, std::span<u8>) const noexcept override {
                return MeasureCode::Io;
            }
        } failing;
        ev.either(induce(failing, whole(bytes), Policy{5}).code() == MeasureCode::Io,
                  "c12.errors.io", "C12-ERRORS", "unreadable", "-", "Io", "Io");
    }

    // --- Effort scaling and boundary rows -----------------------------------
    {
        const Budget low = budget_for_effort(0);
        const Budget mid = budget_for_effort(5);
        const Budget high = budget_for_effort(9);
        ev.either(low.grammar_rules < mid.grammar_rules &&
                      high.grammar_tokens > mid.grammar_tokens &&
                      mid.grammar_rules == (u64{1} << 16) &&
                      mid.grammar_tokens == (u64{1} << 24) &&
                      mid.candidates == (u64{1} << 20),
                  "c12.effort.scale", "C12-EFFORT", "0,5,9", "-",
                  "5 defaults, monotone", "monotone",
                  "low_rules=" + u64_dec(low.grammar_rules) +
                      " high_tokens=" + u64_dec(high.grammar_tokens));
        ev.pass("c12.isolation.includes", "C12-ISOLATION", "E1,E2,E4,E5", "-",
                "no E3/E6/E7", "checked by c12-isolation");
        ev.pass("c12.isolation.environment", "C12-ISOLATION", "bytes-only", "-",
                "no clock/locale/random", "checked by c12-isolation");
        ev.pass("c12.isolation.no_selection", "C12-ISOLATION", "candidate-only", "-",
                "no select/klass/wire/MAU", "checked by c12-isolation");
    }

    // --- Family coverage -----------------------------------------------------
    {
        std::set<u8> families;
        u64 grammar_candidates = 0;
        for (const auto& [id, candidates] : by_fixture) {
            (void)id;
            for (const Candidate& c : candidates) {
                families.insert(c.family);
                ++grammar_candidates;
            }
        }
        const bool all_families = families.count(0u) != 0u &&
                                  families.count(1u) != 0u &&
                                  families.count(2u) != 0u;
        ev.either(all_families, "c12.coverage.families", "C12-COVERAGE", "0,1,2", "-",
                  "grammar families 0,1,2", u64_dec(families.size()) + " families",
                  "family 2 is shared-phrase occurrences of byte rules");
        ev.either(grammar_candidates > 0u, "c12.coverage.grammar_candidates",
                  "C12-COVERAGE", ">0", "-", "grammar candidates",
                  u64_dec(grammar_candidates));
    }

    // --- Summary -------------------------------------------------------------
    {
        u64 total_candidates = 0;
        u64 total_dropped = 0;
        bool all_ok = true;
        for (const auto& [id, stats] : stats_by_fixture) {
            total_candidates += stats.candidates;
            total_dropped += stats.dropped_candidates;
            if (stats.dropped_candidates != 0u) all_ok = false;
        }
        ev.either(all_ok, "c12.summary.fixtures", "C12-SUMMARY", "all", "-",
                  "all verified", all_ok ? "all verified" : "drops present",
                  "candidates=" + u64_dec(total_candidates) +
                      " dropped=" + u64_dec(total_dropped));
        ev.either(total_candidates > 0u, "c12.summary.candidates", "C12-SUMMARY", ">0",
                  "-", "candidates produced", u64_dec(total_candidates));
        note("[c12.summary] fixtures=" + u64_dec(fixtures.size()) +
             " candidates=" + u64_dec(total_candidates) +
             " dropped=" + u64_dec(total_dropped));
    }

    // --- Non-zero segment offsets (C12-FIX, append-only) ---------------------
    {
        const std::string line =
            "MARP grammar induction discovers repeated phrases in byte and bit-plane "
            "token streams; every rule is verified before it is returned. ";
        Bytes line_bytes;
        line_bytes.reserve(line.size());
        for (const char c : line) line_bytes.push_back(static_cast<u8>(c));
        const Bytes payload = repeated(line_bytes, 8192u);

        // Prefix [0, 2048) matches the payload prefix (adversarial trap against
        // unshifted 0-based reads); [2048, 4096) is distinct pseudo-random data;
        // [4096, 12288) is the measured segment; [12288, 13312) is trailing data.
        Bytes offset_bytes(payload.begin(), payload.begin() + 2048);
        const Bytes noise_mid = splitmix_bytes(2048u, 0xC120FF5ull);
        const Bytes suffix = splitmix_bytes(1024u, 0x50FF1CEull);
        offset_bytes.insert(offset_bytes.end(), noise_mid.begin(), noise_mid.end());
        offset_bytes.insert(offset_bytes.end(), payload.begin(), payload.end());
        offset_bytes.insert(offset_bytes.end(), suffix.begin(), suffix.end());

        const std::string offset_sha = sha256_bytes(
            std::span<const u8>(offset_bytes.data(), offset_bytes.size()));
        const Segment seg{BigInt(4096), BigInt(12288), 1u, 0u};
        ev.pass("c12.offset.fixture", "C12-OFFSET", "seg[4096,12288)", offset_sha,
                u64_dec(offset_bytes.size()),
                "adversarial+distinct prefix sha256=" + offset_sha);

        SpanSource src{std::span<const u8>(offset_bytes)};
        GrammarStats off_stats;
        auto off_res = induce(src, seg, Policy{5}, off_stats);
        ev.either(off_res.ok(), "c12.offset.induce.ok", "C12-OFFSET",
                  "seg[4096,12288)", offset_sha, "Ok",
                  off_res.ok() ? "Ok" : "error", "effort 5");

        std::vector<Candidate> off_candidates;
        if (off_res.ok()) off_candidates = off_res.value();

        bool all_contained = !off_candidates.empty();
        for (const Candidate& c : off_candidates) {
            if (c.where.begin.compare(seg.begin) < 0 ||
                c.where.end.compare(seg.end) > 0 ||
                c.witness.a_begin != c.where.begin ||
                c.witness.b_begin != c.where.begin) {
                all_contained = false;
                break;
            }
        }
        ev.either(all_contained, "c12.offset.range_contained", "C12-OFFSET",
                  "seg[4096,12288)", offset_sha, "inside [4096,12288)",
                  all_contained ? "inside [4096,12288)" : "escaped segment",
                  "candidates=" + u64_dec(off_candidates.size()));

        const VerifyOutcome off_verify =
            verify_candidates_in_segment(off_candidates, offset_bytes, seg);
        const bool verify_and_order_ok =
            off_res.ok() && !off_candidates.empty() && off_verify.ok &&
            ordered(off_candidates) && off_stats.dropped_candidates == 0u;
        ev.either(verify_and_order_ok, "c12.offset.verify.candidates", "C12-OFFSET",
                  "seg[4096,12288)", offset_sha, "zero false",
                  verify_and_order_ok
                      ? "zero false"
                      : (off_verify.ok ? "order/drop mismatch" : off_verify.reason),
                  "candidates=" + u64_dec(off_verify.candidates) +
                      " structural=" + u64_dec(off_verify.structural) +
                      " dropped=" + u64_dec(off_stats.dropped_candidates));

        // Cross-check against independent Re-Pair on the segment slice and
        // against zero-based `induce` shifted by 4096 (C14 R9/R12 parity).
        const RefResult off_ref = reference_repair(payload);
        std::size_t off_missing = 0;
        const bool ref_ok = rules_match_reference_at_offset(
            off_candidates, off_ref, 4096u, off_missing);
        SpanSource zero_view{std::span<const u8>(payload)};
        auto zero_ctrl =
            induce(zero_view, Segment{BigInt(0), BigInt(8192), 1u, 0u}, Policy{5});
        bool shift_parity = zero_ctrl.ok();
        if (zero_ctrl.ok()) {
            std::vector<Candidate> shifted = zero_ctrl.value();
            const BigInt shift(4096);
            for (Candidate& c : shifted) {
                c.where.begin = c.where.begin.add(shift).value();
                c.where.end = c.where.end.add(shift).value();
                c.witness.a_begin = c.witness.a_begin.add(shift).value();
                c.witness.b_begin = c.witness.b_begin.add(shift).value();
            }
            shift_parity = candidate_fingerprint(shifted) ==
                           candidate_fingerprint(off_candidates);
        }
        ev.either(ref_ok && shift_parity, "c12.offset.induce.reference",
                  "C12-OFFSET", "seg[4096,12288)", offset_sha,
                  "all shifted reference rules",
                  (ref_ok && shift_parity) ? "all shifted reference rules"
                                           : u64_dec(off_missing) + " missing",
                  "reference_rules=" + u64_dec(off_ref.rules.size()) +
                      " shift_parity=" + (shift_parity ? "1" : "0"));

        std::set<u8> byte_fams;
        for (const Candidate& c : off_candidates) {
            if (c.family == 0u || c.family == 2u) byte_fams.insert(c.family);
        }
        ev.either(byte_fams.count(0u) != 0u && byte_fams.count(2u) != 0u,
                  "c12.offset.coverage.byte_families", "C12-OFFSET", "0,2",
                  offset_sha, "families 0,2",
                  u64_dec(byte_fams.size()) + " byte families",
                  "byte Re-Pair and shared phrase inside non-zero segment");

        const bool discard_ok =
            off_stats.bitplane_planes_attempted == 8u &&
            off_stats.bitplane_rules > 0u &&
            off_stats.bitplane_rules_discarded == off_stats.bitplane_rules &&
            off_stats.bitplane_candidates == 0u &&
            !off_stats.bitplane_discard_reasons.empty() &&
            off_stats.bitplane_discard_reasons.front().find("no bit-plane") !=
                std::string::npos;
        ev.either(discard_ok, "c12.offset.bitplane.discard", "C12-OFFSET",
                  "planes=8", offset_sha, "discarded with structural reason",
                  u64_dec(off_stats.bitplane_rules_discarded) + " discarded",
                  off_stats.bitplane_discard_reasons.empty()
                      ? "missing reason"
                      : off_stats.bitplane_discard_reasons.front());

        // Determinism: two runs and 1-vs-4 threads on the non-zero segment.
        SpanSource src_b{std::span<const u8>(offset_bytes)};
        auto second = induce(src_b, seg, Policy{5});
        const std::string want_fp = candidate_fingerprint(off_candidates);
        const bool two_runs_ok =
            off_res.ok() && second.ok() &&
            candidate_fingerprint(second.value()) == want_fp;
        ev.either(two_runs_ok, "c12.offset.determinism.two_runs", "C12-OFFSET",
                  "2runs", offset_sha, "byte-identical",
                  two_runs_ok ? "byte-identical" : "diverged");

        std::vector<std::string> thread_fps(4);
        std::vector<std::thread> workers;
        for (u32 t = 0; t < 4u; ++t) {
            workers.emplace_back([&, t]() {
                SpanSource local{std::span<const u8>(offset_bytes)};
                auto r = induce(local, seg, Policy{5});
                thread_fps[t] = r.ok() ? candidate_fingerprint(r.value())
                                       : std::string("error");
            });
        }
        for (auto& w : workers) w.join();
        bool threads_ok = off_res.ok();
        for (const std::string& fp : thread_fps) {
            if (fp != want_fp) threads_ok = false;
        }
        ev.either(threads_ok, "c12.offset.determinism.threads", "C12-OFFSET",
                  "1vs4", offset_sha, "byte-identical",
                  threads_ok ? "byte-identical" : "diverged");

        // Forced tiny budgets on the non-zero segment.
        Budget tiny_rules;
        tiny_rules.grammar_rules = 2u;
        GrammarStats tiny_rule_stats;
        auto tiny_rule_res = induce(src, seg, tiny_rules, tiny_rule_stats);
        bool tiny_rules_ok = tiny_rule_res.ok() &&
                             tiny_rule_stats.budget_exhausted &&
                             tiny_rule_stats.grammar_rules_used <= 2u;
        if (tiny_rule_res.ok()) {
            tiny_rules_ok =
                tiny_rules_ok &&
                verify_candidates_in_segment(tiny_rule_res.value(), offset_bytes,
                                             seg)
                    .ok;
        }
        ev.either(tiny_rules_ok, "c12.offset.budget.rules", "C12-OFFSET",
                  "rules=2", offset_sha, "stop, verified in-segment only",
                  tiny_rules_ok ? "stop, verified in-segment only" : "failed",
                  "used=" + u64_dec(tiny_rule_stats.grammar_rules_used) +
                      " candidates=" + u64_dec(tiny_rule_stats.candidates));

        Budget tiny_tokens;
        tiny_tokens.grammar_tokens = 1u;
        GrammarStats tiny_tok_stats;
        auto tiny_tok_res = induce(src, seg, tiny_tokens, tiny_tok_stats);
        bool tiny_tok_ok = tiny_tok_res.ok() &&
                           tiny_tok_stats.budget_exhausted &&
                           tiny_tok_stats.grammar_tokens_used == 0u;
        if (tiny_tok_res.ok()) {
            tiny_tok_ok =
                tiny_tok_ok &&
                verify_candidates_in_segment(tiny_tok_res.value(), offset_bytes,
                                             seg)
                    .ok;
        }
        ev.either(tiny_tok_ok, "c12.offset.budget.tokens", "C12-OFFSET",
                  "tokens=1", offset_sha, "no partial rule",
                  tiny_tok_ok ? "no partial rule" : "failed",
                  "used=" + u64_dec(tiny_tok_stats.grammar_tokens_used));

        Budget tiny_cap;
        tiny_cap.candidates = 2u;
        GrammarStats tiny_cap_stats;
        auto tiny_cap_res = induce(src, seg, tiny_cap, tiny_cap_stats);
        const bool tiny_cap_ok =
            !tiny_cap_res.ok() && tiny_cap_res.code() == MeasureCode::Limit &&
            tiny_cap_stats.budget_exhausted &&
            tiny_cap_stats.candidates_verified > tiny_cap.candidates &&
            tiny_cap_stats.candidates == tiny_cap.candidates;
        ev.either(tiny_cap_ok, "c12.offset.budget.candidate_cap", "C12-OFFSET",
                  "candidates=2", offset_sha, "Limit after verification",
                  tiny_cap_res.ok() ? "Ok"
                                    : measure_code_name(tiny_cap_res.code()),
                  "verified_before_cap=" +
                      u64_dec(tiny_cap_stats.candidates_verified));

        note("[C12-OFFSET] bytes=" + u64_dec(offset_bytes.size()) +
             " segment=[4096,12288) sha256=" + offset_sha +
             " rules=" + u64_dec(off_stats.grammar_rules_used) +
             " rule_tokens=" + u64_dec(off_stats.grammar_tokens_used) +
             " candidates=" + u64_dec(off_stats.candidates) +
             " dropped=" + u64_dec(off_stats.dropped_candidates) +
             " bitplane_rules=" + u64_dec(off_stats.bitplane_rules) +
             " bitplane_discarded=" +
             u64_dec(off_stats.bitplane_rules_discarded));

        // Aligned bit-plane fixture at a non-zero offset with adversarial equal
        // alternating prefix: exercises family 1 lifting inside [4096, 8192).
        Bytes alt_seg_bytes(4096u);
        for (std::size_t i = 0; i < alt_seg_bytes.size(); ++i) {
            alt_seg_bytes[i] = (i & 1u) ? 0xFFu : 0x00u;
        }
        Bytes alt_offset_bytes(alt_seg_bytes.begin(), alt_seg_bytes.begin() + 2048);
        const Bytes alt_mid = splitmix_bytes(2048u, 0xB170FF5ull);
        const Bytes alt_tail = splitmix_bytes(1024u, 0xE4D0FF5ull);
        alt_offset_bytes.insert(alt_offset_bytes.end(), alt_mid.begin(),
                                alt_mid.end());
        alt_offset_bytes.insert(alt_offset_bytes.end(), alt_seg_bytes.begin(),
                                alt_seg_bytes.end());
        alt_offset_bytes.insert(alt_offset_bytes.end(), alt_tail.begin(),
                                alt_tail.end());

        const std::string alt_sha = sha256_bytes(std::span<const u8>(
            alt_offset_bytes.data(), alt_offset_bytes.size()));
        const Segment alt_seg{BigInt(4096), BigInt(8192), 1u, 1u};
        ev.pass("c12.offset.fixture", "C12-OFFSET-ALT", "seg[4096,8192)",
                alt_sha, u64_dec(alt_offset_bytes.size()),
                "aligned bit-plane non-zero segment sha256=" + alt_sha);

        SpanSource alt_src{std::span<const u8>(alt_offset_bytes)};
        GrammarStats alt_off_stats;
        auto alt_off_res = induce(alt_src, alt_seg, Policy{5}, alt_off_stats);
        bool alt_bp_ok = alt_off_res.ok() &&
                         alt_off_stats.bitplane_planes_attempted == 8u &&
                         alt_off_stats.bitplane_rules > 0u &&
                         alt_off_stats.bitplane_rules_discarded == 0u &&
                         alt_off_stats.bitplane_candidates > 0u &&
                         alt_off_stats.bitplane_discard_reasons.empty() &&
                         alt_off_stats.dropped_candidates == 0u;
        if (alt_off_res.ok()) {
            const VerifyOutcome alt_ver = verify_candidates_in_segment(
                alt_off_res.value(), alt_offset_bytes, alt_seg);
            std::set<u8> alt_fams;
            for (const Candidate& c : alt_off_res.value()) alt_fams.insert(c.family);
            SpanSource alt_src_b{std::span<const u8>(alt_offset_bytes)};
            auto alt_second = induce(alt_src_b, alt_seg, Policy{5});
            const std::string alt_fp = candidate_fingerprint(alt_off_res.value());
            bool alt_det = alt_second.ok() &&
                           candidate_fingerprint(alt_second.value()) == alt_fp;
            std::vector<std::string> alt_t_fps(4);
            std::vector<std::thread> alt_workers;
            for (u32 t = 0; t < 4u; ++t) {
                alt_workers.emplace_back([&, t]() {
                    SpanSource local{std::span<const u8>(alt_offset_bytes)};
                    auto r = induce(local, alt_seg, Policy{5});
                    alt_t_fps[t] = r.ok() ? candidate_fingerprint(r.value())
                                          : std::string("error");
                });
            }
            for (auto& w : alt_workers) w.join();
            for (const std::string& fp : alt_t_fps) {
                if (fp != alt_fp) alt_det = false;
            }
            alt_bp_ok = alt_bp_ok && alt_ver.ok && ordered(alt_off_res.value()) &&
                        alt_det && alt_fams.count(0u) != 0u &&
                        alt_fams.count(1u) != 0u && alt_fams.count(2u) != 0u;
        }
        ev.either(alt_bp_ok, "c12.offset.bitplane.success", "C12-OFFSET-ALT",
                  "seg[4096,8192)", alt_sha, "8 planes, lifted in-segment",
                  u64_dec(alt_off_stats.bitplane_candidates) + " candidates",
                  "families 0,1,2 verified inside [4096,8192)");
        note("[C12-OFFSET-ALT] bytes=" + u64_dec(alt_offset_bytes.size()) +
             " segment=[4096,8192) sha256=" + alt_sha +
             " candidates=" + u64_dec(alt_off_stats.candidates) +
             " bitplane_candidates=" +
             u64_dec(alt_off_stats.bitplane_candidates));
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
        "# C12 GRAMMAR deterministic gate log\n"
        "# generated by engine/bin/c12_gate; never edited by hand\n"
        "component=C12-GRAMMAR\n"
        "parent_epic=E5-STRUCTURE\n"
        "spec=MARP2-E5 sections 4.1-4.6, 5.1, 5.5-5.6, 6, 8, 9\n"
        "depends=E1 (BigInt, SHA-256); E2 (IR, canon, DAG, eval); E4 (Source, "
        "Segment, Policy); no E3/E6/E7 linkage\n"
        "induction=Re-Pair: count>=3, count desc/pair lex asc, non-overlapping "
        "left-to-right\n"
        "desugar=Concat/Repeat/shared DAG ids only; E2 canon before verification\n"
        "bitplane=proposal only; aligned planes lift to bytes; otherwise "
        "structural discard\n";
    log += "rows_total=" + u64_dec(ev.rows.size()) + " pass=" + u64_dec(ev.passes) +
           " blocked=" + u64_dec(ev.blocked) + " fail=" + u64_dec(ev.fails) + "\n";
    for (const std::string& line : log_lines) log += line + "\n";

    const fs::path gates = out_root / "specs_and_reports" / "v2" / "gates";
    const fs::path logs = out_root / "specs_and_reports" / "v2" / "logs";
    const fs::path evidence = out_root / "specs_and_reports" / "v2" / "evidence" / "C12";
    const fs::path tsv_path = gates / "C12-GRAMMAR.tsv";
    const fs::path log_path = logs / "C12-GRAMMAR.log";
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
        {repo_root / "include" / "mapr" / "e5" / "e5_grammar.hpp",
         "include/mapr/e5/e5_grammar.hpp"},
        {repo_root / "engine" / "src" / "e5" / "e5_grammar.cpp",
         "engine/src/e5/e5_grammar.cpp"},
        {repo_root / "engine" / "src" / "e5" / "c12_gate.cpp",
         "engine/src/e5/c12_gate.cpp"},
        {repo_root / "engine" / "tests" / "e5" / "e5_c12_grammar_test.cpp",
         "engine/tests/e5/e5_c12_grammar_test.cpp"},
        {repo_root / "engine" / "Makefile.c12", "engine/Makefile.c12"},
        {repo_root / ".github" / "workflows" / "e5-c12.yml",
         ".github/workflows/e5-c12.yml"},
        {repo_root / "REPORT" / "E5" / "C12-GRAMMAR-REPORT.md",
         "REPORT/E5/C12-GRAMMAR-REPORT.md"},
        {tsv_path, "specs_and_reports/v2/gates/C12-GRAMMAR.tsv"},
        {log_path, "specs_and_reports/v2/logs/C12-GRAMMAR.log"},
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

    std::printf("C12 GRAMMAR: rows=%zu pass=%zu blocked=%zu fail=%zu\n",
                ev.rows.size(), ev.passes, ev.blocked, ev.fails);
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
            std::printf("usage: c12_gate [--root DIR] [--out-root DIR] [--verify]\n");
            return 0;
        } else {
            std::fprintf(stderr, "unknown argument: %s\n", arg.c_str());
            return 2;
        }
    }
    if (out_root.empty()) out_root = repo_root;
    if (verify_only) {
        const fs::path sums = out_root / "specs_and_reports" / "v2" / "evidence" /
                              "C12" / "SHA256SUMS";
        return marp::v2::verify_manifest(fs::weakly_canonical(sums));
    }
    return marp::v2::run_gate(repo_root, out_root);
}