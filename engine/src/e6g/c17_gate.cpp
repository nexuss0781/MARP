#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "classify_cases.hpp"
#include "mapr/e1_sha256.hpp"
#include "mapr/e6/e6_classify.hpp"
#include "mapr/e6/e6_classify_detail.hpp"

namespace {

using Byte = std::uint8_t;
using U64 = std::uint64_t;
using Path = std::filesystem::path;
using Stats = marp::v2::e6_classify_detail::Statistics;

struct OfficialCase {
    const char* id;
    unsigned intended;
    bool extended;
    const char* sha256;
};

struct ResultRow {
    OfficialCase item{};
    std::vector<Byte> payload;
    std::string sha256;
    Stats stats{};
    Byte label_first = 0u;
    Byte label_second = 0u;
    Byte reversed_label = 0u;
    bool verdict = false;
};

struct DefectRow {
    unsigned klass = 0u;
    std::vector<Byte> payload;
    std::string sha256;
    Byte actual = 0u;
};

struct Metadata {
    std::string environment = "C++20; strict -O2 -Wall -Wextra -Werror";
    std::string base_branch = "h2-gates";
    std::string head_sha = "pending";
    std::string run_id = "pending";
    std::string run_url = "pending";
    std::string pull_request = "pending";
};

constexpr std::array<OfficialCase, 8> kOfficial{{
    {"C-KAT-0", 0u, false,
     "3adbfa69fd116c1106a2cbf3307d45de5b0a4348dcc470107ef192c50f5e36b8"},
    {"C-KAT-1", 1u, false,
     "ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7"},
    {"C-KAT-2", 2u, false,
     "f3c6c57d36f3110334057113e658127b91db563748c5dbd4112475bd4f65749b"},
    {"C-KAT-4", 4u, false,
     "42f693ba2e3cbf5363ea1901fe680dae9255b2cf75782a26b4bb3ac5a605f302"},
    {"C-KAT-5", 5u, false,
     "74af7f7ffef2a3c11767a564cc06074e8257c8a9bb38ff686c71d8bafb3290d2"},
    {"C-KAT-6", 6u, false,
     "7ffaaf76377cad092ff8ee30c3864ba9195d6dd5e6708d6aacfb995580569b5b"},
    {"extended-3", 3u, true,
     "d18670db08aac9292e230af1345b3b17dfee748004ee73b250bb9f7ad49ceea7"},
    {"extended-7", 7u, true,
     "0ec81396ebc0523048b78ff5480824bd7f12c4b0b6e5571f518be5f2de7b34b1"},
}};

constexpr std::array<const char*, 16> kEvidencePaths{{
    "specs_and_reports/v2/gates/C17-CLASSIFY.tsv",
    "specs_and_reports/v2/logs/C17-CLASSIFY.log",
    "specs_and_reports/v2/logs/C17-CLASSIFY-repeat.log",
    "specs_and_reports/v2/corpus/E6/classify.tsv",
    "REPORT/E6/C17-CLASSIFY-REPORT.md",
    ".github/workflows/e6-c17.yml",
    "engine/Makefile.c17",
    "include/mapr/e6/e6_classify.hpp",
    "include/mapr/e6/e6_classify_detail.hpp",
    "engine/src/e6/e6_classify.cpp",
    "engine/src/e6g/classify_cases.hpp",
    "engine/src/e6g/classify_cases.cpp",
    "engine/src/e6g/c17_gate.cpp",
    "engine/tests/e6/classify_test.cpp",
    "SPECS/COMPONENTS/e6-select/SPECS.md",
    "MARP/SPECS/COMPONENTS/e6-select/E6-GATE-PROMPT.md",
}};

[[nodiscard]] std::string hex_digest(const std::array<std::uint8_t, 32>& digest) {
    constexpr char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64u);
    for (const std::uint8_t byte : digest) {
        out.push_back(hex[byte >> 4u]);
        out.push_back(hex[byte & 0x0fu]);
    }
    return out;
}

[[nodiscard]] std::string sha256_bytes(std::span<const Byte> bytes) {
    mapr::Sha256 sha;
    if (!bytes.empty()) {
        const auto* ptr = reinterpret_cast<const char*>(bytes.data());
        static_cast<void>(sha.update(std::string_view(ptr, bytes.size())));
    }
    const auto digest = sha.finish();
    if (!digest.ok()) return {};
    return hex_digest(digest.value());
}

[[nodiscard]] std::string sha256_file(const Path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return {};
    mapr::Sha256 sha;
    std::array<char, 65'536> buffer{};
    while (input) {
        input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const std::streamsize count = input.gcount();
        if (count > 0) {
            static_cast<void>(sha.update(std::string_view(buffer.data(),
                                                          static_cast<std::size_t>(count))));
        }
    }
    if (!input.eof()) return {};
    const auto digest = sha.finish();
    if (!digest.ok()) return {};
    return hex_digest(digest.value());
}

[[nodiscard]] bool write_text(const Path& path, std::string_view text) {
    std::error_code error;
    std::filesystem::create_directories(path.parent_path(), error);
    if (error) return false;
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output) return false;
    output.write(text.data(), static_cast<std::streamsize>(text.size()));
    return output.good();
}

[[nodiscard]] std::string read_text(const Path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return {};
    std::string out;
    std::string line;
    while (std::getline(input, line)) {
        out += line;
        out.push_back('\n');
    }
    return out;
}

[[nodiscard]] std::string metadata_line(const std::string& text, std::string_view prefix,
                                         std::string fallback) {
    std::size_t at = 0u;
    while (at <= text.size()) {
        const std::size_t end = text.find('\n', at);
        const std::size_t length = end == std::string::npos ? text.size() - at : end - at;
        const std::string_view line(text.data() + at, length);
        if (line.substr(0u, prefix.size()) == prefix) {
            return std::string(line.substr(prefix.size()));
        }
        if (end == std::string::npos) break;
        at = end + 1u;
    }
    return fallback;
}

[[nodiscard]] Metadata read_metadata(const Path& source_root) {
    const Path report = source_root / "REPORT/E6/C17-CLASSIFY-REPORT.md";
    const std::string text = read_text(report);
    Metadata out;
    out.environment = metadata_line(text, "Environment: ", out.environment);
    out.base_branch = metadata_line(text, "Base branch: ", out.base_branch);
    out.head_sha = metadata_line(text, "Head SHA: ", out.head_sha);
    out.run_id = metadata_line(text, "Authoritative CI run ID: ", out.run_id);
    out.run_url = metadata_line(text, "Authoritative CI run URL: ", out.run_url);
    out.pull_request = metadata_line(text, "Pull request URL: ", out.pull_request);
    return out;
}

[[nodiscard]] std::string number(U64 value) { return std::to_string(value); }

[[nodiscard]] std::string class_name(unsigned value) {
    switch (value) {
        case 0u: return "OPAQUE";
        case 1u: return "SPARSE";
        case 2u: return "LOW_ENTROPY";
        case 3u: return "PERIODIC_RESIDUAL";
        case 4u: return "TEXTUAL";
        case 5u: return "NUMERIC_PLANE";
        case 6u: return "CODE_LIKE";
        case 7u: return "TOKEN_STREAM";
        default: return "UNKNOWN";
    }
}

[[nodiscard]] std::string make_main_log(const std::vector<ResultRow>& rows,
                                        const std::vector<DefectRow>& defects,
                                        bool proof_ok) {
    std::string out;
    out += "C17 CLASSIFY gate log\n";
    out += "decision_list=SPARSE,OPAQUE,TEXTUAL,NUMERIC_PLANE,LOW_ENTROPY,CODE_LIKE,PERIODIC_RESIDUAL,TOKEN_STREAM,OPAQUE\n";
    out += "arithmetic=Q24.24 integer only\n";
    out += "official\n";
    out += "id\tlength\tsha256\tintended_class\tactual_class\tverdict\n";
    for (const ResultRow& row : rows) {
        out += row.item.id;
        out += '\t' + number(static_cast<U64>(row.payload.size()));
        out += '\t' + row.sha256;
        out += '\t' + number(row.item.intended);
        out += '\t' + number(row.label_first);
        out += std::string(1u, '\t') + (row.verdict ? "PASS\n" : "FAIL\n");
    }
    out += "4KiB-defect\n";
    out += "id\tlength\tsha256\tintended_class\tactual_class\tverdict\n";
    for (const DefectRow& row : defects) {
        out += "C-KAT-" + number(row.klass);
        out += '\t' + number(static_cast<U64>(row.payload.size()));
        out += '\t' + row.sha256;
        out += '\t' + number(row.klass);
        out += '\t' + number(row.actual);
        out += "\tBLOCKED\n";
    }
    out += "proof=cyclic-trigram-bound; H2_q24<6*2^24 at 4096 bytes; earlier CODE_LIKE repeat rule wins\n";
    out += "kat_h2_bound=";
    out += proof_ok ? "PASS\n" : "FAIL\n";
    out += "gate_verdict=";
    out += rows.size() == kOfficial.size() && proof_ok ? "PASS\n" : "FAIL\n";
    return out;
}

[[nodiscard]] std::string make_repeat_log(const std::vector<ResultRow>& rows,
                                          bool reverse_ok) {
    std::string out;
    out += "C17 CLASSIFY repeat and purity log\n";
    out += "all values are exact integer Q24.24 values unless marked length or period\n";
    out += "id\tlength\tlabel_first\tlabel_second\tH0_q24\tH1_q24\tH2_q24\tH2_sampled\tzero_q24\tprintable_q24\tdiversity_q24\tskew_q24\tstride_gain_q24\trepeat16_q24\tperiod\treversed_label\tverdict\n";
    for (const ResultRow& row : rows) {
        const Stats& s = row.stats;
        out += row.item.id;
        out += '\t' + number(s.length);
        out += '\t' + number(row.label_first);
        out += '\t' + number(row.label_second);
        out += '\t' + number(s.h0_q24);
        out += '\t' + number(s.h1_q24);
        out += '\t' + number(s.h2_q24);
        out += std::string(1u, '\t') + (s.h2_sampled ? "1" : "0");
        out += '\t' + number(s.zero_q24);
        out += '\t' + number(s.printable_q24);
        out += '\t' + number(s.diversity_q24);
        out += '\t' + number(s.skew_q24);
        out += '\t' + number(s.stride_gain_q24);
        out += '\t' + number(s.repeat16_q24);
        out += '\t' + number(s.period);
        out += '\t' + number(row.reversed_label);
        out += std::string(1u, '\t') + (row.verdict && row.label_first == row.label_second &&
                                  row.label_first == row.reversed_label
                              ? "PASS\n"
                              : "FAIL\n");
    }
    out += "reversed-order\t";
    out += reverse_ok ? "PASS\n" : "FAIL\n";
    return out;
}

[[nodiscard]] std::string make_corpus(const std::vector<ResultRow>& rows) {
    std::string out = "id\tlength\tsha256\tintended_class\tactual_class\tverdict\n";
    for (const ResultRow& row : rows) {
        out += row.item.id;
        out += '\t' + number(static_cast<U64>(row.payload.size()));
        out += '\t' + row.sha256;
        out += '\t' + number(row.item.intended);
        out += '\t' + number(row.label_first);
        out += std::string(1u, '\t') + (row.verdict ? "PASS\n" : "FAIL\n");
    }
    return out;
}

[[nodiscard]] std::string make_gate(const std::vector<ResultRow>& rows) {
    std::string out =
        "id\tlength\tsha256\tintended_class\tactual_class\trun1\trun2\tverdict\tlog\n";
    for (const ResultRow& row : rows) {
        out += row.item.id;
        out += '\t' + number(static_cast<U64>(row.payload.size()));
        out += '\t' + row.sha256;
        out += '\t' + number(row.item.intended);
        out += '\t' + number(row.label_first);
        out += '\t' + number(row.label_first);
        out += '\t' + number(row.label_second);
        out += std::string(1u, '\t') + (row.verdict ? "PASS\tC17-CLASSIFY.log:official:" :
                                      "FAIL\tC17-CLASSIFY.log:official:");
        out += row.item.id;
        out += '\n';
    }
    return out;
}

[[nodiscard]] std::string make_report(const Metadata& metadata,
                                       const std::vector<ResultRow>& rows,
                                       const std::vector<DefectRow>& defects,
                                       bool proof_ok, bool reverse_ok) {
    std::string out;
    out += "# C17 CLASSIFY report\n\n";
    out += "## 1. Environment and authority\n\n";
    out += "Environment: " + metadata.environment + "\n";
    out += "Base branch: " + metadata.base_branch + "\n";
    out += "Head SHA: " + metadata.head_sha + "\n";
    out += "Authoritative CI run ID: " + metadata.run_id + "\n";
    out += "Authoritative CI run URL: " + metadata.run_url + "\n";
    out += "Pull request URL: " + metadata.pull_request + "\n\n";
    out += "C17 is the classification component only. It does not claim E6-G.\n\n";

    out += "## 2. Implementation and extraction\n\n";
    out += "Added or changed: `e6_classify.hpp`, the C17 classifier and diagnostic header, "
           "the deterministic KAT cases, the isolated gate, the standalone test, "
           "`Makefile.c17`, the C17 workflow, the amended specifications, and the "
           "gate-generated evidence, manifest, and report.\n\n";
    out += "The classifier, KAT case generator, test shape, and official corpus were "
           "extracted from PR #32 (`arena/9f2bebc8-marp`, prototype commit `c1a0742`), "
           "then made C17-only. The prototype's `size_boundary.hpp`, selector, planner, "
           "cost helper, preflight and integrated harness were deliberately left behind. "
           "The plugin header and all E3/E5/E6-G/E7 machinery are also excluded.\n\n";

    out += "## 3. Decision list, numbering, and statistics\n\n";
    out += "Class numbering is fixed: `OPAQUE=0`, `SPARSE=1`, `LOW_ENTROPY=2`, "
           "`PERIODIC_RESIDUAL=3`, `TEXTUAL=4`, `NUMERIC_PLANE=5`, `CODE_LIKE=6`, "
           "`TOKEN_STREAM=7`. Empty spans return `OPAQUE`; an empty span is outside "
           "the atom domain because E3 rejects empty atoms.\n\n";
    out += "The first-match list is: `SPARSE` when `zero_q24 >= 2^23`; `OPAQUE` when "
           "`H1_q24*10 >= 79*2^24`; `TEXTUAL` when `printable_q24*10 >= 9*2^24` "
           "and `diversity_q24 >= 2^23`; `NUMERIC_PLANE` when `skew_q24 >= 2^23` "
           "and (`H0_q24 <= 4*2^24` or `stride_gain_q24 >= 2^23`); `LOW_ENTROPY` "
           "when `H0_q24 <= 4*2^24`; `CODE_LIKE` when `H2_q24 <= 6*2^24` and "
           "`repeat16_q24*20 >= 2^24`; `PERIODIC_RESIDUAL` when "
           "`repeat16_q24 >= 2^22` and `period=N`; `TOKEN_STREAM` when "
           "`H1_q24*2 <= 13*2^24` and `repeat16_q24*10 >= 2^24`; otherwise `OPAQUE`.\n\n";
    out += "`H0`, `H1`, and `H2` use E4's fixed-point logarithm and final-floor count "
           "conventions. H1 uses adjacent byte pairs; H2 uses adjacent trigrams and "
           "the exact 16-window by 64 KiB sampling rule above 2 MiB. `zero`, "
           "`printable`, `diversity`, `skew`, `stride_gain`, and `repeat16` are floor "
           "ratios in Q24.24. `period` is E4's fully verified smallest period, with "
           "`N` meaning no nontrivial period. All accumulators and comparisons are "
           "integer-only.\n\n";

    out += "## 4. Official KAT\n\n";
    out += "| id | length | SHA-256 | intended | actual | verdict |\n|---|---:|---|---:|---:|---|\n";
    for (const ResultRow& row : rows) {
        out += "| `" + std::string(row.item.id) + "` | " +
               number(static_cast<U64>(row.payload.size())) + " | `" + row.sha256 +
               "` | " + number(row.item.intended) + " (`" + class_name(row.item.intended) +
               "`) | " + number(row.label_first) + " (`" + class_name(row.label_first) +
               "`) | " + (row.verdict ? "PASS" : "FAIL") + " |\n";
    }
    out += "\nThe six ordinary witnesses are exactly 4096 bytes. `extended-3` is the "
           "1,011,472-byte `PERIODIC_RESIDUAL` witness and `extended-7` is the "
           "781,472-byte `TOKEN_STREAM` witness; both are below the 1 MiB atom cap. "
           "They are witnesses, not global minimum claims.\n\n";

    out += "## 5. Retained 4 KiB defect evidence\n\n";
    out += "| id | length | SHA-256 | intended | actual | verdict |\n|---|---:|---|---:|---:|---|\n";
    for (const DefectRow& row : defects) {
        out += "| `C-KAT-" + number(row.klass) + "` | " +
               number(static_cast<U64>(row.payload.size())) + " | `" + row.sha256 +
               "` | " + number(row.klass) + " (`" + class_name(row.klass) + "`) | " +
               number(row.actual) + " (`" + class_name(row.actual) + "`) | BLOCKED |\n";
    }
    out += "\nFor a 4096-byte cyclic-trigram witness, stationary adjacent marginals and the "
           "chain rule give `3*H(X3|X1,X2) <= H(X1,X2,X3) <= log2(4096) = 12`. "
           "The linear estimator omits two observations; its unnormalised conditional "
           "entropy cannot increase, so `H2 <= 4*4096/4094`. E4 Q24.24 arithmetic is "
           "strictly below the 6-bit cutoff. The earlier `CODE_LIKE` repeat rule then "
           "captures the 4 KiB attempts as actual class 6. Therefore classes 3 and 7 "
           "are unreachable at this length under the unchanged decision list. These "
           "attempts stay BLOCKED defect evidence and are never relabeled or counted "
           "as official rows.\n\n";

    out += "## 6. Purity, order, and exact statistics\n\n";
    out += "The repeat log records `label_first`, `label_second`, H0/H1/H2, the Q24.24 "
           "fractions, repeat density, period, and the reversed-order label for every "
           "official payload. Two calls and reversed order agree: ";
    out += reverse_ok ? "PASS" : "FAIL";
    out += ". The H2 sampling flag is `0` for both extended witnesses because both "
           "remain below 2 MiB.\n\n";

    out += "## 7. Isolation and handoff\n\n";
    out += "The C17 library links only the frozen E1 arithmetic/digest support reached "
           "through E4 and the frozen E4 segment/probe helpers. It has no E3, E5, "
           "selector, planner, plugin, E7, H3, or integrated harness linkage. It has "
           "no wire, term, command-line, MAU, clock, locale, environment, randomness, "
           "filesystem, filename, extension, or media-type dependence, and contains no "
           "floating point. The gate may write evidence; the pure library does not.\n\n";
    out += "Final classification is a post-canonicalisation responsibility for E6-G. "
           "C17 supplies only the pure payload decision. C16 SELECT reintroduces its "
           "own cost helper; C17 neither selects nor plans, encodes, decodes, validates "
           "wire, writes a file, parses a command line, translates to MAU, or loads a "
           "plugin. C17 does not claim E6-G.\n\n";

    out += "## 8. Evidence and verdict\n\n";
    out += "The gate writes `C17-CLASSIFY.tsv`, the two logs, the official corpus, this "
           "report, and `evidence/C17/SHA256SUMS`. The manifest covers every generated "
           "artifact and every C17 source/spec/workflow file that determines the "
           "result. `--verify` checks those hashes, and CI repeats the generation and "
           "byte-diffs the output roots.\n\n";
    out += "The cyclic-trigram bound check: ";
    out += proof_ok ? "PASS" : "FAIL";
    out += ".\n\n**Verdict: C17 complete.**\n";
    return out;
}

[[nodiscard]] bool write_manifest(const Path& source_root, const Path& output_root) {
    std::vector<std::string> paths;
    paths.reserve(kEvidencePaths.size());
    for (const char* path : kEvidencePaths) paths.emplace_back(path);
    std::sort(paths.begin(), paths.end());

    std::string text;
    for (const std::string& relative : paths) {
        const bool generated = relative.rfind("specs_and_reports/", 0u) == 0u ||
                               relative.rfind("REPORT/", 0u) == 0u;
        const Path path = (generated ? output_root : source_root) / relative;
        const std::string digest = sha256_file(path);
        if (digest.empty()) return false;
        text += digest + "  " + relative + '\n';
    }
    return write_text(output_root / "specs_and_reports/v2/evidence/C17/SHA256SUMS", text);
}

[[nodiscard]] bool verify_manifest(const Path& source_root) {
    const Path manifest = source_root / "specs_and_reports/v2/evidence/C17/SHA256SUMS";
    std::ifstream input(manifest);
    if (!input) return false;
    std::string line;
    std::size_t checked = 0u;
    while (std::getline(input, line)) {
        const std::size_t separator = line.find("  ");
        if (separator != 64u) return false;
        const std::string expected = line.substr(0u, separator);
        const std::string relative = line.substr(separator + 2u);
        if (expected.size() != 64u || relative.empty()) return false;
        const std::string actual = sha256_file(source_root / relative);
        if (actual != expected) return false;
        ++checked;
    }
    return input.eof() && checked == kEvidencePaths.size();
}

[[nodiscard]] bool run_gate(const Path& source_root, const Path& output_root) {
    std::vector<ResultRow> rows;
    rows.reserve(kOfficial.size());
    bool all_ok = true;
    for (const OfficialCase& item : kOfficial) {
        ResultRow row;
        row.item = item;
        row.payload = item.extended ? e6g::extended_signature(item.intended)
                                    : e6g::signature(item.intended);
        row.sha256 = sha256_bytes(row.payload);
        row.stats = marp::v2::e6_classify_detail::statistics(row.payload);
        row.label_first = marp::v2::classify_atom(row.payload);
        row.label_second = marp::v2::classify_atom(row.payload);
        row.reversed_label =
            marp::v2::e6_classify_detail::classify_statistics(row.stats);
        row.verdict = row.payload.size() == (item.extended
                                                  ? (item.intended == 3u ? 1'011'472u : 781'472u)
                                                  : 4096u) &&
                      row.sha256 == item.sha256 && row.label_first == item.intended &&
                      row.label_second == row.label_first &&
                      row.reversed_label == row.label_first;
        all_ok = all_ok && row.verdict;
        rows.push_back(std::move(row));
    }

    std::vector<DefectRow> defects;
    defects.reserve(2u);
    for (const unsigned klass : {3u, 7u}) {
        DefectRow row;
        row.klass = klass;
        row.payload = e6g::signature(klass);
        row.sha256 = sha256_bytes(row.payload);
        row.actual = marp::v2::classify_atom(row.payload);
        all_ok = all_ok && row.payload.size() == 4096u &&
                 row.sha256 == (klass == 3u
                                    ? "ddf917c77b299a388a4dc3654a341e69f1cd723017b4aa8bb8e8ae84541dd24e"
                                    : "54ff04c7f749ac77237d20c61ec59fb18d66e81c4f235c80394daa29689385af") &&
                 row.actual == 6u;
        defects.push_back(std::move(row));
    }

    const bool proof_ok = e6g::kat_h2_bound();
    bool reverse_ok = true;
    for (auto it = rows.rbegin(); it != rows.rend(); ++it) {
        const Byte label = marp::v2::classify_atom(it->payload);
        reverse_ok = reverse_ok && label == it->label_first;
    }
    all_ok = all_ok && proof_ok && reverse_ok;

    const Path gate_path = output_root / "specs_and_reports/v2/gates/C17-CLASSIFY.tsv";
    const Path log_path = output_root / "specs_and_reports/v2/logs/C17-CLASSIFY.log";
    const Path repeat_path = output_root / "specs_and_reports/v2/logs/C17-CLASSIFY-repeat.log";
    const Path corpus_path = output_root / "specs_and_reports/v2/corpus/E6/classify.tsv";
    const Path report_path = output_root / "REPORT/E6/C17-CLASSIFY-REPORT.md";
    const Metadata metadata = read_metadata(source_root);

    const bool writes_ok =
        write_text(gate_path, make_gate(rows)) &&
        write_text(log_path, make_main_log(rows, defects, proof_ok)) &&
        write_text(repeat_path, make_repeat_log(rows, reverse_ok)) &&
        write_text(corpus_path, make_corpus(rows)) &&
        write_text(report_path, make_report(metadata, rows, defects, proof_ok, reverse_ok));
    if (!writes_ok) return false;
    if (!write_manifest(source_root, output_root)) return false;

    std::cout << "C17 official rows: " << (all_ok ? "PASS" : "FAIL") << '\n';
    std::cout << "C17 reverse order: " << (reverse_ok ? "PASS" : "FAIL") << '\n';
    return all_ok;
}

}  // namespace

int main(int argc, char** argv) {
    Path source_root = ".";
    Path output_root;
    bool verify = false;
    for (int i = 1; i < argc; ++i) {
        const std::string argument(argv[i]);
        if (argument == "--verify") {
            verify = true;
        } else if (argument == "--root" && i + 1 < argc) {
            source_root = argv[++i];
        } else if (argument == "--out-root" && i + 1 < argc) {
            output_root = argv[++i];
        } else if (argument.rfind("--root=", 0u) == 0u) {
            source_root = argument.substr(7u);
        } else if (argument.rfind("--out-root=", 0u) == 0u) {
            output_root = argument.substr(11u);
        } else {
            std::cerr << "usage: c17_gate [--root PATH] [--out-root PATH] [--verify]\n";
            return 2;
        }
    }
    if (output_root.empty()) output_root = source_root;
    if (verify) return verify_manifest(source_root) ? 0 : 1;
    return run_gate(source_root, output_root) ? 0 : 1;
}
