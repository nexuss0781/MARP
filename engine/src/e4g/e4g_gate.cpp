// e4g_gate.cpp — E4-G integrated MEASURE gate.
// Run from engine/: ./bin/e4g_gate --root .. [--verify]
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "e4g_common.hpp"
#include "e4g_corpus.hpp"
#include "e4g_probe.hpp"
#include "e4g_provenance.hpp"
#include "e4g_segment.hpp"

namespace marp::v2::e4g {
namespace {

struct Options {
    std::filesystem::path root = "..";
    std::filesystem::path out_root;
    bool verify = false;
};

bool parse_options(int argc, char** argv, Options& options) {
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "--root" && i + 1 < argc) {
            options.root = argv[++i];
        } else if (arg == "--out-root" && i + 1 < argc) {
            options.out_root = argv[++i];
        } else if (arg == "--verify") {
            options.verify = true;
        } else {
            return false;
        }
    }
    if (options.out_root.empty()) options.out_root = options.root;
    return true;
}

std::vector<std::string> split_tabs(const std::string& line) {
    std::vector<std::string> fields;
    std::size_t begin = 0;
    for (;;) {
        const std::size_t end = line.find('\t', begin);
        fields.push_back(line.substr(begin, end == std::string::npos ? end : end - begin));
        if (end == std::string::npos) break;
        begin = end + 1u;
    }
    return fields;
}

bool evidence_is_green(const std::filesystem::path& path, std::size_t min_rows = 1u) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::string line;
    if (!std::getline(in, line) || line != "check\tcorpus\titem_id\tinput_sha256\texpected\tactual\tverdict\tlog") {
        return false;
    }
    std::size_t rows = 0u;
    while (std::getline(in, line)) {
        const auto fields = split_tabs(line);
        if (fields.size() != 8u || fields[6] != "PASS") return false;
        ++rows;
    }
    return rows >= min_rows;
}

bool verify_manifest(const std::filesystem::path& root, std::string& why) {
    const auto manifest_path = root / "specs_and_reports/v2/evidence/E4/SHA256SUMS";
    std::ifstream in(manifest_path, std::ios::binary);
    if (!in) {
        why = "missing E4 SHA256SUMS";
        return false;
    }
    std::string line;
    std::size_t count = 0u;
    while (std::getline(in, line)) {
        if (line.size() < 67u || line.substr(64u, 2u) != "  ") {
            why = "malformed SHA256SUMS line";
            return false;
        }
        const std::string expected = line.substr(0u, 64u);
        const std::string rel = line.substr(66u);
        const std::string actual = file_sha256_hex(root / rel);
        if (actual.empty() || actual != expected) {
            why = "SHA256 mismatch: " + rel;
            return false;
        }
        ++count;
    }
    if (count < 10u) {
        why = "manifest has too few entries";
        return false;
    }
    why = "verified " + u64_str(count) + " files";
    return true;
}

std::string report_text(bool pass, std::size_t rows, std::size_t log_lines) {
    std::string out;
    out += "# E4-GATE-REPORT\n\n";
    out += "**Status: " + std::string(pass ? "PASS" : "FAIL") + "**\n\n";
    out += "MARP2-E4 MEASURE integrated gate; generated deterministically on 2026-12-01.\n\n";
    out += "## Scope\n\n";
    out += "E4-G closes C09 PROVENANCE, C10 SEGMENT, and C11 PROBE. It measures only; no E3/E5/E6/E7 object is linked. The gate uses C++20, the frozen E1 library, C09-C11, and H3's clean-room SHA-256 implementation.\n\n";
    out += "## Acceptance checks\n\n";
    out += "- deterministic fixed-seed E4 corpus, byte lengths and SHA-256 digests recorded;\n";
    out += "- provenance SHA-256 cross-check against H3, exact input length, independent Gear scan, and stable seed;\n";
    out += "- four segment builds per fixture (two at one worker and two at four workers), exact partition, S1-S5, and independent boundary/change-point/tree references;\n";
    out += "- every leaf probed and re-probed with bit-identical fields; range containment and independent full byte scans for every verified Period;\n";
    out += "- outside-range locality, including ChangePoint evidence locality; M-NAME tested under four path suffixes and a symlink;\n";
    out += "- all probe kinds, eight bit planes, exact/sampled H2 and Repeat16, all stride candidates, fixed-point KATs and 1,000 entropy count vectors;\n";
    out += "- each evidence row is PASS only when its complete check passes.\n\n";
    out += "## Evidence\n\n";
    out += "- Gate rows: `specs_and_reports/v2/gates/E4-G.tsv` (" + u64_str(rows) + " data rows).\n";
    out += "- Deterministic log: `specs_and_reports/v2/logs/E4-G.log` (" + u64_str(log_lines) + " lines).\n";
    out += "- Corpus: `specs_and_reports/v2/corpus/E4/corpus.tsv`; segmentation: `segments.tsv`.\n";
    out += "- C11-owned `observations.tsv` is preserved byte-for-byte and included in the E4 manifest; E4-G recomputes/reproduces observations in-process rather than replacing C11's frozen corpus artifact.\n";
    out += "- Manifest: `specs_and_reports/v2/evidence/E4/SHA256SUMS`.\n\n";
    out += "## Result\n\n";
    out += pass ? "All E4-G rows passed; E4 is frozen at the MEASURE boundary.\n"
                : "One or more E4-G checks failed; E4 is not frozen. Inspect the TSV and deterministic log.\n";
    return out;
}

bool write_text_file(const std::filesystem::path& path, const std::string& text) {
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    const auto tmp = path.string() + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        out.write(text.data(), static_cast<std::streamsize>(text.size()));
        out.flush();
        if (!out) return false;
    }
    std::filesystem::rename(tmp, path, ec);
    return !ec;
}

std::vector<std::string> manifest_files() {
    return {
        "engine/Makefile.e4",
        "engine/src/e4g/e4g_common.hpp",
        "engine/src/e4g/e4g_corpus.hpp",
        "engine/src/e4g/e4g_reference.hpp",
        "engine/src/e4g/e4g_segment.hpp",
        "engine/src/e4g/e4g_probe.hpp",
        "engine/src/e4g/e4g_provenance.hpp",
        "engine/src/e4g/e4g_provenance.cpp",
        "engine/src/e4g/e4g_segment.cpp",
        "engine/src/e4g/e4g_probe.cpp",
        "engine/src/e4g/e4g_gate.cpp",
        "engine/src/e4g/e4g_large.cpp",
        ".github/workflows/e4-gate.yml",
        "include/mapr/e4/e4_measure.hpp",
        "include/mapr/e4/e4_segment.hpp",
        "include/mapr/e4/e4_probe.hpp",
        "engine/src/e4/e4_provenance.cpp",
        "engine/src/e4/e4_segment.cpp",
        "engine/src/e4/e4_probe.cpp",
        "specs_and_reports/v2/gates/E4-G.tsv",
        "specs_and_reports/v2/logs/E4-G.log",
        "specs_and_reports/v2/logs/E4-G-large.log",
        "specs_and_reports/v2/corpus/E4/corpus.tsv",
        "specs_and_reports/v2/corpus/E4/segments.tsv",
        "specs_and_reports/v2/corpus/E4/observations.tsv",
        "REPORT/E4/E4-GATE-REPORT.md",
    };
}

bool generate_manifest(const std::filesystem::path& source_root,
                       const std::filesystem::path& output_root, std::string& why) {
    std::vector<std::pair<std::string, std::string>> items;
    for (const auto& rel : manifest_files()) {
        const auto generated = output_root / rel;
        const auto source = source_root / rel;
        const auto use = std::filesystem::exists(generated) ? generated : source;
        const std::string hash = file_sha256_hex(use);
        if (hash.empty()) {
            why = "cannot hash " + rel;
            return false;
        }
        items.emplace_back(rel, hash);
    }
    if (!write_manifest(output_root / "specs_and_reports/v2/evidence/E4/SHA256SUMS", items)) {
        why = "cannot write SHA256SUMS";
        return false;
    }
    return true;
}

void check_preconditions(const std::filesystem::path& root, Evidence& evidence, GateLog& log) {
    const std::array<std::pair<const char*, const char*>, 7> gates = {{
        {"E0-G", "specs_and_reports/v2/gates/E0-G.tsv"},
        {"E1-G", "specs_and_reports/v2/gates/E1-G.tsv"},
        {"E2-G", "specs_and_reports/v2/gates/E2-G.tsv"},
        {"C09", "specs_and_reports/v2/gates/C09-PROVENANCE.tsv"},
        {"C10", "specs_and_reports/v2/gates/C10-SEGMENT.tsv"},
        {"C11", "specs_and_reports/v2/gates/C11-PROBE.tsv"},
        {"H3", "specs_and_reports/v2/gates/H3-ORACLE.tsv"},
    }};
    for (const auto& [id, rel] : gates) {
        const bool green = evidence_is_green(root / rel);
        (green ? evidence.pass("precondition", "E4-G", id, "-", "all PASS", "PASS",
                               std::string(rel) + " is green")
               : evidence.fail("precondition", "E4-G", id, "-", "all PASS", "BLOCKED",
                               std::string(rel) + " missing or not green"));
        log.line("precondition " + std::string(id) + "=" + (green ? "PASS" : "BLOCKED"));
    }
}

}  // namespace
}  // namespace marp::v2::e4g

int main(int argc, char** argv) {
    using namespace marp::v2::e4g;
    Options options;
    if (!parse_options(argc, argv, options)) {
        std::cerr << "usage: e4g_gate [--root REPO] [--out-root DIR] [--verify]\n";
        return 2;
    }
    if (options.verify) {
        std::string why;
        if (!verify_manifest(options.root, why)) {
            std::cerr << "E4-G manifest FAIL: " << why << '\n';
            return 1;
        }
        std::cout << "E4-G manifest PASS: " << why << '\n';
        return 0;
    }

    Evidence evidence;
    GateLog log;
    log.line("MARP v2 E4-G MEASURE gate; format=1; deterministic; no clock/host/random state");
    check_preconditions(options.root, evidence, log);

    const auto corpus = build_corpus();
    bool corpus_ok = corpus.size() == 29u;
    u64 corpus_bytes = 0u;
    for (const auto& f : corpus) {
        corpus_bytes += static_cast<u64>(f.bytes.size());
        const bool hash_ok = sha256_hex(f.bytes) == f.input_sha256;
        corpus_ok = corpus_ok && hash_ok;
        (hash_ok ? evidence.pass("corpus.fixture", "E4", f.id, f.input_sha256,
                                u64_str(f.bytes.size()), u64_str(f.bytes.size()), "fixed-seed fixture hash")
                 : evidence.fail("corpus.fixture", "E4", f.id, f.input_sha256,
                                "matching SHA-256", "MISMATCH", "fixture SHA-256 mismatch"));
        log.line("corpus " + f.id + " bytes=" + u64_str(f.bytes.size()) +
                 " sha256=" + f.input_sha256);
    }
    const bool count_ok = corpus.size() == 29u;
    (count_ok ? evidence.pass("corpus.count", "E4", "M-CORE-through-M-NAME", "-", "29",
                              u64_str(corpus.size()), "complete §12.3 corpus inventory")
              : evidence.fail("corpus.count", "E4", "M-CORE-through-M-NAME", "-", "29",
                              u64_str(corpus.size()), "fixture inventory incomplete"));
    const bool size_ok = corpus_bytes < (20ull << 20u);
    (size_ok ? evidence.pass("corpus.size", "E4", "materialised", "-", "<20MiB",
                             u64_str(corpus_bytes), "measurement corpus size cap")
             : evidence.fail("corpus.size", "E4", "materialised", "-", "<20MiB",
                             u64_str(corpus_bytes), "measurement corpus exceeds cap"));
    corpus_ok = corpus_ok && count_ok && size_ok;
    const bool corpus_written = write_corpus_tsv(
        options.out_root / "specs_and_reports/v2/corpus/E4/corpus.tsv", corpus);
    (corpus_written ? evidence.pass("corpus.write", "E4", "corpus.tsv", "-", "written", "written",
                                    "atomic corpus TSV")
                    : evidence.fail("corpus.write", "E4", "corpus.tsv", "-", "written", "failed",
                                    "cannot write corpus.tsv"));

    std::vector<SegmentedFixture> segmented;
    run_segment_checks(corpus, evidence, log, segmented);
    const bool segments_written = write_segments_tsv(
        options.out_root / "specs_and_reports/v2/corpus/E4/segments.tsv", segmented);
    (segments_written ? evidence.pass("corpus.segments", "E4", "segments.tsv", "-", "written", "written",
                                      "all tree nodes serialized")
                      : evidence.fail("corpus.segments", "E4", "segments.tsv", "-", "written", "failed",
                                      "cannot write segments.tsv"));

    run_provenance_checks(corpus, evidence, log);
    run_probe_checks(corpus, segmented, evidence, log);

    const std::filesystem::path observation_path =
        options.root / "specs_and_reports/v2/corpus/E4/observations.tsv";
    const bool c11_observations = std::filesystem::exists(observation_path);
    (c11_observations ? evidence.pass("corpus.observations-preserved", "E4", "observations.tsv", "-",
                                       "C11 artifact present", "preserved",
                                       "not overwritten; C11 remains owner")
                      : evidence.fail("corpus.observations-preserved", "E4", "observations.tsv", "-",
                                      "C11 artifact present", "missing", "C11 observations file missing"));

    auto logged_rows = evidence.rows();
    std::stable_sort(logged_rows.begin(), logged_rows.end(), [](const EvidenceRow& a,
                                                                 const EvidenceRow& b) {
        if (a.check != b.check) return a.check < b.check;
        if (a.corpus != b.corpus) return a.corpus < b.corpus;
        return a.item_id < b.item_id;
    });
    for (const auto& row : logged_rows) {
        log.line("check " + row.check + " " + row.corpus + "/" + row.item_id +
                 " verdict=" + row.verdict);
    }
    const bool pass = corpus_ok && evidence.all_pass();
    log.line("E4-G result=" + std::string(pass ? "PASS" : "FAIL") +
             " evidence_rows=" + u64_str(evidence.size()));
    const auto gate_path = options.out_root / "specs_and_reports/v2/gates/E4-G.tsv";
    const auto log_path = options.out_root / "specs_and_reports/v2/logs/E4-G.log";
    const bool gate_written = write_tsv(gate_path, evidence.rows());
    const bool log_written = log.write(log_path);
    const auto report_path = options.out_root / "REPORT/E4/E4-GATE-REPORT.md";
    const bool report_written = std::filesystem::exists(report_path)
                                    ? true
                                    : write_text_file(report_path,
                                                      report_text(pass, evidence.size(), log.lines().size()));
    if (!gate_written || !log_written || !report_written || !corpus_written || !segments_written) {
        std::cerr << "E4-G could not write one or more artifacts\n";
        return 2;
    }
    std::string why;
    if (!generate_manifest(options.root, options.out_root, why)) {
        std::cerr << "E4-G manifest write FAIL: " << why << '\n';
        return 2;
    }
    std::cout << "E4-G " << (pass ? "PASS" : "FAIL") << "; rows=" << evidence.size()
              << "; log_lines=" << log.lines().size() << '\n';
    return pass ? 0 : 1;
}
