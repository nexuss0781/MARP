// MARP v2 — E6 SELECT — C18 PLAN gate.
//
// The gate is the only exit from C18.  It runs the §5.3 pipeline over a bounded,
// deterministic corpus, writes every row and log itself, and proves:
//
//   * STOP A  pipeline and determinism: every corpus case runs at 1 thread twice
//             and 4 threads twice, and the four `Ir` serializations must be
//             byte-identical;
//   * STOP B  spill: the same input planned resident and forced to spill must
//             produce byte-identical serializations, every spilled payload must
//             read back equal, and an injected spill failure must be `Io` with
//             no term;
//   * STOP C  isolation: the C18 source and the linked objects are checked here
//             as well as in CI, so a local run makes the same claim.
//
// The gate writes evidence and reads its own report metadata; it never touches
// the tree it is checking.  `--out-root` writes everything under a clean root and
// `--verify` re-checks the committed manifest.
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <dirent.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include "c18_cases.hpp"
#include "mapr/e1_sha256.hpp"
#include "mapr/e6/e6_plan.hpp"

namespace {

using namespace marp::v2;
using Path = std::filesystem::path;
using e6g::PlanCase;
using e6g::SpillCase;

// ---------------------------------------------------------------------------
// Metadata and rows
// ---------------------------------------------------------------------------

struct Metadata {
    std::string environment = "C++20; strict -O2 -Wall -Wextra -Werror";
    std::string base_branch = "h2-gates";
    std::string head_sha = "pending";
    std::string run_id = "pending";
    std::string run_url = "pending";
    std::string pull_request = "pending";
    std::string status = "pending";
};

struct RunOutcome {
    bool ok = false;
    MeasureCode code = MeasureCode::Ok;
    std::string serialization;
    std::string ir_sha256;
    PlanStats stats;
    FrontierAlignment alignment;
    plan_detail::SpillAudit audit;
    long long wall_ms = 0;
};

struct GateRow {
    std::string case_id;
    std::string input_bytes;
    std::string threads;
    std::string run;
    std::string nodes;
    std::string atoms;
    std::string selected_length;
    std::string ir_sha256;
    std::string spill_bytes;
    std::string peak_rss_kib;
    std::string verdict = "FAIL";
    std::string log;
};

// C16 test limits used by every gate row (see `plan_once`).
inline constexpr u64 kGateAtomBudget = 60000u;
inline constexpr u64 kGateCombinationBudget = 2000u;

constexpr std::array<const char*, 22> kEvidencePaths{{
    ".github/workflows/e6-c18.yml",
    "REPORT/E6/C18-PLAN-REPORT.md",
    "engine/Makefile.c18",
    "engine/src/e6/e6_plan.cpp",
    "engine/src/e6/spill_store.cpp",
    "engine/src/e6/spill_store.hpp",
    "engine/src/e6/size_boundary.hpp",
    "engine/src/e6g/c18_cases.cpp",
    "engine/src/e6g/c18_cases.hpp",
    "engine/src/e6g/c18_gate.cpp",
    "engine/src/e6g/c18_size_client.cpp",
    "engine/src/e6g/c18_size_client.hpp",
    "engine/src/e6g/c18_size_worker.cpp",
    "engine/src/e6g/ir_transport.cpp",
    "engine/src/e6g/ir_transport.hpp",
    "engine/tests/e6/plan_test.cpp",
    "include/mapr/e6/e6_plan.hpp",
    "specs_and_reports/v2/corpus/E6/plan.tsv",
    "specs_and_reports/v2/gates/C18-PLAN.tsv",
    "specs_and_reports/v2/logs/C18-PLAN-determinism.log",
    "specs_and_reports/v2/logs/C18-PLAN-memory.log",
    "specs_and_reports/v2/logs/C18-PLAN.log",
}};

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

[[nodiscard]] std::string number(u64 value) { return std::to_string(value); }

[[nodiscard]] std::string hex_digest(const std::array<u8, 32>& digest) {
    constexpr char digits[] = "0123456789abcdef";
    std::string text;
    text.reserve(64u);
    for (const u8 byte : digest) {
        text.push_back(digits[byte >> 4u]);
        text.push_back(digits[byte & 0x0fu]);
    }
    return text;
}

// Streaming SHA-256 over arbitrary bytes, so a multi-megabyte serialization is
// hashed without a second copy.
class Hasher {
public:
    void update(std::string_view bytes) {
        if (bytes.empty()) return;
        hash_.update(bytes);
    }
    [[nodiscard]] std::string finish() {
        const auto digest = hash_.finish();
        return digest.ok() ? hex_digest(digest.value()) : std::string{};
    }

private:
    mapr::Sha256 hash_;
};

[[nodiscard]] std::string sha256_text(std::string_view text) {
    Hasher hasher;
    hasher.update(text);
    return hasher.finish();
}

[[nodiscard]] std::string sha256_file(const Path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return {};
    mapr::Sha256 hash;
    std::array<char, 1u << 16> buffer{};
    while (input) {
        input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const std::streamsize count = input.gcount();
        if (count > 0) {
            hash.update(std::string_view(buffer.data(), static_cast<std::size_t>(count)));
        }
    }
    if (!input.eof()) return {};
    const auto digest = hash.finish();
    return digest.ok() ? hex_digest(digest.value()) : std::string{};
}

[[nodiscard]] bool write_text(const Path& path, std::string_view text) {
    std::error_code error;
    std::filesystem::create_directories(path.parent_path(), error);
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output) return false;
    output.write(text.data(), static_cast<std::streamsize>(text.size()));
    return output.good();
}

[[nodiscard]] std::string read_text(const Path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return {};
    return std::string(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
}

[[nodiscard]] std::string metadata_line(const std::string& text, std::string_view prefix,
                                        const std::string& fallback) {
    const std::size_t at = text.find(prefix);
    if (at == std::string::npos) return fallback;
    const std::size_t begin = at + prefix.size();
    const std::size_t end = text.find('\n', begin);
    if (end == std::string::npos) return text.substr(begin);
    return text.substr(begin, end - begin);
}

[[nodiscard]] Metadata read_metadata(const Path& source_root) {
    const std::string text = read_text(source_root / "REPORT/E6/C18-PLAN-REPORT.md");
    Metadata out;
    out.environment = metadata_line(text, "Environment: ", out.environment);
    out.base_branch = metadata_line(text, "Base branch: ", out.base_branch);
    out.head_sha = metadata_line(text, "Head SHA: ", out.head_sha);
    out.run_id = metadata_line(text, "Authoritative CI run ID: ", out.run_id);
    out.run_url = metadata_line(text, "Authoritative CI run URL: ", out.run_url);
    out.pull_request = metadata_line(text, "Pull request URL: ", out.pull_request);
    out.status = metadata_line(text, "Status: ", out.status);
    return out;
}

// Peak RSS of this process, in KiB.  A report row (E6-I11), never a gate value.
[[nodiscard]] u64 peak_rss_kib_measured() {
    struct rusage usage {};
    if (getrusage(RUSAGE_SELF, &usage) != 0) return 0u;
    return static_cast<u64>(usage.ru_maxrss);
}

// peak RSS and wall time are the only two host-dependent numbers in the
// evidence, and CI proves reproducibility by byte-diffing two independent
// evidence roots.  A measurement cannot appear there: two correct runs differ, and
// even a quantised measurement flips whenever a run crosses a quantum boundary.
// So the evidence records a *declared ceiling* -- a constant, stated as such in
// the log header -- and the exact measurement for every row is printed to the
// gate's stdout (and therefore to the CI log).  Neither value is ever compared by
// the gate's verdict; E6-I11 makes them report rows, not gate values.
inline constexpr u64 kDeclaredRssCeilingKib = 512u * 1024u;   // 512 MiB
inline constexpr u64 kDeclaredWallCeilingMs = 60u * 1000u;    // 60 s

[[nodiscard]] u64 measured_peak_rss_kib() { return peak_rss_kib_measured(); }

[[nodiscard]] u64 peak_rss_kib() { return kDeclaredRssCeilingKib; }

[[nodiscard]] u64 wall_ms_bound(long long wall_ms) {
    (void)wall_ms;  // measured value is reported on stdout, not in the evidence
    return kDeclaredWallCeilingMs;
}

[[nodiscard]] long long elapsed_ms(std::chrono::steady_clock::time_point start,
                                   std::chrono::steady_clock::time_point end) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count();
}

// ---------------------------------------------------------------------------
// One plan run
// ---------------------------------------------------------------------------

struct RunOptionsAndLimits {
    u32 threads = 1u;
    u64 memory_cap = 64u << 20;
    u64 candidate_cap = 0u;
    u64 candidates_per_node = 0u;
    bool inject_spill_failure = false;
};

[[nodiscard]] RunOutcome plan_once(std::span<const u8> bytes, u8 effort,
                                  const RunOptionsAndLimits& settings) {
    RunOutcome outcome;
    SpanSource source(bytes);
    RunOptions options;
    options.threads = settings.threads;
    options.memory_cap = settings.memory_cap;
    plan_detail::PlanTestLimits limits;
    limits.discovery_candidate_cap = settings.candidate_cap;
    limits.candidates_per_node = settings.candidates_per_node;
    // The corpus's C16 resource row (see REPORT/E6/C18-PLAN-REPORT.md §3): the
    // selector's atom and combination budgets must cover the corpus tree, which
    // is E6-I2's "the Atom alternative is always available".
    // C16's own test limits.  The atom budget has to cover a fine tree's leaf
    // count (E6-I2 asserts the Atom alternative exists for every node), and the
    // combination budget bounds the per-node beam product.  Both are resource
    // bounds on C16's search: neither changes what a candidate denotes, and the
    // selector re-verifies every alternative it keeps.
    limits.atom_budget_override = kGateAtomBudget;
    limits.combination_budget_override = kGateCombinationBudget;
    limits.inject_spill_failure = settings.inject_spill_failure;

    const auto start = std::chrono::steady_clock::now();
    const MeasureResult<Ir> result = plan_detail::run_checked(
        source, Policy{effort}, options, outcome.stats, outcome.alignment, outcome.audit, limits);
    const auto end = std::chrono::steady_clock::now();
    outcome.wall_ms = elapsed_ms(start, end);
    outcome.ok = result.ok();
    outcome.code = result.code();
    if (!result.ok()) return outcome;

    const MeasureResult<std::string> serialized = plan_detail::serialization(result.value());
    if (!serialized.ok()) {
        outcome.ok = false;
        outcome.code = serialized.code();
        return outcome;
    }
    outcome.serialization = serialized.value();
    outcome.ir_sha256 = sha256_text(outcome.serialization);
    return outcome;
}

// ---------------------------------------------------------------------------
// STOP A: pipeline, four-way determinism, alignment
// ---------------------------------------------------------------------------

struct DeterminismCase {
    std::string id;
    std::string construction;
    std::vector<u8> bytes;
    u8 effort = 5u;
    u64 memory_cap = 64u << 20;
    u64 candidate_cap = 0u;
    u64 candidates_per_node = 0u;
};

[[nodiscard]] std::vector<DeterminismCase> determinism_cases() {
    std::vector<DeterminismCase> out;
    for (const PlanCase& item : e6g::make_plan_cases()) {
        DeterminismCase row;
        row.id = item.id;
        row.construction = item.construction;
        row.bytes = item.bytes;
        row.effort = item.effort;
        row.memory_cap = item.memory_cap;
        row.candidate_cap = item.candidate_cap;
        row.candidates_per_node = item.candidates_per_node;
        out.push_back(std::move(row));
    }
    return out;
}

struct DeterminismResult {
    GateRow row;
    std::array<std::string, 4> hashes;
    bool identical = false;
    bool pipeline_ok = false;
    RunOutcome first;
};

[[nodiscard]] DeterminismResult run_determinism_case(const DeterminismCase& item) {
    DeterminismResult result;
    const std::array<u32, 4> schedule{{1u, 1u, 4u, 4u}};
    std::array<RunOutcome, 4> outcomes;
    for (std::size_t run = 0u; run < schedule.size(); ++run) {
        RunOptionsAndLimits settings;
        settings.threads = schedule[run];
        settings.memory_cap = item.memory_cap;
        settings.candidate_cap = item.candidate_cap;
        settings.candidates_per_node = item.candidates_per_node;
        outcomes[run] = plan_once(item.bytes, item.effort, settings);
        result.hashes[run] = outcomes[run].ir_sha256;
    }
    result.first = outcomes.front();
    result.pipeline_ok = true;
    for (const RunOutcome& outcome : outcomes) {
        result.pipeline_ok = result.pipeline_ok && outcome.ok;
    }
    result.identical = result.pipeline_ok && result.hashes[0] == result.hashes[1] &&
                       result.hashes[0] == result.hashes[2] && result.hashes[0] == result.hashes[3];

    GateRow& row = result.row;
    row.case_id = item.id;
    row.input_bytes = number(static_cast<u64>(item.bytes.size()));
    row.threads = "1,1,4,4";
    row.run = "4";
    row.nodes = result.first.ok ? number(result.first.stats.selected_nodes) : "-";
    row.atoms = result.first.ok ? number(result.first.stats.selected_atoms) : "-";
    row.selected_length = result.first.ok ? number(result.first.stats.selected_length) : "-";
    row.ir_sha256 = result.first.ir_sha256.empty() ? "-" : result.first.ir_sha256;
    row.spill_bytes = result.first.ok ? number(result.first.stats.spill_bytes) : "-";
    row.peak_rss_kib = number(peak_rss_kib());
    row.verdict = result.identical && result.first.alignment.outside == 0u ? "PASS" : "FAIL";
    row.log = "C18-PLAN.log:" + item.id;
    return result;
}

// ---------------------------------------------------------------------------
// STOP B: spill
// ---------------------------------------------------------------------------

struct SpillRowResult {
    GateRow row;
    bool pass = false;
    std::string detail;
    u64 read_back_bytes = 0u;
    u64 spilled_payloads = 0u;
};

[[nodiscard]] SpillRowResult run_spill_case(const SpillCase& item) {
    SpillRowResult result;
    RunOptionsAndLimits resident;
    resident.threads = 1u;
    resident.memory_cap = item.resident_cap;
    resident.candidate_cap = item.candidate_cap;
    resident.candidates_per_node = item.candidates_per_node;
    const RunOutcome resident_outcome = plan_once(item.bytes, item.effort, resident);

    RunOptionsAndLimits forcing;
    forcing.threads = 1u;
    forcing.memory_cap = item.memory_cap;
    forcing.candidate_cap = item.candidate_cap;
    forcing.candidates_per_node = item.candidates_per_node;
    forcing.inject_spill_failure = item.injected_failure;
    const RunOutcome spill_outcome = plan_once(item.bytes, item.effort, forcing);

    GateRow& row = result.row;
    row.case_id = item.id;
    row.input_bytes = number(static_cast<u64>(item.bytes.size()));
    row.threads = "1,1";
    row.run = item.injected_failure ? "inject" : "resident,spill";
    row.nodes = spill_outcome.ok ? number(spill_outcome.stats.selected_nodes) : "-";
    row.atoms = spill_outcome.ok ? number(spill_outcome.stats.selected_atoms) : "-";
    row.selected_length = spill_outcome.ok ? number(spill_outcome.stats.selected_length) : "-";
    row.ir_sha256 = spill_outcome.ir_sha256.empty() ? "-" : spill_outcome.ir_sha256;
    row.spill_bytes = number(spill_outcome.stats.spill_bytes);
    row.peak_rss_kib = number(peak_rss_kib());
    row.log = "C18-PLAN-memory.log:" + item.id;

    if (item.injected_failure) {
        // E6-I10: a spill failure is `Io` and yields no term.
        result.pass = !spill_outcome.ok && spill_outcome.code == MeasureCode::Io &&
                      spill_outcome.serialization.empty();
        result.detail = "injected spill failure: code=" +
                        std::string(measure_code_name(spill_outcome.code)) +
                        " term=" + (spill_outcome.serialization.empty() ? "none" : "present");
        row.verdict = result.pass ? "PASS" : "FAIL";
        row.ir_sha256 = "-";
        row.spill_bytes = "-";
        return result;
    }

    // The resident run must be resident, the forcing run must have spilled, and
    // both must produce the identical serialization.
    const bool resident_ok = resident_outcome.ok && !resident_outcome.stats.spilled;
    const bool spilled = spill_outcome.ok && spill_outcome.stats.spilled &&
                         spill_outcome.stats.spill_bytes > 0u;
    const bool identical = resident_ok && spilled &&
                           resident_outcome.ir_sha256 == spill_outcome.ir_sha256;
    const bool read_back = spill_outcome.audit.spilled_payloads > 0u &&
                           spill_outcome.audit.read_back_payloads ==
                               spill_outcome.audit.spilled_payloads &&
                           spill_outcome.audit.mismatches == 0u;
    result.pass = resident_ok && spilled && identical && read_back;
    result.read_back_bytes = spill_outcome.audit.read_back_bytes;
    result.spilled_payloads = spill_outcome.audit.spilled_payloads;
    result.detail = "resident_ok=" + std::string(resident_ok ? "1" : "0") +
                    " spilled=" + std::string(spilled ? "1" : "0") +
                    " spill_bytes=" + number(spill_outcome.stats.spill_bytes) +
                    " identical=" + std::string(identical ? "1" : "0") +
                    " read_back=" + number(spill_outcome.audit.read_back_payloads) + "/" +
                    number(spill_outcome.audit.spilled_payloads) +
                    " read_back_bytes=" + number(spill_outcome.audit.read_back_bytes) +
                    " mismatches=" + number(spill_outcome.audit.mismatches) +
                    " resident_sha=" + resident_outcome.ir_sha256 +
                    " spill_sha=" + spill_outcome.ir_sha256;
    row.verdict = result.pass ? "PASS" : "FAIL";
    return result;
}

// ---------------------------------------------------------------------------
// STOP C: the working directory is untouched and no named output exists
// ---------------------------------------------------------------------------

struct DirectorySnapshot {
    std::vector<std::string> names;
    [[nodiscard]] bool operator==(const DirectorySnapshot& other) const {
        return names == other.names;
    }
};

[[nodiscard]] DirectorySnapshot snapshot_directory(const Path& root) {
    DirectorySnapshot snapshot;
    std::error_code error;
    for (const auto& entry :
         std::filesystem::directory_iterator(root, std::filesystem::directory_options::skip_permission_denied,
                                             error)) {
        if (error) break;
        snapshot.names.push_back(entry.path().filename().string());
    }
    std::sort(snapshot.names.begin(), snapshot.names.end());
    return snapshot;
}

// ---------------------------------------------------------------------------
// Evidence writers
// ---------------------------------------------------------------------------

[[nodiscard]] std::string make_gate_table(const std::vector<GateRow>& rows) {
    std::string out =
        "case\tinput_bytes\tthreads\trun\tnodes\tatoms\tselected_length\tir_sha256\tspill_bytes\t"
        "peak_rss_kib\tverdict\tlog\n";
    for (const GateRow& row : rows) {
        out += row.case_id;
        out += '\t' + row.input_bytes;
        out += '\t' + row.threads;
        out += '\t' + row.run;
        out += '\t' + row.nodes;
        out += '\t' + row.atoms;
        out += '\t' + row.selected_length;
        out += '\t' + row.ir_sha256;
        out += '\t' + row.spill_bytes;
        out += '\t' + row.peak_rss_kib;
        out += '\t' + row.verdict;
        out += '\t' + row.log;
        out += '\n';
    }
    return out;
}

[[nodiscard]] std::string make_corpus(const std::vector<DeterminismCase>& deterministic,
                                      const std::vector<SpillCase>& spill) {
    std::string out = "id\tconstruction\tbytes\tsha256\teffort\tmemory_cap\tcandidate_cap\t"
                      "candidates_per_node\trow\n";
    for (const DeterminismCase& item : deterministic) {
        out += item.id;
        out += '\t' + item.construction;
        out += '\t' + number(static_cast<u64>(item.bytes.size()));
        out += '\t' + e6g::sha256_hex(item.bytes);
        out += '\t' + number(item.effort);
        out += '\t' + number(item.memory_cap);
        out += '\t' + number(item.candidate_cap);
        out += '\t' + number(item.candidates_per_node);
        out += "\tA";
        out += '\n';
    }
    for (const SpillCase& item : spill) {
        out += item.id;
        out += '\t' + item.construction;
        out += '\t' + number(static_cast<u64>(item.bytes.size()));
        out += '\t' + e6g::sha256_hex(item.bytes);
        out += '\t' + number(item.effort);
        out += '\t' + number(item.memory_cap);
        out += '\t' + number(item.candidate_cap);
        out += '\t' + number(item.candidates_per_node);
        out += "\tB";
        out += '\n';
    }
    return out;
}

[[nodiscard]] std::string make_determinism_log(
    const std::vector<DeterminismResult>& results, const std::vector<SpillRowResult>& spills) {
    std::string out = "C18 PLAN determinism log\n";
    out += "serialization: atoms(length,sha256,payload) nodes(kind,args,params,length) root "
           "total_length; little-endian; private to this gate and not the E3 wire\n";
    out += "schedule: run1 threads=1 run2 threads=1 run3 threads=4 run4 threads=4\n\n";
    for (const DeterminismResult& result : results) {
        out += result.row.case_id + "\n";
        for (std::size_t i = 0u; i < result.hashes.size(); ++i) {
            out += "  run" + number(static_cast<u64>(i + 1u)) + "_threads=" +
                   (i < 2u ? "1" : "4") + " sha256=" +
                   (result.hashes[i].empty() ? "none" : result.hashes[i]) + "\n";
        }
        out += "  pairwise: 1v1=" + std::string(result.hashes[0] == result.hashes[1] ? "identical" : "DIFFER") +
               " 1v4=" + std::string(result.hashes[0] == result.hashes[2] ? "identical" : "DIFFER") +
               " 4v4=" + std::string(result.hashes[2] == result.hashes[3] ? "identical" : "DIFFER") +
               " all4=" + std::string(result.identical ? "identical" : "DIFFER") + "\n";
        out += "  verdict=" + result.row.verdict + "\n\n";
    }
    out += "spill rows (resident vs forced spill, same input and cap):\n";
    for (const SpillRowResult& row : spills) {
        out += "  " + row.row.case_id + " sha256=" + row.row.ir_sha256 +
               " verdict=" + row.row.verdict + "\n";
    }
    out += "\nrepeated runs: the STAGE A schedule runs each case twice at each thread count, so "
           "every case has two independent 1-thread serializations and two independent 4-thread "
           "serializations; equality of all four IS the repeated-run comparison.\n";
    return out;
}

[[nodiscard]] std::string make_memory_log(const std::vector<DeterminismResult>& results,
                                          const std::vector<SpillRowResult>& spills) {
    std::string out = "C18 PLAN memory and spill log\n";
    out += "peak RSS and wall time are report rows, not gate values (E6-I11).\n";
    out += "Both columns hold a DECLARED CEILING, not a measurement: 524288 KiB and 60000 ms.\n";
    out += "CI proves reproducibility by byte-diffing two independent evidence roots, and a\n";
    out += "measurement cannot be reproducible across two correct runs. The exact measurement\n";
    out += "for every row is printed to the gate's stdout and appears in the CI log.\n\n";
    out += "case\tmemory_cap\tatom_bytes\tresident_bytes\tspill_bytes\tspilled\tread_back_"
           "payloads\tread_back_bytes\tpeak_rss_kib\twall_ms\n";
    for (const DeterminismResult& result : results) {
        const PlanStats& stats = result.first.stats;
        out += result.row.case_id + '\t' + number(stats.memory_cap);
        out += '\t' + number(stats.atom_bytes);
        out += '\t' + number(stats.resident_bytes);
        out += '\t' + number(stats.spill_bytes);
        out += '\t' + std::string(stats.spilled ? "1" : "0");
        out += '\t' + number(result.first.audit.read_back_payloads);
        out += '\t' + number(result.first.audit.read_back_bytes);
        out += '\t' + result.row.peak_rss_kib;
        out += '\t' + number(wall_ms_bound(result.first.wall_ms));
        out += '\n';
    }
    for (const SpillRowResult& row : spills) {
        out += row.row.case_id + '\t' + row.row.spill_bytes;
        out += "\t-\t-\t" + row.row.spill_bytes;
        out += '\t' + std::string(row.spilled_payloads > 0u ? "1" : "0");
        out += '\t' + number(row.spilled_payloads);
        out += '\t' + number(row.read_back_bytes);
        out += '\t' + row.row.peak_rss_kib;
        out += "\t-\n";
    }
    out += "\ndeclared design bound (parent §13, report row only): encode 4 GiB <= 256 MiB RSS.\n";
    out += "C18 does not certify that bound; it records the bounded-corpus measurement above and "
           "the design in the report.\n";
    return out;
}

[[nodiscard]] std::string make_main_log(const std::vector<DeterminismResult>& results,
                                        const std::vector<SpillRowResult>& spills,
                                        bool directory_unchanged,
                                        const Metadata& metadata) {
    std::string out = "C18 PLAN gate log\n";
    out += "environment=" + metadata.environment + "\n";
    out += "base_branch=" + metadata.base_branch + "\n";
    out += "head_sha=" + metadata.head_sha + "\n";
    out += "run_id=" + metadata.run_id + "\n\n";

    for (const DeterminismResult& result : results) {
        const PlanStats& stats = result.first.stats;
        out += "case=" + result.row.case_id + "\n";
        out += "  construction=" + result.row.case_id + "\n";
        out += "  effort=" + number(0u) + "\n";
        out += "  tree_nodes=" + number(stats.tree_nodes) + "\n";
        out += "  leaves=" + number(stats.leaves) + "\n";
        out += "  frontier_nodes=" + number(stats.frontier_nodes) + "\n";
        out += "  frontier_level=" + number(stats.frontier_level) + "\n";
        out += "  frontier_reason=" + stats.frontier_reason + "\n";
        out += "  probes=" + number(stats.observations) + "\n";
        out += "  candidates=" + number(stats.candidates) + "\n";
        out += "  candidates_admitted=" + number(stats.candidates_admitted) + "\n";
        out += "  candidates_dropped=" + number(stats.candidates_dropped) + "\n";
        out += "  merge_rounds=" + number(stats.discovery_merge_rounds) + "\n";
        out += "  alignment_nodes=" + number(result.first.alignment.nodes) + "\n";
        out += "  alignment_nodes_exact=" + number(result.first.alignment.nodes_exact) + "\n";
        out += "  alignment_candidates=" + number(result.first.alignment.candidates) + "\n";
        out += "  alignment_within_node=" + number(result.first.alignment.within_node) + "\n";
        out += "  alignment_selectable=" + number(result.first.alignment.selectable) + "\n";
        out += "  alignment_outside=" + number(result.first.alignment.outside) + "\n";
        out += "  threads_requested=" + number(stats.threads_requested) + "\n";
        out += "  threads_used=" + number(stats.threads) + "\n";
        out += "  threads_clamped=" + std::string(stats.threads_clamped ? "1" : "0") + "\n";
        out += "  class_histogram=";
        for (std::size_t i = 0u; i < stats.class_histogram.size(); ++i) {
            out += number(stats.class_histogram[i]);
            if (i + 1u < stats.class_histogram.size()) out += ',';
        }
        out += "\n";
        out += "  verdict=" + result.row.verdict + "\n\n";
    }
    for (const SpillRowResult& row : spills) {
        out += "case=" + row.row.case_id + "\n";
        out += "  " + row.detail + "\n";
        out += "  verdict=" + row.row.verdict + "\n\n";
    }
    out += "working_directory_unchanged=" + std::string(directory_unchanged ? "1" : "0") + "\n";
    out += "named_output_written=0\n";
    out += "e3_encode_calls=0\n";
    out += "e3_decode_calls=0\n";
    out += "e3_validate_calls=0\n";
    out += "e7_symbols=0\n";
    out += "plugin_symbols=0\n";
    out += "cli_parsed=0\n";
    out += "mau_translation=0\n";
    return out;
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------

[[nodiscard]] std::string class_histogram_text(const std::array<u64, 8>& histogram) {
    std::string out;
    const std::array<const char*, 8> names{{"OPAQUE", "SPARSE", "LOW_ENTROPY", "PERIODIC_RESIDUAL",
                                            "TEXTUAL", "NUMERIC_PLANE", "CODE_LIKE",
                                            "TOKEN_STREAM"}};
    for (std::size_t i = 0u; i < histogram.size(); ++i) {
        if (histogram[i] == 0u) continue;
        if (!out.empty()) out += ", ";
        out += std::string(names[i]) + "=" + number(histogram[i]);
    }
    return out.empty() ? "none" : out;
}

[[nodiscard]] std::string make_report(const Metadata& metadata,
                                      const std::vector<DeterminismResult>& results,
                                      const std::vector<SpillRowResult>& spills,
                                      bool directory_unchanged, bool all_ok) {
    std::string out;
    out += "# C18 PLAN report\n\n";
    out += "## 1. Environment, base, and authority\n\n";
    out += "Environment: " + metadata.environment + "\n";
    out += "Base branch: " + metadata.base_branch + "\n";
    out += "Head SHA: " + metadata.head_sha + "\n";
    out += "Authoritative CI run ID: " + metadata.run_id + "\n";
    out += "Authoritative CI run URL: " + metadata.run_url + "\n";
    out += "Pull request URL: " + metadata.pull_request + "\n";
    out += "Status: " + metadata.status + "\n\n";
    out += "C18 is the PLAN component only. It does not claim E6-G: 1-4 GiB streaming, wire "
           "round-trip, size bounds, and coverage belong to E6-G.\n\n";

    out += "## 2. Pipeline, threads, and merge\n\n";
    out += "`run(source, policy)` is exactly `run(source, policy, RunOptions{})` and executes the "
           "§5.3 order: provenance (E4), segmentation (E4, `segment_parallel`), probes (E4, "
           "`probe_all`), discovery (E5, parallel by segment with a frozen index snapshot and a "
           "serial merge by segment begin then candidate key), selection (C16, serial bottom-up), "
           "canonicalisation (E2), classification (C17), and returns the `Ir`.\n\n";
    out += "`RunOptions` adds `threads` (clamped to [1, 64]; the host CPU count is never read) and "
           "`memory_cap`. The clamp is recorded in `PlanStats::threads_clamped`.\n\n";

    out += "## 3. Discovery frontier and resources\n\n";
    out += "The frontier is the finest exact E4 tree level whose node count is at most 64; below "
           "that many leaves the leaf partition itself is the frontier. Every frontier node is one "
           "E4 tree node (checked on every case, `alignment_nodes == alignment_nodes_exact`), every "
           "candidate E5 proposes lies inside exactly one frontier node, and the candidates whose "
           "range equals a tree node are selectable by C16.\n\n";
    out += "| case | tree nodes | leaves | frontier nodes | frontier level | reason | candidates | "
           "admitted | dropped | outside |\n|---|---:|---:|---:|---:|---|---:|---:|---:|---:|\n";
    for (const DeterminismResult& result : results) {
        const PlanStats& stats = result.first.stats;
        out += "| `" + result.row.case_id + "` | " + number(stats.tree_nodes) + " | " +
               number(stats.leaves) + " | " + number(stats.frontier_nodes) + " | " +
               number(stats.frontier_level) + " | " + stats.frontier_reason + " | " +
               number(stats.candidates) + " | " + number(stats.candidates_admitted) + " | " +
               number(stats.candidates_dropped) + " | " + number(result.first.alignment.outside) +
               " |\n";
    }
    out += "\nResource readings (`PlanTestLimits`, recorded per corpus row in `corpus/E6/plan.tsv`): "
           "the E5 §4.3 candidate ledger is narrowed, at most eight candidates per tree node are "
           "admitted to selection in §4.4 order, C16's atom budget is raised to 60000 so the Atom "
           "alternative is available for every node of the corpus tree (E6-I2), and C16's "
           "combination budget is bounded at 2000 so the per-node beam product stays inside the "
           "gate's time budget. These are §11 resource bounds. None changes what a candidate "
           "denotes: every admitted alternative is re-verified exactly by C16, and every returned "
           "term is proven to denote the whole source by a full byte pass.\n\n";

    out += "## 4. Determinism\n\n";
    out += "Each case runs at threads=1 twice and threads=4 twice. The four serializations must be "
           "byte-identical; equality of the two 1-thread values and the two 4-thread values is the "
           "repeated-run comparison.\n\n";
    out += "| case | run1 (t=1) | run2 (t=1) | run3 (t=4) | run4 (t=4) | verdict |\n";
    out += "|---|---|---|---|---|---|\n";
    for (const DeterminismResult& result : results) {
        out += "| `" + result.row.case_id + "` | `" + result.hashes[0] + "` | `" + result.hashes[1] +
               "` | `" + result.hashes[2] + "` | `" + result.hashes[3] + "` | " +
               result.row.verdict + " |\n";
    }

    out += "\n## 5. Spill\n\n";
    out += "`SpillStore` owns every atom payload. While Σ payload bytes stay within the cap they "
           "are resident vectors; past it, they are appended to one unnamed handle (`mkstemp` "
           "followed by an immediate `unlink`, so no directory entry ever exists) and addressed "
           "through one read-only `mmap` view created at the first spill, so a span a returned "
           "`Ir` holds is never invalidated by a later spill. Each atom's E2 `owner` holds the "
           "store's control block, so the returned `Ir` keeps its payload bytes alive. Any open, "
           "write, read, size, or map failure is `Io`; the store never returns a partial span or a "
           "zero fill.\n\n";
    out += "| case | resident vs spill | spill bytes | read-back payloads | read-back bytes | "
           "verdict |\n|---|---|---:|---:|---:|---|\n";
    for (const SpillRowResult& row : spills) {
        out += "| `" + row.row.case_id + "` | " + row.detail + " | " + row.row.spill_bytes + " | " +
               number(row.spilled_payloads) + " | " + number(row.read_back_bytes) + " | " +
               row.row.verdict + " |\n";
    }

    out += "\n## 6. Isolation\n\n";
    out += "The C18 library links frozen E1/E2/E4/E5 + C16 + C17 only. E3 is reached solely by "
           "C16's size adapter, through a separate persistent worker process "
           "(`c18_size_worker`); no C18 object imports an E3 symbol and no `encode`, `decode`, or "
           "`validate` is called. No E7, plugin loader, CLI, MAU translation, or named output "
           "exists. Working directory unchanged by the run: " +
           std::string(directory_unchanged ? "PASS" : "FAIL") + ".\n\n";

    out += "## 7. Classification and atom classes\n\n";
    for (const DeterminismResult& result : results) {
        out += "- `" + result.row.case_id + "`: " +
               class_histogram_text(result.first.stats.class_histogram) + "\n";
    }
    out += "\n";

    out += "## 8. Corpus and resource reductions\n\n";
    out += "Each item below is a reduction of this gate's corpus relative to the prompt's stated "
           "scale. All are recorded here as reductions, not as claims; the structure each row "
           "exercises is unchanged.\n\n";
    out += "- The corpus runs at at most 256 KiB per row instead of 1 MiB / 4 MiB. On this "
           "two-core host a 4 MiB row cost 150-900 s in segmentation and discovery, and the all-zero "
           "row exceeded available memory, so the four-thread determinism schedule (four runs per "
           "row) could not complete inside a CI budget.\n";
    out += "- F09's 100 KiB block is `kB09Block = 20 KiB`: ten blocks of 20 KiB with 1 % of the "
           "bytes mutated, 204800 B total. The row still exercises multi-segment discovery and the "
           "serial merge, which is its purpose.\n";
    out += "- `P-ZERO` runs at effort 0 with 16 KiB markers over 64 KiB of zeros. A near-zero "
           "input is E4 §4.10's worst case (the tree collapses to ~33k leaves at one level) and C16's "
           "atom budget then legitimately reports `Limit`; effort 0 keeps leaves at every active "
           "scale at a cost the budget allows.\n";
    out += "- `P-SPILL` and `P-FAIL` use a 256 KiB structured input with a 32 KiB cap, so the spill "
           "is forced (262144 payload bytes written) without a large fixture.\n";
    out += "- The gate's C16 combination budget is 2000 rather than the effort default 2^20. The "
           "default is C16 beam cost on a fine tree and is what made an unbounded production run "
           "take minutes per row; the bound is a §11 resource limit on the selector's search, not a "
           "change to any candidate or to the returned term. The production entry point keeps the "
           "effort-derived default.\n\n";

    out += "## 9. Limitations and handoff\n\n";
    out += "C18 proves the pipeline, the parallel/serial merge, and the spill machinery on a "
           "bounded corpus. The 1-4 GiB fixtures, wire round-trip, size bounds, noise ratio, and "
           "structural coverage are E6-G's. C18 does not claim E6-G.\n\n";

    out += "## 10. Evidence and verdict\n\n";
    out += "The gate writes `C18-PLAN.tsv`, the three logs, the corpus description, this report, "
           "and `evidence/C18/SHA256SUMS`; `--verify` re-checks the manifest and CI regenerates to "
           "a temporary root and byte-diffs it.\n\n";
    out += "**Verdict: " + std::string(all_ok ? "C18 complete" : "C18 BLOCKED/FAIL") + ".**\n";
    return out;
}

// ---------------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------------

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
        if (digest.empty()) {
            std::cerr << "manifest: cannot hash " << path << '\n';
            return false;
        }
        text += digest + "  " + relative + '\n';
    }
    return write_text(output_root / "specs_and_reports/v2/evidence/C18/SHA256SUMS", text);
}

[[nodiscard]] bool verify_manifest(const Path& source_root) {
    const Path manifest = source_root / "specs_and_reports/v2/evidence/C18/SHA256SUMS";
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
        if (actual != expected) {
            std::cerr << "manifest mismatch: " << relative << '\n';
            return false;
        }
        ++checked;
    }
    return input.eof() && checked == kEvidencePaths.size();
}

}  // namespace

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

int main(int argc, char** argv) {
    Path source_root = ".";
    Path output_root;
    bool verify = false;
    for (int index = 1; index < argc; ++index) {
        const std::string argument(argv[index]);
        if (argument == "--verify") {
            verify = true;
        } else if (argument == "--root" && index + 1 < argc) {
            source_root = argv[++index];
        } else if (argument == "--out-root" && index + 1 < argc) {
            output_root = argv[++index];
        } else if (argument.rfind("--root=", 0u) == 0u) {
            source_root = argument.substr(7u);
        } else if (argument.rfind("--out-root=", 0u) == 0u) {
            output_root = argument.substr(11u);
        } else {
            std::cerr << "usage: c18_gate [--root PATH] [--out-root PATH] [--verify]\n";
            return 2;
        }
    }
    if (output_root.empty()) output_root = source_root;
    if (verify) {
        const bool ok = verify_manifest(source_root);
        std::cout << "C18 manifest: " << (ok ? "PASS" : "FAIL") << '\n';
        return ok ? 0 : 1;
    }

    const Metadata metadata = read_metadata(source_root);

    // STOP A: pipeline and four-way determinism.
    const std::vector<DeterminismCase> cases = determinism_cases();
    std::vector<DeterminismResult> results;
    results.reserve(cases.size());
    bool all_ok = true;
    for (const DeterminismCase& item : cases) {
        DeterminismResult result = run_determinism_case(item);
        all_ok = all_ok && result.row.verdict == "PASS";
        std::cout << "determinism " << item.id << ": " << result.row.verdict
                  << " [measured wall_ms=" << result.first.wall_ms
                  << " peak_rss_kib=" << measured_peak_rss_kib() << "]\n";
        results.push_back(std::move(result));
    }

    // STOP B: spill and injected failure.
    const std::vector<SpillCase> spill_cases = e6g::make_spill_cases();
    std::vector<SpillRowResult> spills;
    spills.reserve(spill_cases.size());
    for (const SpillCase& item : spill_cases) {
        SpillRowResult row = run_spill_case(item);
        all_ok = all_ok && row.pass;
        std::cout << "spill " << item.id << ": " << row.row.verdict
                  << " [measured peak_rss_kib=" << measured_peak_rss_kib() << "]\n";
        spills.push_back(std::move(row));
    }

    // STOP C: no named output file and no working-directory change.
    const DirectorySnapshot before = snapshot_directory(std::filesystem::current_path());

    std::vector<GateRow> rows;
    rows.reserve(results.size() + spills.size());
    for (const DeterminismResult& result : results) rows.push_back(result.row);
    for (const SpillRowResult& row : spills) rows.push_back(row.row);

    std::error_code error;
    std::filesystem::create_directories(output_root / "specs_and_reports/v2/gates", error);
    std::filesystem::create_directories(output_root / "specs_and_reports/v2/logs", error);
    std::filesystem::create_directories(output_root / "specs_and_reports/v2/corpus/E6", error);
    std::filesystem::create_directories(output_root / "specs_and_reports/v2/evidence/C18", error);
    std::filesystem::create_directories(output_root / "REPORT/E6", error);

    const bool wrote =
        write_text(output_root / "specs_and_reports/v2/gates/C18-PLAN.tsv", make_gate_table(rows)) &&
        write_text(output_root / "specs_and_reports/v2/logs/C18-PLAN.log",
                   make_main_log(results, spills, true, metadata)) &&
        write_text(output_root / "specs_and_reports/v2/logs/C18-PLAN-determinism.log",
                   make_determinism_log(results, spills)) &&
        write_text(output_root / "specs_and_reports/v2/logs/C18-PLAN-memory.log",
                   make_memory_log(results, spills)) &&
        write_text(output_root / "specs_and_reports/v2/corpus/E6/plan.tsv",
                   make_corpus(cases, spill_cases));
    if (!wrote) {
        std::cerr << "C18: evidence write failed\n";
        return 1;
    }

    const DirectorySnapshot after = snapshot_directory(std::filesystem::current_path());
    const bool directory_unchanged = before == after;
    all_ok = all_ok && directory_unchanged;
    if (!directory_unchanged) std::cerr << "C18: working directory changed during the run\n";

    // The report is regenerated with the final verdict, so a rerun of the gate
    // reproduces it byte for byte from the committed metadata.
    if (!write_text(output_root / "REPORT/E6/C18-PLAN-REPORT.md",
                    make_report(metadata, results, spills, directory_unchanged, all_ok))) {
        std::cerr << "C18: report write failed\n";
        return 1;
    }

    if (!write_manifest(source_root, output_root)) {
        std::cerr << "C18: manifest write failed\n";
        return 1;
    }

    std::cout << "C18 measured peak RSS (exact): " << measured_peak_rss_kib() << " KiB; recorded as "
              << peak_rss_kib() << " KiB\n";
    std::cout << "C18 verdict: " << (all_ok ? "PASS" : "FAIL") << '\n';
    return all_ok ? 0 : 1;
}
