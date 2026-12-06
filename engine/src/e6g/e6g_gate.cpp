// MARP v2 — integrated E6 SELECT gate. The gate consumes the frozen C16-C19
// surfaces. E3 wire work is isolated in e6g_wire_worker; H3 is a separate
// clean-room executable. Neither is linked into an E6 component object.
#include "e6g_cases.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <signal.h>

#include "c16_cases.hpp"
#include "classify_cases.hpp"
#include "ir_transport.hpp"
#include "mapr/e1_sha256.hpp"
#include "mapr/e2/e2_canon.hpp"
#include "mapr/e6/e6_classify.hpp"
#include "mapr/e6/e6_plan.hpp"
#include "mapr/e6/e6_select.hpp"

namespace {

using namespace marp::v2;
using e6g::FixtureInfo;
using e6g::FixtureOptions;
namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

constexpr u64 kKiB = 1024u;
constexpr u64 kMiB = 1024u * kKiB;
constexpr u64 kGiB = 1024u * kMiB;
constexpr u64 kF12InputBytes = kMiB;
constexpr std::string_view kF12InputSha =
    "9ca7e5aa2005f560bca25c554b64836091ae778c60ef81c3ec8b3706e98fe7b2";
constexpr std::string_view kF12OutputSha =
    "7c02efe4b433ed0cbae50dc485c5b8afe69f78cf35738cf57451eb01885ab30c";
constexpr std::string_view kF11Sha =
    "1b721544e2e0a51e8aca6febccf1644082d47dc6cb368e353d365fb18e62108d";
constexpr u64 kF11Bytes = 1'038'503u;
constexpr u64 kAtomMask = (u64{1} << 24u) - 1u;

struct Arguments {
    fs::path root = ".";
    fs::path out_root;
    fs::path real_path;
    fs::path coded_path;
    std::string fixture_filter;
    bool verify = false;
};

struct GateRow {
    std::string fixture;
    std::string input_bytes = "-";
    std::string wire_bytes = "-";
    std::string ratio = "-";
    std::string sha_match = "-";
    std::string covered_bytes = "-";
    std::string coverage_q24 = "-";
    std::string atom_bytes = "-";
    std::string threads = "-";
    std::string run = "-";
    std::string verdict = "FAIL";
    std::string log;
};

struct Coverage {
    u64 covered = 0u;
    u64 total = 0u;
    u64 coverage_q24 = 0u;
    u64 atom_bytes = 0u;
    u64 uncovered = 0u;
    bool valid = false;
    bool blocked = false;
};

struct KATRow {
    std::string id;
    u64 bytes = 0u;
    std::string sha256;
    unsigned intended = 0u;
    unsigned actual = 0u;
    bool pass = false;
};

struct RunMetrics {
    bool pipeline_ok = false;
    bool wire_ok = false;
    bool e3_exact = false;
    bool h3_exact = false;
    bool deterministic = false;
    bool bounds_ok = false;
    bool classes_ok = false;
    bool coverage_ok = false;
    u64 wire_bytes = 0u;
    Coverage coverage;
    PlanStats stats;
    std::array<u64, 8u> final_histogram{};
    std::vector<std::string> final_atom_rows;
    std::string failure;
};

class TempDirectory {
public:
    TempDirectory() {
        std::string pattern = (fs::temp_directory_path() / "marp-e6g-XXXXXX").string();
        std::vector<char> writable(pattern.begin(), pattern.end());
        writable.push_back('\0');
        char* created = ::mkdtemp(writable.data());
        if (created == nullptr) throw std::runtime_error("cannot create E6-G temporary directory");
        path_ = created;
    }
    ~TempDirectory() {
        std::error_code ignored;
        fs::remove_all(path_, ignored);
    }
    TempDirectory(const TempDirectory&) = delete;
    TempDirectory& operator=(const TempDirectory&) = delete;
    [[nodiscard]] const fs::path& path() const noexcept { return path_; }
private:
    fs::path path_;
};

[[nodiscard]] std::string hex_digest(const std::array<std::uint8_t, 32>& digest) {
    constexpr char digits[] = "0123456789abcdef";
    std::string output;
    output.reserve(64u);
    for (const std::uint8_t byte : digest) {
        output.push_back(digits[byte >> 4u]);
        output.push_back(digits[byte & 0x0fu]);
    }
    return output;
}

[[nodiscard]] std::string sha256_file(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return {};
    mapr::Sha256 hash;
    std::array<char, 64u * 1024u> buffer{};
    while (input) {
        input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const std::streamsize count = input.gcount();
        if (count > 0 && hash.update(std::string_view(
                              buffer.data(), static_cast<std::size_t>(count))) != mapr::ErrCode::Ok) {
            return {};
        }
    }
    if (!input.eof()) return {};
    const auto digest = hash.finish();
    return digest.ok() ? hex_digest(digest.value()) : std::string{};
}

[[nodiscard]] bool write_text(const fs::path& path, std::string_view text) {
    std::error_code error;
    fs::create_directories(path.parent_path(), error);
    if (error) return false;
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output) return false;
    output.write(text.data(), static_cast<std::streamsize>(text.size()));
    output.flush();
    return output.good();
}

[[nodiscard]] bool write_source_range(Source& source, u64 offset, u64 count,
                                      const fs::path& destination) {
    std::ofstream output(destination, std::ios::binary | std::ios::trunc);
    if (!output) return false;
    std::array<u8, 64u * 1024u> buffer{};
    u64 done = 0u;
    while (done < count) {
        const std::size_t amount = static_cast<std::size_t>(std::min<u64>(
            static_cast<u64>(buffer.size()), count - done));
        const MeasureCode code = source.read(BigInt(offset + done),
                                             std::span<u8>(buffer.data(), amount));
        if (code != MeasureCode::Ok) return false;
        output.write(reinterpret_cast<const char*>(buffer.data()),
                     static_cast<std::streamsize>(amount));
        if (!output) return false;
        done += static_cast<u64>(amount);
    }
    output.flush();
    return output.good();
}

[[nodiscard]] int wait_status(pid_t child) {
    int status = 0;
    pid_t result = 0;
    do {
        result = ::waitpid(child, &status, 0);
    } while (result < 0 && errno == EINTR);
    if (result < 0) return 127;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 127;
}

[[nodiscard]] int run_process(const std::vector<std::string>& arguments) {
    if (arguments.empty()) return 127;
    const pid_t child = ::fork();
    if (child < 0) return 127;
    if (child == 0) {
        std::vector<char*> argv;
        argv.reserve(arguments.size() + 1u);
        for (const std::string& argument : arguments) {
            argv.push_back(const_cast<char*>(argument.c_str()));
        }
        argv.push_back(nullptr);
        ::execv(argv.front(), argv.data());
        _exit(127);
    }
    return wait_status(child);
}

[[nodiscard]] int run_gzip(const fs::path& input, const fs::path& output) {
    const int input_fd = ::open(input.c_str(), O_RDONLY | O_CLOEXEC);
    if (input_fd < 0) return 127;
    const int output_fd = ::open(output.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (output_fd < 0) {
        static_cast<void>(::close(input_fd));
        return 127;
    }
    const pid_t child = ::fork();
    if (child < 0) {
        static_cast<void>(::close(input_fd));
        static_cast<void>(::close(output_fd));
        return 127;
    }
    if (child == 0) {
        if (::dup2(input_fd, STDIN_FILENO) < 0 || ::dup2(output_fd, STDOUT_FILENO) < 0) _exit(127);
        static_cast<void>(::close(input_fd));
        static_cast<void>(::close(output_fd));
        ::execl("/usr/bin/gzip", "gzip", "-9", "-n", "-c", static_cast<char*>(nullptr));
        _exit(127);
    }
    static_cast<void>(::close(input_fd));
    static_cast<void>(::close(output_fd));
    return wait_status(child);
}

[[nodiscard]] std::string gzip_version() {
    int descriptors[2] = {-1, -1};
    if (::pipe(descriptors) != 0) return "unavailable";
    const pid_t child = ::fork();
    if (child < 0) {
        static_cast<void>(::close(descriptors[0]));
        static_cast<void>(::close(descriptors[1]));
        return "unavailable";
    }
    if (child == 0) {
        static_cast<void>(::close(descriptors[0]));
        if (::dup2(descriptors[1], STDOUT_FILENO) < 0) _exit(127);
        static_cast<void>(::close(descriptors[1]));
        const int null_fd = ::open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (null_fd >= 0) {
            static_cast<void>(::dup2(null_fd, STDERR_FILENO));
            static_cast<void>(::close(null_fd));
        }
        ::execl("/usr/bin/gzip", "gzip", "--version", static_cast<char*>(nullptr));
        _exit(127);
    }
    static_cast<void>(::close(descriptors[1]));
    std::string output;
    std::array<char, 256u> buffer{};
    for (;;) {
        const ssize_t count = ::read(descriptors[0], buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break;
        output.append(buffer.data(), static_cast<std::size_t>(count));
        if (output.size() > 4096u) break;
    }
    static_cast<void>(::close(descriptors[0]));
    if (wait_status(child) != 0) return "unavailable";
    const std::size_t end = output.find_first_of("\r\n");
    if (end != std::string::npos) output.resize(end);
    return output.empty() ? "unavailable" : output;
}

[[nodiscard]] bool files_equal(const fs::path& left_path, const fs::path& right_path) {
    std::ifstream left(left_path, std::ios::binary);
    std::ifstream right(right_path, std::ios::binary);
    if (!left || !right) return false;
    std::array<char, 64u * 1024u> left_buffer{};
    std::array<char, 64u * 1024u> right_buffer{};
    for (;;) {
        left.read(left_buffer.data(), static_cast<std::streamsize>(left_buffer.size()));
        right.read(right_buffer.data(), static_cast<std::streamsize>(right_buffer.size()));
        const std::streamsize left_count = left.gcount();
        const std::streamsize right_count = right.gcount();
        if (left_count != right_count) return false;
        if (left_count == 0) return left.eof() && right.eof();
        if (!std::equal(left_buffer.begin(), left_buffer.begin() + left_count,
                        right_buffer.begin())) return false;
    }
}

[[nodiscard]] bool file_equals_source(const fs::path& path, Source& source,
                                      u64 expected_bytes) {
    std::error_code error;
    const u64 actual_bytes = fs::file_size(path, error);
    if (error || actual_bytes != expected_bytes) return false;
    std::ifstream input(path, std::ios::binary);
    if (!input) return false;
    std::array<char, 64u * 1024u> file_buffer{};
    std::array<u8, 64u * 1024u> source_buffer{};
    u64 offset = 0u;
    while (offset < expected_bytes) {
        const std::size_t amount = static_cast<std::size_t>(std::min<u64>(
            static_cast<u64>(file_buffer.size()), expected_bytes - offset));
        input.read(file_buffer.data(), static_cast<std::streamsize>(amount));
        if (input.gcount() != static_cast<std::streamsize>(amount)) return false;
        if (source.read(BigInt(offset), std::span<u8>(source_buffer.data(), amount)) != MeasureCode::Ok) {
            return false;
        }
        const auto* source_chars = reinterpret_cast<const char*>(source_buffer.data());
        if (!std::equal(file_buffer.begin(), file_buffer.begin() +
                            static_cast<std::ptrdiff_t>(amount), source_chars)) return false;
        offset += static_cast<u64>(amount);
    }
    return input.peek() == std::char_traits<char>::eof();
}

[[nodiscard]] u64 rss_kib() {
    struct rusage usage {};
    if (::getrusage(RUSAGE_SELF, &usage) != 0 || usage.ru_maxrss < 0) return 0u;
    return static_cast<u64>(usage.ru_maxrss);
}

[[nodiscard]] bool resource_exit(int status) noexcept {
    return status == 7 || status == 128 + SIGKILL;
}

[[nodiscard]] std::string measure_code(MeasureCode code) {
    switch (code) {
        case MeasureCode::Ok: return "Ok";
        case MeasureCode::Io: return "Io";
        case MeasureCode::Invalid: return "Invalid";
        case MeasureCode::Limit: return "Limit";
        case MeasureCode::Mismatch: return "Mismatch";
    }
    return "unknown";
}

[[nodiscard]] std::string verdict_name(bool passed, bool blocked = false) {
    if (passed) return "PASS";
    return blocked ? "BLOCKED" : "FAIL";
}

[[nodiscard]] bool parse_arguments(int argc, char** argv, Arguments& args) {
    for (int index = 1; index < argc; ++index) {
        const std::string_view current(argv[index]);
        if (current == "--verify") {
            args.verify = true;
        } else if (current == "--root" || current == "--out-root" ||
                   current == "--real" || current == "--coded" || current == "--fixture") {
            if (index + 1 >= argc) return false;
            const fs::path value(argv[++index]);
            if (current == "--root") args.root = value;
            else if (current == "--out-root") args.out_root = value;
            else if (current == "--real") args.real_path = fs::absolute(value);
            else if (current == "--coded") args.coded_path = fs::absolute(value);
            else args.fixture_filter = value.string();
        } else if (current == "--help") {
            std::cout << "usage: e6g_gate [--root PATH] [--out-root PATH] [--real PATH] "
                         "[--coded PATH] [--fixture F00] [--verify]\n";
            return false;
        } else {
            return false;
        }
    }
    args.root = fs::absolute(args.root);
    if (args.out_root.empty()) args.out_root = args.root;
    else args.out_root = fs::absolute(args.out_root);
    if (args.verify && (!args.fixture_filter.empty() || !args.real_path.empty() ||
                        !args.coded_path.empty() || args.out_root != args.root)) {
        return false;
    }
    if (!args.fixture_filter.empty() &&
        std::find(e6g::fixture_ids().begin(), e6g::fixture_ids().end(),
                  args.fixture_filter) == e6g::fixture_ids().end()) {
        return false;
    }
    return true;
}

[[nodiscard]] std::vector<std::string> split_tabs(std::string_view line) {
    std::vector<std::string> output;
    std::size_t start = 0u;
    for (;;) {
        const std::size_t tab = line.find('\t', start);
        if (tab == std::string_view::npos) {
            output.emplace_back(line.substr(start));
            break;
        }
        output.emplace_back(line.substr(start, tab - start));
        start = tab + 1u;
    }
    return output;
}

[[nodiscard]] bool verify_manifest_file(const fs::path& root, std::string_view name) {
    const fs::path manifest_path = root / "specs_and_reports/v2/evidence" /
                                   std::string(name) / "SHA256SUMS";
    std::ifstream manifest(manifest_path);
    if (!manifest) return false;
    std::string line;
    std::size_t entries = 0u;
    while (std::getline(manifest, line)) {
        if (line.size() < 67u || line.substr(64u, 2u) != "  ") return false;
        const std::string expected = line.substr(0u, 64u);
        const std::string relative = line.substr(66u);
        if (expected.find_first_not_of("0123456789abcdef") != std::string::npos ||
            relative.empty() || relative.front() == '/' ||
            relative.find("..") != std::string::npos ||
            sha256_file(root / relative) != expected) return false;
        ++entries;
    }
    return manifest.eof() && entries != 0u;
}

[[nodiscard]] bool verify_component_preconditions(const fs::path& root,
                                                  std::string& reason) {
    constexpr std::array<std::string_view, 12u> manifests{
        "E1", "E2", "E2G", "E3", "E4", "E5", "H1", "H3",
        "C16", "C17", "C18", "C19"};
    for (const std::string_view component : manifests) {
        if (!verify_manifest_file(root, component)) {
            reason = "manifest or file hash mismatch: " + std::string(component);
            return false;
        }
    }
    constexpr std::array<std::string_view, 10u> gates{
        "E0-G", "E1-G", "E2-G", "E3-G", "E4-G", "E5-G",
        "C16-SELECT", "C17-CLASSIFY", "C18-PLAN", "C19-PLUGIN"};
    for (const std::string_view gate : gates) {
        const fs::path path = root / "specs_and_reports/v2/gates" /
                              (std::string(gate) + ".tsv");
        std::ifstream input(path);
        if (!input) {
            reason = "missing precondition gate: " + std::string(gate);
            return false;
        }
        std::string header;
        if (!std::getline(input, header)) {
            reason = "empty precondition gate: " + std::string(gate);
            return false;
        }
        const std::vector<std::string> columns = split_tabs(header);
        const auto verdict = std::find(columns.begin(), columns.end(), "verdict");
        if (verdict == columns.end()) {
            reason = "no verdict column in precondition gate: " + std::string(gate);
            return false;
        }
        const std::size_t verdict_index = static_cast<std::size_t>(verdict - columns.begin());
        std::string line;
        std::size_t rows = 0u;
        while (std::getline(input, line)) {
            if (line.empty()) continue;
            const auto fields = split_tabs(line);
            if (fields.size() != columns.size() || fields[verdict_index] != "PASS") {
                reason = "non-PASS precondition row in " + std::string(gate);
                return false;
            }
            ++rows;
        }
        if (!input.eof() || rows == 0u) {
            reason = "missing precondition rows in " + std::string(gate);
            return false;
        }
    }
    if (!fs::exists(root / "engine/bin/mapr_oracle")) {
        reason = "H3 oracle executable missing";
        return false;
    }
    reason = "E0-G through E5-G, H3, and C16-C19 manifests and PASS rows verified";
    return true;
}

[[nodiscard]] bool run_gzip_generator(const fs::path& input,
                                      const fs::path& output) {
    std::error_code error;
    fs::create_directories(output.parent_path(), error);
    if (error) return false;
    return run_gzip(input, output) == 0;
}

[[nodiscard]] bool generate_f12(const fs::path& source_root, const fs::path& output_root,
                                const fs::path& supplied_coded, const fs::path& work_root,
                                std::string& note) {
    const fs::path artifact = output_root / "specs_and_reports/v2/corpus/E6/real/F12.zlib";
    if (!supplied_coded.empty()) {
        const fs::path supplied = fs::absolute(supplied_coded).lexically_normal();
        std::error_code error;
        if (!fs::is_regular_file(supplied, error) || error) {
            note = "external F12 path is not a readable regular file: " + supplied.generic_string();
            return false;
        }
        const u64 supplied_bytes = fs::file_size(supplied, error);
        const std::string supplied_sha = sha256_file(supplied);
        if (error || supplied_sha.empty()) {
            note = "cannot identify external F12 bytes: " + supplied.generic_string();
            return false;
        }
        error.clear();
        fs::create_directories(artifact.parent_path(), error);
        if (error) {
            note = "cannot create external F12 evidence directory";
            return false;
        }
        bool same_file = supplied == fs::absolute(artifact).lexically_normal();
        if (!same_file && fs::exists(artifact, error) && !error) {
            same_file = fs::equivalent(supplied, artifact, error) && !error;
        }
        if (!same_file) {
            error.clear();
            fs::copy_file(supplied, artifact, fs::copy_options::overwrite_existing, error);
            if (error) {
                note = "cannot copy external F12 bytes into the E6 evidence root";
                return false;
            }
        }
        const u64 artifact_bytes = fs::file_size(artifact, error);
        const std::string artifact_sha = sha256_file(artifact);
        if (error || artifact_bytes != supplied_bytes || artifact_sha != supplied_sha) {
            note = "external F12 evidence copy does not match the supplied identity";
            return false;
        }
        note = "source=external;option=--coded;path=" + supplied.generic_string() +
               ";bytes=" + std::to_string(supplied_bytes) + ";sha256=" + supplied_sha +
               ";evidence_copy=specs_and_reports/v2/corpus/E6/real/F12.zlib";
        return true;
    }
    const fs::path payload = work_root / "F12-input.bin";
    FixtureOptions options;
    options.root = source_root;
    const auto f10 = e6g::open_source("F10", options);
    if (!write_source_range(*f10, 0u, kF12InputBytes, payload)) {
        note = "cannot write deterministic F12 input payload";
        return false;
    }
    const std::string input_sha = sha256_file(payload);
    if (input_sha != kF12InputSha) {
        note = "F12 input payload does not match pinned F10 prefix SHA-256";
        return false;
    }
    if (!run_gzip_generator(payload, artifact)) {
        note = "gzip -9 -n -c failed while generating F12";
        return false;
    }
    const std::string output_sha = sha256_file(artifact);
    std::error_code error;
    const u64 output_bytes = fs::file_size(artifact, error);
    if (error || output_sha != kF12OutputSha || output_bytes != 1'048'754u) {
        note = "generated F12 does not match the pinned output identity";
        return false;
    }
    const std::string version = gzip_version();
    if (version != "gzip 1.12") {
        note = "compressor version mismatch: expected gzip 1.12, observed " + version;
        return false;
    }
    note = "gzip=" + version + ";command=/usr/bin/gzip -9 -n -c;input=F10[0,1048576);input_bytes=1048576;input_sha256=" +
           std::string(kF12InputSha) + ";output_bytes=" + std::to_string(output_bytes) +
           ";output_sha256=" + output_sha;
    if (!supplied_coded.empty()) note += ";used_external_coded_path=1";
    return true;
}

[[nodiscard]] std::string fixture_corpus_text(const std::vector<FixtureInfo>& fixtures,
                                              std::string_view f12_note) {
    std::string output = "id\tlength\tsha256\tconstruction_or_registration\n";
    for (const FixtureInfo& fixture : fixtures) {
        output += fixture.id + '\t' + std::to_string(fixture.bytes) + '\t' +
                  fixture.sha256 + '\t' + fixture.construction;
        if (!fixture.path.empty() && fixture.path != "-") output += ";path=" + fixture.path;
        if (fixture.id == "F12") output += ";" + std::string(f12_note);
        output += '\n';
    }
    return output;
}

[[nodiscard]] Coverage measure_coverage(const Ir& ir, u64 total) {
    Coverage output;
    output.total = total;
    std::vector<std::pair<u64, u64>> intervals;
    u64 atom_bytes = 0u;
    for (const Atom& atom : ir.atoms) {
        const auto length = atom.length.to_u64_checked();
        if (!length.has_value() || atom_bytes > std::numeric_limits<u64>::max() - *length) return output;
        atom_bytes += *length;
    }
    output.atom_bytes = atom_bytes;
    if (total == 0u) {
        output.covered = 0u;
        output.coverage_q24 = u64{1} << 24u;
        output.uncovered = 0u;
        output.valid = true;
        return output;
    }
    if (ir.root >= ir.nodes.size()) return output;
    struct Work { u32 node; u64 offset; };
    std::vector<Work> work{{ir.root, 0u}};
    while (!work.empty()) {
        const Work current = work.back();
        work.pop_back();
        if (current.node >= ir.nodes.size()) return output;
        const Node& node = ir.nodes[current.node];
        const auto length = node.length.to_u64_checked();
        if (!length.has_value() || current.offset > total || *length > total - current.offset) return output;
        if (node.kind == Kind::Atom || node.kind == Kind::Empty) continue;
        if (node.kind != Kind::Concat) {
            intervals.emplace_back(current.offset, current.offset + *length);
            continue;
        }
        u64 child_offset = current.offset;
        for (const u32 child : node.args) {
            if (child >= ir.nodes.size()) return output;
            const auto child_length = ir.nodes[child].length.to_u64_checked();
            if (!child_length.has_value() || child_offset > total ||
                *child_length > total - child_offset) return output;
            work.push_back(Work{child, child_offset});
            child_offset += *child_length;
        }
        if (child_offset != current.offset + *length) return output;
    }
    std::sort(intervals.begin(), intervals.end());
    u64 covered = 0u;
    u64 begin = 0u;
    u64 end = 0u;
    bool active = false;
    for (const auto& interval : intervals) {
        if (interval.first > interval.second || interval.second > total) return output;
        if (!active) {
            begin = interval.first;
            end = interval.second;
            active = true;
        } else if (interval.first <= end) {
            end = std::max(end, interval.second);
        } else {
            covered += end - begin;
            begin = interval.first;
            end = interval.second;
        }
    }
    if (active) covered += end - begin;
    output.covered = covered;
    output.coverage_q24 = (covered * (u64{1} << 24u)) / total;
    output.uncovered = total - covered;
    output.valid = true;
    return output;
}

[[nodiscard]] bool final_classes_match(const Ir& ir, std::array<u64, 8u>& histogram,
                                       std::string_view fixture, u32 threads, unsigned run,
                                       std::vector<std::string>& atom_rows) {
    histogram.fill(0u);
    bool all_match = true;
    for (std::size_t index = 0u; index < ir.atoms.size(); ++index) {
        const Atom& atom = ir.atoms[index];
        const auto length = atom.length.to_u64_checked();
        if (atom.payload.empty() || atom.klass >= histogram.size() || !length.has_value()) {
            all_match = false;
            continue;
        }
        const u8 actual = classify_atom(atom.payload);
        const u8 repeated = classify_atom(atom.payload);
        const bool matches = actual == atom.klass && repeated == actual;
        all_match = all_match && matches;
        ++histogram[actual];
        atom_rows.push_back("final-atom\t" + std::string(fixture) + "\tthreads=" +
            std::to_string(threads) + "\trun=" + std::to_string(run) + "\tindex=" +
            std::to_string(index) + "\tbytes=" + std::to_string(*length) + "\tsha256=" +
            e6g::sha256_hex(atom.payload) + "\tstored_class=" + std::to_string(atom.klass) +
            "\tactual_class=" + std::to_string(actual) + "\tsecond_call=" +
            std::to_string(repeated) + "\tverdict=" + verdict_name(matches));
    }
    return all_match;
}

[[nodiscard]] bool component_binary_has_no_plugin(const fs::path& executable) {
    int descriptors[2] = {-1, -1};
    if (::pipe(descriptors) != 0) return false;
    const pid_t child = ::fork();
    if (child < 0) {
        static_cast<void>(::close(descriptors[0]));
        static_cast<void>(::close(descriptors[1]));
        return false;
    }
    if (child == 0) {
        static_cast<void>(::close(descriptors[0]));
        if (::dup2(descriptors[1], STDOUT_FILENO) < 0) _exit(127);
        static_cast<void>(::close(descriptors[1]));
        const int null_fd = ::open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (null_fd >= 0) {
            static_cast<void>(::dup2(null_fd, STDERR_FILENO));
            static_cast<void>(::close(null_fd));
        }
        ::execlp("nm", "nm", "-C", executable.c_str(), static_cast<char*>(nullptr));
        _exit(127);
    }
    static_cast<void>(::close(descriptors[1]));
    std::string symbols;
    std::array<char, 8192u> buffer{};
    for (;;) {
        const ssize_t count = ::read(descriptors[0], buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break;
        symbols.append(buffer.data(), static_cast<std::size_t>(count));
        if (symbols.size() > 32u * 1024u * 1024u) break;
    }
    static_cast<void>(::close(descriptors[0]));
    if (wait_status(child) != 0) return false;
    constexpr std::array<std::string_view, 4u> forbidden{
        "dlopen", "dlsym", "mapr::v2::Plugin", "Plugin::propose"};
    return std::none_of(forbidden.begin(), forbidden.end(), [&](std::string_view token) {
        return symbols.find(token) != std::string::npos;
    });
}

[[nodiscard]] bool verify_kats(const fs::path& root, std::vector<KATRow>& rows,
                               std::string& log) {
    struct CatalogRow {
        std::string id;
        u64 bytes = 0u;
        std::string sha256;
        unsigned intended = 0u;
        unsigned actual = 0u;
        std::string verdict;
    };
    constexpr std::array<unsigned, 8u> classes{0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u};
    constexpr std::string_view expected_header =
        "id\tlength\tsha256\tintended_class\tactual_class\tverdict";
    std::vector<CatalogRow> catalog;
    bool catalog_ok = true;
    std::ifstream input(root / "specs_and_reports/v2/corpus/E6/classify.tsv");
    std::string header;
    if (!input || !std::getline(input, header) || header != expected_header) {
        catalog_ok = false;
    } else {
        std::string line;
        while (std::getline(input, line)) {
            if (line.empty()) continue;
            const std::vector<std::string> fields = split_tabs(line);
            u64 bytes = 0u;
            u64 intended = 0u;
            u64 actual = 0u;
            const auto parse_number = [](std::string_view text, u64& value) {
                const char* const begin = text.data();
                const char* const end = begin + text.size();
                const auto parsed = std::from_chars(begin, end, value);
                return parsed.ec == std::errc{} && parsed.ptr == end;
            };
            if (fields.size() != 6u || !parse_number(fields[1], bytes) ||
                !parse_number(fields[3], intended) || !parse_number(fields[4], actual) ||
                intended >= classes.size() || actual >= classes.size() ||
                fields[2].size() != 64u ||
                fields[2].find_first_not_of("0123456789abcdef") != std::string::npos ||
                fields[5] != "PASS" ||
                std::any_of(catalog.begin(), catalog.end(), [&](const CatalogRow& row) {
                    return row.id == fields[0] || row.intended == intended;
                })) {
                catalog_ok = false;
                continue;
            }
            catalog.push_back(CatalogRow{fields[0], bytes, fields[2],
                                         static_cast<unsigned>(intended),
                                         static_cast<unsigned>(actual), fields[5]});
        }
        catalog_ok = catalog_ok && input.eof() && catalog.size() == classes.size();
    }

    std::array<bool, 8u> seen{};
    std::string output = "classifier=merged-C17; catalog=corpus/E6/classify.tsv; "
                         "second-call-purity=required\n";
    output += "catalog_rows=" + std::to_string(catalog.size()) +
              ";catalog_verdict=" + std::string(catalog_ok ? "PASS" : "FAIL") + '\n';
    for (unsigned klass = 0u; klass < classes.size(); ++klass) {
        const auto catalog_row = std::find_if(catalog.begin(), catalog.end(),
            [&](const CatalogRow& row) { return row.intended == classes[klass]; });
        const std::vector<u8> payload = klass == 3u || klass == 7u
            ? e6g::extended_signature(klass) : e6g::signature(klass);
        KATRow row;
        row.id = catalog_row == catalog.end()
                     ? (klass == 3u ? "extended-3" : klass == 7u ? "extended-7" :
                        "C-KAT-" + std::to_string(klass))
                     : catalog_row->id;
        row.bytes = static_cast<u64>(payload.size());
        row.sha256 = e6g::sha256_hex(payload);
        row.intended = classes[klass];
        row.actual = classify_atom(payload);
        const u8 second_call = classify_atom(payload);
        const bool catalog_match = catalog_ok && catalog_row != catalog.end() &&
            catalog_row->bytes == row.bytes && catalog_row->sha256 == row.sha256 &&
            catalog_row->intended == row.intended && catalog_row->actual == row.intended &&
            catalog_row->verdict == "PASS";
        row.pass = catalog_match && row.actual == row.intended && second_call == row.actual;
        if (row.actual < seen.size()) seen[row.actual] = true;
        rows.push_back(row);
        output += row.id + "\t" + std::to_string(row.bytes) + "\t" + row.sha256 + "\t" +
                  std::to_string(row.intended) + "\t" + std::to_string(row.actual) + "\t" +
                  verdict_name(row.pass) + '\n';
    }
    const bool all_classes = std::all_of(seen.begin(), seen.end(), [](bool present) { return present; });
    const bool all_rows = rows.size() == classes.size() &&
        std::all_of(rows.begin(), rows.end(), [](const KATRow& row) { return row.pass; });
    output += "all_eight_classes=" + std::string(all_classes ? "1" : "0") + '\n';
    output += "verdict=" + std::string(catalog_ok && all_classes && all_rows ? "PASS" : "FAIL") + '\n';
    log = std::move(output);
    return catalog_ok && all_classes && all_rows;
}

[[nodiscard]] std::string run_log_path(std::string_view id, u32 threads, unsigned run) {
    return "logs/E6-G-determinism.log#" + std::string(id) + ":t" +
           std::to_string(threads) + ":r" + std::to_string(run);
}

[[nodiscard]] std::string ratio_text(u64 wire, u64 input) {
    if (input == 0u) return "n/a";
    return std::to_string(wire) + "/" + std::to_string(input);
}

[[nodiscard]] bool ratio_f10_ok(u64 wire, u64 input) {
    if (input == 0u || wire > std::numeric_limits<u64>::max() / 1000u ||
        input > std::numeric_limits<u64>::max() / 1005u) return false;
    return wire * 1000u <= input * 1005u;
}

[[nodiscard]] bool wire_bound_ok(std::string_view id, u64 wire) {
    if (id == "F02" || id == "F03") return wire <= kMiB;
    if (id == "F04") return wire <= 8u * kMiB;
    return true;
}

[[nodiscard]] bool fixture_requires_coverage(std::string_view id) noexcept {
    return id == "F02" || id == "F03" || id == "F04" || id == "F05" ||
           id == "F06" || id == "F07" || id == "F08";
}

[[nodiscard]] bool fixture_reports_structure_metrics(std::string_view id) noexcept {
    return fixture_requires_coverage(id) || id == "F10";
}

[[nodiscard]] bool resource_limited(const RunMetrics& metrics) {
    return metrics.coverage.blocked ||
           metrics.failure.find("resource-limited=1") != std::string::npos ||
           metrics.failure.find("transport-limit") != std::string::npos ||
           metrics.failure.find("pipeline=Limit") != std::string::npos;
}

[[nodiscard]] bool write_ir_file(const Ir& ir, const fs::path& path,
                                 bool& resource_limited) {
    std::FILE* file = std::fopen(path.c_str(), "wb");
    if (file == nullptr) return false;
    const bool written = e6g::put_ir(file, ir);
    const bool io_error = std::ferror(file) != 0;
    const bool closed = std::fclose(file) == 0;
    resource_limited = !written && !io_error;
    return written && closed;
}

[[nodiscard]] RunMetrics run_fixture_once(std::string_view id,
                                          const FixtureInfo& identity,
                                          const FixtureOptions& fixture_options,
                                          const fs::path& wire_worker,
                                          const fs::path& oracle,
                                          const fs::path& work_dir,
                                          u32 threads,
                                          unsigned run,
                                          const fs::path& reference_wire,
                                          bool first_run,
                                          const Coverage* reference_coverage,
                                          std::string& log) {
    RunMetrics metrics;
    if (fixture_reports_structure_metrics(id)) metrics.coverage.total = identity.bytes;
    const auto start = Clock::now();
    long long pipeline_ms = -1;
    bool resource_logged = false;
    const auto append_resource = [&]() {
        if (resource_logged) return;
        const long long total_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            Clock::now() - start).count();
        std::cout << "RESOURCE fixture=" << id << " threads=" << threads << " run=" << run
                  << " pipeline_wall_ms=" << (pipeline_ms < 0 ? std::string("n/a") :
                                                     std::to_string(pipeline_ms))
                  << " total_wall_ms=" << total_ms << " peak_rss_kib=" << rss_kib() << '\n';
        resource_logged = true;
    };
    const auto append_run_log = [&]() {
        append_resource();
        const bool is_resource_limited = resource_limited(metrics);
        const bool passed = metrics.failure.empty() && metrics.pipeline_ok && metrics.wire_ok &&
                            metrics.e3_exact && metrics.h3_exact && metrics.deterministic &&
                            metrics.bounds_ok && metrics.classes_ok &&
                            (!fixture_requires_coverage(id) || metrics.coverage_ok);
        const std::string verdict = verdict_name(passed, is_resource_limited);
        const std::string pipeline_verdict = metrics.pipeline_ok ? "PASS" :
                                             is_resource_limited ? "BLOCKED" : "FAIL";
        log += std::string(id) + '\t' + std::to_string(threads) + '\t' +
               std::to_string(run) + '\t' + pipeline_verdict + '\t' +
               std::to_string(identity.bytes) + '\t' +
               (metrics.wire_ok ? std::to_string(metrics.wire_bytes) : "-") + '\t' +
               identity.sha256 + '\t' + std::to_string(metrics.coverage.covered) + "/" +
               std::to_string(metrics.coverage.total) + '\t' +
               std::to_string(metrics.coverage.atom_bytes) + '\t' +
               (metrics.e3_exact ? "1" : "0") + '\t' +
               (metrics.h3_exact ? "1" : "0") + '\t' +
               (metrics.deterministic ? "1" : "0") + '\t' +
               verdict + '\t' +
               (metrics.failure.empty() ? "-" : metrics.failure) + '\n';
    };
    std::unique_ptr<Source> source;
    try {
        source = e6g::open_source(id, fixture_options);
    } catch (...) {
        metrics.failure = "source_open=Io";
        append_run_log();
        return metrics;
    }
    RunOptions options;
    options.threads = threads;
    options.memory_cap = 64u * kMiB;
    std::optional<MeasureResult<Ir>> result;
    try {
        FrontierAlignment alignment;
        plan_detail::SpillAudit spill_audit;
        const plan_detail::PlanTestLimits default_limits{};
        result.emplace(plan_detail::run_checked(*source, Policy{5u}, options,
            metrics.stats, alignment, spill_audit, default_limits));
    } catch (const std::bad_alloc&) {
        pipeline_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            Clock::now() - start).count();
        metrics.failure = "pipeline=Limit;resource-limited=1;exception=bad_alloc";
        metrics.coverage.blocked = fixture_reports_structure_metrics(id);
        append_run_log();
        return metrics;
    } catch (const std::exception& error) {
        pipeline_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            Clock::now() - start).count();
        metrics.failure = "pipeline-exception=" + std::string(error.what());
        append_run_log();
        return metrics;
    }
    try {
        const auto pipeline_end = Clock::now();
        pipeline_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            pipeline_end - start).count();
        if (!result->ok()) {
            const bool resource_limit = result->code() == MeasureCode::Limit;
            metrics.failure = "pipeline=" + measure_code(result->code());
            metrics.failure += resource_limit ? ";resource-limited=1" : "";
            metrics.coverage.blocked = fixture_reports_structure_metrics(id) && resource_limit;
            append_run_log();
            return metrics;
        }
        metrics.pipeline_ok = true;
        const Ir& ir = result->value();
        if (id == "F10") {
            metrics.coverage = measure_coverage(ir, identity.bytes);
            if (!metrics.coverage.valid) metrics.failure += " f10-structure-metrics-invalid";
        }
        metrics.classes_ok = final_classes_match(ir, metrics.final_histogram, id, threads,
                                             run, metrics.final_atom_rows);
    if (!metrics.classes_ok) metrics.failure = "final-atom-classification-mismatch";
    const fs::path ir_path = work_dir / "current.ir";
    const fs::path wire_path = first_run ? reference_wire
                                         : work_dir / ("wire-" + std::to_string(run));
    const fs::path decoded_path = work_dir / ("decoded-" + std::to_string(run));
    bool resource_limited = false;
    if (!write_ir_file(ir, ir_path, resource_limited)) {
        metrics.failure += resource_limited ? " ir-transport-limit;resource-limited=1" : " ir-transport-io";
        static_cast<void>(fs::remove(ir_path));
        append_run_log();
        return metrics;
    }
    const int encoded = run_process({wire_worker.string(), "encode", ir_path.string(),
                                     wire_path.string()});
    static_cast<void>(fs::remove(ir_path));
    if (encoded != 0) {
        metrics.failure += " encode-exit=" + std::to_string(encoded);
        if (resource_exit(encoded)) metrics.failure += " resource-limited=1";
        static_cast<void>(fs::remove(wire_path));
        append_run_log();
        return metrics;
    }
    metrics.wire_ok = true;
    std::error_code size_error;
    metrics.wire_bytes = fs::file_size(wire_path, size_error);
    if (size_error) {
        metrics.wire_ok = false;
        metrics.failure += " wire-size-io";
        append_run_log();
        return metrics;
    }
    metrics.bounds_ok = wire_bound_ok(id, metrics.wire_bytes);
    if (id == "F10") metrics.bounds_ok = metrics.bounds_ok &&
                                      ratio_f10_ok(metrics.wire_bytes, identity.bytes);
    if (!metrics.bounds_ok) metrics.failure += " size-or-ratio-bound";
    if (!first_run) {
        metrics.deterministic = files_equal(reference_wire, wire_path);
        if (!metrics.deterministic) metrics.failure += " wire-not-byte-identical";
    } else {
        metrics.deterministic = true;
    }

    const int decoded = run_process({wire_worker.string(), "decode", wire_path.string(),
                                     decoded_path.string()});
    if (decoded != 0) {
        metrics.failure += " e3-decode-exit=" + std::to_string(decoded);
        if (resource_exit(decoded)) metrics.failure += " resource-limited=1";
    } else {
        const std::string output_sha = sha256_file(decoded_path);
        metrics.e3_exact = output_sha == identity.sha256 &&
                           file_equals_source(decoded_path, *source, identity.bytes);
        if (!metrics.e3_exact) metrics.failure += " e3-roundtrip-bytes-or-sha-mismatch";
    }
    static_cast<void>(fs::remove(decoded_path));

    const int oracle_result = run_process({oracle.string(), "verify", wire_path.string(),
                                           "--sha256", identity.sha256});
    metrics.h3_exact = oracle_result == 0;
    if (!metrics.h3_exact) {
        metrics.failure += " h3-verify-exit=" + std::to_string(oracle_result);
        if (resource_exit(oracle_result)) metrics.failure += " resource-limited=1";
    }

    if (fixture_requires_coverage(id)) {
        if (first_run && metrics.e3_exact && metrics.h3_exact) {
            const fs::path decoded_ir_path = work_dir / ("decoded-ir-" + std::to_string(run));
            const int decoded_ir_status = run_process({wire_worker.string(), "decode-ir",
                wire_path.string(), decoded_ir_path.string()});
            if (decoded_ir_status != 0) {
                metrics.failure += " e3-decode-ir-exit=" + std::to_string(decoded_ir_status);
                if (resource_exit(decoded_ir_status)) {
                    metrics.failure += " resource-limited=1";
                    metrics.coverage.blocked = true;
                }
            } else {
                std::FILE* decoded_ir_file = std::fopen(decoded_ir_path.c_str(), "rb");
                if (decoded_ir_file == nullptr) {
                    metrics.failure += " decoded-ir-open-failed";
                } else {
                    const auto decoded_ir = e6g::get_ir(decoded_ir_file);
                    const bool exact_end = decoded_ir.ok() && std::fgetc(decoded_ir_file) == EOF &&
                                           std::feof(decoded_ir_file) != 0;
                    const bool closed = std::fclose(decoded_ir_file) == 0;
                    if (!decoded_ir.ok() || !exact_end || !closed ||
                        decoded_ir.value().total_length != BigInt(identity.bytes)) {
                        metrics.failure += " decoded-ir-transport-invalid";
                    } else {
                        metrics.coverage = measure_coverage(decoded_ir.value(), identity.bytes);
                    }
                }
            }
            static_cast<void>(fs::remove(decoded_ir_path));
        } else if (!first_run && reference_coverage != nullptr && metrics.deterministic) {
            metrics.coverage = *reference_coverage;
        } else {
            metrics.failure += " decoded-coverage-reference-missing";
        }
        if (metrics.failure.find("resource-limited=1") != std::string::npos) {
            metrics.coverage.blocked = true;
        }
        metrics.coverage_ok = metrics.coverage.valid &&
            metrics.coverage.covered * 1000u >= metrics.coverage.total * 999u;
        if (!metrics.coverage_ok) metrics.failure += " coverage-below-99.9-or-invalid";
    }
    if (!metrics.classes_ok) metrics.failure += " class-mismatch";
    if (pipeline_ms < 0) metrics.failure += " clock-invalid";

    append_run_log();

    if (!first_run) static_cast<void>(fs::remove(wire_path));
    return metrics;
    } catch (const std::bad_alloc&) {
        metrics.failure += " resource-limited=1;exception=bad_alloc";
        metrics.coverage.blocked = fixture_reports_structure_metrics(id);
        append_run_log();
        return metrics;
    } catch (const std::exception& error) {
        metrics.failure += " exception=" + std::string(error.what());
        append_run_log();
        return metrics;
    } catch (...) {
        metrics.failure += " exception=unknown";
        append_run_log();
        return metrics;
    }
}

[[nodiscard]] std::string gate_tsv(const std::vector<GateRow>& rows) {
    std::string output = "fixture\tinput_bytes\twire_bytes\tratio\tsha_match\tcovered_bytes\tcoverage_q24\tatom_bytes\tthreads\trun\tverdict\tlog\n";
    for (const GateRow& row : rows) {
        output += row.fixture + '\t' + row.input_bytes + '\t' + row.wire_bytes + '\t' +
                  row.ratio + '\t' + row.sha_match + '\t' + row.covered_bytes + '\t' +
                  row.coverage_q24 + '\t' + row.atom_bytes + '\t' + row.threads + '\t' +
                  row.run + '\t' + row.verdict + '\t' + row.log + '\n';
    }
    return output;
}

[[nodiscard]] std::string coverage_tsv(const std::vector<std::pair<std::string, Coverage>>& rows) {
    std::string output = "fixture\tcovered_bytes\ttotal_bytes\tcoverage_q24\tstored_atom_bytes\tuncovered_output_bytes\tverdict\n";
    for (const auto& row : rows) {
        if (!row.second.valid) {
            output += row.first + "\t-\t" + std::to_string(row.second.total) +
                      "\t-\t-\t-\t" + verdict_name(false, row.second.blocked) + '\n';
            continue;
        }
        output += row.first + '\t' + std::to_string(row.second.covered) + '\t' +
                  std::to_string(row.second.total) + '\t' +
                  std::to_string(row.second.coverage_q24) + '\t' +
                  std::to_string(row.second.atom_bytes) + '\t' +
                  std::to_string(row.second.uncovered) + '\t' +
                  verdict_name(row.second.covered * 1000u >= row.second.total * 999u,
                               row.second.blocked) + '\n';
    }
    return output;
}

[[nodiscard]] std::string classify_tsv(const std::vector<KATRow>& rows,
                                       const std::vector<std::string>& atom_rows) {
    std::string output = "id\tlength\tsha256\tintended_class\tactual_class\tverdict\n";
    for (const KATRow& row : rows) {
        output += row.id + '\t' + std::to_string(row.bytes) + '\t' + row.sha256 + '\t' +
                  std::to_string(row.intended) + '\t' + std::to_string(row.actual) + '\t' +
                  verdict_name(row.pass) + '\n';
    }
    for (const std::string& row : atom_rows) output += row + '\n';
    return output;
}

[[nodiscard]] std::string component_summary(const fs::path& root) {
    constexpr std::array<std::string_view, 4u> components{"C16", "C17", "C18", "C19"};
    std::string output;
    for (const std::string_view component : components) {
        const fs::path report = root / "REPORT/E6" /
                                (std::string(component) + (component == "C16" ? "-SELECT" :
                                 component == "C17" ? "-CLASSIFY" :
                                 component == "C18" ? "-PLAN" : "-PLUGIN") + "-REPORT.md");
        std::ifstream input(report, std::ios::binary);
        std::string text((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
        std::string pr = "unknown";
        std::string run = "unknown";
        std::string run_url = "unknown";
        std::string status = "unknown (see component report)";
        const auto find_line = [&](std::string_view prefix, std::string& target) {
            const std::size_t start = text.find(prefix);
            if (start == std::string::npos) return false;
            const std::size_t begin = start + prefix.size();
            const std::size_t end = text.find('\n', begin);
            target = text.substr(begin, end == std::string::npos ? std::string::npos : end - begin);
            return true;
        };
        find_line("Pull request URL: ", pr);
        find_line("Authoritative CI run ID: ", run);
        find_line("Authoritative CI run URL: ", run_url);
        if (component == "C16") {
            // The frozen component report predates PR #35's merge; preserve its
            // citation but report the current merged state in the E6-G report.
            status = "PASS; cited green CI; PR #35 merged into h2-gates";
        } else if (component == "C17") {
            status = "PASS; cited green CI; PR #33 merged into h2-gates";
        } else if (component == "C18") {
            status = "PASS; cited green CI; PR #36 merged into h2-gates";
        } else {
            status = "PASS; cited green CI; PR #37 merged into h2-gates";
        }
        output += "| " + std::string(component) + " | [PR](" + pr + ") | [run " + run +
                  "](" + run_url + ") | " + status + " |\n";
    }
    return output;
}

[[nodiscard]] std::vector<std::string> manifest_sources() {
    return {
        ".github/workflows/e6-gate.yml",
        "MARP/SPECS/COMPONENTS/e6-select/E6-GATE-PROMPT.md",
        "SPECS/COMPONENTS/e6-select/SPECS.md",
        "SPECS/SPECS-V2.md",
        "engine/Makefile.e6",
        "engine/src/e6/e6_classify.cpp",
        "engine/src/e6/e6_plan.cpp",
        "engine/src/e6/e6_select.cpp",
        "engine/src/e6/size_boundary.hpp",
        "engine/src/e6/spill_store.cpp",
        "engine/src/e6/spill_store.hpp",
        "engine/src/e6g/c16_cases.cpp",
        "engine/src/e6g/c16_cases.hpp",
        "engine/src/e6g/classify_cases.cpp",
        "engine/src/e6g/classify_cases.hpp",
        "engine/src/e6g/e6g_cases.cpp",
        "engine/src/e6g/e6g_cases.hpp",
        "engine/src/e6g/e6g_gate.cpp",
        "engine/src/e6g/e6g_wire_worker.cpp",
        "engine/src/e6g/ir_transport.cpp",
        "engine/src/e6g/ir_transport.hpp",
        "engine/src/e6g/c18_size_client.cpp",
        "engine/src/e6g/c18_size_client.hpp",
        "engine/src/e6g/c18_size_worker.cpp",
        "engine/tests/e6/e6g_test.cpp",
        "include/mapr/e2/e2_term.hpp",
        "include/mapr/e3/e3_wire.hpp",
        "include/mapr/e4/e4_measure.hpp",
        "include/mapr/e4/e4_segment.hpp",
        "include/mapr/e5/e5_structure.hpp",
        "include/mapr/e6/e6_classify.hpp",
        "include/mapr/e6/e6_plan.hpp",
        "include/mapr/e6/e6_select.hpp",
        "specs_and_reports/v2/corpus/E6/classify.tsv",
        "specs_and_reports/v2/corpus/E6/plan.tsv",
        "specs_and_reports/v2/corpus/E6/select.tsv",
        "specs_and_reports/v2/evidence/C16/SHA256SUMS",
        "specs_and_reports/v2/evidence/C17/SHA256SUMS",
        "specs_and_reports/v2/evidence/C18/SHA256SUMS",
        "specs_and_reports/v2/evidence/C19/SHA256SUMS",
        "specs_and_reports/v2/evidence/E1/SHA256SUMS",
        "specs_and_reports/v2/evidence/E2/SHA256SUMS",
        "specs_and_reports/v2/evidence/E2G/SHA256SUMS",
        "specs_and_reports/v2/evidence/E3/SHA256SUMS",
        "specs_and_reports/v2/evidence/E4/SHA256SUMS",
        "specs_and_reports/v2/evidence/E5/SHA256SUMS",
        "specs_and_reports/v2/evidence/H1/SHA256SUMS",
        "specs_and_reports/v2/evidence/H3/SHA256SUMS",
        "harness/oracle/include/marp/oracle/oracle.hpp",
        "harness/oracle/src/decode.cpp",
        "harness/oracle/src/eval.cpp",
        "harness/src/fixtures.cpp",
        "specs_and_reports/v2/fixtures.tsv"};
}

[[nodiscard]] std::string make_report(const fs::path& source_root,
                                      const std::vector<FixtureInfo>& fixtures,
                                      const std::vector<GateRow>& rows,
                                      const std::vector<std::pair<std::string, Coverage>>& coverage,
                                      const std::vector<KATRow>& kats,
                                      const Coverage* f10_metrics,
                                      bool preconditions_ok,
                                      bool all_rows_pass,
                                      bool plugin_absent,
                                      bool filtered,
                                      std::string_view precondition_note,
                                      std::string_view f12_note,
                                      std::string_view determinism_log,
                                      std::string_view tie_log,
                                      std::string_view classify_log) {
    const auto find_fixture = [&](std::string_view id) -> const FixtureInfo* {
        const auto found = std::find_if(fixtures.begin(), fixtures.end(),
            [&](const FixtureInfo& fixture) { return fixture.id == id; });
        return found == fixtures.end() ? nullptr : &*found;
    };
    const FixtureInfo* f11 = find_fixture("F11");
    const FixtureInfo* f12 = find_fixture("F12");
    std::string output = "# E6-G SELECT Gate Report\n\n";
    output += "## 1. Environment and authority\n\n";
    output += "Environment: C++20; strict -O2 -Wall -Wextra -Werror -Wconversion -Wshadow -Wdouble-promotion -Wformat=2; Linux; gzip stream pinned by SHA-256\n";
    output += "Base branch: h2-gates\n";
    output += "Implementation commit SHA: pending substantive E6-G commit\n";
    output += "Authoritative E6-G CI run ID: pending; see latest green `MARP E6-G SELECT CI` on the open PR\n";
    output += "Pull request URL: pending\n";
    output += "Status: E6-G BLOCKED until every required row passes in authoritative CI and the PR is open.\n\n";
    output += "The local gate does not claim PASS. CI and the open PR are part of the acceptance condition.\n\n";
    output += "## 2. Preconditions and component state\n\n";
    output += "Precondition result: " + std::string(preconditions_ok ? "PASS" : "BLOCKED/FAIL") +
              " — " + std::string(precondition_note) + ".\n\n";
    output += "Component records (inherited frozen evidence):\n\n";
    output += "| component | PR | cited CI run | status |\n|---|---|---:|---|\n";
    output += component_summary(source_root);
    output += "\nThe cited component PRs (#35, #33, #36, #37) are merged into `h2-gates`; C16's inherited report text saying its PR was open predates that merge. The table preserves the component reports' original green-run citations.\n\n";
    output += "E0-G through E5-G evidence tables and all listed component manifests are re-hashed by the gate. The E6 component links no E3 encode/decode/validate symbols and no E7. The gate uses E3 wire operations only in the separate harness worker. No plugin is loaded, registered, implemented, or linked.\n\n";
    output += "## 3. Fixture identities\n\n";
    output += "The gate reads bytes only; F11/F12 paths and identities are registered below. No file name, extension, or media type influences fixture handling, and no media-type coverage is claimed.\n\n";
    output += "| id | bytes | SHA-256 | construction / registration |\n|---|---:|---|---|\n";
    for (const FixtureInfo& fixture : fixtures) {
        output += "| `" + fixture.id + "` | " + std::to_string(fixture.bytes) + " | `" +
                  fixture.sha256 + "` | `" + fixture.construction +
                  (fixture.path.empty() || fixture.path == "-" ? "" : ";path=" + fixture.path) + "` |\n";
    }
    output += "\nF12 registration detail: `" + std::string(f12_note) + "`.\n\n";
    output += "F08 is generated to the E6 normative shape: a deterministic 4 KiB base repeated into 1 MiB units, with one mutation in each MiB. The legacy H1 fixture generator instead has a 256-byte leaf and 65,536-byte repeated grammar block; that H1 source/report remains frozen and is not silently represented as E6 F08. The E6 gate uses the more specific E6 specification (§12.3), and records the exact F08 construction and digest above.\n\n";
    if (f11 != nullptr) {
        const bool f11_external =
            f11->construction.find("option=--real") != std::string::npos;
        output += "F11 source: `" + f11->path + "`, " + std::to_string(f11->bytes) +
                  " bytes, SHA-256 `" + f11->sha256 + "` (" +
                  (f11_external ? "operator-supplied opaque bytes" :
                                  "committed opaque `.mapr` bytes") + ").\n";
    } else {
        output += "F11 source: missing; its row is BLOCKED.\n";
    }
    if (f12 != nullptr && f12->construction.find("option=--coded") != std::string::npos) {
        output += "F12 source: operator-supplied opaque bytes at `" + f12->path + "`, " +
                  std::to_string(f12->bytes) + " bytes, SHA-256 `" + f12->sha256 +
                  "`. The canonical evidence-path copy is byte-identical; it makes no file-type claim.\n\n";
    } else if (f12 != nullptr) {
        output += "F12 source: committed deterministic gzip bytes at `" + f12->path + "`, " +
                  std::to_string(f12->bytes) + " bytes, SHA-256 `" + f12->sha256 +
                  "`; gzip `-9 -n -c` over the first 1 MiB of F10, with the input digest and compressor version recorded above.\n\n";
    } else {
        output += "F12 source: missing; its row is BLOCKED.\n\n";
    }
    output += "## 4. Integrated run results\n\n";
    output += "Gate rows emitted: " + std::to_string(rows.size()) + "; all emitted rows PASS: " +
              std::string(all_rows_pass ? "yes" : "no") + "; explicit fixture filter: " +
              std::string(filtered ? "yes (therefore BLOCKED)" : "no") + ".\n\n";
    output += "The gate executes C18's frozen `run_checked` pipeline with effort 5 and its effort-derived C16 search budget, then encodes four times per fixture at threads `1,1,4,4`. It applies no gate-only discovery or selection budget override. Every candidate alternative is still re-verified, and the final term must denote the full source. The gate compares every wire byte-for-byte, decodes each with E3, compares decoded bytes and SHA-256 to the random-access source, and invokes the independent H3 oracle with the pinned source digest. Exact wall time and peak RSS are printed to the authoritative CI log as report-only `RESOURCE` rows; resource-limited rows remain BLOCKED and never count as PASS.\n\n";
    output += "| fixture | input bytes | wire bytes | threads/run | verdict |\n|---|---:|---:|---|---|\n";
    for (const GateRow& row : rows) {
        if (row.fixture.find(':') != std::string::npos || row.fixture.starts_with("check.")) continue;
        output += "| `" + row.fixture + "` | " + row.input_bytes + " | " + row.wire_bytes +
                  " | " + row.threads + "/" + row.run + " | " + row.verdict + " |\n";
    }
    output += "\nF10 ratio is compared exactly as `wire_bytes*1000 <= input_bytes*1005`. F02/F03 are bounded to 1 MiB wire and F04 to 8 MiB. F02–F08 use the interval-union structural metric from E6 §4.5. For each such fixture the gate also reconstructs the canonical `Ir` from the first E3 wire using a 64 MiB arena and measures coverage on that decoded term; later runs reuse the measurement only after byte-identical wire comparison. F10 structural metrics are measured on its canonical in-memory term and are report-only, not an acceptance threshold. E3 `decode_stream` and the independent H3 oracle validate every run.\n\n";
    output += "### Structural coverage\n\n| fixture | covered | total | coverage_q24 | stored atom bytes | uncovered | verdict |\n|---|---:|---:|---:|---:|---:|---|\n";
    if (f10_metrics != nullptr && f10_metrics->valid) {
        const Coverage& row = *f10_metrics;
        output += "| `F10 (report-only)` | " + std::to_string(row.covered) + " | " +
                  std::to_string(row.total) + " | " + std::to_string(row.coverage_q24) +
                  " | " + std::to_string(row.atom_bytes) + " | " +
                  std::to_string(row.uncovered) + " | REPORT-ONLY |\n";
    }
    for (const auto& row : coverage) {
        if (!row.second.valid) {
            output += "| `" + row.first + "` | - | " + std::to_string(row.second.total) +
                      " | - | - | - | " + verdict_name(false, row.second.blocked) + " |\n";
            continue;
        }
        output += "| `" + row.first + "` | " + std::to_string(row.second.covered) + " | " +
                  std::to_string(row.second.total) + " | " +
                  std::to_string(row.second.coverage_q24) + " | " +
                  std::to_string(row.second.atom_bytes) + " | " +
                  std::to_string(row.second.uncovered) + " | " +
                  verdict_name(row.second.covered * 1000u >= row.second.total * 999u,
                               row.second.blocked) + " |\n";
    }
    output += "\n### Classification KATs\n\n| KAT | bytes | SHA-256 | intended | actual | verdict |\n|---|---:|---|---:|---:|---|\n";
    for (const KATRow& row : kats) {
        output += "| `" + row.id + "` | " + std::to_string(row.bytes) + " | `" +
                  row.sha256 + "` | " + std::to_string(row.intended) + " | " +
                  std::to_string(row.actual) + " | " + verdict_name(row.pass) + " |\n";
    }
    output += "\nCorrupted candidate abort, amended LFSR tie-break, classifier KATs/final atoms, and plugin absence are emitted as dedicated gate rows and deterministic logs.\n\n";
    output += "## 5. Decisions and boundaries\n\n";
    output += "- The gate consumes `marp::v2::run`, `select_checked`, and `classify_atom`; it does not replace C16, C17, C18, or C19.\n";
    output += "- The C16 amended tie tuple is rechecked in both input orders; the LFSR pair resolves at `lfsr_init` (`1 < 257`), not the unreachable wire-byte component.\n";
    output += "- Discovery uses the unchanged C18 frontier selection: the finest exact E4 tree frontier with at most 64 nodes, or the leaf partition when it already fits. The integrated gate does not modify the frontier or E5 discovery semantics.\n";
    output += "- Corrupted candidate: C16's frozen case is marked verified but denotes different bytes; the checked selector must return `Invalid` with no root.\n";
    output += "- F08 follows the E6 normative 4 KiB → 1 MiB description. The older H1 registry discrepancy is disclosed above; no H1 source or evidence was edited.\n";
    output += "- Provisional classes are not used as final evidence; final atom labels are recomputed through C17 and compared to stored labels twice.\n";
    output += "- Selector cost follows the frozen C16 formula, including the normative atom-payload double count; it is an estimate, not a wire-size claim.\n";
    output += "- The gate does not link E7. E6's only E3 size path is the frozen C16/C18 process boundary; the separate harness worker owns E3 encode/decode.\n";
    output += "- The temporary wire strategy retains one reference wire per fixture, streams later wire comparisons, and removes run-specific wires and decoded outputs.\n\n";
    output += "## 6. Evidence and verdict\n\n";
    output += "Gate TSV, corpus identities, coverage table, logs, and SHA256SUMS are produced by `e6g_gate`; inherited `classify.tsv`, `select.tsv`, and `plan.tsv` are only read and hashed. `--verify` re-hashes the committed E6 manifest. CI regenerates into a separate root and byte-diffs all E6 outputs.\n\n";
    output += "Plugin-symbol check: " + std::string(plugin_absent ? "PASS" : "FAIL") +
              ". Component preconditions: " + std::string(preconditions_ok ? "PASS" : "BLOCKED/FAIL") +
              ". Gate-row execution: " + std::string(all_rows_pass ? "PASS" : "BLOCKED/FAIL") + ".\n\n";
    output += "**Verdict: E6-G BLOCKED pending complete, authoritative green CI evidence and an open PR against `h2-gates`.**\n";
    (void)determinism_log;
    (void)tie_log;
    (void)classify_log;
    return output;
}

[[nodiscard]] bool write_manifest(const fs::path& source_root,
                                  const fs::path& output_root) {
    std::vector<std::string> paths = manifest_sources();
    constexpr std::array<std::string_view, 9u> generated{
        "specs_and_reports/v2/gates/E6-G.tsv",
        "specs_and_reports/v2/logs/E6-G.log",
        "specs_and_reports/v2/logs/E6-G-determinism.log",
        "specs_and_reports/v2/logs/E6-G-tiebreak.log",
        "specs_and_reports/v2/logs/E6-G-classify.log",
        "specs_and_reports/v2/corpus/E6/corpus.tsv",
        "specs_and_reports/v2/corpus/E6/coverage.tsv",
        "REPORT/E6/E6-GATE-REPORT.md",
        "specs_and_reports/v2/corpus/E6/real/F12.zlib"};
    for (const std::string_view path : generated) paths.emplace_back(path);
    std::sort(paths.begin(), paths.end());
    paths.erase(std::unique(paths.begin(), paths.end()), paths.end());
    std::string manifest;
    for (const std::string& relative : paths) {
        const bool generated_path = relative.rfind("specs_and_reports/v2/gates/E6-G", 0u) == 0u ||
            relative.rfind("specs_and_reports/v2/logs/E6-G", 0u) == 0u ||
            relative.rfind("specs_and_reports/v2/corpus/E6/corpus.tsv", 0u) == 0u ||
            relative.rfind("specs_and_reports/v2/corpus/E6/coverage.tsv", 0u) == 0u ||
            relative == "specs_and_reports/v2/corpus/E6/real/F12.zlib" ||
            relative == "REPORT/E6/E6-GATE-REPORT.md";
        const fs::path file = (generated_path ? output_root : source_root) / relative;
        const std::string digest = sha256_file(file);
        if (digest.empty()) return false;
        manifest += digest + "  " + relative + '\n';
    }
    return write_text(output_root / "specs_and_reports/v2/evidence/E6/SHA256SUMS", manifest);
}

[[nodiscard]] bool verify_e6_manifest(const fs::path& root) {
    std::ifstream manifest(root / "specs_and_reports/v2/evidence/E6/SHA256SUMS");
    if (!manifest) return false;
    std::vector<std::string> expected = manifest_sources();
    constexpr std::array<std::string_view, 9u> generated{
        "specs_and_reports/v2/gates/E6-G.tsv",
        "specs_and_reports/v2/logs/E6-G.log",
        "specs_and_reports/v2/logs/E6-G-determinism.log",
        "specs_and_reports/v2/logs/E6-G-tiebreak.log",
        "specs_and_reports/v2/logs/E6-G-classify.log",
        "specs_and_reports/v2/corpus/E6/corpus.tsv",
        "specs_and_reports/v2/corpus/E6/coverage.tsv",
        "REPORT/E6/E6-GATE-REPORT.md",
        "specs_and_reports/v2/corpus/E6/real/F12.zlib"};
    for (const std::string_view path : generated) expected.emplace_back(path);
    std::sort(expected.begin(), expected.end());
    expected.erase(std::unique(expected.begin(), expected.end()), expected.end());
    std::string line;
    std::size_t index = 0u;
    while (std::getline(manifest, line)) {
        if (line.size() < 67u || line.substr(64u, 2u) != "  " || index >= expected.size()) return false;
        const std::string digest = line.substr(0u, 64u);
        const std::string relative = line.substr(66u);
        if (relative != expected[index] || sha256_file(root / relative) != digest) return false;
        ++index;
    }
    return manifest.eof() && index == expected.size();
}

[[nodiscard]] std::string join_fixture_ids(const std::vector<std::string>& ids) {
    std::string result;
    for (const std::string& id : ids) {
        if (!result.empty()) result += ',';
        result += id;
    }
    return result;
}

[[nodiscard]] bool write_special_checks(const fs::path& root,
                                        std::vector<GateRow>& rows,
                                        std::string& tie_log) {
    bool all_pass = true;
    const std::vector<e6g::SelectCase> cases = e6g::make_select_cases();
    const auto find_case = [&](std::string_view id) -> const e6g::SelectCase* {
        const auto found = std::find_if(cases.begin(), cases.end(), [&](const auto& item) {
            return item.id == id;
        });
        return found == cases.end() ? nullptr : &*found;
    };
    const e6g::SelectCase* corrupted = find_case("corrupted-candidate-aborts");
    bool corruption_pass = false;
    std::string corruption_detail = "case-missing";
    if (corrupted != nullptr && !corrupted->tree.empty()) {
        SpanSource source(std::span<const u8>(corrupted->source));
        const auto provenance_result = provenance(source, Policy{5u});
        if (provenance_result.ok()) {
            const SelectionInput input{corrupted->candidates, corrupted->tree,
                                       provenance_result.value(), Policy{5u}, &source};
            const auto selected = select_checked(input);
            corruption_pass = !selected.ok() && selected.code() == MeasureCode::Invalid;
            corruption_detail = "select=" + measure_code(selected.code()) +
                                ";root_present=" + (selected.ok() ? "1" : "0");
        } else {
            corruption_detail = "provenance=" + measure_code(provenance_result.code());
        }
    }
    GateRow corruption_row;
    corruption_row.fixture = "check.corrupted-candidate-aborts";
    corruption_row.input_bytes = corrupted == nullptr ? "0" : std::to_string(corrupted->source.size());
    corruption_row.threads = "serial";
    corruption_row.run = "1";
    corruption_row.verdict = verdict_name(corruption_pass);
    corruption_row.log = "logs/E6-G-tiebreak.log#corrupted-candidate";
    rows.push_back(corruption_row);
    all_pass = all_pass && corruption_pass;

    const e6g::SelectCase* forward = find_case("lfsr-tie-forward");
    const e6g::SelectCase* reverse = find_case("lfsr-tie-reverse");
    bool tie_pass = false;
    std::string tie_details = "tie-case-missing";
    if (forward != nullptr && reverse != nullptr &&
        forward->source == reverse->source && forward->candidates.items.size() == 2u &&
        reverse->candidates.items.size() == 2u) {
        SpanSource source(std::span<const u8>(forward->source));
        const auto identity = provenance(source, Policy{5u});
        const auto cost_one = estimate_bits_checked(forward->candidates.items[0].fragment);
        const auto cost_two = estimate_bits_checked(forward->candidates.items[1].fragment);
        tie_details = "order=kind,argc,canonical_child_ids,a,b,morph,predictor_id,morph_k,lfsr_conn,lfsr_init,affine_start,affine_step,predictor_param,wire_bytes\n";
        tie_details += "cost_init_1=" + (cost_one.ok() ? cost_one.value().to_decimal() : "error") + '\n';
        tie_details += "cost_init_257=" + (cost_two.ok() ? cost_two.value().to_decimal() : "error") + '\n';
        if (identity.ok()) {
            const SelectionInput input_forward{forward->candidates, forward->tree,
                                               identity.value(), Policy{5u}, &source};
            const SelectionInput input_reverse{reverse->candidates, reverse->tree,
                                               identity.value(), Policy{5u}, &source};
            const auto selected_forward = select_checked(input_forward);
            const auto selected_reverse = select_checked(input_reverse);
            const bool has_roots = selected_forward.ok() && selected_reverse.ok() &&
                selected_forward.value().root < selected_forward.value().nodes.size() &&
                selected_reverse.value().root < selected_reverse.value().nodes.size();
            u64 init_forward = 0u;
            u64 init_reverse = 0u;
            bool roots_are_lfsr = false;
            if (has_roots) {
                const Node& forward_root =
                    selected_forward.value().nodes[selected_forward.value().root];
                const Node& reverse_root =
                    selected_reverse.value().nodes[selected_reverse.value().root];
                roots_are_lfsr = forward_root.kind == Kind::Lfsr &&
                                 reverse_root.kind == Kind::Lfsr;
                init_forward = forward_root.lfsr_init;
                init_reverse = reverse_root.lfsr_init;
            }
            tie_pass = cost_one.ok() && cost_two.ok() &&
                       cost_one.value() == cost_two.value() && has_roots && roots_are_lfsr &&
                       init_forward == 1u && init_reverse == 1u;
            tie_details += "forward=1,257;winner_init=" + std::to_string(init_forward) + '\n';
            tie_details += "reverse=257,1;winner_init=" + std::to_string(init_reverse) + '\n';
        } else {
            tie_details += "provenance=" + measure_code(identity.code()) + '\n';
        }
        tie_details += "resolution=lfsr_init(1<257);wire_byte_fallback=unreachable\n";
        tie_details += "verdict=" + verdict_name(tie_pass) + '\n';
    }
    GateRow tie_row;
    tie_row.fixture = "check.amended-tie-break";
    tie_row.threads = "serial";
    tie_row.run = "forward+reverse";
    tie_row.verdict = verdict_name(tie_pass);
    tie_row.log = "logs/E6-G-tiebreak.log#lfsr-init-1-vs-257";
    rows.push_back(tie_row);
    tie_log = "corrupted_candidate=" + corruption_detail + "\n" + tie_details;
    all_pass = all_pass && tie_pass;

    (void)root;
    return all_pass;
}

[[nodiscard]] bool generate_gate(const Arguments& args) {
    const fs::path source_root = args.root;
    const fs::path output_root = args.out_root;
    TempDirectory temp;
    std::string f12_note;
    const bool f12_generated = generate_f12(source_root, output_root, args.coded_path,
                                             temp.path(), f12_note);

    std::string precondition_reason;
    const bool preconditions_ok = verify_component_preconditions(source_root, precondition_reason) &&
                                  f12_generated;
    if (!f12_generated) precondition_reason = "F12 generation: " + precondition_reason;
    if (args.fixture_filter.empty()) {
        std::cout << "E6-G fixture identities=F00-F10,F11,F12,F15; plugins=disabled\n";
    } else {
        std::cout << "E6-G filtered local probe=" << args.fixture_filter
                  << "; full gate verdict is BLOCKED\n";
    }

    FixtureOptions fixture_options;
    fixture_options.root = source_root;
    fixture_options.real_path = args.real_path;
    fixture_options.coded_path = args.coded_path.empty()
        ? (output_root / "specs_and_reports/v2/corpus/E6/real/F12.zlib")
        : args.coded_path;
    fixture_options.real_is_external = !args.real_path.empty();
    fixture_options.coded_is_external = !args.coded_path.empty();

    std::vector<std::string> identities_to_hash;
    if (args.fixture_filter.empty()) identities_to_hash = e6g::fixture_ids();
    else {
        identities_to_hash.push_back(args.fixture_filter);
        if (args.fixture_filter != "F11" && args.fixture_filter != "F12") {
            identities_to_hash.push_back("F11");
            identities_to_hash.push_back("F12");
        }
    }
    std::vector<FixtureInfo> fixtures;
    std::vector<GateRow> rows;
    std::vector<std::pair<std::string, Coverage>> coverage_rows;
    std::optional<Coverage> f10_metrics;
    std::vector<std::string> atom_class_rows;
    bool identity_ok = true;
    for (const std::string& id : identities_to_hash) {
        const auto identified = e6g::identify_fixture(id, fixture_options);
        if (!identified.ok()) {
            identity_ok = false;
            std::cerr << "fixture identity failed: " << id << " code="
                      << measure_code(identified.code()) << '\n';
            GateRow row;
            row.fixture = id + ":identity";
            row.verdict = identified.code() == MeasureCode::Io || identified.code() == MeasureCode::Limit
                              ? "BLOCKED" : "FAIL";
            row.log = "logs/E6-G.log#fixture-identity";
            rows.push_back(std::move(row));
            continue;
        }
        fixtures.push_back(identified.value());
    }
    if (!identity_ok) precondition_reason += "; fixture identity missing or mismatched";

    const bool plugin_absent = component_binary_has_no_plugin(
        source_root / "engine/bin/e6g_gate");
    std::vector<KATRow> kat_rows;
    std::string classify_log;
    const bool kats_ok = verify_kats(source_root, kat_rows, classify_log);
    for (const KATRow& row : kat_rows) {
        GateRow gate_row;
        gate_row.fixture = "check.classify." + row.id;
        gate_row.input_bytes = std::to_string(row.bytes);
        gate_row.sha_match = row.pass ? "1" : "0";
        gate_row.threads = "serial";
        gate_row.run = "KAT";
        gate_row.verdict = verdict_name(row.pass);
        gate_row.log = "logs/E6-G-classify.log#" + row.id;
        rows.push_back(std::move(gate_row));
    }
    GateRow plugin_row;
    plugin_row.fixture = "check.plugin-absence";
    plugin_row.threads = "default";
    plugin_row.run = "link-and-symbols";
    plugin_row.verdict = verdict_name(plugin_absent);
    plugin_row.log = "logs/E6-G.log#plugin-absence";
    rows.push_back(std::move(plugin_row));

    std::string tie_log;
    bool special_checks_ok = write_special_checks(output_root, rows, tie_log);

    const fs::path worker = source_root / "engine/bin/e6g_wire_worker";
    const fs::path oracle = source_root / "engine/bin/mapr_oracle";
    bool fixture_rows_pass = true;
    std::string determinism_log = "fixture\tthreads\trun\tpipeline\tinput_bytes\twire_bytes\tinput_sha256\tcovered\tatom_bytes\te3_exact\th3_exact\tdeterministic\tverdict\treason\n";
    std::vector<std::string> run_fixture_ids;
    for (const std::string& id : e6g::fixture_ids()) {
        if (args.fixture_filter.empty() || args.fixture_filter == id) run_fixture_ids.push_back(id);
    }
    for (const std::string& id : run_fixture_ids) {
        const auto info_it = std::find_if(fixtures.begin(), fixtures.end(), [&](const FixtureInfo& info) {
            return info.id == id;
        });
        if (info_it == fixtures.end()) {
            fixture_rows_pass = false;
            continue;
        }
        const FixtureInfo& identity = *info_it;
        const fs::path ref_wire = temp.path() / (id + "-reference.wire");
        std::optional<Coverage> fixture_coverage;
        std::array<RunMetrics, 4u> metrics{};
        constexpr std::array<u32, 4u> thread_counts{1u, 1u, 4u, 4u};
        for (unsigned index = 0u; index < 4u; ++index) {
            RunMetrics measured = run_fixture_once(id, identity, fixture_options, worker,
                oracle, temp.path(), thread_counts[index], index + 1u, ref_wire, index == 0u,
                fixture_coverage.has_value() ? &*fixture_coverage : nullptr, determinism_log);
            if (index == 0u && measured.coverage.valid) {
                if (id == "F10") f10_metrics = measured.coverage;
                else fixture_coverage = measured.coverage;
            }
            metrics[index] = measured;
            atom_class_rows.insert(atom_class_rows.end(), measured.final_atom_rows.begin(),
                                   measured.final_atom_rows.end());
            GateRow row;
            row.fixture = id;
            row.input_bytes = std::to_string(identity.bytes);
            row.wire_bytes = measured.wire_ok ? std::to_string(measured.wire_bytes) : "-";
            row.ratio = measured.wire_ok ? ratio_text(measured.wire_bytes, identity.bytes) : "-";
            row.sha_match = measured.e3_exact && measured.h3_exact ? "1" : "0";
            if (measured.coverage.valid) {
                row.covered_bytes = std::to_string(measured.coverage.covered);
                row.coverage_q24 = std::to_string(measured.coverage.coverage_q24);
                row.atom_bytes = std::to_string(measured.coverage.atom_bytes);
            }
            row.threads = std::to_string(thread_counts[index]);
            row.run = std::to_string(index + 1u);
            const bool run_pass = measured.pipeline_ok && measured.wire_ok && measured.e3_exact &&
                                  measured.h3_exact && measured.deterministic && measured.bounds_ok &&
                                  measured.classes_ok &&
                                  ((id < "F02" || id > "F08") || measured.coverage_ok);
            row.verdict = verdict_name(run_pass, resource_limited(measured));
            row.log = run_log_path(id, thread_counts[index], index + 1u);
            if (!measured.failure.empty()) row.log += ";reason=" + measured.failure;
            rows.push_back(row);
            fixture_rows_pass = fixture_rows_pass && run_pass;
        }
        const bool four_identical = metrics[0].wire_ok && metrics[1].wire_ok &&
            metrics[2].wire_ok && metrics[3].wire_ok && metrics[1].deterministic &&
            metrics[2].deterministic && metrics[3].deterministic;
        GateRow identity_row;
        identity_row.fixture = id + ":four-wire-identity";
        identity_row.input_bytes = std::to_string(identity.bytes);
        identity_row.sha_match = four_identical ? "1" : "0";
        identity_row.threads = "1,1,4,4";
        identity_row.run = "all";
        const bool resource_blocked = std::any_of(metrics.begin(), metrics.end(),
            [](const RunMetrics& run_metrics) { return resource_limited(run_metrics); });
        identity_row.verdict = verdict_name(four_identical, resource_blocked);
        identity_row.log = "logs/E6-G-determinism.log#" + id;
        rows.push_back(std::move(identity_row));
        fixture_rows_pass = fixture_rows_pass && four_identical;
        if (fixture_coverage.has_value()) coverage_rows.emplace_back(id, *fixture_coverage);
        static_cast<void>(fs::remove(ref_wire));
    }

    constexpr std::array<std::pair<std::string_view, u64>, 7u> coverage_fixtures{{
        {"F02", kGiB}, {"F03", kGiB}, {"F04", 4u * kGiB},
        {"F05", 256u * kMiB}, {"F06", kGiB}, {"F07", kGiB}, {"F08", kGiB}}};
    for (const auto& [id, bytes] : coverage_fixtures) {
        const auto recorded = std::find_if(coverage_rows.begin(), coverage_rows.end(),
            [&](const auto& row) { return row.first == id; });
        if (recorded != coverage_rows.end()) continue;
        Coverage missing;
        missing.total = bytes;
        missing.blocked = !args.fixture_filter.empty() ||
            std::any_of(rows.begin(), rows.end(), [&](const GateRow& row) {
            return (row.fixture == id || row.fixture == std::string(id) + ":identity") &&
                   row.verdict == "BLOCKED";
        });
        coverage_rows.emplace_back(std::string(id), missing);
    }

    if (!kats_ok || !plugin_absent || !special_checks_ok) fixture_rows_pass = false;
    if (!preconditions_ok || !identity_ok || !f12_generated || !args.fixture_filter.empty()) {
        fixture_rows_pass = false;
        GateRow precondition_row;
        precondition_row.fixture = "check.preconditions";
        precondition_row.verdict = args.fixture_filter.empty() ? "BLOCKED" : "BLOCKED";
        precondition_row.log = "logs/E6-G.log#preconditions;" + precondition_reason;
        rows.push_back(std::move(precondition_row));
    }

    std::string e6_log = "MARP2-E6 integrated gate; effort=5; threads=1,1,4,4; memory_cap=67108864; C16_budget=effort-5-default\n";
    e6_log += "preconditions=" + std::string(preconditions_ok ? "PASS" : "BLOCKED") +
              ";reason=" + precondition_reason + '\n';
    e6_log += "f12=" + f12_note + '\n';
    e6_log += "fixture_ids=" + join_fixture_ids(run_fixture_ids) + '\n';
    e6_log += "plugins=disabled; no plugin code linked or loaded\n";
    e6_log += "corrupted_candidate=" + std::string(special_checks_ok ? "PASS" : "FAIL") + '\n';
    e6_log += "classifier_kats=" + std::string(kats_ok ? "PASS" : "FAIL") + '\n';
    e6_log += "all_four_wire_roundtrips=" + std::string(fixture_rows_pass ? "PASS" : "BLOCKED/FAIL") + '\n';
    e6_log += "resource_measurements=stdout-only-report-rows\n";
    const std::string tsv_text = gate_tsv(rows);
    const std::string coverage_text = coverage_tsv(coverage_rows);
    const std::string classify_text = classify_tsv(kat_rows, atom_class_rows);
    const std::string report = make_report(source_root, fixtures, rows, coverage_rows, kat_rows,
        f10_metrics.has_value() ? &*f10_metrics : nullptr,
        preconditions_ok, fixture_rows_pass, plugin_absent, !args.fixture_filter.empty(),
        precondition_reason, f12_note, determinism_log, tie_log, classify_log);

    const bool artifacts_ok =
        write_text(output_root / "specs_and_reports/v2/gates/E6-G.tsv", tsv_text) &&
        write_text(output_root / "specs_and_reports/v2/logs/E6-G.log", e6_log) &&
        write_text(output_root / "specs_and_reports/v2/logs/E6-G-determinism.log", determinism_log) &&
        write_text(output_root / "specs_and_reports/v2/logs/E6-G-tiebreak.log", tie_log) &&
        write_text(output_root / "specs_and_reports/v2/logs/E6-G-classify.log", classify_log +
            "\nfinal_atom_rows\n" + classify_text) &&
        write_text(output_root / "specs_and_reports/v2/corpus/E6/corpus.tsv",
                   fixture_corpus_text(fixtures, f12_note)) &&
        write_text(output_root / "specs_and_reports/v2/corpus/E6/coverage.tsv", coverage_text) &&
        write_text(output_root / "REPORT/E6/E6-GATE-REPORT.md", report);
    if (!artifacts_ok) {
        std::cerr << "E6-G could not write required evidence artifacts\n";
        return false;
    }
    if (!write_manifest(source_root, output_root)) {
        std::cerr << "E6-G could not write SHA256SUMS\n";
        return false;
    }
    std::cout << "E6-G rows=" << rows.size() << " preconditions="
              << (preconditions_ok ? "PASS" : "BLOCKED") << " local_rows="
              << (fixture_rows_pass ? "PASS" : "BLOCKED/FAIL")
              << " verdict=BLOCKED-until-authoritative-CI-and-open-PR\n";
    return fixture_rows_pass;
}

}  // namespace

int main(int argc, char** argv) {
    Arguments args;
    if (!parse_arguments(argc, argv, args)) {
        std::cerr << "usage: e6g_gate [--root PATH] [--out-root PATH] [--real PATH] "
                     "[--coded PATH] [--fixture F00] [--verify]\n";
        return 2;
    }
    if (args.verify) {
        std::string reason;
        const bool components_ok = verify_component_preconditions(args.root, reason);
        const bool e6_ok = verify_e6_manifest(args.root);
        if (!components_ok || !e6_ok) {
            std::cerr << "E6-G verify FAIL components=" << (components_ok ? "PASS" : reason)
                      << " e6_manifest=" << (e6_ok ? "PASS" : "FAIL") << '\n';
            return 1;
        }
        std::cout << "E6-G verify PASS; component manifests and E6 SHA256SUMS valid\n";
        return 0;
    }
    try {
        return generate_gate(args) ? 0 : 1;
    } catch (const std::bad_alloc&) {
        std::cerr << "E6-G BLOCKED: allocation limit reached\n";
        return 2;
    } catch (const std::exception& error) {
        std::cerr << "E6-G FAIL: " << error.what() << '\n';
        return 1;
    }
}
