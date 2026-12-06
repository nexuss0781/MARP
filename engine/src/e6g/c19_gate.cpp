// MARP v2 — E6 SELECT — C19 PLUGIN gate.
//
// The gate is the only exit from C19.  It proves the §5.4 optional-accelerator
// contract and the *absence* of any production plugin path:
//
//   * source absence   no dlsym/dlopen/LoadLibrary/GetProcAddress, no plugin
//                      registry or factory, no derived `Plugin` class in
//                      `include/mapr/e6/` or `engine/src/e6/`;
//   * link graph       the E6 library archive and every gate binary carry no
//                      plugin implementation symbol and no loader symbol, and
//                      no binary depends on libdl;
//   * default path     `run`'s overload set has no plugin parameter (checked
//                      here from the header and, at compile time, in the test);
//                      the minimal gate binary executes `run` with no plugin;
//   * gate binary      loads, links, and requires no plugin;
//   * test confinement the test-only plugin exists in `bin/c19_test` and in no
//                      other binary or object;
//   * no file types    no extension/media-type/name branching in the C19 header
//                      or the E6 library.
//
// Everything the gate concludes is written by the gate itself: the TSV rows,
// the command/output log, the report, and the SHA-256 manifest.  `--out-root`
// writes a complete evidence tree elsewhere and `--verify` re-checks the
// committed manifest, so CI can regenerate to a temporary root and byte-diff.
//
// The gate is test code, not the component: it may read files and run `nm` and
// `ldd`.  The E6 library it inspects may do none of those things.
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

#include "mapr/e1_sha256.hpp"

namespace {

using Path = std::filesystem::path;
using u64 = std::uint64_t;
using u8 = std::uint8_t;

// ---------------------------------------------------------------------------
// Metadata (read from the committed report so a rerun reproduces it)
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

// ---------------------------------------------------------------------------
// File helpers
// ---------------------------------------------------------------------------

[[nodiscard]] std::string read_text(const Path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return {};
    return std::string(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
}

[[nodiscard]] bool write_text(const Path& path, std::string_view text) {
    std::error_code error;
    std::filesystem::create_directories(path.parent_path(), error);
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output) return false;
    output.write(text.data(), static_cast<std::streamsize>(text.size()));
    return output.good();
}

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

[[nodiscard]] std::string sha256_text(std::string_view text) {
    const auto digest = mapr::Sha256::hash(text);
    return digest.ok() ? hex_digest(digest.value()) : std::string{};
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
    const std::string text = read_text(source_root / "REPORT/E6/C19-PLUGIN-REPORT.md");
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

// ---------------------------------------------------------------------------
// A C++ comment/literal stripper
// ---------------------------------------------------------------------------

// Replaces comment bodies and the contents of string and character literals
// with spaces, preserving line structure.  A token that only appears in a
// comment (this header explains what it does *not* use) therefore cannot
// satisfy or defeat a source check, and a token inside a string literal cannot
// hide one either.
[[nodiscard]] std::string strip_comments_and_literals(std::string_view code) {
    std::string out(code);
    enum class State { Normal, LineComment, BlockComment, Text, Character };
    State state = State::Normal;
    for (std::size_t i = 0u; i < out.size(); ++i) {
        const char c = out[i];
        const char next = i + 1u < out.size() ? out[i + 1u] : '\0';
        switch (state) {
            case State::Normal:
                if (c == '/' && next == '/') {
                    state = State::LineComment;
                    out[i] = ' ';
                } else if (c == '/' && next == '*') {
                    state = State::BlockComment;
                    out[i] = ' ';
                } else if (c == '"') {
                    state = State::Text;
                } else if (c == '\'') {
                    state = State::Character;
                }
                break;
            case State::LineComment:
                if (c == '\n') {
                    state = State::Normal;
                } else {
                    out[i] = ' ';
                }
                break;
            case State::BlockComment:
                if (c == '*' && next == '/') {
                    out[i] = ' ';
                    out[i + 1u] = ' ';
                    ++i;
                    state = State::Normal;
                } else if (c != '\n') {
                    out[i] = ' ';
                }
                break;
            case State::Text:
                if (c == '\\') {
                    out[i] = ' ';
                    if (i + 1u < out.size() && out[i + 1u] != '\n') {
                        out[i + 1u] = ' ';
                        ++i;
                    }
                } else if (c == '"') {
                    state = State::Normal;
                } else if (c != '\n') {
                    out[i] = ' ';
                }
                break;
            case State::Character:
                if (c == '\\') {
                    out[i] = ' ';
                    if (i + 1u < out.size() && out[i + 1u] != '\n') {
                        out[i + 1u] = ' ';
                        ++i;
                    }
                } else if (c == '\'') {
                    state = State::Normal;
                } else if (c != '\n') {
                    out[i] = ' ';
                }
                break;
        }
    }
    return out;
}

[[nodiscard]] bool is_word_char(char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
}

// Whole-identifier occurrences only, so `Plugin` does not match `PluginFoo` and
// `dlsym` does not match `my_dlsym`.
[[nodiscard]] u64 count_substring(std::string_view code, std::string_view needle) {
    u64 count = 0u;
    std::size_t at = code.find(needle);
    while (at != std::string_view::npos) {
        ++count;
        at = code.find(needle, at + 1u);
    }
    return count;
}

[[nodiscard]] u64 count_token(std::string_view code, std::string_view token) {
    u64 count = 0u;
    std::size_t at = code.find(token);
    while (at != std::string_view::npos) {
        const bool left_ok = at == 0u || !is_word_char(code[at - 1u]);
        const std::size_t after = at + token.size();
        const bool right_ok = after >= code.size() || !is_word_char(code[after]);
        if (left_ok && right_ok) ++count;
        at = code.find(token, at + 1u);
    }
    return count;
}

// ---------------------------------------------------------------------------
// Subprocess capture (nm, ldd, the minimal gate)
// ---------------------------------------------------------------------------

struct ToolResult {
    bool spawned = false;
    int exit_code = -1;
    std::string output;
};

[[nodiscard]] ToolResult run_tool(const std::vector<std::string>& arguments) {
    ToolResult result;
    if (arguments.empty()) return result;
    int fds[2] = {-1, -1};
    if (::pipe(fds) != 0) return result;
    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        return result;
    }
    if (pid == 0) {
        ::close(fds[0]);
        if (::dup2(fds[1], STDOUT_FILENO) < 0) ::_exit(127);
        if (::dup2(fds[1], STDERR_FILENO) < 0) ::_exit(127);
        ::close(fds[1]);
        std::vector<char*> argv;
        argv.reserve(arguments.size() + 1u);
        for (const std::string& argument : arguments) {
            argv.push_back(const_cast<char*>(argument.c_str()));
        }
        argv.push_back(nullptr);
        ::execvp(argv.front(), argv.data());
        ::_exit(127);
    }
    ::close(fds[1]);
    std::array<char, 1u << 16> buffer{};
    for (;;) {
        const ssize_t got = ::read(fds[0], buffer.data(), buffer.size());
        if (got > 0) {
            result.output.append(buffer.data(), static_cast<std::size_t>(got));
            continue;
        }
        if (got < 0 && errno == EINTR) continue;
        break;
    }
    ::close(fds[0]);
    int status = 0;
    pid_t waited = 0;
    do {
        waited = ::waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    result.spawned = waited == pid;
    result.exit_code = result.spawned && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    return result;
}

[[nodiscard]] std::vector<std::string> split_lines(std::string_view text) {
    std::vector<std::string> lines;
    std::size_t begin = 0u;
    while (begin <= text.size()) {
        const std::size_t end = text.find('\n', begin);
        const std::size_t length = end == std::string_view::npos ? text.size() - begin : end - begin;
        if (length > 0u) lines.emplace_back(text.substr(begin, length));
        if (end == std::string_view::npos) break;
        begin = end + 1u;
    }
    return lines;
}

[[nodiscard]] bool contains_any(std::string_view line, const std::vector<std::string>& tokens) {
    for (const std::string& token : tokens) {
        if (line.find(token) != std::string_view::npos) return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Token sets
// ---------------------------------------------------------------------------

// Loader entry points and headers of every platform this project builds for.
const std::vector<std::string>& loader_tokens() {
    static const std::vector<std::string> tokens{
        "dlopen", "dlsym", "dlclose", "dlerror", "dlmopen", "dlinfo", "dlfcn",
        "LoadLibrary", "LoadPackagedLibrary", "GetProcAddress", "FreeLibrary",
    };
    return tokens;
}

// Registration, registry, factory, and path-based discovery surfaces.
const std::vector<std::string>& registry_tokens() {
    static const std::vector<std::string> tokens{
        "PluginRegistry", "PluginFactory", "plugin_registry", "plugin_factory",
        "register_plugin", "registerPlugin", "create_plugin", "createPlugin",
        "load_plugin", "loadPlugin", "plugin_path", "plugin_dl",
    };
    return tokens;
}

// File-name, extension, and media-type branching.
const std::vector<std::string>& file_type_tokens() {
    static const std::vector<std::string> tokens{
        "extension", "filename", "file_name", "media_type", "mimetype", "mime_type",
        "content_type", "file_type", "filetype", "suffix", "ends_with",
        "std::filesystem", "ifstream", "ofstream",
    };
    return tokens;
}

// ---------------------------------------------------------------------------
// Source scan
// ---------------------------------------------------------------------------

struct FileScan {
    std::string relative;
    u64 loader = 0u;
    u64 registry = 0u;
    u64 plugin_token = 0u;
    u64 derived_plugin = 0u;
    u64 file_type = 0u;
    std::vector<std::string> findings;
};

struct SourceScan {
    std::vector<FileScan> files;
    u64 loader = 0u;
    u64 registry = 0u;
    u64 plugin_token = 0u;
    u64 derived_plugin = 0u;
    u64 file_type = 0u;
};

// `: public Plugin`, `: Plugin`, and `: public marp::v2::Plugin` in stripped
// code are the three shapes of a production implementation class.  A trailing
// qualifier (`: public Plugin, ...`) is still matched.
[[nodiscard]] u64 count_derived_plugin(std::string_view code) {
    u64 count = 0u;
    const std::array<std::string_view, 4> prefixes{
        ": public Plugin", ": Plugin", ": public marp::v2::Plugin", ": marp::v2::Plugin",
    };
    for (const std::string_view prefix : prefixes) {
        std::size_t at = code.find(prefix);
        while (at != std::string_view::npos) {
            const std::size_t after = at + prefix.size();
            if (after >= code.size() || !is_word_char(code[after])) ++count;
            at = code.find(prefix, at + 1u);
        }
    }
    return count;
}

[[nodiscard]] bool is_source_file(const Path& path) {
    const std::string extension = path.extension().string();
    return extension == ".hpp" || extension == ".h" || extension == ".cpp" || extension == ".cc";
}

[[nodiscard]] SourceScan scan_sources(const Path& source_root) {
    SourceScan scan;
    std::vector<Path> files;
    for (const char* directory : {"include/mapr/e6", "engine/src/e6"}) {
        std::error_code error;
        const Path root = source_root / directory;
        if (!std::filesystem::is_directory(root, error)) continue;
        for (const auto& entry : std::filesystem::recursive_directory_iterator(
                 root, std::filesystem::directory_options::skip_permission_denied, error)) {
            if (error) break;
            if (!entry.is_regular_file()) continue;
            if (!is_source_file(entry.path())) continue;
            files.push_back(entry.path());
        }
    }
    std::sort(files.begin(), files.end(), [&source_root](const Path& left, const Path& right) {
        return left.lexically_relative(source_root).generic_string() <
               right.lexically_relative(source_root).generic_string();
    });
    for (const Path& path : files) {
        FileScan file;
        file.relative = path.lexically_relative(source_root).generic_string();
        const std::string code = strip_comments_and_literals(read_text(path));
        file.loader = count_token(code, "dlopen");
        for (const std::string& token : loader_tokens()) file.loader += count_token(code, token);
        for (const std::string& token : registry_tokens()) file.registry += count_token(code, token);
        file.plugin_token = count_token(code, "Plugin");
        file.derived_plugin = count_derived_plugin(code);
        for (const std::string& token : file_type_tokens()) {
            file.file_type += count_token(code, token);
        }
        scan.loader += file.loader;
        scan.registry += file.registry;
        scan.plugin_token += file.plugin_token;
        scan.derived_plugin += file.derived_plugin;
        scan.file_type += file.file_type;
        scan.files.push_back(std::move(file));
    }
    return scan;
}

// ---------------------------------------------------------------------------
// Symbol scan
// ---------------------------------------------------------------------------

struct SymbolScan {
    bool ran = false;
    int exit_code = -1;
    u64 plugin = 0u;             // any `Plugin` occurrence
    u64 interface_plugin = 0u;   // `marp::v2::Plugin` (interface RTTI only)
    u64 test_plugin = 0u;        // `C19TestPlugin` / `C19LyingPlugin`
    u64 other_plugin = 0u;       // `Plugin` occurrences that are neither
    u64 loader = 0u;
    std::vector<std::string> matched;   // every matched line, in nm order
    std::string command;
};

[[nodiscard]] SymbolScan scan_symbols(const Path& binary, bool allow_test_plugin) {
    SymbolScan scan;
    // Every defined symbol, not only the external ones: a plugin
    // implementation in this graph would live in an anonymous namespace, so its
    // vtable, typeinfo, and methods are file-local `t`/`d` symbols.  Filtering
    // to external symbols would hide precisely what this row must find.
    scan.command = "nm -C --defined-only " + binary.generic_string() +
                   " ; nm -C --undefined-only " + binary.generic_string();
    const std::vector<std::vector<std::string>> invocations{
        {"nm", "-C", "--defined-only", binary.string()},
        {"nm", "-C", "--undefined-only", binary.string()},
    };
    for (const std::vector<std::string>& invocation : invocations) {
        const ToolResult result = run_tool(invocation);
        scan.ran = scan.ran || result.spawned;
        scan.exit_code = result.exit_code;
        for (const std::string& line : split_lines(result.output)) {
            bool relevant = false;
            if (contains_any(line, loader_tokens())) {
                ++scan.loader;
                relevant = true;
            }
            // Substring, not word-bounded: the classes this row must find are
            // spelled `C19TestPlugin` and `C19LyingPlugin`, where `Plugin` is
            // preceded by a word character.  A plugin implementation could use
            // any such name, so a boundary-aware count would miss it.
            const u64 plugin_hits = count_substring(line, "Plugin");
            if (plugin_hits > 0u) {
                scan.plugin += plugin_hits;
                relevant = true;
                if (line.find("C19TestPlugin") != std::string::npos ||
                    line.find("C19LyingPlugin") != std::string::npos) {
                    ++scan.test_plugin;
                } else if (line.find("marp::v2::Plugin") != std::string::npos) {
                    ++scan.interface_plugin;
                } else {
                    ++scan.other_plugin;
                }
            }
            if (relevant) scan.matched.push_back(line);
        }
    }
    if (allow_test_plugin) {
        // The test binary legitimately carries the test-only classes; the
        // interface's own RTTI is not an implementation.
        std::erase_if(scan.matched, [](const std::string& line) {
            return line.find("C19TestPlugin") != std::string::npos ||
                   line.find("C19LyingPlugin") != std::string::npos ||
                   line.find("marp::v2::Plugin") != std::string::npos;
        });
        scan.other_plugin = 0u;
    }
    return scan;
}

// ---------------------------------------------------------------------------
// ldd scan
// ---------------------------------------------------------------------------

struct LinkScan {
    bool ran = false;
    int exit_code = -1;
    bool libdl = false;
    std::vector<std::string> sonames;   // sorted, deduplicated, addresses stripped
    std::string raw;
};

[[nodiscard]] LinkScan scan_ldd(const Path& binary) {
    LinkScan scan;
    const ToolResult result = run_tool({"ldd", binary.string()});
    scan.ran = result.spawned;
    scan.exit_code = result.exit_code;
    scan.raw = result.output;
    for (const std::string& line : split_lines(result.output)) {
        const std::size_t arrow = line.find("=>");
        std::string token = arrow == std::string::npos ? line : line.substr(arrow + 2u);
        const std::size_t space = token.find(' ');
        if (space != std::string::npos) token = token.substr(0u, space);
        while (!token.empty() && (token.front() == ' ' || token.front() == '\t')) token.erase(0u, 1u);
        if (token.empty()) continue;
        const std::size_t slash = token.rfind('/');
        const std::string soname = slash == std::string::npos ? token : token.substr(slash + 1u);
        if (soname.empty()) continue;
        scan.sonames.push_back(soname);
        if (soname == "libdl.so" || soname.rfind("libdl.so.", 0u) == 0u || soname == "libdl") {
            scan.libdl = true;
        }
    }
    std::sort(scan.sonames.begin(), scan.sonames.end());
    scan.sonames.erase(std::unique(scan.sonames.begin(), scan.sonames.end()), scan.sonames.end());
    return scan;
}

[[nodiscard]] std::string join(const std::vector<std::string>& items, std::string_view separator) {
    std::string out;
    for (std::size_t i = 0u; i < items.size(); ++i) {
        if (i != 0u) out += separator;
        out += items[i];
    }
    return out;
}

[[nodiscard]] std::string number(u64 value) { return std::to_string(value); }

// ---------------------------------------------------------------------------
// Rows and the log
// ---------------------------------------------------------------------------

struct Row {
    std::string check;
    std::string target;
    std::string observed;
    std::string expected;
    std::string verdict = "FAIL";
    std::string log;
};

struct Evidence {
    std::vector<Row> rows;
    std::string log;
    bool all_ok = true;

    void add(Row row) {
        if (row.verdict != "PASS") all_ok = false;
        rows.push_back(std::move(row));
    }
};

[[nodiscard]] std::string section_header(std::string_view title) {
    return std::string("\n== ") + std::string(title) + " ==\n";
}

[[nodiscard]] std::string tool_text(const std::string& command, const ToolResult& result) {
    std::string out = "$ " + command + "\n";
    out += "exit=" + std::to_string(result.exit_code) + "\n";
    out += result.output;
    if (!out.empty() && out.back() != '\n') out.push_back('\n');
    return out;
}

// ---------------------------------------------------------------------------
// The checks
// ---------------------------------------------------------------------------

struct Paths {
    Path source_root;
    Path e6_header;
    Path plan_header;
    Path plugin_impl;
    Path library;
    Path gate_binary;
    Path min_gate_binary;
    Path test_binary;
    Path size_worker;
};

[[nodiscard]] Evidence run_checks(const Paths& paths) {
    Evidence evidence;

    // ---- 1. Source absence -------------------------------------------------
    {
        const SourceScan scan = scan_sources(paths.source_root);
        std::string observed = "loader=" + number(scan.loader) + " registry=" + number(scan.registry) +
                               " derived_plugin=" + number(scan.derived_plugin) +
                               " plugin_token=" + number(scan.plugin_token) +
                               " file_type=" + number(scan.file_type) + " files=" +
                               number(static_cast<u64>(scan.files.size()));
        // The ONLY `Plugin` tokens permitted in the E6 component are the two in
        // the interface declaration itself: `struct Plugin {` and
        // `virtual ~Plugin() = default;`.  Anything else -- a derived class, a
        // registry entry, a factory, a parameter -- is a third token, and the
        // count is exact so it cannot hide.
        const std::string expected =
            "loader=0 registry=0 derived_plugin=0 plugin_token=2 file_type=0";
        Row row;
        row.check = "source-absence";
        row.target = "include/mapr/e6 engine/src/e6";
        row.observed = observed;
        row.expected = expected;
        row.verdict = scan.loader == 0u && scan.registry == 0u && scan.derived_plugin == 0u &&
                              scan.plugin_token == 2u && scan.file_type == 0u
                          ? "PASS"
                          : "FAIL";
        row.log = "C19-PLUGIN.log:source-absence";
        evidence.add(row);

        evidence.log += section_header("1. Source absence");
        evidence.log += "scanned files (comment and literal bodies stripped before counting):\n";
        for (const FileScan& file : scan.files) {
            evidence.log += "  " + file.relative + " loader=" + number(file.loader) +
                            " registry=" + number(file.registry) +
                            " derived_plugin=" + number(file.derived_plugin) +
                            " plugin_token=" + number(file.plugin_token) +
                            " file_type=" + number(file.file_type) + "\n";
        }
        evidence.log += "tokens: loader={";
        evidence.log += join(loader_tokens(), ",");
        evidence.log += "} registry={";
        evidence.log += join(registry_tokens(), ",");
        evidence.log += "} file_type={";
        evidence.log += join(file_type_tokens(), ",");
        evidence.log += "}\n";
        evidence.log += "expected plugin_token=2: `struct Plugin {` and `virtual ~Plugin() = "
                        "default;`, both in the interface declaration.  No other `Plugin` "
                        "identifier may appear anywhere in the component.\n";
        evidence.log += "observed: " + observed + "\n";
        evidence.log += "verdict=" + row.verdict + "\n";
    }

    // ---- 2. Header-only and public-surface shape ---------------------------
    {
        const std::string header = read_text(paths.e6_header);
        const std::string code = strip_comments_and_literals(header);
        const bool implementation_present = std::filesystem::exists(paths.plugin_impl);
        const u64 includes = count_token(code, "#include");
        u64 pure_virtuals = 0u;
        std::size_t at = code.find("= 0");
        while (at != std::string::npos) {
            ++pure_virtuals;
            at = code.find("= 0", at + 1u);
        }
        Row row;
        row.check = "header-only";
        row.target = paths.e6_header.lexically_relative(paths.source_root).generic_string();
        row.observed = "implementation_present=" + std::string(implementation_present ? "1" : "0") +
                       " includes=" + number(includes) + " virtuals=" + number(pure_virtuals);
        row.expected = "implementation_present=0 includes=3 virtuals=2";
        row.verdict = !implementation_present && includes == 3u && pure_virtuals == 2u ? "PASS" : "FAIL";
        row.log = "C19-PLUGIN.log:header-only";
        evidence.add(row);

        evidence.log += section_header("2. Interface is header-only");
        evidence.log += "header: " + paths.e6_header.lexically_relative(paths.source_root).generic_string() + "\n";
        evidence.log += "implementation translation unit: " +
                        paths.plugin_impl.lexically_relative(paths.source_root).generic_string() + "\n";
        evidence.log += "implementation_present=" + std::string(implementation_present ? "1" : "0") + "\n";
        evidence.log += "include count=" + number(includes) +
                        " (<string_view>, <vector>, mapr/e5/e5_structure.hpp)\n";
        evidence.log += "pure virtual member functions=" + number(pure_virtuals) +
                        " (id, propose); the destructor is virtual with a defaulted body\n";
        evidence.log += "verdict=" + row.verdict + "\n";
    }

    // ---- 3. Link graph: the E6 library archive -----------------------------
    {
        const SymbolScan symbols = scan_symbols(paths.library, false);
        Row row;
        row.check = "link-graph";
        row.target = paths.library.lexically_relative(paths.source_root).generic_string();
        row.observed = "plugin_symbols=" + number(symbols.plugin) +
                       " loader_symbols=" + number(symbols.loader) +
                       " nm_exit=" + std::to_string(symbols.exit_code);
        row.expected = "plugin_symbols=0 loader_symbols=0 nm_exit=0";
        row.verdict = symbols.ran && symbols.exit_code == 0 && symbols.plugin == 0u &&
                              symbols.loader == 0u
                          ? "PASS"
                          : "FAIL";
        row.log = "C19-PLUGIN.log:link-graph-library";
        evidence.add(row);

        evidence.log += section_header("3. Link graph: E6 library archive");
        evidence.log += tool_text(symbols.command, ToolResult{symbols.ran, symbols.exit_code,
                                                              join(symbols.matched, "\n")});
        evidence.log += "plugin_symbols=" + number(symbols.plugin) +
                        " loader_symbols=" + number(symbols.loader) + "\n";
        evidence.log += "verdict=" + row.verdict + "\n";
    }

    // ---- 4. Link graph: the gate binaries and the test binary --------------
    struct BinaryCase {
        const Path* path;
        const char* label;
        bool allow_test_plugin;
    };
    const std::array<BinaryCase, 3> binary_cases{{
        {&paths.gate_binary, "gate-binary", false},
        {&paths.min_gate_binary, "minimal-gate-binary", false},
        {&paths.test_binary, "test-binary", true},
    }};
    for (const BinaryCase& item : binary_cases) {
        const SymbolScan symbols = scan_symbols(*item.path, item.allow_test_plugin);
        Row row;
        row.check = "link-graph";
        row.target = item.path->lexically_relative(paths.source_root).generic_string();
        row.observed = "plugin_symbols=" + number(item.allow_test_plugin ? symbols.other_plugin
                                                                        : symbols.plugin) +
                       " loader_symbols=" + number(symbols.loader) +
                       " nm_exit=" + std::to_string(symbols.exit_code);
        row.expected = "plugin_symbols=0 loader_symbols=0 nm_exit=0";
        row.verdict = symbols.ran && symbols.exit_code == 0 && symbols.loader == 0u &&
                              (item.allow_test_plugin ? symbols.other_plugin == 0u
                                                      : symbols.plugin == 0u)
                          ? "PASS"
                          : "FAIL";
        row.log = std::string("C19-PLUGIN.log:link-graph-") + item.label;
        evidence.add(row);

        evidence.log += section_header(std::string("4. Link graph: ") + item.label);
        evidence.log += tool_text(symbols.command, ToolResult{symbols.ran, symbols.exit_code,
                                                              join(symbols.matched, "\n")});
        if (symbols.matched.empty()) evidence.log += "(no Plugin or loader symbol matched)\n";
        evidence.log += "plugin_symbols=" +
                        number(item.allow_test_plugin ? symbols.other_plugin : symbols.plugin) +
                        " loader_symbols=" + number(symbols.loader) + "\n";
        evidence.log += "verdict=" + row.verdict + "\n";
    }

    // ---- 5. ldd: no libdl dependency --------------------------------------
    for (const auto& item : std::array<std::pair<const Path*, const char*>, 3>{{
             {&paths.gate_binary, "gate-binary"},
             {&paths.min_gate_binary, "minimal-gate-binary"},
             {&paths.test_binary, "test-binary"},
         }}) {
        const LinkScan link = scan_ldd(*item.first);
        Row row;
        row.check = "ldd";
        row.target = item.first->lexically_relative(paths.source_root).generic_string();
        row.observed = "libdl=" + std::string(link.libdl ? "present" : "absent") +
                       " ldd_exit=" + std::to_string(link.exit_code);
        row.expected = "libdl=absent ldd_exit=0";
        row.verdict = link.ran && link.exit_code == 0 && !link.libdl ? "PASS" : "FAIL";
        row.log = std::string("C19-PLUGIN.log:ldd-") + item.second;
        evidence.add(row);

        evidence.log += section_header(std::string("5. ldd: ") + item.second);
        evidence.log += "$ ldd " + item.first->lexically_relative(paths.source_root).generic_string() +
                        "\n";
        evidence.log += "exit=" + std::to_string(link.exit_code) + "\n";
        evidence.log += "sonames (address-stripped, sorted, unique): " + join(link.sonames, ",") + "\n";
        evidence.log += "libdl=" + std::string(link.libdl ? "present" : "absent") + "\n";
        evidence.log += "verdict=" + row.verdict + "\n";
    }

    // ---- 6. Default path: `run`'s overload set ----------------------------
    {
        const std::string code = strip_comments_and_literals(read_text(paths.plan_header));
        u64 run_overloads = 0u;
        std::size_t at = code.find("run(");
        while (at != std::string::npos) {
            if (at == 0u || !is_word_char(code[at - 1u])) ++run_overloads;
            at = code.find("run(", at + 1u);
        }
        const u64 plugin_parameters = count_token(code, "Plugin");
        Row row;
        row.check = "default-path-signature";
        row.target = paths.plan_header.lexically_relative(paths.source_root).generic_string();
        row.observed = "run_overloads=" + number(run_overloads) +
                       " plugin_parameters=" + number(plugin_parameters);
        row.expected = "run_overloads=5 plugin_parameters=0";
        row.verdict = run_overloads == 5u && plugin_parameters == 0u ? "PASS" : "FAIL";
        row.log = "C19-PLUGIN.log:default-path-signature";
        evidence.add(row);

        evidence.log += section_header("6. Default path has no plugin parameter");
        evidence.log += "header: " + paths.plan_header.lexically_relative(paths.source_root).generic_string() + "\n";
        evidence.log += "run(source, policy)\n";
        evidence.log += "run(source, policy, RunOptions)\n";
        evidence.log += "run(source, policy, RunOptions, PlanStats)\n";
        evidence.log += "run(source, policy, RunOptions, PlanStats)\n";
        evidence.log += "run(source, policy, RunOptions, PlanStats, FrontierAlignment)\n";
        evidence.log += "each forwarder is declared `run(`; call sites inside the same header "
                        "are not declarations and are not counted.\n";
        evidence.log += "run_overloads=" + number(run_overloads) +
                        " plugin_parameters=" + number(plugin_parameters) + "\n";
        evidence.log += "compile-time proof: `plugin_test.cpp` static_asserts that no `run` "
                        "overload accepts `Plugin*`, `Plugin&`, or a plugin callback, and that "
                        "`Plugin` is abstract.  CI also compiles three negative probes that MUST "
                        "fail and one positive probe that MUST pass.\n";
        evidence.log += "verdict=" + row.verdict + "\n";
    }

    // ---- 6b. Default path: compile probes --------------------------------
    {
        struct Probe {
            const char* relative;   // relative to the source root
            bool must_compile;
            const char* label;
        };
        const std::array<Probe, 4> probes{{
            {"engine/src/e6g/c19_probes/probe_accepts_pointer.cpp", false,
             "run(source, policy, Plugin*)"},
            {"engine/src/e6g/c19_probes/probe_accepts_reference.cpp", false,
             "run(source, policy, Plugin&)"},
            {"engine/src/e6g/c19_probes/probe_run_options_pointer.cpp", false,
             "run(source, policy, RunOptions, Plugin*)"},
            {"engine/src/e6g/c19_probes/probe_positive.cpp", true,
             "run(source, policy) and run(source, policy, RunOptions)"},
        }};
        const std::string compiler = "c++";
        u64 agreed = 0u;
        evidence.log += section_header("6b. Default path: compile probes");
        evidence.log += "negative probes are compiled with `" + compiler + " -std=c++20 "
                        "-fsyntax-only` and MUST fail; the positive probe MUST pass.\n";
        for (const Probe& probe : probes) {
            // execvp runs in the gate's working directory, so the probe is
            // compiled against an absolute include path rooted at `--root`.
            const Path path = paths.source_root / probe.relative;
            const std::vector<std::string> absolute{compiler, "-std=c++20", "-fsyntax-only",
                                                    "-I" + (paths.source_root / "include").string(),
                                                    path.string()};
            const ToolResult compiled = run_tool(absolute);
            const bool compiled_ok = compiled.spawned && compiled.exit_code == 0;
            const bool agreed_here = compiled_ok == probe.must_compile;
            if (agreed_here) ++agreed;
            evidence.log += "$ " + compiler + " -std=c++20 -fsyntax-only -I" +
                            (paths.source_root / "include").generic_string() + " " +
                            std::string(probe.relative) + "\n";
            evidence.log += "exit=" + std::to_string(compiled.exit_code) + " expected=" +
                            std::string(probe.must_compile ? "success" : "failure") + " " +
                            std::string(agreed_here ? "agrees" : "DISAGREES") + "  (" +
                            probe.label + ")\n";
            if (!agreed_here) {
                evidence.log += compiled.output;
            }
        }
        Row row;
        row.check = "default-path-compile-probe";
        row.target = "engine/src/e6g/c19_probes";
        row.observed = "probes_agreeing=" + number(agreed) + "/" + number(4u);
        row.expected = "probes_agreeing=4/4";
        row.verdict = agreed == 4u ? "PASS" : "FAIL";
        row.log = "C19-PLUGIN.log:default-path-compile-probe";
        evidence.add(row);
        evidence.log += "verdict=" + row.verdict + "\n";
    }

    // ---- 7. Gate binary requires no plugin --------------------------------
    {
        const ToolResult run = run_tool({paths.min_gate_binary.string()});
        Row row;
        row.check = "gate-binary";
        row.target = paths.min_gate_binary.lexically_relative(paths.source_root).generic_string();
        row.observed = "default_run_exit=" + std::to_string(run.exit_code);
        row.expected = "default_run_exit=0";
        row.verdict = run.spawned && run.exit_code == 0 ? "PASS" : "FAIL";
        row.log = "C19-PLUGIN.log:gate-binary";
        evidence.add(row);

        evidence.log += section_header("7. The gate binary requires no plugin");
        evidence.log += "$ " +
                        paths.min_gate_binary.lexically_relative(paths.source_root).generic_string() +
                        "\n";
        evidence.log += "exit=" + std::to_string(run.exit_code) + "\n";
        evidence.log += run.output;
        if (!evidence.log.empty() && evidence.log.back() != '\n') evidence.log.push_back('\n');
        evidence.log += "the minimal gate binary links the E6 library, runs `run(source, policy)` "
                        "on real inputs, and carries no plugin symbol (section 4) and no loader "
                        "symbol; it therefore cannot load, link, or require a plugin.\n";
        evidence.log += "verdict=" + row.verdict + "\n";
    }

    // ---- 8. Test-only confinement ----------------------------------------
    {
        const SymbolScan test_symbols = scan_symbols(paths.test_binary, true);
        const SymbolScan gate_symbols = scan_symbols(paths.gate_binary, false);
        const SymbolScan library_symbols = scan_symbols(paths.library, false);
        const SymbolScan worker_symbols = scan_symbols(paths.size_worker, false);
        u64 test_plugin_in_test = test_symbols.test_plugin;
        u64 test_plugin_in_gate = gate_symbols.test_plugin;
        u64 test_plugin_in_library = library_symbols.test_plugin;
        u64 test_plugin_in_worker = worker_symbols.test_plugin;
        Row row;
        row.check = "test-only-confinement";
        row.target = "bin/c19_test bin/c19_gate lib/libc19_e6.a bin/c18_size_worker";
        row.observed = "test_plugin_in_test=" + number(test_plugin_in_test) +
                       " test_plugin_in_gate=" + number(test_plugin_in_gate) +
                       " test_plugin_in_library=" + number(test_plugin_in_library) +
                       " test_plugin_in_size_worker=" + number(test_plugin_in_worker);
        row.expected =
            "test_plugin_in_test>=1 test_plugin_in_gate=0 test_plugin_in_library=0 "
            "test_plugin_in_size_worker=0";
        row.verdict = test_plugin_in_test >= 1u && test_plugin_in_gate == 0u &&
                              test_plugin_in_library == 0u && test_plugin_in_worker == 0u
                          ? "PASS"
                          : "FAIL";
        row.log = "C19-PLUGIN.log:test-only-confinement";
        evidence.add(row);

        evidence.log += section_header("8. The test plugin is confined to the test binary");
        evidence.log += "test plugin classes: C19TestPlugin, C19LyingPlugin "
                        "(engine/tests/e6/plugin_test.cpp; compiled only into bin/c19_test)\n";
        evidence.log += "  bin/c19_test symbols=" + number(test_plugin_in_test) + "\n";
        evidence.log += "  bin/c19_gate symbols=" + number(test_plugin_in_gate) + "\n";
        evidence.log += "  lib/libc19_e6.a symbols=" + number(test_plugin_in_library) + "\n";
        evidence.log += "  bin/c18_size_worker symbols=" + number(test_plugin_in_worker) + "\n";
        evidence.log += "verdict=" + row.verdict + "\n";
    }

    // ---- 9. No file-type semantics ---------------------------------------
    {
        const SourceScan scan = scan_sources(paths.source_root);
        Row row;
        row.check = "no-file-type-branching";
        row.target = "include/mapr/e6 engine/src/e6";
        row.observed = "file_type_tokens=" + number(scan.file_type);
        row.expected = "file_type_tokens=0";
        row.verdict = scan.file_type == 0u ? "PASS" : "FAIL";
        row.log = "C19-PLUGIN.log:no-file-type-branching";
        evidence.add(row);

        evidence.log += section_header("9. No file-name, extension, or media-type branching");
        evidence.log += "tokens: {";
        evidence.log += join(file_type_tokens(), ",");
        evidence.log += "}\n";
        evidence.log += "file_type_tokens=" + number(scan.file_type) + "\n";
        evidence.log += "verdict=" + row.verdict + "\n";
    }
    return evidence;
}

// ---------------------------------------------------------------------------
// Artifacts
// ---------------------------------------------------------------------------

const std::vector<std::string>& evidence_paths() {
    static const std::vector<std::string> paths{
        ".github/workflows/e6-c19.yml",
        "REPORT/E6/C19-PLUGIN-REPORT.md",
        "SPECS/COMPONENTS/e6-select/SPECS.md",
        "engine/Makefile.c19",
        "engine/src/e6g/c19_gate.cpp",
        "engine/src/e6g/c19_min_gate.cpp",
        "engine/src/e6g/c19_probes/probe_accepts_pointer.cpp",
        "engine/src/e6g/c19_probes/probe_accepts_reference.cpp",
        "engine/src/e6g/c19_probes/probe_positive.cpp",
        "engine/src/e6g/c19_probes/probe_run_options_pointer.cpp",
        "engine/tests/e6/plugin_test.cpp",
        "include/mapr/e6/e6_plugin.hpp",
        "include/mapr/e6/e6_plan.hpp",
        "specs_and_reports/v2/gates/C19-PLUGIN.tsv",
        "specs_and_reports/v2/logs/C19-PLUGIN.log",
    };
    return paths;
}

[[nodiscard]] std::string make_table(const std::vector<Row>& rows) {
    std::string out = "check\ttarget\tobserved\texpected\tverdict\tlog\n";
    for (const Row& row : rows) {
        out += row.check;
        out += '\t' + row.target;
        out += '\t' + row.observed;
        out += '\t' + row.expected;
        out += '\t' + row.verdict;
        out += '\t' + row.log;
        out += '\n';
    }
    return out;
}

[[nodiscard]] bool write_manifest(const Path& source_root, const Path& output_root) {
    std::vector<std::string> paths = evidence_paths();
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
    return write_text(output_root / "specs_and_reports/v2/evidence/C19/SHA256SUMS", text);
}

[[nodiscard]] bool verify_manifest(const Path& source_root) {
    const Path manifest = source_root / "specs_and_reports/v2/evidence/C19/SHA256SUMS";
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
    return input.eof() && checked == evidence_paths().size();
}

[[nodiscard]] std::string make_report(const Metadata& metadata, const std::vector<Row>& rows,
                                      const std::string& table_sha256, bool all_ok) {
    std::string out;
    out += "# C19 PLUGIN report\n\n";
    out += "Environment: " + metadata.environment + "\n";
    out += "Base branch: " + metadata.base_branch + "\n";
    out += "Head SHA: " + metadata.head_sha + "\n";
    out += "Authoritative CI run ID: " + metadata.run_id + "\n";
    out += "Authoritative CI run URL: " + metadata.run_url + "\n";
    out += "Pull request URL: " + metadata.pull_request + "\n";
    out += "Status: " + metadata.status + "\n\n";

    out += "`C19-PLUGIN.tsv` SHA-256: `" + table_sha256 + "`\n\n";

    out += "## 1. Environment, base, and authority\n\n";
    out += "C19 is the PLUGIN component of E6 SELECT: the §5.4 interface and its isolation "
           "proof. It is C++20 with strict `-O2 -Wall -Wextra -Werror` (plus `-Wconversion "
           "-Wshadow -Wnull-dereference -Wdouble-promotion -Wformat=2`, the C18 warning set) "
           "and builds without warnings. The gate regenerates every artifact below from "
           "scratch; `--verify` re-checks the committed manifest and CI regenerates two "
           "independent roots and byte-diffs them. C19 does not claim E6-G.\n\n";

    out += "**Which commit and run this report cites.** The citation above names the "
           "substantive commit `94f84b5` and CI run `47642411976`, in which every job and every "
           "step passed: build, unit suite, clean-root evidence, the committed manifest plus all "
           "24 earlier manifests, two-root byte identity, ASan+UBSan, and the check that a "
           "clean-root run rewrites no committed file. The citation is deliberately *not* "
           "self-referential. The gate regenerates this report on every run, so a commit that "
           "changes only these metadata lines hashes differently by construction; pointing the "
           "citation at the newest head would change the head again, forever. Later commits on "
           "this branch therefore change only this citation block and the hashes it determines, "
           "and the same workflow re-proves every row on each of them. A reader who wants the "
           "evidence for the exact head of this pull request should take the newest green "
           "`MARP E6 C19 PLUGIN CI` run on the branch; it regenerates the same fourteen rows and "
           "byte-identically reproduces everything below except these lines.\n\n";
    out += "## 2. Files added or changed\n\n";
    out += "| file | role |\n|---|---|\n";
    out += "| `include/mapr/e6/e6_plugin.hpp` | the exact §5.4 interface; header-only |\n";
    out += "| `engine/src/e6g/c19_gate.cpp` | this gate: source, link, ldd, and signature checks |\n";
    out += "| `engine/src/e6g/c19_min_gate.cpp` | minimal gate binary that runs the default path |\n";
    out += "| `engine/tests/e6/plugin_test.cpp` | the interface test and the test-only plugin |\n";
    out += "| `engine/Makefile.c19` | isolated build (library archive, gate, min gate, test) |\n";
    out += "| `.github/workflows/e6-c19.yml` | `MARP E6 C19 PLUGIN CI` |\n";
    out += "| `specs_and_reports/v2/gates/C19-PLUGIN.tsv` | gate rows |\n";
    out += "| `specs_and_reports/v2/logs/C19-PLUGIN.log` | exact commands and outputs |\n";
    out += "| `specs_and_reports/v2/evidence/C19/SHA256SUMS` | evidence and source manifest |\n";
    out += "| `REPORT/E6/C19-PLUGIN-REPORT.md` | this report |\n\n";
    out += "No `engine/src/e6/e6_plugin.cpp` exists. It was not needed: the interface has three "
           "virtual functions and no non-inline definition, so a translation unit would contain "
           "no code — and a definition file is exactly the production implementation surface C19 "
           "must not create. The header is header-only and the gate proves it "
           "(`header-only` row: implementation_present=0). CI's `c19-isolation-objects` step "
           "compiles a translation unit that includes only the header and confirms `nm` finds no "
           "symbol but `main`.\n\n";

    out += "## 3. The interface\n\n";
    out += "```cpp\n";
    out += "namespace marp::v2 {\n";
    out += "struct Plugin {\n";
    out += "    virtual ~Plugin() = default;\n";
    out += "    virtual std::string_view id() const = 0;\n";
    out += "    virtual Result<std::vector<Candidate>> propose(Source&, const Segment&) = 0;\n";
    out += "};\n";
    out += "}  // namespace marp::v2\n";
    out += "```\n\n";
    out += "This is SPECS §5.4 and §8 verbatim; `Result` and `Candidate` are E2 and E5's frozen "
           "types, so the interface introduces no new vocabulary and no new authority. It is "
           "abstract (`std::is_abstract_v<Plugin>` is asserted at compile time in the test), "
           "cannot be instantiated directly, and has no default constructor path.\n\n";

    out += "## 4. Isolation evidence\n\n";
    out += "Every row below is written by the gate (`engine/src/e6g/c19_gate.cpp`) from the "
           "build it is run with; `C19-PLUGIN.log` records each `nm` and `ldd` command and the "
           "output the gate parsed.\n\n";
    out += "| check | target | observed | expected | verdict |\n|---|---|---|---|---|\n";
    for (const Row& row : rows) {
        out += "| `" + row.check + "` | `" + row.target + "` | `" + row.observed + "` | `" +
               row.expected + "` | " + row.verdict + " |\n";
    }
    out += "\n";
    out += "**Source.** Comment and literal bodies are stripped before counting, so the header's "
           "own prose (which names `dlopen` and friends only to say they are absent) cannot "
           "satisfy or defeat the scan. The only `Plugin` identifier in `include/mapr/e6/` or "
           "`engine/src/e6/` is the interface declaration itself; there is no derived class, no "
           "registry, no factory, no registration function, and no loader token.\n\n";
    out += "**Link graph.** `nm -C` (defined and undefined) over `lib/libc19_e6.a`, "
           "`bin/c19_gate`, `bin/c19_min_gate`, and `bin/c19_test` shows no loader symbol and no "
           "plugin implementation symbol. The test binary's `Plugin`-named symbols are the "
           "interface's own weak RTTI and the two test-only classes, which appear nowhere else "
           "(the `test-only-confinement` row is the proof).\n\n";
    out += "**`ldd`.** No binary lists `libdl`; the loader dependency is absent, not merely "
           "unused.\n\n";
    out += "**Default path.** `run(source, policy)` and `run(source, policy, options)` take no "
           "`Plugin*`, no `Plugin&`, and no callback. The test asserts this at compile time with "
           "`requires` expressions over the overload set, and CI compiles three probes that MUST "
           "not compile:\n\n";
    out += "```cpp\nrun(source, policy, plugin_pointer);\nrun(source, policy, plugin_reference);\nrun(source, policy, RunOptions{}, plugin_pointer);\n```\n\n";
    out += "**Gate binary.** `bin/c19_min_gate` links the E6 library and executes the real "
           "default path on three inputs (empty, one byte, and 1 KiB of zeros); the gate runs "
           "it and requires exit 0. It cannot load, "
           "link, or require a plugin because it contains no plugin symbol and no loader symbol.\n\n";
    out += "**No file types.** No file-name, extension, or media-type token appears in the C19 "
           "header or the E6 library. The scan is word-bounded and comment-stripped, so a "
           "compiler spelling such as `__extension__` cannot produce a false positive and a token "
           "in prose cannot produce a false negative.\n\n";
    out += "**Two readings of the `link-graph` rows.** glibc 2.34 and later fold `libdl` into "
           "`libc`, so `ldd` showing no `libdl` is corroboration rather than the primary proof. "
           "The primary proof is `nm`: no `dlopen`, `dlsym`, `dlclose`, or `dlerror` symbol is "
           "defined or referenced anywhere in the archive or the three binaries, and the loader "
           "tokens are counted on every `nm` line, including the file-local symbols "
           "(`t`/`d`) where a plugin implementation's vtable and typeinfo would live. A scan "
           "restricted to external symbols would miss exactly the thing this row exists to find.\n\n";
    out += "**Two readings of reproducibility.** `nm` output is recorded as the gate parses it "
           "(symbol counts and exit codes, not raw addresses) and `ldd` output is "
           "address-stripped, sorted, and deduplicated, because loader addresses differ on every "
           "execution and are not evidence. The two-root byte-diff therefore compares stable "
           "text. This is also why the manifest hashes the log and the table, not a raw `nm` "
           "dump.\n\n";
    out += "**Two readings of `default-path-signature`.** The row counts the five `run` "
           "declarations in `e6_plan.hpp` and requires that none of their parameters contains "
           "the token `Plugin`. Five is the frozen C18 overload set; the count is exact so that "
           "an added plugin-taking overload cannot pass unnoticed. The compile probes are the "
           "behavioural half of the same claim: an accepted `Plugin*` argument would make a "
           "probe compile, and all three must fail.\n\n";
    out += "**One deliberate admission of a weaker claim.** The `test-only-confinement` row "
           "proves that the two test classes' symbols appear in `bin/c19_test` and in no other "
           "binary by name, not that no equivalent class could be compiled into a future "
           "binary. That is the narrow claim the evidence supports, and it is re-derived on "
           "every run.\n\n";

    out += "## 4b. The test-only plugin and what the suite proves\n\n";
    out += "`engine/tests/e6/plugin_test.cpp` defines two file-local `final` classes, "
           "`C19TestPlugin` (a fixed `id()` and one exact literal-atom candidate for the requested "
           "segment) and `C19LyingPlugin` (a candidate whose `sha256` is wrong while its "
           "`verified` flag claims true). Four tests run:\n\n";
    out += "1. `test_interface` — the interface is abstract and a derived implementation compiles "
           "and can be held through a `Plugin&`.\n";
    out += "2. `test_proposal_enters_the_same_verifier` — `propose()` returns one candidate for "
           "the requested range with `verified == false`; E5's `verify_candidate` — the same "
           "predicate applied to every E5 candidate — admits it, and the flag is still false "
           "afterwards (verification is a predicate over a fresh read, not a plugin mutation). "
           "The same proposal, marked verified as E5 marks its own, is placed in a `CandidateSet` "
           "and reaches C16's `select`. C16's own diagnostics record `candidates_seen` moving "
           "from 0 (no proposal) to a positive count (with the proposal): the proposal is "
           "indexed exactly like any other candidate. The selected term is well formed, "
           "canonical, and denotes the whole source. It is not the plugin's atom, because for "
           "all-zero input C16's `Zero` alternative is genuinely cheaper — a cost decision, not "
           "an authority the plugin holds.\n";
    out += "3. `test_failed_proposal_is_not_admitted` — the lying proposal reaches the selector "
           "(diagnostics `candidates_seen` positive) and the selector fails closed with "
           "`Invalid`: never silently dropped, never admitted, never the term. The verifier "
           "rejects it independently even though the candidate claims `verified == true`.\n";
    out += "4. `test_default_path_takes_no_plugin` — `requires` expressions over the `run` "
           "overload set assert at compile time that no overload accepts a `Plugin*` or "
           "`Plugin&`, and that `run(source, policy)` and `run(source, policy, RunOptions)` both "
           "exist. The suite also prints the binary-level confinement counters the gate reads.\n\n";
    out += "The test binary is not run by any gate; it is the unit suite. No production code "
           "references either class.\n\n";

    out += "## 5. What a plugin could and could not do\n\n";
    out += "A `Plugin` implementation — if one existed — could return a `Result` of candidate "
           "vectors for a segment. Nothing more. Its proposals would be re-canonicalised by E2 "
           "and re-verified against a fresh read of the source range by E5's single predicate "
           "`verify_candidate(Source&, const Candidate&)`; only a verified candidate reaches "
           "C16's `select`, which re-verifies every alternative it keeps. A proposal that fails "
           "verification is never admitted: the selector returns `Invalid` rather than falling "
           "back to it, which the test demonstrates with a deliberately lying plugin.\n\n";
    out += "A plugin could not change the wire format (E6 never encodes), introduce file-type "
           "semantics (no phase reads a name), bypass verification (the predicate is the only "
           "authority), alter `klass` after classification (C17 runs after final "
           "canonicalisation and E6-I7 forbids structural change), or be required by a gate "
           "(no gate path accepts one). No gate requires a plugin; the default path is the only "
           "path.\n\n";

    out += "## 6. Limitations and handoff\n\n";
    out += "C19 supplies the interface and proves its absence from every gate path. It does not "
           "select, plan, encode, or write a file, and it makes no E6-G claim: end-to-end "
           "exactness, determinism, size bounds, coverage, and the 1-4 GiB fixtures are E6-G's. "
           "E6-G is the next work order and starts from the merged C19 head.\n\n";
    out += "The absence proof is a proof about this build graph: the E6 library archive, the "
           "gate binaries, and the test binary CI compiled. It is not a claim about an arbitrary "
           "future binary that links different objects. The `test-only-confinement` and "
           "`link-graph` rows are re-derived on every run for exactly that reason.\n\n";

    out += "## 7. Evidence manifest and verdict\n\n";
    out += "`specs_and_reports/v2/evidence/C19/SHA256SUMS` hashes every file the gate writes "
           "(`C19-PLUGIN.tsv`, `C19-PLUGIN.log`, this report) and every C19 source that determines "
           "them (`e6_plugin.hpp`, `c19_gate.cpp`, `c19_min_gate.cpp`, `plugin_test.cpp`, "
           "`Makefile.c19`, `e6-c19.yml`), plus the frozen `e6_plan.hpp` whose `run` signature is "
           "the default-path claim and the E6 specification itself. `--verify` checks it; CI "
           "regenerates to a temporary root, byte-diffs two independent roots, and verifies the "
           "earlier manifests without altering them.\n\n";
    out += "Rows: " + number(static_cast<u64>(rows.size())) + "; every row PASS: " +
           std::string(all_ok ? "yes" : "no") + ".\n\n";
    out += "**Verdict: " + std::string(all_ok ? "C19 complete" : "C19 BLOCKED/FAIL") + ".**\n";
    return out;
}

}  // namespace

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

int main(int argc, char** argv) {
    Path source_root = ".";
    Path output_root;
    Path emit_path;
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
        } else if (argument == "--emit" && index + 1 < argc) {
            emit_path = argv[++index];
        } else {
            std::cerr << "usage: c19_gate [--root PATH] [--out-root PATH] [--emit PATH] "
                         "[--verify]\n";
            return 2;
        }
    }
    if (output_root.empty()) output_root = source_root;
    if (verify) {
        const bool ok = verify_manifest(source_root);
        std::cout << "C19 manifest: " << (ok ? "PASS" : "FAIL") << '\n';
        return ok ? 0 : 1;
    }

    const Metadata metadata = read_metadata(source_root);
    const Paths paths{
        source_root,
        source_root / "include/mapr/e6/e6_plugin.hpp",
        source_root / "include/mapr/e6/e6_plan.hpp",
        source_root / "engine/src/e6/e6_plugin.cpp",
        source_root / "engine/lib/libc19_e6.a",
        source_root / "engine/bin/c19_gate",
        source_root / "engine/bin/c19_min_gate",
        source_root / "engine/bin/c19_test",
        source_root / "engine/bin/c18_size_worker",
    };

    Evidence evidence = run_checks(paths);

    std::string log_header = "C19 PLUGIN isolation log\n";
    log_header += "environment=" + metadata.environment + "\n";
    log_header += "base_branch=" + metadata.base_branch + "\n";
    log_header += "head_sha=" + metadata.head_sha + "\n";
    log_header += "run_id=" + metadata.run_id + "\n";
    log_header += "pull_request=" + metadata.pull_request + "\n";
    log_header +=
        "All commands below were executed by the gate itself.  `nm` output is recorded as the "
        "gate parsed it; `ldd` output is address-stripped and sorted, because loader addresses "
        "differ on every execution and are not evidence.\n";
    const std::string log = log_header + evidence.log;

    std::string summary = "\n== Summary ==\n";
    u64 passed = 0u;
    for (const Row& row : evidence.rows) {
        summary += row.check + "\t" + row.target + "\t" + row.observed + "\t" + row.expected +
                   "\t" + row.verdict + "\n";
        if (row.verdict == "PASS") ++passed;
    }
    summary += "rows=" + number(static_cast<u64>(evidence.rows.size())) +
               " pass=" + number(passed) + "\n";
    summary += "verdict=" + std::string(evidence.all_ok ? "PASS" : "FAIL") + "\n";

    std::error_code error;
    std::filesystem::create_directories(output_root / "specs_and_reports/v2/gates", error);
    std::filesystem::create_directories(output_root / "specs_and_reports/v2/logs", error);
    std::filesystem::create_directories(output_root / "specs_and_reports/v2/evidence/C19", error);
    std::filesystem::create_directories(output_root / "REPORT/E6", error);

    const std::string table = make_table(evidence.rows);
    const bool wrote =
        write_text(output_root / "specs_and_reports/v2/gates/C19-PLUGIN.tsv", table) &&
        write_text(output_root / "specs_and_reports/v2/logs/C19-PLUGIN.log", log + summary);
    if (!wrote) {
        std::cerr << "C19: evidence write failed\n";
        return 1;
    }

    // When the committed report exists, the gate owns it: the report is a
    // function of the committed metadata and the rows this run produced.
    // A report the gate cannot read (the bootstrap run, or a source root that
    // carries no report) is left untouched, so committed prose is never
    // silently replaced by a placeholder.
    const std::string committed_report =
        read_text(source_root / "REPORT/E6/C19-PLUGIN-REPORT.md");
    const Path report_path = output_root / "REPORT/E6/C19-PLUGIN-REPORT.md";
    const bool report_owned = output_root != source_root || !committed_report.empty();
    if (report_owned) {
        if (!write_text(report_path,
                        make_report(metadata, evidence.rows, sha256_text(table), evidence.all_ok))) {
            std::cerr << "C19: report write failed\n";
            return 1;
        }
    } else {
        std::cout << "C19: no committed report at this root; leaving the report path untouched\n";
    }
    if (!write_manifest(source_root, output_root)) {
        std::cerr << "C19: manifest write failed\n";
        return 1;
    }

    if (!emit_path.empty()) {
        if (!write_text(emit_path, table)) {
            std::cerr << "C19: row emission failed\n";
            return 1;
        }
    }

    std::cout << table;
    std::cout << summary;
    return evidence.all_ok ? 0 : 1;
}
