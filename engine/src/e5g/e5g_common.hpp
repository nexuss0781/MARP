// e5g_common.hpp — E5-G STRUCTURE gate shared harness (C++20, no third-party).
//
// E5-G closes E5 after C12 GRAMMAR, C13 TRANSFORM, C14 GENERATE, and C15 INDEX.
// This header holds the helpers every E5-G translation unit uses: deterministic
// fixture generation (splitmix64, fixed seeds, no clock or ambient randomness),
// an 8-column evidence collector, a deterministic log, a SHA-256 manifest
// writer, and the §4.4 candidate-key rendering the gate compares across runs.
//
// All helpers are header-inline so the gate links only the frozen E1/E2/E4
// library, C12-C15, and the standalone H3 oracle reference.
//
// "No hand-edited values" (§12.5): every number in `E5-G.tsv`, `E5-G.log`,
// `candidates.tsv`, `coverage.tsv`, and `SHA256SUMS` is produced by one of these
// writers from values the gate computed in process.  Regenerating the gate
// rewrites all of them, and CI requires the committed files to be byte-identical
// to a fresh run.
#ifndef MARP_V2_E5G_COMMON_HPP
#define MARP_V2_E5G_COMMON_HPP

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include "mapr/e1_sha256.hpp"
#include "mapr/e5/e5_structure.hpp"

namespace marp::v2::e5g {

using u8 = std::uint8_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;
using i64 = std::int64_t;

inline constexpr const char* kCorpus = "E5";
inline constexpr const char* kGateName = "E5-G";

// ---------------------------------------------------------------------------
// Deterministic fixture primitives
// ---------------------------------------------------------------------------

// splitmix64, the project's fixed-seed generator (E4-G uses the same one).
class SplitMix64 {
public:
    explicit SplitMix64(u64 seed = 0u) noexcept : state_(seed) {}

    [[nodiscard]] u64 next() noexcept {
        state_ += 0x9E3779B97F4A7C15ull;
        u64 z = state_;
        z = (z ^ (z >> 30u)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27u)) * 0x94D049BB133111EBull;
        return z ^ (z >> 31u);
    }

    [[nodiscard]] u8 next_byte() noexcept { return static_cast<u8>(next() & 0xFFu); }

private:
    u64 state_;
};

inline std::vector<u8> splitmix_bytes(std::size_t count, u64 seed) {
    std::vector<u8> out;
    out.reserve(count);
    SplitMix64 rng(seed);
    while (out.size() < count) {
        const u64 word = rng.next();
        for (unsigned k = 0; k < 8u && out.size() < count; ++k) {
            out.push_back(static_cast<u8>((word >> (8u * k)) & 0xFFu));
        }
    }
    return out;
}

inline std::vector<u8> zeros(std::size_t count) { return std::vector<u8>(count, 0u); }

inline std::vector<u8> repeat_block(const std::vector<u8>& block, std::size_t count) {
    std::vector<u8> out;
    out.reserve(count);
    if (block.empty()) return out;
    while (out.size() < count) {
        const std::size_t take = std::min(block.size(), count - out.size());
        out.insert(out.end(), block.begin(),
                   block.begin() + static_cast<std::ptrdiff_t>(take));
    }
    return out;
}

inline std::vector<u8> ramp(std::size_t count, u8 start, u8 step) {
    std::vector<u8> out(count);
    unsigned value = start;
    for (std::size_t i = 0; i < count; ++i) {
        out[i] = static_cast<u8>(value & 0xFFu);
        value += step;
    }
    return out;
}

// Printable ASCII text: the byte range 0x20..0x7E.
inline std::vector<u8> printable_text(std::size_t count, u64 seed) {
    std::vector<u8> out = splitmix_bytes(count, seed);
    for (u8& byte : out) {
        byte = static_cast<u8>(32u + (static_cast<unsigned>(byte) % 95u));
    }
    return out;
}

// The pinned LFSR stream of SPECS-V2 §3.5 (E2 §12.3 `L-KAT`): state 0xA5,
// polynomial x^8+x^6+x^5+x^4+1 (conn 0xB8), one bit per step, MSB-first bytes.
inline std::vector<u8> lfsr_bytes(std::size_t count, u64 conn, u64 init) {
    std::vector<u8> out(count, 0u);
    u64 state = init;
    for (std::size_t i = 0; i < count; ++i) {
        u8 byte = 0u;
        for (unsigned bit = 0; bit < 8u; ++bit) {
            const u64 parity = static_cast<u64>(__builtin_parityll(state & conn));
            state = (state >> 1u) | (parity << 63u);
            byte = static_cast<u8>((byte << 1u) | static_cast<u8>(parity));
        }
        out[i] = byte;
    }
    return out;
}

// ---------------------------------------------------------------------------
// Hex / decimal helpers
// ---------------------------------------------------------------------------

inline std::string hex_digits(std::span<const u8> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2u);
    for (const u8 byte : bytes) {
        out.push_back(kHex[byte >> 4u]);
        out.push_back(kHex[byte & 0x0Fu]);
    }
    return out;
}

inline std::string digest_hex(const std::array<u8, 32>& digest) {
    return hex_digits(std::span<const u8>(digest.data(), digest.size()));
}

inline std::string u64_dec(u64 value) { return std::to_string(value); }

[[nodiscard]] inline std::string sha256_hex(std::span<const u8> bytes) {
    mapr::Sha256 hasher;
    if (!bytes.empty()) {
        const std::string_view view(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        if (hasher.update(view) != mapr::ErrCode::Ok) return {};
    }
    const auto digest = hasher.finish();
    return digest.ok() ? digest_hex(digest.value()) : std::string{};
}

[[nodiscard]] inline std::string sha256_hex(const std::vector<u8>& bytes) {
    return sha256_hex(std::span<const u8>(bytes.data(), bytes.size()));
}

[[nodiscard]] inline std::string sha256_text_hex(std::string_view text) {
    return sha256_hex(
        std::span<const u8>(reinterpret_cast<const u8*>(text.data()), text.size()));
}

// `floor(covered · 2^24 / total)`, the Q24.24 coverage of §4.5.  Integer only.
[[nodiscard]] inline u64 coverage_q24(u64 covered, u64 total) {
    if (total == 0u) return 1ull << 24u;  // §4.5: L = 0 is full coverage
    if (covered >= total) return 1ull << 24u;
#if defined(__SIZEOF_INT128__)
    __extension__ using u128 = unsigned __int128;
    return static_cast<u64>((static_cast<u128>(covered) << 24u) / total);
#else
    const u64 quotient = covered / total;
    const u64 remainder = covered % total;
    return (quotient << 24u) + ((remainder << 24u) / total);
#endif
}

// Does `covered · 1000 >= 999 · L` hold?  Written without a 128-bit multiply by
// comparing `covered` against the exact ceiling of `999·L/1000`.
[[nodiscard]] inline u64 coverage_threshold(u64 total) {
    // ceil(999·L/1000) = L - floor(L/1000)
    return total - (total / 1000u);
}

// ---------------------------------------------------------------------------
// Evidence collector (8 columns, stable-sorted, atomic write)
// ---------------------------------------------------------------------------

struct EvidenceRow {
    std::string check;
    std::string fixture;
    std::string item_id;
    std::string input_sha256;
    std::string expected;
    std::string actual;
    std::string verdict;  // PASS or FAIL
    std::string log;
};

class Evidence {
public:
    void add(std::string check, std::string fixture, std::string item_id,
             std::string input_sha256, std::string expected, std::string actual,
             std::string verdict, std::string log) {
        rows_.push_back(EvidenceRow{std::move(check), std::move(fixture), std::move(item_id),
                                    std::move(input_sha256), std::move(expected),
                                    std::move(actual), std::move(verdict), std::move(log)});
    }

    void either(bool ok, std::string check, std::string fixture, std::string item_id,
                std::string input_sha256, std::string expected, std::string actual,
                std::string log) {
        add(std::move(check), std::move(fixture), std::move(item_id), std::move(input_sha256),
            std::move(expected), std::move(actual), ok ? "PASS" : "FAIL", std::move(log));
    }

    [[nodiscard]] bool all_pass() const {
        for (const auto& row : rows_) {
            if (row.verdict != "PASS") return false;
        }
        return true;
    }

    [[nodiscard]] std::size_t pass_count() const {
        std::size_t count = 0u;
        for (const auto& row : rows_) {
            if (row.verdict == "PASS") ++count;
        }
        return count;
    }

    [[nodiscard]] std::size_t fail_count() const { return rows_.size() - pass_count(); }
    [[nodiscard]] std::size_t size() const { return rows_.size(); }
    [[nodiscard]] const std::vector<EvidenceRow>& rows() const { return rows_; }

    // Sorted the way the TSV writer emits them; used for the deterministic log.
    [[nodiscard]] std::vector<EvidenceRow> sorted_rows() const {
        std::vector<EvidenceRow> out = rows_;
        std::stable_sort(out.begin(), out.end(), [](const EvidenceRow& a, const EvidenceRow& b) {
            if (a.check != b.check) return a.check < b.check;
            if (a.fixture != b.fixture) return a.fixture < b.fixture;
            return a.item_id < b.item_id;
        });
        return out;
    }

private:
    std::vector<EvidenceRow> rows_;
};

[[nodiscard]] inline bool tsv_field_ok(const std::string& text) {
    return text.find('\t') == std::string::npos && text.find('\n') == std::string::npos &&
           text.find('\r') == std::string::npos;
}

[[nodiscard]] inline bool write_text_atomic(const std::filesystem::path& path,
                                            const std::string& text) {
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    const std::string tmp = path.string() + ".tmp";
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

[[nodiscard]] inline bool write_evidence_tsv(const std::filesystem::path& path,
                                             const Evidence& evidence) {
    std::string text = "check\tcorpus\titem_id\tinput_sha256\texpected\tactual\tverdict\tlog\n";
    for (const auto& row : evidence.sorted_rows()) {
        const std::array<const std::string*, 8> fields = {
            &row.check, &row.fixture, &row.item_id, &row.input_sha256,
            &row.expected, &row.actual, &row.verdict, &row.log};
        for (std::size_t i = 0; i < fields.size(); ++i) {
            if (!tsv_field_ok(*fields[i])) return false;
            text += *fields[i];
            text.push_back(i + 1u == fields.size() ? '\n' : '\t');
        }
    }
    return write_text_atomic(path, text);
}

// ---------------------------------------------------------------------------
// Deterministic log
// ---------------------------------------------------------------------------

class GateLog {
public:
    void line(std::string text) { lines_.push_back(std::move(text)); }

    [[nodiscard]] const std::vector<std::string>& lines() const { return lines_; }

    [[nodiscard]] bool write(const std::filesystem::path& path) const {
        std::string text;
        for (const auto& line : lines_) {
            text += line;
            text.push_back('\n');
        }
        return write_text_atomic(path, text);
    }

private:
    std::vector<std::string> lines_;
};

// ---------------------------------------------------------------------------
// Generic TSV writer for the corpus/candidate/coverage artifacts
// ---------------------------------------------------------------------------

[[nodiscard]] inline bool write_rows_tsv(const std::filesystem::path& path,
                                         const std::string& header,
                                         const std::vector<std::vector<std::string>>& rows) {
    std::string text = header;
    text.push_back('\n');
    for (const auto& row : rows) {
        for (std::size_t i = 0; i < row.size(); ++i) {
            if (!tsv_field_ok(row[i])) return false;
            text += row[i];
            text.push_back(i + 1u == row.size() ? '\n' : '\t');
        }
    }
    return write_text_atomic(path, text);
}

// ---------------------------------------------------------------------------
// SHA-256 manifest
// ---------------------------------------------------------------------------

[[nodiscard]] inline std::string file_sha256_hex(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    mapr::Sha256 hasher;
    std::vector<char> buffer(64u << 10u);
    while (in) {
        in.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const std::streamsize got = in.gcount();
        if (got > 0) {
            const std::string_view chunk(buffer.data(), static_cast<std::size_t>(got));
            if (hasher.update(chunk) != mapr::ErrCode::Ok) return {};
        }
    }
    const auto digest = hasher.finish();
    return digest.ok() ? digest_hex(digest.value()) : std::string{};
}

[[nodiscard]] inline bool write_manifest(
    const std::filesystem::path& path,
    const std::vector<std::pair<std::string, std::string>>& items) {
    std::vector<std::pair<std::string, std::string>> sorted = items;
    std::sort(sorted.begin(), sorted.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });
    std::string text;
    for (const auto& [rel, hex] : sorted) {
        if (hex.empty()) return false;
        text += hex;
        text += "  ";
        text += rel;
        text.push_back('\n');
    }
    return write_text_atomic(path, text);
}

[[nodiscard]] inline std::string read_text_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) return {};
    const std::streamoff size = in.tellg();
    if (size <= 0) return {};
    std::string text(static_cast<std::size_t>(size), '\0');
    in.seekg(0, std::ios::beg);
    in.read(text.data(), static_cast<std::streamsize>(text.size()));
    if (!in) return {};
    return text;
}

[[nodiscard]] inline std::vector<std::string> split_tabs(const std::string& line) {
    std::vector<std::string> fields;
    std::size_t begin = 0u;
    for (;;) {
        const std::size_t end = line.find('\t', begin);
        fields.push_back(line.substr(begin, end == std::string::npos ? end : end - begin));
        if (end == std::string::npos) break;
        begin = end + 1u;
    }
    return fields;
}

// A gate TSV is green when it has a header naming a `verdict` column, at least
// one row, a consistent column count, and every verdict is PASS.  The column
// position differs between gates (E0-E2/H3/C12-C15 agree; E3 carries wire
// columns), so the column is located by name rather than by index.
[[nodiscard]] inline bool evidence_file_is_green(const std::filesystem::path& path,
                                                std::string* why = nullptr) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        if (why != nullptr) *why = "missing " + path.filename().string();
        return false;
    }
    std::string line;
    if (!std::getline(in, line)) {
        if (why != nullptr) *why = "empty " + path.filename().string();
        return false;
    }
    const std::vector<std::string> header = split_tabs(line);
    std::size_t verdict_column = header.size();
    for (std::size_t i = 0; i < header.size(); ++i) {
        if (header[i] == "verdict") verdict_column = i;
    }
    if (verdict_column == header.size() || header.size() < 7u) {
        if (why != nullptr) *why = "no verdict column in " + path.filename().string();
        return false;
    }
    std::size_t rows = 0u;
    while (std::getline(in, line)) {
        const auto fields = split_tabs(line);
        if (fields.size() != header.size()) {
            if (why != nullptr) *why = "bad column count in " + path.filename().string();
            return false;
        }
        if (fields[verdict_column] != "PASS") {
            if (why != nullptr) *why = "non-PASS row in " + path.filename().string();
            return false;
        }
        ++rows;
    }
    if (rows == 0u) {
        if (why != nullptr) *why = "no rows in " + path.filename().string();
        return false;
    }
    if (why != nullptr) *why = std::to_string(rows) + " PASS rows";
    return true;
}

}  // namespace marp::v2::e5g

#endif  // MARP_V2_E5G_COMMON_HPP
