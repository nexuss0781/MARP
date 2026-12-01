// e4g_common.hpp — E4-G MEASURE gate shared harness (C++20, no third-party).
//
// E4-G closes E4 after C09 PROVENANCE, C10 SEGMENT, C11 PROBE. This header
// collects the shared helpers used by the E4-G gate translation units:
// deterministic fixture generation (splitmix64, fixed seeds, no clock or
// ambient randomness), an 8-column evidence collector, stable-sorted TSV
// writing with atomic rename, a deterministic log, and a SHA-256 manifest
// writer. All helpers are header-inline so the gate links only the frozen
// E4 library plus E1 primitives and the H3 oracle reference.

#ifndef MARP_V2_E4G_COMMON_HPP
#define MARP_V2_E4G_COMMON_HPP

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <span>
#include <iterator>
#include <system_error>
#include <utility>
#include <vector>

#include "mapr/e1_sha256.hpp"
#include "mapr/e4/e4_measure.hpp"
#include "mapr/e4/e4_probe.hpp"
#include "mapr/e4/e4_segment.hpp"

namespace marp::v2::e4g {

using u8 = std::uint8_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;
using i64 = std::int64_t;

inline constexpr const char* kCorpus = "E4";
inline constexpr const char* kGateName = "E4-G";

// ---------------------------------------------------------------------------
// Deterministic fixture generation (splitmix64, fixed seeds).
// ---------------------------------------------------------------------------

inline std::vector<u8> splitmix_bytes(std::size_t n, u64 seed) {
    std::vector<u8> out;
    out.reserve(n);
    u64 state = seed;
    while (out.size() < n) {
        state += 0x9E3779B97F4A7C15ull;
        u64 z = state;
        z = (z ^ (z >> 30u)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27u)) * 0x94D049BB133111EBull;
        z = z ^ (z >> 31u);
        for (int k = 0; k < 8 && out.size() < n; ++k) {
            out.push_back(static_cast<u8>((z >> (8u * static_cast<unsigned>(k))) & 0xFFu));
        }
    }
    return out;
}

inline std::vector<u8> zeros(std::size_t n) { return std::vector<u8>(n, 0u); }

inline std::vector<u8> repeat_block(const std::vector<u8>& block, std::size_t n) {
    std::vector<u8> out;
    out.reserve(n);
    while (out.size() < n) {
        const std::size_t take = std::min(block.size(), n - out.size());
        out.insert(out.end(), block.begin(), block.begin() + static_cast<std::ptrdiff_t>(take));
    }
    return out;
}

inline std::vector<u8> ramp(std::size_t n, unsigned base, unsigned step) {
    std::vector<u8> out(n);
    for (std::size_t i = 0; i < n; ++i) {
        out[i] = static_cast<u8>((base + i * step) & 0xFFu);
    }
    return out;
}

inline std::vector<u8> text_block(std::size_t block_len, u64 seed) {
    auto blk = splitmix_bytes(block_len, seed);
    for (auto& c : blk) {
        c = static_cast<u8>(32u + (static_cast<unsigned>(c) % 95u));
    }
    return blk;
}

inline std::vector<u8> lfsr_bytes(std::size_t n, unsigned degree) {
    // The pinned C11 sequence: bit 0 drives byte bit 7; polynomial x^8+x^6+x^5+x^4+1.
    (void)degree;
    std::vector<u8> out(n, 0u);
    u8 state = 0xA5u;
    for (std::size_t i = 0; i < n; ++i) {
        out[i] = static_cast<u8>((state & 1u) << 7u);
        const u8 lsb = static_cast<u8>(state & 1u);
        state = static_cast<u8>(state >> 1u);
        if (lsb != 0u) state = static_cast<u8>(state ^ 0xB8u);
    }
    return out;
}

inline std::string digest_hex(const std::array<u8, 32>& digest) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (u8 b : digest) {
        out.push_back(kHex[b >> 4u]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

inline std::string sha256_hex(std::span<const u8> bytes) {
    mapr::Sha256 h;
    if (!bytes.empty()) {
        const std::string_view input(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        if (h.update(input) != mapr::ErrCode::Ok) {
            return {};
        }
    }
    const auto digest = h.finish();
    return digest.ok() ? digest_hex(digest.value()) : std::string{};
}

inline std::string sha256_hex(const std::vector<u8>& bytes) {
    return sha256_hex(std::span<const u8>(bytes.data(), bytes.size()));
}

inline std::string sha256_text_hex(std::string_view text) {
    return sha256_hex(std::span<const u8>(reinterpret_cast<const u8*>(text.data()), text.size()));
}

// ---------------------------------------------------------------------------
// Evidence collector (8 columns, stable-sorted, atomic write).
// ---------------------------------------------------------------------------

struct EvidenceRow {
    std::string check;
    std::string corpus;
    std::string item_id;
    std::string input_sha256;
    std::string expected;
    std::string actual;
    std::string verdict;  // PASS or FAIL
    std::string log;
};

class Evidence {
  public:
    void add(std::string check, std::string corpus, std::string item_id, std::string input_sha256,
             std::string expected, std::string actual, std::string verdict, std::string log) {
        rows_.push_back(EvidenceRow{std::move(check), std::move(corpus), std::move(item_id),
                                    std::move(input_sha256), std::move(expected), std::move(actual),
                                    std::move(verdict), std::move(log)});
    }

    void pass(std::string check, std::string corpus, std::string item_id, std::string input_sha256,
              std::string expected, std::string actual, std::string log) {
        add(std::move(check), std::move(corpus), std::move(item_id), std::move(input_sha256),
            std::move(expected), std::move(actual), "PASS", std::move(log));
    }

    void fail(std::string check, std::string corpus, std::string item_id, std::string input_sha256,
              std::string expected, std::string actual, std::string log) {
        add(std::move(check), std::move(corpus), std::move(item_id), std::move(input_sha256),
            std::move(expected), std::move(actual), "FAIL", std::move(log));
    }

    [[nodiscard]] bool all_pass() const {
        for (const auto& r : rows_) {
            if (r.verdict != "PASS") {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] std::size_t size() const { return rows_.size(); }
    [[nodiscard]] const std::vector<EvidenceRow>& rows() const { return rows_; }

  private:
    std::vector<EvidenceRow> rows_;
};

inline bool tsv_field_ok(const std::string& s) {
    return s.find('\t') == std::string::npos && s.find('\n') == std::string::npos &&
           s.find('\r') == std::string::npos;
}

// Stable-sorted by (check, corpus, item_id); rejects tab/newline fields.
inline bool write_tsv(const std::filesystem::path& path, std::vector<EvidenceRow> rows) {
    std::stable_sort(rows.begin(), rows.end(), [](const EvidenceRow& a, const EvidenceRow& b) {
        if (a.check != b.check) {
            return a.check < b.check;
        }
        if (a.corpus != b.corpus) {
            return a.corpus < b.corpus;
        }
        return a.item_id < b.item_id;
    });
    for (const auto& r : rows) {
        if (!tsv_field_ok(r.check) || !tsv_field_ok(r.corpus) || !tsv_field_ok(r.item_id) ||
            !tsv_field_ok(r.input_sha256) || !tsv_field_ok(r.expected) || !tsv_field_ok(r.actual) ||
            !tsv_field_ok(r.verdict) || !tsv_field_ok(r.log)) {
            return false;
        }
    }
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    const auto tmp = path.string() + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) {
            return false;
        }
        out << "check\tfixture\titem_id\tinput_sha256\texpected\tactual\tverdict\tlog\n";
        for (const auto& r : rows) {
            out << r.check << '\t' << r.corpus << '\t' << r.item_id << '\t' << r.input_sha256 << '\t'
                << r.expected << '\t' << r.actual << '\t' << r.verdict << '\t' << r.log << '\n';
        }
        out.flush();
        if (!out) {
            return false;
        }
    }
    std::filesystem::rename(tmp, path, ec);
    return !ec;
}

// ---------------------------------------------------------------------------
// Deterministic log.
// ---------------------------------------------------------------------------

class GateLog {
  public:
    void line(std::string text) { lines_.push_back(std::move(text)); }
    [[nodiscard]] const std::vector<std::string>& lines() const { return lines_; }

    bool write(const std::filesystem::path& path) const {
        std::error_code ec;
        std::filesystem::create_directories(path.parent_path(), ec);
        const auto tmp = path.string() + ".tmp";
        {
            std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
            if (!out) {
                return false;
            }
            for (const auto& l : lines_) {
                out << l << '\n';
            }
            out.flush();
            if (!out) {
                return false;
            }
        }
        std::filesystem::rename(tmp, path, ec);
        return !ec;
    }

  private:
    std::vector<std::string> lines_;
};

// ---------------------------------------------------------------------------
// SHA-256 manifest (SHA256SUMS).
// ---------------------------------------------------------------------------

inline bool write_manifest(const std::filesystem::path& path,
                           const std::vector<std::pair<std::string, std::string>>& items) {
    // items: (relative path, sha256 hex). Sorted by path.
    auto sorted = items;
    std::sort(sorted.begin(), sorted.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    const auto tmp = path.string() + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) {
            return false;
        }
        for (const auto& [rel, hex] : sorted) {
            out << hex << "  " << rel << '\n';
        }
        out.flush();
        if (!out) {
            return false;
        }
    }
    std::filesystem::rename(tmp, path, ec);
    return !ec;
}

inline std::string read_file_text(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return {};
    }
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

inline std::string file_sha256_hex(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return {};
    }
    mapr::Sha256 h;
    std::vector<char> buf(65536);
    while (in) {
        in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const std::streamsize got = in.gcount();
        if (got > 0) {
            const std::string_view chunk(buf.data(), static_cast<std::size_t>(got));
            if (h.update(chunk) != mapr::ErrCode::Ok) {
                return {};
            }
        }
    }
    const auto digest = h.finish();
    return digest.ok() ? digest_hex(digest.value()) : std::string{};
}

// ---------------------------------------------------------------------------
// Small utilities.
// ---------------------------------------------------------------------------

inline std::string u64_str(u64 v) { return std::to_string(v); }

inline std::string hex_u64(u64 v) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(16, '0');
    for (int i = 15; i >= 0; --i) {
        out[static_cast<std::size_t>(i)] = kHex[v & 0xFu];
        v >>= 4u;
    }
    return out;
}

inline std::string bool_str(bool b) { return b ? "1" : "0"; }

inline std::string kind_name(ProbeKind k) {
    switch (k) {
        case ProbeKind::H0: return "H0";
        case ProbeKind::H1: return "H1";
        case ProbeKind::H2: return "H2";
        case ProbeKind::Runs: return "Runs";
        case ProbeKind::Period: return "Period";
        case ProbeKind::Repeat16: return "Repeat16";
        case ProbeKind::Skew: return "Skew";
        case ProbeKind::BitComplexity: return "BitComplexity";
        case ProbeKind::AffineFit: return "AffineFit";
        case ProbeKind::QuadraticFit: return "QuadraticFit";
        case ProbeKind::Stride: return "Stride";
        case ProbeKind::ChangePoint: return "ChangePoint";
    }
    return "Unknown";
}

inline std::string observation_key(const Observation& o) {
    return kind_name(o.kind) + ":" + std::to_string(o.param);
}

}  // namespace marp::v2::e4g

#endif  // MARP_V2_E4G_COMMON_HPP
